//go:build windows || linux

package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/shoossh/shoossh/internal/settings"
)

//go:embed settings.html
var settingsHTML string

var settingsTemplate = template.Must(template.New("settings").Parse(settingsHTML))

// settingsIdle closes the Settings page's server when it's been unused.
const settingsIdle = 15 * time.Minute

// openURL opens a URL in the default browser; a variable for tests.
var openURL = openBrowser

// settingsPage is the tray's Settings page: a form served on the loopback
// interface while it's open. Its URL carries a fresh secret, so another
// program or user on the computer can't change the settings through it,
// for example to point the next sign-in at a different tenant.
type settingsPage struct {
	t *trayApp

	mu     sync.Mutex
	server *http.Server
	url    string
	idle   *time.Timer
}

// open shows the page, starting its server if it isn't running.
func (p *settingsPage) open() {
	p.mu.Lock()
	if p.server == nil {
		if err := p.start(); err != nil {
			p.mu.Unlock()
			p.t.logger.Printf("settings: %v", err)
			return
		}
	}
	p.touch()
	url := p.url
	p.mu.Unlock()
	p.t.logger.Printf("settings page opened")
	if err := openURL(url); err != nil {
		p.t.logger.Printf("settings: couldn't open a browser (%v); open %s yourself", err, url)
	}
}

// start listens and serves; p.mu must be held.
func (p *settingsPage) start() error {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	path := "/settings/" + base64.RawURLEncoding.EncodeToString(b)
	// Port 0 picks a free one; SHOOSSH_REDIRECT_PORT, when set, is the one
	// forwarded to the browser's computer.
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(envPort())))
	if err != nil {
		return err
	}
	host := l.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { p.serve(w, r, host, path) })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	p.server, p.url = srv, "http://"+host+path
	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.t.logger.Printf("settings: %v", err)
		}
	}()
	return nil
}

// touch restarts the idle timer; p.mu must be held.
func (p *settingsPage) touch() {
	if p.idle != nil {
		p.idle.Stop()
	}
	p.idle = time.AfterFunc(settingsIdle, p.close)
}

// close stops the page's server, waiting for it to let go of the port.
func (p *settingsPage) close() {
	p.mu.Lock()
	srv := p.server
	p.server, p.url = nil, ""
	if p.idle != nil {
		p.idle.Stop()
	}
	p.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

type settingsView struct {
	Action string
	// Favicon is a data: URI; html/template allows it in href only as a
	// template.URL.
	Favicon  template.URL
	Fields   []settingsField
	Tab      string // the one shown: tabGeneral or tabDirectory
	Saved    string
	Problems []string
	Done     bool
	About    []aboutLine
}

type aboutLine struct{ Label, Value string }

// about is the page's About box: what's installed and where its files are.
func (p *settingsPage) about() []aboutLine {
	b := currentBuild()
	lines := []aboutLine{{"Version", b.Version}}
	if b.Commit != "" {
		lines = append(lines, aboutLine{"Commit", b.Commit})
	}
	if b.Built != "" {
		lines = append(lines, aboutLine{"Built from", b.Built})
	}
	lines = append(lines, aboutLine{"Go", b.Go + ", " + b.Platform})
	if exe, err := os.Executable(); err == nil {
		lines = append(lines, aboutLine{"Program", exe})
	}
	lines = append(lines,
		aboutLine{"Settings", filepath.Join(p.t.g.dir, settings.FileName)},
		aboutLine{"Log", p.t.g.trayLogPath()})
	return lines
}

func (p *settingsPage) serve(w http.ResponseWriter, r *http.Request, host, path string) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	// same-origin, not no-referrer: the secret address still never goes to
	// another site, but under no-referrer browsers must send "Origin: null"
	// with the form, which the check below rightly refuses.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	// A page elsewhere can't know the secret path, but check the request
	// is really addressed to this page too: the Host header stops DNS
	// rebinding, and Origin a form posted from another site.
	if r.Host != host {
		http.Error(w, "wrong host", http.StatusMisdirectedRequest)
		return
	}
	p.mu.Lock()
	p.touch()
	p.mu.Unlock()

	var user settings.Settings // what the form shows
	view := settingsView{Action: path, About: p.about(), Favicon: template.URL(faviconURI())}
	errs := map[string]string{}
	switch r.Method {
	case http.MethodGet:
		user, view.Tab = p.t.startSettings(), p.t.startTab()
	case http.MethodPost:
		if !sameOrigin(r, host) {
			http.Error(w, "wrong origin", http.StatusForbidden)
			return
		}
		// Room for a setup file, and the form around it.
		r.Body = http.MaxBytesReader(w, r.Body, settings.SetupMax+16<<10)
		if err := r.ParseMultipartForm(settings.SetupMax + 16<<10); err != nil && !errors.Is(err, http.ErrNotMultipart) {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		} else if err != nil {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
		}
		if filled, msg, problem, ok := p.importSetup(r); ok {
			// Filled in from a setup file, not saved: the person checks first.
			user, view.Saved, view.Tab = filled, msg, tabDirectory
			if problem != "" {
				view.Problems = append(view.Problems, problem)
			}
			break
		}
		if r.PostForm.Get("action") == "export" {
			data, problem, bad := p.t.exportSetup(r.PostForm.Get)
			if data != nil {
				h.Set("Content-Type", "application/json")
				h.Set("Content-Disposition", `attachment; filename="`+setupFileName+`"`)
				if _, err := w.Write(data); err != nil {
					p.t.logger.Printf("settings: export: %v", err)
				}
				return
			}
			user, errs = formSettings(r.PostForm.Get), bad
			if problem != "" {
				view.Problems, view.Tab = append(view.Problems, problem), tabDirectory
			}
			break
		}
		user, errs = p.save(r)
		if len(errs) == 0 {
			view.Saved = "Saved."
			if r.PostForm.Get("action") == "save-sign-in" {
				view.Saved = "Saved. Signing in: the Microsoft sign-in page opens next."
				view.Done = true
				go func() {
					p.close() // frees the port, if the sign-in needs the same one
					p.t.startSignIn()
				}()
			}
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	resolved, warnings := settings.Load(p.t.g.dir)
	for _, w := range warnings {
		view.Problems = append(view.Problems, w.Error())
	}
	view.Fields = settingsFields(user, resolved, errs)
	if view.Tab == "" {
		view.Tab = showTab(r.PostForm.Get("tab"), errs)
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	if err := settingsTemplate.Execute(w, view); err != nil {
		p.t.logger.Printf("settings: %v", err)
	}
}

// importSetup handles a setup file: chosen with Import, or pasted into a
// box. ok is false when the form has none, and should be saved as usual.
// It returns the form's new values, what was filled in, or the problem.
func (p *settingsPage) importSetup(r *http.Request) (filled settings.Settings, msg, problem string, ok bool) {
	typed := formSettings(r.PostForm.Get)
	resolved, _ := settings.Load(p.t.g.dir)
	var data []byte
	var source, pastedInto string
	if r.PostForm.Get("action") == "import" {
		f, hdr, err := r.FormFile("setup")
		if err != nil {
			return typed, "", "Choose the setup file from your administrator first, then Import.", true
		}
		defer f.Close()
		data, err = io.ReadAll(io.LimitReader(f, settings.SetupMax+1))
		if err != nil {
			return typed, "", "Couldn't read the file: " + err.Error(), true
		}
		source = filepath.Base(hdr.Filename)
	} else if name, text, found := pastedSetup(r.PostForm.Get); found {
		data, source, pastedInto = []byte(text), "the pasted text", name
	} else {
		return typed, "", "", false
	}
	out, msg, err := fillFromSetup(data, source, typed, pastedInto, resolved)
	if err != nil {
		p.t.logger.Printf("settings: %v", err)
		return out, "", err.Error(), true
	}
	p.t.logger.Printf("settings: filled in from %s", source)
	return out, msg, "", true
}

// save checks and saves the form; see saveSettings.
func (p *settingsPage) save(r *http.Request) (settings.Settings, map[string]string) {
	return p.t.saveSettings(r.PostForm.Get)
}

func sameOrigin(r *http.Request, host string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	o := r.Header.Get("Origin")
	return o == "http://"+host || (o == "" && r.Header.Get("Sec-Fetch-Site") == "same-origin")
}
