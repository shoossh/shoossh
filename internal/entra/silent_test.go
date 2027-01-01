package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

const proofHeader = "x-ms-RefreshTokenCredential"

// silentEntra is fakeEntra with an authorization endpoint that signs in
// whoever brings a proof made for the exact address asked, as Entra does.
type silentEntra struct {
	*fakeEntra
	needNonce bool   // refuse proofs without the server's nonce in them
	sendRT    bool   // send a refresh token unasked
	page      string // show this page instead of answering
	elsewhere string // redirect here instead of answering
	badState  bool
	down      bool
	byScript  bool // pass on by a script in a page, not a redirect
}

func newSilentEntra(t *testing.T) *silentEntra {
	s := &silentEntra{fakeEntra: newFakeEntra(t, SchemeSHR)}
	inner := s.srv.Config.Handler
	s.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/authorize"):
			s.authorizeSilently(w, r)
		case strings.HasSuffix(r.URL.Path, "/token"):
			if r.FormValue("grant_type") == "srv_challenge" {
				writeJSON(w, http.StatusOK, map[string]string{"Nonce": "NONCE-VALUE"})
				return
			}
			rec := httptest.NewRecorder()
			inner.ServeHTTP(rec, r)
			var m map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &m) == nil && !s.sendRT {
				delete(m, "refresh_token")
			}
			writeJSON(w, rec.Code, m)
		default:
			inner.ServeHTTP(w, r)
		}
	})
	return s
}

func (s *silentEntra) authorizeSilently(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back := func(v url.Values) {
		v.Set("state", q.Get("state"))
		if s.badState {
			v.Set("state", "another")
		}
		to := q.Get("redirect_uri") + "?" + v.Encode()
		if s.byScript {
			fmt.Fprintf(w, `<title>Redirecting</title><script>document.location.replace("%s");</script>`, strings.ReplaceAll(to, "&", `\u0026`))
			return
		}
		http.Redirect(w, r, to, http.StatusFound)
	}
	switch {
	case q.Get("prompt") != "none" || strings.Contains(q.Get("scope"), "offline_access"):
		http.Error(w, "not silent, or asks for a refresh token", http.StatusBadRequest)
	case s.down:
		http.Error(w, "busy", http.StatusServiceUnavailable)
	case s.elsewhere != "":
		http.Redirect(w, r, s.elsewhere, http.StatusFound)
	case s.page != "":
		fmt.Fprint(w, s.page)
	case !q.Has("hop"): // Entra may send the browser round once more
		q.Set("hop", "1")
		http.Redirect(w, r, r.URL.Path+"?"+q.Encode(), http.StatusFound)
	case r.Header.Get(proofHeader) != "SECRET for "+s.srv.URL+r.URL.String() || s.needNonce && q.Get("sso_nonce") != "NONCE-VALUE":
		back(url.Values{"error": {"login_required"}, "error_description": {"AADSTS50058: no session.\r\nTrace ID: x"}})
	default:
		s.mu.Lock()
		s.codes["code"] = &authCode{clientID: s.clientID, redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"), nonce: q.Get("nonce")}
		s.mu.Unlock()
		back(url.Values{"code": {"code"}})
	}
}

func testProof(uri string) ([]Proof, error) {
	return []Proof{{Name: proofHeader, Value: "SECRET for " + uri}}, nil
}

func TestSilentToken(t *testing.T) {
	var stolen atomic.Int32
	thief := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stolen.Add(1) }))
	defer thief.Close()

	for _, c := range []struct {
		name   string
		set    func(*silentEntra)
		proofs ProofFunc
		want   string // in the error; "" for success
		page   bool   // or any SilentError
		// noProof: it's ErrNoProof
		noProof bool
	}{
		{name: "proof", proofs: testProof},
		{name: "needs a nonce", set: func(s *silentEntra) { s.needNonce = true }, proofs: testProof},
		{name: "answered by script", set: func(s *silentEntra) { s.byScript = true }, proofs: testProof},
		{name: "unasked refresh token", set: func(s *silentEntra) { s.sendRT = true }, proofs: testProof},
		{name: "wrong proof", proofs: func(string) ([]Proof, error) { return []Proof{{Name: proofHeader, Value: "SECRET"}}, nil }, want: "login_required: AADSTS50058: no session.", page: true},
		{name: "Windows has none", proofs: func(string) ([]Proof, error) { return nil, nil }, want: "no work account", noProof: true},
		{name: "Windows fails", proofs: func(string) ([]Proof, error) { return nil, errors.New("boom") }, want: "boom", noProof: true},
		{name: "Entra is down", set: func(s *silentEntra) { s.down = true }, proofs: testProof, want: "HTTP 503"},
		{name: "a page", set: func(s *silentEntra) {
			s.page = `<meta name="PageID" content="ConvergedTFA" /> {"sErrorCode":"50076","sFT":"PRIVATE"}`
		}, proofs: testProof, want: "ConvergedTFA AADSTS50076", page: true},
		{name: "sent elsewhere", set: func(s *silentEntra) { s.elsewhere = thief.URL + "/adfs" }, proofs: testProof, want: "a redirect to", page: true},
		{name: "someone else's answer", set: func(s *silentEntra) { s.badState = true }, proofs: testProof, want: "state mismatch"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, p := newSilentEntra(t), newProver(t)
			if c.set != nil {
				c.set(s)
			}
			cfg := Config{TenantID: s.tenant, ClientID: s.clientID, Scheme: SchemeSHR, Issuer: s.issuer()}
			res, err := SilentToken(context.Background(), cfg, p, c.proofs, []string{"api://x/ssh.login"})
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if !res.Token.Binding.BoundTo(p.Thumbprint()) || res.Claims.Subject == "" || res.IDToken == "" || !res.Token.RefreshToken.IsZero() {
					t.Errorf("result %+v", res)
				}
				return
			}
			var se *SilentError
			if err == nil || !strings.Contains(err.Error(), c.want) || errors.As(err, &se) != c.page || errors.Is(err, ErrNoProof) != c.noProof {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "PRIVATE") {
				t.Errorf("error gives away too much: %v", err)
			}
		})
	}
	if stolen.Load() != 0 {
		t.Error("the proof went to another server")
	}
	if s := fmt.Sprintf("%v %+v %#v", Proof{"n", "SECRET"}, Proof{"n", "SECRET"}, []Proof{{"n", "SECRET"}}); strings.Contains(s, "SECRET") {
		t.Errorf("printed: %s", s)
	}
}

// A page's other addresses are never followed, and its outline holds no values.
func TestPageTarget(t *testing.T) {
	home, _ := url.Parse("https://login.example/11111111-2222-3333-4444-555555555555/authorize?client_id=c")
	for page, want := range map[string]string{
		`<a href="http://localhost/login-callback?code=x&amp;state=y">`:                                                             "http://localhost/login-callback?code=x&state=y",
		`location.replace("https:\/\/login.example\/11111111-2222-3333-4444-555555555555\/authorize?client_id=c\u0026sso_nonce=n")`: "https://login.example/11111111-2222-3333-4444-555555555555/authorize?client_id=c&sso_nonce=n",
		`"/11111111-2222-3333-4444-555555555555/authorize?client_id=c&sso_nonce=n"`:                                                 "https://login.example/11111111-2222-3333-4444-555555555555/authorize?client_id=c&sso_nonce=n",
		`"https://evil.example/11111111-2222-3333-4444-555555555555/authorize?client_id=c&sso_nonce=n"`:                             "",
		`"https://login.example/other?client_id=c&sso_nonce=n"`:                                                                     "",
		`"http://localhost/login-callback"`:                                                                                         "",
		`"http://localhost.evil.example/login-callback?code=x"`:                                                                     "",
	} {
		got := ""
		if u := pageTarget([]byte(page), home); u != nil {
			got = u.String()
		}
		if got != want {
			t.Errorf("%s\n got %q\nwant %q", page, got, want)
		}
	}
	o := pageOutline([]byte(`<title>Sign in</title><form method="post" action="https://login.example/11111111-2222-3333-4444-555555555555/x?ctx=PRIVATE"><input type="hidden" name="ctx" value="PRIVATE"/>{"pgid":"CmsiInterrupt","urlPost":"/kmsi?a=PRIVATE"}`))
	if strings.Contains(o, "PRIVATE") || strings.Contains(o, "1111") || !strings.Contains(o, `title "Sign in"; pgid "CmsiInterrupt"; form to login.example/<id>/x?ctx; fields ctx; urlPost /kmsi?a`) {
		t.Errorf("outline %s", o)
	}
}

// A browser sign-in can do without a refresh token: it gets an access token
// for each scope, and only the first must work.
func TestLoginNoRefresh(t *testing.T) {
	const pam = "api://shoossh-ssh/pam.login"
	for _, refuse := range []bool{false, true} {
		f, p := newFakeEntra(t, SchemeSHR), newProver(t)
		f.noRefresh, f.refuseNext = true, refuse
		cfg := testConfig(t, f, SchemeSHR)
		cfg.Prompt, cfg.NoRefresh = PromptAuto, []string{apiScope, pam}
		res := login(t, f, cfg, p)
		if !res.RefreshToken.IsZero() || res.Claims.Subject != "user-sub" || res.IDToken == "" {
			t.Errorf("refuse %v: %+v", refuse, res)
		}
		for scope, want := range map[string]bool{apiScope: true, pam: !refuse} {
			tok := res.Tokens[scope]
			if (tok != nil) != want || want && (!tok.Binding.BoundTo(p.Thumbprint()) || !strings.Contains(tok.Scope, scope)) {
				t.Errorf("refuse %v: %s: %+v", refuse, scope, tok)
			}
		}
	}
	f := newFakeEntra(t, SchemeDPoP)
	cfg := testConfig(t, f, SchemeDPoP)
	cfg.NoRefresh = []string{apiScope}
	if _, err := Login(context.Background(), cfg, newProver(t)); err == nil {
		t.Error("accepted the dpop scheme")
	}
}
