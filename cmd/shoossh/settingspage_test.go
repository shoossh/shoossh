//go:build linux

package main

import (
	"errors"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/settings"
)

const (
	pageTenant = "aaaaaaaa-1111-4111-8111-111111111111"
	pageClient = "bbbbbbbb-2222-4222-8222-222222222222"
)

func newPage(t *testing.T, policy string) (*settingsPage, string, string) {
	t.Helper()
	for _, n := range []string{"SHOOSSH_TENANT", "SHOOSSH_CLIENT_ID", "SHOOSSH_API_SCOPE", "SHOOSSH_REDIRECT_PORT"} {
		t.Setenv(n, "")
	}
	dir := t.TempDir()
	old := settings.PolicyFile
	settings.PolicyFile = filepath.Join(dir, "policy.json")
	t.Cleanup(func() { settings.PolicyFile = old })
	if policy != "" {
		os.WriteFile(settings.PolicyFile, []byte(policy), 0o644)
	}
	var opened string
	oldOpen := openURL
	openURL = func(u string) error { opened = u; return nil }
	t.Cleanup(func() { openURL = oldOpen })
	tr := &trayApp{g: &globalFlags{dir: dir}, logger: log.New(io.Discard, "", 0), changed: make(chan struct{}, 1)}
	p := &settingsPage{t: tr}
	tr.settings = p
	p.open()
	t.Cleanup(p.close)
	if !strings.HasPrefix(opened, "http://127.0.0.1:") || !strings.Contains(opened, "/settings/") {
		t.Fatalf("opened %q", opened)
	}
	return p, opened, dir
}

func get(t *testing.T, u string) (int, string) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func post(t *testing.T, u string, form url.Values, origin string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestSettingsPage(t *testing.T) {
	_, u, dir := newPage(t, "")
	pu, _ := url.Parse(u)
	origin := "http://" + pu.Host

	code, body := get(t, u)
	if code != 200 || !strings.Contains(body, "Directory (tenant) ID") || !strings.Contains(body, "<form") {
		t.Fatalf("GET: %d", code)
	}
	if resp, err := http.Get(u); err != nil || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("no CSP: %v", err)
	} else {
		resp.Body.Close()
	}
	if code, _ := get(t, "http://"+pu.Host+"/settings/wrong"); code != 404 {
		t.Errorf("wrong path: %d", code)
	}
	// A rebinding attack arrives with another host name.
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Host = "evil.example:" + pu.Port()
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("wrong host: %v %v", resp, err)
	}
	good := url.Values{"tenant": {pageTenant}, "client_id": {pageClient}, "api_scope": {"api://" + pageClient + "/ssh.login"},
		"action": {"save"}}
	if code, _ := post(t, u, good, "http://evil.example"); code != http.StatusForbidden {
		t.Errorf("cross-site post: %d", code)
	}
	for _, bad := range []string{"null", ""} {
		if code, _ := post(t, u, good, bad); code != http.StatusForbidden {
			t.Errorf("post with Origin %q: %d", bad, code)
		}
	}
	// What a browser sends from the page itself.
	req, _ = http.NewRequest(http.MethodPost, u, strings.NewReader(url.Values{"action": {"save"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", origin)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("Sec-Fetch-Site cross-site: %v %v", resp, err)
	}
	if _, err := os.Stat(filepath.Join(dir, settings.FileName)); err == nil {
		t.Fatal("cross-site post saved")
	}

	// A bad value: nothing saved, the typed values come back, with the error.
	bad := url.Values{"tenant": {"contoso.com"}, "client_id": {pageClient}, "action": {"save"}}
	code, body = post(t, u, bad, origin)
	if code != 200 || !strings.Contains(body, "isn&#39;t a GUID") || !strings.Contains(body, `value="contoso.com"`) {
		t.Errorf("bad tenant: %d\n%s", code, body)
	}
	if _, err := os.Stat(filepath.Join(dir, settings.FileName)); err == nil {
		t.Fatal("saved despite an error")
	}

	if resp, err := http.Get(u); err != nil || resp.Header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("Referrer-Policy: %v", err)
	} else {
		resp.Body.Close()
	}
	code, body = post(t, u, good, origin)
	if code != 200 || !strings.Contains(body, "Saved.") {
		t.Fatalf("save: %d\n%s", code, body)
	}
	r, _ := settings.Load(dir)
	if r.Tenant != pageTenant || r.ClientID != pageClient || !r.Complete() {
		t.Errorf("saved %+v", r)
	}
}

// Policy values are shown read-only and can't be overwritten.
func TestSettingsPagePolicy(t *testing.T) {
	_, u, dir := newPage(t, `{"tenant_id":"`+pageTenant+`"}`)
	pu, _ := url.Parse(u)
	_, body := get(t, u)
	if !strings.Contains(body, "Set by your organisation") || !strings.Contains(body, `value="`+pageTenant+`"`) {
		t.Errorf("locked field not shown")
	}
	post(t, u, url.Values{"tenant": {pageClient}, "action": {"save"}}, "http://"+pu.Host)
	if r, _ := settings.Load(dir); r.Tenant != pageTenant {
		t.Errorf("policy overridden: %s", r.Tenant)
	}
	if s, _ := settings.ReadUser(dir); s.Tenant != "" {
		t.Errorf("locked value saved to the user's file: %s", s.Tenant)
	}
}

// Values from a lower source show as what an empty box means.
func TestSettingsPageInherited(t *testing.T) {
	_, u, _ := newPage(t, "")
	t.Setenv("SHOOSSH_CLIENT_ID", pageClient)
	_, body := get(t, u)
	if !strings.Contains(body, `placeholder="`+pageClient+`"`) || !strings.Contains(body, "from an environment variable") {
		t.Errorf("inherited value not shown")
	}
}

// The page shows what's installed and where its files are.
func TestSettingsPageAbout(t *testing.T) {
	old := version
	version = "0.1.99"
	t.Cleanup(func() { version = old })
	_, u, _ := newPage(t, "")
	_, body := get(t, u)
	for _, want := range []string{"<dt>Version</dt><dd>0.1.99</dd>", "<dt>Settings</dt>", "settings.json", "tray.log", runtime.Version()} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

// postFile posts the form as the page does once it has a file box:
// multipart, with the setup file.
func postFile(t *testing.T, u string, form url.Values, name string, file []byte, origin string) (int, string) {
	t.Helper()
	var b strings.Builder
	w := multipart.NewWriter(&b)
	for k, vs := range form {
		for _, v := range vs {
			w.WriteField(k, v)
		}
	}
	if name != "" {
		fw, _ := w.CreateFormFile("setup", name)
		fw.Write(file)
	}
	w.Close()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(b.String()))
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Origin", origin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestSettingsPageImport(t *testing.T) {
	_, u, dir := newPage(t, "")
	pu, _ := url.Parse(u)
	origin := "http://" + pu.Host
	scope := "api://" + pageClient + "/ssh.login"
	file := []byte(`{"tenant_id": "` + pageTenant + `", "client_id": "` + pageClient + `", "api_scope": "` + scope + `"}`)

	// Import fills the boxes and says so, but saves nothing.
	code, body := postFile(t, u, url.Values{"action": {"import"}, "tenant": {""}}, "shoossh.json", file, origin)
	if code != 200 || !strings.Contains(body, "Filled in the tenant ID, client ID and API scope from shoossh.json") {
		t.Fatalf("import: %d\n%s", code, body)
	}
	for _, v := range []string{pageTenant, pageClient, scope} {
		if !strings.Contains(body, `value="`+v+`"`) {
			t.Errorf("box not filled with %s", v)
		}
	}
	if s, _ := settings.ReadUser(dir); s != (settings.Settings{}) {
		t.Fatalf("import saved: %+v", s)
	}
	// Saving the filled-in form, as the browser posts it, saves it.
	postFile(t, u, url.Values{"action": {"save"}, "tenant": {pageTenant}, "client_id": {pageClient}, "api_scope": {scope}}, "", nil, origin)
	if s, _ := settings.ReadUser(dir); s.Tenant != pageTenant || s.APIScope != scope {
		t.Fatalf("save after import: %+v", s)
	}

	// Pasting the file's text into a box fills all three, keeping what's typed elsewhere.
	os.Remove(filepath.Join(dir, settings.FileName))
	partial := `{"client_id": "` + pageClient + `"}`
	_, body = post(t, u, url.Values{"action": {"save"}, "tenant": {pageTenant}, "api_scope": {partial}}, origin)
	if !strings.Contains(body, "Filled in the client ID from the pasted text") ||
		!strings.Contains(body, `value="`+pageClient+`"`) || !strings.Contains(body, `value="`+pageTenant+`"`) ||
		strings.Contains(body, "{&#34;client_id") {
		t.Fatalf("paste:\n%s", body)
	}
	if s, _ := settings.ReadUser(dir); s != (settings.Settings{}) {
		t.Fatalf("paste saved: %+v", s)
	}

	// A bad file says why, and leaves the boxes as they were.
	_, body = postFile(t, u, url.Values{"action": {"import"}, "tenant": {"typed"}}, "notes.txt", []byte("tenant = contoso"), origin)
	if !strings.Contains(body, "Couldn&#39;t use notes.txt: it isn&#39;t a shoossh setup file") || !strings.Contains(body, `value="typed"`) {
		t.Fatalf("bad file:\n%s", body)
	}
	// Bad pasted text says why too, and is taken out of the box.
	_, body = post(t, u, url.Values{"action": {"save"}, "tenant": {pageTenant}, "client_id": {`{"client": "x"}`}}, origin)
	if !strings.Contains(body, "Couldn&#39;t use the pasted text: it has &#34;client&#34;") ||
		strings.Contains(body, `value="{`) || !strings.Contains(body, `value="`+pageTenant+`"`) {
		t.Fatalf("bad paste:\n%s", body)
	}
	_, body = postFile(t, u, url.Values{"action": {"import"}}, "", nil, origin)
	if !strings.Contains(body, "Choose the setup file") {
		t.Fatalf("no file:\n%s", body)
	}
	// Another site can't post a file to it either.
	if code, _ := postFile(t, u, url.Values{"action": {"import"}}, "shoossh.json", file, "http://evil.example"); code != http.StatusForbidden {
		t.Fatalf("cross-origin import: %d", code)
	}
}

func TestSettingsPageImportPolicy(t *testing.T) {
	_, u, _ := newPage(t, `{"tenant_id":"`+pageTenant+`"}`)
	pu, _ := url.Parse(u)
	other := "cccccccc-3333-4333-8333-333333333333"
	file := []byte(`{"tenant_id": "` + other + `", "client_id": "` + pageClient + `"}`)
	_, body := postFile(t, u, url.Values{"action": {"import"}}, "shoossh.json", file, "http://"+pu.Host)
	if !strings.Contains(body, "Filled in the client ID from shoossh.json") ||
		!strings.Contains(body, "Your organisation sets the tenant ID, so the file&#39;s value for it isn&#39;t used") ||
		strings.Contains(body, other) {
		t.Fatalf("policy:\n%s", body)
	}
}

// Refusing while locked is the default, and can be changed on the page.
func TestSettingsPageLocked(t *testing.T) {
	t.Setenv("SHOOSSH_LOCKED_REQUESTS", "")
	_, u, dir := newPage(t, "")
	pu, _ := url.Parse(u)
	if _, body := get(t, u); !strings.Contains(body, `<option value="" selected>Default: refuse logins and hide keys</option>`) {
		t.Errorf("default not shown:\n%s", body)
	}
	_, body := post(t, u, url.Values{"locked_requests": {"allow"}, "action": {"save"}}, "http://"+pu.Host)
	if r, _ := settings.Load(dir); r.LockedRequests != settings.LockedAllow || !strings.Contains(body, `<option value="allow" selected>`) {
		t.Errorf("saved %q", r.LockedRequests)
	}
}

// Where to sign in has a tab of its own, shown first only until it's set.
func TestSettingsPageTabs(t *testing.T) {
	_, u, dir := newPage(t, "")
	pu, _ := url.Parse(u)
	origin := "http://" + pu.Host
	shown := func(body string) string {
		t.Helper()
		general := strings.Contains(body, `value="general" autocomplete="off" checked>`)
		directory := strings.Contains(body, `value="directory" autocomplete="off" checked>`)
		if general == directory {
			t.Fatalf("general %v, directory %v:\n%s", general, directory, body)
		}
		if general {
			return tabGeneral
		}
		return tabDirectory
	}
	check := func(what, body, want string) {
		t.Helper()
		if got := shown(body); got != want {
			t.Errorf("%s: shows %s", what, got)
		}
	}
	_, body := get(t, u)
	check("nothing set up", body, tabDirectory)
	for _, n := range append([]string{settings.ConfirmLogins, settings.PrivilegedRequests, settings.LockedRequests}, textFields...) {
		if strings.Count(body, `name="`+n+`"`) != 1 {
			t.Errorf("%s isn't on the form once", n)
		}
	}
	// Enter presses the first button: it must be Save and sign in.
	if i := strings.Index(body, "<button"); !strings.HasPrefix(body[i:], `<button class="primary" name="action" value="save-sign-in">`) {
		t.Error("Save and sign in isn't the first button")
	}

	form := url.Values{"tenant": {pageTenant}, "client_id": {pageClient}, "api_scope": {"api://x/ssh.login"}, "action": {"save"}, "tab": {"directory"}}
	_, body = post(t, u, form, origin)
	check("saved on Directory", body, tabDirectory)
	_, body = get(t, u)
	check("set up", body, tabGeneral)

	// Saving on General keeps what's on the other tab, and stays there.
	form.Set("tab", "general")
	form.Set("locked_requests", "allow")
	_, body = post(t, u, form, origin)
	check("saved on General", body, tabGeneral)
	if s, _ := settings.ReadUser(dir); s.Tenant != pageTenant || s.LockedRequests != "allow" {
		t.Errorf("saved %+v", s)
	}
	// A mistake is shown, whichever tab it's on.
	form.Set("tenant", "contoso.com")
	_, body = post(t, u, form, origin)
	check("mistake on Directory", body, tabDirectory)
}

// Only the settings count: a last sign-in's values aren't shown, and aren't
// enough to sign in with, as a new computer has none.
func TestSettingsPageLastSignIn(t *testing.T) {
	p, u, dir := newPage(t, "")
	scope := "api://" + pageClient + "/ssh.login"
	last := `{"tenant_id":"` + pageTenant + `","client_id":"` + pageClient + `","api_scopes":["` + scope + `"]}`
	if err := os.WriteFile(filepath.Join(dir, "session.json"), []byte(last), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, u); strings.Contains(body, pageTenant) || strings.Contains(body, pageClient) {
		t.Errorf("the last sign-in is shown:\n%s", body)
	}
	if _, err := p.t.signInOptions(); !errors.Is(err, errNoSettings) {
		t.Errorf("signs in without settings: %v", err)
	}
	if err := settings.SaveUser(dir, settings.Settings{Tenant: pageClient, ClientID: pageTenant, APIScope: "api://x/ssh.login"}); err != nil {
		t.Fatal(err)
	}
	o, err := p.t.signInOptions()
	if err != nil || o.tenant != pageClient || o.clientID != pageTenant || len(o.apiScopes) != 1 || o.apiScopes[0] != "api://x/ssh.login" {
		t.Errorf("with settings: %+v, %v", o, err)
	}
}

// The silent sign-in setting is on the form only where it does something,
// and saving the form elsewhere keeps it.
func TestSettingsPageSilent(t *testing.T) {
	_, u, dir := newPage(t, "")
	pu, _ := url.Parse(u)
	origin := "http://" + pu.Host
	if err := settings.SaveUser(dir, settings.Settings{SilentSignIn: "off"}); err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, u); strings.Contains(body, settings.SilentSignIn) {
		t.Error("shown where it does nothing")
	}
	post(t, u, url.Values{"action": {"save"}}, origin)
	if s, _ := settings.ReadUser(dir); s.SilentSignIn != "off" {
		t.Errorf("saving lost it: %+v", s)
	}
	osProofs = func(string) ([]entra.Proof, error) { return nil, nil }
	t.Cleanup(func() { osProofs = nil })
	_, body := post(t, u, url.Values{"silent_sign_in": {"on"}, "action": {"save"}}, origin)
	if s, _ := settings.ReadUser(dir); s.SilentSignIn != "on" || !strings.Contains(body, `<option value="on" selected>`) {
		t.Errorf("saved %+v", s)
	}
}
