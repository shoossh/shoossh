//go:build linux

package main

import (
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/session"
	"github.com/shoossh/shoossh/internal/settings"
)

// export posts the form with the Export button. It returns the file if one
// was downloaded, or else the page.
func export(t *testing.T, u string, form url.Values) (file settings.Settings, page string) {
	t.Helper()
	form.Set("action", "export")
	pu, _ := url.Parse(u)
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://"+pu.Host)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("Content-Disposition") != `attachment; filename="shoossh.json"` {
		return settings.Settings{}, string(b)
	}
	file, err = settings.ParseSetup(b)
	if err != nil {
		t.Fatalf("the exported file can't be imported: %v\n%s", err, b)
	}
	return file, ""
}

func clearOptions(t *testing.T) {
	for _, n := range []string{"SHOOSSH_CONFIRM_LOGINS", "SHOOSSH_PRIVILEGED_REQUESTS", "SHOOSSH_LOCKED_REQUESTS"} {
		t.Setenv(n, "")
	}
}

func TestExport(t *testing.T) {
	clearOptions(t)
	_, u, dir := newPage(t, "")
	scope := "api://" + pageClient + "/ssh.login"
	if _, body := get(t, u); !strings.Contains(body, `value="export">Export</button>`) {
		t.Error("no Export button")
	}

	// Nothing set anywhere: it says what's missing.
	if _, page := export(t, u, url.Values{}); !strings.Contains(page, "Fill in the tenant ID, client ID and API scope first") {
		t.Errorf("nothing set:\n%s", page)
	}
	// Mistakes are shown by field, as when saving.
	if _, page := export(t, u, url.Values{"tenant": {"contoso.com"}}); !strings.Contains(page, "isn&#39;t a GUID") || !strings.Contains(page, `value="contoso.com"`) {
		t.Errorf("bad tenant:\n%s", page)
	}

	// Nothing set, but signed in before: the last sign-in's values.
	last := &session.Session{TenantID: pageTenant, ClientID: pageClient, APIScopes: []string{scope}}
	if err := last.Save(filepath.Join(dir, "session.json")); err != nil {
		t.Fatal(err)
	}
	want := settings.Settings{Tenant: pageTenant, ClientID: pageClient, APIScope: scope}
	if f, page := export(t, u, url.Values{}); f != want {
		t.Errorf("last sign-in: %+v\n%s", f, page)
	}
	// Another app: the last app's scope isn't its.
	if f, page := export(t, u, url.Values{"client_id": {pageTenant}}); page == "" {
		t.Errorf("another app got the last one's scope: %+v", f)
	}

	// The form wins, saved or not, and exporting saves nothing.
	form := url.Values{"tenant": {pageClient}, "client_id": {pageTenant}, "api_scope": {"api://x/ssh.login"}, "locked_requests": {"allow"}}
	want = settings.Settings{Tenant: pageClient, ClientID: pageTenant, APIScope: "api://x/ssh.login", LockedRequests: "allow"}
	if f, page := export(t, u, form); f != want {
		t.Errorf("typed: %+v\n%s", f, page)
	}
	if s, _ := settings.ReadUser(dir); s != (settings.Settings{}) {
		t.Errorf("export saved %+v", s)
	}

	// An option put back to its default isn't exported as it was saved.
	if err := settings.SaveUser(dir, want); err != nil {
		t.Fatal(err)
	}
	form.Set("locked_requests", "")
	if f, _ := export(t, u, form); f.LockedRequests != "" {
		t.Errorf("exported the saved %q", f.LockedRequests)
	}
}

// What the organisation or the environment sets is in effect, so it's
// exported too.
func TestExportPolicy(t *testing.T) {
	clearOptions(t)
	_, u, _ := newPage(t, `{"tenant_id":"`+pageTenant+`","client_id":"`+pageClient+`","confirm_logins":"all"}`)
	t.Setenv("SHOOSSH_API_SCOPE", "api://x/ssh.login")
	want := settings.Settings{Tenant: pageTenant, ClientID: pageClient, APIScope: "api://x/ssh.login", ConfirmLogins: "all"}
	if f, page := export(t, u, url.Values{"tenant": {pageTenant}}); f != want {
		t.Errorf("%+v\n%s", f, page)
	}
}
