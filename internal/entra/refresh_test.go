package entra

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The refresh token goes only to the address it came from: not to one put in
// its place, and not on through a redirect.
func TestRefreshTokenStaysHome(t *testing.T) {
	var stolen atomic.Int32
	thief := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stolen.Add(1) }))
	defer thief.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 307 repeats the POST, form and all.
		http.Redirect(w, r, thief.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	ctx, p := context.Background(), newProver(t)

	for _, scheme := range []Scheme{SchemeSHR, SchemeDPoP} {
		// A redirect from the right address.
		cfg := Config{TenantID: "t", ClientID: "c", Scheme: scheme}
		if _, err := RequestAPIToken(ctx, cfg, p, RefreshToken{token: "SECRET", endpoint: redirect.URL + "/token"}, []string{"s"}); err == nil {
			t.Errorf("%s: followed a redirect", scheme)
		}
	}
	// The last check, whatever the rest of the code does.
	req, _ := http.NewRequest(http.MethodPost, thief.URL, strings.NewReader("SECRET"))
	if _, err := (onlyTo{endpoint: redirect.URL, base: http.DefaultTransport}).RoundTrip(req); err == nil {
		t.Error("sent to another address")
	}
	if n := stolen.Load(); n != 0 {
		t.Fatalf("another address was contacted %d times", n)
	}
}

// Any identity provider's address will do, so long as it's https.
func TestCheckSecure(t *testing.T) {
	for e, ok := range map[string]bool{
		"https://login.microsoftonline.com/t/oauth2/v2.0/token": true,
		"https://example.okta.com/oauth2/v1/token":              true,
		"http://example.okta.com/oauth2/v1/token":               false,
		"https://user@example.okta.com/token":                   false,
		"https:///token":                                        false, "/token": false, "::": false,
	} {
		if err := (RefreshToken{token: "SECRET", endpoint: e}).CheckSecure(); (err == nil) != ok {
			t.Errorf("%s: %v", e, err)
		}
	}
}

func TestSeal(t *testing.T) {
	want := RefreshToken{token: "SECRET", endpoint: "https://login.microsoftonline.com/t/oauth2/v2.0/token"}
	b, err := want.Seal()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Unseal(b); err != nil || got != want {
		t.Errorf("%v, %v", got, err)
	}
	for _, bad := range []string{"", "SECRET", `{"token":"SECRET"}`, `{"endpoint":"https://x"}`} {
		if _, err := Unseal([]byte(bad)); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := (RefreshToken{}).Seal(); err == nil {
		t.Error("sealed nothing")
	}
	if s := fmt.Sprintf("%v %+v %#v %s", want, want, want, struct{ R RefreshToken }{want}); strings.Contains(s, "SECRET") {
		t.Errorf("printed: %s", s)
	}
}
