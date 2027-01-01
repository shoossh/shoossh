package main

import (
	"testing"

	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/session"
)

// After signing out the holder has no refresh token, says it was a sign-out,
// and a new sign-in clears that.
func TestHolderSignOut(t *testing.T) {
	signedOut := 0
	rt := func(token string) entra.RefreshToken {
		r, err := entra.Unseal([]byte(`{"token":"` + token + `","endpoint":"https://login.microsoftonline.com/t/oauth2/v2.0/token"}`))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	h := &tokenHolder{g: &globalFlags{dir: t.TempDir()}, onSignOut: func() { signedOut++ }}
	if err := h.set(session.Session{TenantID: "t", ClientID: "one"}, rt("rt")); err != nil {
		t.Fatal(err)
	}
	h.signOut()
	if h.session() != nil {
		t.Error("still knows who was signed in")
	}
	if h.has() || signedOut != 1 {
		t.Fatalf("has %v, onSignOut called %d times", h.has(), signedOut)
	}
	h.mu.Lock()
	out := h.signedOut
	h.mu.Unlock()
	if !out {
		t.Error("not marked signed out")
	}
	if err := h.set(session.Session{TenantID: "t", ClientID: "two"}, rt("rt2")); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	out = h.signedOut
	h.mu.Unlock()
	if s := h.session(); s == nil || s.ClientID != "two" {
		t.Errorf("session %+v", s)
	}
	if out || !h.has() {
		t.Error("signing in again didn't clear the sign-out")
	}
}
