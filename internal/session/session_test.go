package session

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	want := &Session{TenantID: "tenant", ClientID: "client", Scheme: "shr", KeyThumbprint: "thumb",
		APIScopes: []string{"api://x/ssh.login"}, Username: "user@example.com",
		SignedInAt: time.Now().UTC().Truncate(time.Second)}
	if err := want.Save(path); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.TenantID != want.TenantID || got.Username != want.Username || got.APIScopes[0] != want.APIScopes[0] ||
		!got.SignedInAt.Equal(want.SignedInAt) {
		t.Errorf("loaded %+v", got)
	}
}
