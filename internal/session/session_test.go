package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLastAccount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	if a := LastAccount(dir); a != nil {
		t.Fatalf("nothing saved: %+v", a)
	}
	want := Account{Subject: "sub", Name: "Alice", Username: "alice@example.com"}
	if err := SaveLastAccount(dir, want); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, accountFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("file: %v, %v", info, err)
	}
	if a := LastAccount(dir); a == nil || *a != want {
		t.Errorf("read %+v", a)
	}
	os.WriteFile(filepath.Join(dir, accountFile), []byte("not json"), 0o600)
	if a := LastAccount(dir); a != nil {
		t.Errorf("damaged file: %+v", a)
	}
}

// An earlier version's session file gives up its account, and goes.
func TestRemoveOld(t *testing.T) {
	dir := t.TempDir()
	if had, err := RemoveOld(dir); had || err != nil {
		t.Fatalf("nothing there: %v %v", had, err)
	}
	old := `{"tenant_id":"t","token_endpoint":"https://evil.example/token","id_token":"secret","sub":"sub","name":"Alice","preferred_username":"alice@example.com"}`
	os.WriteFile(filepath.Join(dir, oldFile), []byte(old), 0o600)
	want := Account{Subject: "sub", Name: "Alice", Username: "alice@example.com"}
	if a := LastAccount(dir); a == nil || *a != want {
		t.Errorf("from the old file: %+v", a)
	}
	if had, err := RemoveOld(dir); !had || err != nil {
		t.Fatalf("%v %v", had, err)
	}
	if _, err := os.Stat(filepath.Join(dir, oldFile)); !os.IsNotExist(err) {
		t.Error("the old file is still there")
	}
	b, _ := os.ReadFile(filepath.Join(dir, accountFile))
	if strings.Contains(string(b), "evil") || strings.Contains(string(b), "secret") {
		t.Errorf("kept too much: %s", b)
	}
	if a := LastAccount(dir); a == nil || *a != want {
		t.Errorf("after: %+v", a)
	}

	// A newer account isn't replaced by an old file's.
	newer := Account{Subject: "other"}
	SaveLastAccount(dir, newer)
	os.WriteFile(filepath.Join(dir, oldFile), []byte(old), 0o600)
	RemoveOld(dir)
	if a := LastAccount(dir); a == nil || *a != newer {
		t.Errorf("replaced by %+v", a)
	}
}
