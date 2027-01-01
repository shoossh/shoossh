package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/settings"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// While someone else could change the settings, shoossh doesn't sign in,
// get tokens or save over the file, and the agent is on hold.
func TestUnsafeSettings(t *testing.T) {
	usePolicy(t, t.TempDir())
	dir := t.TempDir()
	g := &globalFlags{dir: dir}
	want := settings.Settings{Tenant: pageTenant, ClientID: pageClient, APIScope: "api://x/ssh.login", LockedRequests: settings.LockedAllow} // whether or not the screen here is locked
	if err := settings.SaveUser(dir, want); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, settings.FileName)
	before, _ := os.ReadFile(file)
	if err := os.Chmod(file, 0o666); err != nil {
		t.Fatal(err)
	}

	tr := &trayApp{g: g, logger: log.New(io.Discard, "", 0), changed: make(chan struct{}, 1)}
	_, err := tr.signInOptions()
	if err == nil || autoStart(err, false) != autoNothing {
		t.Errorf("tray would sign in: %v", err)
	}
	if _, errs := tr.saveSettings(func(string) string { return "" }); len(errs) == 0 {
		t.Error("saved over the unsafe file")
	}
	if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
		t.Errorf("file changed: %s", after)
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o666 {
		t.Errorf("permissions changed: %v", fi.Mode())
	}
	h := &tokenHolder{g: g}
	if _, _, _, err := h.accessToken(context.Background(), nil, false); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("token: %v", err)
	}
	login := newLoginCmd(g)
	if err := login.RunE(login, nil); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("login: %v", err)
	}

	// The running agent: on hold before it listens, until the file is fixed.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, added, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Add(sshagent.AddedKey{PrivateKey: added}); err != nil {
		t.Fatal(err)
	}
	old := confirmRecheck
	confirmRecheck = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kicks := make(chan struct{}, 10)
	keepConfirmMode(ctx, g, a, agent.ConfirmNone, &privilege{}, log.New(io.Discard, "", 0), func() { kicks <- struct{}{} })
	confirmRecheck = old
	offered := func() int { keys, _ := a.List(); return len(keys) }
	if n := offered(); n != 0 || len(kicks) != 1 {
		t.Errorf("unsafe: %d keys offered, %d kicks", n, len(kicks))
	}
	<-kicks
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-kicks:
	case <-time.After(5 * time.Second):
		t.Fatal("still on hold after the file was fixed")
	}
	if n := offered(); n != 1 {
		t.Errorf("fixed: %d keys offered", n)
	}
	if _, err := tr.signInOptions(); err != nil {
		t.Errorf("fixed: %v", err)
	}
}
