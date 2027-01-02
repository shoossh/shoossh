package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/agent"
)

// lockAgent is a newly started agent in g's folder.
func lockAgent(t *testing.T, g *globalFlags, out *bytes.Buffer) *agent.Agent {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(key)
	if err != nil {
		t.Fatal(err)
	}
	serveLock(g, a, log.New(out, "", 0))
	return a
}

func callLock(t *testing.T, a *agent.Agent, body string) lockReply {
	t.Helper()
	out, err := a.Control().Extension(extLock, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	var r lockReply
	if err := json.Unmarshal(out[1:], &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// The lock outlasts a restart, until the user unlocks.
func TestLockExtension(t *testing.T) {
	g := &globalFlags{dir: t.TempDir()}
	var out bytes.Buffer
	a := lockAgent(t, g, &out)
	if callLock(t, a, `{}`).Locked || a.UserLocked() {
		t.Fatal("locked from the start")
	}
	if r := callLock(t, a, `{"locked":true}`); !r.Locked || r.Error != "" || !a.UserLocked() {
		t.Fatalf("lock: %+v", r)
	}
	if !callLock(t, a, `{}`).Locked {
		t.Error("asking unlocked it")
	}

	a = lockAgent(t, g, &out)
	if !a.UserLocked() {
		t.Fatal("unlocked by a restart")
	}
	if r := callLock(t, a, `{"locked":false}`); r.Locked || r.Error != "" || a.UserLocked() {
		t.Fatalf("unlock: %+v", r)
	}
	if lockAgent(t, g, &out).UserLocked() {
		t.Error("locked again by a restart")
	}
	for _, want := range []string{"locked by the user", "still locked by the user", "unlocked by the user"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, out.String())
		}
	}
}

// A server the agent is forwarded to can't unlock it, or lock it.
func TestLockNotForwarded(t *testing.T) {
	g := &globalFlags{dir: t.TempDir()}
	var out bytes.Buffer
	a := lockAgent(t, g, &out)
	callLock(t, a, `{"locked":true}`)
	if _, err := a.Conn().Extension(extLock, []byte(`{"locked":false}`)); err == nil || !a.UserLocked() {
		t.Error("unlocked through the forwarded socket")
	}
}

// If the marker can't be written it's locked all the same, and says that a
// restart would unlock it; if it can't be removed it stays locked.
func TestLockMarkerFails(t *testing.T) {
	var out bytes.Buffer
	a := lockAgent(t, &globalFlags{dir: filepath.Join(t.TempDir(), "missing")}, &out)
	if r := callLock(t, a, `{"locked":true}`); !r.Locked || !a.UserLocked() || !strings.Contains(r.Error, "until shoossh restarts") {
		t.Errorf("no marker: %+v", r)
	}

	g := &globalFlags{dir: t.TempDir()}
	if err := os.MkdirAll(filepath.Join(g.lockPath(), "x"), 0o700); err != nil { // can't be removed
		t.Fatal(err)
	}
	a = lockAgent(t, g, &out)
	if r := callLock(t, a, `{"locked":false}`); !r.Locked || !a.UserLocked() || !strings.Contains(r.Error, "still locked") {
		t.Errorf("marker stays: %+v", r)
	}
}
