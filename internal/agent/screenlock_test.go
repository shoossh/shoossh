package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// While the screen is locked nothing is listed or signed, and nobody is
// asked; unlocking brings it all back.
func TestScreenLock(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, pam := newCert(t, key, time.Hour), newPAMCert(t, key, false)
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPAMCertificates(pam, nil); err != nil {
		t.Fatal(err)
	}
	asked := 0
	a.SetConfirm(ConfirmAll, func(SignRequest) Answer { asked++; return Approved })
	var last SignEvent
	a.SetSignLog(func(ev SignEvent) { last = ev })
	locked := true
	a.SetScreenLock(func() bool { return locked })

	c := connClient(t, a)
	if keys, err := c.List(); err != nil || len(keys) != 0 {
		t.Errorf("locked: %d keys, %v", len(keys), err)
	}
	if _, err := c.Sign(cert, loginData("alice", cert)); err == nil || asked != 0 {
		t.Errorf("locked: signed %v, asked %d", err == nil, asked)
	}
	if !errors.Is(last.Err, ErrScreenLocked) || last.Refused == "" {
		t.Errorf("log: %+v", last)
	}
	if _, err := c.Extension(sshcert.PAMCertificatesExtension, nil); err == nil {
		t.Error("locked: PAM certificates handed out")
	}

	locked = false
	if keys, err := c.List(); err != nil || len(keys) != 1 {
		t.Errorf("unlocked: %d keys, %v", len(keys), err)
	}
	if _, err := c.Sign(cert, loginData("alice", cert)); err != nil || asked != 1 {
		t.Errorf("unlocked: %v, asked %d", err, asked)
	}
	if _, err := c.Extension(sshcert.PAMCertificatesExtension, nil); err != nil {
		t.Errorf("unlocked: PAM certificates: %v", err)
	}

	locked = true
	a.SetScreenLock(nil) // the setting is off
	if keys, _ := c.List(); len(keys) != 1 {
		t.Errorf("off: %d keys", len(keys))
	}
}

// Keys requested while the screen is locked are logged, except on the
// control socket, where the tray asks every few seconds.
func TestScreenLockLogsRequests(t *testing.T) {
	a, err := New(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	a.WatchKeys(func(s string) { lines = append(lines, s) })
	locked := false
	a.SetScreenLock(func() bool { return locked })
	ask := func(c sshagent.ExtendedAgent) {
		c.List()
		c.Extension(sshcert.PAMCertificatesExtension, nil)
	}
	ask(a.Conn())
	locked = true
	ask(a.Control())
	if len(lines) != 0 {
		t.Errorf("unlocked, or on the control socket: logged %q", lines)
	}
	ask(a.Conn())
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "keys requested") || !strings.HasPrefix(lines[1], "PAM certificates requested") {
		t.Errorf("locked: logged %q", lines)
	}
}

// On hold, the agent lists and signs nothing, and the log says why; the
// control socket's own commands still work.
func TestHold(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, pam := newCert(t, key, time.Hour), newPAMCert(t, key, false)
	if err := errors.Join(a.SetCertificate(cert), a.SetPAMCertificates(pam, nil)); err != nil {
		t.Fatal(err)
	}
	var last SignEvent
	a.SetSignLog(func(ev SignEvent) { last = ev })
	var told []string
	a.WatchKeys(func(msg string) { told = append(told, msg) })
	a.SetHold("client.json is writable by 100% of users")

	c := connClient(t, a)
	if keys, err := c.List(); err != nil || len(keys) != 0 {
		t.Errorf("held: %d keys, %v", len(keys), err)
	}
	if _, err := c.Sign(cert, loginData("alice", cert)); err == nil {
		t.Error("held: signed")
	}
	if !errors.Is(last.Err, ErrHeld) || last.Refused != "client.json is writable by 100% of users" {
		t.Errorf("log: %+v", last)
	}
	if _, err := c.Extension(sshcert.PAMCertificatesExtension, nil); err == nil {
		t.Error("held: PAM certificates handed out")
	}
	if len(told) != 2 || !strings.Contains(told[0], "none offered: client.json is writable by 100% of users") {
		t.Errorf("told %q", told)
	}

	a.SetHold("")
	if keys, err := c.List(); err != nil || len(keys) != 1 {
		t.Errorf("released: %d keys, %v", len(keys), err)
	}
	if _, err := c.Sign(cert, loginData("alice", cert)); err != nil {
		t.Errorf("released: %v", err)
	}
}

// Locked by the user, the agent lists and signs nothing, added keys
// included, even while the screen lock is ignored. ssh-add -X doesn't
// unlock it.
func TestUserLock(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, pam := newCert(t, key, time.Hour), newPAMCert(t, key, false)
	if err := errors.Join(a.SetCertificate(cert), a.SetPAMCertificates(pam, nil)); err != nil {
		t.Fatal(err)
	}
	c := connClient(t, a)
	if err := c.Add(sshagent.AddedKey{PrivateKey: newKey(t)}); err != nil {
		t.Fatal(err)
	}
	asked := 0
	a.SetConfirm(ConfirmAll, func(SignRequest) Answer { asked++; return Approved })
	var last SignEvent
	a.SetSignLog(func(ev SignEvent) { last = ev })
	a.SetScreenLock(nil)
	a.SetUserLock(true)
	refused := func(when string) {
		t.Helper()
		if keys, err := c.List(); err != nil || len(keys) != 0 {
			t.Errorf("%s: %d keys, %v", when, len(keys), err)
		}
		if _, err := c.Sign(cert, loginData("alice", cert)); err == nil || asked != 0 {
			t.Errorf("%s: signed %v, asked %d", when, err == nil, asked)
		}
		if last.Refused != "shoossh is locked" {
			t.Errorf("%s: log %+v", when, last)
		}
		if _, err := c.Extension(sshcert.PAMCertificatesExtension, nil); err == nil {
			t.Errorf("%s: PAM certificates handed out", when)
		}
	}
	refused("locked")
	if err := errors.Join(c.Lock([]byte("x")), c.Unlock([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	refused("after ssh-add -x and -X")

	a.SetUserLock(false)
	if keys, err := c.List(); err != nil || len(keys) != 2 {
		t.Errorf("unlocked: %d keys, %v", len(keys), err)
	}
	if _, err := c.Sign(cert, loginData("alice", cert)); err != nil || asked != 1 {
		t.Errorf("unlocked: %v, asked %d", err, asked)
	}
}
