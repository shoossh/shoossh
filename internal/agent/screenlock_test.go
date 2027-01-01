package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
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
