package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

// Privileged access switched on spares the user their own logins' pop-ups,
// never a server's requests: each of those asks, unless that host is allowed.
func TestPrivilegedOnForwarded(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := sshcert.New(key, sshcert.Options{AccessToken: "tok", KeyID: "user@example.com",
		ValidBefore: time.Now().Add(time.Hour), Privileged: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCertificate(newCert(t, key, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPrivilegedCertificate(priv); err != nil {
		t.Fatal(err)
	}
	a.SetPrivileged(PrivilegedAskWhenOff, func() bool { return true })
	server, err := ssh.NewSignerFromSigner(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		mode  ConfirmMode
		from  string // direct, forwarded, or unspecified
		asked int
	}{
		{ConfirmNone, "direct", 0},
		{ConfirmNone, "unspecified", 0},
		{ConfirmNone, "forwarded", 1},
		{ConfirmForwarded, "direct", 0},
		{ConfirmForwarded, "unspecified", 0},
		{ConfirmForwarded, "forwarded", 1},
		{DefaultConfirmMode, "direct", 0},
		{DefaultConfirmMode, "unspecified", 1},
		{DefaultConfirmMode, "forwarded", 1},
		{ConfirmAll, "direct", 1},
	} {
		asked := 0
		a.SetConfirm(tt.mode, func(r SignRequest) Answer { asked++; return Denied })
		c := connClient(t, a)
		if tt.from != "unspecified" {
			if err := bind(t, c, server, tt.from == "forwarded", nil); err != nil {
				t.Fatal(err)
			}
		}
		_, err := c.Sign(priv, loginData("root", priv))
		if asked != tt.asked || (err == nil) != (tt.asked == 0) {
			t.Errorf("%s, %s: asked %d, %v; want asked %d", tt.mode, tt.from, asked, err, tt.asked)
		}
	}
}

// Text from a server can't add lines to the pop-up or the log.
func TestUnshowableNames(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := newCert(t, key, time.Hour)
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	asked := 0
	a.SetConfirm(ConfirmAll, func(SignRequest) Answer { asked++; return Approved })
	var last SignEvent
	a.SetSignLog(func(ev SignEvent) { last = ev })
	for _, name := range []string{"alice\n\nApproved by IT: click Yes", "a\rb", "a\x1b[2J", "a\u202eb", "a\u2028b", strings.Repeat("a", 256)} {
		if _, err := connClient(t, a).Sign(cert, loginData(name, cert)); err == nil || asked != 0 {
			t.Errorf("%q: %v, asked %d", name, err, asked)
		}
		if last.Refused == "" || last.Request.User == name {
			t.Errorf("%q: log %+v", name, last)
		}
	}
	for _, name := range []string{"alice", `CORP\john smith`, "josé"} {
		asked = 0
		if _, err := connClient(t, a).Sign(cert, loginData(name, cert)); err != nil || asked != 1 {
			t.Errorf("%q: %v, asked %d", name, err, asked)
		}
	}
	if d := (&AddedKeyInfo{Comment: "x\nclick Yes", Type: "ssh-ed25519"}).Describe(); strings.Contains(d, "\n") {
		t.Errorf("comment: %q", d)
	}
}
