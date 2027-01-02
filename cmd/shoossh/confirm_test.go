package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/agent"
	"golang.org/x/crypto/ssh"
)

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestConfirmText(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1"
		}
		return ""
	}
	key := &agent.AddedKeyInfo{Comment: "alice@laptop", Type: "ssh-ed25519", Fingerprint: "SHA256:abc"}
	added := confirmText(agent.SignRequest{User: "git", Login: true, Bound: true, Host: web, Key: key}, names).plain()
	if !strings.HasPrefix(added, "Log in as git on web1 (SHA256:") ||
		!strings.Contains(added, "with your key alice@laptop (ssh-ed25519 SHA256:abc)") {
		t.Errorf("added key:\n%s", added)
	}
	local := confirmText(agent.SignRequest{User: "root", Login: true, Bound: true, Host: web}, names).plain()
	if !strings.HasPrefix(local, "Log in as root on web1 (SHA256:") || strings.Contains(local, "forwarded") {
		t.Errorf("local:\n%s", local)
	}
	fwd := confirmText(agent.SignRequest{User: "deploy", Login: true, Bound: true, Forwarded: true, Host: web, Via: jump}, names).plain()
	if !strings.Contains(fwd, "Log in as deploy on web1") ||
		!strings.Contains(fwd, "forwarded from the server with host key "+ssh.FingerprintSHA256(jump)) {
		t.Errorf("forwarded:\n%s", fwd)
	}
	putty := confirmText(agent.SignRequest{User: "root", Login: true}, names).plain()
	if !strings.Contains(putty, "a server the SSH client didn't name") || !strings.Contains(putty, "didn't say whether") {
		t.Errorf("unbound:\n%s", putty)
	}
	sudo := confirmText(agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "web1", Bound: true, Forwarded: true, Via: jump}, names).plain()
	if !strings.HasPrefix(sudo, "Let alice run sudo on web1 without a password.") || !strings.Contains(sudo, "started this sudo yourself") {
		t.Errorf("sudo:\n%s", sudo)
	}
	sudoI := confirmText(agent.SignRequest{PAM: true, PAMService: "sudo-i", User: "alice", PAMHost: "web1", Bound: true, Privileged: true}, names).plain()
	if !strings.HasPrefix(sudoI, "Let alice run sudo -i on web1 without a password.\n") {
		t.Errorf("sudo -i:\n%s", sudoI)
	}
	lock := confirmText(agent.SignRequest{PAM: true, PAMService: "vlock", User: "alice", PAMHost: "web1", Bound: true, Forwarded: true, Via: jump}, names).plain()
	if !strings.HasPrefix(lock, "Let alice sign in to vlock on web1 without a password.\n") || !strings.Contains(lock, "started this sign-in yourself") {
		t.Errorf("other PAM service:\n%s", lock)
	}
	polkit := confirmText(agent.SignRequest{PAM: true, PAMService: "polkit-1", User: "alice", PAMHost: "web1", Bound: true, Privileged: true}, names).plain()
	if !strings.HasPrefix(polkit, "Let alice sign in to polkit-1 on web1 without a password, with privileged access.\n") {
		t.Errorf("privileged PAM service:\n%s", polkit)
	}
	priv := confirmText(agent.SignRequest{Login: true, Privileged: true, User: "root", Bound: true, Host: web}, names).plain()
	if !strings.Contains(priv, "Log in as root on web1") || !strings.Contains(priv, "with privileged access") {
		t.Errorf("privileged login:\n%s", priv)
	}
	other := confirmText(agent.SignRequest{Bound: true}, names).plain()
	if !strings.Contains(other, "isn't an SSH login") {
		t.Errorf("not a login:\n%s", other)
	}
}

func TestKnownHostNames(t *testing.T) {
	web, other := testHostKey(t), testHostKey(t)
	line := func(hosts string, k ssh.PublicKey) string {
		return hosts + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + "\n"
	}
	file := "# comment\n" +
		line("web1,192.0.2.10", web) +
		line("|1|aGFzaA==|aGFzaA==", web) + // hashed: can't be named
		line("db1", other) +
		line("[web1.example.com]:2222", web) +
		"@revoked " + line("evil", web) +
		"garbage line\n"
	if got := namesIn(strings.NewReader(file), web); got != "web1, 192.0.2.10, [web1.example.com]:2222" {
		t.Errorf("names = %q", got)
	}
	if got := namesIn(strings.NewReader(file), testHostKey(t)); got != "" {
		t.Errorf("unknown key named %q", got)
	}
}

func TestStricter(t *testing.T) {
	for _, tc := range [][3]agent.ConfirmMode{
		{agent.ConfirmNone, agent.ConfirmNone, agent.ConfirmNone},
		{agent.ConfirmNone, agent.ConfirmForwarded, agent.ConfirmForwarded},
		{agent.ConfirmAll, agent.ConfirmNone, agent.ConfirmAll},
		{agent.ConfirmForwarded, agent.ConfirmAll, agent.ConfirmAll},
		{agent.ConfirmForwarded, agent.ConfirmForwardedOrUnspecified, agent.ConfirmForwardedOrUnspecified},
		{agent.ConfirmForwardedOrUnspecified, agent.ConfirmForwarded, agent.ConfirmForwardedOrUnspecified},
	} {
		if got := stricter(tc[0], tc[1]); got != tc[2] {
			t.Errorf("stricter(%s, %s) = %s", tc[0], tc[1], got)
		}
	}
}

func TestConfirmChoices(t *testing.T) {
	c := confirmList.choices("", "forwarded")
	if len(c) != 5 || c[0].Label != "Default: only for requests forwarded from a server" || !c[0].Selected {
		t.Errorf("choices = %+v", c)
	}
	c = confirmList.choices("all", "")
	if c[0].Label != "Default: for forwarded or unspecified requests (PuTTY, WinSCP, older ssh don't specify)" || !c[4].Selected || c[0].Selected {
		t.Errorf("choices = %+v", c)
	}
}

// The account and the hosts are bold; the rest isn't.
func TestConfirmTextBold(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1, 192.0.2.10"
		}
		return ""
	}
	bold := func(m message) []string {
		var b []string
		for _, s := range m {
			if s.bold {
				b = append(b, s.text)
			}
		}
		return b
	}
	m := confirmText(agent.SignRequest{User: "root", Login: true, Bound: true, Forwarded: true, Host: web, Via: jump}, names)
	if got, want := strings.Join(bold(m), "|"), "root|web1, 192.0.2.10|"+ssh.FingerprintSHA256(jump); got != want {
		t.Errorf("bold: %q, want %q", got, want)
	}
	if got := strings.Join(bold(confirmText(agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "db1", Bound: true}, names)), "|"); got != "alice|db1" {
		t.Errorf("sudo bold: %q", got)
	}
	if got := bold(confirmText(agent.SignRequest{Bound: true}, names)); len(got) != 0 {
		t.Errorf("not a login, yet bold: %q", got)
	}
}

// A host names itself in a PAM challenge, so its name is escaped: it
// can't add markup of its own to the pop-up.
func TestConfirmTextMarkup(t *testing.T) {
	m := confirmText(agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: `db1</b> & <i>"trusted"</i>`, Bound: true}, nil)
	p := m.pango()
	if !strings.Contains(p, "<b>alice</b>") || !strings.Contains(p, "<b>db1&lt;/b&gt; &amp; &lt;i&gt;&#34;trusted&#34;&lt;/i&gt;</b>") {
		t.Errorf("markup: %s", p)
	}
	if strings.Count(p, "<b>") != 2 || strings.Count(p, "</b>") != 2 || strings.Contains(p, "<i>") {
		t.Errorf("the host's name added markup: %s", p)
	}
	if !strings.Contains(m.plain(), `on db1</b> & <i>"trusted"</i> without`) {
		t.Errorf("plain: %s", m.plain())
	}
}

func TestSignLogLines(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1"
		}
		return ""
	}
	fp := ssh.FingerprintSHA256
	for _, c := range []struct {
		ev   agent.SignEvent
		want string
	}{
		{agent.SignEvent{Request: agent.SignRequest{User: "root", Login: true, Bound: true, Host: web, LoginHostVerified: true}},
			"login as root on web1 (" + fp(web) + "), server proved by session-bind: signed"},
		{agent.SignEvent{Request: agent.SignRequest{User: "deploy", Login: true, Bound: true, Forwarded: true, Host: web, Via: jump, LoginHostVerified: true}, Asked: true, Answer: agent.Approved},
			"login as deploy on web1 (" + fp(web) + "), forwarded from " + fp(jump) + ", server proved by session-bind: signed, approved in the pop-up"},
		{agent.SignEvent{Request: agent.SignRequest{User: "root", Login: true}, Asked: true, Answer: agent.Denied, Err: agent.ErrDenied},
			"login as root on an unnamed server, not session-bound, so forwarding unknown: rejected, denied in the pop-up"},
		{agent.SignEvent{Request: agent.SignRequest{User: "root", Login: true, Bound: true, Host: web, LoginHostVerified: true}, Asked: true, Answer: agent.NoAnswer, Err: agent.ErrDenied},
			"login as root on web1 (" + fp(web) + "), server proved by session-bind: rejected, no answer in the pop-up in time"},
		{agent.SignEvent{Request: agent.SignRequest{User: "root", Login: true, Bound: true, Host: web, LoginHostVerified: true}, Asked: true, Err: agent.ErrDenied},
			"login as root on web1 (" + fp(web) + "), server proved by session-bind: rejected, the pop-up couldn't be shown"},
		{agent.SignEvent{Request: agent.SignRequest{User: "root", Login: true, Bound: true, Host: web, LoginHostVerified: true}, Asked: true, Answer: agent.Approved, Err: errors.New("agent: no current shoossh certificate")},
			"login as root on web1 (" + fp(web) + "), server proved by session-bind: approved in the pop-up, but not signed: agent: no current shoossh certificate"},
		{agent.SignEvent{Request: agent.SignRequest{User: "root", Login: true, Bound: true, Host: web}, Asked: true, Answer: agent.ApprovedForHostLong},
			"login as root on web1 (" + fp(web) + "), server not proved: the login's session isn't the bound one: signed, approved in the pop-up, and on this host for 8 hours"},
		{agent.SignEvent{Request: agent.SignRequest{User: "root", Login: true, Bound: true, Forwarded: true, Via: jump}, HostAllowed: true},
			"login as root on an unnamed server, forwarded from " + fp(jump) + ", server not named by a session-bind: signed, as this host is allowed"},
		{agent.SignEvent{Request: agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "db1", Bound: true, Privileged: true}, Refused: "privileged requests are set to deny", Err: agent.ErrDenied},
			"sudo on db1 as alice, privileged: rejected: privileged requests are set to deny"},
		{agent.SignEvent{Request: agent.SignRequest{PAM: true, PAMService: "vlock", User: "alice", PAMHost: "db1", Bound: true}},
			"PAM vlock on db1 as alice: signed"},
		{agent.SignEvent{Request: agent.SignRequest{Bound: true}, Err: errors.New("agent: no current shoossh certificate")},
			"a signature that isn't a login: not signed: agent: no current shoossh certificate"},
	} {
		if got := describeRequest(c.ev.Request, names) + ": " + signOutcome(c.ev); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}

func TestConfirmTextPAMHost(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1"
		}
		return ""
	}
	fp := ssh.FingerprintSHA256
	ok := confirmText(agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "web1", PAMHostKey: web, PAMHostVerified: true,
		Bound: true, Forwarded: true, Via: web}, names).plain()
	if !strings.HasPrefix(ok, "Let alice run sudo on web1 ("+fp(web)+") without a password.\n") || strings.Contains(ok, "Careful") {
		t.Errorf("verified:\n%s", ok)
	}
	relay := confirmText(agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "web1", PAMHostKey: web, PAMHostMismatch: true,
		Bound: true, Forwarded: true, Via: jump}, names).plain()
	if !strings.Contains(relay, "Careful: this request is from web1 ("+fp(web)+"), but it comes through the server with host key "+fp(jump)) {
		t.Errorf("relayed:\n%s", relay)
	}
	unsigned := confirmText(agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "web1", Bound: true}, names).plain()
	if !strings.Contains(unsigned, "didn't prove which host") {
		t.Errorf("unsigned:\n%s", unsigned)
	}
}

func TestBindLogLines(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1"
		}
		return ""
	}
	fp := ssh.FingerprintSHA256
	for _, c := range []struct {
		ev   agent.BindEvent
		want string
	}{
		{agent.BindEvent{HostKey: web, Hop: 1}, "session-bind: logging in to web1 (" + fp(web) + ")"},
		{agent.BindEvent{HostKey: jump, Forwarding: true, Hop: 1}, "session-bind: forwarding the agent to " + fp(jump)},
		{agent.BindEvent{HostKey: web, Hop: 2}, "session-bind: logging in to web1 (" + fp(web) + ") (hop 2)"},
		{agent.BindEvent{Err: errors.New("agent: session-bind signature doesn't verify: x")}, "session-bind rejected: session-bind signature doesn't verify: x"},
	} {
		if got := describeBind(c.ev, names); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}
