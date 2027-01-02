package main

import (
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"golang.org/x/crypto/ssh"
)

// viewText writes a view as lines, names in *stars*.
func viewText(v askView) string {
	var b strings.Builder
	b.WriteString(v.heading + "\n")
	for _, r := range v.rows {
		b.WriteString(r.label + ": ")
		for _, s := range r.value {
			if s.bold {
				b.WriteString("*" + s.text + "*")
			} else {
				b.WriteString(s.text)
			}
		}
		if r.detail != "" {
			b.WriteString(" | " + r.detail)
		}
		b.WriteString("\n")
	}
	for _, w := range v.warnings {
		b.WriteString("! " + w + "\n")
	}
	for _, n := range v.notes {
		b.WriteString("- " + n + "\n")
	}
	for _, c := range v.choices {
		b.WriteString("[" + c.label + "]")
	}
	if v.choiceNote != "" {
		b.WriteString(" " + v.choiceNote)
	}
	return b.String()
}

func TestViewRequest(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1"
		}
		return ""
	}
	webFP, jumpFP := ssh.FingerprintSHA256(web), ssh.FingerprintSHA256(jump)
	key := &agent.AddedKeyInfo{Comment: "alice@laptop", Type: "ssh-ed25519", Fingerprint: "SHA256:abc"}
	for _, c := range []struct {
		name string
		r    agent.SignRequest
		want string
	}{
		{"login", agent.SignRequest{User: "root", Login: true, Bound: true, Host: web, CanAllowForHost: true},
			"Allow this SSH login?\nAccount: *root*\nServer: *web1* | " + webFP + "\n[for 1 hour][for 8 hours] Privileged access still asks."},
		{"privileged, forwarded", agent.SignRequest{User: "root", Login: true, Bound: true, Privileged: true, Forwarded: true, Host: web, Via: jump, CanAllowForHost: true},
			"Allow this SSH login?\nAccount: *root* (privileged access)\nServer: *web1* | " + webFP + "\nFrom: forwarded by *" + jumpFP +
				"*\n! Allow it only if you started this login yourself.\n[for 1 hour][for 8 hours] Covers logins forwarded the same way."},
		{"PuTTY", agent.SignRequest{User: "root", Login: true},
			"Allow this SSH login?\nAccount: *root*\nServer: not named by the SSH client\n- The SSH client didn't say whether this request is forwarded from another server.\n"},
		{"added key", agent.SignRequest{User: "git", Login: true, Bound: true, Host: web, Key: key},
			"Allow this SSH login?\nAccount: *git*\nServer: *web1* | " + webFP + "\nKey: " + key.Describe() + "\n"},
		{"sudo", agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "web1", PAMHostKey: web, PAMHostVerified: true,
			Bound: true, Forwarded: true, Via: web, Privileged: true, CanAllowForHost: true},
			"Allow sudo without a password?\nAccount: *alice*\nServer: *web1* | " + webFP +
				"\nFrom: forwarded by *web1*\n! Allow it only if you started this sudo yourself.\n[for 1 hour][for 8 hours]"},
		{"other service", agent.SignRequest{PAM: true, PAMService: "vlock", User: "alice", PAMHost: "web1", PAMHostKey: web, Bound: true, CanAllowForHost: true, CanAlwaysForHost: true},
			"Allow this sign-in without a password?\nAccount: *alice*\nService: *vlock*\nServer: *web1* | " + webFP +
				"\n[for 1 hour][for 8 hours][from now on] Privileged access still asks."},
		{"relay", agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "web1", PAMHostKey: web, PAMHostMismatch: true, Bound: true, Forwarded: true, Via: jump},
			"Allow sudo without a password?\nAccount: *alice*\nServer: *web1* | " + webFP + "\nFrom: forwarded by *" + jumpFP +
				"*\n! This request is from web1, but it comes through the server with host key " + jumpFP +
				". Unless you started it there yourself, through that server, someone may be passing it on: choose No.\n"},
		{"unproved host", agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "web1", Bound: true},
			"Allow sudo without a password?\nAccount: *alice*\nServer: *web1*\n! The host didn't prove which host it is: the name is its own claim.\n"},
		{"not a login", agent.SignRequest{Bound: true, Key: key},
			"Allow this signature?\nKey: " + key.Describe() + "\n! A program asked shoossh to sign something that isn't an SSH login.\n"},
	} {
		if got := viewText(viewRequest(c.r, names)); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// Yes allows the one request, unless the box is ticked.
func TestViewAnswer(t *testing.T) {
	v := viewRequest(agent.SignRequest{PAM: true, PAMService: "vlock", PAMHost: "h", Bound: true, CanAllowForHost: true, CanAlwaysForHost: true}, nil)
	for i, want := range []agent.Answer{agent.ApprovedForHost, agent.ApprovedForHostLong, agent.ApprovedAlwaysForHost, agent.Approved} {
		if got := v.answerYes(true, i); got != want {
			t.Errorf("choice %d = %v, want %v", i, got, want)
		}
		if got := v.answerYes(false, i); got != agent.Approved {
			t.Errorf("not ticked, choice %d = %v", i, got)
		}
	}
	if got := v.answerYes(true, -1); got != agent.Approved {
		t.Errorf("nothing selected = %v", got)
	}
	if got := countdownText(29*time.Second + time.Millisecond); got != "Rejects in 30 s" {
		t.Error(got)
	}
	if got := countdownText(-time.Second); got != "Rejects in 0 s" {
		t.Error(got)
	}
}

// Everything stays within the window, however long a name is, and nothing
// is left out or drawn over something else.
func TestLayoutView(t *testing.T) {
	long := strings.Repeat("W", 255)
	v := viewRequest(agent.SignRequest{PAM: true, PAMService: "sudo", User: long, PAMHost: long, Bound: true, Forwarded: true}, nil)
	const width, line = 400, 15
	measure := func(s string, f askFont) int32 { return int32(len(s)) * (7 + int32(f)) }
	texts, warnings, h := layoutView(v, askMetrics{width: width, icon: 32, warnIcon: 16, iconGap: 12, label: 66, gap: 5, space: 14,
		line: line, headLine: 20, measure: measure})
	total := 0
	type rect struct{ x1, x2, y1, y2 int32 }
	var seen []rect
	for _, p := range texts {
		r := rect{p.x, p.x + measure(p.text, p.font), p.y, p.y + line}
		if r.x1 < 44 || r.x2 > width || r.y2 > h {
			t.Errorf("%.20q is outside: %+v, height %d", p.text, r, h)
		}
		for _, o := range seen {
			if r.x1 < o.x2 && o.x1 < r.x2 && r.y1 < o.y2 && o.y1 < r.y2 {
				t.Errorf("%.20q overlaps another: %+v %+v", p.text, r, o)
			}
		}
		seen = append(seen, r)
		total += strings.Count(p.text, "W")
	}
	if total != 2*len(long) {
		t.Errorf("%d of %d characters of the names shown", total, 2*len(long))
	}
	if len(warnings) != len(v.warnings) || len(warnings) != 2 {
		t.Errorf("warning signs: %v", warnings)
	}
}
