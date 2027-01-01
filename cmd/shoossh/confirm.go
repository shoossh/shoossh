package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"html"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/settings"
	"golang.org/x/crypto/ssh"
)

// confirmTimeout is how long a pop-up waits for an answer before it counts
// as a refusal.
const confirmTimeout = 30 * time.Second

const confirmTitle = "shoossh: allow this?"

// confirmRecheck is how often the agent re-reads the confirm_logins
// setting, so a change in Settings or in policy applies without a restart.
var confirmRecheck = 5 * time.Second

// keepConfirmMode sets the agent's confirm mode to the stricter of floor
// (--confirm) and the confirm_logins setting, and its privileged mode to
// the privileged_requests setting, with priv as the switch, and whether it
// heeds the screen lock to the locked_requests setting. It does so
// before returning, so they apply from the first request; then keeps them
// up to date until ctx is done.
//
// While someone else could change a settings file, it keeps the agent from
// answering at all (SetHold), and calls held when that starts or ends.
func keepConfirmMode(ctx context.Context, g *globalFlags, a *agent.Agent, floor agent.ConfirmMode, priv *privilege, logger *log.Logger, held func()) {
	ask := confirmer(logger)
	var current agent.ConfirmMode
	var currentPriv agent.PrivilegedMode
	screen := screenLock(screenLocked, logger)
	currentLocked := ""
	hold := ""
	on := func() bool { return !priv.active(time.Now()).IsZero() }
	apply := func() {
		r, _ := settings.Load(g.dir) // invalid values are dropped, with warnings logged elsewhere
		if r.Unsafe != nil {
			if why := r.Unsafe.Error(); why != hold {
				a.SetHold(why)
				hold = why
				logger.Printf("not signing in or answering requests for keys: %s", why)
				held()
			}
			return
		}
		if hold != "" {
			defer func() { // once the settings below apply
				a.SetHold("")
				hold = ""
				logger.Printf("the settings files are safe again: answering requests for keys")
				held()
			}()
		}
		pm, _ := agent.ParsePrivilegedMode(r.PrivilegedRequests)
		if pm != currentPriv {
			a.SetPrivileged(pm, on)
			if currentPriv != "" || pm != agent.DefaultPrivilegedMode {
				logger.Printf("privileged requests: %s", describePrivileged(pm))
			}
			currentPriv = pm
		}
		lr := r.LockedRequests
		if lr == "" {
			lr = settings.LockedDefault
		}
		if lr != currentLocked {
			if lr == settings.LockedAllow {
				a.SetScreenLock(nil)
				logger.Printf("while this computer is locked: carrying on as usual")
			} else {
				a.SetScreenLock(screen)
				logger.Printf("while this computer is locked: refusing logins and hiding keys")
			}
			currentLocked = lr
		}
		set, _ := agent.ParseConfirmMode(r.ConfirmLogins)
		if r.ConfirmLogins == "" {
			set = agent.DefaultConfirmMode
		}
		mode := stricter(floor, set)
		if mode != current {
			a.SetConfirm(mode, ask)
			if current != "" || mode != agent.ConfirmNone {
				logger.Printf("asking before signing: %s", describeConfirm(mode))
			}
			current = mode
		}
	}
	apply()
	t := time.NewTicker(confirmRecheck)
	go func() {
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				apply()
			}
		}
	}()
}

func stricter(a, b agent.ConfirmMode) agent.ConfirmMode {
	rank := map[agent.ConfirmMode]int{agent.ConfirmNone: 0, agent.ConfirmForwarded: 1, agent.ConfirmForwardedOrUnspecified: 2, agent.ConfirmAll: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func describePrivileged(m agent.PrivilegedMode) string {
	switch m {
	case agent.PrivilegedAsk:
		return "always asked about"
	case agent.PrivilegedDeny:
		return "refused"
	}
	return "asked about unless privileged access is switched on"
}

func describeConfirm(m agent.ConfirmMode) string {
	switch m {
	case agent.ConfirmAll:
		return "every login"
	case agent.ConfirmForwardedOrUnspecified:
		return "forwarded or unspecified requests"
	case agent.ConfirmForwarded:
		return "forwarded requests"
	}
	return "never"
}

// confirmer asks the user, with a pop-up, whether the agent may sign. The
// sign log records the answer; this logs only a pop-up that couldn't open.
func confirmer(logger *log.Logger) agent.ConfirmFunc {
	return func(r agent.SignRequest) agent.Answer {
		answer, err := askUser(confirmTitle, confirmText(r, knownHostNames), confirmTimeout, askChoicesFor(r))
		if err != nil {
			logger.Printf("couldn't ask about %s: %v", describeRequest(r, knownHostNames), err)
			return agent.NotShown
		}
		return answer
	}
}

// askChoices are the answers a pop-up offers beyond Yes and No.
type askChoices struct {
	forHost, always bool
}

func askChoicesFor(r agent.SignRequest) askChoices {
	return askChoices{forHost: r.CanAllowForHost, always: r.CanAlwaysForHost}
}

// Button labels for allowing on the host: for a while, short or long, or
// always.
func forHostLabel() string     { return "Yes, for " + durationText(agent.HostAllowance) }
func forHostLongLabel() string { return "Yes, for " + durationText(agent.HostAllowanceLong) }

const alwaysLabel = "Always on this host"

// signLogger logs every request to sign: what it was for, and whether the
// agent signed, which is the answer to the server's challenge.
func signLogger(logger *log.Logger) func(agent.SignEvent) {
	return func(ev agent.SignEvent) {
		logger.Printf("%s: %s", describeRequest(ev.Request, knownHostNames), signOutcome(ev))
	}
}

// bindLogger logs every session-bind: OpenSSH 8.9 and later tell the agent
// which server each connection is for, proved by the server's signature,
// and whether it is forwarding the agent there. Clients that don't, such
// as PuTTY, show up in the sign log as "not session-bound".
func bindLogger(logger *log.Logger) func(agent.BindEvent) {
	return func(ev agent.BindEvent) {
		logger.Printf("%s", describeBind(ev, knownHostNames))
	}
}

func describeBind(ev agent.BindEvent, names func(ssh.PublicKey) string) string {
	if ev.Err != nil {
		return "session-bind refused: " + strings.TrimPrefix(ev.Err.Error(), "agent: ")
	}
	what := "logging in to "
	if ev.Forwarding {
		what = "forwarding the agent to "
	}
	s := "session-bind: " + what + hostName(ev.HostKey, names)
	if ev.Hop > 1 {
		s += fmt.Sprintf(" (hop %d)", ev.Hop)
	}
	return s
}

// hostName names a host key: its known_hosts names and fingerprint.
func hostName(k ssh.PublicKey, names func(ssh.PublicKey) string) string {
	if k == nil {
		return "an unnamed server"
	}
	fp := ssh.FingerprintSHA256(k)
	if n := names(k); n != "" {
		return n + " (" + fp + ")"
	}
	return fp
}

// durationText says how long an allowance lasts, such as "8 hours".
func durationText(d time.Duration) string {
	m := int(d.Minutes())
	switch {
	case m == 60:
		return "1 hour"
	case m%60 == 0:
		return fmt.Sprintf("%d hours", m/60)
	}
	return fmt.Sprintf("%d minutes", m)
}

// pamWhat names the PAM services people know by their command, for the
// pop-up and the sign log: "" for any other.
func pamWhat(service string) string {
	switch service {
	case "sudo":
		return "sudo"
	case "sudo-i":
		return "sudo -i"
	}
	return ""
}

// describeRequest says what a request to sign is for, in one line.
func describeRequest(r agent.SignRequest, names func(ssh.PublicKey) string) string {
	host := func(k ssh.PublicKey) string {
		if k == nil {
			return "an unnamed server"
		}
		fp := ssh.FingerprintSHA256(k)
		if n := names(k); n != "" {
			return n + " (" + fp + ")"
		}
		return fp
	}
	var b strings.Builder
	switch {
	case r.PAM:
		if what := pamWhat(r.PAMService); what != "" {
			fmt.Fprintf(&b, "%s on %s as %s", what, r.PAMHost, r.User)
		} else {
			fmt.Fprintf(&b, "PAM %s on %s as %s", r.PAMService, r.PAMHost, r.User)
		}
	case r.Login:
		fmt.Fprintf(&b, "login as %s on %s", r.User, host(r.Host))
	default:
		b.WriteString("a signature that isn't a login")
	}
	if r.Key != nil {
		b.WriteString(" with the added key " + r.Key.Describe())
	} else if r.Privileged {
		b.WriteString(", privileged")
	}
	switch {
	case r.Forwarded:
		b.WriteString(", forwarded from " + host(r.Via))
	case !r.Bound:
		b.WriteString(", not session-bound, so forwarding unknown")
	}
	if r.Login && r.Bound && r.Key == nil {
		switch {
		case r.LoginHostVerified:
			b.WriteString(", server proved by session-bind")
		case r.Host == nil:
			b.WriteString(", server not named by a session-bind")
		default:
			b.WriteString(", server not proved: the login's session isn't the bound one")
		}
	}
	return b.String()
}

// signOutcome says what the agent did with a request.
func signOutcome(ev agent.SignEvent) string {
	switch {
	case ev.Err == nil && ev.Asked:
		switch ev.Answer {
		case agent.ApprovedForHost:
			return "signed, approved in the pop-up, and on this host for " + durationText(agent.HostAllowance)
		case agent.ApprovedForHostLong:
			return "signed, approved in the pop-up, and on this host for " + durationText(agent.HostAllowanceLong)
		case agent.ApprovedAlwaysForHost:
			return "signed, approved in the pop-up, and always on this host"
		}
		return "signed, approved in the pop-up"
	case ev.Err == nil && ev.HostAllowed:
		return "signed, as this host is allowed"
	case ev.Err == nil:
		return "signed"
	case ev.Asked && ev.Answer.Yes():
		return "approved in the pop-up, but not signed: " + ev.Err.Error()
	case ev.Asked && ev.Answer == agent.Denied:
		return "refused, denied in the pop-up"
	case ev.Asked && ev.Answer == agent.NoAnswer:
		return "refused, no answer in the pop-up in time"
	case ev.Asked:
		return "refused, the pop-up couldn't be shown"
	case ev.Refused != "":
		return "refused: " + ev.Refused
	}
	return "not signed: " + ev.Err.Error()
}

// span is part of a pop-up's text; bold for names, such as the account and
// the host. message is the whole text, as spans.
type span struct {
	text string
	bold bool
}

type message []span

func (m *message) add(s string)            { *m = append(*m, span{s, false}) }
func (m *message) name(s string)           { *m = append(*m, span{s, true}) }
func (m *message) addf(f string, a ...any) { m.add(fmt.Sprintf(f, a...)) }

// plain is the text without formatting, for ssh-askpass.
func (m message) plain() string {
	var b strings.Builder
	for _, s := range m {
		b.WriteString(s.text)
	}
	return b.String()
}

// pango is the text in Pango markup, for zenity. Every piece is escaped:
// names can come from the server.
func (m message) pango() string {
	var b strings.Builder
	for _, s := range m {
		t := html.EscapeString(s.text)
		if s.bold {
			t = "<b>" + t + "</b>"
		}
		b.WriteString(t)
	}
	return b.String()
}

// confirmText is the pop-up's message, with the account and the hosts in
// bold. names finds what known_hosts calls a host key, or "".
func confirmText(r agent.SignRequest, names func(ssh.PublicKey) string) message {
	var m message
	server := func(k ssh.PublicKey) {
		if k == nil {
			m.add("a server the SSH client didn't name")
			return
		}
		fp := ssh.FingerprintSHA256(k)
		if n := names(k); n != "" {
			m.name(n)
			m.add(" (" + fp + ")")
			return
		}
		m.add("the server with host key ")
		m.name(fp)
	}
	switch {
	case r.Key != nil && r.Login:
		// A key added with ssh-add, not the shoossh certificate.
		m.add("Log in as ")
		m.name(r.User)
		m.add(" on ")
		server(r.Host)
		m.addf(", with your key %s.\n\n", r.Key.Describe())
	case r.Key != nil:
		m.addf("A program asked shoossh to sign something that isn't an SSH login, with your key %s.\n\n", r.Key.Describe())
	case r.PAM:
		// The host names itself and the service; with a forwarded agent,
		// Via says which server really asked.
		m.add("Let ")
		m.name(r.User)
		what := pamWhat(r.PAMService)
		if what != "" {
			m.add(" run " + what + " on ")
		} else {
			m.add(" sign in to ")
			m.name(r.PAMService)
			m.add(" on ")
		}
		m.name(r.PAMHost)
		if r.PAMHostKey != nil {
			m.add(" (" + ssh.FingerprintSHA256(r.PAMHostKey) + ")")
		}
		m.add(" without a password")
		if r.Privileged && what == "" {
			m.add(", with privileged access")
		}
		m.add(".\n\n")
		switch {
		case r.PAMHostMismatch:
			// The host signed it, but it comes through another server.
			m.add("Careful: this request is from ")
			server(r.PAMHostKey)
			m.add(", but it comes through ")
			server(r.Via)
			m.add(". Unless you started it there yourself, through that server, someone may be passing it on: say No.\n\n")
		case r.PAMHostKey == nil:
			m.add("The host didn't prove which host it is: the name is its own claim.\n\n")
		}
	case r.Login:
		m.add("Log in as ")
		m.name(r.User)
		m.add(" on ")
		server(r.Host)
		if r.Privileged {
			m.add(", with privileged access: the server requires it for this account.\n\n")
		} else {
			m.add(".\n\n")
		}
	default:
		m.add("A program asked shoossh to sign something that isn't an SSH login.\n\n")
	}
	switch {
	case r.Forwarded:
		what := "login"
		if r.PAM {
			what = pamWhat(r.PAMService)
			if what == "" {
				what = "sign-in"
			}
		}
		m.add("This request is forwarded from ")
		server(r.Via)
		m.addf(", where you're logged in with agent forwarding. Allow it only if you started this %s yourself.\n\n", what)
	case !r.Bound:
		m.add("The SSH client didn't say whether this request is forwarded from another server.\n\n")
	}
	if r.CanAllowForHost {
		// Session binding proved the host: say what the timed buttons do.
		what := "logins to this server"
		switch {
		case r.PAM:
			what = "such requests from this host"
		case r.Forwarded:
			what = "logins to this server, forwarded the same way,"
		}
		m.addf("\"Yes, for …\" also allows %s without asking, for that long", what)
		if !r.Privileged {
			m.add(", unless they need privileged access")
		}
		m.add(".\n\n")
	}
	m.add("Allow it?")
	return m
}

// knownHostNames returns the names known_hosts gives a host key, such as
// "web1, 192.0.2.10", or "". Hashed entries (HashKnownHosts) can't be named.
func knownHostNames(key ssh.PublicKey) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	f, err := os.Open(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil {
		return ""
	}
	defer f.Close()
	return namesIn(io.LimitReader(f, 4<<20), key)
}

func namesIn(r io.Reader, key ssh.PublicKey) string {
	want := key.Marshal()
	var names []string
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 64<<10)
	for sc.Scan() {
		marker, hosts, k, _, _, err := ssh.ParseKnownHosts(sc.Bytes())
		if err != nil || marker != "" || !bytes.Equal(k.Marshal(), want) {
			continue
		}
		for _, h := range hosts {
			if !strings.HasPrefix(h, "|") && !strings.HasPrefix(h, "@") && len(names) < 4 {
				names = append(names, h)
			}
		}
	}
	return strings.Join(names, ", ")
}
