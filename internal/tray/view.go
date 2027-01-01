// Package tray decides what the shoossh tray icon shows, and draws its icons.
// It has no GUI code, so it can be tested anywhere; cmd/shoossh puts it on
// screen.
package tray

import (
	"fmt"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
)

// Kind is the icon's state.
type Kind int

const (
	// KindOK: a current certificate.
	KindOK Kind = iota
	// KindBusy: starting, or renewal failing while the certificate is
	// still valid.
	KindBusy
	// KindAttention: no usable certificate; the user may need to act.
	KindAttention
	// KindStopped: no agent is running.
	KindStopped
)

var kindNames = [...]string{"ok", "busy", "attention", "stopped"}

func (k Kind) String() string { return kindNames[k] }

// View is what the tray shows.
type View struct {
	Kind     Kind
	Headline string // first menu line
	Detail   string // second menu line
	// HeadlineDot and DetailDot colour the marks beside those lines: green
	// for signed in and for a valid certificate.
	HeadlineDot, DetailDot Dot
	// Privileged is a third status line while privileged access is on,
	// such as "Privileged access on until 11:40"; empty otherwise. Its dot
	// is DotBad, a reminder that logins can reach privileged accounts.
	Privileged string
	Tooltip    string // shown on hover
	// HeadlineBold draws the headline in bold, where the menu can (only
	// on Windows): for something the user must do now.
	HeadlineBold bool
	// SignInNeeded means the Sign in item should be offered prominently.
	SignInNeeded bool
	// SignedIn means there's a sign-in to sign out of.
	SignedIn bool
	// SignedOut means the user signed out, so the tray mustn't sign in by
	// itself, and the next sign-in should ask which account to use.
	SignedOut bool
}

// maxTooltip is Windows' limit on a notification-area tooltip, less one for
// the terminating NUL.
const maxTooltip = 127

// Describe turns the agent's status into what the tray shows. running says
// whether an agent is answering; st may be nil before the first status.
func Describe(st *agent.Status, running bool, now time.Time) View {
	clock := Clock
	var v View
	switch {
	case !running:
		v = View{Kind: KindStopped, Headline: "The shoossh agent isn't running", HeadlineDot: DotOff,
			Detail: "SSH logins with shoossh won't work"}
	case st == nil || st.State == agent.StateStarting:
		v = View{Kind: KindBusy, Headline: "Starting", HeadlineDot: DotBusy, Detail: "Getting a certificate"}
	case st.State == agent.StateSignedOut:
		v = View{Kind: KindStopped, Headline: "Signed out", HeadlineDot: DotOff,
			Detail: "Choose Sign in to sign in again", SignInNeeded: true, SignedOut: true}
	case st.State == agent.StateSignInRequired:
		v = View{Kind: KindAttention, Headline: "Sign-in required", HeadlineDot: DotBad,
			Detail: "Choose Sign in to carry on", SignInNeeded: true}
	case st.State == agent.StateOK && st.CertExpires.After(now):
		v = View{Kind: KindOK, Headline: signedIn(st), HeadlineDot: DotGood, DetailDot: DotGood, SignedIn: true,
			Detail: fmt.Sprintf("Certificate valid until %s, renews at %s", clock(st.CertExpires), clock(st.NextAttempt))}
	case st.State == agent.StateRetrying && st.CertExpires.After(now):
		v = View{Kind: KindBusy, Headline: signedIn(st), HeadlineDot: DotGood, DetailDot: DotBusy, SignedIn: true,
			Detail: fmt.Sprintf("Renewal failed, retrying at %s; certificate valid until %s", clock(st.NextAttempt), clock(st.CertExpires))}
	case st.State == agent.StateRetrying:
		v = View{Kind: KindAttention, Headline: "No certificate", HeadlineDot: DotBad,
			Detail: fmt.Sprintf("Renewal failed, retrying at %s", clock(st.NextAttempt))}
	default: // ok but expired: the renewer hasn't run since, e.g. after sleep
		v = View{Kind: KindBusy, Headline: "Certificate expired", HeadlineDot: DotBusy, Detail: "Renewing"}
	}
	if running && st != nil && v.SignedIn && st.PrivilegedUntil.After(now) {
		v.Privileged = "Privileged access on until " + clock(st.PrivilegedUntil) +
			" (" + Remaining(st.PrivilegedUntil.Sub(now)) + " remaining)"
	}
	v.setTooltip()
	return v
}

// SigningIn is v while a sign-in the tray started waits for the user in
// their browser, until the tray gives up at until. The icon asks for
// attention and the headline, in bold, and tooltip say where to go,
// whatever the agent's own state: they would otherwise say "Choose Sign
// in", which has already been chosen. Privileged access, if on, is still
// shown.
func (v View) SigningIn(until time.Time) View {
	v.Kind = KindAttention
	v.Headline, v.HeadlineDot, v.HeadlineBold = "Finish signing in in your browser", DotBad, true
	v.Detail, v.DetailDot = "Waiting for you there until "+Clock(until), DotOff
	v.setTooltip()
	return v
}

// SigningInSilently is v while shoossh signs in without the browser, which
// takes a few seconds and nothing of the user.
func (v View) SigningInSilently() View {
	v.Kind = KindBusy
	v.Headline, v.HeadlineDot = "Signing in", DotBusy
	v.Detail, v.DetailDot = "Using your Windows sign-in", DotOff
	v.setTooltip()
	return v
}

func (v *View) setTooltip() {
	tip := "shoossh: " + v.Headline + "\n" + v.Detail
	if v.Privileged != "" {
		// First, so the tooltip's limit never cuts it off.
		tip = "shoossh: " + v.Privileged + "\n" + v.Headline + "\n" + v.Detail
	}
	v.Tooltip = truncate(tip, maxTooltip)
}

// Clock writes a time of day as the tray and shoossh's messages show it,
// in local time with am or pm, such as "3:40 pm".
func Clock(t time.Time) string { return t.Local().Format("3:04 pm") }

// Remaining writes a time left as hours and minutes, such as "1:23",
// rounded up, so it never shows 0:00 while time is left.
func Remaining(d time.Duration) string {
	m := int((d + time.Minute - 1) / time.Minute)
	if m < 0 {
		m = 0
	}
	return fmt.Sprintf("%d:%02d", m/60, m%60)
}

func signedIn(st *agent.Status) string {
	if st.Identity == "" {
		return "Signed in"
	}
	return "Signed in as " + st.Identity
}

// truncate shortens s to at most n bytes, on a rune boundary, with an
// ellipsis.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const ellipsis = "…"
	cut := n - len(ellipsis)
	for cut > 0 && (s[cut]&0xC0) == 0x80 { // don't split a UTF-8 sequence
		cut--
	}
	return s[:cut] + ellipsis
}
