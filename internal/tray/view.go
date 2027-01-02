// Package tray decides what the shoossh tray icon shows, and draws its icons.
// It has no GUI code, so it can be tested anywhere; cmd/shoossh puts it on
// screen.
package tray

import (
	"fmt"
	"time"
	"unicode/utf16"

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
	// KindLocked: the user locked the agent.
	KindLocked
)

var kindNames = [...]string{"ok", "busy", "attention", "stopped", "locked"}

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
	// brief is the tooltip's wording of Headline and Detail, where they're
	// long, account who is signed in, and privileged the tooltip's wording
	// of Privileged.
	brief, account, privileged string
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

// maxTooltip is the longest tooltip, in UTF-16 units. Windows documents 127,
// but has been seen to cut shorter ones: 63 is the limit of its first
// version.
const maxTooltip = 63

// Describe turns the agent's status into what the tray shows. running says
// whether an agent is answering; st may be nil before the first status.
func Describe(st *agent.Status, running bool, now time.Time) View {
	clock := Clock
	var v View
	switch {
	case !running:
		v = View{Kind: KindStopped, Headline: "The shoossh agent isn't running", HeadlineDot: DotOff,
			Detail: "SSH logins with shoossh won't work", brief: "The shoossh agent isn't running"}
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
			Detail: fmt.Sprintf("Certificate valid until %s, renews at %s", clock(st.CertExpires), clock(st.NextAttempt)),
			brief:  "Valid until " + clock(st.CertExpires), account: st.Identity}
	case st.State == agent.StateRetrying && st.CertExpires.After(now):
		v = View{Kind: KindBusy, Headline: signedIn(st), HeadlineDot: DotGood, DetailDot: DotBusy, SignedIn: true,
			Detail:  fmt.Sprintf("Renewal failed, retrying at %s; certificate valid until %s", clock(st.NextAttempt), clock(st.CertExpires)),
			brief:   "Renewal failed, valid until " + clock(st.CertExpires),
			account: st.Identity}
	case st.State == agent.StateRetrying:
		v = View{Kind: KindAttention, Headline: "No certificate", HeadlineDot: DotBad,
			Detail: fmt.Sprintf("Renewal failed, retrying at %s", clock(st.NextAttempt))}
	default: // ok but expired: the renewer hasn't run since, e.g. after sleep
		v = View{Kind: KindBusy, Headline: "Certificate expired", HeadlineDot: DotBusy, Detail: "Renewing"}
	}
	if running && st != nil && v.SignedIn && st.PrivilegedUntil.After(now) {
		v.Privileged = "Privileged access on until " + clock(st.PrivilegedUntil) +
			" (" + Remaining(st.PrivilegedUntil.Sub(now)) + " remaining)"
		v.privileged = "Privileged until " + clock(st.PrivilegedUntil)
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
	v.brief, v.account = v.Headline, ""
	v.setTooltip()
	return v
}

// SigningInSilently is v while shoossh signs in without the browser, which
// takes a few seconds and nothing of the user.
func (v View) SigningInSilently() View {
	v.Kind = KindBusy
	v.Headline, v.HeadlineDot = "Signing in", DotBusy
	v.Detail, v.DetailDot = "Using your Windows sign-in", DotOff
	v.brief, v.account = "", ""
	v.setTooltip()
	return v
}

// Locked is v while the user has locked the agent. The second line keeps
// what the first said, such as who is signed in.
func (v View) Locked() View {
	v.Kind = KindLocked
	v.Detail, v.DetailDot = v.Headline, v.HeadlineDot
	v.Headline, v.HeadlineDot, v.HeadlineBold = "Locked: rejecting SSH logins and sudo", DotOff, true
	v.brief = v.Headline
	v.setTooltip()
	return v
}

// setTooltip writes the tooltip: what to know first, then privileged
// access if it's on, then the account if all of it fits. The menu always
// shows the account.
func (v *View) setTooltip() {
	tip := v.brief
	if tip == "" {
		tip = v.Headline + "\n" + v.Detail
	}
	if v.privileged != "" {
		tip += "\n" + v.privileged
	}
	if with := tip + "\n" + v.account; v.account != "" && truncate(with, maxTooltip) == with {
		tip = with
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

// truncate shortens s to at most n UTF-16 units, as Windows counts, with
// an ellipsis.
func truncate(s string, n int) string {
	units, cut := 0, 0
	for i, r := range s {
		if units <= n-1 {
			cut = i // what comes before i leaves room for the ellipsis
		}
		units += utf16.RuneLen(r)
	}
	if units <= n {
		return s
	}
	return s[:cut] + "…"
}
