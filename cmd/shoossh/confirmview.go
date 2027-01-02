package main

import (
	"fmt"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"golang.org/x/crypto/ssh"
)

// askView is a request to sign as shoossh's own pop-up window shows it: a
// question, what is known about the request in rows, what to be careful
// of, and how long it can be allowed for. confirmText says the same in
// prose, for pop-ups that show only text.
type askView struct {
	heading string
	rows    []askRow
	// warnings are shown with a warning sign, notes without.
	warnings, notes []string
	// choices are how long to stop asking for, under choiceLabel;
	// choiceNote says what that covers. None if it can't be offered.
	choices                 []askChoice
	choiceLabel, choiceNote string
}

// askRow is a labelled line; detail, such as a fingerprint, goes below it.
type askRow struct {
	label  string
	value  message
	detail string
}

type askChoice struct {
	label  string
	answer agent.Answer
}

// viewRequest describes r. names finds what known_hosts calls a host key,
// or "".
func viewRequest(r agent.SignRequest, names func(ssh.PublicKey) string) askView {
	var v askView
	row := func(label string, value message, detail string) {
		v.rows = append(v.rows, askRow{label, value, detail})
	}
	// server is a host key's name and fingerprint; without a name, the
	// fingerprint alone.
	server := func(k ssh.PublicKey) (name, fp string) {
		if k == nil {
			return "", ""
		}
		fp = ssh.FingerprintSHA256(k)
		if n := names(k); n != "" {
			return n, fp
		}
		return fp, ""
	}
	// inText names a server within a sentence.
	inText := func(k ssh.PublicKey) string {
		switch name, fp := server(k); {
		case name == "":
			return "a server the SSH client didn't name"
		case fp == "":
			return "the server with host key " + name
		default:
			return name
		}
	}
	account := func(privileged bool) {
		m := message{{r.User, true}}
		if privileged {
			m.add(" (privileged access)")
		}
		row("Account", m, "")
	}

	what := "login"
	shown := r.Host // the server already in a row with its fingerprint
	switch {
	case r.PAM:
		shown = r.PAMHostKey
		what = pamWhat(r.PAMService)
		if what != "" {
			v.heading = "Allow " + what + " without a password?"
			account(false)
		} else {
			what = "sign-in"
			v.heading = "Allow this sign-in without a password?"
			account(r.Privileged)
			row("Service", message{{r.PAMService, true}}, "")
		}
		fp := ""
		if r.PAMHostKey != nil {
			fp = ssh.FingerprintSHA256(r.PAMHostKey)
		}
		row("Server", message{{r.PAMHost, true}}, fp)
	case r.Login:
		v.heading = "Allow this SSH login?"
		account(r.Privileged)
		if name, fp := server(r.Host); name != "" {
			row("Server", message{{name, true}}, fp)
		} else {
			row("Server", message{{"not named by the SSH client", false}}, "")
		}
	default:
		what = "request"
		v.heading = "Allow this signature?"
		v.warnings = append(v.warnings, "A program asked shoossh to sign something that isn't an SSH login.")
	}
	if r.Key != nil {
		row("Key", message{{r.Key.Describe(), false}}, "")
	}
	if r.Forwarded {
		m := message{{"forwarded by ", false}}
		name, fp := server(r.Via)
		if name == "" {
			m.add("a server the SSH client didn't name")
		} else {
			m.name(name)
		}
		if shown != nil && r.Via != nil && ssh.FingerprintSHA256(shown) == ssh.FingerprintSHA256(r.Via) {
			fp = "" // the same server as above
		}
		row("From", m, fp)
	}

	switch {
	case r.PAM && r.PAMHostMismatch:
		v.warnings = append(v.warnings, fmt.Sprintf("This request is from %s, but it comes through %s. Unless you started it there yourself, through that server, someone may be passing it on: choose No.",
			inText(r.PAMHostKey), inText(r.Via)))
	case r.Forwarded:
		v.warnings = append(v.warnings, "Allow it only if you started this "+what+" yourself.")
	}
	if r.PAM && r.PAMHostKey == nil {
		v.warnings = append(v.warnings, "The host didn't prove which host it is: the name is its own claim.")
	}
	if !r.Forwarded && !r.Bound {
		v.notes = append(v.notes, "The SSH client didn't say whether this request is forwarded from another server.")
	}

	if r.CanAllowForHost {
		v.choices = append(v.choices,
			askChoice{"for " + durationText(agent.HostAllowance), agent.ApprovedForHost},
			askChoice{"for " + durationText(agent.HostAllowanceLong), agent.ApprovedForHostLong})
	}
	if r.CanAlwaysForHost {
		v.choices = append(v.choices, askChoice{"from now on", agent.ApprovedAlwaysForHost})
	}
	if len(v.choices) > 0 {
		v.choiceLabel = "Don't ask again for this server"
		if r.Forwarded && !r.PAM {
			v.choiceNote = "Covers logins forwarded the same way."
		}
		if !r.Privileged {
			if v.choiceNote != "" {
				v.choiceNote += " "
			}
			v.choiceNote += "Privileged access still asks."
		}
	}
	return v
}

// answerYes is what Yes means: with remember ticked, the choice selected.
func (v askView) answerYes(remember bool, selected int) agent.Answer {
	if remember && selected >= 0 && selected < len(v.choices) {
		return v.choices[selected].answer
	}
	return agent.Approved
}

// countdownText says how long is left to answer, in whole seconds.
func countdownText(left time.Duration) string {
	return fmt.Sprintf("Refuses in %d s", max(0, int((left+time.Second-1)/time.Second)))
}

// askFont is one of the pop-up's fonts.
type askFont int

const (
	askRegular askFont = iota
	askBold
	askHeading
)

// askPlaced is a piece of the pop-up's text, placed for drawing.
type askPlaced struct {
	text string
	font askFont
	grey bool
	x, y int32
}

// askMetrics are the sizes layoutView works with, in pixels.
type askMetrics struct {
	width          int32 // of the whole content
	icon, warnIcon int32 // sizes of shoossh's icon and a warning sign
	iconGap        int32 // right of the icon
	label          int32 // the labels' column
	gap, space     int32 // between rows, and between parts
	line, headLine int32 // line heights
	measure        func(s string, font askFont) int32
}

// layoutView places v's text, from the content's top-left corner. The
// icon goes at 0,0. It returns the text, where each warning sign goes (at
// the icon's column, its right edge in line with the icon's) and the
// height used.
func layoutView(v askView, m askMetrics) (texts []askPlaced, warnings []int32, height int32) {
	measure := func(s string, bold bool) int32 {
		if bold {
			return m.measure(s, askBold)
		}
		return m.measure(s, askRegular)
	}
	left := m.icon + m.iconGap
	place := func(msg message, x, y int32) int32 {
		words, h := layoutMessage(msg, m.width-x, m.line, measure)
		for _, w := range joinWords(words, measure) {
			p := askPlaced{text: w.text, x: x + w.x, y: y + w.y}
			if w.bold {
				p.font = askBold
			}
			texts = append(texts, p)
		}
		return h
	}
	texts = append(texts, askPlaced{text: v.heading, font: askHeading, x: left, y: max(0, (m.icon-m.headLine)/2)})
	y := max(m.icon, m.headLine) + m.gap
	for _, r := range v.rows {
		texts = append(texts, askPlaced{text: r.label, grey: true, x: left, y: y})
		y += place(r.value, left+m.label, y)
		if r.detail != "" {
			y += place(message{{r.detail, false}}, left+m.label, y)
		}
		y += m.gap
	}
	para := func(s string) {
		y += m.space - m.gap
		y += max(m.line, place(message{{s, false}}, left, y)) + m.gap
	}
	for _, w := range v.warnings {
		warnings = append(warnings, y+m.space-m.gap+(m.line-m.warnIcon)/2)
		para(w)
	}
	for _, n := range v.notes {
		para(n)
	}
	return texts, warnings, y - m.gap
}
