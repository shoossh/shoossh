//go:build windows || linux

package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/shoossh/shoossh/internal/settings"
)

// The Settings form's fields and checks, shared by the web page (Linux)
// and the Windows dialog, so both show and save settings the same way.

// The form's tabs. Where to sign in is set once and then left alone, so
// it's kept apart from the options.
const (
	tabGeneral   = "general"
	tabDirectory = "directory"
)

// fieldTab is the tab a field is on.
func fieldTab(name string) string {
	switch name {
	case settings.Tenant, settings.ClientID, settings.APIScope:
		return tabDirectory
	}
	return tabGeneral
}

// startTab is the tab Settings opens on: General, unless there isn't enough
// to sign in with yet.
func (t *trayApp) startTab() string {
	if _, err := t.signInOptions(); errors.Is(err, errNoSettings) {
		return tabDirectory
	}
	return tabGeneral
}

// showTab is the tab to show after an action on current: that one, unless
// the only mistakes are on the other.
func showTab(current string, errs map[string]string) string {
	if current != tabDirectory {
		current = tabGeneral
	}
	other := current
	for name := range errs {
		if fieldTab(name) == current {
			return current
		}
		other = fieldTab(name)
	}
	return other
}

type settingsField struct {
	Name, Label, Value, Placeholder, Hint, Error string
	Tab                                          string
	Locked                                       bool
	// Choices makes the field a drop-down list instead of a text box.
	Choices []settingsChoice
}

type settingsChoice struct {
	Value, Label string
	Selected     bool
}

// choiceList is a drop-down setting's values, in order, with their labels,
// and the value that applies when nothing sets it.
type choiceList struct {
	values, labels []string
	def            string
}

var (
	confirmList = choiceList{
		values: []string{settings.ConfirmNone, settings.ConfirmForwarded, settings.ConfirmUnspecified, settings.ConfirmAll},
		labels: []string{"Never", "Only for requests forwarded from a server",
			"For forwarded or unspecified requests (PuTTY, WinSCP, older ssh don't specify)", "For every login"},
		def: settings.ConfirmDefault,
	}
	privilegedList = choiceList{
		values: []string{settings.PrivilegedAskWhenOff, settings.PrivilegedAsk, settings.PrivilegedDeny},
		labels: []string{"Ask, unless privileged access is switched on", "Always ask", "Reject them"},
		def:    settings.PrivilegedDefault,
	}
	lockedList = choiceList{
		values: []string{settings.LockedDeny, settings.LockedAllow},
		labels: []string{"Reject logins and hide keys", "Publish certificates and sign challenges"},
		def:    settings.LockedDefault,
	}
	silentList = choiceList{
		values: []string{settings.SilentOn, settings.SilentOff},
		labels: []string{"Use my Windows sign-in, and the browser only when needed", "Always use the browser"},
		def:    settings.SilentDefault,
	}
)

// choices are the list's choices, with selected chosen; "" means the
// default: inherited from elsewhere (the installer or environment), or the
// list's own.
func (l choiceList) choices(selected, inherited string) []settingsChoice {
	label := func(v string) string {
		for i, x := range l.values {
			if x == v {
				return l.labels[i]
			}
		}
		return v
	}
	if inherited == "" {
		inherited = l.def
	}
	def := label(inherited)
	choices := []settingsChoice{{Value: "", Label: "Default: " + strings.ToLower(def[:1]) + def[1:]}}
	for i, v := range l.values {
		choices = append(choices, settingsChoice{Value: v, Label: l.labels[i]})
	}
	for i := range choices {
		choices[i].Selected = choices[i].Value == selected
	}
	return choices
}

const confirmHint = "A pop-up asks you to allow a login before shoossh signs it. Forwarded requests come from a server you're logged in to with agent forwarding (ssh -A). PuTTY, WinSCP and ssh before OpenSSH 8.9 don't say whether a request is forwarded."

const privilegedHint = "Privileged requests are logins a server allows only with privileged access, such as root, and sudo without a password. They need the access.privileged role. Each is asked about with a pop-up, unless you've switched privileged access on in the tray, or always asked about, or rejected."

const lockedHint = "Rejecting stops programs in the background from logging in as you while you're away. Sessions already open carry on."

const silentHint = "With your Windows sign-in, shoossh keeps nothing that could be stolen and used to sign in again. It needs a computer joined to your organisation, or with your work account added."

// settingsFields describes the form: user is the user's own settings (or
// what they typed), errs any errors to show beside fields.
func settingsFields(user settings.Settings, resolved settings.Resolved, errs map[string]string) []settingsField {
	field := func(name, label, own, hint string) settingsField {
		f := settingsField{Name: name, Tab: fieldTab(name), Label: label, Value: own, Hint: hint, Error: errs[name]}
		value := resolvedValue(resolved, name)
		switch from := resolved.From[name]; {
		case resolved.Locked(name):
			f.Locked, f.Value = true, value
			f.Hint = "Set by your organisation; it can't be changed here."
		case from != settings.FromUser && from != settings.FromNowhere:
			f.Placeholder = value
			f.Hint += " Leave empty to use " + value + ", from " + string(from) + "."
		}
		return f
	}
	fields := []settingsField{
		field(settings.Tenant, "Directory (tenant) ID", user.Tenant,
			"Your Microsoft Entra tenant: a GUID, from your administrator."),
		field(settings.ClientID, "Application (client) ID", user.ClientID,
			"The shoossh app registration's ID, a GUID."),
		field(settings.APIScope, "API scope", user.APIScope,
			"Such as api://<app-id>/ssh.login."),
	}
	choice := func(name, label, own, hint string, l choiceList) settingsField {
		f := field(name, label, own, hint)
		value := resolvedValue(resolved, name)
		inherited := ""
		if resolved.From[name] != settings.FromUser {
			inherited = value
		}
		if f.Locked {
			f.Choices = l.choices(value, "")
		} else {
			f.Choices = l.choices(own, inherited)
			f.Hint = hint // the text box's "leave empty" advice doesn't apply
		}
		return f
	}
	fields = append(fields,
		choice(settings.ConfirmLogins, "Ask before each SSH login", user.ConfirmLogins, confirmHint, confirmList),
		choice(settings.PrivilegedRequests, "Privileged requests", user.PrivilegedRequests, privilegedHint, privilegedList),
		choice(settings.LockedRequests, "While this computer is locked", user.LockedRequests, lockedHint, lockedList))
	if osProofs != nil { // it does nothing elsewhere
		fields = append(fields, choice(settings.SilentSignIn, "Signing in", user.SilentSignIn, silentHint, silentList))
	}
	return fields
}

// saveSettings checks the form's values, read with get, and saves them as
// the user's settings. Each field is checked on its own, so one mistake
// doesn't lose the rest. Fields the organisation's policy sets are
// ignored. On any error nothing is saved, and it returns what was typed,
// with the errors by field.
func (t *trayApp) saveSettings(get func(name string) string) (settings.Settings, map[string]string) {
	resolved, _ := settings.Load(t.g.dir)
	s, errs := checkForm(get, resolved)
	typed := formSettings(get)
	if resolved.Unsafe != nil {
		// Saving would replace the file, and lose sight of the problem.
		return typed, map[string]string{settings.Tenant: fmt.Sprintf("Not saved: %v", resolved.Unsafe)}
	}
	if len(errs) > 0 {
		return typed, errs
	}
	if osProofs == nil { // not on the form
		own, _ := settings.ReadUser(t.g.dir)
		s.SilentSignIn, _ = settings.CheckSilent(own.SilentSignIn)
	}
	if err := settings.SaveUser(t.g.dir, s); err != nil {
		errs[settings.Tenant] = fmt.Sprintf("Couldn't save: %v", err)
		return typed, errs
	}
	t.logger.Printf("settings saved")
	t.settingsChanged()
	return s, map[string]string{}
}

// checkForm reads the form's values with get and checks each on its own,
// returning the errors by field. Fields the organisation's policy sets are
// left empty.
func checkForm(get func(name string) string, resolved settings.Resolved) (settings.Settings, map[string]string) {
	in := func(name string) string {
		if resolved.Locked(name) {
			return ""
		}
		return settings.Clean(get(name))
	}
	s := settings.Settings{Tenant: in(settings.Tenant), ClientID: in(settings.ClientID), APIScope: in(settings.APIScope),
		ConfirmLogins: in(settings.ConfirmLogins), PrivilegedRequests: in(settings.PrivilegedRequests),
		LockedRequests: in(settings.LockedRequests), SilentSignIn: in(settings.SilentSignIn)}
	errs := map[string]string{}
	var err error
	if s.Tenant != "" {
		if s.Tenant, err = settings.CheckGUID("The tenant ID", s.Tenant); err != nil {
			errs[settings.Tenant] = err.Error()
		}
	}
	if s.ClientID != "" {
		if s.ClientID, err = settings.CheckGUID("The client ID", s.ClientID); err != nil {
			errs[settings.ClientID] = err.Error()
		}
	}
	if s.APIScope != "" {
		if s.APIScope, err = settings.CheckScope(s.APIScope); err != nil {
			errs[settings.APIScope] = err.Error()
		}
	}
	if s.ConfirmLogins != "" {
		if s.ConfirmLogins, err = settings.CheckConfirm(s.ConfirmLogins); err != nil {
			errs[settings.ConfirmLogins] = err.Error()
		}
	}
	if s.PrivilegedRequests != "" {
		if s.PrivilegedRequests, err = settings.CheckPrivileged(s.PrivilegedRequests); err != nil {
			errs[settings.PrivilegedRequests] = err.Error()
		}
	}
	if s.LockedRequests != "" {
		if s.LockedRequests, err = settings.CheckLocked(s.LockedRequests); err != nil {
			errs[settings.LockedRequests] = err.Error()
		}
	}
	if s.SilentSignIn != "" {
		if s.SilentSignIn, err = settings.CheckSilent(s.SilentSignIn); err != nil {
			errs[settings.SilentSignIn] = err.Error()
		}
	}
	for k, v := range errs {
		errs[k] = sentence(v)
	}
	return s, errs
}

func resolvedValue(r settings.Resolved, name string) string {
	switch name {
	case settings.Tenant:
		return r.Tenant
	case settings.ClientID:
		return r.ClientID
	case settings.APIScope:
		return r.APIScope
	case settings.ConfirmLogins:
		return r.ConfirmLogins
	case settings.PrivilegedRequests:
		return r.PrivilegedRequests
	case settings.LockedRequests:
		return r.LockedRequests
	case settings.SilentSignIn:
		return r.SilentSignIn
	}
	return ""
}

// sentence starts s with a capital letter, for messages shown on their own.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// formSettings reads the form's values, as typed.
func formSettings(get func(name string) string) settings.Settings {
	return settings.Settings{Tenant: get(settings.Tenant), ClientID: get(settings.ClientID),
		APIScope: get(settings.APIScope), ConfirmLogins: get(settings.ConfirmLogins),
		PrivilegedRequests: get(settings.PrivilegedRequests), LockedRequests: get(settings.LockedRequests),
		SilentSignIn: get(settings.SilentSignIn)}
}

// textFields are the form's text boxes, where a setup file can be pasted.
var textFields = []string{settings.Tenant, settings.ClientID, settings.APIScope}

// pastedSetup finds a text box holding a pasted setup file, rather than a
// value: the administrator's file, copied from an email. It returns the
// box's name and its text.
func pastedSetup(get func(name string) string) (name, text string, ok bool) {
	for _, n := range textFields {
		if v := get(n); settings.LooksLikeSetup(v) {
			return n, v, true
		}
	}
	return "", "", false
}

// fillFromSetup fills the form from a setup file an administrator handed
// out (see settings.ParseSetup), without saving: the person checks the
// values, then saves. typed is what the form holds now; pastedInto, if
// set, is the box the file was pasted into, which is emptied first. Values
// the organisation's policy sets stay as they are. It returns the form's
// new values and a line saying what was filled in; on an error the form
// stays as it was, apart from the pasted text.
func fillFromSetup(data []byte, source string, typed settings.Settings, pastedInto string, resolved settings.Resolved) (settings.Settings, string, error) {
	out := typed
	set := func(name, v string) {
		switch name {
		case settings.Tenant:
			out.Tenant = v
		case settings.ClientID:
			out.ClientID = v
		case settings.APIScope:
			out.APIScope = v
		case settings.ConfirmLogins:
			out.ConfirmLogins = v
		case settings.PrivilegedRequests:
			out.PrivilegedRequests = v
		case settings.LockedRequests:
			out.LockedRequests = v
		case settings.SilentSignIn:
			out.SilentSignIn = v
		}
	}
	if pastedInto != "" {
		set(pastedInto, "")
	}
	s, err := settings.ParseSetup(data)
	if err != nil {
		return out, "", fmt.Errorf("Couldn't use %s: %v", source, err)
	}
	var filled, locked []string
	for _, f := range []struct{ name, label, v string }{
		{settings.Tenant, "tenant ID", s.Tenant},
		{settings.ClientID, "client ID", s.ClientID},
		{settings.APIScope, "API scope", s.APIScope},
		{settings.ConfirmLogins, "asking before logins", s.ConfirmLogins},
		{settings.PrivilegedRequests, "privileged requests", s.PrivilegedRequests},
		{settings.LockedRequests, "requests while locked", s.LockedRequests},
		{settings.SilentSignIn, "signing in through Windows", s.SilentSignIn},
	} {
		switch {
		case f.v == "", f.name == settings.SilentSignIn && osProofs == nil:
		case resolved.Locked(f.name):
			locked = append(locked, f.label)
		default:
			set(f.name, f.v)
			filled = append(filled, f.label)
		}
	}
	var msg string
	if len(filled) == 0 {
		msg = "Your organisation already sets everything in " + source + ", so there was nothing to fill in."
	} else {
		msg = "Filled in the " + listWords(filled) + " from " + source + ". Check them, then choose Save and sign in."
		if len(locked) > 0 {
			if len(locked) == 1 {
				msg += " Your organisation sets the " + locked[0] + ", so the file's value for it isn't used."
			} else {
				msg += " Your organisation sets the " + listWords(locked) + ", so the file's values for those aren't used."
			}
		}
	}
	return out, msg, nil
}

// listWords joins words as in a sentence: "a, b and c".
func listWords(w []string) string {
	if len(w) < 2 {
		return strings.Join(w, "")
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}
