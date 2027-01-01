// Package settings finds the sign-in settings: the Entra tenant, the client
// app and the API scope. They can come from
// several places; the most authoritative wins, field by field:
//
//  1. the organisation's policy, which the user can't change (Windows:
//     HKLM\SOFTWARE\Policies\shoossh; elsewhere /etc/shoossh/client.json);
//  2. the user's own settings file, written by the tray's Settings page;
//  3. defaults written by the installer (Windows: HKCU\SOFTWARE\shoossh);
//  4. environment variables (SHOOSSH_TENANT, SHOOSSH_CLIENT_ID,
//     SHOOSSH_API_SCOPE).
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/shoossh/shoossh/internal/authid"
)

// Settings are the values one source gives; empty means not set there.
type Settings struct {
	Tenant   string `json:"tenant_id,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	APIScope string `json:"api_scope,omitempty"`
	// ConfirmLogins is which SSH logins the agent asks about with a pop-up
	// before signing: all, forwarded or none.
	ConfirmLogins string `json:"confirm_logins,omitempty"`
	// PrivilegedRequests is what the agent does with privileged requests:
	// ask, ask-when-off or deny.
	PrivilegedRequests string `json:"privileged_requests,omitempty"`
	// LockedRequests is what the agent does while the computer's screen is
	// locked: deny or allow.
	LockedRequests string `json:"locked_requests,omitempty"`
	// SilentSignIn is whether the agent signs in through Windows, without
	// the browser or a refresh token: on or off.
	SilentSignIn string `json:"silent_sign_in,omitempty"`
}

// Source says where a value came from.
type Source string

const (
	FromPolicy      Source = "your organisation's policy"
	FromUser        Source = "your settings"
	FromInstall     Source = "the installer"
	FromEnvironment Source = "an environment variable"
	FromNowhere     Source = ""
)

// Field names, for Resolved.From and Locked.
const (
	Tenant   = "tenant"
	ClientID = "client_id"
	APIScope = "api_scope"
	// ConfirmLogins is the field's name, and its values.
	ConfirmLogins      = "confirm_logins"
	ConfirmAll         = "all"
	ConfirmForwarded   = "forwarded"
	ConfirmUnspecified = "forwarded-or-unspecified"
	ConfirmNone        = "none"
	// ConfirmDefault applies when nothing sets confirm_logins.
	ConfirmDefault = ConfirmUnspecified
	// PrivilegedRequests is the field's name, and its values.
	PrivilegedRequests   = "privileged_requests"
	PrivilegedAsk        = "ask"
	PrivilegedAskWhenOff = "ask-when-off"
	PrivilegedDeny       = "deny"
	// PrivilegedDefault applies when nothing sets privileged_requests.
	PrivilegedDefault = PrivilegedAskWhenOff
	// LockedRequests is the field's name, and its values.
	LockedRequests = "locked_requests"
	LockedDeny     = "deny"
	LockedAllow    = "allow"
	// LockedDefault applies when nothing sets locked_requests.
	LockedDefault = LockedDeny
	// SilentSignIn is the field's name, and its values.
	SilentSignIn = "silent_sign_in"
	SilentOn     = "on"
	SilentOff    = "off"
	// SilentDefault applies when nothing sets silent_sign_in.
	SilentDefault = SilentOn
)

// Resolved is the settings in effect, and where each came from.
type Resolved struct {
	Settings
	From map[string]Source
	// Unsafe is set if someone else could have changed a settings file.
	// Then there are no values, and shoossh must neither sign in nor
	// answer requests for keys: going on without the file would drop what
	// it restricts.
	Unsafe error
}

// Locked reports whether the organisation's policy sets field, so the user
// can't change it.
func (r Resolved) Locked(field string) bool { return r.From[field] == FromPolicy }

// Complete reports whether there's enough to sign in.
func (r Resolved) Complete() bool {
	return r.Tenant != "" && r.ClientID != "" && r.APIScope != ""
}

// FileName is the user's settings file, in the shoossh directory.
const FileName = "settings.json"

// Load resolves the settings for the shoossh directory dir. Problems with
// a source (an unreadable file, a value that isn't valid) are returned as
// warnings, and that value is skipped; they never stop the others. But if
// someone else could have changed a file, nothing is used: see Unsafe.
func Load(dir string) (Resolved, []error) {
	if err := checkFiles(filepath.Join(dir, FileName)); err != nil {
		return Resolved{From: map[string]Source{}, Unsafe: err}, []error{err}
	}
	var warnings []error
	type layer struct {
		from Source
		s    Settings
		err  error
	}
	policy, perr := policySettings()
	user, uerr := readFile(filepath.Join(dir, FileName))
	install, ierr := installSettings()
	layers := []layer{
		{FromPolicy, policy, perr},
		{FromUser, user, uerr},
		{FromInstall, install, ierr},
		{FromEnvironment, envSettings(), nil},
	}
	r := Resolved{From: map[string]Source{}}
	for _, l := range layers {
		if l.err != nil {
			warnings = append(warnings, fmt.Errorf("%s: %w", l.from, l.err))
		}
		clean, errs := l.s.Clean()
		for _, err := range errs {
			warnings = append(warnings, fmt.Errorf("%s: %w", l.from, err))
		}
		if r.Tenant == "" && clean.Tenant != "" {
			r.Tenant, r.From[Tenant] = clean.Tenant, l.from
		}
		if r.ClientID == "" && clean.ClientID != "" {
			r.ClientID, r.From[ClientID] = clean.ClientID, l.from
		}
		if r.APIScope == "" && clean.APIScope != "" {
			r.APIScope, r.From[APIScope] = clean.APIScope, l.from
		}
		if r.ConfirmLogins == "" && clean.ConfirmLogins != "" {
			r.ConfirmLogins, r.From[ConfirmLogins] = clean.ConfirmLogins, l.from
		}
		if r.PrivilegedRequests == "" && clean.PrivilegedRequests != "" {
			r.PrivilegedRequests, r.From[PrivilegedRequests] = clean.PrivilegedRequests, l.from
		}
		if r.LockedRequests == "" && clean.LockedRequests != "" {
			r.LockedRequests, r.From[LockedRequests] = clean.LockedRequests, l.from
		}
		if r.SilentSignIn == "" && clean.SilentSignIn != "" {
			r.SilentSignIn, r.From[SilentSignIn] = clean.SilentSignIn, l.from
		}
	}
	return r, warnings
}

// Clean tidies each value (removing what pasting brings along) and checks
// it. An invalid value is dropped, with an error saying why.
func (s Settings) Clean() (Settings, []error) {
	var out Settings
	var errs []error
	if s.Tenant != "" {
		if v, err := CheckGUID("the tenant ID", s.Tenant); err != nil {
			errs = append(errs, err)
		} else {
			out.Tenant = v
		}
	}
	if s.ClientID != "" {
		if v, err := CheckGUID("the client ID", s.ClientID); err != nil {
			errs = append(errs, err)
		} else {
			out.ClientID = v
		}
	}
	if s.APIScope != "" {
		if v, err := CheckScope(s.APIScope); err != nil {
			errs = append(errs, err)
		} else {
			out.APIScope = v
		}
	}
	if s.ConfirmLogins != "" {
		if v, err := CheckConfirm(s.ConfirmLogins); err != nil {
			errs = append(errs, err)
		} else {
			out.ConfirmLogins = v
		}
	}
	if s.PrivilegedRequests != "" {
		if v, err := CheckPrivileged(s.PrivilegedRequests); err != nil {
			errs = append(errs, err)
		} else {
			out.PrivilegedRequests = v
		}
	}
	if s.LockedRequests != "" {
		if v, err := CheckLocked(s.LockedRequests); err != nil {
			errs = append(errs, err)
		} else {
			out.LockedRequests = v
		}
	}
	if s.SilentSignIn != "" {
		if v, err := CheckSilent(s.SilentSignIn); err != nil {
			errs = append(errs, err)
		} else {
			out.SilentSignIn = v
		}
	}
	return out, errs
}

// SaveUser writes the user's settings file, replacing it whole.
func SaveUser(dir string, s Settings) error {
	clean, errs := s.Clean()
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".settings-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, FileName))
}

// ReadUser returns the user's own settings, as saved.
func ReadUser(dir string) (Settings, error) {
	if err := checkFiles(filepath.Join(dir, FileName)); err != nil {
		return Settings{}, err
	}
	return readFile(filepath.Join(dir, FileName))
}

func readFile(path string) (Settings, error) {
	var s Settings
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func envSettings() Settings {
	return Settings{
		Tenant:   os.Getenv("SHOOSSH_TENANT"),
		ClientID: os.Getenv("SHOOSSH_CLIENT_ID"),
		APIScope: os.Getenv("SHOOSSH_API_SCOPE"),

		ConfirmLogins:      os.Getenv("SHOOSSH_CONFIRM_LOGINS"),
		PrivilegedRequests: os.Getenv("SHOOSSH_PRIVILEGED_REQUESTS"),
		LockedRequests:     os.Getenv("SHOOSSH_LOCKED_REQUESTS"),
		SilentSignIn:       os.Getenv("SHOOSSH_SILENT_SIGN_IN"),
	}
}

// Clean removes what copying and pasting a value tends to bring along:
// surrounding spaces, control characters and invisible Unicode format
// characters (zero-width spaces, byte order marks). Values are still
// checked afterwards, so this can't turn a wrong value into an accepted one.
func Clean(v string) string {
	v = strings.Map(func(r rune) rune {
		if r == ' ' || (r >= 0x20 && r != 0x7f && !unicode.Is(unicode.Cf, r)) {
			return r
		}
		return -1
	}, v)
	return strings.TrimSpace(v)
}

// CheckGUID cleans an Entra ID and checks that it's a GUID.
func CheckGUID(what, v string) (string, error) {
	v = Clean(v)
	if authid.IsGUID(v) {
		return strings.ToLower(v), nil
	}
	return "", fmt.Errorf("%s is %q, which isn't a GUID like 00000000-0000-0000-0000-000000000000", what, v)
}

// CheckScope cleans an API scope and checks it.
func CheckScope(v string) (string, error) {
	v = Clean(v)
	if v == "" || strings.Contains(v, " ") {
		return "", fmt.Errorf("the API scope is %q, which isn't a scope like api://<app-id>/ssh.login", v)
	}
	return v, nil
}

// CheckPrivileged checks a privileged_requests value: ask, ask-when-off or
// deny.
func CheckPrivileged(v string) (string, error) {
	switch c := strings.ToLower(Clean(v)); c {
	case PrivilegedAsk, PrivilegedAskWhenOff, PrivilegedDeny:
		return c, nil
	}
	return "", fmt.Errorf("privileged requests are ask, ask-when-off or deny, not %q", v)
}

// CheckLocked checks a locked_requests value: deny or allow.
func CheckLocked(v string) (string, error) {
	switch c := strings.ToLower(Clean(v)); c {
	case LockedDeny, LockedAllow:
		return c, nil
	}
	return "", fmt.Errorf("requests while locked are deny or allow, not %q", v)
}

// CheckSilent checks a silent_sign_in value: on or off.
func CheckSilent(v string) (string, error) {
	switch c := strings.ToLower(Clean(v)); c {
	case SilentOn, SilentOff:
		return c, nil
	}
	return "", fmt.Errorf("silent sign-in is on or off, not %q", v)
}

// CheckConfirm checks a confirm_logins value: all, forwarded-or-unspecified,
// forwarded or none.
func CheckConfirm(v string) (string, error) {
	switch c := strings.ToLower(Clean(v)); c {
	case ConfirmAll, ConfirmUnspecified, ConfirmForwarded, ConfirmNone:
		return c, nil
	}
	return "", fmt.Errorf("confirming logins is all, forwarded-or-unspecified, forwarded or none, not %q", v)
}
