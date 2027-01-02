// Package authid reads users' authorized_identities files: the Entra
// identities, by tenant ID and object ID, allowed to log in as that user.
//
// It is the only code 'shoossh-verifier read-identities' runs as root, so it
// is kept small and imports nothing beyond the standard library and
// golang.org/x/sys.
package authid

import (
	"fmt"
	"strings"
)

// DefaultPath is the file, relative to the user's home directory.
const DefaultPath = ".shoossh/authorized_identities"

// Identity is an Entra user, named by directory (tenant) ID and object ID:
// together the only identifiers that are unique and never reassigned. Names
// (UPNs, email addresses) can be changed or reused, and a B2B guest's token
// carries the host tenant's tid, so names and tid alone don't identify
// anyone safely.
type Identity struct {
	Tenant string // lower case
	Object string // lower case
}

// Parse parses <tenant-id>:<object-id>.
func Parse(s string) (Identity, error) {
	t, o, ok := strings.Cut(s, ":")
	if !ok || !IsGUID(t) || !IsGUID(o) {
		return Identity{}, fmt.Errorf("%q is not <tenant-id>:<object-id>, two GUIDs joined by a colon", s)
	}
	return Identity{Tenant: strings.ToLower(t), Object: strings.ToLower(o)}, nil
}

func (id Identity) String() string { return id.Tenant + ":" + id.Object }

// IsGUID reports whether s is a GUID such as aaaaaaaa-1111-4111-8111-111111111111.
func IsGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// Rule is a line of an authorized_identities file:
//
//	[options] <tenant-id>:<object-id> <upn> [comment]
//
// or, for everyone in a Unix group whose own account says who they are,
//
//	[options] %<group> [comment]
//
// The identity is the grant. The UPN is a second check: a login also needs
// the token's UPN to match, so a renamed account stops working until its
// grants are updated (or a configured app role relaxes the check).
type Rule struct {
	Options  Options
	Group    string // a group's grant; Identity and UPN are then empty
	Identity Identity
	UPN      string
	Source   string // file:line, for the log
}

// Options are a grant's options, written before the identity as in
// authorized_keys: name="value" pairs separated by commas, such as
//
//	privilege="required"
//
// Options only ever narrow a grant. An unknown one makes the line invalid,
// so a typo or a newer option never leaves a grant wider than meant.
type Options struct {
	// PrivilegeRequired: privilege="required". The login counts as
	// privileged whatever the account, so it needs privileged access
	// switched on, and the host's privileged role if it sets one.
	PrivilegeRequired bool
}

// IsOptions reports whether a grant line's first field is options rather
// than an identity.
func IsOptions(field string) bool { return strings.Contains(field, "=") }

// ParseOptions parses a grant's options field.
func ParseOptions(s string) (Options, error) {
	var o Options
	for _, opt := range strings.Split(s, ",") {
		name, value, ok := strings.Cut(opt, "=")
		if !ok || len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' || strings.Contains(value[1:len(value)-1], `"`) {
			return Options{}, fmt.Errorf("%q isn't an option such as privilege=\"required\"", opt)
		}
		value = value[1 : len(value)-1]
		switch {
		case name == "privilege" && value == "required":
			o.PrivilegeRequired = true
		case name == "privilege":
			return Options{}, fmt.Errorf("privilege=%q: the only value is \"required\"", value)
		default:
			return Options{}, fmt.Errorf("unknown option %q", name)
		}
	}
	return o, nil
}

// String writes the options as they're written in a file, or "" for none.
func (o Options) String() string {
	if o.PrivilegeRequired {
		return `privilege="required"`
	}
	return ""
}

// ValidUPN reports whether s looks like a user principal name: user@domain,
// with no spaces or control characters, so it fits in one field.
func ValidUPN(s string) bool {
	at := strings.IndexByte(s, '@')
	if at < 1 || at == len(s)-1 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c <= ' ' || c == 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ParseGroup parses a grant's %<group>, as sudoers writes it. isGroup
// reports whether s is meant as one, valid or not.
func ParseGroup(s string) (group string, isGroup bool, err error) {
	group, isGroup = strings.CutPrefix(s, "%")
	if isGroup && !ValidUser(group) {
		return "", true, fmt.Errorf("%q isn't a %% and a Unix group's name, such as %%developers", s)
	}
	return group, isGroup, nil
}

// ValidUser reports whether name is a plausible Unix user name: letters,
// digits, '_', '.', '-', not starting with '-' or '.', at most 32 bytes.
func ValidUser(name string) bool {
	if name == "" || len(name) > 32 || name[0] == '-' || name[0] == '.' {
		return false
	}
	for i, c := range name {
		ok := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '-' ||
			c == '$' && i == len(name)-1
		if !ok {
			return false
		}
	}
	return true
}
