package verify

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/shoossh/shoossh/internal/authid"
)

// DefaultConfigPath is where sshd's AuthorizedKeysCommand looks by default.
const DefaultConfigPath = "/etc/shoossh/verifier.conf"

// Config is the verifier's configuration. The file format is one directive
// per line, with # comments:
//
//	tenant    <directory tenant ID>
//	audience  <API Application ID URI or application ID>   (repeatable)
//	client    <client application ID>                      (optional, repeatable)
//	scope     ssh.login                                    (default ssh.login)
//	authorized_identities yes                              (default; or no)
//	identities_helper /usr/libexec/shoossh/read-identities (default)
//	identities_dir /etc/shoossh/authorized_identities.d   (default; or none)
//	gecos_identities no                                    (default; or yes)
//	gecos_uid_range <min>-[<max>]                          (default UID_MIN-UID_MAX)
//	require_role <app role>                                (optional, repeatable)
//	upn_change_role <app role>                             (optional, repeatable)
//	login_group <group>                                    (optional, repeatable)
//	privileged_role <app role>                             (optional, repeatable)
//	privileged_principal shoossh-privileged                (optional)
//	privileged_group <group>                               (optional, repeatable)
//	privileged_user <unix-user>                            (optional, repeatable)
//	privileged_uid_below <uid>                             (default UID_MIN, or 1000)
//	log       /var/log/shoossh.log                         (optional)
//	cache     /var/cache/shoossh                           (optional)
//
// Grants are not in this file: allow lines go in identities_dir (see
// below), and one here is ignored, with a warning.
//
// Every grant is explicit: an Entra user, named by tenant ID and object ID,
// may log in as a Unix account. There are no grants by name, which can be
// reassigned, or by role. The tenant line limits which tenant's tokens are
// accepted at all, and a grant must name that tenant.
//
// Each grant also names the user's UPN, and the token's UPN must match it:
// a second check, so a renamed account stops working until its grants are
// updated. A token holding one of the upn_change_role app roles may log in
// even if its UPN doesn't match, as long as the object ID does: a way to
// let renamed users in, from Entra, while their grants are fixed.
//
// The server's grants are allow lines,
//
//	allow <unix-user> [options] <tenant-id>:<object-id> <upn>
//
// in *.conf files in identities_dir, so that administrators, packages and
// configuration tools can each keep their own, apart from the settings.
// Those files hold only allow lines. The directory and the files
// must be owned by root and not writable by group or others, and must not
// be symlinks; a file that breaks these rules, or has an invalid line, is
// skipped whole, with a warning in the log, and the rest still count.
// Files are read in name order; names not ending in .conf, or starting
// with a dot, such as dpkg's leftovers and editors' backups, are ignored.
//
// A user may also list identities allowed to log in as them, one
// <tenant-id>:<object-id> per line, in ~/.shoossh/authorized_identities,
// like authorized_keys. As with sshd's StrictModes, the file and every
// directory from the home directory down must be owned by the user or root
// and not writable by group or others, and none may be a symlink, or the
// file is ignored.
//
// The verifier never runs as root. Home directories are often private, so
// it reads that file through identities_helper, a separate small program
// that sudo lets the shoossh user run as root, and which does nothing else.
// Without it, the verifier reads the file itself, which works where the
// shoossh user can.
//
// With gecos_identities yes, an account's passwd entry can also say whose
// it is: tid=<tenant-id> oid=<object-id> upn=<upn> in the GECOS field's
// fifth, "other", subfield, as a directory publishing Entra users as POSIX
// accounts writes it (see GECOSRule). It is a grant like the others, for
// hosts that trust that directory. Only root may change the other subfield
// of a local account (chfn -o), but whoever writes the directory decides
// who may log in, so it is off by default. GECOS grants only count for
// accounts whose uid is in gecos_uid_range, by default UID_MIN to UID_MAX
// from /etc/login.defs, else 1000-59999, so the directory can't grant root
// or a system account; the account's other grants are unaffected.
//
// Two restrictions limit which accounts shoossh may log in to at all,
// whatever the grants say. With login_group, the account must be a member
// of one of the groups: a host-side opt-in. With privileged_role, logging
// in to a privileged account needs the token to hold one of the roles:
// assigned per person in Entra, so it can be time-limited with PIM and
// withdrawn centrally. Privileged means uid 0, a system account (uid below
// privileged_uid_below, by default UID_MIN from /etc/login.defs), a member
// of a privileged_group (by default docker, shadow and the other groups in
// DefaultPrivilegedGroups, which give root without a password), or a
// privileged_user.
//
// With require_role, a token must also hold at least one of the listed app
// roles (from the roles claim, matched exactly) to log in at all: a gate on
// top of the grants, such as keeping production hosts to a production role.
//
// issuer and jwks_uri override the Entra defaults derived from the tenant,
// for tests and sovereign clouds.
type Config struct {
	Tenant    string
	Audiences []string
	Clients   []string
	Scope     string
	Allow     []Rule
	// AuthorizedIdentities turns per-user authorized_identities files on.
	AuthorizedIdentities bool
	// IdentitiesHelper reads a user's file as root, through sudo.
	IdentitiesHelper string
	// IdentitiesDir holds more allow lines, in *.conf files that
	// packages and configuration tools can drop in; "none" turns it off.
	IdentitiesDir string
	// Warnings are about drop-in files that were skipped.
	Warnings []string
	// GECOSIdentities turns grants from the account's GECOS field on.
	GECOSIdentities bool
	// GECOSUIDs limits GECOS grants to accounts with a uid in the range;
	// nil means UID_MIN to UID_MAX from login.defs (LoginDefsUIDs),
	// else DefaultGECOSUIDs: never root or a system account.
	GECOSUIDs *UIDRange
	// LoginDefsUIDs is UID_MIN and UID_MAX from /etc/login.defs, filled
	// in by the caller; 0 where the file doesn't say.
	LoginDefsUIDs UIDRange
	// RequireRoles: if set, the token must hold at least one of these app
	// roles.
	RequireRoles []string
	// UPNChangeRoles: a token holding one of these app roles may log in
	// with a UPN that doesn't match its grant's.
	UPNChangeRoles []string
	// Path is the file the configuration was loaded from, if any.
	Path string
	// LoginGroups: if set, the account must be in one of these groups.
	LoginGroups []string
	// PrivilegedRoles: if set, privileged accounts need one of these roles.
	PrivilegedRoles []string
	// PrivilegedPrincipal: if set, privileged accounts also need the
	// certificate to list it: the privileged certificate, which the agent
	// signs with only as the person's privileged_requests setting says.
	PrivilegedPrincipal string
	// PrivilegedGroups replaces DefaultPrivilegedGroups if set.
	PrivilegedGroups []string
	PrivilegedUsers  []string
	// UIDMin: accounts with a lower uid are system accounts, so privileged.
	// 0 until set by privileged_uid_below or the caller, from login.defs.
	UIDMin   int
	Issuers  []string
	JWKSURI  string
	LogPath  string
	CacheDir string
}

// Rule allows an identity to log in as a Unix user.
type Rule struct {
	Principal string
	Options   authid.Options
	Identity  Identity
	UPN       string
	Line      int    // in File
	File      string // a drop-in file, or "" for the configuration file
}

// DefaultIdentitiesDir is where drop-in grants go.
const DefaultIdentitiesDir = "/etc/shoossh/authorized_identities.d"

// DefaultIdentitiesHelper is where the packages install the helper.
const DefaultIdentitiesHelper = "/usr/libexec/shoossh/read-identities"

var tenantRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// LoadConfig reads a configuration file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := ParseConfig(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	c.loadIdentitiesDir(0)
	return c, nil
}

// ParseConfig parses a configuration and applies defaults.
func ParseConfig(r io.Reader) (*Config, error) {
	c := &Config{AuthorizedIdentities: true, IdentitiesHelper: DefaultIdentitiesHelper, IdentitiesDir: DefaultIdentitiesDir}
	var ignored []string
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		want := 2
		if len(f) != want && f[0] != "allow" {
			return nil, fmt.Errorf("line %d: %q takes %d value(s)", n, f[0], want-1)
		}
		switch f[0] {
		case "tenant":
			c.Tenant = f[1]
		case "audience":
			c.Audiences = append(c.Audiences, f[1])
		case "client":
			c.Clients = append(c.Clients, f[1])
		case "scope":
			c.Scope = f[1]
		case "allow":
			// Grants live in identities_dir now, apart from the
			// settings; one here is ignored, with a warning.
			ignored = append(ignored, strconv.Itoa(n))
		case "identities_dir":
			if f[1] != "none" && !strings.HasPrefix(f[1], "/") {
				return nil, fmt.Errorf("line %d: identities_dir must be an absolute path, or none", n)
			}
			c.IdentitiesDir = f[1]
		case "authorized_identities":
			switch f[1] {
			case "yes":
				c.AuthorizedIdentities = true
			case "no":
				c.AuthorizedIdentities = false
			default:
				return nil, fmt.Errorf("line %d: authorized_identities is yes or no", n)
			}
		case "gecos_identities":
			switch f[1] {
			case "yes":
				c.GECOSIdentities = true
			case "no":
				c.GECOSIdentities = false
			default:
				return nil, fmt.Errorf("line %d: gecos_identities is yes or no", n)
			}
		case "gecos_uid_range":
			r, err := parseUIDRange(f[1])
			if err != nil {
				return nil, fmt.Errorf("line %d: %v", n, err)
			}
			c.GECOSUIDs = &r
		case "identities_helper":
			if !strings.HasPrefix(f[1], "/") {
				return nil, fmt.Errorf("line %d: identities_helper must be an absolute path", n)
			}
			c.IdentitiesHelper = f[1]
		case "require_role":
			c.RequireRoles = append(c.RequireRoles, f[1])
		case "upn_change_role":
			c.UPNChangeRoles = append(c.UPNChangeRoles, f[1])
		case "login_group":
			c.LoginGroups = append(c.LoginGroups, f[1])
		case "privileged_role":
			c.PrivilegedRoles = append(c.PrivilegedRoles, f[1])
		case "privileged_principal":
			if !validPrincipal(f[1]) {
				return nil, fmt.Errorf("line %d: %q is not a valid principal name, such as shoossh-privileged", n, f[1])
			}
			c.PrivilegedPrincipal = f[1]
		case "privileged_group":
			c.PrivilegedGroups = append(c.PrivilegedGroups, f[1])
		case "privileged_user":
			if !validPrincipal(f[1]) {
				return nil, fmt.Errorf("line %d: %q is not a valid Unix user name", n, f[1])
			}
			c.PrivilegedUsers = append(c.PrivilegedUsers, f[1])
		case "privileged_uid_below":
			uid, err := strconv.Atoi(f[1])
			if err != nil || uid < 1 {
				return nil, fmt.Errorf("line %d: privileged_uid_below takes a uid, such as 1000", n)
			}
			c.UIDMin = uid
		case "issuer":
			c.Issuers = append(c.Issuers, f[1])
		case "jwks_uri":
			c.JWKSURI = f[1]
		case "log":
			c.LogPath = f[1]
		case "cache":
			c.CacheDir = f[1]
		default:
			return nil, fmt.Errorf("line %d: unknown directive %q", n, f[0])
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	if !tenantRE.MatchString(c.Tenant) {
		return nil, fmt.Errorf("tenant must be the directory (tenant) ID, a GUID; got %q", c.Tenant)
	}
	c.Tenant = strings.ToLower(c.Tenant)
	if len(ignored) > 0 {
		which := "line"
		if len(ignored) > 1 {
			which = "lines"
		}
		c.warn("allow lines are ignored in this file (%s %s); grants go in %s/*.conf", which, strings.Join(ignored, ", "), c.IdentitiesDir)
	}
	if len(c.Audiences) == 0 {
		return nil, fmt.Errorf("at least one audience is required")
	}
	if c.Scope == "" {
		c.Scope = "ssh.login"
	}
	if len(c.Issuers) == 0 {
		c.Issuers = []string{
			"https://login.microsoftonline.com/" + c.Tenant + "/v2.0", // v2 access tokens
			"https://sts.windows.net/" + c.Tenant + "/",               // v1 access tokens
		}
	}
	if c.JWKSURI == "" {
		c.JWKSURI = "https://login.microsoftonline.com/" + c.Tenant + "/discovery/v2.0/keys"
	}
	return c, nil
}

// principalRE accepts the usual Unix user names, including root. It keeps
// quotes and commas out of the authorized_keys line the verifier prints.
var principalRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$`)

func validPrincipal(p string) bool { return principalRE.MatchString(p) }

// parseAllow parses the fields of an allow line, line n:
// allow <unix-user> [options] <tenant-id>:<object-id> <upn>.
func parseAllow(f []string, n int) (Rule, error) {
	want := 4
	if len(f) > 2 && authid.IsOptions(f[2]) {
		want = 5
	}
	if len(f) != want {
		return Rule{}, fmt.Errorf("line %d: allow takes <unix-user> [options] <tenant-id>:<object-id> <upn>", n)
	}
	if !validPrincipal(f[1]) {
		return Rule{}, fmt.Errorf("line %d: %q is not a valid Unix user name", n, f[1])
	}
	var opts authid.Options
	if len(f) == 5 {
		o, err := authid.ParseOptions(f[2])
		if err != nil {
			return Rule{}, fmt.Errorf("line %d: %v", n, err)
		}
		opts = o
		f = append(f[:2:2], f[3:]...)
	}
	id, err := ParseIdentity(f[2])
	if err != nil {
		return Rule{}, fmt.Errorf("line %d: %v. Grants name an Entra user by tenant ID and object ID; names and roles can't grant a login. 'shoossh status' shows yours", n, err)
	}
	if !authid.ValidUPN(f[3]) {
		return Rule{}, fmt.Errorf("line %d: %q is not a UPN, such as alice@example.com", n, f[3])
	}
	return Rule{Principal: f[1], Options: opts, Identity: id, UPN: f[3], Line: n}, nil
}

// UIDRange is a range of uids, both ends included; Max 0 means no limit.
type UIDRange struct{ Min, Max int }

func (r UIDRange) String() string {
	if r.Max == 0 {
		return fmt.Sprintf("%d-", r.Min)
	}
	return fmt.Sprintf("%d-%d", r.Min, r.Max)
}

// parseUIDRange parses <min>-<max>, or <min>- for no upper limit.
func parseUIDRange(s string) (UIDRange, error) {
	bad := fmt.Errorf("gecos_uid_range takes <min>-<max> or <min>-, such as 10000-59999; got %q", s)
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return UIDRange{}, bad
	}
	var r UIDRange
	var err error
	if r.Min, err = strconv.Atoi(lo); err != nil || r.Min < 0 {
		return UIDRange{}, bad
	}
	if hi != "" {
		if r.Max, err = strconv.Atoi(hi); err != nil || r.Max < r.Min || r.Max == 0 {
			return UIDRange{}, bad
		}
	}
	return r, nil
}

// DefaultGECOSUIDs is the uids GECOS grants count for where login.defs
// doesn't say: Debian's ordinary users, without root, system accounts or
// nobody.
var DefaultGECOSUIDs = UIDRange{Min: 1000, Max: 59999}

// GECOSRange is the uids GECOS grants count for: gecos_uid_range, else
// UID_MIN to UID_MAX from login.defs, each end falling back to
// DefaultGECOSUIDs.
func (c *Config) GECOSRange() UIDRange {
	if c.GECOSUIDs != nil {
		return *c.GECOSUIDs
	}
	r := DefaultGECOSUIDs
	if c.LoginDefsUIDs.Min > 0 {
		r.Min = c.LoginDefsUIDs.Min
	}
	if c.LoginDefsUIDs.Max > 0 {
		r.Max = c.LoginDefsUIDs.Max
	}
	if r.Max < r.Min {
		return DefaultGECOSUIDs
	}
	return r
}

// Contains reports whether uid is in the range.
func (r UIDRange) Contains(uid int) bool {
	return uid >= r.Min && (r.Max == 0 || uid <= r.Max)
}

// checkTenant refuses a grant for another tenant than the verifier's.
func (c *Config) checkTenant(r Rule) error {
	if r.Identity.Tenant != c.Tenant {
		return fmt.Errorf("allow %s %s: that identity is in tenant %s, but this verifier only accepts tenant %s", r.Principal, r.Identity, r.Identity.Tenant, c.Tenant)
	}
	return nil
}
