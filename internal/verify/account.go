package verify

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/shoossh/shoossh/internal/sshcert"
)

// Account is what the verifier knows about the Unix account being logged
// in as, looked up by the caller.
type Account struct {
	Name   string
	UID    int
	Groups []string // every group, primary included
}

// DefaultPrivilegedGroups are groups whose members can become root without
// a password: through a daemon or device (docker, lxd, libvirt, disk), the
// password hashes (shadow), or /usr/local, which root's PATH searches first
// (staff: older Debian made /usr/local root:staff and group
// writable; current installs leave it root's, but upgraded systems may
// not, and an empty group costs nothing).
//
// shoossh decides who may log in to which account; what an account may do
// afterwards is for sudoers and the like. So sudo, wheel and admin aren't
// in it, nor adm, which reads logs: counting them would make admins switch
// on privileged access just to use their own accounts. A host can still
// list them with privileged_group, or NOPASSWD accounts with
// privileged_user.
var DefaultPrivilegedGroups = []string{"root", "docker", "lxd", "libvirt", "disk", "shadow", "staff"}

// DefaultUIDMin is the first ordinary user's uid where /etc/login.defs
// doesn't say.
const DefaultUIDMin = 1000

// privileged says why an account is privileged, or "" if it isn't: uid 0,
// a system account (uid below UIDMin), a member of a privileged group, or
// listed as a privileged user.
func (c *Config) privileged(a *Account) string {
	uidMin := c.UIDMin
	if uidMin == 0 {
		uidMin = DefaultUIDMin
	}
	switch {
	case a.UID == 0:
		return "uid 0"
	case a.UID < uidMin:
		return fmt.Sprintf("system account, uid %d below %d", a.UID, uidMin)
	case slices.Contains(c.PrivilegedUsers, a.Name):
		return "listed as a privileged_user"
	}
	groups := c.PrivilegedGroups
	if groups == nil {
		groups = DefaultPrivilegedGroups
	}
	for _, g := range a.Groups {
		if slices.Contains(groups, g) {
			return "member of " + g
		}
	}
	return ""
}

// ErrPrivilegedCertificate is the rejection of an ordinary certificate for a
// login that needs the privileged one. shoossh offers that one second, so
// ssh usually goes on to it: unless the token lacks the role, or the
// person's privileged_requests setting rejects them.
var ErrPrivilegedCertificate = errors.New("needs the privileged certificate")

// checkAccount applies the host's restrictions on which accounts shoossh
// may log in to: login_group, and for privileged accounts the privileged
// certificate, which lists sshcert.PrivilegedPrincipal, and the
// sshcert.PrivilegedRole role.
//
// The principal is the client's side of the contract: shoossh offers that
// certificate only to someone whose token holds the privileged role, and
// asks them before each use. The certificate is signed by the person's own
// key, so a changed client could list the principal anyway: the role,
// which Entra signs, is what the host relies on.
//
// grantRequires is a grant's privilege="required": the login then counts as
// privileged whatever the account.
func (v *Verifier) checkAccount(user, identity string, c *Claims, principals []string, grantRequires bool) (privileged string, elevated bool, err error) {
	cfg := v.Config
	a := v.Account
	if a == nil || a.Name != user {
		return "", false, fmt.Errorf("couldn't look up the account %s, to tell whether it's privileged", user)
	}
	if len(cfg.LoginGroups) > 0 && !slices.ContainsFunc(a.Groups, func(g string) bool { return slices.Contains(cfg.LoginGroups, g) }) {
		return "", false, fmt.Errorf("%s isn't in the group %s, so shoossh may not log in to it", user, strings.Join(cfg.LoginGroups, " or "))
	}
	privileged = cfg.privileged(a)
	if grantRequires && privileged == "" {
		privileged = "the grant requires privileged access"
	}
	elevated = slices.Contains(principals, sshcert.PrivilegedPrincipal)
	if privileged == "" {
		return "", elevated, nil
	}
	if !elevated {
		return "", false, fmt.Errorf("%w: %s is a privileged account (%s), and this certificate, for %s, doesn't list %s",
			ErrPrivilegedCertificate, user, privileged, identity, sshcert.PrivilegedPrincipal)
	}
	if !slices.Contains(c.Roles, sshcert.PrivilegedRole) {
		return "", false, fmt.Errorf("%s is a privileged account (%s); logging in to it needs the %s role, which %s doesn't hold (token roles: %s)",
			user, privileged, sshcert.PrivilegedRole, identity, describeRoles(c.Roles))
	}
	return privileged, elevated, nil
}
