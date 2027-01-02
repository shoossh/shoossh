package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/cli"
	"github.com/shoossh/shoossh/internal/sshcert"
	"github.com/shoossh/shoossh/internal/verify"
)

func newVerifyCmd() *cli.Command {
	var (
		configPath  string
		checkConfig bool
		connection  string
	)
	cmd := &cli.Command{
		Use:   "verify <user> <key> <key-type>",
		Short: "Check a shoossh SSH certificate (run by sshd as AuthorizedKeysCommand)",
		Long: `Check a shoossh SSH certificate offered for a login. sshd runs this as its
AuthorizedKeysCommand; add to sshd_config:

    AuthorizedKeysCommand /usr/bin/shoossh-verifier verify --connection %C %u %k %t
    AuthorizedKeysCommandUser shoossh

--connection %C (optional) passes the connection's addresses, so the log
says where each login came from. It needs OpenSSH 9.4 or later: older sshd
doesn't know %C, and fails every login that offers a key.

For a certificate whose Entra token is valid, bound to the certificate's key
and granted a login as <user>, it prints a cert-authority line for sshd.

Grants name an Entra user by tenant ID and object ID: allow lines in
/etc/shoossh/authorized_identities.d/*.conf, and the user's own
~/.shoossh/authorized_identities. With gecos_identities on, a grant can name
a Unix group instead, as %<group>: the people its members' accounts belong to.
The verifier never runs as root; it reads
private home directories by running 'shoossh-verifier read-identities' as root,
which sudo lets the shoossh user do, and which does nothing else. Otherwise it prints nothing. Decisions are logged to stderr and to
the log file named in the configuration.

The configuration file and its folder must belong to root and not be writable
by anyone else; otherwise every login is rejected.

With --check-config, it only reads the configuration and reports any error.`,
		Args: func(cmd *cli.Command, args []string) error {
			if checkConfig {
				return cli.NoArgs(cmd, args)
			}
			return cli.ExactArgs(3)(cmd, args)
		},
		RunE: func(cmd *cli.Command, args []string) error {
			cfg, err := verify.LoadConfig(configPath)
			if err != nil {
				if !checkConfig && strings.HasSuffix(args[2], "-cert-v01@openssh.com") {
					logConfigError(cmd.ErrOrStderr(), configPath, "user="+args[0], err)
				}
				return err
			}
			if checkConfig {
				printConfigSummary(cmd.OutOrStdout(), configPath, cfg)
				return nil
			}
			user, keyB64, keyType := args[0], args[1], args[2]
			if !strings.HasSuffix(keyType, "-cert-v01@openssh.com") {
				return nil // not a shoossh certificate: let sshd try its other key sources
			}
			logger := verifyLogger(cmd.ErrOrStderr(), cfg.LogPath)
			// who starts every log line: the account, and where from.
			who := "user=" + user
			if connection != "" {
				who += " from=" + clientAddress(connection)
			}
			if os.Geteuid() == 0 {
				// Nothing here needs root; reading private home
				// directories is read-identities' job.
				logger.Printf("DENY %s: the verifier must not run as root; set AuthorizedKeysCommandUser shoossh", who)
				return errors.New("denied")
			}

			v := newVerifier(cfg, logger, who)
			res, err := v.Check(cmd.Context(), user, keyType, keyB64)
			switch {
			case errors.Is(err, verify.ErrNotShoossh):
				return nil // not ours: let sshd try its other key sources
			case errors.Is(err, verify.ErrPrivilegedCertificate):
				// Not a rejection of the person: ssh goes on to the
				// privileged certificate, if the agent offers it.
				logger.Printf("NOTE %s: %v; ssh tries the privileged certificate next, if shoossh offers it%s", who, err, tokenDetails(err))
				return errors.New("denied")
			case err != nil:
				logger.Printf("DENY %s: %v%s", who, err, tokenDetails(err))
				return errors.New("denied")
			}
			if res.Note != "" {
				logger.Printf("NOTE %s tid=%s oid=%s: %s", who, res.Identity.Tenant, res.Identity.Object, res.Note)
			}
			privileged := ""
			if res.Privileged != "" {
				privileged = fmt.Sprintf(" privileged=%q", res.Privileged)
			}
			if res.Elevated {
				privileged += " elevated=yes"
			}
			logger.Printf("ALLOW %s tid=%s oid=%s upn=%s scp=%q roles=%q rule=%q%s token_expires=%s",
				who, res.Identity.Tenant, res.Identity.Object, res.Name, strings.Join(res.Scopes, " "),
				strings.Join(res.Roles, " "), res.Rule, privileged, res.Expires.UTC().Format(time.RFC3339))
			_, err = fmt.Fprintln(cmd.OutOrStdout(), res.Line)
			return err
		},
	}
	cmd.Flags().StringVar(&configPath, "config", verify.DefaultConfigPath, "verifier configuration file")
	cmd.Flags().BoolVar(&checkConfig, "check-config", false, "check the configuration file and exit")
	cmd.Flags().StringVar(&connection, "connection", "", "the connection's endpoints, from sshd's %C token, to log where a login came from")
	return cmd
}

// newVerifier returns a verifier that looks up the account's grants and
// details only once the token has passed: these run sudo and the root
// helper, and NSS lookups, which a stranger's certificate shouldn't
// trigger. Notes go to logger, after who.
func newVerifier(cfg *verify.Config, logger *log.Logger, who string) *verify.Verifier {
	for _, w := range cfg.Warnings {
		logger.Printf("%s %s", who, w)
	}
	v := verify.New(cfg)
	v.Keys.Warn = func(format string, a ...any) { logger.Printf("%s %s", who, fmt.Sprintf(format, a...)) }
	v.Lookup = func(ctx context.Context, user string) ([]verify.UserRule, *verify.Account) {
		rules, notes := userRules(ctx, cfg, user)
		if cfg.GECOSIdentities {
			rule, note := gecosRule(cfg, user)
			if rule != nil {
				rules = append(rules, *rule)
			}
			if note != "" {
				notes = append(notes, note)
			}
		}
		rules, groupNotes := expandGroups(cfg, user, rules)
		notes = append(notes, groupNotes...)
		account, err := lookupAccount(cfg, user)
		if err != nil {
			notes = append(notes, "account lookup: "+err.Error())
		}
		for _, n := range notes {
			logger.Printf("%s %s", who, n)
		}
		return rules, account
	}
	return v
}

func printConfigSummary(out io.Writer, path string, c *verify.Config) {
	fmt.Fprintf(out, "%s is valid.\n", path)
	fmt.Fprintf(out, "  tenant:     %s\n", c.Tenant)
	fmt.Fprintf(out, "  audiences:  %s\n", strings.Join(c.Audiences, ", "))
	if len(c.Clients) > 0 {
		fmt.Fprintf(out, "  clients:    %s\n", strings.Join(c.Clients, ", "))
	}
	fmt.Fprintf(out, "  scope:      %s for SSH logins, %s for PAM\n", c.Scope, c.PAMScope)
	if len(c.Allow) == 0 {
		fmt.Fprintln(out, "  allow:      none")
	}
	for _, r := range c.Allow {
		extra := ""
		if r.Options.PrivilegeRequired {
			extra = ", only with the privileged certificate"
		}
		if r.File != "" {
			extra += ", from " + filepath.Base(r.File)
		}
		if r.Group != "" {
			fmt.Fprintf(out, "  allow:      group %s as %s%s\n", r.Group, r.Principal, extra)
			continue
		}
		fmt.Fprintf(out, "  allow:      %s (%s) as %s%s\n", r.Identity, r.UPN, r.Principal, extra)
	}
	if len(c.LoginGroups) > 0 {
		fmt.Fprintf(out, "  accounts:   only members of %s\n", strings.Join(c.LoginGroups, " or "))
	}
	{
		groups := c.PrivilegedGroups
		if groups == nil {
			groups = verify.DefaultPrivilegedGroups
		}
		uidMin := c.UIDMin
		if uidMin == 0 {
			uidMin, _ = authid.UIDMin(loginDefs)
		}
		if uidMin == 0 {
			uidMin = verify.DefaultUIDMin
		}
		fmt.Fprintf(out, "  privileged: need the privileged certificate (principal %s) and the role %s; privileged means uid 0, uid below %d, groups %s",
			sshcert.PrivilegedPrincipal, sshcert.PrivilegedRole, uidMin, strings.Join(groups, " "))
		if len(c.PrivilegedUsers) > 0 {
			fmt.Fprintf(out, ", or %s", strings.Join(c.PrivilegedUsers, " "))
		}
		fmt.Fprintln(out)
	}
	services := c.PrivilegedServices
	if len(services) == 0 {
		services = verify.DefaultPrivilegedServices
	}
	fmt.Fprintf(out, "  PAM:        %s need the privileged certificate and the role %s; other services, the login rules\n",
		strings.Join(services, " "), sshcert.PrivilegedRole)
	if c.TIDOIDMatchOnly {
		fmt.Fprintf(out, "  UPN check:  on; tokens with the role %s may log in on tenant and object ID alone (tid_oid_match_only)\n", sshcert.TIDOIDMatchOnlyRole)
	} else {
		fmt.Fprintln(out, "  UPN check:  on, for everyone (tid_oid_match_only no)")
	}
	if c.IdentitiesDir == "none" {
		fmt.Fprintln(out, "  grants:     off (identities_dir none)")
	} else {
		fmt.Fprintf(out, "  grants:     allow lines in %s/*.conf\n", c.IdentitiesDir)
	}
	for _, w := range c.Warnings {
		fmt.Fprintf(out, "  warning:    %s\n", w)
	}
	if c.GECOSIdentities {
		fillLoginDefs(c)
		fmt.Fprintf(out, "  GECOS:      grants from tid= oid= upn= in each account's GECOS other field, for uids %s\n", c.GECOSRange())
	}
	printGroups(out, c)
	if c.AuthorizedIdentities {
		fmt.Fprintf(out, "  per-user:   ~/.shoossh/authorized_identities, read through sudo %s %s\n", self, readIdentitiesCmd)
	} else {
		fmt.Fprintln(out, "  per-user:   off")
	}
}

// logConfigError logs that a request was rejected because the configuration
// can't be used. sshd and PAM drop the error itself, and the log it names
// can't be known, so this goes to the packages' log.
func logConfigError(stderr io.Writer, configPath, who string, err error) {
	if configPath == verify.DefaultConfigPath {
		verifyLogger(stderr, verify.DefaultLogPath).Printf("DENY %s: configuration: %v", who, err)
	}
}

func verifyLogger(stderr io.Writer, path string) *log.Logger {
	w := stderr
	if path != "" {
		if f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640); err == nil {
			w = io.MultiWriter(stderr, f) // closed when the process exits
		} else {
			fmt.Fprintf(stderr, "shoossh verify: can't open log %s: %v\n", path, err)
		}
	}
	return log.New(w, "shoossh verify: ", log.LstdFlags)
}

// lookupPasswd finds an account's passwd entry; a variable for tests.
var lookupPasswd = authid.Passwd

// gecosRule reads the grant in user's GECOS field, for gecos_identities.
// note says why there is none, for the log, when that's worth saying.
func gecosRule(cfg *verify.Config, user string) (*verify.UserRule, string) {
	e, err := lookupPasswd(user)
	if err != nil {
		return nil, "GECOS: " + err.Error()
	}
	return gecosRuleOf(cfg, user, e)
}

// gecosRuleOf is gecosRule, for a passwd entry already looked up.
func gecosRuleOf(cfg *verify.Config, user string, e authid.Entry) (*verify.UserRule, string) {
	fillLoginDefs(cfg)
	if r := cfg.GECOSRange(); !r.Contains(e.UID) {
		if _, ok, _ := verify.GECOSRule(user, e.GECOS); ok {
			return nil, fmt.Sprintf("the GECOS grant of %s is ignored: its uid %d is outside gecos_uid_range %s", user, e.UID, r)
		}
		return nil, ""
	}
	rule, ok, err := verify.GECOSRule(user, e.GECOS)
	switch {
	case err != nil:
		return nil, err.Error() + "; ignored"
	case !ok:
		return nil, ""
	case rule.Identity.Tenant != cfg.Tenant:
		return nil, fmt.Sprintf("the GECOS of %s names tenant %s, but this verifier only accepts %s; ignored", user, rule.Identity.Tenant, cfg.Tenant)
	}
	return &rule, ""
}

// loginDefs is where UID_MIN comes from; a variable for tests.
var loginDefs = "/etc/login.defs"

// fillUIDMin takes UID_MIN from login.defs, unless the configuration set
// privileged_uid_below.
func fillUIDMin(cfg *verify.Config) {
	if cfg.UIDMin == 0 {
		if uid, ok := authid.UIDMin(loginDefs); ok {
			cfg.UIDMin = uid
		}
	}
}

// fillLoginDefs takes UID_MIN and UID_MAX from login.defs, for the
// default gecos_uid_range.
func fillLoginDefs(cfg *verify.Config) {
	cfg.LoginDefsUIDs.Min, _ = authid.UIDMin(loginDefs)
	cfg.LoginDefsUIDs.Max, _ = authid.UIDMax(loginDefs)
}

// lookupAccount finds the uid and groups of the account being logged in
// as, for login_group and privileged accounts, and fills in UID_MIN.
func lookupAccount(cfg *verify.Config, user string) (*verify.Account, error) {
	fillUIDMin(cfg)
	_, uid, err := authid.Lookup(user)
	if err != nil {
		return nil, err
	}
	groups, err := authid.Groups(user)
	if err != nil {
		return nil, err
	}
	return &verify.Account{Name: user, UID: uid, Groups: groups}, nil
}

// clientAddress picks the client's address and port out of sshd's %C:
// "<server-addr> <server-port> <client-addr> <client-port>". OpenSSH's
// manual lists the client first, but sshd sends the server's end first;
// tested with OpenSSH 10.0. Anything unexpected is logged quoted, as is.
func clientAddress(c string) string {
	f := strings.Fields(c)
	if len(f) == 4 {
		ip := net.ParseIP(f[2])
		port, err := strconv.Atoi(f[3])
		if ip != nil && err == nil && port > 0 && port < 65536 {
			return net.JoinHostPort(ip.String(), f[3])
		}
	}
	if len(c) > 100 {
		c = c[:100]
	}
	return strconv.Quote(c)
}

// tokenDetails is what a rejected token held, for the log: only for a
// token Entra signed, so the log never repeats claims nobody vouched for.
func tokenDetails(err error) string {
	var d *verify.TokenDenied
	if errors.As(err, &d) && d.Claims != nil {
		return "; token " + d.Claims.Describe()
	}
	return ""
}
