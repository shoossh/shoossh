//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/cli"
	"github.com/shoossh/shoossh/internal/sshcert"
	"github.com/shoossh/shoossh/internal/verify"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// pamAuthTimeout bounds the whole check, a pop-up on the user's computer
// included, so the PAM service never hangs on it.
const pamAuthTimeout = 45 * time.Second

func newPAMAuthCmd() *cli.Command {
	var configPath string
	cmd := &cli.Command{
		Use:   "pam-auth",
		Short: "Let a PAM service, such as sudo, accept a shoossh pass instead of a password (run by pam_exec)",
		Long: `Check, for a PAM service, the shoossh pass of the person authenticating.
The shoossh-pam package adds this to /etc/pam.d/sudo and /etc/pam.d/sudo-i:

    auth sufficient pam_exec.so quiet seteuid stdout /usr/bin/shoossh-verifier pam-auth

and other services can have the same line. It answers only for the person
asking: the PAM user must be the one who started the program asking PAM
(sudo, say), which must run as root. It uses the SSH agent in that person's
SSH_AUTH_SOCK, forwarded with ssh -A or local. If that's not set or isn't a
shoossh agent, such as a desktop's keyring, it uses their own shoossh agent
on this computer. It checks a shoossh certificate from the agent as an SSH
login to the same account would be checked, using verifier.conf. The agent must sign a fresh challenge, naming
the host, the service and the account, with the certificate's key, which
it does as the person's settings say, perhaps after a pop-up.

A service that raises rights (privileged_service, or sudo and sudo-i) also
needs the privileged certificate (listing shoossh-privileged), with a
token holding the access.privileged role.

It exits 0 if all of that passes, so the service goes ahead without a
password, and 1 otherwise, so PAM asks for the password as usual. It reads
the calling program's environment as root, connects to the agent as the
user, and checks the token as the shoossh user, like 'shoossh-verifier verify'.`,
		Args: cli.NoArgs,
		// Its own messages are its output; usage text would only confuse.
		RunE: func(cmd *cli.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), pamAuthTimeout)
			defer cancel()
			msg, err := pamAuth(ctx, configPath)
			if msg != "" {
				fmt.Fprintln(cmd.OutOrStdout(), "shoossh: "+msg)
			}
			if err != nil {
				os.Exit(1)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", verify.DefaultConfigPath, "verifier configuration file")
	return cmd
}

// pamAuth does the check, returning a line for the user, if any, and
// whether the service may go ahead (err == nil).
func pamAuth(ctx context.Context, configPath string) (msg string, err error) {
	if t := os.Getenv("PAM_TYPE"); t != "auth" {
		return "", fmt.Errorf("PAM_TYPE is %q; pam-auth only answers auth", t)
	}
	service := os.Getenv("PAM_SERVICE")
	if !authid.ValidUser(service) {
		return "", fmt.Errorf("PAM_SERVICE %q isn't a service name", service)
	}
	name := os.Getenv("PAM_USER")
	if !authid.ValidUser(name) {
		return "", fmt.Errorf("PAM_USER %q isn't a user name", name)
	}
	if os.Geteuid() != 0 {
		return "", errors.New("pam-auth needs root: give pam_exec the seteuid option, in a service that runs as root")
	}
	// Through NSS (getent), as the verifier does: os/user, built without
	// cgo, reads only /etc/passwd, and misses LDAP and SSSD accounts.
	home, uid, err := authid.Lookup(name)
	if err != nil {
		return "", fmt.Errorf("PAM_USER %s: %w", name, err)
	}

	// 1. As root: which agents may the person be using? Only a program they
	// started themselves is asked, so this never answers for anyone else.
	env, err := callerEnviron(os.Getppid(), uid)
	if err != nil {
		return "", fmt.Errorf("no SSH agent: %w", err) // nothing to say: the password prompt follows
	}

	// 2. As the user: connect. The sockets' paths are the user's choice, so
	// root mustn't open them for them.
	if err := syscall.Setresuid(-1, uid, -1); err != nil {
		return "", err
	}
	conns, dialErr := dialAgents(agentSockets(env, home))
	if err := syscall.Setresuid(-1, 0, -1); err != nil {
		return "", err
	}
	if len(conns) == 0 {
		return "", fmt.Errorf("no SSH agent: %w", dialErr)
	}
	var agents []verify.PAMAgent
	for _, conn := range conns {
		defer conn.Close()
		agents = append(agents, newPAMAgent(ctx, conn))
	}

	// 3. Still root: sign the challenges with the host's key, so the agent
	// knows which host asks. The key isn't kept past this point.
	host, _ := os.Hostname()
	challenge, err := hostChallenges(hostKeyDir, host, service, name)
	if err != nil {
		return "", err
	}

	// 4. As the shoossh user, for good: check, as the verifier does.
	if err := dropTo("shoossh"); err != nil {
		return "", err
	}
	who := "service=" + service + " user=" + name
	cfg, err := verify.LoadConfig(configPath)
	if err != nil {
		logConfigError(io.Discard, configPath, who, err)
		return "", err
	}
	logger := verifyLogger(io.Discard, cfg.LogPath)
	req := verify.PAMRequest{Service: service, User: name, Host: host, Challenge: challenge}
	res, err := checkAgents(ctx, newVerifier(cfg, logger, who), req, agents)
	if err != nil {
		logger.Printf("PAM DENY %s: %v%s", who, err, tokenDetails(err))
		return pamReason(service, err), err
	}
	logger.Printf("PAM ALLOW %s privileged=%t tid=%s oid=%s upn=%s scp=%q roles=%q rule=%q token_expires=%s",
		who, cfg.PrivilegedService(service), res.Identity.Tenant, res.Identity.Object, res.Name, strings.Join(res.Scopes, " "), strings.Join(res.Roles, " "), res.Rule,
		res.Expires.UTC().Format(time.RFC3339))
	return service + " approved for " + res.Name, nil
}

// agentAnswerTimeout is how long an agent has to list its PAM
// certificates, which takes no pop-up.
const agentAnswerTimeout = 5 * time.Second

// pamAgent is an agent at the other end of a connection. One that hangs up
// or doesn't answer when asked for its PAM certificates isn't shoossh.
type pamAgent struct {
	sshagent.ExtendedAgent
	conn     *watchedConn
	deadline time.Time // for the whole check
}

func newPAMAgent(ctx context.Context, conn net.Conn) *pamAgent {
	w := &watchedConn{Conn: conn}
	a := &pamAgent{ExtendedAgent: sshagent.NewClient(w), conn: w}
	a.deadline, _ = ctx.Deadline()
	conn.SetDeadline(a.deadline)
	return a
}

func (a *pamAgent) Extension(name string, contents []byte) ([]byte, error) {
	limit := time.Now().Add(agentAnswerTimeout)
	if !a.deadline.IsZero() && a.deadline.Before(limit) {
		limit = a.deadline
	}
	a.conn.SetDeadline(limit)
	defer a.conn.SetDeadline(a.deadline)
	reply, err := a.ExtendedAgent.Extension(name, contents)
	if err != nil && a.conn.failed.Load() {
		return nil, fmt.Errorf("%w: it didn't answer (%v)", verify.ErrAgentNotShoossh, err)
	}
	return reply, err
}

// watchedConn notes whether reading or writing failed, which tells an agent
// that didn't answer from one that answered with an error.
type watchedConn struct {
	net.Conn
	failed atomic.Bool
}

func (c *watchedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.failed.Store(true)
	}
	return n, err
}

func (c *watchedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.failed.Store(true)
	}
	return n, err
}

// checkAgents asks the first of agents that is a shoossh agent. Its answer
// is final: a refusal at its pop-up, or its being locked, never leads to
// asking another.
func checkAgents(ctx context.Context, v *verify.Verifier, req verify.PAMRequest, agents []verify.PAMAgent) (res *verify.Result, err error) {
	for _, a := range agents {
		if res, err = v.CheckPAM(ctx, req, a); !errors.Is(err, verify.ErrAgentNotShoossh) {
			break
		}
	}
	return res, err
}

// pamReason is what to tell the user when shoossh can't approve, before
// PAM asks for the password: only the cases they can act on.
func pamReason(service string, err error) string {
	s := err.Error()
	switch {
	case errors.Is(err, verify.ErrPrivilegedCertificate):
		return "shoossh didn't offer a privileged certificate: you need the access.privileged role, and privileged requests not rejected in its Settings"
	case strings.Contains(s, "role"):
		return service + " without a password needs the access.privileged role"
	case strings.Contains(s, "didn't sign"):
		return service + " wasn't approved in shoossh"
	}
	return ""
}

// hostKeyDir holds sshd's host keys.
const hostKeyDir = "/etc/ssh"

// hostKeyFiles are tried in order for the key that signs: the first that
// loads signs, and the public halves of all of them are listed.
var hostKeyFiles = []string{"ssh_host_ed25519_key", "ssh_host_ecdsa_key", "ssh_host_rsa_key"}

// hostChallenges makes, now, the challenges CheckPAM may ask for: two of
// each kind, one per certificate it may try, each with its own nonce and
// signed by the host's key. With no host key to read, they name none,
// and the agent can't tell which host asks beyond the name given.
func hostChallenges(dir, host, service, user string) (func(bool) ([]byte, error), error) {
	var signer ssh.Signer
	var pubs []ssh.PublicKey
	for _, name := range hostKeyFiles {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		s, err := ssh.ParsePrivateKey(b)
		clear(b)
		if err != nil {
			continue
		}
		if signer == nil {
			signer = s
		} else {
			pubs = append(pubs, s.PublicKey())
		}
	}
	made := map[bool][][]byte{}
	for _, privileged := range []bool{false, true} {
		for range 2 {
			nonce := make([]byte, 32)
			if _, err := rand.Read(nonce); err != nil {
				return nil, err
			}
			c := sshcert.PAMChallenge{Host: host, Service: service, User: user, Privileged: privileged, Nonce: nonce}
			data := c.Marshal()
			if signer != nil {
				var err error
				if data, err = c.SignedBy(signer, pubs...); err != nil {
					return nil, err
				}
			}
			made[privileged] = append(made[privileged], data)
		}
	}
	return func(privileged bool) ([]byte, error) {
		q := made[privileged]
		if len(q) == 0 {
			return nil, errors.New("no challenge left")
		}
		made[privileged] = q[1:]
		return q[0], nil
	}, nil
}

// agentSockets are the sockets of the agents to try, in order: the one in
// SSH_AUTH_SOCK, then the person's own shoossh agent on this computer, in
// the folder the shoossh command would use in env.
func agentSockets(env []byte, home string) []string {
	dir := envValue(env, "SHOOSSH_DIR")
	if dir == "" {
		config := envValue(env, "XDG_CONFIG_HOME")
		if !filepath.IsAbs(config) {
			config = filepath.Join(home, ".config")
		}
		dir = filepath.Join(config, "shoossh")
	}
	var socks []string
	for _, s := range []string{envValue(env, "SSH_AUTH_SOCK"), filepath.Join(dir, "agent.sock")} {
		if filepath.IsAbs(s) && !slices.Contains(socks, s) {
			socks = append(socks, s)
		}
	}
	return socks
}

// dialAgents connects to the sockets that answer, in order. The error is
// why the last one that didn't couldn't be reached.
func dialAgents(socks []string) (conns []net.Conn, err error) {
	for _, s := range socks {
		c, dialErr := net.DialTimeout("unix", s, 2*time.Second)
		if dialErr != nil {
			err = dialErr
			continue
		}
		conns = append(conns, c)
	}
	return conns, err
}

// callerEnviron returns the environment of the program that ran pam_exec, which ran this, such as sudo. pam_exec passes
// only PAM's environment, so it's read from /proc, which needs root, as
// the program runs as root. The program must have been started by uid,
// the PAM user: that is what makes the answer only ever about the person
// asking, never another account.
func callerEnviron(pid, uid int) ([]byte, error) {
	proc := "/proc/" + strconv.Itoa(pid)
	status, err := os.ReadFile(proc + "/status")
	if err != nil {
		return nil, err
	}
	if ruid, ok := realUID(status); !ok || ruid != uid {
		return nil, errors.New("the program asking PAM wasn't started by PAM_USER")
	}
	return os.ReadFile(proc + "/environ")
}

// realUID reads the real uid from /proc/<pid>/status.
func realUID(status []byte) (int, bool) {
	for _, line := range bytes.Split(status, []byte("\n")) {
		if f := strings.Fields(string(line)); len(f) >= 2 && f[0] == "Uid:" {
			uid, err := strconv.Atoi(f[1])
			return uid, err == nil
		}
	}
	return 0, false
}

// envValue finds name in a NUL-separated environment.
func envValue(env []byte, name string) string {
	for _, kv := range bytes.Split(env, []byte{0}) {
		if k, v, ok := bytes.Cut(kv, []byte("=")); ok && string(k) == name {
			return string(v)
		}
	}
	return ""
}

// dropTo makes the process run as account, with no way back to root.
func dropTo(account string) error {
	u, err := user.Lookup(account)
	if err != nil {
		return fmt.Errorf("the %s user: %w", account, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return err
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return errors.New("still root after dropping privileges")
	}
	return nil
}
