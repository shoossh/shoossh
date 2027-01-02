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
	"strconv"
	"strings"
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
(sudo, say), which must run as root. It finds the SSH agent that person
is using (SSH_AUTH_SOCK, forwarded with ssh -A or local), and checks a
shoossh certificate from it as an SSH login to the same account would be
checked, using verifier.conf. The agent must sign a fresh challenge, naming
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
	_, uid, err := authid.Lookup(name)
	if err != nil {
		return "", fmt.Errorf("PAM_USER %s: %w", name, err)
	}

	// 1. As root: which agent is the person using? Only a program they
	// started themselves is asked, so this never answers for anyone else.
	sock, err := callerAgentSocket(os.Getppid(), uid)
	if err != nil || sock == "" {
		return "", fmt.Errorf("no SSH agent: %v", err) // nothing to say: the password prompt follows
	}

	// 2. As the user: connect. The socket's path is the user's choice, so
	// root mustn't open it for them.
	if err := syscall.Setresuid(-1, uid, -1); err != nil {
		return "", err
	}
	conn, dialErr := net.DialTimeout("unix", sock, 2*time.Second)
	if err := syscall.Setresuid(-1, 0, -1); err != nil {
		return "", err
	}
	if dialErr != nil {
		return "", dialErr
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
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
	res, err := newVerifier(cfg, logger, who).CheckPAM(ctx, req, sshagent.NewClient(conn))
	if err != nil {
		logger.Printf("PAM DENY %s: %v%s", who, err, tokenDetails(err))
		return pamReason(service, err), err
	}
	logger.Printf("PAM ALLOW %s privileged=%t tid=%s oid=%s upn=%s scp=%q roles=%q rule=%q token_expires=%s",
		who, cfg.PrivilegedService(service), res.Identity.Tenant, res.Identity.Object, res.Name, strings.Join(res.Scopes, " "), strings.Join(res.Roles, " "), res.Rule,
		res.Expires.UTC().Format(time.RFC3339))
	return service + " approved for " + res.Name, nil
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

// callerAgentSocket returns SSH_AUTH_SOCK from the environment of the
// program that ran pam_exec, which ran this, such as sudo. pam_exec passes
// only PAM's environment, so it's read from /proc, which needs root, as
// the program runs as root. The program must have been started by uid,
// the PAM user: that is what makes the answer only ever about the person
// asking, never another account.
func callerAgentSocket(pid, uid int) (string, error) {
	proc := "/proc/" + strconv.Itoa(pid)
	status, err := os.ReadFile(proc + "/status")
	if err != nil {
		return "", err
	}
	if ruid, ok := realUID(status); !ok || ruid != uid {
		return "", errors.New("the program asking PAM wasn't started by PAM_USER")
	}
	env, err := os.ReadFile(proc + "/environ")
	if err != nil {
		return "", err
	}
	return envValue(env, "SSH_AUTH_SOCK"), nil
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
