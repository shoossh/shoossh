package main

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/cli"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/secret"
	"github.com/shoossh/shoossh/internal/session"
	"github.com/shoossh/shoossh/internal/sshcert"
	"github.com/shoossh/shoossh/internal/tray"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func (g *globalFlags) agentStatusPath() string { return filepath.Join(g.dir, "agent-status.json") }

func newAgentCmd(g *globalFlags) *cli.Command {
	var opts agentOptions
	cmd := &cli.Command{
		Use:   "agent",
		Short: "Run the shoossh SSH agent, renewing the certificate automatically",
		Long: `Run an SSH agent that offers a shoossh certificate and renews it before it
expires. Sign in with 'shoossh login' (or from the tray) while it runs; the
agent then gets a fresh PoP access token and certificate shortly before each
one expires, for as long as the refresh token lasts.

The sign-in is kept only in the agent's memory, never on disk, so it is
gone when the agent stops: sign in again after a restart. If it stops
working, the agent waits for a new sign-in and carries on.

The key never leaves the agent: ssh asks the agent to sign each login.

Point ssh at the agent:
  Windows:  the tray sets SSH_AUTH_SOCK to the agent's pipe,
            \\.\pipe\shoossh-agent-<your SID>; 'shoossh status' shows it
  Linux:    export SSH_AUTH_SOCK=<socket shown at startup>`,
		RunE: func(cmd *cli.Command, _ []string) error {
			logger := log.New(cmd.ErrOrStderr(), "shoossh agent: ", log.LstdFlags)
			return runAgent(cmd.Context(), g, opts, logger, func(address string, _ *agent.Renewer) {
				fmt.Fprintf(cmd.OutOrStdout(), "SSH_AUTH_SOCK=%s\n", address)
			}, nil)
		},
	}
	addAgentFlags(cmd, &opts)
	return cmd
}

type agentOptions struct {
	address string
	margin  time.Duration
	pageant bool
	window  bool
	confirm string // --confirm: all, forwarded or none
}

func addAgentFlags(cmd *cli.Command, o *agentOptions) {
	f := cmd.Flags()
	f.StringVar(&o.address, "socket", "", `agent address: a named pipe on Windows (default \\.\pipe\shoossh-agent-<your SID>), a Unix socket elsewhere`)
	f.DurationVar(&o.margin, "renew-before", 15*time.Minute, "how long before the certificate expires to renew it")
	f.BoolVar(&o.pageant, "pageant", true, "on Windows, also answer PuTTY and other Pageant clients on Pageant's named pipe, unless a real Pageant is running")
	f.BoolVar(&o.window, "pageant-window", false, "on Windows, also answer Pageant's older window interface, which any program on the desktop could pose as")
	f.StringVar(&o.confirm, "confirm", "", "ask with a pop-up before signing: all, forwarded-or-unspecified, forwarded or none; the stricter of this and the settings applies")
}

// runAgent serves the agent and renews its certificate until ctx is
// cancelled. ready is called once it is listening; onStatus, if set, after
// every renewal attempt.
func runAgent(ctx context.Context, g *globalFlags, o agentOptions, logger *log.Logger,
	ready func(address string, r *agent.Renewer), onStatus func(agent.Status)) error {
	key, err := openKey(g)
	if err != nil {
		return fmt.Errorf("load key (run 'shoossh login' first): %w", err)
	}
	a, err := agent.New(key)
	if err != nil {
		return err
	}
	a.WatchKeys(func(msg string) { logger.Printf("%s", msg) }) // ssh-add's changes
	if err := secret.HardenProcess(); err != nil {
		logger.Printf("couldn't protect the agent's memory from other processes: %v", err)
	}
	floor, err := agent.ParseConfirmMode(o.confirm)
	if err != nil {
		return err
	}
	priv := &privilege{}
	r := &agent.Renewer{Agent: a, Margin: o.margin}         // the rest is set below
	keepConfirmMode(ctx, g, a, floor, priv, logger, r.Kick) // before listening
	serveLock(g, a, logger)                                 // before listening
	a.SetSignLog(signLogger(logger))
	a.SetBindLog(bindLogger(logger))
	a.SetAlwaysHosts(hostsFile(g.hostsPath()))
	holder := &tokenHolder{g: g, margin: o.margin, logf: logger.Printf}
	holder.serveExtensions(ctx, a)
	address := o.address
	if address == "" {
		address = agent.DefaultAddress(g.dir)
	}
	l, err := agent.Listen(address)
	if err != nil {
		return err
	}
	defer l.Close()
	go serve(ctx, l, a.Conn, logger)
	// The control socket, for shoossh's own commands and the tray: signing
	// in and out, privileged access, access tokens. It's never in
	// SSH_AUTH_SOCK, so ssh -A and PuTTY never forward it to a server.
	control := agent.ControlAddress(g.dir)
	cl, err := agent.Listen(control)
	if err != nil {
		return err
	}
	defer cl.Close()
	go serve(ctx, cl, a.Control, logger)
	if o.pageant && runtime.GOOS == "windows" {
		names, err := agent.PageantPipeNames()
		if err != nil {
			logger.Printf("Pageant pipe: %v", err)
		}
		for _, name := range names {
			pl, err := agent.Listen(name)
			if err != nil {
				// Created first-come: a real Pageant has it already.
				logger.Printf("not answering PuTTY on %s: %v", name, err)
				continue
			}
			defer pl.Close()
			go serve(ctx, pl, a.Conn, logger)
			logger.Printf("answering PuTTY as Pageant on %s", name)
		}
	}
	if o.window && runtime.GOOS == "windows" {
		go func() {
			if err := agent.ServePageantWindow(ctx, a); err != nil {
				logger.Printf("Pageant window: %v", err)
			}
		}()
	}

	logger.Printf("listening on %s", address)
	if had, err := session.RemoveOld(g.dir); err != nil {
		logger.Printf("couldn't remove the session file of an earlier version: %v", err)
	} else if had {
		logger.Printf("removed the session file of an earlier version: the sign-in is now kept only in memory")
	}

	pid := os.Getpid()
	last := agent.State("")
	r.Issue = issuer(holder, priv, privilegedRole(), logger)
	r.OnStatus = func(s agent.Status) {
		s.Socket, s.ControlSocket, s.PID = address, control, pid
		if err := agent.WriteStatus(g.agentStatusPath(), s); err != nil {
			logger.Printf("write status: %v", err)
		}
		logStatus(logger, s, last)
		last = s.State
		if onStatus != nil {
			onStatus(s)
		}
	}
	servePrivileged(a, priv, r.Kick)
	serveHostGrants(a, logger.Printf)
	holder.onChange = r.Kick // a new sign-in: renew now
	holder.onSignOut = func() {
		priv.set(time.Time{})
		a.ClearCertificate()
		a.ForgetHosts() // allowed for this sign-in, not the next
		logger.Printf("signed out: sign-in, certificate and hosts allowed for a while forgotten")
		r.Kick() // publish the new state now
	}
	if silentAllowed(g.dir) {
		// Signing in takes a moment: until then, the status mustn't be an
		// earlier agent's. Signing out lasts until the user signs in again:
		// without this, a restart would quietly undo it.
		start := agent.Status{State: agent.StateStarting, Socket: address, ControlSocket: control, PID: pid, UpdatedAt: time.Now()}
		if st, err := agent.ReadStatus(g.agentStatusPath()); err == nil && st.State == agent.StateSignedOut {
			holder.signedOut, start.State = true, agent.StateSignedOut
			logger.Printf("still signed out: waiting to be asked to sign in")
		}
		if err := agent.WriteStatus(g.agentStatusPath(), start); err != nil {
			logger.Printf("write status: %v", err)
		}
	}
	if ready != nil {
		ready(address, r)
	}
	r.Run(ctx)
	logger.Printf("stopping")
	return nil
}

// serve answers each connection on l with its own view of the agent, from
// view: a.Conn, or a.Control on the control socket.
func serve(ctx context.Context, l net.Listener, view func() sshagent.ExtendedAgent, logger *log.Logger) {
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				logger.Printf("accept: %v", err)
			}
			return
		}
		go func() {
			defer conn.Close()
			// Each connection gets its own view of the agent, which
			// remembers what its client said about forwarding.
			if err := sshagent.ServeAgent(view(), conn); err != nil && !errors.Is(err, io.EOF) {
				logger.Printf("client: %v", err)
			}
		}()
	}
}

func logStatus(logger *log.Logger, s agent.Status, last agent.State) {
	switch s.State {
	case agent.StateOK:
		logger.Printf("certificate for %s renewed, valid until %s; next renewal %s",
			s.Identity, tray.Clock(s.CertExpires), tray.Clock(s.NextAttempt))
	case agent.StateSignedOut:
		// logged when it happens
	case agent.StateSignInRequired:
		if last != s.State { // once, not every minute
			logger.Printf("%s. Run 'shoossh login'; the agent will pick it up.", s.LastError)
		}
	default:
		logger.Printf("%s: %s; retrying at %s", s.State, s.LastError, tray.Clock(s.NextAttempt))
	}
}

// issuer returns the agent's way of getting a new certificate, from the
// refresh token it holds in memory, or by signing in silently. A new
// sign-in is handed over through extSignIn and used at once.
//
// When the token holds role, it also issues a privileged certificate,
// which lists the privileged principal too. Hosts that require privilege
// accept only that one, and the agent signs with it only as the
// privileged_requests setting says.
func issuer(h *tokenHolder, p *privilege, role string, logger *log.Logger) func(context.Context) (*agent.Issued, error) {
	pam := &pamIssuer{logger: logger, lastErr: "not yet issued"}
	return func(ctx context.Context) (*agent.Issued, error) {
		tok, s, key, err := h.accessToken(ctx, nil, false)
		if err != nil {
			return nil, err
		}
		roles := entra.Roles(tok.AccessToken)
		opts := sshcert.Options{
			AccessToken: tok.AccessToken,
			KeyID:       certKeyID(s),
			ValidBefore: tok.ExpiresAt,
		}
		until := p.active(time.Now())
		if !until.IsZero() && !holdsRole(roles, role) {
			logger.Printf("privileged access switched off: the token no longer has the %s role", role)
			p.set(time.Time{})
			until = time.Time{}
		}
		cert, err := sshcert.New(key, opts)
		if err != nil {
			return nil, err
		}
		var privCert *ssh.Certificate
		if holdsRole(roles, role) {
			opts.Privileged = true
			if privCert, err = sshcert.New(key, opts); err != nil {
				return nil, err
			}
		}
		issued := &agent.Issued{Key: key, Cert: cert, PrivCert: privCert, Identity: certKeyID(s), Expires: tok.ExpiresAt,
			Roles: roles, PrivilegedUntil: until, Silent: s.Silent}
		pam.issue(ctx, h, s, key, role, issued)
		return issued, nil
	}
}

// pamIssuer gets the PAM certificates, from a second token, for the PAM
// scope. Without one, the agent simply can't answer PAM challenges: SSH
// logins carry on.
type pamIssuer struct {
	logger  *log.Logger
	lastErr string // logged once, not at every renewal
}

// pamScope is the PAM scope for the API the SSH scope is for: the same
// resource, such as api://<application-id>, with sshcert.DefaultPAMScope,
// or SHOOSSH_PAM_SCOPE if set; "" if it can't be told.
func pamScope(apiScopes []string) string {
	if s := strings.TrimSpace(os.Getenv("SHOOSSH_PAM_SCOPE")); s != "" {
		return s
	}
	if len(apiScopes) == 0 {
		return ""
	}
	i := strings.LastIndex(apiScopes[0], "/")
	if i <= 0 || !strings.Contains(apiScopes[0][:i], "/") {
		return ""
	}
	return apiScopes[0][:i+1] + sshcert.DefaultPAMScope
}

func (p *pamIssuer) issue(ctx context.Context, h *tokenHolder, s *session.Session, key crypto.Signer, role string, issued *agent.Issued) {
	err := func() error {
		scope := pamScope(s.APIScopes)
		if scope == "" {
			return errors.New("couldn't tell the PAM scope from the API scope; set SHOOSSH_PAM_SCOPE")
		}
		tok, err := h.pamToken(ctx, scope)
		if err != nil {
			return fmt.Errorf("no token for %s: %w", scope, err)
		}
		opts := sshcert.Options{AccessToken: tok.AccessToken, KeyID: certKeyID(s), ValidBefore: tok.ExpiresAt}
		if issued.PAMCert, err = sshcert.New(key, opts); err != nil {
			return err
		}
		if holdsRole(entra.Roles(tok.AccessToken), role) {
			opts.Privileged = true
			if issued.PAMPrivCert, err = sshcert.New(key, opts); err != nil {
				issued.PAMCert = nil
				return err
			}
		}
		if tok.ExpiresAt.Before(issued.Expires) {
			issued.Expires = tok.ExpiresAt // renew both in time
		}
		return nil
	}()
	msg := ""
	if err != nil {
		msg = err.Error()
		issued.PAMError = msg
	}
	if msg != p.lastErr && p.logger != nil {
		if msg != "" {
			p.logger.Printf("PAM unavailable: %s", msg)
		} else {
			p.logger.Printf("PAM certificates issued")
		}
	}
	p.lastErr = msg
}
