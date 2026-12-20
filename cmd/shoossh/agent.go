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
	"runtime"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/cli"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/secret"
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

The refresh token is kept only in the agent's memory, never on disk, so it
is gone when the agent stops: sign in again after a restart. If it stops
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
	keepConfirmMode(ctx, g, a, floor, priv, logger) // before listening
	a.SetSignLog(signLogger(logger))
	a.SetAlwaysHosts(hostsFile(g.hostsPath()))
	holder := &tokenHolder{g: g}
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
	go serve(ctx, l, a, logger)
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
			go serve(ctx, pl, a, logger)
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

	pid := os.Getpid()
	last := agent.State("")
	r := &agent.Renewer{
		Issue:  issuer(holder, priv, privilegedRole(), logger),
		Agent:  a,
		Margin: o.margin,
		OnStatus: func(s agent.Status) {
			s.Socket, s.PID = address, pid
			if err := agent.WriteStatus(g.agentStatusPath(), s); err != nil {
				logger.Printf("write status: %v", err)
			}
			logStatus(logger, s, last)
			last = s.State
			if onStatus != nil {
				onStatus(s)
			}
		},
	}
	servePrivileged(a, priv, r.Kick)
	holder.onChange = r.Kick // a new sign-in: renew now
	holder.onSignOut = func() {
		priv.set(time.Time{})
		a.ClearCertificate()
		logger.Printf("signed out: refresh token and certificate forgotten")
		r.Kick() // publish the new state now
	}
	if ready != nil {
		ready(address, r)
	}
	r.Run(ctx)
	logger.Printf("stopping")
	return nil
}

func serve(ctx context.Context, l net.Listener, a *agent.Agent, logger *log.Logger) {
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
			if err := sshagent.ServeAgent(a.Conn(), conn); err != nil && !errors.Is(err, io.EOF) {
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
// refresh token it holds in memory. A new sign-in is handed over through
// extRefreshToken and used at once.
//
// When the token holds role, it also issues a privileged certificate,
// which lists the privileged principal too. Hosts that require privilege
// accept only that one, and the agent signs with it only as the
// privileged_requests setting says.
func issuer(h *tokenHolder, p *privilege, role string, logger *log.Logger) func(context.Context) (*agent.Issued, error) {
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
		return &agent.Issued{Key: key, Cert: cert, PrivCert: privCert, Identity: certKeyID(s), Expires: tok.ExpiresAt,
			Roles: roles, PrivilegedUntil: until}, nil
	}
}
