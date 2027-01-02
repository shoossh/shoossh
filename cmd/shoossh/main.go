// Command shoossh signs in to Microsoft Entra ID and gets proof-of-possession
// access tokens for an API, bound to a key held by the agent.
package main

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shoossh/shoossh/internal/settings"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/cli"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/keystore"
	"github.com/shoossh/shoossh/internal/session"
)

type globalFlags struct {
	dir string
}

func main() {
	runMoved()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	root := newRootCmd()
	if args := os.Args[1:]; isTrayBinary(os.Args[0]) && (len(args) == 0 || strings.HasPrefix(args[0], "-")) {
		// shoossh-tray.exe, started at logon: the tray is its default command.
		root.SetArgs(append([]string{"tray"}, args...))
	}
	// A tray the watchdog started reports to the watchdog's log; any other
	// tray program, started by a double-click or at logon, has only a
	// message box to say why it failed.
	spawned := os.Getenv(trayChildEnv) == "1"
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "shoossh:", err)
		if isTrayBinary(os.Args[0]) && !spawned {
			showStartupError(err.Error())
		}
		os.Exit(1)
	}
}

// trayChildEnv is set in a tray started by the tray's watchdog.
const trayChildEnv = "SHOOSSH_TRAY_CHILD"

// isTrayBinary reports whether the program is called shoossh-tray, as the
// Windows GUI build is.
func isTrayBinary(arg0 string) bool {
	name := strings.ToLower(filepath.Base(arg0))
	return strings.TrimSuffix(name, ".exe") == "shoossh-tray"
}

func newRootCmd() *cli.Command {
	g := &globalFlags{}
	root := &cli.Command{
		Use:     "shoossh",
		Short:   "Sign in to Microsoft Entra ID and get proof-of-possession tokens for an API",
		Version: currentBuild().String(),
	}
	root.PersistentFlags().StringVar(&g.dir, "dir", defaultDir(), "directory for the key and settings")
	root.AddCommand(newLoginCmd(g), newTokenCmd(g), newSSHCertCmd(g), newAgentCmd(g), newStatusCmd(g), newLockCmd(g), newUnlockCmd(g), newPrivilegedCmd(g), newHostsCmd(g), newLogoutCmd(g), newTrayCmd(g), newOpenURLCmd(g), newSSHLinksCmd())
	return root
}

func defaultDir() string {
	if d := os.Getenv("SHOOSSH_DIR"); d != "" {
		return d
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "shoossh")
	}
	return ".shoossh"
}

// openKey opens the existing key: in the TPM, or a software key file.
func openKey(g *globalFlags) (crypto.Signer, error) {
	k, err := keystore.Open(g.dir)
	if err != nil {
		return nil, err
	}
	return k.Signer, nil
}

func newLoginCmd(g *globalFlags) *cli.Command {
	var (
		tenant, clientID, schemeName, prompt, keyStore string
		apiScopes                                      []string
		noBrowser, jsonOut, allowUnbound               bool
		redirectPort                                   int
	)
	cmd := &cli.Command{
		Use:   "login",
		Short: "Sign in through the browser (step 1), optionally getting an API token too",
		Long: `Sign in to Entra ID as a public client: authorization code flow with PKCE and
a loopback redirect, with every token request proving possession of the
shoossh key. The sign-in is handed to the running shoossh agent (or tray),
which keeps it only in memory. Only the account's name is saved, to sign in
with the same one next time.

On Windows, the agent first tries to sign in through your Windows sign-in,
without the browser or a refresh token, unless silent_sign_in is off or
--prompt, --api-scope, or another tenant or client ID is given.

With --api-scope, also runs step 2 and prints the API access token. That
works without an agent, but the sign-in then lasts only for this command.`,
		RunE: func(cmd *cli.Command, _ []string) error {
			// Unset flags come from the settings: the tray's Settings page,
			// the organisation's policy, the installer, the environment.
			r, _ := settings.Load(g.dir)
			if r.Unsafe != nil {
				return r.Unsafe
			}
			if tenant == "" {
				tenant = r.Tenant
			}
			if clientID == "" {
				clientID = r.ClientID
			}
			if tenant == "" || clientID == "" {
				return errors.New("no tenant or client ID: set them in the tray's Settings, or give --tenant and --client-id (or SHOOSSH_TENANT and SHOOSSH_CLIENT_ID)")
			}
			var err error
			if tenant, err = settings.CheckGUID("the tenant ID (--tenant, SHOOSSH_TENANT)", tenant); err != nil {
				return err
			}
			if clientID, err = settings.CheckGUID("the client ID (--client-id, SHOOSSH_CLIENT_ID)", clientID); err != nil {
				return err
			}
			scheme, err := entra.ParseScheme(schemeName)
			if err != nil {
				return err
			}
			store, err := keystore.ParseStore(keyStore)
			if err != nil {
				return err
			}
			stderr := cmd.ErrOrStderr()
			if len(apiScopes) == 0 && agent.Ping(agentAddressFor(g)) != nil {
				// Without an agent to keep it, the sign-in would be lost.
				return errNoAgent
			}
			o := signInOptions{
				tenant: tenant, clientID: clientID, scheme: scheme, prompt: prompt,
				store: store, apiScopes: apiScopes, browser: !noBrowser, out: stderr,
				redirectPort: redirectPort,
			}
			if len(apiScopes) == 0 && prompt == entra.PromptAuto && silentAllowed(g.dir) && tenant == r.Tenant && clientID == r.ClientID {
				reply, err := silentFromAgent(cmd.Context(), g, true)
				if err == nil && reply.SignedIn {
					fmt.Fprintln(stderr, "Signed in through Windows, without the browser.")
					return nil
				}
				if err == nil {
					fmt.Fprintf(stderr, "Signing in in the browser: %s\n", reply.Reason)
					o.noRefresh = reply.browserScopes(r.APIScope)
				}
			}
			s, prover, in, err := signIn(cmd.Context(), g, o)
			if err != nil {
				return err
			}
			rt := in.rt

			var tok *entra.APIToken
			var tokErr error
			if len(apiScopes) > 0 {
				var newRT entra.RefreshToken
				tok, newRT, tokErr = refreshWith(cmd.Context(), stderr, s, prover, rt, apiScopes, allowUnbound, true)
				if !newRT.IsZero() {
					rt = newRT
				}
			}
			in.rt = rt
			switch err := in.handToAgent(g, s); {
			case errors.Is(err, errNoAgent):
				fmt.Fprintln(stderr, "No shoossh agent is running, so this sign-in isn't kept.")
			case err != nil:
				fmt.Fprintf(stderr, "Couldn't hand the sign-in to the shoossh agent: %v\n", err)
			default:
				fmt.Fprintln(stderr, "Handed the sign-in to the shoossh agent, which keeps it in memory only.")
			}
			if tokErr != nil {
				return tokErr
			}
			if tok != nil {
				return printToken(cmd, tok, apiScopes, jsonOut)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&tenant, "tenant", "", "Entra directory (tenant) ID, a GUID (default: from the settings)")
	f.StringVar(&clientID, "client-id", "", "application (client) ID of the shoossh app registration (default: from the settings)")
	f.StringVar(&schemeName, "scheme", envOr("SHOOSSH_SCHEME", "shr"), "proof-of-possession scheme: shr (Entra signed HTTP request) or dpop (RFC 9449)")
	f.StringVar(&prompt, "prompt", entra.PromptAuto, "OIDC prompt parameter: auto (none sent, so the browser's Microsoft session can sign you in silently), select_account to choose an account, or login")
	f.StringVar(&keyStore, "key-store", envOr("SHOOSSH_KEY_STORE", "auto"), "where to keep the key: auto (TPM if available), tpm, or software")
	f.BoolVar(&noBrowser, "no-browser", false, "print the sign-in URL instead of opening a browser")
	f.IntVar(&redirectPort, "redirect-port", envPort(), "local port for the sign-in callback, for example one forwarded over SSH (default: any free port; env SHOOSSH_REDIRECT_PORT)")
	addTokenFlags(f, &apiScopes, &jsonOut, &allowUnbound)
	return cmd
}

// signInOptions configure signIn.
type signInOptions struct {
	tenant, clientID string
	scheme           entra.Scheme
	prompt           string
	loginHint        string // account to sign in with, if known
	store            keystore.Store
	apiScopes        []string
	browser          bool
	// noRefresh, if set, asks for no refresh token, but for an access token
	// for each of these scopes: the API's, and perhaps the PAM one.
	noRefresh    []string
	redirectPort int       // 0: any free port
	out          io.Writer // progress and warnings
}

// identityFromIDToken returns <tenant-id>:<object-id> and the UPN from the
// ID token. They're only shown to the user; hosts check the access token.
func identityFromIDToken(idToken string) (id, upn string, err error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return "", "", errors.New("no ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", err
	}
	var c struct {
		TID               string `json:"tid"`
		OID               string `json:"oid"`
		UPN               string `json:"upn"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", "", err
	}
	i, err := authid.Parse(c.TID + ":" + c.OID)
	if err != nil {
		return "", "", err
	}
	upn = c.UPN
	if upn == "" {
		upn = c.PreferredUsername
	}
	return i.String(), upn, nil
}

// signInScopes returns the API scopes for a new sign-in: those asked for, or
// else the one in the settings.
func signInScopes(g *globalFlags, o signInOptions) []string {
	if len(o.apiScopes) > 0 {
		return o.apiScopes
	}
	if r, _ := settings.Load(g.dir); r.APIScope != "" {
		return []string{r.APIScope}
	}
	return nil
}

// envPort reads SHOOSSH_REDIRECT_PORT; 0 if unset or not a number.
func envPort() int {
	p, _ := strconv.Atoi(os.Getenv("SHOOSSH_REDIRECT_PORT"))
	return p
}

// browserTokens is what a browser sign-in brought: a refresh token, or with
// signInOptions.noRefresh access tokens by scope.
type browserTokens struct {
	rt     entra.RefreshToken
	access map[string]*entra.APIToken
}

// handToAgent gives the running agent the sign-in to keep.
func (b browserTokens) handToAgent(g *globalFlags, s *session.Session) error {
	if len(b.access) > 0 {
		return handOver(g, signInRequest{Session: *s, Tokens: b.access})
	}
	return handToAgent(g, s, b.rt)
}

// signIn runs step 1 in the browser, saves only which account it was, and
// returns the sign-in and its tokens, which the caller must not write to
// disk.
func signIn(ctx context.Context, g *globalFlags, o signInOptions) (*session.Session, *dpop.Prover, browserTokens, error) {
	key, created, note, err := keystore.OpenOrCreate(g.dir, o.store)
	if err != nil {
		return nil, nil, browserTokens{}, err
	}
	prover, err := dpop.NewProver(key.Signer)
	if err != nil {
		return nil, nil, browserTokens{}, err
	}
	if note != "" {
		fmt.Fprintf(o.out, "Key: %s\n", note)
	}
	if created {
		fmt.Fprintf(o.out, "Created a new key, %s\n", key.Describe())
	}
	fmt.Fprintf(o.out, "Key thumbprint: %s\n", prover.Thumbprint())

	cfg := entra.Config{
		TenantID:  o.tenant,
		ClientID:  o.clientID,
		Scheme:    o.scheme,
		Prompt:    o.prompt,
		LoginHint: o.loginHint,
		Out:       o.out,
		// Entra ignores the port of a localhost redirect URI.
		RedirectPort: o.redirectPort,
		Version:      currentBuild().short(),
		Favicon:      faviconURI(),
		NoRefresh:    o.noRefresh,
	}
	if o.browser {
		cfg.OpenURL = openBrowser
	}
	res, err := entra.Login(ctx, cfg, prover)
	if err != nil {
		return nil, nil, browserTokens{}, err
	}

	s := &session.Session{
		TenantID:   o.tenant,
		ClientID:   o.clientID,
		Scheme:     string(o.scheme),
		APIScopes:  signInScopes(g, o),
		SignedInAt: time.Now().UTC(),
	}
	describeSignIn(s, res.Claims, res.IDToken, prover.Thumbprint())
	previous := session.LastAccount(g.dir)
	if err := session.SaveLastAccount(g.dir, s.Account); err != nil {
		fmt.Fprintf(o.out, "Couldn't save which account this is, for next time: %v\n", err)
	}
	fmt.Fprintf(o.out, "Signed in as %s\n", displayName(&s.Account))
	if previous != nil && previous.Subject != "" && previous.Subject != s.Subject {
		// A different account from last time: say so, in case this
		// sign-in wasn't the user's own.
		fmt.Fprintf(o.out, "Note: this is a different account from your last sign-in, %s.\n", displayName(previous))
	}
	if !res.PoPHonoured {
		fmt.Fprintf(o.out, "Warning: Entra answered the sign-in with token_type %q, so it isn't honouring the %s scheme for this app.\n",
			res.LoginTokenType, o.scheme)
	}
	return s, prover, browserTokens{rt: res.RefreshToken, access: res.Tokens}, nil
}

func newTokenCmd(g *globalFlags) *cli.Command {
	var (
		apiScopes             []string
		jsonOut, allowUnbound bool
	)
	cmd := &cli.Command{
		Use:   "token",
		Short: "Get a proof-of-possession access token for an API (step 2)",
		Long: `Ask the running shoossh agent, which holds the refresh token in memory, for
an access token for an API that the app registration has permission to call,
bound to the shoossh key. Prints the access token on stdout.`,
		RunE: func(cmd *cli.Command, _ []string) error {
			tok, err := tokenFromAgent(g, apiScopes, allowUnbound)
			if err != nil {
				return err
			}
			return printToken(cmd, tok, apiScopes, jsonOut)
		},
	}
	addTokenFlags(cmd.Flags(), &apiScopes, &jsonOut, &allowUnbound)
	return cmd
}

type flagSet interface {
	StringSliceVar(p *[]string, name string, value []string, usage string)
	BoolVar(p *bool, name string, value bool, usage string)
}

func addTokenFlags(f flagSet, apiScopes *[]string, jsonOut, allowUnbound *bool) {
	f.StringSliceVar(apiScopes, "api-scope", splitEnv("SHOOSSH_API_SCOPE"), "API scope to request, e.g. api://<api-app-id>/ssh.login (repeatable; defaults to the last one used)")
	f.BoolVar(jsonOut, "json", false, "print the token response as JSON")
	f.BoolVar(allowUnbound, "allow-unbound", false, "print the token even if Entra didn't bind it to the key (for diagnosing app setup)")
}

func printToken(cmd *cli.Command, tok *entra.APIToken, scopes []string, jsonOut bool) error {
	out := cmd.OutOrStdout()
	if jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(tok)
	}
	scope := tok.Scope
	if len(scopes) > 0 {
		scope = strings.Join(scopes, " ")
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Got a %s access token for %s, expires %s\n",
		tok.TokenType, scope, tok.ExpiresAt.Local().Format(time.RFC1123))
	_, err := fmt.Fprintln(out, tok.AccessToken)
	return err
}

func newStatusCmd(g *globalFlags) *cli.Command {
	return &cli.Command{
		Use:   "status",
		Short: "Show who is signed in, and the agent's state",
		RunE: func(cmd *cli.Command, _ []string) error {
			out := cmd.OutOrStdout()
			printSignIn(out, g)
			printAgentStatus(out, g)
			return nil
		},
	}
}

// printSignIn says who is signed in, as the running agent knows it: nothing
// else does.
func printSignIn(out io.Writer, g *globalFlags) {
	s, err := sessionFromAgent(g)
	if err != nil || s == nil {
		switch st, _ := agent.ReadStatus(g.agentStatusPath()); {
		case errors.Is(err, errNoAgent):
			fmt.Fprintln(out, "Not signed in: no shoossh agent is running")
		case err != nil:
			fmt.Fprintf(out, "Couldn't %v\n", err)
		case st != nil && st.State == agent.StateSignedOut:
			fmt.Fprintln(out, "Signed out")
		default:
			fmt.Fprintln(out, "Not signed in")
		}
		if last := session.LastAccount(g.dir); last != nil {
			fmt.Fprintf(out, "Last account:   %s\n", displayName(last))
		}
	} else {
		fmt.Fprintf(out, "Signed in as:   %s\n", displayName(&s.Account))
		if s.Identity != "" {
			fmt.Fprintf(out, "Identity:       %s %s\n", s.Identity, s.UPN)
			fmt.Fprintln(out, "                (a line for ~/.shoossh/authorized_identities, or after 'allow <account>' in /etc/shoossh/authorized_identities.d)")
		}
		fmt.Fprintf(out, "Tenant:         %s\n", s.TenantID)
		fmt.Fprintf(out, "Client ID:      %s\n", s.ClientID)
		fmt.Fprintf(out, "PoP scheme:     %s\n", s.Scheme)
		fmt.Fprintf(out, "Key thumbprint: %s\n", s.KeyThumbprint)
		if s.Silent {
			fmt.Fprintln(out, "Sign-in:        through Windows, for each pass; no refresh token is kept")
		} else {
			fmt.Fprintln(out, "Sign-in:        kept only in the running agent's memory")
		}
		fmt.Fprintf(out, "Signed in at:   %s\n", s.SignedInAt.Local().Format(time.RFC1123))
	}
	if key, err := keystore.Open(g.dir); err != nil {
		fmt.Fprintf(out, "Key:            unavailable (%v)\n", err)
	} else if p, err := dpop.NewProver(key.Signer); err == nil && s != nil && p.Thumbprint() != s.KeyThumbprint {
		fmt.Fprintln(out, "Key:            changed since sign-in; run 'shoossh login' again")
	} else {
		fmt.Fprintf(out, "Key:            %s\n", key.Describe())
	}
}

func displayName(s *session.Account) string {
	switch {
	case s.Name != "" && s.Username != "":
		return fmt.Sprintf("%s <%s>", s.Name, s.Username)
	case s.Username != "":
		return s.Username
	case s.Name != "":
		return s.Name
	}
	return s.Subject
}

func otherScheme(s entra.Scheme) entra.Scheme {
	if s == entra.SchemeDPoP {
		return entra.SchemeSHR
	}
	return entra.SchemeDPoP
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func splitEnv(name string) []string {
	v := os.Getenv(name)
	if v == "" {
		return nil
	}
	return strings.Fields(strings.ReplaceAll(v, ",", " "))
}

func printAgentStatus(out io.Writer, g *globalFlags) {
	st, err := agent.ReadStatus(g.agentStatusPath())
	if err != nil {
		fmt.Fprintln(out, "Agent:          not started")
		return
	}
	if agent.Ping(st.Socket) != nil {
		fmt.Fprintf(out, "Agent:          not running (last seen %s)\n", st.UpdatedAt.Local().Format(time.RFC1123))
		return
	}
	fmt.Fprintf(out, "Agent:          %s, on %s (pid %d)\n", st.State, st.Socket, st.PID)
	if locked, _ := askLock(g, nil); locked {
		fmt.Fprintln(out, "Locked:         yes, rejecting every request ('shoossh unlock' to unlock)")
	}
	if names, _ := agent.PageantPipeNames(); len(names) > 0 {
		// Compare with the pipe a real Pageant makes, if PuTTY can't find it.
		fmt.Fprintf(out, "PuTTY (Pageant): %s\n", strings.Join(names, ", "))
	}
	if !st.CertExpires.IsZero() {
		fmt.Fprintf(out, "Certificate:    valid until %s\n", st.CertExpires.Local().Format(time.RFC1123))
	} else {
		fmt.Fprintln(out, "Certificate:    none")
	}
	if !st.PrivilegedUntil.IsZero() {
		fmt.Fprintf(out, "Privileged:     on until %s\n", st.PrivilegedUntil.Local().Format(time.RFC1123))
	} else if holdsRole(st.Roles, privilegedRole()) {
		fmt.Fprintln(out, "Privileged:     off ('shoossh privileged 1h' to switch it on)")
	}
	switch {
	case st.PAM:
		fmt.Fprintln(out, "PAM:            available (sudo and other PAM services)")
	case st.PAMError != "":
		fmt.Fprintf(out, "PAM:            unavailable: %s\n", st.PAMError)
	}
	if h := sshLinkHandler(); h != "" {
		fmt.Fprintf(out, "ssh: links:     %s\n", h)
	}
	fmt.Fprintf(out, "Next renewal:   %s\n", st.NextAttempt.Local().Format(time.RFC1123))
	if st.State != agent.StateOK && st.LastError != "" {
		fmt.Fprintf(out, "Last error:     %s\n", st.LastError)
	}
}

func newLogoutCmd(g *globalFlags) *cli.Command {
	return &cli.Command{
		Use:     "logout",
		Aliases: []string{"signout", "sign-out"},
		Short:   "Sign out: the agent forgets the refresh token and certificate",
		Long: `Tell the running agent (or tray) to forget the sign-in: it drops the
refresh token from memory and stops offering its certificate, so new SSH
logins need a new sign-in. The key and saved settings are kept.

Access tokens already issued can't be recalled: a certificate copied
elsewhere stays usable until its token expires, within about an hour, and
SSH sessions already open stay open. Your browser stays signed in to
Microsoft; the next sign-in asks which account to use.`,
		Args: cli.NoArgs,
		RunE: func(cmd *cli.Command, _ []string) error {
			if err := signOutOfAgent(g); errors.Is(err, errNoAgent) {
				fmt.Fprintln(cmd.OutOrStdout(), "No shoossh agent is running, so nothing is signed in: the refresh token is only ever kept in an agent's memory.")
				return nil
			} else if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Signed out. The agent has forgotten the refresh token and stopped offering its certificate.")
			return nil
		},
	}
}
