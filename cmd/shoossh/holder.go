package main

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/secret"
	"github.com/shoossh/shoossh/internal/session"
	"github.com/shoossh/shoossh/internal/settings"
)

// The sign-in is never written to disk. The running agent holds it in
// memory, refresh token and all, and other shoossh commands reach it through
// these agent protocol extensions, over the agent's user-only pipe or socket.
// None of them ever returns the refresh token.
const (
	// extSignIn hands a new sign-in to the agent: its details and refresh
	// token together, the token sealed with the address it came from.
	extSignIn = "sign-in@shoossh.org"
	// extSession asks the agent who is signed in.
	extSession = "session@shoossh.org"
	// extAccessToken asks the agent for an API access token.
	extAccessToken = "access-token@shoossh.org"
	// extSignOut makes the agent forget the refresh token and certificate.
	extSignOut = "sign-out@shoossh.org"
)

// tokenHolder is the agent's in-memory sign-in.
type tokenHolder struct {
	g         *globalFlags
	onChange  func() // called when a new refresh token arrives
	onSignOut func() // called after signing out

	mu sync.Mutex // held across each refresh, so rotations don't race
	rt *secret.Box
	s  *session.Session // the sign-in rt is from; nil after signing out
	// why there is no refresh token, while rt is nil
	why string
	// signedOut: the user signed out, rather than never signing in
	signedOut bool

	// The rest is for signing in silently: see silent.go.
	margin    time.Duration // how long before expiry passes are renewed
	logf      func(string, ...any)
	held      map[string]*heldToken // by scopeKey
	refused   *silentRefusal        // why not silently, at the last attempt
	silentAt  time.Time             // the last silent sign-in
	pamWorked string                // the PAM scope, once there's been a token for it
}

// signOut forgets the sign-in. Access tokens already issued can't be
// recalled, but the agent stops offering its certificate.
func (h *tokenHolder) signOut() {
	h.mu.Lock()
	if h.rt != nil {
		h.rt.Destroy()
		h.rt = nil
	}
	h.s, h.why, h.signedOut = nil, "signed out", true
	h.held, h.refused = nil, nil
	h.mu.Unlock()
	if h.onSignOut != nil {
		h.onSignOut()
	}
}

// set keeps a new sign-in in place of any other.
func (h *tokenHolder) set(s session.Session, rt entra.RefreshToken) error {
	if err := rt.CheckSecure(); err != nil {
		return err
	}
	box, err := sealedBox(rt)
	if err != nil {
		return err
	}
	h.mu.Lock()
	if h.rt != nil {
		h.rt.Destroy()
	}
	s.Silent = false
	h.rt, h.s = box, &s
	h.signedOut, h.held, h.refused = false, nil, nil
	h.mu.Unlock()
	if h.onChange != nil {
		h.onChange()
	}
	return nil
}

// setTokens keeps a new sign-in that brought access tokens and no refresh
// token. They're used until they're due for renewal, silently.
func (h *tokenHolder) setTokens(s session.Session, tokens map[string]*entra.APIToken) error {
	if len(s.APIScopes) == 0 || tokens[scopeKey(s.APIScopes)] == nil {
		return errors.New("the sign-in has neither a refresh token nor an access token")
	}
	held := map[string]*heldToken{}
	for scope, tok := range tokens {
		if tok == nil || !tok.Binding.BoundTo(s.KeyThumbprint) {
			return errors.New("the sign-in's access token isn't bound to its key")
		}
		held[scope] = &heldToken{tok: tok, fresh: true}
	}
	h.mu.Lock()
	if h.rt != nil {
		h.rt.Destroy()
		h.rt = nil
	}
	s.Silent = true
	h.s, h.held, h.signedOut, h.refused = &s, held, false, nil
	h.mu.Unlock()
	if h.onChange != nil {
		h.onChange()
	}
	return nil
}

// sealedBox protects rt in memory, its address with it.
func sealedBox(rt entra.RefreshToken) (*secret.Box, error) {
	b, err := rt.Seal()
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return secret.New(b)
}

// session returns the sign-in's details, or nil if there's none.
func (h *tokenHolder) session() *session.Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.s == nil {
		return nil
	}
	s := *h.s
	return &s
}

func (h *tokenHolder) has() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rt != nil
}

// accessToken gets an access token for scopes (default: the sign-in's),
// keeping the rotated refresh token. It returns agent.ErrSignInRequired when
// there is no refresh token, or Entra rejected it.
func (h *tokenHolder) accessToken(ctx context.Context, scopes []string, allowUnbound bool) (*entra.APIToken, *session.Session, crypto.Signer, error) {
	return h.token(ctx, scopes, allowUnbound, true)
}

// pamToken gets an access token for the PAM scope. Unlike accessToken, a
// rejection never makes the agent forget the refresh token: Entra rejects
// a scope the tenant hasn't consented to with the same error as a dead
// refresh token, and that only means no PAM. Nor is the scope saved as
// the one to ask for next time.
func (h *tokenHolder) pamToken(ctx context.Context, scope string) (*entra.APIToken, error) {
	tok, _, _, err := h.token(ctx, []string{scope}, false, false)
	if err == nil {
		h.mu.Lock()
		h.pamWorked = scope
		h.mu.Unlock()
	}
	return tok, err
}

func (h *tokenHolder) token(ctx context.Context, scopes []string, allowUnbound, main bool) (*entra.APIToken, *session.Session, crypto.Signer, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rt == nil && h.signedOut {
		return nil, nil, nil, fmt.Errorf("%w: %w", agent.ErrSignInRequired, agent.ErrSignedOut)
	}
	if r, _ := settings.Load(h.g.dir); r.Unsafe != nil {
		return nil, nil, nil, r.Unsafe
	}
	tok, s, key, err := h.withoutRefresh(ctx, scopes)
	if tok != nil || err != nil {
		return tok, s, key, err
	}
	if h.rt == nil {
		why := h.why
		if why == "" {
			why = "not signed in since the agent started"
		}
		return nil, nil, nil, fmt.Errorf("%w: %s", agent.ErrSignInRequired, why)
	}
	key, prover, err := signInKey(h.g, h.s)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", agent.ErrSignInRequired, err)
	}
	b, err := h.rt.Open()
	if err != nil {
		return nil, nil, nil, err
	}
	rt, err := entra.Unseal(b)
	clear(b)
	if err != nil {
		return nil, nil, nil, err
	}
	tok, newRT, err := refreshWith(ctx, io.Discard, h.s, prover, rt, scopes, allowUnbound, main)
	if !newRT.IsZero() {
		if box, boxErr := sealedBox(newRT); boxErr == nil {
			h.rt.Destroy()
			h.rt = box
		}
	}
	var te *entra.TokenError
	if main && errors.As(err, &te) && (te.Code == "invalid_grant" || te.Code == "interaction_required") {
		// Dead: forget it, so Entra isn't asked again until a new sign-in.
		h.rt.Destroy()
		h.rt = nil
		h.why = "Entra rejected the refresh token (" + te.Code + ")"
		return nil, nil, nil, fmt.Errorf("%w: %v", agent.ErrSignInRequired, err)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	current := *h.s
	return tok, &current, key, nil
}

// withoutRefresh gets an access token without a refresh token: silently,
// or one the browser sign-in brought. It returns neither a token nor an
// error when there's only a refresh token to go by. The caller holds h.mu.
func (h *tokenHolder) withoutRefresh(ctx context.Context, scopes []string) (*entra.APIToken, *session.Session, crypto.Signer, error) {
	if osProofs == nil {
		return nil, nil, nil, nil
	}
	own := len(scopes) == 0 // the sign-in's own scope, rather than another
	if own && h.s != nil {
		scopes = h.s.APIScopes
	}
	use := func(fresh bool) (*entra.APIToken, *session.Session, crypto.Signer) {
		if h.s == nil {
			return nil, nil, nil
		}
		tok := h.heldFor(scopes, fresh)
		if tok == nil {
			return nil, nil, nil
		}
		key, _, err := signInKey(h.g, h.s)
		if err != nil {
			return nil, nil, nil // another key since: it's no use
		}
		s := *h.s
		return tok, &s, key
	}
	if tok, s, key := use(true); tok != nil {
		return tok, s, key, nil
	}
	var failed error
	if h.mayTrySilently() {
		tok, s, key, err := h.silentToken(ctx, scopes)
		var refusal *silentRefusal
		switch {
		case err == nil:
			if own || h.s != nil && h.s.Silent {
				if len(scopes) == 0 {
					scopes = s.APIScopes
				}
				h.adopt(s, scopes, tok, false)
			}
			current := *s
			return tok, &current, key, nil
		case errors.As(err, &refusal):
			if own {
				h.refused = refusal
				if h.logf != nil {
					h.logf("can't sign in silently: %s", refusal.why)
				}
			}
			failed = err
		default:
			failed = err
		}
	}
	if tok, s, key := use(false); tok != nil {
		return tok, s, key, nil
	}
	switch {
	case h.rt != nil:
		return nil, nil, nil, nil
	case failed != nil && h.refused == nil, failed != nil && !own:
		return nil, nil, nil, failed // it may work later; or it's only this scope
	case h.refused != nil:
		return nil, nil, nil, fmt.Errorf("%w: %s", agent.ErrSignInRequired, h.refused.why)
	case h.s != nil:
		return nil, nil, nil, fmt.Errorf("%w: silent sign-in is switched off", agent.ErrSignInRequired)
	}
	return nil, nil, nil, nil
}

// signInKey opens the key, and checks it's the one s was made with.
func signInKey(g *globalFlags, s *session.Session) (crypto.Signer, *dpop.Prover, error) {
	key, err := openKey(g)
	if err != nil {
		return nil, nil, fmt.Errorf("load key: %w", err)
	}
	prover, err := dpop.NewProver(key)
	if err != nil {
		return nil, nil, err
	}
	if prover.Thumbprint() != s.KeyThumbprint {
		return nil, nil, errors.New("the key has changed since sign-in; run 'shoossh login' again")
	}
	return key, prover, nil
}

// refreshWith redeems refresh token rt for an API access token, and returns
// the rotated refresh token if Entra sent one. Scopes default to s's;
// with save, s keeps the scopes used for next time.
func refreshWith(ctx context.Context, stderr io.Writer, s *session.Session, prover *dpop.Prover,
	rt entra.RefreshToken, scopes []string, allowUnbound, save bool) (*entra.APIToken, entra.RefreshToken, error) {
	if len(scopes) == 0 {
		scopes = s.APIScopes
	}
	if len(scopes) == 0 {
		return nil, entra.RefreshToken{}, errors.New("--api-scope is required, for example api://<api-app-id>/ssh.login")
	}
	scheme, err := entra.ParseScheme(s.Scheme)
	if err != nil {
		return nil, entra.RefreshToken{}, err
	}
	cfg := entra.Config{TenantID: s.TenantID, ClientID: s.ClientID, Scheme: scheme}
	tok, err := entra.RequestAPIToken(ctx, cfg, prover, rt, scopes)
	var newRT entra.RefreshToken
	if tok != nil {
		newRT = tok.RefreshToken
		if save {
			s.APIScopes = scopes
		}
	}
	var notBound *entra.ErrNotBound
	switch {
	case errors.As(err, &notBound):
		if !allowUnbound {
			return nil, newRT, fmt.Errorf("%w\nCheck that the tenant supports %s for this app, or try --scheme %s. Use --allow-unbound to see the token anyway", err, scheme, otherScheme(scheme))
		}
		fmt.Fprintf(stderr, "Warning: %v\n", err)
	case err != nil:
		return nil, newRT, err
	}
	return tok, newRT, nil
}

// accessTokenRequest and accessTokenReply are extAccessToken's messages.
type accessTokenRequest struct {
	Scopes       []string `json:"scopes,omitempty"`
	AllowUnbound bool     `json:"allow_unbound,omitempty"`
}

// accessTokenReply carries an access token, bound to the agent's key, or an
// error. It has no field for the refresh token.
type accessTokenReply struct {
	AccessToken    string        `json:"access_token,omitempty"`
	TokenType      string        `json:"token_type,omitempty"`
	Scope          string        `json:"scope,omitempty"`
	ExpiresAt      time.Time     `json:"expires_at,omitzero"`
	Binding        entra.Binding `json:"binding,omitzero"`
	Error          string        `json:"error,omitempty"`
	SignInRequired bool          `json:"sign_in_required,omitempty"`
}

// signInRequest is extSignIn's message. The refresh token is sealed with its
// address (see entra.RefreshToken), in bytes so that each copy can be wiped.
type signInRequest struct {
	Session      session.Session `json:"session"`
	RefreshToken []byte          `json:"refresh_token,omitempty"`
	// Tokens are the access tokens, by scope, of a sign-in that brought no
	// refresh token.
	Tokens map[string]*entra.APIToken `json:"tokens,omitempty"`
}

// sessionReply is extSession's answer. It has no field for the refresh token.
type sessionReply struct {
	Session *session.Session `json:"session,omitempty"` // nil: not signed in
}

// serveExtensions lets other shoossh commands hand the agent a sign-in, ask
// who is signed in, and ask for access tokens.
func (h *tokenHolder) serveExtensions(ctx context.Context, a *agent.Agent) {
	a.HandleExtension(extSignIn, func(contents []byte) ([]byte, error) {
		defer clear(contents)
		var req signInRequest
		if err := json.Unmarshal(contents, &req); err != nil {
			return nil, err
		}
		defer clear(req.RefreshToken)
		if len(req.Tokens) > 0 {
			return nil, h.setTokens(req.Session, req.Tokens)
		}
		rt, err := entra.Unseal(req.RefreshToken)
		if err != nil {
			return nil, err
		}
		return nil, h.set(req.Session, rt)
	})
	a.HandleExtension(extSession, func([]byte) ([]byte, error) {
		return json.Marshal(sessionReply{Session: h.session()})
	})
	a.AllowWhenLocked(extSession) // who, not what
	h.serveSilentSignIn(ctx, a)
	a.HandleExtension(extSignOut, func([]byte) ([]byte, error) {
		h.signOut()
		return nil, nil
	})
	a.AllowWhenLocked(extSignOut) // signing out only takes access away
	a.HandleExtension(extAccessToken, func(contents []byte) ([]byte, error) {
		var req accessTokenRequest
		if err := json.Unmarshal(contents, &req); err != nil {
			return nil, err
		}
		if a.UserLocked() {
			return json.Marshal(accessTokenReply{Error: errUserLocked.Error()})
		}
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		var reply accessTokenReply
		tok, _, _, err := h.accessToken(rctx, req.Scopes, req.AllowUnbound)
		if err != nil {
			reply.Error = err.Error()
			reply.SignInRequired = errors.Is(err, agent.ErrSignInRequired)
		} else {
			reply.AccessToken, reply.TokenType, reply.Scope = tok.AccessToken, tok.TokenType, tok.Scope
			reply.ExpiresAt, reply.Binding = tok.ExpiresAt, tok.Binding
		}
		return json.Marshal(reply)
	})
}

// controlAddressFor is where this user's agent answers its control
// extensions: the address in its status file, or the default.
func controlAddressFor(g *globalFlags) string {
	if st, err := agent.ReadStatus(g.agentStatusPath()); err == nil && st.ControlSocket != "" {
		return st.ControlSocket
	}
	return agent.ControlAddress(g.dir)
}

// agentAddressFor is where this user's agent listens: the address in its
// status file, or the default.
func agentAddressFor(g *globalFlags) string {
	if st, err := agent.ReadStatus(g.agentStatusPath()); err == nil && st.Socket != "" {
		return st.Socket
	}
	return agent.DefaultAddress(g.dir)
}

var errNoAgent = errors.New("no shoossh agent is running; start the tray or 'shoossh agent'. The sign-in is kept only in the agent's memory")

// handToAgent gives the running agent a new sign-in to keep.
func handToAgent(g *globalFlags, s *session.Session, rt entra.RefreshToken) error {
	token, err := rt.Seal()
	if err != nil {
		return err
	}
	defer clear(token)
	return handOver(g, signInRequest{Session: *s, RefreshToken: token})
}

func handOver(g *globalFlags, req signInRequest) error {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return errNoAgent
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	defer clear(b)
	if _, err := agent.CallExtension(address, extSignIn, b); err != nil {
		return fmt.Errorf("%w%s", err, olderAgent)
	}
	return nil
}

// olderAgent is added when a running agent rejects a request every agent
// of this version answers.
const olderAgent = " (if you've just upgraded shoossh, quit the tray or agent and start it again)"

// sessionFromAgent asks the running agent who is signed in; nil if nobody.
func sessionFromAgent(g *globalFlags) (*session.Session, error) {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return nil, errNoAgent
	}
	raw, err := agent.CallExtension(address, extSession, nil)
	if err != nil {
		return nil, fmt.Errorf("ask the agent who is signed in: %w%s", err, olderAgent)
	}
	var reply sessionReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, err
	}
	return reply.Session, nil
}

// tokenFromAgent asks the running agent for an API access token.
func tokenFromAgent(g *globalFlags, scopes []string, allowUnbound bool) (*entra.APIToken, error) {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return nil, errNoAgent
	}
	req, _ := json.Marshal(accessTokenRequest{Scopes: scopes, AllowUnbound: allowUnbound})
	raw, err := agent.CallExtension(address, extAccessToken, req)
	if err != nil {
		return nil, fmt.Errorf("ask the agent for a token: %w", err)
	}
	var reply accessTokenReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, err
	}
	if reply.SignInRequired {
		return nil, fmt.Errorf("%s; run 'shoossh login' or choose Sign in in the tray", reply.Error)
	}
	if reply.Error != "" {
		return nil, errors.New(reply.Error)
	}
	return &entra.APIToken{AccessToken: reply.AccessToken, TokenType: reply.TokenType, Scope: reply.Scope,
		ExpiresAt: reply.ExpiresAt, Binding: reply.Binding}, nil
}

// signOutOfAgent tells the running agent to forget the sign-in.
func signOutOfAgent(g *globalFlags) error {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return errNoAgent
	}
	_, err := agent.CallExtension(address, extSignOut, nil)
	return err
}
