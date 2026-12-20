package main

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/secret"
	"github.com/shoossh/shoossh/internal/session"
)

// The refresh token is never written to disk. The running agent holds it in
// memory, and other shoossh commands reach it through these agent protocol
// extensions, over the agent's user-only pipe or socket. None of them ever
// returns the refresh token.
const (
	// extRefreshToken hands a new sign-in's refresh token to the agent.
	extRefreshToken = "refresh-token@shoossh.org"
	// extAccessToken asks the agent for an API access token.
	extAccessToken = "access-token@shoossh.org"
	// extSignOut makes the agent forget the refresh token and certificate.
	extSignOut = "sign-out@shoossh.org"
)

// tokenHolder is the agent's in-memory refresh token.
type tokenHolder struct {
	g         *globalFlags
	onChange  func() // called when a new refresh token arrives
	onSignOut func() // called after signing out

	mu sync.Mutex // held across each refresh, so rotations don't race
	rt *secret.Box
	// why there is no refresh token, while rt is nil
	why string
	// signedOut: the user signed out, rather than never signing in
	signedOut bool
}

// signOut forgets the refresh token. Access tokens already issued can't be
// recalled, but the agent stops offering its certificate.
func (h *tokenHolder) signOut() {
	h.mu.Lock()
	if h.rt != nil {
		h.rt.Destroy()
		h.rt = nil
	}
	h.why, h.signedOut = "signed out", true
	h.mu.Unlock()
	if h.onSignOut != nil {
		h.onSignOut()
	}
}

func (h *tokenHolder) set(rt []byte) error {
	box, err := secret.New(rt)
	if err != nil {
		return err
	}
	h.mu.Lock()
	if h.rt != nil {
		h.rt.Destroy()
	}
	h.rt = box
	h.signedOut = false
	h.mu.Unlock()
	if h.onChange != nil {
		h.onChange()
	}
	return nil
}

func (h *tokenHolder) has() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rt != nil
}

// accessToken gets an access token for scopes (default: the saved ones),
// keeping the rotated refresh token. It returns agent.ErrSignInRequired when
// there is no refresh token, or Entra refused it.
func (h *tokenHolder) accessToken(ctx context.Context, scopes []string, allowUnbound bool) (*entra.APIToken, *session.Session, crypto.Signer, error) {
	return h.token(ctx, scopes, allowUnbound, true)
}

// pamToken gets an access token for the PAM scope. Unlike accessToken, a
// refusal never makes the agent forget the refresh token: Entra refuses
// a scope the tenant hasn't consented to with the same error as a dead
// refresh token, and that only means no PAM. Nor is the scope saved as
// the one to ask for next time.
func (h *tokenHolder) pamToken(ctx context.Context, scope string) (*entra.APIToken, error) {
	tok, _, _, err := h.token(ctx, []string{scope}, false, false)
	return tok, err
}

func (h *tokenHolder) token(ctx context.Context, scopes []string, allowUnbound, main bool) (*entra.APIToken, *session.Session, crypto.Signer, error) {
	s, key, prover, err := loadSignedIn(h.g)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", agent.ErrSignInRequired, err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rt == nil && h.signedOut {
		return nil, nil, nil, fmt.Errorf("%w: %w", agent.ErrSignInRequired, agent.ErrSignedOut)
	}
	if h.rt == nil {
		why := h.why
		if why == "" {
			why = "not signed in since the agent started"
		}
		return nil, nil, nil, fmt.Errorf("%w: %s", agent.ErrSignInRequired, why)
	}
	rt, err := h.rt.Open()
	if err != nil {
		return nil, nil, nil, err
	}
	tok, newRT, err := refreshWith(ctx, io.Discard, h.g, s, prover, string(rt), scopes, allowUnbound, main)
	clear(rt)
	if newRT != "" {
		if box, boxErr := secret.New([]byte(newRT)); boxErr == nil {
			h.rt.Destroy()
			h.rt = box
		}
	}
	var te *entra.TokenError
	if main && errors.As(err, &te) && (te.Code == "invalid_grant" || te.Code == "interaction_required") {
		// Dead: forget it, so Entra isn't asked again until a new sign-in.
		h.rt.Destroy()
		h.rt = nil
		h.why = "Entra refused the refresh token (" + te.Code + ")"
		return nil, nil, nil, fmt.Errorf("%w: %v", agent.ErrSignInRequired, err)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return tok, s, key, nil
}

// refreshWith redeems refresh token rt for an API access token, and returns
// the rotated refresh token if Entra sent one. Scopes default to those saved
// at sign-in; with save, the scopes used are saved for next time.
func refreshWith(ctx context.Context, stderr io.Writer, g *globalFlags, s *session.Session, prover *dpop.Prover,
	rt string, scopes []string, allowUnbound, save bool) (*entra.APIToken, string, error) {
	if len(scopes) == 0 {
		scopes = s.APIScopes
	}
	if len(scopes) == 0 {
		return nil, "", errors.New("--api-scope is required, for example api://<api-app-id>/ssh.login")
	}
	scheme, err := entra.ParseScheme(s.Scheme)
	if err != nil {
		return nil, "", err
	}
	cfg := entra.Config{TenantID: s.TenantID, ClientID: s.ClientID, Scheme: scheme, Issuer: s.Issuer}
	tok, err := entra.RequestAPIToken(ctx, cfg, prover, s.TokenEndpoint, rt, scopes)
	var newRT string
	if tok != nil {
		newRT = tok.RefreshToken
		if save && !slices.Equal(s.APIScopes, scopes) {
			s.APIScopes = scopes
			if saveErr := s.Save(g.sessionPath()); saveErr != nil {
				return nil, newRT, fmt.Errorf("save session: %w", saveErr)
			}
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

// serveExtensions lets other shoossh commands hand the agent a refresh token
// and ask it for access tokens.
func (h *tokenHolder) serveExtensions(ctx context.Context, a *agent.Agent) {
	a.HandleExtension(extRefreshToken, func(contents []byte) ([]byte, error) {
		if len(contents) == 0 {
			return nil, errors.New("empty refresh token")
		}
		defer clear(contents)
		return nil, h.set(contents)
	})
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

var errNoAgent = errors.New("no shoossh agent is running; start the tray or 'shoossh agent'. The refresh token is kept only in the agent's memory")

// handToAgent gives the running agent a new refresh token.
func handToAgent(g *globalFlags, rt string) error {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return errNoAgent
	}
	b := []byte(rt)
	defer clear(b)
	_, err := agent.CallExtension(address, extRefreshToken, b)
	return err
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
