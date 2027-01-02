package main

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/session"
	"github.com/shoossh/shoossh/internal/settings"
)

// Silent sign-in: on a computer whose operating system can vouch for its
// user (osProofs; only Windows can), the agent gets each access token by
// signing in afresh without a page, and holds no refresh token. Entra can
// reject, such as when it wants MFA: then the user signs in in the browser,
// which gives the agent one access token per scope, and the agent tries
// silently again at the next renewal.

const (
	// extSilentSignIn asks the agent to sign in silently.
	extSilentSignIn = "silent-sign-in@shoossh.org"

	// silentLimit bounds one silent sign-in, redirects and all.
	silentLimit = time.Minute
	// silentRetry is how long a rejection stands before the agent asks again
	// by itself: unlocking Windows, say, may have satisfied Entra.
	silentRetry = 15 * time.Minute
	// silentRecent is how lately the agent must have signed in silently for
	// a request to do so to count as done.
	silentRecent = time.Minute
)

// heldToken is an access token from a sign-in that left no refresh token.
// It's used when a new one can't be had silently.
type heldToken struct {
	tok   *entra.APIToken
	fresh bool // not used yet: no need to ask for another
}

// silentRefusal is why the agent can't sign in silently for now.
type silentRefusal struct {
	why string
	at  time.Time
	// keepRefresh: this computer can't sign this account in silently, so a
	// browser sign-in should bring a refresh token, as elsewhere. Otherwise
	// Entra wants something of the user, and may be content next time.
	keepRefresh bool
}

func (r *silentRefusal) Error() string { return r.why }

// silentAllowed says whether the silent_sign_in setting allows it here.
func silentAllowed(dir string) bool {
	if osProofs == nil {
		return false
	}
	r, _ := settings.Load(dir)
	return r.SilentSignIn != settings.SilentOff
}

// silentSession is a sign-in yet to happen, with the settings' values, or
// nil if they aren't complete or don't allow a silent one.
func silentSession(dir string) *session.Session {
	r, _ := settings.Load(dir)
	scheme, err := entra.ParseScheme(envOr("SHOOSSH_SCHEME", "shr"))
	if !silentAllowed(dir) || !r.Complete() || err != nil || scheme != entra.SchemeSHR {
		return nil
	}
	return &session.Session{TenantID: r.Tenant, ClientID: r.ClientID, Scheme: string(scheme), APIScopes: []string{r.APIScope}}
}

// scopeKey names scopes in tokenHolder.held.
func scopeKey(scopes []string) string { return strings.Join(scopes, " ") }

// heldFor is the token held for scopes: with fresh, only one not used yet;
// without, only one not yet due for renewal, so that the user is asked to
// sign in while the old pass still works.
func (h *tokenHolder) heldFor(scopes []string, fresh bool) *entra.APIToken {
	t, least := h.held[scopeKey(scopes)], h.renewMargin()
	if fresh {
		least = time.Minute
	}
	if t == nil || fresh && !t.fresh || time.Until(t.tok.ExpiresAt) <= least {
		return nil
	}
	t.fresh = false
	return t.tok
}

func (h *tokenHolder) renewMargin() time.Duration {
	if h.margin > 0 {
		return h.margin
	}
	return 15 * time.Minute
}

// silentToken gets an access token for scopes by signing in silently. The
// caller holds h.mu. It returns a *silentRefusal when that can't be done,
// and any other error when it may work later. The first sign-in must be to
// the account last signed in with, if there was one, and later ones to the
// same: a change of Windows' account never changes shoossh's by itself.
func (h *tokenHolder) silentToken(ctx context.Context, scopes []string) (*entra.APIToken, *session.Session, crypto.Signer, error) {
	refuse := func(keepRefresh bool, format string, args ...any) *silentRefusal {
		return &silentRefusal{why: fmt.Sprintf(format, args...), at: time.Now(), keepRefresh: keepRefresh}
	}
	if !silentAllowed(h.g.dir) {
		return nil, nil, nil, refuse(true, "silent sign-in is switched off")
	}
	var s session.Session
	if h.s != nil {
		s = *h.s
	} else if fromSettings := silentSession(h.g.dir); fromSettings != nil {
		s = *fromSettings
	} else {
		return nil, nil, nil, refuse(true, "there are no sign-in settings yet")
	}
	if s.Scheme != string(entra.SchemeSHR) {
		return nil, nil, nil, refuse(true, "silent sign-in doesn't support the %s scheme", s.Scheme)
	}
	if len(scopes) == 0 {
		scopes = s.APIScopes
	}
	if len(scopes) == 0 {
		return nil, nil, nil, refuse(true, "there's no API scope")
	}
	key, err := openKey(h.g)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load key: %w", err)
	}
	prover, err := dpop.NewProver(key)
	if err != nil {
		return nil, nil, nil, err
	}
	who := &s.Account
	if h.s == nil {
		if who = session.LastAccount(h.g.dir); who == nil {
			who = &session.Account{} // the first sign-in: whoever Windows has
		}
	}

	ctx, cancel := context.WithTimeout(ctx, silentLimit)
	defer cancel()
	cfg := entra.Config{TenantID: s.TenantID, ClientID: s.ClientID, Scheme: entra.SchemeSHR, LoginHint: who.Username}
	res, err := entra.SilentToken(ctx, cfg, prover, osProofs, scopes)
	var page *entra.SilentError
	switch {
	case errors.Is(err, entra.ErrNoProof):
		return nil, nil, nil, refuse(true, "%v", err)
	case errors.As(err, &page):
		if page.Outline != "" && h.logf != nil {
			h.logf("the page Entra showed: %s", page.Outline)
		}
		return nil, nil, nil, refuse(false, "Microsoft wants you to sign in yourself (%v)", err)
	case err != nil:
		return nil, nil, nil, fmt.Errorf("sign in silently: %w", err)
	}
	if who.Subject != "" && res.Claims.Subject != who.Subject {
		return nil, nil, nil, refuse(true, "Windows is signed in as %s, not %s", res.Claims.PreferredUsername, displayName(who))
	}
	was := h.s != nil && h.s.Silent && h.s.KeyThumbprint == prover.Thumbprint()
	if !was {
		s.SignedInAt = time.Now().UTC()
	}
	describeSignIn(&s, res.Claims, res.IDToken, prover.Thumbprint())
	s.Silent = true
	return res.Token, &s, key, nil
}

// describeSignIn fills in who signed in, and the key they used.
func describeSignIn(s *session.Session, c *entra.IDClaims, idToken, thumbprint string) {
	s.KeyThumbprint = thumbprint
	if c != nil {
		s.Account = session.Account{Subject: c.Subject, Name: c.Name, Username: c.PreferredUsername}
	}
	if id, upn, err := identityFromIDToken(idToken); err == nil {
		s.Identity, s.UPN = id, upn
	}
}

// adopt makes a silent sign-in the agent's, in place of any refresh token.
// The caller holds h.mu.
func (h *tokenHolder) adopt(s *session.Session, scopes []string, tok *entra.APIToken, fresh bool) {
	first := h.s == nil || !h.s.Silent
	if h.rt != nil {
		h.rt.Destroy()
		h.rt = nil
	}
	if h.held == nil {
		h.held = map[string]*heldToken{}
	}
	h.held[scopeKey(scopes)] = &heldToken{tok: tok, fresh: fresh}
	h.s, h.why, h.signedOut, h.refused, h.silentAt = s, "", false, nil, time.Now()
	if !first {
		return
	}
	if h.logf != nil {
		h.logf("signed in through Windows as %s, without the browser; no refresh token is kept", displayName(&s.Account))
	}
	if last := session.LastAccount(h.g.dir); last == nil || *last != s.Account {
		if err := session.SaveLastAccount(h.g.dir, s.Account); err != nil && h.logf != nil {
			h.logf("couldn't save which account this is, for next time: %v", err)
		}
	}
}

// mayTrySilently reports whether to ask Entra now. A rejection stands for
// silentRetry; with a refresh token to use instead, until the next sign-in.
func (h *tokenHolder) mayTrySilently() bool {
	if !silentAllowed(h.g.dir) {
		return false
	}
	return h.refused == nil || h.rt == nil && time.Since(h.refused.at) >= silentRetry
}

// silentRequest and silentReply are extSilentSignIn's messages.
type silentRequest struct {
	// Force asks Entra even if it has just rejected: the user asked.
	Force bool `json:"force,omitempty"`
}

type silentReply struct {
	SignedIn bool `json:"signed_in"`
	// Reason says why not; KeepRefresh, whether the browser sign-in to do
	// instead should bring a refresh token.
	Reason      string `json:"reason,omitempty"`
	KeepRefresh bool   `json:"keep_refresh,omitempty"`
	// PAMScope is a second scope for that sign-in to get a token for, as
	// the agent has been able to before.
	PAMScope string `json:"pam_scope,omitempty"`
}

// browserScopes are signInOptions.noRefresh for the browser sign-in to do
// instead; nil if it should bring a refresh token.
func (r silentReply) browserScopes(apiScope string) []string {
	if r.KeepRefresh {
		return nil
	}
	scopes := []string{apiScope}
	if r.PAMScope != "" && r.PAMScope != apiScope {
		scopes = append(scopes, r.PAMScope)
	}
	return scopes
}

// signInSilently signs in because the user, or the tray for them, asked,
// even after signing out.
func (h *tokenHolder) signInSilently(ctx context.Context, force bool) silentReply {
	h.mu.Lock()
	reply, changed := h.signInSilentlyLocked(ctx, force)
	h.mu.Unlock()
	if changed && h.onChange != nil {
		h.onChange()
	}
	return reply
}

func (h *tokenHolder) signInSilentlyLocked(ctx context.Context, force bool) (reply silentReply, changed bool) {
	if !silentAllowed(h.g.dir) {
		return silentReply{Reason: "silent sign-in is switched off", KeepRefresh: true}, false
	}
	refusal := h.refused
	if h.s != nil && h.s.Silent && refusal == nil && time.Since(h.silentAt) < silentRecent {
		// Unless the settings have changed since.
		if want := silentSession(h.g.dir); want != nil && want.TenantID == h.s.TenantID && want.ClientID == h.s.ClientID && scopeKey(want.APIScopes) == scopeKey(h.s.APIScopes) {
			return silentReply{SignedIn: true}, false
		}
	}
	if force || refusal == nil || time.Since(refusal.at) >= silentRetry {
		was := h.s
		// With the settings' values, which may have changed, rather than
		// the sign-in's.
		h.s = nil
		tok, s, _, err := h.silentToken(ctx, nil)
		if err == nil {
			h.s = was
			h.adopt(s, s.APIScopes, tok, true)
			return silentReply{SignedIn: true}, true
		}
		h.s = was
		if !errors.As(err, &refusal) {
			// No answer: the browser may do better, or say what's wrong.
			return silentReply{Reason: err.Error(), KeepRefresh: true}, false
		}
		h.refused = refusal
	}
	return silentReply{Reason: refusal.why, KeepRefresh: refusal.keepRefresh, PAMScope: h.pamWorked}, false
}

// serveSilentSignIn answers extSilentSignIn.
func (h *tokenHolder) serveSilentSignIn(ctx context.Context, a *agent.Agent) {
	a.HandleExtension(extSilentSignIn, func(contents []byte) ([]byte, error) {
		var req silentRequest
		if err := json.Unmarshal(contents, &req); err != nil {
			return nil, err
		}
		return json.Marshal(h.signInSilently(ctx, req.Force))
	})
}

// silentFromAgent asks the running agent to sign in silently.
func silentFromAgent(ctx context.Context, g *globalFlags, force bool) (silentReply, error) {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return silentReply{}, errNoAgent
	}
	type answer struct {
		r   silentReply
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		req, _ := json.Marshal(silentRequest{Force: force})
		raw, err := agent.CallExtension(address, extSilentSignIn, req)
		var a answer
		if a.err = err; err == nil {
			a.err = json.Unmarshal(raw, &a.r)
		}
		ch <- a
	}()
	select {
	case <-ctx.Done():
		return silentReply{}, ctx.Err()
	case a := <-ch:
		return a.r, a.err
	}
}
