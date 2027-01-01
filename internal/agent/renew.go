package agent

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrSignInRequired means renewal can't continue until the user signs in
// again, for example because the refresh token expired or was revoked.
var ErrSignInRequired = errors.New("sign-in required")

// Issued is a newly issued certificate.
type Issued struct {
	// Key is the key the certificate is for. If set, the agent switches to
	// it, so a new key from signing in again takes effect without a restart.
	Key      crypto.Signer
	Cert     *ssh.Certificate
	Identity string
	// Expires is when the access token expires, which renewal is timed
	// from.
	Expires time.Time
	// Roles are the access token's app roles, for the status.
	Roles []string
	// PrivCert, if set, also lists the privileged principal: it's offered
	// after Cert, for hosts that require privilege.
	PrivCert *ssh.Certificate
	// PrivilegedUntil is set while privileged access is switched on; the
	// status is updated when it ends.
	PrivilegedUntil time.Time
	// PAMCert and PAMPrivCert carry the token for the PAM scope, if there
	// is one; PAMError says why there isn't, for the status.
	PAMCert, PAMPrivCert *ssh.Certificate
	PAMError             string
	// Silent: the sign-in has no refresh token; see Status.Silent.
	Silent bool
}

// State is the agent's renewal state, as shown to the user.
type State string

const (
	StateStarting       State = "starting"
	StateOK             State = "ok"
	StateRetrying       State = "retrying"
	StateSignInRequired State = "sign-in required"
	StateSignedOut      State = "signed out"
)

// ErrSignedOut is returned by Issue, alongside ErrSignInRequired, when the
// user chose to sign out: the renewer reports StateSignedOut rather than
// asking for a sign-in.
var ErrSignedOut = errors.New("signed out")

// Status is written to a file after every renewal attempt, for 'shoossh
// status' and, later, the tray app.
type Status struct {
	State       State     `json:"state"`
	Identity    string    `json:"identity,omitempty"`
	CertExpires time.Time `json:"cert_expires,omitzero"`
	NextAttempt time.Time `json:"next_attempt,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	Socket      string    `json:"socket,omitempty"`
	// ControlSocket is where shoossh's own commands reach the agent's
	// control extensions; never forwarded.
	ControlSocket string `json:"control_socket,omitempty"`
	// Roles are the current access token's app roles.
	Roles []string `json:"roles,omitempty"`
	// PrivilegedUntil is set while privileged access is switched on.
	PrivilegedUntil time.Time `json:"privileged_until,omitzero"`
	// PAM: the agent holds PAM certificates, so it can answer PAM
	// challenges, such as for sudo; PAMError says why not.
	PAM      bool   `json:"pam,omitempty"`
	PAMError string `json:"pam_error,omitempty"`
	// Silent: each renewal is a new sign-in without a page, so it can need
	// the user at any time.
	Silent    bool      `json:"silent,omitempty"`
	PID       int       `json:"pid"`
	UpdatedAt time.Time `json:"updated_at"`
}

const (
	defaultMargin    = 15 * time.Minute
	minRenewInterval = time.Minute
	minBackoff       = 30 * time.Second
	maxBackoff       = 5 * time.Minute
	signInRecheck    = time.Minute
	defaultTick      = 15 * time.Second
)

// Renewer keeps the agent's certificate fresh.
//
// It checks a deadline on a short tick rather than sleeping until it, so a
// computer waking from sleep renews promptly instead of when an old timer
// fires.
type Renewer struct {
	// Issue gets a new certificate. It returns ErrSignInRequired (wrapped or
	// not) when the user must sign in again; any other error is retried.
	Issue func(ctx context.Context) (*Issued, error)
	Agent *Agent
	// Margin is how long before expiry to renew. Defaults to 15 minutes.
	Margin time.Duration
	// Tick is how often the deadline is checked. Defaults to 15 seconds.
	Tick time.Duration
	// OnStatus is called after every attempt.
	OnStatus func(Status)
	Now      func() time.Time

	status  Status
	next    time.Time
	backoff time.Duration

	kickOnce sync.Once
	kick     chan struct{}
}

func (r *Renewer) kickCh() chan struct{} {
	r.kickOnce.Do(func() { r.kick = make(chan struct{}, 1) })
	return r.kick
}

// Kick asks Run to try renewing now, such as after the user signs in again or
// asks to renew. It doesn't wait, and is safe to call from any goroutine.
func (r *Renewer) Kick() {
	select {
	case r.kickCh() <- struct{}{}:
	default: // one is already pending
	}
}

// Run renews until ctx is cancelled.
func (r *Renewer) Run(ctx context.Context) {
	tick := r.Tick
	if tick <= 0 {
		tick = defaultTick
	}
	r.status.State = StateStarting
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		r.Step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kickCh():
			r.next = time.Time{}
		}
	}
}

// Step renews if the deadline has passed, and returns when the next attempt
// is due.
func (r *Renewer) Step(ctx context.Context) time.Time {
	now := r.now()
	if !r.next.IsZero() && now.Before(r.next) {
		// Between attempts, still report a certificate expiring, so the
		// status never shows an expired certificate as current.
		if !r.status.CertExpires.IsZero() && r.Agent.Certificate() == nil {
			r.status.CertExpires = time.Time{}
			r.publish(now)
		}
		return r.next
	}

	issued, err := r.Issue(ctx)
	now = r.now()
	switch {
	case err == nil:
		var setErr error
		if issued.Key != nil {
			setErr = r.Agent.SetIdentity(issued.Key, issued.Cert)
		} else {
			setErr = r.Agent.SetCertificate(issued.Cert)
		}
		if setErr == nil {
			setErr = r.Agent.SetPrivilegedCertificate(issued.PrivCert)
		}
		if setErr == nil {
			setErr = r.Agent.SetPAMCertificates(issued.PAMCert, issued.PAMPrivCert)
		}
		if setErr != nil {
			r.retry(now, setErr)
			break
		}
		r.backoff = 0
		r.next = renewAt(now, issued.Expires, r.margin())
		if u := issued.PrivilegedUntil; !u.IsZero() && u.Before(r.next) {
			r.next = u // to show it has ended
		}
		r.status = Status{
			State:           StateOK,
			Identity:        issued.Identity,
			CertExpires:     issued.Expires,
			Roles:           issued.Roles,
			PrivilegedUntil: issued.PrivilegedUntil,
			PAM:             issued.PAMCert != nil,
			PAMError:        issued.PAMError,
			Silent:          issued.Silent,
		}
	case errors.Is(err, ErrSignedOut):
		// Also here, not only when signing out: a renewal that was under
		// way then may have put a certificate back since.
		r.Agent.ClearCertificate()
		r.next = now.Add(signInRecheck)
		r.status = Status{State: StateSignedOut}
	case errors.Is(err, ErrSignInRequired):
		// Issue is expected to answer this without calling Entra until the
		// session changes, so checking every minute is cheap; it means a new
		// 'shoossh login' is picked up within a minute.
		r.next = now.Add(signInRecheck)
		r.status.State = StateSignInRequired
		r.status.LastError = err.Error()
	default:
		r.retry(now, err)
	}
	if cert := r.Agent.Certificate(); cert == nil {
		r.status.CertExpires = time.Time{}
	}
	r.publish(now)
	return r.next
}

func (r *Renewer) publish(now time.Time) {
	r.status.NextAttempt = r.next
	r.status.UpdatedAt = now
	if r.OnStatus != nil {
		r.OnStatus(r.status)
	}
}

func (r *Renewer) retry(now time.Time, err error) {
	r.backoff = min(max(minBackoff, 2*r.backoff), maxBackoff)
	r.next = now.Add(r.backoff)
	r.status.State = StateRetrying
	r.status.LastError = err.Error()
}

// renewAt returns when to renew a certificate expiring at exp: margin before
// expiry, but never sooner than a minute away, and for a short-lived
// certificate at half its remaining life.
func renewAt(now, exp time.Time, margin time.Duration) time.Time {
	at := exp.Add(-margin)
	if half := now.Add(exp.Sub(now) / 2); at.Before(half) {
		at = half
	}
	if at.Before(now.Add(minRenewInterval)) {
		at = now.Add(minRenewInterval)
	}
	return at
}

func (r *Renewer) margin() time.Duration {
	if r.Margin > 0 {
		return r.Margin
	}
	return defaultMargin
}

func (r *Renewer) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// WriteStatus writes s to path atomically.
func WriteStatus(path string, s Status) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-status-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadStatus reads a status file.
func ReadStatus(path string) (*Status, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Status
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}
