package agent

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

// fakeIssuer issues certificates valid for lifetime, or fails as scripted.
type fakeIssuer struct {
	t        *testing.T
	key      *ecdsa.PrivateKey
	clock    *time.Time
	lifetime time.Duration
	fail     []error // consumed one per call before issuing succeeds
	calls    int
}

func (f *fakeIssuer) issue(ctx context.Context) (*Issued, error) {
	f.calls++
	if len(f.fail) > 0 {
		err := f.fail[0]
		f.fail = f.fail[1:]
		return nil, err
	}
	exp := f.clock.Add(f.lifetime)
	c, err := sshcert.New(f.key, sshcert.Options{
		AccessToken: "tok", KeyID: "user@example.com",
		ValidBefore: exp, Now: func() time.Time { return *f.clock },
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return &Issued{Cert: c, Identity: "user@example.com", Expires: exp}, nil
}

func setup(t *testing.T, lifetime time.Duration, fail ...error) (*Renewer, *fakeIssuer, *time.Time, *[]Status) {
	t.Helper()
	clock := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return clock }
	f := &fakeIssuer{t: t, key: key, clock: &clock, lifetime: lifetime, fail: fail}
	var statuses []Status
	r := &Renewer{
		Issue:    f.issue,
		Agent:    a,
		Now:      func() time.Time { return clock },
		OnStatus: func(s Status) { statuses = append(statuses, s) },
	}
	return r, f, &clock, &statuses
}

// run advances the fake clock by d in 15-second ticks, as Run would.
func run(r *Renewer, clock *time.Time, d time.Duration) {
	for end := clock.Add(d); clock.Before(end); *clock = clock.Add(15 * time.Second) {
		r.Step(context.Background())
	}
}

func TestRenewsBeforeExpiryAndAgentNeverGoesEmpty(t *testing.T) {
	r, f, clock, statuses := setup(t, 75*time.Minute)
	r.Step(context.Background())
	if r.Agent.Certificate() == nil || (*statuses)[0].State != StateOK {
		t.Fatalf("first step: cert=%v status=%+v", r.Agent.Certificate(), (*statuses)[0])
	}
	// The next attempt is 15 minutes before expiry: 60 minutes from now.
	if got := (*statuses)[0].NextAttempt.Sub(*clock); got != 60*time.Minute {
		t.Errorf("next attempt in %v, want 60m", got)
	}

	// Over six hours the certificate is renewed every hour and the agent
	// always has a valid one.
	for end := clock.Add(6 * time.Hour); clock.Before(end); *clock = clock.Add(15 * time.Second) {
		r.Step(context.Background())
		if r.Agent.Certificate() == nil {
			t.Fatalf("agent had no certificate at %v", clock)
		}
	}
	if f.calls != 6 {
		t.Errorf("issued %d certificates in 6h, want 6 (at 0h and then every hour)", f.calls)
	}
}

func TestTransientErrorsBackOff(t *testing.T) {
	boom := errors.New("network is unreachable")
	r, f, clock, statuses := setup(t, time.Hour, boom, boom, boom, boom, boom)

	var gaps []time.Duration
	last := *clock
	for i := 0; i < 6; i++ {
		next := r.Step(context.Background())
		gaps = append(gaps, next.Sub(last))
		*clock, last = next, next
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute}
	for i, w := range want {
		if gaps[i] != w {
			t.Errorf("backoff %d = %v, want %v (all: %v)", i, gaps[i], w, gaps)
		}
	}
	if f.calls != 6 || r.Agent.Certificate() == nil {
		t.Errorf("after 5 failures the 6th attempt should succeed: calls=%d", f.calls)
	}
	if s := (*statuses)[0]; s.State != StateRetrying || s.LastError != boom.Error() {
		t.Errorf("status after failure = %+v", s)
	}
}

func TestSignInRequiredWaitsForNewLogin(t *testing.T) {
	expired := fmt.Errorf("refresh token expired: %w", ErrSignInRequired)
	r, f, clock, statuses := setup(t, time.Hour, expired, expired, expired)

	run(r, clock, 2*time.Minute+30*time.Second)
	if s := (*statuses)[len(*statuses)-1]; s.State != StateSignInRequired {
		t.Fatalf("state = %q", s.State)
	}
	if f.calls != 3 {
		t.Errorf("checked %d times in 2.5 minutes, want 3 (once a minute)", f.calls)
	}

	// The user signs in again: the next check succeeds without a restart.
	run(r, clock, time.Minute)
	if r.Agent.Certificate() == nil || (*statuses)[len(*statuses)-1].State != StateOK {
		t.Error("agent didn't recover after sign-in")
	}
}

func TestCertificateExpiresWhileRenewalFails(t *testing.T) {
	boom := errors.New("Entra unreachable")
	fails := make([]error, 100)
	for i := range fails {
		fails[i] = boom
	}
	r, f, clock, statuses := setup(t, time.Hour)
	r.Step(context.Background())
	f.fail = fails

	run(r, clock, 61*time.Minute)
	if r.Agent.Certificate() != nil {
		t.Error("expired certificate still held")
	}
	if s := (*statuses)[len(*statuses)-1]; !s.CertExpires.IsZero() || s.State != StateRetrying {
		t.Errorf("status = %+v", s)
	}
	// The status must say so as soon as the certificate expires, not at the
	// next attempt.
	for _, s := range *statuses {
		if !s.CertExpires.IsZero() && !s.UpdatedAt.Before(s.CertExpires) && s.UpdatedAt.Sub(s.CertExpires) >= 15*time.Second {
			t.Errorf("status at %v still showed a certificate that expired at %v", s.UpdatedAt, s.CertExpires)
		}
	}
}

func TestRenewAt(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ life, want time.Duration }{
		{90 * time.Minute, 75 * time.Minute}, // margin before expiry
		{20 * time.Minute, 10 * time.Minute}, // short-lived: half its life
		{90 * time.Second, time.Minute},      // never sooner than a minute
	} {
		if got := renewAt(now, now.Add(tc.life), defaultMargin).Sub(now); got != tc.want {
			t.Errorf("lifetime %v: renew after %v, want %v", tc.life, got, tc.want)
		}
	}
}

func TestStatusFileRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent-status.json")
	in := Status{State: StateOK, Identity: "u", CertExpires: time.Now().Truncate(time.Second), PID: 42}
	if err := WriteStatus(p, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadStatus(p)
	if err != nil || out.State != StateOK || !out.CertExpires.Equal(in.CertExpires) || out.PID != 42 {
		t.Errorf("round trip = %+v, %v", out, err)
	}
}

// Signing in again with a new key (such as moving to the TPM) takes effect at
// the next renewal, without restarting the agent.
func TestNewKeyAfterSignInIsPickedUp(t *testing.T) {
	r, f, clock, statuses := setup(t, time.Hour)
	run(r, clock, time.Minute)
	oldKey := f.key

	f.key = newKey(t)
	newIssue := f.issue
	r.Issue = func(ctx context.Context) (*Issued, error) {
		iss, err := newIssue(ctx)
		if err == nil {
			iss.Key = f.key
		}
		return iss, err
	}
	r.next = time.Time{} // as Kick does
	run(r, clock, 15*time.Second)

	last := (*statuses)[len(*statuses)-1]
	if last.State != StateOK {
		t.Fatalf("state = %s (%s)", last.State, last.LastError)
	}
	cert := r.Agent.Certificate()
	if cert == nil || !keyEqual(cert, &f.key.PublicKey) || keyEqual(cert, &oldKey.PublicKey) {
		t.Fatal("the agent didn't switch to the new key's certificate")
	}
	c := client(t, r.Agent)
	keys, _ := c.List()
	if _, err := c.Sign(keys[0], []byte("login")); err != nil {
		t.Errorf("signing with the new key: %v", err)
	}
}

func keyEqual(cert interface{ Marshal() []byte }, pub *ecdsa.PublicKey) bool {
	c := cert.(*ssh.Certificate)
	want, err := ssh.NewPublicKey(pub)
	return err == nil && string(c.Key.Marshal()) == string(want.Marshal())
}

// Kick makes Run try at once, rather than at the next scheduled attempt.
func TestKickRenewsNow(t *testing.T) {
	r, f, _, _ := setup(t, time.Hour, fmt.Errorf("%w: test", ErrSignInRequired))
	r.Tick = time.Hour // only a kick can wake Run
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	called := make(chan int, 10)
	issue := f.issue
	r.Issue = func(ctx context.Context) (*Issued, error) {
		iss, err := issue(ctx)
		called <- f.calls
		return iss, err
	}
	go func() { r.Run(ctx); close(done) }()
	<-called // first attempt: sign-in required, next attempt in a minute
	r.Kick()
	select {
	case n := <-called:
		if n != 2 {
			t.Errorf("calls = %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Kick didn't wake the renewer")
	}
	r.Kick()
	r.Kick() // a second pending kick is dropped, not blocked on
	cancel()
	<-done
}

// Signing out drops the certificate at once, even one renewed since, and
// reports StateSignedOut rather than asking for a sign-in.
func TestSignedOut(t *testing.T) {
	r, f, clock, statuses := setup(t, time.Hour)
	r.Step(context.Background())
	if r.Agent.Certificate() == nil {
		t.Fatal("no certificate to start with")
	}
	out := fmt.Errorf("%w: %w", ErrSignInRequired, ErrSignedOut)
	f.fail = []error{out}
	r.next = time.Time{} // as Kick does
	r.Step(context.Background())
	if r.Agent.Certificate() != nil {
		t.Error("certificate still offered after signing out")
	}
	s := (*statuses)[len(*statuses)-1]
	if s.State != StateSignedOut || s.Identity != "" || !s.CertExpires.IsZero() {
		t.Errorf("status = %+v", s)
	}
	// Signing in again recovers, as after any sign-in.
	run(r, clock, 2*time.Minute)
	if r.Agent.Certificate() == nil || (*statuses)[len(*statuses)-1].State != StateOK {
		t.Error("didn't recover after signing in again")
	}
}

// While privileged access is on, the agent renews when it ends, even if the
// token lasts longer, so the certificate goes back to an ordinary one then.
func TestRenewsWhenPrivilegedAccessEnds(t *testing.T) {
	r, f, clock, statuses := setup(t, time.Hour)
	until := clock.Add(10 * time.Minute)
	r.Issue = func(ctx context.Context) (*Issued, error) {
		iss, err := f.issue(ctx)
		if err == nil {
			iss.PrivilegedUntil, iss.Roles = until, []string{"access.privileged"}
		}
		return iss, err
	}
	if next := r.Step(context.Background()); !next.Equal(until) {
		t.Errorf("next renewal %s, want when privileged access ends, %s", next, until)
	}
	last := (*statuses)[len(*statuses)-1]
	if !last.PrivilegedUntil.Equal(until) || len(last.Roles) != 1 {
		t.Errorf("status: %+v", last)
	}

	// Privileged access ending after the usual renewal changes nothing.
	r.Issue = func(ctx context.Context) (*Issued, error) {
		iss, err := f.issue(ctx)
		if err == nil {
			iss.PrivilegedUntil = clock.Add(5 * time.Hour)
		}
		return iss, err
	}
	*clock = until
	if next := r.Step(context.Background()); !next.Equal(clock.Add(45 * time.Minute)) {
		t.Errorf("next renewal %s, want 15 minutes before the token expires", next)
	}
}
