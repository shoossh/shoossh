package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostAllowance is how long "allow on this host" lasts.
const HostAllowance = time.Hour

// AlwaysHosts keeps the hosts a person chose to always allow, for PAM
// services that don't raise rights. The agent asks it on every request,
// so changes made elsewhere apply at once.
type AlwaysHosts interface {
	// Has reports whether the host key with this SHA256 fingerprint is
	// always allowed.
	Has(fingerprint string) bool
	// Add always allows it, noting name for the person.
	Add(fingerprint, name string) error
}

type hostGrant struct {
	until      time.Time
	privileged bool // covers privileged requests too
}

// SetAlwaysHosts sets where hosts always allowed are kept; nil keeps none.
func (a *Agent) SetAlwaysHosts(h AlwaysHosts) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.always = h
}

// ForgetHosts drops every host allowed for a while.
func (a *Agent) ForgetHosts() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.hostGrants = nil
}

// localHostKeys reads this computer's own SSH host public keys, for PAM
// requests from a program on it, such as a local sudo.
func localHostKeys() []ssh.PublicKey {
	files, _ := filepath.Glob("/etc/ssh/ssh_host_*_key.pub")
	var keys []ssh.PublicKey
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if k, _, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
			keys = append(keys, k)
		}
	}
	return keys
}

func hasKey(keys []ssh.PublicKey, k ssh.PublicKey) bool {
	if k == nil {
		return false
	}
	for _, x := range keys {
		if bytes.Equal(x.Marshal(), k.Marshal()) {
			return true
		}
	}
	return false
}

// checkPAMHost decides whether r's host is known for sure, so it can be
// remembered: the host signed the challenge, and the request comes
// straight from it. Forwarded, the first server bound, which the person's
// own ssh named, must be one of the keys the host lists: later binds come
// from servers, which could pass one on. Not bound, as from a program on
// this computer, the host must be this computer. Otherwise, as with PuTTY
// or an older OpenSSH, it can't be told.
func (a *Agent) checkPAMHost(r *SignRequest, hostKeys []ssh.PublicKey) {
	if len(hostKeys) == 0 {
		return
	}
	r.PAMHostKey = hostKeys[0]
	switch {
	case r.Forwarded && hasKey(hostKeys, r.Via):
		r.PAMHostVerified = true
	case r.Forwarded:
		// It names one host but comes through another: a relay, or a
		// second hop. Answerable once, never remembered.
		r.PAMHostMismatch = true
	case !r.Bound:
		local := a.localHostKeys
		if local == nil {
			local = localHostKeys
		}
		r.PAMHostVerified = hasKey(local(), r.PAMHostKey)
	}
}

// hostAllowed reports whether r is already allowed on its host.
func (a *Agent) hostAllowed(r SignRequest) bool {
	if !r.PAM || !r.PAMHostVerified {
		return false
	}
	fp := ssh.FingerprintSHA256(r.PAMHostKey)
	a.mu.Lock()
	g, ok := a.hostGrants[fp]
	always := a.always
	a.mu.Unlock()
	if ok && a.now().Before(g.until) && (g.privileged || !r.Privileged) {
		return true
	}
	return !r.Privileged && always != nil && always.Has(fp)
}

// rememberHost records the answer, if it was to allow on the host.
func (a *Agent) rememberHost(r SignRequest, ans Answer, name string) {
	if !r.PAM || !r.PAMHostVerified {
		return
	}
	fp := ssh.FingerprintSHA256(r.PAMHostKey)
	switch {
	case ans == ApprovedForHost && r.CanAllowForHost:
		a.mu.Lock()
		if a.hostGrants == nil {
			a.hostGrants = map[string]hostGrant{}
		}
		a.hostGrants[fp] = hostGrant{until: a.now().Add(HostAllowance), privileged: r.Privileged}
		a.mu.Unlock()
	case ans == ApprovedAlwaysForHost && r.CanAlwaysForHost:
		a.mu.Lock()
		always := a.always
		a.mu.Unlock()
		if always != nil {
			_ = always.Add(fp, name)
		}
	}
}
