package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostAllowance and HostAllowanceLong are how long "allow on this host"
// lasts: the pop-up offers both.
const (
	HostAllowance     = time.Hour
	HostAllowanceLong = 8 * time.Hour
)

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

// HostGrant is a host allowed for a while: requests like the one the
// person allowed are signed without asking until Until.
type HostGrant struct {
	// ID names the grant, for ForgetHost.
	ID string
	// PAM: for PAM requests from the host; otherwise for SSH logins to it.
	PAM bool
	// Name is the name a PAM host gave itself; "" for SSH logins.
	Name string
	// Hosts are the host keys, proved by session binding: for PAM, the
	// host; for SSH logins, the servers a forwarded request came through,
	// then the server logged in to, last.
	Hosts []ssh.PublicKey
	// Privileged: it covers privileged requests too.
	Privileged bool
	Until      time.Time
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

// ForgetHost drops the host allowed for a while with this ID, reporting
// whether there was one.
func (a *Agent) ForgetHost(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.hostGrants[id]
	delete(a.hostGrants, id)
	return ok
}

// HostGrants lists the hosts allowed for a while, soonest to end first.
func (a *Agent) HostGrants() []HostGrant {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	var list []HostGrant
	for id, g := range a.hostGrants {
		if !now.Before(g.Until) {
			delete(a.hostGrants, id)
			continue
		}
		list = append(list, g)
	}
	slices.SortFunc(list, func(x, y HostGrant) int {
		if c := x.Until.Compare(y.Until); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
	return list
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

// grantFor is the grant r would make or use, if its host is proved: for
// PAM, by the host's signature and the session binding; for an SSH login,
// by the session binding alone.
func grantFor(r SignRequest) (HostGrant, bool) {
	switch {
	case r.PAM && r.PAMHostVerified:
		return HostGrant{ID: "pam " + ssh.FingerprintSHA256(r.PAMHostKey), PAM: true, Name: r.PAMHost,
			Hosts: []ssh.PublicKey{r.PAMHostKey}}, true
	case !r.PAM && r.Login && r.LoginHostVerified && r.Key == nil:
		fps := make([]string, len(r.hostPath))
		for i, k := range r.hostPath {
			fps[i] = ssh.FingerprintSHA256(k)
		}
		return HostGrant{ID: "ssh " + strings.Join(fps, " > "), Hosts: r.hostPath}, true
	}
	return HostGrant{}, false
}

// hostAllowed reports whether r is already allowed on its host.
func (a *Agent) hostAllowed(r SignRequest) bool {
	want, ok := grantFor(r)
	if !ok {
		return false
	}
	a.mu.Lock()
	g, ok := a.hostGrants[want.ID]
	always := a.always
	a.mu.Unlock()
	if ok && a.now().Before(g.Until) && (g.Privileged || !r.Privileged) {
		return true
	}
	return r.PAM && !r.Privileged && always != nil && always.Has(ssh.FingerprintSHA256(r.PAMHostKey))
}

// rememberHost records the answer, if it was to allow on the host.
func (a *Agent) rememberHost(r SignRequest, ans Answer) {
	g, ok := grantFor(r)
	if !ok {
		return
	}
	switch {
	case (ans == ApprovedForHost || ans == ApprovedForHostLong) && r.CanAllowForHost:
		g.Privileged = r.Privileged
		g.Until = a.now().Add(HostAllowance)
		if ans == ApprovedForHostLong {
			g.Until = a.now().Add(HostAllowanceLong)
		}
		a.mu.Lock()
		if a.hostGrants == nil {
			a.hostGrants = map[string]HostGrant{}
		}
		a.hostGrants[g.ID] = g
		a.mu.Unlock()
	case ans == ApprovedAlwaysForHost && r.CanAlwaysForHost:
		a.mu.Lock()
		always := a.always
		a.mu.Unlock()
		if always != nil {
			_ = always.Add(ssh.FingerprintSHA256(r.PAMHostKey), r.PAMHost)
		}
	}
}
