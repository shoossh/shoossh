package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/secret"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Besides the shoossh certificates, the agent holds keys added with ssh-add
// (or Pageant's equivalent), so one agent serves both. They're kept only in
// memory, each private key encrypted there as the refresh token is
// (CryptProtectMemory on Windows), and are gone when the agent stops.

// maxAddedKeys limits the keys ssh-add can add.
const maxAddedKeys = 64

// ErrLocked is returned while the agent is locked (ssh-add -x).
var ErrLocked = errors.New("agent: locked; unlock it with ssh-add -X")

// errShooshKey is returned for requests to remove the shoossh key.
var errShooshKey = errors.New("agent: the shoossh certificate can't be removed; sign out instead")

// addedKey is a key added with ssh-add.
type addedKey struct {
	pub     ssh.PublicKey    // what List offers: the certificate, if there is one
	cert    *ssh.Certificate // nil for a plain key
	priv    *secret.Box      // the private key, PKCS #8
	comment string
	expires time.Time // zero: until removed
	confirm bool      // ssh-add -c: ask before each use
	timer   *time.Timer
}

func (k *addedKey) destroy() {
	if k.timer != nil {
		k.timer.Stop()
	}
	k.priv.Destroy()
}

// signer opens the private key for one signature.
func (k *addedKey) signer() (ssh.Signer, error) {
	der, err := k.priv.Open()
	if err != nil {
		return nil, err
	}
	defer clear(der)
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	if k.cert != nil {
		return ssh.NewCertSigner(k.cert, s)
	}
	return s, nil
}

// AddedKeyInfo describes an added key, for the confirmation pop-up.
type AddedKeyInfo struct {
	Comment     string
	Type        string // such as ssh-ed25519
	Fingerprint string // SHA256:...
	// Confirm: it was added with ssh-add -c.
	Confirm bool
}

func (k *addedKey) info() *AddedKeyInfo {
	key := k.pub
	if k.cert != nil {
		key = k.cert.Key
	}
	return &AddedKeyInfo{Comment: k.comment, Type: k.pub.Type(), Fingerprint: ssh.FingerprintSHA256(key), Confirm: k.confirm}
}

// Describe names an added key, such as "alice@laptop (ssh-ed25519
// SHA256:...)".
func (i *AddedKeyInfo) Describe() string {
	name := i.Comment
	switch {
	case name == "":
		name = "a key with no comment"
	case !showable(name): // it can come from a server, by ssh-add there
		name = "a key whose comment can't be shown"
	}
	return fmt.Sprintf("%s (%s %s)", name, i.Type, i.Fingerprint)
}

// WatchKeys calls fn with a line for the log whenever keys are added or
// removed, the agent is locked or unlocked, or keys are requested while the
// screen is locked.
func (a *Agent) WatchKeys(fn func(string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keyWatchers = append(a.keyWatchers, fn)
}

// tell passes msg to the watchers. Call it without a.mu held.
func (a *Agent) tell(format string, args ...any) {
	a.mu.RLock()
	ws := a.keyWatchers
	a.mu.RUnlock()
	msg := fmt.Sprintf(format, args...)
	for _, fn := range ws {
		fn(msg)
	}
}

// isShooshLocked reports whether blob is the shoossh key or one of its
// certificates. Call it with a.mu held.
func (a *Agent) isShooshLocked(blob []byte) bool {
	return bytes.Equal(blob, a.signer.PublicKey().Marshal()) || isCert(a.cert, blob) || isCert(a.privCert, blob) ||
		isCert(a.pamCert, blob) || isCert(a.pamPrivCert, blob)
}

// Add implements agent.Agent: ssh-add. Keys stay only in memory.
// Constraint extensions, such as ssh-add -h's destination restrictions,
// are rejected rather than ignored.
func (a *Agent) Add(k sshagent.AddedKey) error {
	if len(k.ConstraintExtensions) > 0 {
		names := make([]string, len(k.ConstraintExtensions))
		for i, c := range k.ConstraintExtensions {
			names[i] = c.ExtensionName
		}
		return fmt.Errorf("agent: shoossh doesn't support the key constraint %s", strings.Join(names, ", "))
	}
	priv := k.PrivateKey
	switch p := priv.(type) {
	case *ed25519.PrivateKey:
		priv = *p
	case ed25519.PrivateKey, *rsa.PrivateKey, *ecdsa.PrivateKey:
	default:
		return fmt.Errorf("agent: shoossh doesn't hold %T keys", priv)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}
	pub := signer.PublicKey()
	if k.Certificate != nil {
		if !bytes.Equal(k.Certificate.Key.Marshal(), pub.Marshal()) {
			return errors.New("agent: the certificate is for a different key")
		}
		pub = k.Certificate
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	box, err := secret.New(der)
	clear(der)
	if err != nil {
		return err
	}
	nk := &addedKey{pub: pub, cert: k.Certificate, priv: box, comment: k.Comment, confirm: k.ConfirmBeforeUse}

	a.mu.Lock()
	if a.locked {
		a.mu.Unlock()
		box.Destroy()
		return ErrLocked
	}
	blob := pub.Marshal()
	if a.isShooshLocked(blob) || a.isShooshLocked(signer.PublicKey().Marshal()) {
		a.mu.Unlock()
		box.Destroy()
		return errors.New("agent: that's the shoossh key")
	}
	a.pruneLocked()
	i := a.findLocked(blob)
	if i < 0 && len(a.added) >= maxAddedKeys {
		a.mu.Unlock()
		box.Destroy()
		return fmt.Errorf("agent: shoossh holds at most %d added keys", maxAddedKeys)
	}
	if k.LifetimeSecs > 0 {
		life := time.Duration(k.LifetimeSecs) * time.Second
		nk.expires = a.now().Add(life)
		// Destroy it when due, not when next listed.
		nk.timer = time.AfterFunc(life, func() {
			a.mu.Lock()
			n := len(a.added)
			a.pruneLocked()
			n -= len(a.added)
			a.mu.Unlock()
			if n > 0 {
				a.tell("added key expired: %s", nk.info().Describe())
			}
		})
	}
	if i >= 0 {
		a.added[i].destroy()
		a.added[i] = nk // ssh-add again: new constraints, same place
	} else {
		a.added = append(a.added, nk)
	}
	a.mu.Unlock()

	var how []string
	if !nk.expires.IsZero() {
		how = append(how, "for "+(time.Duration(k.LifetimeSecs)*time.Second).String())
	}
	if nk.confirm {
		how = append(how, "asking before each use")
	}
	msg := "added key " + nk.info().Describe()
	if len(how) > 0 {
		msg += ", " + strings.Join(how, ", ")
	}
	a.tell("%s", msg)
	return nil
}

// findLocked returns the index of the added key with this blob, or -1.
func (a *Agent) findLocked(blob []byte) int {
	for i, k := range a.added {
		if bytes.Equal(k.pub.Marshal(), blob) {
			return i
		}
	}
	return -1
}

// pruneLocked destroys added keys whose lifetime is up.
func (a *Agent) pruneLocked() {
	if len(a.added) == 0 {
		return
	}
	now := a.now()
	kept := a.added[:0]
	for _, k := range a.added {
		if !k.expires.IsZero() && !now.Before(k.expires) {
			k.destroy()
			continue
		}
		kept = append(kept, k)
	}
	clear(a.added[len(kept):])
	a.added = kept
}

// addedKey returns the added key with this blob, if it's current.
func (a *Agent) addedKey(blob []byte) *addedKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked()
	if i := a.findLocked(blob); i >= 0 {
		return a.added[i]
	}
	return nil
}

// addedKeys lists the current added keys.
func (a *Agent) addedKeys() []*sshagent.Key {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked()
	keys := make([]*sshagent.Key, 0, len(a.added))
	for _, k := range a.added {
		keys = append(keys, &sshagent.Key{Format: k.pub.Type(), Blob: k.pub.Marshal(), Comment: k.comment})
	}
	return keys
}

// signAdded signs with an added key, honouring RSA's signature flags.
func signAdded(k *addedKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	s, err := k.signer()
	if err != nil {
		return nil, err
	}
	var algo string
	switch {
	case flags&sshagent.SignatureFlagRsaSha256 != 0:
		algo = ssh.KeyAlgoRSASHA256
	case flags&sshagent.SignatureFlagRsaSha512 != 0:
		algo = ssh.KeyAlgoRSASHA512
	default:
		return s.Sign(rand.Reader, data)
	}
	as, ok := s.(ssh.AlgorithmSigner)
	if !ok || !strings.HasPrefix(s.PublicKey().Type(), "ssh-rsa") {
		return nil, fmt.Errorf("agent: RSA signature flags requested for a %s key", s.PublicKey().Type())
	}
	return as.SignWithAlgorithm(rand.Reader, data, algo)
}

// Remove implements agent.Agent: ssh-add -d. The shoossh key stays: sign
// out to stop it being offered.
func (a *Agent) Remove(key ssh.PublicKey) error {
	blob := key.Marshal()
	a.mu.Lock()
	if a.locked {
		a.mu.Unlock()
		return ErrLocked
	}
	if a.isShooshLocked(blob) {
		a.mu.Unlock()
		return errShooshKey
	}
	i := a.findLocked(blob)
	if i < 0 {
		a.mu.Unlock()
		return errors.New("agent: key not found")
	}
	k := a.added[i]
	k.destroy()
	a.added = append(a.added[:i], a.added[i+1:]...)
	a.mu.Unlock()
	a.tell("removed key %s", k.info().Describe())
	return nil
}

// RemoveAll implements agent.Agent: ssh-add -D. It removes the added keys
// only; the shoossh certificate stays.
func (a *Agent) RemoveAll() error {
	a.mu.Lock()
	if a.locked {
		a.mu.Unlock()
		return ErrLocked
	}
	n := len(a.added)
	for _, k := range a.added {
		k.destroy()
	}
	clear(a.added)
	a.added = nil
	a.mu.Unlock()
	if n > 0 {
		a.tell("removed all %d added keys", n)
	}
	return nil
}

// unlockDelay slows guessing the lock's passphrase, as OpenSSH's agent
// does.
var unlockDelay = time.Second

// Lock implements agent.Agent: ssh-add -x. While locked, the agent offers
// and signs with no key, the shoossh certificate included, and rejects its
// own extensions except signing out.
func (a *Agent) Lock(passphrase []byte) error {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	a.mu.Lock()
	if a.locked {
		a.mu.Unlock()
		return ErrLocked
	}
	a.locked, a.lockSalt, a.lockHash = true, salt, lockHash(salt, passphrase)
	a.mu.Unlock()
	a.tell("locked")
	return nil
}

// Unlock implements agent.Agent: ssh-add -X.
func (a *Agent) Unlock(passphrase []byte) error {
	a.unlockMu.Lock() // one guess at a time
	defer a.unlockMu.Unlock()
	a.mu.Lock()
	if !a.locked {
		a.mu.Unlock()
		return errors.New("agent: not locked")
	}
	if subtle.ConstantTimeCompare(lockHash(a.lockSalt, passphrase), a.lockHash) != 1 {
		a.mu.Unlock()
		a.tell("unlock rejected: wrong passphrase")
		time.Sleep(unlockDelay)
		return errors.New("agent: wrong passphrase")
	}
	a.locked, a.lockSalt, a.lockHash = false, nil, nil
	a.mu.Unlock()
	a.tell("unlocked")
	return nil
}

func lockHash(salt, passphrase []byte) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write(passphrase)
	return h.Sum(nil)
}

// Locked reports whether the agent is locked.
func (a *Agent) Locked() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.locked
}

// AllowWhenLocked lets extension requests of type name through while the
// agent is locked, such as signing out.
func (a *Agent) AllowWhenLocked(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.whenLocked == nil {
		a.whenLocked = map[string]bool{}
	}
	a.whenLocked[name] = true
}
