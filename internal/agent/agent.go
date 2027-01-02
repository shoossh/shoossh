// Package agent is the shoossh SSH agent: it holds the current shoossh
// certificate, signs SSH logins with the key, and renews the certificate
// before it expires.
package agent

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrReadOnly is returned for requests for the agent's private keys.
var ErrReadOnly = errors.New("the shoossh agent never hands out its keys")

// Agent is an ssh-agent that offers the current shoossh certificate first,
// then any keys added with ssh-add (see keys.go). The shoossh private key
// is used only through a crypto.Signer, so a TPM-backed key works unchanged
// and never leaves the agent.
type Agent struct {
	now func() time.Time

	mu     sync.RWMutex
	signer ssh.Signer
	cert   *ssh.Certificate
	// privCert, if set, also lists the privileged principal. It's offered
	// second, so hosts use it only when they require it, and signing with
	// it is a privileged request: see SetPrivileged.
	privCert *ssh.Certificate
	// pamCert and pamPrivCert carry the token for the PAM scope. They're
	// never in List, so ssh never offers them; a PAM helper asks for them
	// with sshcert.PAMCertificatesExtension, and they sign only PAM
	// challenges.
	pamCert, pamPrivCert *ssh.Certificate
	extensions           map[string]ExtensionFunc
	// confirmMode and ask: see SetConfirm. askMu keeps to one question at
	// a time.
	confirmMode ConfirmMode
	ask         ConfirmFunc
	askMu       sync.Mutex
	// signLog: see SetSignLog.
	signLog func(SignEvent)
	bindLog func(BindEvent)
	// privMode and privOn: see SetPrivileged.
	privMode PrivilegedMode
	privOn   func() bool
	// always: hosts always allowed for PAM requests; hostGrants: hosts
	// allowed for a while, by ID (see hosts.go).
	// localHostKeys, if set, replaces reading this computer's host keys.
	always        AlwaysHosts
	hostGrants    map[string]HostGrant
	localHostKeys func() []ssh.PublicKey
	// added: keys added with ssh-add, in the order added.
	added []*addedKey
	// locked by ssh-add -x, with a salted hash of the passphrase.
	locked             bool
	lockSalt, lockHash []byte
	unlockMu           sync.Mutex
	whenLocked         map[string]bool
	keyWatchers        []func(string)
	// screenLocked: see SetScreenLock.
	screenLocked func() bool
	hold         string // see SetHold
	userLocked   bool   // see SetUserLock
}

// ExtensionFunc answers an agent protocol extension request. Its reply is
// sent to the client after an SSH_AGENT_SUCCESS byte.
type ExtensionFunc func(contents []byte) ([]byte, error)

// HandleExtension registers fn for extension requests of type name, such as
// sign-in@shoossh.org. These control the agent, so they're answered
// only on its control socket (see Control), never on the socket ssh uses,
// which ssh -A and PuTTY forward to servers.
func (a *Agent) HandleExtension(name string, fn ExtensionFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.extensions == nil {
		a.extensions = map[string]ExtensionFunc{}
	}
	a.extensions[name] = fn
}

var _ sshagent.ExtendedAgent = (*Agent)(nil)

// New returns an agent that signs with key. It offers nothing until
// SetCertificate is called.
func New(key crypto.Signer) (*Agent, error) {
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		return nil, err
	}
	return &Agent{signer: signer, now: time.Now}, nil
}

// SetCertificate replaces the certificate the agent offers. The certificate
// must be for the agent's key.
func (a *Agent) SetCertificate(cert *ssh.Certificate) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !bytes.Equal(cert.Key.Marshal(), a.signer.PublicKey().Marshal()) {
		return errors.New("agent: certificate is for a different key")
	}
	a.cert = cert
	return nil
}

// SetPrivilegedCertificate sets the privileged certificate, offered after
// the ordinary one, or removes it with nil. It must be for the agent's key.
func (a *Agent) SetPrivilegedCertificate(cert *ssh.Certificate) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cert != nil && !bytes.Equal(cert.Key.Marshal(), a.signer.PublicKey().Marshal()) {
		return errors.New("agent: certificate is for a different key")
	}
	a.privCert = cert
	return nil
}

// SetPAMCertificates sets the PAM certificates, ordinary and privileged,
// or removes them with nil. They must be for the agent's key.
func (a *Agent) SetPAMCertificates(cert, priv *ssh.Certificate) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range []*ssh.Certificate{cert, priv} {
		if c != nil && !bytes.Equal(c.Key.Marshal(), a.signer.PublicKey().Marshal()) {
			return errors.New("agent: certificate is for a different key")
		}
	}
	a.pamCert, a.pamPrivCert = cert, priv
	return nil
}

// pamCertificates returns the current PAM certificates, ordinary first,
// leaving out expired ones, and the privileged one while privileged
// requests are denied.
func (a *Agent) pamCertificates() []*ssh.Certificate {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := a.now().Unix()
	var certs []*ssh.Certificate
	if c := a.pamCert; c != nil && now < int64(c.ValidBefore) {
		certs = append(certs, c)
	}
	if c := a.pamPrivCert; c != nil && a.privMode != PrivilegedDeny && now < int64(c.ValidBefore) {
		certs = append(certs, c)
	}
	return certs
}

// isPAMCert reports whether blob is one of the PAM certificates.
func (a *Agent) isPAMCert(blob []byte) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return isCert(a.pamCert, blob) || isCert(a.pamPrivCert, blob)
}

// ClearCertificate stops offering the certificates, such as on signing out.
func (a *Agent) ClearCertificate() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cert, a.privCert, a.pamCert, a.pamPrivCert = nil, nil, nil, nil
}

// SetIdentity replaces both the key and the certificate, for when signing in
// again created a new key (such as moving from a software key to the TPM).
// The certificate must be for key.
func (a *Agent) SetIdentity(key crypto.Signer, cert *ssh.Certificate) error {
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		return err
	}
	if !bytes.Equal(cert.Key.Marshal(), signer.PublicKey().Marshal()) {
		return errors.New("agent: certificate is for a different key")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.signer, a.cert, a.privCert, a.pamCert, a.pamPrivCert = signer, cert, nil, nil, nil
	return nil
}

// identity returns the current certificate, if it hasn't expired, and the
// key it is for.
func (a *Agent) identity() (ssh.Signer, *ssh.Certificate) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.cert == nil || a.now().Unix() >= int64(a.cert.ValidBefore) {
		return a.signer, nil
	}
	return a.signer, a.cert
}

// Certificate returns the current certificate, or nil if there is none or it
// has expired.
func (a *Agent) Certificate() *ssh.Certificate {
	_, cert := a.identity()
	return cert
}

// privileged returns the current privileged certificate, if there is one,
// it hasn't expired and privileged requests aren't denied.
func (a *Agent) privileged() *ssh.Certificate {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.privCert == nil || a.privMode == PrivilegedDeny || a.now().Unix() >= int64(a.privCert.ValidBefore) {
		return nil
	}
	return a.privCert
}

// List implements agent.Agent. It offers only current certificates; an
// expired one is withdrawn rather than offered to be rejected. The ordinary
// certificate comes first, so ssh tries the privileged one only when a
// host rejects the ordinary one. Added keys follow. A locked agent, or one
// on a locked computer (SetScreenLock), locked by the user (SetUserLock) or
// on hold (SetHold), lists nothing.
func (a *Agent) List() ([]*sshagent.Key, error) {
	keys, _ := a.list()
	return keys, nil
}

// list is List, and returns why, if the keys are held back (heldBack).
func (a *Agent) list() (offered []*sshagent.Key, held error) {
	if a.Locked() {
		return nil, nil
	}
	if err := a.heldBack(); err != nil {
		return nil, err
	}
	var keys []*sshagent.Key
	for _, cert := range []*ssh.Certificate{a.Certificate(), a.privileged()} {
		if cert != nil {
			keys = append(keys, &sshagent.Key{Format: cert.Type(), Blob: cert.Marshal(), Comment: "shoossh " + cert.KeyId})
		}
	}
	return append(keys, a.addedKeys()...), nil
}

// Sign implements agent.Agent.
func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags implements agent.ExtendedAgent. It signs for the current
// certificate or its key, or for an added key. An added key that must be
// confirmed is signed with only through Conn, which asks.
func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if k, err := a.signable(key); k != nil || err != nil {
		if err != nil {
			return nil, err
		}
		if k.confirm {
			return nil, ErrDenied
		}
		return signAdded(k, data, flags)
	}
	return a.signShoossh(key, data, flags)
}

// signable returns the added key for key, if there is one, or ErrLocked
// or heldBack's error.
func (a *Agent) signable(key ssh.PublicKey) (*addedKey, error) {
	if a.Locked() {
		return nil, ErrLocked
	}
	if err := a.heldBack(); err != nil {
		return nil, err
	}
	return a.addedKey(key.Marshal()), nil
}

// signShoossh signs for the current certificate or its key, or for a
// current PAM certificate.
func (a *Agent) signShoossh(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	signer, cert := a.identity()
	blob := key.Marshal()
	isPAM := slices.ContainsFunc(a.pamCertificates(), func(c *ssh.Certificate) bool { return bytes.Equal(blob, c.Marshal()) })
	if cert == nil && !isPAM {
		return nil, errors.New("agent: no current shoossh certificate")
	}
	priv := a.privileged()
	if !isPAM && !bytes.Equal(blob, cert.Marshal()) && !bytes.Equal(blob, signer.PublicKey().Marshal()) &&
		(priv == nil || !bytes.Equal(blob, priv.Marshal())) {
		return nil, errors.New("agent: unknown key")
	}
	if flags&(sshagent.SignatureFlagRsaSha256|sshagent.SignatureFlagRsaSha512) != 0 {
		return nil, fmt.Errorf("agent: RSA signature flags requested for a %s key", signer.PublicKey().Type())
	}
	return signer.Sign(rand.Reader, data)
}

// Signers implements agent.Agent. The agent never hands out its key.
func (a *Agent) Signers() ([]ssh.Signer, error) { return nil, ErrReadOnly }

// Extension implements agent.ExtendedAgent, for the socket ssh uses, which
// may be forwarded to servers: it answers only
// sshcert.PAMCertificatesExtension. The extensions registered with
// HandleExtension, which control the agent, are answered only on the
// control socket.
func (a *Agent) Extension(name string, contents []byte) ([]byte, error) {
	if name == sshcert.PAMCertificatesExtension {
		if a.Locked() {
			return nil, ErrLocked
		}
		if err := a.heldBack(); err != nil {
			return nil, err
		}
		return append([]byte{agentSuccess}, sshcert.MarshalCertificates(a.pamCertificates())...), nil
	}
	return nil, sshagent.ErrExtensionUnsupported
}

// controlExtension answers an extension on the control socket: those
// registered with HandleExtension, then the rest as Extension does.
func (a *Agent) controlExtension(name string, contents []byte) ([]byte, error) {
	a.mu.RLock()
	fn := a.extensions[name]
	refused := a.locked && !a.whenLocked[name]
	a.mu.RUnlock()
	if refused && fn != nil {
		return nil, ErrLocked
	}
	if fn == nil {
		return a.Extension(name, contents)
	}
	reply, err := fn(contents)
	if err != nil {
		return nil, err
	}
	return append([]byte{agentSuccess}, reply...), nil
}

// agentSuccess is SSH_AGENT_SUCCESS. The x/crypto server sends an extension's
// reply as the whole response message, so it must start with a message type.
const agentSuccess = 6

// CallExtension sends an extension request to the agent at address, its
// control socket for the extensions registered with HandleExtension, and
// returns its reply.
func CallExtension(address, name string, contents []byte) ([]byte, error) {
	conn, err := Dial(address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	reply, err := sshagent.NewClient(conn).Extension(name, contents)
	if err != nil {
		return nil, err
	}
	if len(reply) == 0 || reply[0] != agentSuccess {
		return nil, errors.New("agent: unexpected extension reply")
	}
	return reply[1:], nil
}
