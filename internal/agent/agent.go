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
	"sync"
	"time"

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
	privCert   *ssh.Certificate
	extensions map[string]ExtensionFunc
	// confirmMode and ask: see SetConfirm. askMu keeps to one question at
	// a time.
	confirmMode ConfirmMode
	ask         ConfirmFunc
	askMu       sync.Mutex
	// signLog: see SetSignLog.
	signLog func(SignEvent)
	// privMode and privOn: see SetPrivileged.
	privMode PrivilegedMode
	privOn   func() bool
	// always, hostGrants: hosts allowed for PAM requests (see hosts.go).
	// localHostKeys, if set, replaces reading this computer's host keys.
	always        AlwaysHosts
	hostGrants    map[string]hostGrant
	localHostKeys func() []ssh.PublicKey
	// added: keys added with ssh-add, in the order added.
	added []*addedKey
	// locked by ssh-add -x, with a salted hash of the passphrase.
	locked             bool
	lockSalt, lockHash []byte
	unlockMu           sync.Mutex
	whenLocked         map[string]bool
	keyWatchers        []func(string)
}

// ExtensionFunc answers an agent protocol extension request. Its reply is
// sent to the client after an SSH_AGENT_SUCCESS byte.
type ExtensionFunc func(contents []byte) ([]byte, error)

// HandleExtension registers fn for extension requests of type name, such as
// refresh-token@shoossh.org. Only the user's own processes can connect to
// the agent.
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

// ClearCertificate stops offering the certificates, such as on signing out.
func (a *Agent) ClearCertificate() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cert, a.privCert = nil, nil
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
	a.signer, a.cert, a.privCert = signer, cert, nil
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
// expired one is withdrawn rather than offered to be refused. The ordinary
// certificate comes first, so ssh tries the privileged one only when a
// host refuses the ordinary one. Added keys follow. A locked agent lists
// nothing.
func (a *Agent) List() ([]*sshagent.Key, error) {
	if a.Locked() {
		return nil, nil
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

// signable returns the added key for key, if there is one, or ErrLocked.
func (a *Agent) signable(key ssh.PublicKey) (*addedKey, error) {
	if a.Locked() {
		return nil, ErrLocked
	}
	return a.addedKey(key.Marshal()), nil
}

// signShoossh signs for the current certificate or its key.
func (a *Agent) signShoossh(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	signer, cert := a.identity()
	if cert == nil {
		return nil, errors.New("agent: no current shoossh certificate")
	}
	blob := key.Marshal()
	priv := a.privileged()
	if !bytes.Equal(blob, cert.Marshal()) && !bytes.Equal(blob, signer.PublicKey().Marshal()) &&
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

// Extension implements agent.ExtendedAgent.
func (a *Agent) Extension(name string, contents []byte) ([]byte, error) {
	a.mu.RLock()
	fn := a.extensions[name]
	refused := a.locked && !a.whenLocked[name]
	a.mu.RUnlock()
	if refused && fn != nil {
		return nil, ErrLocked
	}
	if fn == nil {
		return nil, sshagent.ErrExtensionUnsupported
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

// CallExtension sends an extension request to the agent at address and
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
