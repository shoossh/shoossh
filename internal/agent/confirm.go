package agent

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ConfirmMode says which signing requests the user is asked about first.
type ConfirmMode string

const (
	// ConfirmNone signs without asking, as before.
	ConfirmNone ConfirmMode = "none"
	// ConfirmForwarded asks about requests the client says are forwarded
	// from a server.
	ConfirmForwarded ConfirmMode = "forwarded"
	// ConfirmForwardedOrUnspecified also asks about requests whose client
	// doesn't specify whether they're forwarded: PuTTY, OpenSSH before 8.9,
	// and other SSH libraries.
	ConfirmForwardedOrUnspecified ConfirmMode = "forwarded-or-unspecified"
	// ConfirmAll asks about every request.
	ConfirmAll ConfirmMode = "all"
)

// DefaultConfirmMode applies when the confirm_logins setting isn't set:
// ask about requests forwarded from a server.
const DefaultConfirmMode = ConfirmForwarded

// ParseConfirmMode parses a value; "" gives ConfirmNone, the least strict,
// for a flag that only ever makes the setting stricter.
func ParseConfirmMode(s string) (ConfirmMode, error) {
	switch m := ConfirmMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "":
		return ConfirmNone, nil
	case ConfirmNone, ConfirmForwarded, ConfirmForwardedOrUnspecified, ConfirmAll:
		return m, nil
	}
	return "", fmt.Errorf("%q: confirming logins is all, forwarded-or-unspecified, forwarded or none", s)
}

// PrivilegedMode says what to do with privileged requests: signing with
// the privileged certificate, which a host accepts only when it requires
// privilege, or answering a host's PAM challenge for a privileged service,
// such as sudo.
type PrivilegedMode string

const (
	// PrivilegedAsk asks about every privileged request.
	PrivilegedAsk PrivilegedMode = "ask"
	// PrivilegedAskWhenOff asks only while privileged access isn't
	// switched on.
	PrivilegedAskWhenOff PrivilegedMode = "ask-when-off"
	// PrivilegedDeny refuses them, and doesn't offer the privileged
	// certificate at all.
	PrivilegedDeny PrivilegedMode = "deny"
)

// DefaultPrivilegedMode applies when the privileged_requests setting isn't
// set.
const DefaultPrivilegedMode = PrivilegedAskWhenOff

// ParsePrivilegedMode parses a value; "" gives the default.
func ParsePrivilegedMode(s string) (PrivilegedMode, error) {
	switch m := PrivilegedMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "":
		return DefaultPrivilegedMode, nil
	case PrivilegedAsk, PrivilegedAskWhenOff, PrivilegedDeny:
		return m, nil
	}
	return "", fmt.Errorf("%q: privileged requests are ask, ask-when-off or deny", s)
}

// SetPrivileged sets what to do with privileged requests, and on, which
// reports whether privileged access is switched on now. Until it's called,
// every privileged request is asked about.
func (a *Agent) SetPrivileged(mode PrivilegedMode, on func() bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.privMode, a.privOn = mode, on
}

// SignRequest describes a request to sign, for the user to approve.
type SignRequest struct {
	// User is the account the login is for, if the data is an SSH login.
	User string
	// Login is false when the data isn't an SSH login request, such as a
	// request to sign a file.
	Login bool
	// PAM: the data is a host's PAM challenge, for User on PAMHost through
	// the PAM service PAMService (such as sudo), as the host names them.
	PAM        bool
	PAMHost    string
	PAMService string
	// PAMHostKey is the host key that signed the PAM challenge, if any.
	// PAMHostVerified: the request comes straight from that host, so it
	// can be remembered. PAMHostMismatch: it is forwarded through another
	// server than the host it names: a relay, or a second hop.
	PAMHostKey                       ssh.PublicKey
	PAMHostVerified, PAMHostMismatch bool
	// CanAllowForHost and CanAlwaysForHost say which answers that allow
	// on the host the pop-up may offer: for a while, or always.
	CanAllowForHost, CanAlwaysForHost bool
	// Privileged: a host requires privilege for this: for a login it
	// accepted only the privileged certificate, and a PAM challenge says
	// so, for a service that raises rights, such as sudo. On: privileged
	// access was switched on.
	Privileged, On bool
	// Forwarded: the client said it is forwarding this request from a
	// server. Bound: the client said anything at all; when false, whether
	// it's forwarded is unknown.
	Forwarded, Bound bool
	// Host is the host key of the server being logged in to, and Via that
	// of the server a forwarded request comes from; nil if not known.
	Host, Via ssh.PublicKey
	// Key is set when the request is for a key added with ssh-add, rather
	// than the shoossh certificate.
	Key *AddedKeyInfo
	// pamPrivileged: the PAM challenge says the host needs privilege.
	pamPrivileged bool
	// loginKey is the key or certificate a login request is signed for.
	loginKey []byte
}

// Answer is what came of asking the user. Only Approved lets the agent
// sign.
type Answer int

const (
	// NotShown: the question couldn't be put to the user.
	NotShown Answer = iota
	// Approved: the user said yes.
	Approved
	// Denied: the user said no, or closed the question.
	Denied
	// NoAnswer: the user didn't answer in time.
	NoAnswer
	// ApprovedForHost: the user said yes, and to allow such requests from
	// this host for HostAllowance.
	ApprovedForHost
	// ApprovedAlwaysForHost: the user said yes, and to always allow such
	// requests from this host.
	ApprovedAlwaysForHost
)

// Yes reports whether the answer lets the agent sign.
func (ans Answer) Yes() bool {
	return ans == Approved || ans == ApprovedForHost || ans == ApprovedAlwaysForHost
}

// ConfirmFunc asks the user whether to sign. It returns NotShown if it
// can't ask, and should give up after a while, returning NoAnswer.
type ConfirmFunc func(SignRequest) Answer

// ErrDenied is returned when the user refused, or wasn't asked in time.
var ErrDenied = errors.New("agent: the user didn't approve this signature")

// SetConfirm sets which requests need the user's approval, and how to ask.
// It can be changed while the agent runs, such as when settings change.
func (a *Agent) SetConfirm(mode ConfirmMode, ask ConfirmFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.confirmMode, a.ask = mode, ask
}

// needsConfirm reports whether r must be approved under mode.
func needsConfirm(mode ConfirmMode, r SignRequest) bool {
	switch mode {
	case ConfirmAll:
		return true
	case ConfirmForwardedOrUnspecified:
		return r.Forwarded || !r.Bound
	case ConfirmForwarded:
		return r.Forwarded
	}
	return false
}

// Conn returns the agent as one client connection sees it. Whether a
// request is forwarded is told per connection, by the session-bind
// extension, so each connection needs its own.
func (a *Agent) Conn() sshagent.ExtendedAgent { return &conn{Agent: a} }

// Control is Conn for a connection to the control socket, which also
// answers the extensions registered with HandleExtension. Serve it only
// on an address that is never forwarded: not the one in SSH_AUTH_SOCK.
func (a *Agent) Control() sshagent.ExtendedAgent { return &conn{Agent: a, control: true} }

// conn is one client connection to the agent.
type conn struct {
	*Agent
	control bool
	mu      sync.Mutex
	binds   []sessionBind
}

type sessionBind struct {
	hostKey    ssh.PublicKey
	forwarding bool
}

// sessionBindExt is OpenSSH's session-bind@openssh.com: from OpenSSH 8.9,
// ssh tells the agent which server each connection is for, proved by that
// server's signature, and whether it is forwarding requests from it.
const sessionBindExt = "session-bind@openssh.com"

// Extension handles session-bind itself, and passes on the rest: on the
// control socket, the agent's control extensions too.
func (c *conn) Extension(name string, contents []byte) ([]byte, error) {
	if name != sessionBindExt {
		if c.control {
			return c.Agent.controlExtension(name, contents)
		}
		return c.Agent.Extension(name, contents)
	}
	var msg struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &msg); err != nil {
		return nil, fmt.Errorf("agent: session-bind: %w", err)
	}
	key, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return nil, fmt.Errorf("agent: session-bind host key: %w", err)
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(msg.Signature, sig); err != nil {
		return nil, fmt.Errorf("agent: session-bind signature: %w", err)
	}
	if err := key.Verify(msg.SessionID, sig); err != nil {
		return nil, fmt.Errorf("agent: session-bind signature doesn't verify: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.binds) >= 16 {
		return nil, errors.New("agent: too many session-binds on one connection")
	}
	c.binds = append(c.binds, sessionBind{key, msg.Forwarding})
	return []byte{agentSuccess}, nil
}

// SignEvent is what became of one request to sign, for the log.
type SignEvent struct {
	Request SignRequest
	// Asked: the agent tried to ask the user; Answer: what came of it.
	Asked  bool
	Answer Answer
	// Refused says why the agent refused without asking, or "".
	Refused string
	// HostAllowed: signed without asking, as the host was allowed.
	HostAllowed bool
	// Err is nil when the agent signed.
	Err error
}

// SetSignLog sets a function told about every request to sign, signed or
// not, once it's done.
func (a *Agent) SetSignLog(f func(SignEvent)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.signLog = f
}

// Sign implements agent.Agent.
func (c *conn) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

// SignWithFlags signs, as sign says, and tells the sign log.
func (c *conn) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	var ev SignEvent
	sig, err := c.sign(key, data, flags, &ev)
	ev.Err = err
	c.Agent.mu.RLock()
	logf := c.Agent.signLog
	c.Agent.mu.RUnlock()
	if logf != nil {
		logf(ev)
	}
	return sig, err
}

// sign asks the user first, if the mode says so, or for an added key, if
// it was added with ssh-add -c. Privileged requests follow the privileged
// mode instead. It records what happened in ev.
func (c *conn) sign(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags, ev *SignEvent) (*ssh.Signature, error) {
	c.Agent.mu.RLock()
	mode, ask := c.Agent.confirmMode, c.Agent.ask
	privMode, privOn, privCert, pamPrivCert := c.Agent.privMode, c.Agent.privOn, c.Agent.privCert, c.Agent.pamPrivCert
	c.Agent.mu.RUnlock()
	ev.Request = c.request(data)
	r := &ev.Request
	// approved asks the user, if there's a way to.
	approved := func() bool {
		if ask == nil {
			ev.Refused = "there's no way to ask"
			return false
		}
		ev.Asked = true
		ev.Answer = c.Agent.approve(ask, *r)
		c.Agent.rememberHost(*r, ev.Answer, r.PAMHost)
		return ev.Answer.Yes()
	}
	// hostAllowed: no need to ask, as the person allowed this host.
	hostAllowed := func() bool {
		if c.Agent.hostAllowed(*r) {
			ev.HostAllowed = true
			return true
		}
		return false
	}
	added, err := c.Agent.signable(key)
	if err != nil {
		return nil, err
	}
	// A PAM challenge is signed only with a PAM certificate, and a PAM
	// certificate signs only PAM challenges: its token is for PAM, not
	// for SSH logins, and an SSH login's token isn't for PAM.
	pamCert := c.Agent.isPAMCert(key.Marshal())
	switch {
	case r.PAM && !pamCert:
		ev.Refused = "a PAM challenge must name a PAM certificate"
		return nil, ErrDenied
	case pamCert && !r.PAM:
		ev.Refused = "a PAM certificate signs only PAM challenges"
		return nil, ErrDenied
	}
	if added != nil {
		r.Key = added.info()
		if (added.confirm || needsConfirm(mode, *r)) && !approved() {
			return nil, ErrDenied
		}
		return signAdded(added, data, flags)
	}
	// A PAM challenge says itself whether it's privileged, whichever key
	// it names: both certificates share the key.
	r.Privileged = r.pamPrivileged || isCert(privCert, key.Marshal()) || isCert(privCert, r.loginKey) || isCert(pamPrivCert, key.Marshal())
	// Allowing on the host is offered only for a host known for sure, and
	// never past a setting to ask every time; always, only where rights
	// aren't raised.
	r.CanAllowForHost = r.PAM && r.PAMHostVerified && !(r.Privileged && privMode == PrivilegedAsk)
	r.CanAlwaysForHost = r.CanAllowForHost && !r.Privileged
	if r.Privileged {
		r.On = privOn != nil && privOn()
		switch {
		case privMode == PrivilegedDeny:
			ev.Refused = "privileged requests are set to deny"
			return nil, ErrDenied
		case privMode == PrivilegedAskWhenOff && r.On:
			// switched on: no need to ask
		case hostAllowed():
		case !c.canSign(key):
			// nothing to sign with: don't ask for nothing
		case !approved():
			return nil, ErrDenied
		}
		return c.Agent.signShoossh(key, data, flags)
	}
	// With nothing to sign with, don't ask for nothing.
	if mode != "" && mode != ConfirmNone && needsConfirm(mode, *r) && c.canSign(key) && !hostAllowed() && !approved() {
		return nil, ErrDenied
	}
	return c.Agent.signShoossh(key, data, flags)
}

// canSign reports whether there's a current certificate to sign for key
// with: a PAM certificate, or the SSH one.
func (c *conn) canSign(key ssh.PublicKey) bool {
	if c.Agent.isPAMCert(key.Marshal()) {
		return len(c.Agent.pamCertificates()) > 0
	}
	return c.Certificate() != nil
}

// approve asks one question at a time, so several logins at once queue up
// rather than stacking pop-ups.
func (a *Agent) approve(ask ConfirmFunc, r SignRequest) Answer {
	a.askMu.Lock()
	defer a.askMu.Unlock()
	return ask(r)
}

// isCert reports whether blob is cert.
func isCert(cert *ssh.Certificate, blob []byte) bool {
	return cert != nil && len(blob) > 0 && bytes.Equal(cert.Marshal(), blob)
}

// request describes data for the user, from what this connection was told.
func (c *conn) request(data []byte) SignRequest {
	var r SignRequest
	r.User, r.loginKey, r.Login = loginUser(data)
	ch, isPAM := sshcert.ParsePAMChallenge(data)
	if isPAM {
		r.PAM, r.User, r.PAMHost, r.PAMService, r.pamPrivileged = true, ch.User, ch.Host, ch.Service, ch.Privileged
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r.Bound = len(c.binds) > 0
	for _, b := range c.binds {
		if b.forwarding {
			r.Forwarded = true
			if r.Via == nil {
				r.Via = b.hostKey // the server the request comes from
			}
		}
	}
	if n := len(c.binds); n > 0 && !c.binds[n-1].forwarding {
		r.Host = c.binds[n-1].hostKey // the server being logged in to
	}
	if isPAM {
		c.Agent.checkPAMHost(&r, ch.HostKeys)
	}
	return r
}

// loginUser reads the account from an SSH publickey login request
// (RFC 4252 section 7), the data ssh asks an agent to sign. OpenSSH 8.9 and
// later use publickey-hostbound-v00@openssh.com, which adds the server's
// host key at the end.
func loginUser(data []byte) (user string, key []byte, ok bool) {
	var req struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
		Rest      []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(data, &req); err != nil || req.Type != 50 || !req.HasSig {
		return "", nil, false
	}
	switch req.Method {
	case "publickey":
	case "publickey-hostbound-v00@openssh.com":
	default:
		return "", nil, false
	}
	return req.User, req.PubKey, true
}
