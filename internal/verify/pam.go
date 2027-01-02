package verify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// DefaultPrivilegedServices are the PAM services that raise rights, used
// when the configuration has no privileged_service.
var DefaultPrivilegedServices = []string{"sudo", "sudo-i"}

// PAMAgent is the part of an SSH agent CheckPAM uses: the extension that
// lists the PAM certificates, and signing.
type PAMAgent interface {
	Extension(name string, contents []byte) ([]byte, error)
	Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error)
}

// ErrAgentNotShoossh is returned by CheckPAM for an agent that doesn't
// answer the extension that lists the PAM certificates: it isn't shoossh.
// It wasn't asked to sign anything, so another agent can be tried.
var ErrAgentNotShoossh = errors.New("the SSH agent isn't shoossh, or is too old to answer PAM challenges")

// agentSuccess is SSH_AGENT_SUCCESS, which starts an extension's reply.
const agentSuccess = 6

// pamCertificates asks the agent for its PAM certificates.
func pamCertificates(a PAMAgent) ([]*ssh.Certificate, error) {
	reply, err := a.Extension(sshcert.PAMCertificatesExtension, nil)
	if errors.Is(err, sshagent.ErrExtensionUnsupported) {
		return nil, ErrAgentNotShoossh
	}
	if err != nil {
		return nil, fmt.Errorf("the SSH agent: %w", err)
	}
	if len(reply) == 0 || reply[0] != agentSuccess {
		return nil, fmt.Errorf("%w: it gave an unexpected reply", ErrAgentNotShoossh)
	}
	certs, err := sshcert.ParseCertificates(reply[1:])
	if err != nil {
		return nil, fmt.Errorf("the SSH agent's PAM certificates: %w", err)
	}
	return certs, nil
}

// PrivilegedService reports whether the PAM service raises rights.
func (c *Config) PrivilegedService(service string) bool {
	services := c.PrivilegedServices
	if len(services) == 0 {
		services = DefaultPrivilegedServices
	}
	return slices.Contains(services, service)
}

// PAMRequest is one PAM authentication to check.
type PAMRequest struct {
	Service string // PAM_SERVICE, such as sudo
	User    string // PAM_USER: the person asking, authenticating as themselves
	Host    string // the host's name, for the agent's pop-up
	// Challenge returns the data for the agent to sign, made with a fresh
	// nonce, privileged or not, and signed by the host's key: the caller
	// does that while it can still read the key, as root. If nil, the
	// challenge names no host key.
	Challenge func(privileged bool) ([]byte, error)
}

// CheckPAM decides whether the shoossh agent at the other end of a lets
// r.User authenticate as themselves to r.Service, without a password. It
// asks the agent for its PAM certificates, whose token is for the PAM
// scope (pam_scope, or pam.login). One must pass every other check an
// SSH login as user would, and its key must sign a fresh challenge now,
// so a certificate copied or recorded earlier is no use.
//
// A privileged service (privileged_service, or sudo and sudo-i) also
// needs the certificate to:
//
//   - list the privileged principal, shoossh-privileged: it's the
//     privileged certificate;
//   - carry a token holding the privileged role,
//     access.privileged.
//
// The caller makes sure user is the person asking: shoossh never answers
// for another account.
func (v *Verifier) CheckPAM(ctx context.Context, r PAMRequest, a PAMAgent) (*Result, error) {
	certs, err := pamCertificates(a)
	if err != nil {
		return nil, err
	}
	if r.Challenge == nil {
		r.Challenge = func(privileged bool) ([]byte, error) {
			nonce := make([]byte, 32)
			if _, err := rand.Read(nonce); err != nil {
				return nil, err
			}
			return sshcert.PAMChallenge{Host: r.Host, Service: r.Service, User: r.User, Privileged: privileged, Nonce: nonce}.Marshal(), nil
		}
	}
	privileged := v.Config.PrivilegedService(r.Service)
	principal := sshcert.PrivilegedPrincipal
	var firstErr error
	for _, cert := range certs {
		if _, err := sshcert.Token(cert); err != nil {
			continue // not a shoossh certificate
		}
		privCert := slices.Contains(cert.ValidPrincipals, principal)
		if privileged && !privCert {
			// Not even checked: only the privileged certificate will do.
			if firstErr == nil {
				firstErr = fmt.Errorf("%w: the certificate doesn't list %s", ErrPrivilegedCertificate, principal)
			}
			continue
		}
		res, err := v.checkPAMCert(ctx, r, cert, privileged, privCert, a)
		if err == nil {
			return res, nil
		}
		// The ordinary certificate's rejection says least: keep the
		// privileged one's reason if there is one.
		if firstErr == nil || errors.Is(firstErr, ErrPrivilegedCertificate) {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("the shoossh agent has no PAM certificate: its sign-in has no token for the %s scope", v.Config.PAMScope)
	}
	return nil, firstErr
}

func (v *Verifier) checkPAMCert(ctx context.Context, r PAMRequest, cert *ssh.Certificate, privileged, privCert bool, a PAMAgent) (*Result, error) {
	res, err := v.check(ctx, r.User, cert.Type(), base64.StdEncoding.EncodeToString(cert.Marshal()), v.Config.PAMScope)
	if err != nil {
		return nil, err
	}
	if privileged {
		if !slices.Contains(res.Roles, sshcert.PrivilegedRole) {
			return nil, fmt.Errorf("%s needs the %s role, which the token doesn't hold (token roles: %s)",
				r.Service, sshcert.PrivilegedRole, describeRoles(res.Roles))
		}
	}
	// Privileged whenever the privileged certificate answers: both
	// certificates share the key, so the agent goes by what the signed
	// data says, not by which certificate is named.
	data, err := r.Challenge(privileged || privCert)
	if err != nil {
		return nil, err
	}
	sig, err := a.Sign(cert, data)
	if err != nil {
		return nil, fmt.Errorf("the agent didn't sign the challenge (%v); it may have been refused at the pop-up", err)
	}
	if err := cert.Key.Verify(data, sig); err != nil {
		return nil, errors.New("the challenge's signature doesn't verify with the certificate's key")
	}
	return res, nil
}
