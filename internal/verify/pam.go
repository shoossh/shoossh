package verify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// DefaultPrivilegedRole is the app role privileged PAM services need when
// the configuration has no privileged_role.
const DefaultPrivilegedRole = "SSH.Privileged"

// DefaultPrivilegedServices are the PAM services that raise rights, used
// when the configuration has no privileged_service.
var DefaultPrivilegedServices = []string{"sudo", "sudo-i"}

// PAMAgent is the part of an SSH agent CheckPAM uses.
type PAMAgent interface {
	List() ([]*sshagent.Key, error)
	Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error)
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
// r.User authenticate as themselves to r.Service, without a password. A certificate from the agent must pass every check an SSH
// login as user would, and its key must sign a fresh challenge now, so a
// certificate copied or recorded earlier is no use.
//
// A privileged service (privileged_service, or sudo and sudo-i) also
// needs the certificate to:
//
//   - list the privileged principal (privileged_principal, or
//     shoossh-privileged): it's the privileged certificate;
//   - carry a token holding a privileged role (privileged_role, or
//     SSH.Privileged).
//
// The caller makes sure user is the person asking: shoossh never answers
// for another account.
func (v *Verifier) CheckPAM(ctx context.Context, r PAMRequest, a PAMAgent) (*Result, error) {
	keys, err := a.List()
	if err != nil {
		return nil, fmt.Errorf("the SSH agent: %w", err)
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
	principal := v.Config.PrivilegedPrincipal
	if principal == "" {
		principal = sshcert.PrivilegedPrincipal
	}
	var firstErr error
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			continue
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok {
			continue
		}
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
		// The ordinary certificate's refusal says least: keep the
		// privileged one's reason if there is one.
		if firstErr == nil || errors.Is(firstErr, ErrPrivilegedCertificate) {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("the SSH agent offers no shoossh certificate")
	}
	return nil, firstErr
}

func (v *Verifier) checkPAMCert(ctx context.Context, r PAMRequest, cert *ssh.Certificate, privileged, privCert bool, a PAMAgent) (*Result, error) {
	res, err := v.Check(ctx, r.User, cert.Type(), base64.StdEncoding.EncodeToString(cert.Marshal()))
	if err != nil {
		return nil, err
	}
	if privileged {
		roles := v.Config.PrivilegedRoles
		if len(roles) == 0 {
			roles = []string{DefaultPrivilegedRole}
		}
		if !slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(res.Roles, r) }) {
			return nil, fmt.Errorf("%s needs the %s role, which the token doesn't hold (token roles: %s)",
				r.Service, strings.Join(roles, " or "), describeRoles(res.Roles))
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
