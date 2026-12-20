package sshcert

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// PAMChallengeType starts the data a host asks the agent to sign when a
// PAM service, such as sudo, checks a shoossh pass. It can't be mistaken
// for an SSH login request, whose data starts with a session ID, or for
// anything SSH signs with a host key.
const PAMChallengeType = "pam-auth-v1@shoossh.org"

// maxHostKeys bounds the host keys a challenge may list.
const maxHostKeys = 8

// PAMChallenge is what the agent signs to prove, for one PAM
// authentication, that the key is present now: a fresh nonce, with the
// host, the PAM service and the account, for the pop-up that may ask the
// user first. The account is always the person's own: shoossh answers
// only for whoever is asking.
//
// Privileged says the host will accept only the privileged certificate,
// as the service raises rights. It is in the signed data, not left to the
// agent to infer from the certificate named: both certificates have the
// same key, so a signature asked for with the ordinary one would verify
// for the privileged one too.
//
// HostKeys are the host's SSH host public keys. When a challenge lists
// them, the first has signed it, so the agent knows which host asks, by a
// key it can check against known_hosts and against the server a forwarded
// request comes from, rather than by the name the host gives itself.
type PAMChallenge struct {
	Host       string
	Service    string
	User       string
	Privileged bool
	Nonce      []byte
	HostKeys   []ssh.PublicKey
}

type pamChallengeBody struct {
	Type       string
	Host       string
	Service    string
	User       string
	Privileged bool
	Nonce      []byte
	HostKeys   []byte // SSH strings, one key blob each
}

type pamChallengeWire struct {
	Type       string
	Host       string
	Service    string
	User       string
	Privileged bool
	Nonce      []byte
	HostKeys   []byte
	HostSig    []byte // the first host key's signature over the body; empty without keys
}

func (c PAMChallenge) body(keys []ssh.PublicKey) []byte {
	var blobs []byte
	for _, k := range keys {
		blobs = append(blobs, ssh.Marshal(struct{ B []byte }{k.Marshal()})...)
	}
	return ssh.Marshal(pamChallengeBody{PAMChallengeType, c.Host, c.Service, c.User, c.Privileged, c.Nonce, blobs})
}

// Marshal returns the data to sign, naming no host key: the agent can't
// tell which host asks, beyond the name given.
func (c PAMChallenge) Marshal() []byte {
	return append(c.body(nil), ssh.Marshal(struct{ S []byte }{nil})...)
}

// SignedBy returns the data to sign, listing the host's keys, signer's
// first, and signed by signer, the host's own key.
func (c PAMChallenge) SignedBy(signer ssh.Signer, others ...ssh.PublicKey) ([]byte, error) {
	keys := []ssh.PublicKey{signer.PublicKey()}
	for _, k := range others {
		if len(keys) < maxHostKeys && !containsKey(keys, k) {
			keys = append(keys, k)
		}
	}
	body := c.body(keys)
	sig, err := signHost(signer, body)
	if err != nil {
		return nil, err
	}
	return append(body, ssh.Marshal(struct{ S []byte }{ssh.Marshal(sig)})...), nil
}

// signHost signs with SHA-2 for an RSA host key, never SHA-1.
func signHost(signer ssh.Signer, data []byte) (*ssh.Signature, error) {
	if as, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		return as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA256)
	}
	return signer.Sign(rand.Reader, data)
}

func containsKey(keys []ssh.PublicKey, k ssh.PublicKey) bool {
	for _, x := range keys {
		if bytes.Equal(x.Marshal(), k.Marshal()) {
			return true
		}
	}
	return false
}

// ParsePAMChallenge reads data as a PAMChallenge. Host, Service and User
// come from the host, so they're returned only if they're short and
// printable. If it lists host keys, the first must have signed it, or it
// isn't accepted at all.
func ParsePAMChallenge(data []byte) (PAMChallenge, bool) {
	var w pamChallengeWire
	if err := ssh.Unmarshal(data, &w); err != nil || w.Type != PAMChallengeType ||
		len(w.Nonce) < 16 || !printable(w.Host) || !printable(w.Service) || !printable(w.User) {
		return PAMChallenge{}, false
	}
	c := PAMChallenge{Host: w.Host, Service: w.Service, User: w.User, Privileged: w.Privileged, Nonce: w.Nonce}
	keys, err := parseKeyList(w.HostKeys)
	if err != nil {
		return PAMChallenge{}, false
	}
	if len(keys) == 0 {
		if len(w.HostSig) != 0 {
			return PAMChallenge{}, false
		}
		return c, true
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(w.HostSig, &sig); err != nil {
		return PAMChallenge{}, false
	}
	// The signed body, as marshalled again: SSH encoding is canonical, so
	// anything not encoded so fails the check.
	if keys[0].Verify(c.body(keys), &sig) != nil {
		return PAMChallenge{}, false
	}
	c.HostKeys = keys
	return c, true
}

func parseKeyList(b []byte) ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	for len(b) > 0 {
		var item struct {
			B    []byte
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(b, &item); err != nil {
			return nil, err
		}
		k, err := ssh.ParsePublicKey(item.B)
		if err != nil {
			return nil, err
		}
		if _, isCert := k.(*ssh.Certificate); isCert || len(keys) == maxHostKeys {
			return nil, errors.New("not a host key list")
		}
		keys = append(keys, k)
		b = item.Rest
	}
	return keys, nil
}

func printable(s string) bool {
	return s != "" && len(s) <= 255 && strings.IndexFunc(s, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r)
	}) < 0
}

// PAMCertificatesExtension is the agent protocol extension (an
// SSH_AGENTC_EXTENSION request) that asks the shoossh agent for its PAM
// certificates: certificates whose token is for the PAM scope, not for
// SSH logins. They're kept out of the ordinary key list, so ssh never
// offers them to SSH servers; a PAM helper asks for them by name. The
// request has no contents; the reply, after SSH_AGENT_SUCCESS, is a
// sequence of SSH strings, each a certificate blob, ordinary first.
const PAMCertificatesExtension = "pam-certificates@shoossh.org"

// DefaultPAMScope is the scope a PAM certificate's token must hold.
const DefaultPAMScope = "pam.login"

// maxPAMCertificates bounds the certificates in a reply.
const maxPAMCertificates = 4

// MarshalCertificates encodes certificates for a PAMCertificatesExtension
// reply.
func MarshalCertificates(certs []*ssh.Certificate) []byte {
	var b []byte
	for _, c := range certs {
		b = append(b, ssh.Marshal(struct{ Blob []byte }{c.Marshal()})...)
	}
	return b
}

// ParseCertificates decodes a PAMCertificatesExtension reply.
func ParseCertificates(b []byte) ([]*ssh.Certificate, error) {
	var certs []*ssh.Certificate
	for len(b) > 0 {
		if len(certs) == maxPAMCertificates {
			return nil, errors.New("too many certificates")
		}
		var item struct {
			Blob []byte
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(b, &item); err != nil {
			return nil, err
		}
		pub, err := ssh.ParsePublicKey(item.Blob)
		if err != nil {
			return nil, err
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok {
			return nil, errors.New("not a certificate")
		}
		certs = append(certs, cert)
		b = item.Rest
	}
	return certs, nil
}
