// Package sshcert builds the SSH user certificate that carries a
// proof-of-possession access token to the SSH host.
//
// The certificate is signed by the user's own key, the same key the access
// token is bound to, as in opkssh. The signature doesn't make the certificate
// trustworthy on its own: the host's verifier trusts it because of Entra's
// signature on the token inside, and because the token's cnf claim names the
// certificate's key. The verifier then answers sshd with
// "cert-authority <the certificate's key>", and sshd checks the certificate
// signature, principals and validity, and the client's login signature, which
// proves possession of the key for that connection.
package sshcert

import (
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// TokenExtension is the certificate extension that holds the access token.
const TokenExtension = "pop-token@shoossh.org"

// clockSkew backdates ValidAfter so hosts with slightly slow clocks accept a
// new certificate.
const clockSkew = 5 * time.Minute

// Principal is the one principal every shoossh certificate lists. The
// certificate is self-signed, so a list of accounts in it would be the
// user's own choice and decide nothing; the verifier decides which accounts
// the identity may use, from its allow rules, and tells sshd to accept this
// principal for whichever account the login asked for.
const Principal = "shoossh"

// PrivilegedPrincipal is listed as well by the privileged certificate,
// which shoossh makes only when the token holds the privileged role, and
// signs with only after asking the person, unless they've switched
// privileged access on. Hosts refuse logins to privileged accounts
// without it. The client chooses it, so a host only ever uses it to deny:
// it narrows the user's own access, never widens it.
const PrivilegedPrincipal = "shoossh-privileged"

// The app roles shoossh knows, by fixed names: a contract between the
// app registration, the client and hosts, like the principals.
const (
	// PrivilegedRole is needed for privileged accounts and privileged
	// PAM services. The client makes the privileged certificate only
	// when the token holds it, and hosts check it.
	PrivilegedRole = "access.privileged"
	// TIDOIDMatchOnlyRole lets its holders log in on tenant ID and object
	// ID alone, without the UPN check, on hosts with tid_oid_match_only.
	TIDOIDMatchOnlyRole = "access.tid_oid_match_only"
)

// Options describes a certificate.
type Options struct {
	// AccessToken is the PoP access token, bound to the signing key.
	AccessToken string
	// KeyID identifies the user in sshd's logs, e.g. their UPN.
	KeyID string
	// ValidBefore is when the certificate expires: the token's expiry.
	ValidBefore time.Time
	// Privileged adds PrivilegedPrincipal, for while the user has switched
	// on privileged access. ValidBefore should then be no later than when
	// that ends.
	Privileged bool
	// Now is the current time. Defaults to time.Now.
	Now func() time.Time
}

// New builds a user certificate for key's public key, carrying the access
// token, and signs it with key.
func New(key crypto.Signer, opts Options) (*ssh.Certificate, error) {
	if opts.AccessToken == "" {
		return nil, errors.New("sshcert: no access token")
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if !opts.ValidBefore.After(now()) {
		return nil, fmt.Errorf("sshcert: the access token has already expired (%s)", opts.ValidBefore.Format(time.RFC3339))
	}

	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		return nil, fmt.Errorf("sshcert: %w", err)
	}
	if t := signer.PublicKey().Type(); t == ssh.KeyAlgoRSA {
		// An RSA key would need an explicit rsa-sha2-* algorithm; shoossh keys
		// are ECDSA (and Ed25519 would also work).
		return nil, fmt.Errorf("sshcert: unsupported key type %s", t)
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}
	var serialNum uint64
	for _, b := range serial {
		serialNum = serialNum<<8 | uint64(b)
	}

	principals := []string{Principal}
	if opts.Privileged {
		principals = append(principals, PrivilegedPrincipal)
	}
	cert := &ssh.Certificate{
		Nonce:           nonce,
		Key:             signer.PublicKey(),
		Serial:          serialNum,
		CertType:        ssh.UserCert,
		KeyId:           opts.KeyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(now().Add(-clockSkew).Unix()),
		ValidBefore:     uint64(opts.ValidBefore.Unix()),
		Permissions: ssh.Permissions{
			Extensions: map[string]string{
				"permit-X11-forwarding":   "",
				"permit-agent-forwarding": "",
				"permit-port-forwarding":  "",
				"permit-pty":              "",
				"permit-user-rc":          "",
				TokenExtension:            opts.AccessToken,
			},
		},
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return nil, fmt.Errorf("sshcert: sign: %w", err)
	}
	return cert, nil
}

// Token returns the access token carried by cert. It checks only that the
// certificate is a shoossh certificate: a user certificate signed by its own
// key. The token itself must still be verified.
func Token(cert *ssh.Certificate) (string, error) {
	if cert.CertType != ssh.UserCert {
		return "", errors.New("sshcert: not a user certificate")
	}
	if cert.SignatureKey == nil || string(cert.SignatureKey.Marshal()) != string(cert.Key.Marshal()) {
		return "", errors.New("sshcert: certificate is not signed by its own key")
	}
	tok, ok := cert.Extensions[TokenExtension]
	if !ok || tok == "" {
		return "", fmt.Errorf("sshcert: certificate has no %s extension", TokenExtension)
	}
	return tok, nil
}
