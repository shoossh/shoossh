package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// pamAgent is a real shoossh agent holding an SSH certificate for claims,
// and a PAM certificate for them with the PAM scope, privileged (listing
// the privileged principal) or not.
func (f *fixture) pamAgent(claims map[string]any, privileged bool) *agent.Agent {
	f.t.Helper()
	pam := map[string]any{}
	for k, v := range claims {
		pam[k] = v
	}
	pam["scp"] = "pam.login"
	return f.agentWith(claims, pam, privileged)
}

// agentWith is pamAgent with the PAM certificate's claims given.
func (f *fixture) agentWith(claims, pamClaims map[string]any, privileged bool) *agent.Agent {
	f.t.Helper()
	a, err := agent.New(f.userKey)
	if err != nil {
		f.t.Fatal(err)
	}
	newCert := func(c map[string]any, privileged bool) *ssh.Certificate {
		cert, err := sshcert.New(f.userKey, sshcert.Options{
			AccessToken: f.sign(c, f.entraKey), KeyID: "test", ValidBefore: time.Now().Add(time.Hour), Privileged: privileged,
		})
		if err != nil {
			f.t.Fatal(err)
		}
		return cert
	}
	if err := a.SetCertificate(newCert(claims, false)); err != nil {
		f.t.Fatal(err)
	}
	if pamClaims != nil {
		cert := newCert(pamClaims, privileged)
		ordinary, priv := cert, (*ssh.Certificate)(nil)
		if privileged {
			ordinary, priv = nil, cert
		}
		if err := a.SetPAMCertificates(ordinary, priv); err != nil {
			f.t.Fatal(err)
		}
	}
	return a
}

// The PAM scope is required: an SSH login's token is no use for PAM, and
// without a PAM certificate there's nothing to check.
func TestCheckPAMScope(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	c := f.v1Claims()
	req := PAMRequest{Service: "vlock", User: "claude", Host: "web1"}
	if _, err := f.v.CheckPAM(ctx, req, f.agentWith(c, nil, false)); err == nil || !strings.Contains(err.Error(), "no PAM certificate") {
		t.Errorf("no PAM certificate: %v", err)
	}
	if _, err := f.v.CheckPAM(ctx, req, f.agentWith(c, c, false)); err == nil || !strings.Contains(err.Error(), "lacks the pam.login scope") {
		t.Errorf("SSH token as a PAM certificate: %v", err)
	}
	// pam_scope changes it.
	f2 := newFixture(t, "pam_scope sudo.login\n")
	p := f2.v1Claims()
	p["scp"] = "sudo.login"
	if _, err := f2.v.CheckPAM(ctx, req, f2.agentWith(f2.v1Claims(), p, false)); err != nil {
		t.Errorf("pam_scope: %v", err)
	}
	// And an SSH login won't take a PAM token.
	if _, err := f.check("claude", map[string]any(func() map[string]any { x := f.v1Claims(); x["scp"] = "pam.login"; return x }())); err == nil {
		t.Error("an SSH login took a PAM token")
	}
}

func TestCheckPAMPrivileged(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	c := f.v1Claims()
	c["roles"] = []string{"access.privileged"}

	res, err := f.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, f.pamAgent(c, true))
	if err != nil || res.Identity.Object != userOID {
		t.Fatalf("role and privileged access: %+v, %v", res, err)
	}

	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, f.pamAgent(c, false)); !errors.Is(err, ErrPrivilegedCertificate) {
		t.Errorf("no privileged certificate: %v", err)
	}
	noRole := f.v1Claims()
	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, f.pamAgent(noRole, true)); err == nil || !strings.Contains(err.Error(), "sudo needs the access.privileged role") {
		t.Errorf("no role: %v", err)
	}
	// The same checks as a login: no grant for this account, no sudo.
	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "bob", Host: "web1"}, f.pamAgent(c, true)); err == nil || !strings.Contains(err.Error(), "no grant") {
		t.Errorf("no grant: %v", err)
	}
	// A refusal at the pop-up refuses sudo.
	a := f.pamAgent(c, true)
	var asked []agent.SignRequest
	a.SetConfirm(agent.ConfirmAll, func(r agent.SignRequest) agent.Answer { asked = append(asked, r); return agent.Denied })
	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, a.Conn()); err == nil || !strings.Contains(err.Error(), "didn't sign") {
		t.Errorf("rejected at the pop-up: %v", err)
	}
	if len(asked) != 1 || !asked[0].PAM || !asked[0].Privileged || asked[0].Host != nil || asked[0].PAMHost != "web1" || asked[0].PAMService != "sudo" || asked[0].User != "claude" {
		t.Errorf("the pop-up was told: %+v", asked)
	}

	// Another role doesn't stand in for access.privileged.
	f2 := newFixture(t, "")
	c2 := f2.v1Claims()
	c2["roles"] = []string{"access.root"}
	if _, err := f2.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, f2.pamAgent(c2, true)); err == nil || !strings.Contains(err.Error(), "access.privileged") {
		t.Errorf("another role: %v", err)
	}

	// An agent whose key doesn't match the certificate it offers can't
	// answer the challenge.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	impostor, _ := agent.New(other)
	cert, _ := sshcert.New(f.userKey, sshcert.Options{AccessToken: f.sign(c, f.entraKey), KeyID: "x", ValidBefore: time.Now().Add(time.Hour), Privileged: true})
	if err := impostor.SetPAMCertificates(nil, cert); err == nil {
		if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, impostor); err == nil {
			t.Error("an agent without the key passed")
		}
	}

	empty, _ := agent.New(f.userKey)
	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, empty); err == nil {
		t.Error("an empty agent passed")
	}
}

func TestCheckPAMOrdinary(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	c := f.v1Claims() // no roles

	// A service that doesn't raise rights: the login rules, with the
	// ordinary certificate.
	res, err := f.v.CheckPAM(ctx, PAMRequest{Service: "vlock", User: "claude", Host: "web1"}, f.pamAgent(c, false))
	if err != nil || res.Identity.Object != userOID {
		t.Fatalf("ordinary service: %+v, %v", res, err)
	}
	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "vlock", User: "bob", Host: "web1"}, f.pamAgent(c, false)); err == nil || !strings.Contains(err.Error(), "no grant") {
		t.Errorf("no grant: %v", err)
	}
	// The agent is told it isn't privileged, and which service asks.
	a := f.pamAgent(c, false)
	var asked []agent.SignRequest
	a.SetConfirm(agent.ConfirmAll, func(r agent.SignRequest) agent.Answer { asked = append(asked, r); return agent.Approved })
	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "vlock", User: "claude", Host: "web1"}, a.Conn()); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0].Privileged || asked[0].PAMService != "vlock" {
		t.Errorf("the pop-up was told: %+v", asked)
	}
	// Answered by the privileged certificate, it's a privileged request.
	ap := f.pamAgent(c, true)
	asked = nil
	ap.SetConfirm(agent.ConfirmAll, func(r agent.SignRequest) agent.Answer { asked = append(asked, r); return agent.Approved })
	if _, err := f.v.CheckPAM(ctx, PAMRequest{Service: "vlock", User: "claude", Host: "web1"}, ap.Conn()); err != nil || len(asked) != 1 || !asked[0].Privileged {
		t.Errorf("privileged certificate: %v, asked %+v", err, asked)
	}

	// privileged_service replaces the defaults.
	f2 := newFixture(t, "privileged_service polkit-1\n")
	f2.v.Account = &Account{Name: "claude", UID: 1001, Groups: []string{"claude"}}
	if _, err := f2.v.CheckPAM(ctx, PAMRequest{Service: "polkit-1", User: "claude", Host: "web1"}, f2.pamAgent(f2.v1Claims(), false)); !errors.Is(err, ErrPrivilegedCertificate) {
		t.Errorf("configured privileged service: %v", err)
	}
	if _, err := f2.v.CheckPAM(ctx, PAMRequest{Service: "sudo", User: "claude", Host: "web1"}, f2.pamAgent(f2.v1Claims(), false)); err != nil {
		t.Errorf("sudo, no longer privileged here: %v", err)
	}
}

func TestPrivilegedServiceConfig(t *testing.T) {
	var c Config
	if !c.PrivilegedService("sudo") || !c.PrivilegedService("sudo-i") || c.PrivilegedService("vlock") {
		t.Error("defaults")
	}
	c.PrivilegedServices = []string{"polkit-1"}
	if c.PrivilegedService("sudo") || !c.PrivilegedService("polkit-1") {
		t.Error("configured")
	}
}

// Over the agent protocol, as the PAM helper talks to a forwarded agent.
func TestCheckPAMOverTheWire(t *testing.T) {
	f := newFixture(t, "")
	a := f.pamAgent(f.v1Claims(), false)
	client, server := net.Pipe()
	defer client.Close()
	go func() { _ = sshagent.ServeAgent(a.Conn(), server) }()
	res, err := f.v.CheckPAM(context.Background(), PAMRequest{Service: "vlock", User: "claude", Host: "web1"}, sshagent.NewClient(client))
	if err != nil || res.Identity.Object != userOID {
		t.Fatalf("%+v, %v", res, err)
	}
	if len(res.Scopes) != 1 || res.Scopes[0] != "pam.login" {
		t.Errorf("scopes %v", res.Scopes)
	}
}
