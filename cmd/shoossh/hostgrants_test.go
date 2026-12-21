package main

import (
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"golang.org/x/crypto/ssh"
)

func TestHostGrantText(t *testing.T) {
	web, jump := testHostKey(t), testHostKey(t)
	names := func(k ssh.PublicKey) string {
		if string(k.Marshal()) == string(web.Marshal()) {
			return "web1, 192.0.2.10"
		}
		return ""
	}
	fp := ssh.FingerprintSHA256
	now := time.Now()
	until := now.Add(8 * time.Hour)

	direct := grantInfo(agent.HostGrant{ID: "ssh x", Hosts: []ssh.PublicKey{web}, Until: until}, names)
	if got := direct.title(now); !strings.HasPrefix(got, "Logins to web1, until ") {
		t.Errorf("title %q", got)
	}
	if got, want := direct.detail(), "SSH logins to web1, 192.0.2.10 "+fp(web); got != want {
		t.Errorf("detail %q, want %q", got, want)
	}

	via := grantInfo(agent.HostGrant{ID: "ssh y", Hosts: []ssh.PublicKey{jump, web}, Privileged: true, Until: until}, names)
	if got := via.title(now); !strings.HasPrefix(got, "Logins to web1 via "+fp(jump)[:19]+"…, privileged too, until ") {
		t.Errorf("title %q", got)
	}
	if got, want := via.detail(), "SSH logins to web1, 192.0.2.10 "+fp(web)+", forwarded through "+fp(jump); got != want {
		t.Errorf("detail %q, want %q", got, want)
	}

	pam := grantInfo(agent.HostGrant{ID: "pam z", PAM: true, Name: "db1", Hosts: []ssh.PublicKey{jump}, Until: until}, names)
	if got := pam.title(now); !strings.HasPrefix(got, "PAM on db1, until ") {
		t.Errorf("title %q", got)
	}
}
