package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseSSHURL(t *testing.T) {
	for in, want := range map[string]sshTarget{
		"ssh://web1.example.com":             {Host: "web1.example.com"},
		"ssh://alice@web1.example.com":       {User: "alice", Host: "web1.example.com"},
		"ssh://alice@web1.example.com:2222":  {User: "alice", Host: "web1.example.com", Port: 2222},
		"ssh://alice@web1.example.com:2222/": {User: "alice", Host: "web1.example.com", Port: 2222},
		"SSH://root@10.0.0.5":                {User: "root", Host: "10.0.0.5"},
		"ssh:bob@db1":                        {User: "bob", Host: "db1"},
		"ssh://[2001:db8::1]:22":             {Host: "2001:db8::1", Port: 22},
		"ssh://deploy@[::1]":                 {User: "deploy", Host: "::1"},
	} {
		got, err := parseSSHURL(in)
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v; want %+v", in, got, err, want)
		}
	}
}

// A link comes from any web page: everything but a plain account, host
// and port is rejected.
func TestParseSSHURLRefuses(t *testing.T) {
	for _, in := range []string{
		"", "ssh:", "ssh://", "http://web1", "sshx://web1",
		"ssh://-oProxyCommand=calc",
		"ssh://-oProxyCommand=calc@web1",
		"ssh://alice@-oProxyCommand=calc",
		"ssh://web1/-oProxyCommand=calc",
		"ssh://alice:secret@web1",
		"ssh://al%0aice@web1", "ssh://web1%0a",
		"ssh://web1?cmd=ls", "ssh://web1#x", "ssh://web1;fingerprint=SHA256-abc",
		"ssh://al ice@web1", "ssh://web1\n", "ssh://wéb1",
		"ssh://alice@web1:0", "ssh://alice@web1:65536", "ssh://alice@web1:022", "ssh://alice@web1:+22", "ssh://alice@web1:x",
		"ssh://a@b@web1", "ssh://@web1",
		"ssh://web1..example", "ssh://-web1", "ssh://web1-", "ssh://web_1",
		"ssh://2001:db8::1", "ssh://[10.0.0.5]", "ssh://[::1", "ssh://[::1]x",
		"ssh://$(calc)", "ssh://`calc`", "ssh://web1|calc", "ssh://web1&calc", `ssh://web1"`, `ssh://web1\x`,
		"ssh://" + strings.Repeat("a", 600),
	} {
		if got, err := parseSSHURL(in); err == nil {
			t.Errorf("%q accepted: %+v", in, got)
		}
	}
}

// Nothing from a link can become an ssh option: "--" ends them, before
// the host, and the only other values are the ones shoossh chose.
func TestSSHTargetArgs(t *testing.T) {
	tg, err := parseSSHURL("ssh://alice@web1.example.com:2222")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-p", "2222", "-l", "alice", "--", "web1.example.com"}
	if got := tg.args(); !slices.Equal(got, want) {
		t.Errorf("args = %q, want %q", got, want)
	}
	if got := (sshTarget{Host: "db1"}).args(); !slices.Equal(got, []string{"--", "db1"}) {
		t.Errorf("host only: %q", got)
	}
	if s := tg.String(); s != "alice@web1.example.com, port 2222" {
		t.Errorf("String = %q", s)
	}
}
