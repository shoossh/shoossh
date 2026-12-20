package main

import "testing"

func TestPAMScope(t *testing.T) {
	t.Setenv("SHOOSSH_PAM_SCOPE", "")
	for in, want := range map[string]string{
		"api://bbbbbbbb-2222-4222-8222-222222222222/ssh.login": "api://bbbbbbbb-2222-4222-8222-222222222222/pam.login",
		"api://shoossh-ssh/ssh.login":                          "api://shoossh-ssh/pam.login",
		"ssh.login":                                            "",
		"/ssh.login":                                           "",
	} {
		if got := pamScope([]string{in}); got != want {
			t.Errorf("pamScope(%q) = %q, want %q", in, got, want)
		}
	}
	if pamScope(nil) != "" {
		t.Error("no API scope")
	}
	t.Setenv("SHOOSSH_PAM_SCOPE", "api://other/pam.login")
	if got := pamScope([]string{"api://x/ssh.login"}); got != "api://other/pam.login" {
		t.Errorf("override: %q", got)
	}
}
