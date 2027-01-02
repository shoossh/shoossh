//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Settings from before 0.5.0 run 'shoossh verify': it becomes the
// shoossh-verifier beside it, in the same process, with the same arguments.
func TestVerifyMovedToTheVerifier(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "shoossh")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, name := range []string{"verify", "pam-auth"} {
		out, err := exec.Command(bin, name).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "shoossh-verifier package") {
			t.Errorf("%s without the verifier: %v, %s", name, err, out)
		}
	}
	os.WriteFile(filepath.Join(dir, "shoossh-verifier"), []byte("#!/bin/sh\necho \"$$ $PPID $*\"\nexit 7\n"), 0o755)
	cmd := exec.Command(bin, "verify", "--connection", "a b", "alice", "KEY", "TYPE")
	out, _ := cmd.Output()
	f := strings.SplitN(strings.TrimSpace(string(out)), " ", 3)
	if len(f) != 3 || f[2] != "verify --connection a b alice KEY TYPE" || cmd.ProcessState.ExitCode() != 7 {
		t.Fatalf("got %q, exit %d", out, cmd.ProcessState.ExitCode())
	}
	if f[0] != strconv.Itoa(cmd.ProcessState.Pid()) || f[1] != strconv.Itoa(os.Getpid()) {
		t.Errorf("not the same process: %q", out)
	}
}
