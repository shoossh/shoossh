//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// runMoved hands 'shoossh verify' and 'shoossh pam-auth' to
// shoossh-verifier, the separate program they moved to in 0.5.0, so sshd
// and PAM settings that still name shoossh keep working. It must be next to
// this program. It takes this process's place: pam-auth looks at the
// process that started it. It returns only if there's nothing to hand over.
func runMoved() {
	if len(os.Args) < 2 || os.Args[1] != "verify" && os.Args[1] != "pam-auth" {
		return
	}
	self, err := os.Executable()
	if err == nil {
		verifier := filepath.Join(filepath.Dir(self), "shoossh-verifier")
		err = syscall.Exec(verifier, append([]string{verifier}, os.Args[1:]...), os.Environ())
	}
	fmt.Fprintf(os.Stderr, "shoossh: '%s' is now part of shoossh-verifier, a separate program; is the shoossh-verifier package installed? (%v)\n", os.Args[1], err)
	os.Exit(1)
}
