package main

import (
	"fmt"
	"io"
	"os"

	"github.com/shoossh/shoossh/internal/authid"
)

// readIdentitiesCmd is the one thing the verifier runs as root, through
// sudo: see readIdentities. /etc/sudoers.d/shoossh names it.
const readIdentitiesCmd = "read-identities"

// readIdentities prints the grants in a user's
// ~/.shoossh/authorized_identities file, for the verifier:
//
//	shoossh-verifier read-identities <user>
//
// Home directories are often private, so the verifier, which runs as the
// unprivileged shoossh user, runs this as root through sudo. main calls it
// before anything else, so as little as possible runs as root: it takes only
// a user name, looks the user up, reads that one file with the same checks
// as sshd's StrictModes, and prints each valid line as
// [options] <tenant-id>:<object-id> <upn> <file>:<line>, or
// [options] %<group> <file>:<line>, the options only if the line has any,
// checked and rewritten. It never prints anything else from the file, so
// even a file swapped for another can't leak that file's contents. It
// doesn't read the configuration, or touch tokens, keys or the network.
//
// It returns the exit status: 0 with the grants (none if there's no file),
// helperRefused if the user doesn't exist or the file is unsafe, with the
// reason on stderr, and 2 for a usage error. sudo uses 1 for its own
// failures.
func readIdentities(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: shoossh-verifier read-identities <user>")
		return 2
	}
	rules, warnings, err := authid.ReadUser(args[0])
	for _, w := range warnings {
		fmt.Fprintln(stderr, w)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return helperRefused
	}
	for _, r := range rules {
		if o := r.Options.String(); o != "" {
			fmt.Fprintf(stdout, "%s ", o)
		}
		if r.Group != "" {
			fmt.Fprintf(stdout, "%%%s %s\n", r.Group, r.Source)
			continue
		}
		fmt.Fprintf(stdout, "%s %s %s\n", r.Identity, r.UPN, r.Source)
	}
	return 0
}

// self is this program, for sudo to run; a variable for tests.
var self = func() string {
	p, err := os.Executable()
	if err != nil {
		return "/usr/bin/shoossh-verifier"
	}
	return p
}()
