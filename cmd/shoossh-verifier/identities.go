package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/verify"
)

// sudo is a variable for tests.
var sudo = "/usr/bin/sudo"

// helperRefused is read-identities' exit status for an unknown user
// or an unsafe file; sudo itself uses 1.
const helperRefused = 3

// userRules returns the grants in user's authorized_identities file, with
// notes for the log. It runs itself as root through sudo, as read-identities, as the verifier
// can't usually read other users' home directories; if that isn't set up,
// it reads the file itself, which works where the file is readable.
func userRules(ctx context.Context, cfg *verify.Config, user string) (rules []verify.UserRule, notes []string) {
	if !cfg.AuthorizedIdentities {
		return nil, nil
	}
	if fileExists(sudo) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, sudo, "-n", "--", self, readIdentitiesCmd, user)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		for _, line := range nonEmptyLines(stderr.String()) {
			notes = append(notes, "authorized_identities: "+line)
		}
		var exit *exec.ExitError
		switch {
		case err == nil:
			// The helper is trusted to read, not to decide: check its
			// output as strictly as the file itself.
			for _, line := range nonEmptyLines(stdout.String()) {
				// [options] <tenant-id>:<object-id> <upn> <file>:<line>
				var opts authid.Options
				if first, rest, _ := strings.Cut(line, " "); authid.IsOptions(first) {
					var err error
					if opts, err = authid.ParseOptions(first); err != nil {
						notes = append(notes, "authorized_identities: unexpected helper output; ignored")
						continue
					}
					line = rest
				}
				// or [options] %<group> <file>:<line>
				if first, source, _ := strings.Cut(line, " "); strings.HasPrefix(first, "%") {
					group, _, err := authid.ParseGroup(first)
					if err != nil || source == "" {
						notes = append(notes, "authorized_identities: unexpected helper output; ignored")
						continue
					}
					rules = append(rules, verify.UserRule{Options: opts, Group: group, Source: source})
					continue
				}
				f := strings.SplitN(line, " ", 3)
				if len(f) != 3 {
					notes = append(notes, "authorized_identities: unexpected helper output; ignored")
					continue
				}
				id, err := authid.Parse(f[0])
				if err != nil || !authid.ValidUPN(f[1]) {
					notes = append(notes, "authorized_identities: unexpected helper output; ignored")
					continue
				}
				rules = append(rules, verify.UserRule{Options: opts, Identity: id, UPN: f[1], Source: f[2]})
			}
			return rules, notes
		case errors.As(err, &exit) && exit.ExitCode() == helperRefused:
			return nil, notes // the helper's verdict, read as root: no fallback
		default:
			notes = append(notes, fmt.Sprintf("authorized_identities: sudo %s read-identities failed (%v); is /etc/sudoers.d/shoossh installed? Reading the file directly instead", self, err))
		}
	}
	rules, warnings, err := authid.ReadUser(user)
	for _, w := range warnings {
		notes = append(notes, "authorized_identities: "+w)
	}
	if errors.Is(err, os.ErrPermission) {
		notes = append(notes, fmt.Sprintf("authorized_identities: %v. Install the sudo rule for %s read-identities, or let the shoossh user read the file", err, self))
	} else if err != nil {
		notes = append(notes, "authorized_identities: "+err.Error())
	}
	return rules, notes
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
