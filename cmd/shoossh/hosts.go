package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/cli"
)

// hostsFile keeps the hosts a person chose to always allow, for PAM
// services that don't raise rights: one line each, the host key's SHA256
// fingerprint, then the name the host gave itself. The agent reads it on
// every request, so 'shoossh hosts forget' applies at once.
type hostsFile string

var _ agent.AlwaysHosts = hostsFile("")

func (g *globalFlags) hostsPath() string { return filepath.Join(g.dir, "allowed_hosts") }

type allowedHost struct{ fingerprint, name string }

func (f hostsFile) read() ([]allowedHost, error) {
	b, err := os.ReadFile(string(f))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var hosts []allowedHost
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fp, name, _ := strings.Cut(line, " ")
		if strings.HasPrefix(fp, "SHA256:") {
			hosts = append(hosts, allowedHost{fp, strings.TrimSpace(name)})
		}
	}
	return hosts, sc.Err()
}

func (f hostsFile) write(hosts []allowedHost) error {
	var b strings.Builder
	b.WriteString("# Hosts always allowed for PAM services that don't raise rights.\n")
	b.WriteString("# Written by shoossh; remove with 'shoossh hosts forget'.\n")
	for _, h := range hosts {
		fmt.Fprintf(&b, "%s %s\n", h.fingerprint, h.name)
	}
	if err := os.MkdirAll(filepath.Dir(string(f)), 0o700); err != nil {
		return err
	}
	tmp := string(f) + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, string(f))
}

// Has implements agent.AlwaysHosts.
func (f hostsFile) Has(fingerprint string) bool {
	hosts, err := f.read()
	if err != nil {
		return false
	}
	for _, h := range hosts {
		if h.fingerprint == fingerprint {
			return true
		}
	}
	return false
}

// Add implements agent.AlwaysHosts.
func (f hostsFile) Add(fingerprint, name string) error {
	hosts, err := f.read()
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if h.fingerprint == fingerprint {
			return nil
		}
	}
	return f.write(append(hosts, allowedHost{fingerprint, name}))
}

func newHostsCmd(g *globalFlags) *cli.Command {
	cmd := &cli.Command{
		Use:   "hosts [forget <fingerprint> | forget all]",
		Short: "List or forget the hosts allowed in shoossh's pop-up",
		Long: `List the hosts you allowed in shoossh's pop-up, so requests from them are
signed without asking:

  - for a while ("Yes, for 1 hour" or "Yes, for 8 hours"): SSH logins to a
    server, or PAM requests from a host, while the agent runs. Offered only
    when session binding proves the host: OpenSSH 8.9 or later, not PuTTY.
    An allowance for an ordinary login doesn't cover privileged ones.
  - always ("Always on this host"): PAM services that don't raise rights.

Hosts are known by their SSH host key, not their name. 'forget
<fingerprint>' stops allowing one host, and 'forget all' every host. The
tray's Allowed hosts menu does the same for hosts allowed for a while.
Signing out forgets those too.`,
		RunE: func(cmd *cli.Command, args []string) error {
			f := hostsFile(g.hostsPath())
			hosts, err := f.read()
			if err != nil {
				return err
			}
			grants, grantsErr := hostGrants(g, "")
			out := cmd.OutOrStdout()
			switch {
			case len(args) == 0:
				switch {
				case grantsErr != nil:
					fmt.Fprintf(out, "Allowed for a while: unknown (%v).\n", grantsErr)
				case len(grants) == 0:
					fmt.Fprintln(out, "No hosts are allowed for a while.")
				default:
					fmt.Fprintln(out, "Allowed for a while:")
					now := time.Now()
					for _, h := range grants {
						fmt.Fprintf(out, "  %s\n    %s\n", h.title(now), h.detail())
					}
				}
				if len(hosts) == 0 {
					fmt.Fprintln(out, "No hosts are always allowed.")
				} else {
					fmt.Fprintln(out, "Always allowed, for PAM services that don't raise rights:")
				}
				for _, h := range hosts {
					fmt.Fprintf(out, "  %s  %s\n", h.fingerprint, h.name)
				}
				return nil
			case len(args) == 2 && args[0] == "forget" && args[1] == "all":
				if grantsErr == nil {
					if _, err := hostGrants(g, "all"); err != nil {
						return err
					}
				}
				return f.write(nil)
			case len(args) == 2 && args[0] == "forget":
				forgot := 0
				for _, h := range grants {
					if slices.Contains(h.Hosts, args[1]) {
						if _, err := hostGrants(g, h.ID); err == nil {
							forgot++
						}
					}
				}
				kept := hosts[:0]
				for _, h := range hosts {
					if h.fingerprint != args[1] {
						kept = append(kept, h)
					}
				}
				if len(kept) < len(hosts) {
					forgot++
					if err := f.write(kept); err != nil {
						return err
					}
				}
				if forgot == 0 {
					return fmt.Errorf("%s isn't an allowed host", args[1])
				}
				return nil
			}
			return errors.New("usage: shoossh hosts [forget <fingerprint> | forget all]")
		},
	}
	return cmd
}
