package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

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
		Short: "List or forget hosts always allowed for PAM services that don't raise rights",
		Long: `List the hosts you chose to always allow, in shoossh's pop-up, for PAM
services that don't raise rights: such requests from them are signed
without asking. Hosts are known by their SSH host key, not their name.
Requests that raise rights, such as sudo, are never always allowed.

'forget <fingerprint>' stops allowing one host, and 'forget all' every
host. Hosts allowed for a while are forgotten when the agent restarts.`,
		RunE: func(cmd *cli.Command, args []string) error {
			f := hostsFile(g.hostsPath())
			hosts, err := f.read()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch {
			case len(args) == 0:
				if len(hosts) == 0 {
					fmt.Fprintln(out, "No hosts are always allowed.")
				}
				for _, h := range hosts {
					fmt.Fprintf(out, "%s  %s\n", h.fingerprint, h.name)
				}
				return nil
			case len(args) == 2 && args[0] == "forget" && args[1] == "all":
				return f.write(nil)
			case len(args) == 2 && args[0] == "forget":
				kept := hosts[:0]
				for _, h := range hosts {
					if h.fingerprint != args[1] {
						kept = append(kept, h)
					}
				}
				if len(kept) == len(hosts) {
					return fmt.Errorf("%s isn't an allowed host", args[1])
				}
				return f.write(kept)
			}
			return errors.New("usage: shoossh hosts [forget <fingerprint> | forget all]")
		},
	}
	return cmd
}
