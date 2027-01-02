// Command shoossh-verifier is what an SSH host runs to accept shoossh
// logins: sshd asks it about each certificate ('verify'), and PAM about
// sudo ('pam-auth'). It holds nothing of the client: no sign-in, agent or
// tray.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/shoossh/shoossh/internal/cli"
)

// version is set by the builds: -ldflags "-X main.version=...".
var version = "development build"

func main() {
	// Run as root through sudo: first, and apart from everything else.
	if len(os.Args) > 1 && os.Args[1] == readIdentitiesCmd {
		os.Exit(readIdentities(os.Args[2:], os.Stdout, os.Stderr))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	root := &cli.Command{
		Use:     "shoossh-verifier",
		Short:   "Check shoossh logins, and sudo, on an SSH host",
		Version: version,
	}
	root.AddCommand(newVerifyCmd(), newPAMAuthCmd())
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "shoossh-verifier:", err)
		os.Exit(1)
	}
}
