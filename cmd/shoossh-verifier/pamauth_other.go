//go:build !linux

package main

import (
	"errors"

	"github.com/shoossh/shoossh/internal/cli"
)

func newPAMAuthCmd() *cli.Command {
	return &cli.Command{
		Use:    "pam-auth",
		Short:  "Let a PAM service accept a shoossh pass (Linux only)",
		Hidden: true,
		RunE:   func(*cli.Command, []string) error { return errors.New("pam-auth is only for Linux hosts") },
	}
}
