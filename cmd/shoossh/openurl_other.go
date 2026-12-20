//go:build !windows

package main

import "errors"

// openSSHURL opens ssh: links on Windows only, for now.
func openSSHURL(*globalFlags, string) error {
	return errors.New("shoossh opens ssh: links only on Windows for now")
}

// sshLinkHandler is only for Windows.
func sshLinkHandler() string { return "" }

// setSSHLinks is only for Windows.
func setSSHLinks(string) (string, error) {
	return "", errors.New("ssh: links are handled only on Windows for now")
}
