//go:build !windows

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// DefaultAddress is the agent's Unix socket, in the shoossh directory.
func DefaultAddress(dir string) string { return filepath.Join(dir, "agent.sock") }

// ControlAddress is the agent's control socket, in the shoossh directory:
// for shoossh's own commands and the tray, never in SSH_AUTH_SOCK, so ssh
// never forwards it.
func ControlAddress(dir string) string { return filepath.Join(dir, "control.sock") }

// Listen creates the agent's Unix socket, readable only by the current user.
// A socket left behind by an agent that is no longer running is replaced.
func Listen(address string) (net.Listener, error) {
	dir := filepath.Dir(address)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Stat(dir); err == nil && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("agent: %s is accessible by other users; run: chmod 700 %s", dir, dir)
	}
	if _, err := os.Lstat(address); err == nil {
		if c, err := net.DialTimeout("unix", address, time.Second); err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("agent: another shoossh agent is already listening on %s", address)
		}
		if err := os.Remove(address); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	old := syscall.Umask(0o177) // the socket is created 0600
	l, err := net.Listen("unix", address)
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("agent: listen on %s: %w", address, err)
	}
	return l, nil
}

// Ping reports whether an agent is answering at address.
func Ping(address string) error {
	c, err := Dial(address)
	if err != nil {
		return err
	}
	return c.Close()
}

// Dial connects to the agent at address.
func Dial(address string) (net.Conn, error) { return net.DialTimeout("unix", address, time.Second) }
