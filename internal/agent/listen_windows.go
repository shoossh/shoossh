//go:build windows

package agent

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// pipeBase starts the agent's pipe name; the user's SID follows it.
const pipeBase = `\\.\pipe\shoossh-agent`

// DefaultAddress is the agent's named pipe, named for the user's SID:
// pipe names are machine-wide, so on a shared computer each user needs
// their own. It isn't OpenSSH's \\.\pipe\openssh-ssh-agent, so it works
// alongside the Windows ssh-agent service. Point ssh at it with
// SSH_AUTH_SOCK or IdentityAgent.
func DefaultAddress(string) string {
	sid, err := currentSID()
	if err != nil {
		return pipeBase
	}
	return pipeBase + "-" + sid
}

// controlBase starts the control pipe's name; the user's SID follows it.
const controlBase = `\\.\pipe\shoossh-control`

// ControlAddress is the agent's control pipe: for shoossh's own commands
// and the tray, never in SSH_AUTH_SOCK, so ssh and PuTTY never forward it.
// Like the agent's pipe, it rejects connections from other computers.
func ControlAddress(string) string {
	sid, err := currentSID()
	if err != nil {
		return controlBase
	}
	return controlBase + "-" + sid
}

func currentSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

// Listen creates the agent's named pipe. Only the current user, and SYSTEM,
// can connect: the pipe's DACL grants nobody else access.
func Listen(address string) (net.Listener, error) {
	sid, err := currentSID()
	if err != nil {
		return nil, fmt.Errorf("agent: current user: %w", err)
	}
	// P: protected (no inherited entries). GA: generic all. SY: SYSTEM.
	// O: the user owns it, even when elevated, whose default owner is
	// Administrators: PuTTY rejects a Pageant pipe its user doesn't own.
	sddl := fmt.Sprintf("O:%sD:P(A;;GA;;;%s)(A;;GA;;;SY)", sid, sid)
	l, err := winio.ListenPipe(address, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, fmt.Errorf("agent: listen on %s (is another shoossh agent running?): %w", address, err)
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

// Dial connects to the agent's named pipe, and checks that the process
// serving it runs as the current user. Anyone can create a pipe with a
// name nobody has taken yet, so without this another user's program could
// pose as the agent and be handed a refresh token.
func Dial(address string) (net.Conn, error) {
	timeout := time.Second
	c, err := winio.DialPipe(address, &timeout)
	if err != nil {
		return nil, err
	}
	if err := checkServerIsMe(c); err != nil {
		c.Close()
		return nil, fmt.Errorf("agent: %s: %w", address, err)
	}
	return c, nil
}

func checkServerIsMe(c net.Conn) error {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("can't check who serves the pipe")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return fmt.Errorf("pipe server process: %w", err)
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("open pipe server process %d: %w", pid, err)
	}
	defer windows.CloseHandle(p)
	var token windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("pipe server process %d: %w", pid, err)
	}
	defer token.Close()
	them, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !windows.EqualSid(them.User.Sid, me.User.Sid) {
		return fmt.Errorf("served by another user's process (%s), not yours, so shoossh won't use it", them.User.Sid)
	}
	return nil
}
