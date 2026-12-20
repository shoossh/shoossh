//go:build windows

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// openSSHURL opens an ssh: link: it checks it, asks, and runs OpenSSH's
// ssh in this console, which Windows opened for the link, pointed at the
// shoossh agent. On a failure, the window stays open until Enter, so the
// reason can be read.
func openSSHURL(g *globalFlags, raw string) error {
	t, err := parseSSHURL(raw)
	if err != nil {
		return linkError(fmt.Sprintf("shoossh won't open this ssh: link: %v.", err))
	}
	ssh := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
	if _, err := os.Stat(ssh); err != nil {
		return linkError("OpenSSH Client isn't installed, so shoossh can't open ssh: links. Add it in Settings → System → Optional features.")
	}
	answer, err := askMessageBox("shoossh: open an SSH connection?",
		fmt.Sprintf("A link asks to open an SSH connection to %s.\n\nConnect?", t), 2*time.Minute)
	if err != nil || answer != agent.Approved {
		return nil // refused, or not answered: nothing to say
	}
	cmd := exec.Command(ssh, t.args()...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	if os.Getenv("SSH_AUTH_SOCK") == "" {
		// The tray sets it for the account, but a link may come first.
		cmd.Env = append(cmd.Env, "SSH_AUTH_SOCK="+agent.DefaultAddress(g.dir))
	}
	fmt.Printf("shoossh: ssh %s\n", strings.Join(t.args(), " "))
	if err := cmd.Run(); err != nil {
		fmt.Printf("\nssh ended: %v. Press Enter to close this window.", err)
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	return nil
}

// linkError tells the person in a message box, as the console Windows
// opened for the link closes at once.
func linkError(text string) error {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("shoossh")
	_, _ = windows.MessageBox(0, t, c, windows.MB_OK|windows.MB_ICONERROR|windows.MB_SETFOREGROUND)
	return errors.New(text)
}

// sshLinkCommand is the command that opens ssh: links for this user, from
// the merged view of the user's and the machine's classes; "" if none.
func sshLinkCommand() string {
	k, err := registry.OpenKey(registry.CLASSES_ROOT, `ssh\shell\open\command`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	cmd, _, _ := k.GetStringValue("")
	return cmd
}

// isShoosshLinkCommand reports whether cmd is shoossh's.
func isShoosshLinkCommand(cmd string) bool {
	return strings.Contains(strings.ToLower(cmd), `\shoossh.exe" open-url`)
}

// sshLinkHandler says which program opens ssh: links for this user, for
// 'shoossh status'.
func sshLinkHandler() string {
	switch cmd := sshLinkCommand(); {
	case cmd == "":
		return "none ('shoossh ssh-links on' to open them with shoossh)"
	case isShoosshLinkCommand(cmd):
		return "shoossh"
	default:
		return "another program: " + cmd
	}
}

// userLinksKey is where shoossh registers itself, for this user only.
const userLinksKey = `Software\Classes\ssh`

// setSSHLinks registers shoossh for ssh: links ("on"), only if no other
// program has them ("register", as the installer does), or removes
// shoossh's registration ("off"), never another program's.
func setSSHLinks(how string) (string, error) {
	current := sshLinkCommand()
	switch how {
	case "off":
		if current != "" && !isShoosshLinkCommand(current) {
			return "ssh: links are another program's; left alone", nil
		}
		if err := registry.DeleteKey(registry.CURRENT_USER, userLinksKey+`\shell\open\command`); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return "", err
		}
		for _, k := range []string{`\shell\open`, `\shell`, `\DefaultIcon`, ""} {
			_ = registry.DeleteKey(registry.CURRENT_USER, userLinksKey+k)
		}
		return "shoossh no longer opens ssh: links", nil
	case "register":
		if current != "" && !isShoosshLinkCommand(current) {
			return "ssh: links are another program's; left alone ('shoossh ssh-links on' takes them over)", nil
		}
	case "on":
	default:
		return "", fmt.Errorf("%q: ssh-links takes on, off or register", how)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(exe)
	values := []struct{ key, name, value string }{
		{"", "", "URL:SSH link"},
		{"", "URL Protocol", ""},
		{`\DefaultIcon`, "", `"` + filepath.Join(dir, "shoossh-tray.exe") + `",0`},
		{`\shell\open\command`, "", `"` + filepath.Join(dir, "shoossh.exe") + `" open-url "%1"`},
	}
	for _, v := range values {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, userLinksKey+v.key, registry.SET_VALUE)
		if err != nil {
			return "", err
		}
		err = k.SetStringValue(v.name, v.value)
		k.Close()
		if err != nil {
			return "", err
		}
	}
	return "shoossh opens ssh: links", nil
}
