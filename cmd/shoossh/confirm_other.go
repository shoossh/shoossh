//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"golang.org/x/crypto/ssh"
)

// askpassPaths are where distributions install an ssh-askpass, tried when
// SSH_ASKPASS isn't set.
var askpassPaths = []string{
	"/usr/bin/ssh-askpass",
	"/usr/lib/ssh/ssh-askpass",
	"/usr/libexec/openssh/ssh-askpass",
	"/usr/lib/openssh/gnome-ssh-askpass",
	"/usr/libexec/openssh/gnome-ssh-askpass",
	"/usr/bin/ksshaskpass",
}

// zenityPaths are where distributions install zenity, which can show the
// account and host in bold.
var zenityPaths = []string{"/usr/bin/zenity", "/usr/local/bin/zenity"}

// askUser asks with a pop-up: zenity, with names in bold, if it's
// installed and SSH_ASKPASS doesn't name a program; otherwise ssh-askpass,
// in plain text. It returns an error only when it couldn't ask.
func askUser(r agent.SignRequest, names func(ssh.PublicKey) string, timeout time.Duration) (agent.Answer, error) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return agent.NotShown, errors.New("no desktop to show a pop-up on (DISPLAY isn't set)")
	}
	m, choices := confirmText(r, names), askChoicesFor(r)
	if os.Getenv("SSH_ASKPASS") == "" {
		for _, p := range zenityPaths {
			if fileExists(p) {
				if answer, err := askZenity(p, confirmTitle, m, timeout, choices); err == nil {
					return answer, nil
				}
				break // it couldn't show the question: try ssh-askpass
			}
		}
	}
	return askAskpass(confirmTitle, m.plain(), timeout)
}

// zenityArgs asks a Yes/No question, No by default so a stray Enter
// refuses, with a button for each of the choices.
func zenityArgs(title string, m message, timeout time.Duration, choices askChoices) []string {
	args := []string{"--question", "--title=" + title, "--text=" + m.pango(),
		"--default-cancel", "--width=480", fmt.Sprintf("--timeout=%d", int(timeout.Seconds()))}
	if choices.forHost {
		args = append(args, "--extra-button="+forHostLabel(), "--extra-button="+forHostLongLabel())
	}
	if choices.always {
		args = append(args, "--extra-button="+alwaysLabel)
	}
	return args
}

// askZenity returns an error only when zenity couldn't ask.
func askZenity(prog, title string, m message, timeout time.Duration, choices askChoices) (agent.Answer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
	defer cancel()
	// An extra button prints its label and exits 1, as No does.
	out, err := exec.CommandContext(ctx, prog, zenityArgs(title, m, timeout, choices)...).Output()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return agent.Approved, nil
	case ctx.Err() != nil:
		return agent.NoAnswer, nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return zenityChoice(string(out), choices), nil // a choice, or No, Escape, or the window closed
	case errors.As(err, &exit) && exit.ExitCode() == 5:
		return agent.NoAnswer, nil // zenity's own time limit
	}
	return agent.NotShown, err
}

// zenityChoice reads which extra button was pressed from zenity's output;
// anything else is No.
func zenityChoice(out string, choices askChoices) agent.Answer {
	switch strings.TrimSpace(out) {
	case forHostLabel():
		if choices.forHost {
			return agent.ApprovedForHost
		}
	case forHostLongLabel():
		if choices.forHost {
			return agent.ApprovedForHostLong
		}
	case alwaysLabel:
		if choices.always {
			return agent.ApprovedAlwaysForHost
		}
	}
	return agent.Denied
}

// askAskpass asks through ssh-askpass, as ssh-add -c does: with
// SSH_ASKPASS_PROMPT=confirm it shows the text with OK and Cancel, and
// exits 0 for OK.
func askAskpass(title, text string, timeout time.Duration) (agent.Answer, error) {
	prog := os.Getenv("SSH_ASKPASS")
	if prog == "" {
		for _, p := range askpassPaths {
			if fileExists(p) {
				prog = p
				break
			}
		}
	}
	if prog == "" {
		return agent.NotShown, errors.New("no ssh-askpass program to show a pop-up with; install ssh-askpass, or set SSH_ASKPASS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, title+"\n\n"+text)
	cmd.Env = append(os.Environ(), "SSH_ASKPASS_PROMPT=confirm")
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return agent.Approved, nil
	case ctx.Err() != nil:
		return agent.NoAnswer, nil
	case errors.As(err, &exit):
		return agent.Denied, nil // Cancel
	default:
		return agent.NotShown, err
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
