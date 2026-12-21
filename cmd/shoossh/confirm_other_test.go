//go:build !windows

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
)

func TestZenityArgs(t *testing.T) {
	m := confirmText(agent.SignRequest{PAM: true, PAMService: "sudo", User: "alice", PAMHost: "db1", Bound: true}, nil)
	args := strings.Join(zenityArgs("shoossh: allow this?", m, 30*time.Second, askChoices{}), " ")
	for _, want := range []string{"--question", "--default-cancel", "--timeout=30", "--text=Let <b>alice</b> run sudo on <b>db1</b> without a password"} {
		if !strings.Contains(args, want) {
			t.Errorf("zenity args lack %q: %s", want, args)
		}
	}
}

func TestZenityChoices(t *testing.T) {
	both := askChoices{forHost: true, always: true}
	args := strings.Join(zenityArgs("t", message{}, time.Second, both), "\x00")
	if !strings.Contains(args, "--extra-button="+forHostLabel()) || !strings.Contains(args, "--extra-button="+forHostLongLabel()) ||
		!strings.Contains(args, "--extra-button="+alwaysLabel) {
		t.Errorf("args: %q", args)
	}
	if zenityChoice(forHostLabel()+"\n", both) != agent.ApprovedForHost || zenityChoice(forHostLongLabel()+"\n", both) != agent.ApprovedForHostLong ||
		zenityChoice(alwaysLabel+"\n", both) != agent.ApprovedAlwaysForHost {
		t.Error("choices not read")
	}
	if zenityChoice(alwaysLabel+"\n", askChoices{forHost: true}) != agent.Denied || zenityChoice("", both) != agent.Denied {
		t.Error("a choice not offered, or No, read as yes")
	}
}
