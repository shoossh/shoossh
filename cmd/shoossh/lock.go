package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/cli"
)

// extLock locks or unlocks the agent, or says whether it's locked. It's
// answered only on the control socket, so a server the agent is forwarded
// to can't unlock it.
const extLock = "lock@shoossh.org"

// errUserLocked rejects access tokens while the agent is locked.
var errUserLocked = errors.New("shoossh is locked; choose Unlock in the tray, or run 'shoossh unlock'")

// lockPath marks the agent as locked, so that it still is after a restart.
func (g *globalFlags) lockPath() string { return filepath.Join(g.dir, "locked") }

// lockRequest sets the lock, or with neither only asks.
type lockRequest struct {
	Locked *bool `json:"locked,omitempty"`
}

type lockReply struct {
	Locked bool   `json:"locked"`
	Error  string `json:"error,omitempty"`
}

// serveLock restores the lock from before a restart, and handles extLock.
// Call it before the agent listens.
func serveLock(g *globalFlags, a *agent.Agent, logger *log.Logger) {
	path := g.lockPath()
	// If the marker can't be read, stay locked rather than guess.
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		a.SetUserLock(true)
		logger.Printf("still locked by the user: rejecting requests for keys until unlocked")
	}
	var mu sync.Mutex // keeps the marker and the agent in step
	a.HandleExtension(extLock, func(contents []byte) ([]byte, error) {
		var req lockRequest
		if err := json.Unmarshal(contents, &req); err != nil {
			return nil, err
		}
		mu.Lock()
		defer mu.Unlock()
		var reply lockReply
		if req.Locked != nil && *req.Locked != a.UserLocked() {
			if *req.Locked {
				a.SetUserLock(true) // first: it must hold even if the marker fails
				logger.Printf("locked by the user: rejecting requests for keys until unlocked")
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					reply.Error = fmt.Sprintf("locked, but only until shoossh restarts: %v", err)
				}
			} else if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				reply.Error = fmt.Sprintf("still locked: %v", err)
			} else {
				a.SetUserLock(false)
				logger.Printf("unlocked by the user: answering requests for keys")
			}
			if reply.Error != "" {
				logger.Printf("%s", reply.Error)
			}
		}
		reply.Locked = a.UserLocked()
		return json.Marshal(reply)
	})
	a.AllowWhenLocked(extLock) // ssh-add -x still holds, whatever this says
}

// askLock locks or unlocks the running agent, or with nil only asks, and
// returns whether it's locked now.
func askLock(g *globalFlags, lock *bool) (bool, error) {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return false, errNoAgent
	}
	req, _ := json.Marshal(lockRequest{Locked: lock})
	out, err := agent.CallExtension(address, extLock, req)
	if err != nil {
		return false, err
	}
	var reply lockReply
	if err := json.Unmarshal(out, &reply); err != nil {
		return false, err
	}
	if reply.Error != "" {
		return reply.Locked, errors.New(reply.Error)
	}
	return reply.Locked, nil
}

func newLockCmd(g *globalFlags) *cli.Command {
	return &cli.Command{
		Use:   "lock",
		Short: "Reject every SSH login and sudo request until unlocked",
		Long: `Lock the running agent (or tray). Until 'shoossh unlock', or Unlock in the
tray, it offers no keys or certificates, signs nothing and gives out no
access tokens: for your shoossh certificate, for keys added with ssh-add
and for sudo requests from servers.

You stay signed in, and SSH sessions already open stay open. It stays
locked if shoossh or the computer restarts.`,
		Args: cli.NoArgs,
		RunE: func(cmd *cli.Command, _ []string) error { return runLock(cmd, g, true) },
	}
}

func newUnlockCmd(g *globalFlags) *cli.Command {
	return &cli.Command{
		Use:   "unlock",
		Short: "Answer SSH logins and sudo requests again, after 'shoossh lock'",
		Args:  cli.NoArgs,
		RunE:  func(cmd *cli.Command, _ []string) error { return runLock(cmd, g, false) },
	}
}

func runLock(cmd *cli.Command, g *globalFlags, lock bool) error {
	locked, err := askLock(g, &lock)
	if err != nil {
		return err
	}
	if locked {
		fmt.Fprintln(cmd.OutOrStdout(), "Locked. 'shoossh unlock' unlocks it.")
	} else {
		fmt.Fprintln(cmd.OutOrStdout(), "Unlocked.")
	}
	return nil
}
