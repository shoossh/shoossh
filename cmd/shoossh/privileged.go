package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/cli"
	"github.com/shoossh/shoossh/internal/sshcert"
	"github.com/shoossh/shoossh/internal/tray"
)

// extPrivileged switches privileged access on for a while, or off.
const extPrivileged = "privileged@shoossh.org"

// maxPrivileged is the longest privileged access can be switched on for.
const maxPrivileged = 8 * time.Hour

// privilegedRole is the app role that lets someone use privileged
// accounts: the tray offers privileged access only to tokens holding it.
// Its name is fixed, as hosts require it by that name.
func privilegedRole() string { return sshcert.PrivilegedRole }

// privilege is whether privileged access is switched on, and until when.
// While it is, privileged requests are signed without a pop-up, if the
// privileged_requests setting is ask-when-off, unless they come from a
// server, or confirm_logins asks about them.
type privilege struct {
	mu    sync.Mutex
	until time.Time
}

// active returns when privileged access ends, or zero if it's off. It
// switches itself off once that time has passed.
func (p *privilege) active(now time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.until.IsZero() && !now.Before(p.until) {
		p.until = time.Time{}
	}
	return p.until
}

func (p *privilege) set(until time.Time) {
	p.mu.Lock()
	p.until = until
	p.mu.Unlock()
}

// privilegedRequest asks for privileged access for Minutes minutes, or for
// it to be switched off with 0.
type privilegedRequest struct {
	Minutes int `json:"minutes"`
}

type privilegedReply struct {
	Until time.Time `json:"until,omitzero"`
	Error string    `json:"error,omitempty"`
}

// servePrivileged handles extPrivileged: it records the request and renews
// at once, so the status shows it now. Whether the token holds the role is
// checked by the issuer, against the new token.
func servePrivileged(a *agent.Agent, p *privilege, renew func()) {
	a.HandleExtension(extPrivileged, func(contents []byte) ([]byte, error) {
		var req privilegedRequest
		if err := json.Unmarshal(contents, &req); err != nil {
			return nil, err
		}
		var reply privilegedReply
		d := time.Duration(req.Minutes) * time.Minute
		switch {
		case req.Minutes < 0 || d > maxPrivileged:
			reply.Error = fmt.Sprintf("privileged access can be switched on for up to %s", maxPrivileged)
		case req.Minutes == 0:
			p.set(time.Time{})
			renew()
		default:
			reply.Until = time.Now().Add(d).Truncate(time.Second)
			p.set(reply.Until)
			renew()
		}
		return json.Marshal(reply)
	})
}

// askPrivileged asks the running agent to switch privileged access on for
// d, or off when d is 0.
func askPrivileged(g *globalFlags, d time.Duration) (time.Time, error) {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return time.Time{}, errNoAgent
	}
	req, _ := json.Marshal(privilegedRequest{Minutes: int(d / time.Minute)})
	out, err := agent.CallExtension(address, extPrivileged, req)
	if err != nil {
		return time.Time{}, err
	}
	var reply privilegedReply
	if err := json.Unmarshal(out, &reply); err != nil {
		return time.Time{}, err
	}
	if reply.Error != "" {
		return time.Time{}, errors.New(reply.Error)
	}
	return reply.Until, nil
}

// holdsRole reports whether roles include role, matched exactly as hosts
// match it.
func holdsRole(roles []string, role string) bool { return slices.Contains(roles, role) }

func newPrivilegedCmd(g *globalFlags) *cli.Command {
	return &cli.Command{
		Use:   "privileged [duration | off]",
		Short: "Switch privileged access on for a while, or off",
		Long: `Switch privileged access on for a while, such as 1h, or off.

Privileged requests are logins a host allows only with the privileged
certificate, such as root, and sudo without a password. The agent offers
that certificate when your token holds the privileged role,
access.privileged, and asks with a pop-up before each privileged
request. While privileged access is on, it doesn't ask about your own
logins. It still asks about requests forwarded from a server, such as sudo
there, and any that the confirm_logins setting asks about. The
privileged_requests setting can be "ask" (always ask) or "deny" (reject).

It switches itself off when the time is up, or when you sign out. With no
argument it shows whether it's on.`,
		Example: "  shoossh privileged 1h\n  shoossh privileged off",
		Args:    cli.MaximumNArgs(1),
		RunE: func(cmd *cli.Command, args []string) error {
			out := cmd.OutOrStdout()
			if len(args) == 0 {
				st, err := agent.ReadStatus(g.agentStatusPath())
				switch {
				case err != nil || agent.Ping(st.Socket) != nil:
					return errNoAgent
				case !st.PrivilegedUntil.IsZero():
					fmt.Fprintf(out, "Privileged access is on until %s (%s remaining).\n", tray.Clock(st.PrivilegedUntil), tray.Remaining(time.Until(st.PrivilegedUntil)))
				case holdsRole(st.Roles, privilegedRole()):
					fmt.Fprintln(out, "Privileged access is off.")
				default:
					fmt.Fprintf(out, "Privileged access is off; your token doesn't have the %s role.\n", privilegedRole())
				}
				return nil
			}
			var d time.Duration
			if args[0] != "off" {
				var err error
				if d, err = time.ParseDuration(args[0]); err != nil || d < time.Minute {
					return fmt.Errorf("%q: give a duration such as 30m or 2h, or off", args[0])
				}
			}
			until, err := askPrivileged(g, d)
			if err != nil {
				return err
			}
			if d == 0 {
				fmt.Fprintln(out, "Privileged access is off.")
				return nil
			}
			// The agent renews in the background; wait for its answer, so a
			// missing role is reported here rather than silently.
			for range 20 {
				time.Sleep(500 * time.Millisecond)
				st, err := agent.ReadStatus(g.agentStatusPath())
				if err != nil || st.UpdatedAt.Before(until.Add(-d)) {
					continue
				}
				if st.PrivilegedUntil.IsZero() {
					if st.State != agent.StateOK {
						return fmt.Errorf("the agent couldn't renew: %s", st.LastError)
					}
					return fmt.Errorf("privileged access needs the %s role, and your token doesn't have it; ask your administrator", privilegedRole())
				}
				fmt.Fprintf(out, "Privileged access is on until %s (%s remaining).\n", tray.Clock(st.PrivilegedUntil), tray.Remaining(time.Until(st.PrivilegedUntil)))
				return nil
			}
			return errors.New("the agent hasn't renewed yet; check with 'shoossh privileged'")
		},
	}
}
