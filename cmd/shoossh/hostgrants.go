package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/tray"
	"golang.org/x/crypto/ssh"
)

// extHostGrants lists the hosts allowed for a while, after forgetting one
// or all of them if asked.
const extHostGrants = "host-grants@shoossh.org"

type hostGrantsRequest struct {
	Forget    string `json:"forget,omitempty"`
	ForgetAll bool   `json:"forget_all,omitempty"`
}

// hostGrantInfo is one host allowed for a while, as the tray and
// 'shoossh hosts' show it.
type hostGrantInfo struct {
	ID  string `json:"id"`
	PAM bool   `json:"pam,omitempty"`
	// Name is a PAM host's own name; Hosts are the fingerprints, the host
	// logged in to last, and Names what known_hosts calls each, or "".
	Name       string    `json:"name,omitempty"`
	Hosts      []string  `json:"hosts"`
	Names      []string  `json:"names"`
	Privileged bool      `json:"privileged,omitempty"`
	Until      time.Time `json:"until"`
}

type hostGrantsReply struct {
	Grants []hostGrantInfo `json:"grants"`
	Error  string          `json:"error,omitempty"`
}

// serveHostGrants handles extHostGrants, logging what is forgotten.
func serveHostGrants(a *agent.Agent, logf func(string, ...any)) {
	a.HandleExtension(extHostGrants, func(contents []byte) ([]byte, error) {
		var req hostGrantsRequest
		if len(contents) > 0 {
			if err := json.Unmarshal(contents, &req); err != nil {
				return nil, err
			}
		}
		var reply hostGrantsReply
		switch {
		case req.ForgetAll:
			a.ForgetHosts()
			logf("forgot every host allowed for a while")
		case req.Forget != "":
			if a.ForgetHost(req.Forget) {
				logf("forgot the host allowed for a while: %s", req.Forget)
			} else {
				reply.Error = "that host isn't allowed, or its time is up"
			}
		}
		for _, g := range a.HostGrants() {
			reply.Grants = append(reply.Grants, grantInfo(g, knownHostNames))
		}
		return json.Marshal(reply)
	})
}

func grantInfo(g agent.HostGrant, names func(ssh.PublicKey) string) hostGrantInfo {
	info := hostGrantInfo{ID: g.ID, PAM: g.PAM, Name: g.Name, Privileged: g.Privileged, Until: g.Until}
	for _, k := range g.Hosts {
		info.Hosts = append(info.Hosts, ssh.FingerprintSHA256(k))
		info.Names = append(info.Names, names(k))
	}
	return info
}

// hostGrants asks the running agent for the hosts allowed for a while,
// after forgetting one (id), or all ("all"), if asked.
func hostGrants(g *globalFlags, forget string) ([]hostGrantInfo, error) {
	address := controlAddressFor(g)
	if agent.Ping(address) != nil {
		return nil, errNoAgent
	}
	req := hostGrantsRequest{Forget: forget}
	if forget == "all" {
		req = hostGrantsRequest{ForgetAll: true}
	}
	body, _ := json.Marshal(req)
	out, err := agent.CallExtension(address, extHostGrants, body)
	if err != nil {
		return nil, err
	}
	var reply hostGrantsReply
	if err := json.Unmarshal(out, &reply); err != nil {
		return nil, err
	}
	if reply.Error != "" {
		return reply.Grants, errors.New(reply.Error)
	}
	return reply.Grants, nil
}

// shortHost names a host briefly: its first known_hosts name, or its
// fingerprint, shortened.
func shortHost(fp, names string) string {
	if n, _, _ := strings.Cut(names, ","); n != "" {
		return n
	}
	if len(fp) > 19 {
		return fp[:19] + "…"
	}
	return fp
}

// title is the grant in a line, for the tray's menu.
func (h hostGrantInfo) title(now time.Time) string {
	var b strings.Builder
	last := len(h.Hosts) - 1
	switch {
	case last < 0:
		b.WriteString("A host")
	case h.PAM:
		fmt.Fprintf(&b, "PAM on %s", h.Name)
	default:
		fmt.Fprintf(&b, "Logins to %s", shortHost(h.Hosts[last], h.Names[last]))
		if last > 0 {
			fmt.Fprintf(&b, " via %s", shortHost(h.Hosts[0], h.Names[0]))
		}
	}
	if h.Privileged {
		b.WriteString(", privileged too")
	}
	fmt.Fprintf(&b, ", until %s (%s)", tray.Clock(h.Until), tray.Remaining(h.Until.Sub(now)))
	return b.String()
}

// detail is the grant in full: every host's names and fingerprint, the
// host logged in to first.
func (h hostGrantInfo) detail() string {
	name := func(i int) string {
		if h.Names[i] != "" {
			return h.Names[i] + " " + h.Hosts[i]
		}
		return h.Hosts[i]
	}
	last := len(h.Hosts) - 1
	if last < 0 {
		return ""
	}
	if h.PAM {
		return "PAM requests from " + h.Name + " " + h.Hosts[0]
	}
	s := "SSH logins to " + name(last)
	for i := range last {
		if i == 0 {
			s += ", forwarded through " + name(i)
		} else {
			s += " and " + name(i)
		}
	}
	return s
}
