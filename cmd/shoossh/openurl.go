package main

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/shoossh/shoossh/internal/cli"
)

// sshTarget is what an ssh: link may say: the account, the host and the
// port. Nothing else from a link reaches ssh.
type sshTarget struct {
	User string // "" to let ssh choose
	Host string // a DNS name or an IP address, without brackets
	Port int    // 0 to let ssh choose
}

// maxSSHURL bounds a link's length.
const maxSSHURL = 512

var (
	sshUserRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	sshLabelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// parseSSHURL reads ssh://[user@]host[:port] (or ssh:[user@]host[:port]),
// as a web page may link to it. A link comes from whatever page someone
// is on, so anything beyond the account, host and port is rejected rather
// than ignored: paths, queries, fragments, parameters, passwords, percent
// escapes, spaces and characters outside printable ASCII. So is a user or
// host that isn't a plain name, so nothing in a link can become an ssh
// option, or reach a shell through ssh_config's %r or %h.
func parseSSHURL(raw string) (sshTarget, error) {
	var t sshTarget
	if len(raw) > maxSSHURL {
		return t, errors.New("the link is too long")
	}
	for _, r := range raw {
		if r <= ' ' || r > '~' {
			return t, errors.New("the link has spaces, control characters or characters outside ASCII")
		}
	}
	if len(raw) < 4 || !strings.EqualFold(raw[:4], "ssh:") {
		return t, errors.New("not an ssh: link")
	}
	rest := strings.TrimPrefix(raw[4:], "//")
	rest = strings.TrimSuffix(rest, "/")
	if i := strings.IndexAny(rest, "/?#;%\\\"'`$&|<>(){}*!"); i >= 0 {
		return t, fmt.Errorf("the link has %q in it: only ssh://[user@]host[:port] is accepted", rest[i])
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		t.User, rest = rest[:at], rest[at+1:]
		if !sshUserRE.MatchString(t.User) {
			return t, fmt.Errorf("%q isn't a valid account name", t.User)
		}
	}
	host, port := rest, ""
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		if end < 0 {
			return t, errors.New("the link's IPv6 address has no closing ]")
		}
		host, port = rest[1:end], strings.TrimPrefix(rest[end+1:], ":")
		if rest[end+1:] != "" && !strings.HasPrefix(rest[end+1:], ":") {
			return t, errors.New("unexpected text after the IPv6 address")
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return t, fmt.Errorf("%q isn't an IPv6 address", host)
		}
	} else {
		if i := strings.Index(rest, ":"); i >= 0 {
			host, port = rest[:i], rest[i+1:]
		}
		if !validSSHHost(host) {
			return t, fmt.Errorf("%q isn't a valid host name or address", host)
		}
	}
	t.Host = host
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || port[0] < '1' || port[0] > '9' {
			return t, fmt.Errorf("%q isn't a valid port", port)
		}
		t.Port = n
	}
	return t, nil
}

// validSSHHost reports whether h is an IPv4 address or a DNS name.
func validSSHHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.To4() != nil // IPv6 only in brackets
	}
	for _, label := range strings.Split(h, ".") {
		if !sshLabelRE.MatchString(label) {
			return false
		}
	}
	return true
}

// args are ssh's arguments for t, each separate, never through a shell.
// "--" ends ssh's options, so the host can only ever be the host.
func (t sshTarget) args() []string {
	var a []string
	if t.Port != 0 {
		a = append(a, "-p", strconv.Itoa(t.Port))
	}
	if t.User != "" {
		a = append(a, "-l", t.User)
	}
	return append(a, "--", t.Host)
}

// String names t for the pop-up, such as alice@web1.example.com, port 2222.
func (t sshTarget) String() string {
	s := t.Host
	if t.User != "" {
		s = t.User + "@" + s
	}
	if t.Port != 0 {
		s += fmt.Sprintf(", port %d", t.Port)
	}
	return s
}

func newOpenURLCmd(g *globalFlags) *cli.Command {
	return &cli.Command{
		Use:   "open-url <ssh-url>",
		Short: "Open an ssh: link with OpenSSH, through the shoossh agent (Windows)",
		Long: `Open an ssh://[user@]host[:port] link: Windows runs this when an ssh: link
is clicked. shoossh checks the link, asks first, then runs OpenSSH's ssh in
this window, pointed at the shoossh agent. Only the account, host and port
are taken from the link; anything else makes it reject the link.`,
		Hidden: true,
		Args:   cli.ExactArgs(1),
		RunE: func(_ *cli.Command, args []string) error {
			return openSSHURL(g, args[0])
		},
	}
}

func newSSHLinksCmd() *cli.Command {
	return &cli.Command{
		Use:   "ssh-links on|off",
		Short: "Open ssh: links with shoossh, or stop (Windows)",
		Long: `Choose whether clicking an ssh://[user@]host[:port] link opens an SSH
connection through shoossh, for your account only. "on" takes ssh: links
over, "off" gives them up (only if they're shoossh's), and "register", which
the installer runs, takes them only if no other program has them.
'shoossh status' shows which program opens them.`,
		Args: cli.ExactArgs(1),
		RunE: func(cmd *cli.Command, args []string) error {
			msg, err := setSSHLinks(args[0])
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), msg)
			return nil
		},
	}
}
