package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

type got struct {
	cmd  string
	args []string
}

// newTestRoot is shaped like shoossh's: a persistent --dir, subcommands
// with flags of each kind, an alias, a hidden one, argument rules.
func newTestRoot(ran *got, dir *string, changed *bool) (*Command, *loginOpts) {
	root := &Command{Use: "shoossh", Short: "Sign in", Version: "1.2.3 (abc)"}
	root.PersistentFlags().StringVar(dir, "dir", "/home/x/.config/shoossh", "directory for the files")
	root.PersistentPreRun = func(cmd *Command, _ []string) { *changed = cmd.Flags().Changed("dir") }
	run := func(cmd *Command, args []string) error {
		*ran = got{cmd.Name(), args}
		return nil
	}
	o := &loginOpts{}
	login := &Command{Use: "login", Short: "Sign in through the browser", RunE: run}
	login.Flags().StringVar(&o.tenant, "tenant", "", "tenant ID")
	login.Flags().BoolVar(&o.noBrowser, "no-browser", false, "print the URL")
	login.Flags().IntVar(&o.port, "redirect-port", 0, "local port")
	login.Flags().DurationVar(&o.margin, "renew-before", 15*time.Minute, "margin")
	login.Flags().StringSliceVar(&o.scopes, "api-scope", []string{"default"}, "API scope (repeatable)")
	logout := &Command{Use: "logout", Aliases: []string{"signout"}, Short: "Sign out", Args: NoArgs, RunE: run}
	priv := &Command{Use: "privileged [duration | off]", Short: "Privileged access", Example: "  shoossh privileged 1h",
		Args: MaximumNArgs(1), RunE: run}
	verify := &Command{Use: "verify", Short: "Check a certificate", Args: ExactArgs(3), RunE: run}
	verify.Flags().StringVar(&o.connection, "connection", "", "sshd's %C")
	hidden := &Command{Use: "pam-auth", Hidden: true, Short: "PAM", RunE: run}
	root.AddCommand(login, logout, priv, verify, hidden)
	return root, o
}

type loginOpts struct {
	tenant, connection string
	noBrowser          bool
	port               int
	margin             time.Duration
	scopes             []string
}

func execute(t *testing.T, args ...string) (got, *loginOpts, string, string, bool, error) {
	t.Helper()
	var ran got
	var dir string
	var changed bool
	root, o := newTestRoot(&ran, &dir, &changed)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return ran, o, out.String(), dir, changed, err
}

func TestFlagsAndArguments(t *testing.T) {
	// Flags before, between and after arguments; both value forms.
	ran, o, _, _, _, err := execute(t, "login", "--tenant", "contoso", "--no-browser", "--redirect-port=8400",
		"--renew-before", "5m", "--api-scope", "a,b", "--api-scope=c", "extra")
	if err != nil {
		t.Fatal(err)
	}
	if ran.cmd != "login" || len(ran.args) != 1 || ran.args[0] != "extra" {
		t.Fatalf("ran %+v", ran)
	}
	if o.tenant != "contoso" || !o.noBrowser || o.port != 8400 || o.margin != 5*time.Minute {
		t.Fatalf("flags %+v", o)
	}
	if strings.Join(o.scopes, " ") != "a b c" {
		t.Fatalf("a repeated slice flag replaces the default, then adds: %v", o.scopes)
	}
	_, o, _, _, _, _ = execute(t, "login")
	if strings.Join(o.scopes, " ") != "default" || o.margin != 15*time.Minute {
		t.Fatalf("defaults: %+v", o)
	}
	_, o, _, _, _, _ = execute(t, "login", "--no-browser=false")
	if o.noBrowser {
		t.Fatal("--no-browser=false")
	}

	// sshd's AuthorizedKeysCommand: a flag whose value has spaces, then three arguments.
	ran, o, _, _, _, err = execute(t, "verify", "--connection", "10.0.0.1 51234 10.0.0.2 22", "root", "AAAAC3Nza+/=", "ssh-ed25519-cert-v01@openssh.com")
	if err != nil || ran.cmd != "verify" || len(ran.args) != 3 || ran.args[0] != "root" || o.connection != "10.0.0.1 51234 10.0.0.2 22" {
		t.Fatalf("verify: %v %+v %q", err, ran, o.connection)
	}
	// "--" ends the flags.
	ran, _, _, _, _, err = execute(t, "verify", "--", "--root", "k", "t")
	if err != nil || ran.args[0] != "--root" {
		t.Fatalf("after --: %v %+v", err, ran)
	}
}

func TestPersistentFlags(t *testing.T) {
	for _, args := range [][]string{{"--dir", "/tmp/d", "login"}, {"login", "--dir=/tmp/d"}} {
		ran, _, _, dir, changed, err := execute(t, args...)
		if err != nil || ran.cmd != "login" || dir != "/tmp/d" || !changed {
			t.Fatalf("%v: %v %+v dir=%q changed=%v", args, err, ran, dir, changed)
		}
	}
	_, _, _, dir, changed, _ := execute(t, "login")
	if dir != "/home/x/.config/shoossh" || changed {
		t.Fatalf("default dir %q changed=%v", dir, changed)
	}
}

func TestCommandsAndErrors(t *testing.T) {
	if ran, _, _, _, _, err := execute(t, "signout"); err != nil || ran.cmd != "logout" {
		t.Fatalf("alias: %v %+v", err, ran)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"nosuch"}, `unknown command "nosuch" for "shoossh"`},
		{[]string{"logout", "x"}, `unknown command "x" for "shoossh logout"`},
		{[]string{"privileged", "1h", "2h"}, "accepts at most 1 arg(s), received 2"},
		{[]string{"verify", "a"}, "accepts 3 arg(s), received 1"},
		{[]string{"login", "--bogus"}, "unknown flag: --bogus"},
		{[]string{"login", "-x"}, `unknown shorthand flag: "x" in -x`},
		{[]string{"login", "--tenant"}, "flag needs an argument: --tenant"},
		{[]string{"login", "--redirect-port", "x"}, `invalid argument "x" for "--redirect-port" flag`},
		{[]string{"login", "--renew-before", "soon"}, `invalid argument "soon" for "--renew-before" flag`},
		{[]string{"help", "nosuch"}, "unknown help topic"},
		{[]string{"loign", "--help"}, "unknown command \"loign\" for \"shoossh\"\n\nDid you mean this?\n\tlogin"},
		{[]string{"sign-out"}, "Did you mean this?\n\tlogout"},
		{[]string{"zzzzzz"}, `unknown command "zzzzzz" for "shoossh"`},
	} {
		_, _, _, _, _, err := execute(t, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want %q", c.args, err, c.want)
		}
	}
}

func TestHelpAndVersion(t *testing.T) {
	_, _, out, _, _, err := execute(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Sign in\n\nUsage:\n  shoossh [command]\n", "Available Commands:\n",
		"  login       Sign in through the browser\n", "  help        Help about any command\n",
		`      --dir string   directory for the files (default "/home/x/.config/shoossh")`,
		"  -h, --help         help for shoossh\n", "  -v, --version      version for shoossh\n",
		`Use "shoossh [command] --help" for more information about a command.`} {
		if !strings.Contains(out, want) {
			t.Errorf("root help lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "  help ") > strings.Index(out, "  login ") || strings.Index(out, "  help ") < strings.Index(out, "Available Commands") {
		t.Errorf("help should be listed in order:\n%s", out)
	}
	if strings.Contains(out, "pam-auth") {
		t.Error("a hidden command is listed")
	}

	for _, args := range [][]string{{"privileged", "--help"}, {"privileged", "-h"}, {"help", "privileged"}} {
		ran, _, out, _, _, err := execute(t, args...)
		if err != nil || ran.cmd != "" {
			t.Fatalf("%v: %v, ran %+v", args, err, ran)
		}
		for _, want := range []string{"Privileged access\n\nUsage:\n  shoossh privileged [duration | off] [flags]\n",
			"\nExamples:\n  shoossh privileged 1h\n", "\nFlags:\n  -h, --help   help for privileged\n", "\nGlobal Flags:\n      --dir string"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v lacks %q:\n%s", args, want, out)
			}
		}
	}
	_, _, out, _, _, _ = execute(t, "logout", "--help")
	if !strings.Contains(out, "Aliases:\n  logout, signout\n") {
		t.Errorf("aliases:\n%s", out)
	}
	_, _, out, _, _, _ = execute(t, "login", "--help")
	for _, want := range []string{"--api-scope strings", `(default [default])`, "--redirect-port int", "--renew-before duration", "(default 15m0s)", "      --no-browser   ", "--tenant string"} {
		if !strings.Contains(out, want) {
			t.Errorf("login help lacks %q:\n%s", want, out)
		}
	}
	for _, args := range [][]string{{"--version"}, {"-v"}} {
		_, _, out, _, _, err := execute(t, args...)
		if err != nil || out != "shoossh 1.2.3 (abc)\n" {
			t.Fatalf("%v: %q %v", args, out, err)
		}
	}
	if _, _, _, _, _, err := execute(t, "login", "--version"); err == nil {
		t.Fatal("--version belongs to the root only")
	}
}
