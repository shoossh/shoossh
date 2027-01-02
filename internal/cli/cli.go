// Package cli is shoossh's command line: subcommands, their flags, and
// help. It's what shoossh used from cobra, without the parts it didn't use
// (shell completion, cobra's Windows "mousetrap"), so shoossh has one
// dependency fewer.
//
// Flags work as in cobra (pflag): --name value, --name=value, a bool as
// --name or --name=false; flags may come before, between or after the
// arguments; "--" ends them. Persistent flags of a command apply to its
// subcommands too. -h/--help shows help, and -v/--version the root's
// version.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Command is one command or subcommand.
type Command struct {
	Use     string   // the name, then a summary of the arguments: "privileged [duration | off]"
	Aliases []string // other names for it
	Short   string   // one line, for the list of commands
	Long    string   // shown at the top of its help (Short if empty)
	Example string   // shown under Examples
	Hidden  bool     // left out of the list of commands
	Version string   // root only: --version prints "<name> <Version>"

	// Args checks the arguments; nil accepts any.
	Args func(cmd *Command, args []string) error
	// RunE runs the command. Without it, the command only groups
	// subcommands, and shows its help.
	RunE func(cmd *Command, args []string) error
	// PersistentPreRun runs before RunE of this command and its
	// subcommands; the nearest one to the command run is used.
	PersistentPreRun func(cmd *Command, args []string)

	parent     *Command
	children   []*Command
	flags      *FlagSet
	persistent *FlagSet
	args       []string // set by SetArgs; os.Args[1:] otherwise
	argsSet    bool
	ctx        context.Context
	out, err   io.Writer
	help       bool // -h or --help was given
	version    bool // -v or --version was given (root)
}

// Name is the first word of Use.
func (c *Command) Name() string {
	name, _, _ := strings.Cut(c.Use, " ")
	return name
}

// Root is the top command.
func (c *Command) Root() *Command {
	for c.parent != nil {
		c = c.parent
	}
	return c
}

// CommandPath is the command's name with its parents': "shoossh login".
func (c *Command) CommandPath() string {
	if c.parent == nil {
		return c.Name()
	}
	return c.parent.CommandPath() + " " + c.Name()
}

// AddCommand adds subcommands.
func (c *Command) AddCommand(cmds ...*Command) {
	for _, s := range cmds {
		s.parent = c
		// Its own flags look in its persistent flags, which look in ours.
		s.PersistentFlags().parent = c.PersistentFlags()
		s.Flags().parent = s.PersistentFlags()
		c.children = append(c.children, s)
	}
}

// Commands lists the subcommands.
func (c *Command) Commands() []*Command { return c.children }

// Flags are the command's own flags. Looking a flag up there (Changed)
// also finds the persistent flags of the command and its parents.
func (c *Command) Flags() *FlagSet {
	if c.flags == nil {
		c.flags = newFlagSet(c.PersistentFlags())
	}
	return c.flags
}

// PersistentFlags are flags of this command that its subcommands have too.
func (c *Command) PersistentFlags() *FlagSet {
	if c.persistent == nil {
		var parent *FlagSet
		if c.parent != nil {
			parent = c.parent.PersistentFlags()
		}
		c.persistent = newFlagSet(parent)
	}
	return c.persistent
}

// SetArgs sets the arguments Execute uses, instead of os.Args[1:].
func (c *Command) SetArgs(args []string) {
	c.args, c.argsSet = args, true
}

// SetOut and SetErr redirect the command's output, as tests do.
func (c *Command) SetOut(w io.Writer) { c.out = w }
func (c *Command) SetErr(w io.Writer) { c.err = w }

// OutOrStdout is where the command writes its output.
func (c *Command) OutOrStdout() io.Writer {
	for x := c; x != nil; x = x.parent {
		if x.out != nil {
			return x.out
		}
	}
	return os.Stdout
}

// ErrOrStderr is where the command writes errors and logs.
func (c *Command) ErrOrStderr() io.Writer {
	for x := c; x != nil; x = x.parent {
		if x.err != nil {
			return x.err
		}
	}
	return os.Stderr
}

// Context is the context given to ExecuteContext.
func (c *Command) Context() context.Context {
	for x := c; x != nil; x = x.parent {
		if x.ctx != nil {
			return x.ctx
		}
	}
	return context.Background()
}

// Execute runs the command line with a background context.
func (c *Command) Execute() error { return c.ExecuteContext(context.Background()) }

// ExecuteContext finds the subcommand the arguments name, parses its flags
// and runs it. Errors are returned, not printed.
func (c *Command) ExecuteContext(ctx context.Context) error {
	c.ctx = ctx
	args := c.args
	if !c.argsSet {
		args = os.Args[1:]
	}

	// "shoossh help [command...]" is "shoossh [command...] --help".
	if len(args) > 0 && args[0] == "help" && c.find("help") == nil {
		cmd, rest := c.findCommand(args[1:])
		if len(rest) > 0 {
			return fmt.Errorf("unknown help topic %q; run '%s --help'", strings.Join(rest, " "), c.Name())
		}
		cmd.ctx = ctx
		return cmd.writeHelp(cmd.OutOrStdout())
	}

	cmd, rest := c.findCommand(args)
	cmd.ctx = ctx
	positional, err := cmd.Flags().parse(rest, cmd)
	if err != nil {
		return err
	}
	if cmd.RunE == nil && len(positional) > 0 {
		return cmd.unknownCommand(positional[0])
	}
	if cmd.help {
		cmd.help = false
		return cmd.writeHelp(cmd.OutOrStdout())
	}
	if cmd.parent == nil && cmd.version && cmd.Version != "" {
		cmd.version = false
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", cmd.Name(), cmd.Version)
		return err
	}
	if cmd.RunE == nil {
		return cmd.writeHelp(cmd.OutOrStdout())
	}
	if cmd.Args != nil {
		if err := cmd.Args(cmd, positional); err != nil {
			return err
		}
	}
	for x := cmd; x != nil; x = x.parent {
		if x.PersistentPreRun != nil {
			x.PersistentPreRun(cmd, positional)
			break
		}
	}
	return cmd.RunE(cmd, positional)
}

// findCommand follows the leading words of args down the subcommands, and
// returns the command they name and the arguments left for it. Flags may
// come before a subcommand's name: "shoossh --dir x login".
func (c *Command) findCommand(args []string) (*Command, []string) {
	cmd := c
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			rest = append(rest, a)
			// A flag that takes a value takes the next word, unless it
			// was given as --name=value.
			if !strings.Contains(a, "=") && i+1 < len(args) {
				if f := cmd.Flags().lookupArg(a); f != nil && !f.isBool() {
					i++
					rest = append(rest, args[i])
				}
			}
			continue
		}
		if sub := cmd.find(a); sub != nil {
			cmd = sub
			continue
		}
		rest = append(rest, args[i:]...)
		break
	}
	return cmd, rest
}

// unknownCommand is the error for a word that names no subcommand, with
// the nearest name when one is close: a letter or two off, or the same
// without dashes ("sshcert" for "ssh-cert").
func (c *Command) unknownCommand(word string) error {
	msg := fmt.Sprintf("unknown command %q for %q", word, c.CommandPath())
	best, bestDist := "", 3
	for _, s := range c.visibleChildren() {
		for _, name := range append([]string{s.Name()}, s.Aliases...) {
			d := distance(strings.ToLower(word), name)
			if strings.ReplaceAll(word, "-", "") == strings.ReplaceAll(name, "-", "") {
				d = 1
			}
			if d < bestDist {
				best, bestDist = s.Name(), d
			}
		}
	}
	if best != "" {
		msg += "\n\nDid you mean this?\n\t" + best
	}
	return errors.New(msg)
}

// distance is the Levenshtein distance between a and b.
func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// find is the subcommand called name, or nil.
func (c *Command) find(name string) *Command {
	for _, s := range c.children {
		if s.Name() == name {
			return s
		}
		for _, a := range s.Aliases {
			if a == name {
				return s
			}
		}
	}
	return nil
}

// NoArgs rejects any argument.
func NoArgs(cmd *Command, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath())
	}
	return nil
}

// ExactArgs wants exactly n arguments.
func ExactArgs(n int) func(*Command, []string) error {
	return func(cmd *Command, args []string) error {
		if len(args) != n {
			return fmt.Errorf("accepts %d arg(s), received %d", n, len(args))
		}
		return nil
	}
}

// MaximumNArgs wants at most n arguments.
func MaximumNArgs(n int) func(*Command, []string) error {
	return func(cmd *Command, args []string) error {
		if len(args) > n {
			return fmt.Errorf("accepts at most %d arg(s), received %d", n, len(args))
		}
		return nil
	}
}

// ---- help -------------------------------------------------------------------

func (c *Command) writeHelp(w io.Writer) error {
	var b strings.Builder
	about := strings.TrimRight(c.Long, "\n")
	if about == "" {
		about = c.Short
	}
	if about != "" {
		b.WriteString(about + "\n\n")
	}
	b.WriteString("Usage:\n")
	if c.RunE != nil {
		use := c.CommandPath()
		if _, args, ok := strings.Cut(c.Use, " "); ok {
			use += " " + args
		}
		b.WriteString("  " + use + " [flags]\n")
	}
	visible := c.visibleChildren()
	if len(visible) > 0 {
		b.WriteString("  " + c.CommandPath() + " [command]\n")
	}
	if len(c.Aliases) > 0 {
		b.WriteString("\nAliases:\n  " + strings.Join(append([]string{c.Name()}, c.Aliases...), ", ") + "\n")
	}
	if c.Example != "" {
		b.WriteString("\nExamples:\n" + strings.TrimRight(c.Example, "\n") + "\n")
	}
	if len(visible) > 0 {
		b.WriteString("\nAvailable Commands:\n")
		type line struct{ name, short string }
		lines := []line{{"help", "Help about any command"}}
		for _, s := range visible {
			lines = append(lines, line{s.Name(), s.Short})
		}
		sort.Slice(lines, func(i, j int) bool { return lines[i].name < lines[j].name })
		width := 0
		for _, l := range lines {
			width = max(width, len(l.name))
		}
		for _, l := range lines {
			fmt.Fprintf(&b, "  %-*s  %s\n", width, l.name, l.short)
		}
	}

	local := append([]*Flag{}, c.Flags().flags...)
	local = append(local, c.PersistentFlags().flags...)
	var inherited []*Flag
	for p := c.parent; p != nil; p = p.parent {
		inherited = append(inherited, p.PersistentFlags().flags...)
	}
	extra := []*Flag{{Name: "help", Shorthand: "h", Usage: "help for " + c.Name(), value: &boolValue{new(bool)}}}
	if c.parent == nil && c.Version != "" {
		extra = append(extra, &Flag{Name: "version", Shorthand: "v", Usage: "version for " + c.Name(), value: &boolValue{new(bool)}})
	}
	b.WriteString("\nFlags:\n" + flagUsages(append(local, extra...)))
	if len(inherited) > 0 {
		b.WriteString("\nGlobal Flags:\n" + flagUsages(inherited))
	}
	if len(visible) > 0 {
		b.WriteString("\nUse \"" + c.CommandPath() + " [command] --help\" for more information about a command.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (c *Command) visibleChildren() []*Command {
	var v []*Command
	for _, s := range c.children {
		if !s.Hidden {
			v = append(v, s)
		}
	}
	sort.Slice(v, func(i, j int) bool { return v[i].Name() < v[j].Name() })
	return v
}

// flagUsages lays flags out in two columns, sorted by name.
func flagUsages(flags []*Flag) string {
	sort.Slice(flags, func(i, j int) bool { return flags[i].Name < flags[j].Name })
	left := make([]string, len(flags))
	width := 0
	for i, f := range flags {
		s := "      --" + f.Name
		if f.Shorthand != "" {
			s = "  -" + f.Shorthand + ", --" + f.Name
		}
		if t := f.value.typeName(); t != "bool" {
			s += " " + t
		}
		left[i] = s
		width = max(width, len(s))
	}
	var b strings.Builder
	for i, f := range flags {
		usage := f.Usage
		if d := f.defaultText(); d != "" {
			usage += " (default " + d + ")"
		}
		fmt.Fprintf(&b, "%-*s   %s\n", width, left[i], usage)
	}
	return b.String()
}
