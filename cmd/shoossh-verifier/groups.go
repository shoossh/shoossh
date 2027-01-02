package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/verify"
)

// lookupGroup and lookupPasswds are variables for tests.
var (
	lookupGroup   = authid.GroupMembers
	lookupPasswds = authid.Passwds
)

// expandGroups replaces each grant to a group, in the server's allow lines
// for user and in rules, with one for each person whose account the group
// lists. Who they are comes from the account's GECOS mapping, under the
// same rules as the account's own GECOS grant. Notes, for the log, say why
// a group gives nothing.
func expandGroups(cfg *verify.Config, user string, rules []verify.UserRule) (out []verify.UserRule, notes []string) {
	var groups []verify.UserRule
	for _, r := range cfg.Allow {
		if r.Principal == user && r.Group != "" {
			groups = append(groups, verify.UserRule{Options: r.Options, Group: r.Group, Source: fmt.Sprintf("%s:%d", r.File, r.Line)})
		}
	}
	for _, r := range rules {
		if r.Group != "" {
			groups = append(groups, r)
		} else {
			out = append(out, r)
		}
	}
	for _, g := range groups {
		if !cfg.GECOSIdentities {
			notes = append(notes, g.Source+": a grant to a group needs gecos_identities yes; ignored")
			continue
		}
		members, _, err := groupIdentities(cfg, g.Group)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: %%%s: %v; ignored", g.Source, g.Group, err))
			continue
		}
		for _, m := range members {
			m.rule.Options = g.Options
			m.rule.Source = fmt.Sprintf("%s %%%s (%s)", g.Source, g.Group, m.account)
			out = append(out, m.rule)
		}
	}
	return out, notes
}

// groupMember is an account a group lists, and the person it belongs to.
type groupMember struct {
	account string
	rule    verify.UserRule
}

// groupIdentities returns the people whose accounts group lists. unusable
// says, for each other account, why it stands for nobody.
func groupIdentities(cfg *verify.Config, group string) (members []groupMember, unusable []string, err error) {
	names, err := lookupGroup(group)
	if err != nil {
		return nil, nil, err
	}
	entries, err := lookupPasswds(names)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range names {
		e, ok := entries[n]
		if !ok {
			unusable = append(unusable, n+": no such account")
			continue
		}
		rule, note := gecosRuleOf(cfg, n, e)
		if rule == nil {
			if note == "" {
				note = "no tid=, oid= and upn= in its GECOS"
			}
			unusable = append(unusable, n+": "+note)
			continue
		}
		members = append(members, groupMember{n, *rule})
	}
	return members, unusable, nil
}

// printGroups lists, for --check-config, whom each group in the server's
// grants lets in now.
func printGroups(out io.Writer, cfg *verify.Config) {
	seen := map[string]bool{}
	for _, r := range cfg.Allow {
		if r.Group == "" || seen[r.Group] {
			continue
		}
		seen[r.Group] = true
		if !cfg.GECOSIdentities {
			fmt.Fprintf(out, "  warning:    the grants to group %s are ignored: they need gecos_identities yes\n", r.Group)
			continue
		}
		members, unusable, err := groupIdentities(cfg, r.Group)
		if err != nil {
			fmt.Fprintf(out, "  warning:    group %s: %v; its grants are ignored\n", r.Group, err)
			continue
		}
		var who []string
		for _, m := range members {
			who = append(who, m.account+" ("+m.rule.UPN+")")
		}
		if who == nil {
			who = []string{"nobody"}
		}
		fmt.Fprintf(out, "  group:      %s is %s\n", r.Group, strings.Join(who, ", "))
		for _, u := range unusable {
			fmt.Fprintf(out, "  warning:    group %s: %s\n", r.Group, u)
		}
	}
}
