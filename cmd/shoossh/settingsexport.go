//go:build windows || linux

package main

import (
	"encoding/json"

	"github.com/shoossh/shoossh/internal/settings"
)

// setupFileName is what an exported setup file is called, unless the
// person chooses another name.
const setupFileName = "shoossh.json"

// exportSetup makes a setup file (see settings.ParseSetup) of the settings
// in effect, to import on another computer. What the form holds, saved or
// not, comes first; then the organisation's policy, the installer and the
// environment. Options left at shoossh's own defaults are left out. Without a tenant, client ID and API
// scope there's nothing useful to export. It returns the file, or a problem
// to show, or errors by field.
func (t *trayApp) exportSetup(get func(name string) string) (data []byte, problem string, errs map[string]string) {
	resolved, _ := settings.Load(t.g.dir)
	s, errs := checkForm(get, resolved)
	if len(errs) > 0 {
		return nil, "", errs
	}
	fill := func(v *string, name string) {
		// A box the person emptied doesn't mean its saved value.
		if *v == "" && resolved.From[name] != settings.FromUser {
			*v = resolvedValue(resolved, name)
		}
	}
	fill(&s.Tenant, settings.Tenant)
	fill(&s.ClientID, settings.ClientID)
	fill(&s.APIScope, settings.APIScope)
	fill(&s.ConfirmLogins, settings.ConfirmLogins)
	fill(&s.PrivilegedRequests, settings.PrivilegedRequests)
	fill(&s.LockedRequests, settings.LockedRequests)
	fill(&s.SilentSignIn, settings.SilentSignIn)
	if s.Tenant == "" || s.ClientID == "" || s.APIScope == "" {
		return nil, "Fill in the tenant ID, client ID and API scope first, then Export.", nil
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, "Couldn't export: " + err.Error(), nil
	}
	data = append(data, '\n')
	// Check it as the other computer will when it imports it.
	if _, err := settings.ParseSetup(data); err != nil {
		return nil, "Couldn't export: " + err.Error(), nil
	}
	t.logger.Printf("settings exported")
	return data, "", nil
}
