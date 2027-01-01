//go:build windows || linux

package main

import (
	"encoding/json"
	"strings"

	"github.com/shoossh/shoossh/internal/session"
	"github.com/shoossh/shoossh/internal/settings"
)

// setupFileName is what an exported setup file is called, unless the
// person chooses another name.
const setupFileName = "shoossh.json"

// exportSetup makes a setup file (see settings.ParseSetup) of the settings
// in effect, to import on another computer. What the form holds, saved or
// not, comes first; then the organisation's policy, the installer and the
// environment; and for where to sign in, the last sign-in, which the tray
// uses too when nothing else is set (see signInOptions). Options left at
// shoossh's own defaults are left out. Without a tenant, client ID and API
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
	if last, err := session.Load(t.g.sessionPath()); err == nil && last != nil {
		if s.Tenant == "" {
			s.Tenant = last.TenantID
		}
		if s.ClientID == "" {
			s.ClientID = last.ClientID
		}
		// The last scope belongs to the last app.
		if s.APIScope == "" && len(last.APIScopes) > 0 &&
			strings.EqualFold(s.Tenant, last.TenantID) && strings.EqualFold(s.ClientID, last.ClientID) {
			s.APIScope = last.APIScopes[0]
		}
	}
	if s.Tenant == "" || s.ClientID == "" || s.APIScope == "" {
		return nil, "Fill in the tenant ID, client ID and API scope first, then Export.", nil
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, "Couldn't export: " + err.Error(), nil
	}
	data = append(data, '\n')
	// The other computer checks the file as it imports it: check it here
	// first, as values from the last sign-in haven't been.
	if _, err := settings.ParseSetup(data); err != nil {
		return nil, "Couldn't export: " + err.Error(), nil
	}
	t.logger.Printf("settings exported")
	return data, "", nil
}
