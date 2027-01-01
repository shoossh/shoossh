//go:build windows

package settings

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// PolicyKey is where Group Policy or Intune sets locked values, under
// HKEY_LOCAL_MACHINE; InstallKey is where the installer writes defaults,
// under HKEY_CURRENT_USER. Values: TenantId, ClientId, ApiScope,
// ConfirmLogins (all, forwarded-or-unspecified, forwarded or none),
// PrivilegedRequests (ask, ask-when-off or deny), LockedRequests (deny or
// allow) and SilentSignIn (on or off), as strings.
const (
	PolicyKey  = `SOFTWARE\Policies\shoossh`
	InstallKey = `SOFTWARE\shoossh`
)

func policySettings() (Settings, error)  { return readKey(registry.LOCAL_MACHINE, PolicyKey) }
func installSettings() (Settings, error) { return readKey(registry.CURRENT_USER, InstallKey) }

// checkFiles: on Windows only administrators can change the policy, and the
// user's file is in their profile, which other users can't write to.
func checkFiles(string) error { return nil }

func readKey(root registry.Key, path string) (Settings, error) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return Settings{}, nil
	} else if err != nil {
		return Settings{}, err
	}
	defer k.Close()
	get := func(name string) string {
		if v, _, err := k.GetStringValue(name); err == nil {
			return v
		}
		return ""
	}
	return Settings{
		Tenant:   get("TenantId"),
		ClientID: get("ClientId"),
		APIScope: get("ApiScope"),

		ConfirmLogins:      get("ConfirmLogins"),
		PrivilegedRequests: get("PrivilegedRequests"),
		LockedRequests:     get("LockedRequests"),
		SilentSignIn:       get("SilentSignIn"),
	}, nil
}
