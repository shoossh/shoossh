// Package session describes a sign-in. The running agent keeps it in
// memory, beside the refresh token; nothing writes it to disk.
//
// Only the account last used is saved (see Account), to sign in to the same
// one next time.
package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Session is a sign-in, apart from its refresh token.
type Session struct {
	TenantID      string `json:"tenant_id"`
	ClientID      string `json:"client_id"`
	Scheme        string `json:"scheme"`
	KeyThumbprint string `json:"key_thumbprint"`
	// APIScopes are the scopes last requested for the API, used when none
	// are given.
	APIScopes []string `json:"api_scopes,omitempty"`
	Account
	// Identity is <tenant-id>:<object-id>, as hosts' grants name the user,
	// and UPN the name beside it. Both may be empty.
	Identity   string    `json:"identity,omitempty"`
	UPN        string    `json:"upn,omitempty"`
	SignedInAt time.Time `json:"signed_in_at"`
	// Silent: there's no refresh token. The agent signs in again, through
	// Windows, for each pass.
	Silent bool `json:"silent,omitempty"`
}

// Account says who signed in. It's all that's saved of a sign-in.
type Account struct {
	Subject  string `json:"sub"`
	Name     string `json:"name,omitempty"`
	Username string `json:"preferred_username,omitempty"`
}

// The files in the shoossh directory: the last account, and the whole
// sign-in, as versions before 0.3.11 saved it.
const (
	accountFile = "last-account.json"
	oldFile     = "session.json"
)

// LastAccount reads the account last signed in with from the shoossh
// directory dir, or an old session file's if there's only that. It's nil if
// there's none, or it can't be read: it's only a convenience.
func LastAccount(dir string) *Account {
	for _, name := range []string{accountFile, oldFile} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var a Account
		if json.Unmarshal(data, &a) == nil && a != (Account{}) {
			return &a
		}
	}
	return nil
}

// SaveLastAccount writes the account atomically with owner-only permissions.
func SaveLastAccount(dir string, a Account) error {
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".last-account-*.json") // owner-only
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, accountFile))
}

// RemoveOld deletes the session file of an earlier version, keeping the
// account it names. It reports whether there was one. Only the agent calls
// it, once it's the one running: an earlier version's agent still needs it.
func RemoveOld(dir string) (bool, error) {
	old := filepath.Join(dir, oldFile)
	if _, err := os.Lstat(old); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if a := LastAccount(dir); a != nil {
		if err := SaveLastAccount(dir, *a); err != nil {
			return false, fmt.Errorf("save the last account: %w", err)
		}
	}
	return true, os.Remove(old)
}
