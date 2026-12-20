// Package session stores what step 1 (sign-in) leaves behind on disk: who
// signed in, to which tenant and app, and with which key.
//
// It never stores the refresh token. Entra doesn't bind refresh tokens to
// the key, so a copy is enough to get access tokens for a key of the
// thief's own. The token lives only in the memory of the running agent.
package session

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Session is the saved, non-secret state of a sign-in.
type Session struct {
	TenantID      string `json:"tenant_id"`
	ClientID      string `json:"client_id"`
	Issuer        string `json:"issuer"`
	Scheme        string `json:"scheme"`
	TokenEndpoint string `json:"token_endpoint"`
	KeyThumbprint string `json:"key_thumbprint"`
	// APIScopes are the scopes last requested for the API, used by the agent
	// and by 'shoossh token' and 'shoossh ssh-cert' when none are given.
	APIScopes  []string  `json:"api_scopes,omitempty"`
	IDToken    string    `json:"id_token"`
	Subject    string    `json:"sub"`
	Name       string    `json:"name,omitempty"`
	Username   string    `json:"preferred_username,omitempty"`
	SignedInAt time.Time `json:"signed_in_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Load reads a session file.
func Load(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("session file %s: %w", path, err)
	}
	return &s, nil
}

// Save writes the session atomically with owner-only permissions.
func (s *Session) Save(path string) error {
	s.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".session-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
