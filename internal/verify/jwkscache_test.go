//go:build unix

package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// A key planted in a cache others can write to, or one dated so it never
// expires, must not be trusted.
func TestUnsafeJWKSCache(t *testing.T) {
	newKey := func() jose.JSONWebKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return jose.JSONWebKey{Key: k.Public(), KeyID: "kid", Use: "sig"}
	}
	real, planted := newKey(), newKey()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{real}})
	}))
	defer srv.Close()

	for name, tt := range map[string]struct {
		age    time.Duration
		change func(dir, file string)
		warn   string // "" means the saved key is used
	}{
		"safe":                  {time.Hour, func(dir, file string) {}, ""},
		"slightly fast clock":   {-time.Minute, func(dir, file string) {}, ""},
		"future":                {-time.Hour, func(dir, file string) {}, "dated in the future"},
		"group-writable folder": {time.Hour, func(dir, file string) { os.Chmod(dir, 0o770) }, "writable by group or others"},
		"shared sticky folder":  {time.Hour, func(dir, file string) { os.Chmod(dir, 0o777|os.ModeSticky) }, "writable by group or others"},
		"world-writable file":   {time.Hour, func(dir, file string) { os.Chmod(file, 0o666) }, "writable by group or others"},
		"symlinked file": {time.Hour, func(dir, file string) {
			os.Rename(file, file+".real")
			os.Symlink(file+".real", file)
		}, "is a symlink"},
		"symlinked folder": {time.Hour, func(dir, file string) {
			os.Rename(dir, dir+".real")
			os.Symlink(dir+".real", dir)
		}, "is a symlink"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "cache")
			file := filepath.Join(dir, "jwks.json")
			os.Mkdir(dir, 0o750)
			data, err := json.Marshal(cachedJWKS{FetchedAt: time.Now().Add(-tt.age), URI: srv.URL, Keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{planted}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, data, 0o600); err != nil {
				t.Fatal(err)
			}
			tt.change(dir, file)
			var warned string
			s := &KeySource{URI: srv.URL, CacheDir: dir, Warn: func(f string, a ...any) { warned += fmt.Sprintf(f, a...) }}
			got, err := s.Key(context.Background(), "kid")
			if err != nil {
				t.Fatal(err)
			}
			want := real
			if tt.warn == "" {
				want = planted
			}
			if !got.Key.(*ecdsa.PublicKey).Equal(want.Key) {
				t.Errorf("used the wrong key")
			}
			if (tt.warn == "") != (warned == "") || !strings.Contains(warned, tt.warn) {
				t.Errorf("warning %q; want %q", warned, tt.warn)
			}
		})
	}
}
