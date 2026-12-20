package keystore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// fakeTPM replaces the CNG calls for the duration of a test.
type fakeTPM struct {
	present bool
	keys    map[string]*ecdsa.PrivateKey
}

func useFakeTPM(t *testing.T, present bool) *fakeTPM {
	f := &fakeTPM{present: present, keys: map[string]*ecdsa.PrivateKey{}}
	oldOpen, oldCreate, oldDelete := tpmOpen, tpmCreate, tpmDelete
	t.Cleanup(func() { tpmOpen, tpmCreate, tpmDelete = oldOpen, oldCreate, oldDelete })
	tpmOpen = func(name string) (crypto.Signer, error) {
		if !f.present {
			return nil, ErrNoTPM
		}
		k, ok := f.keys[name]
		if !ok {
			return nil, fmt.Errorf("tpm key %q: %w", name, ErrKeyNotFound)
		}
		return k, nil
	}
	tpmCreate = func(name string) (crypto.Signer, error) {
		if !f.present {
			return nil, fmt.Errorf("%w: TPM not found", ErrNoTPM)
		}
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		f.keys[name] = k
		return k, nil
	}
	tpmDelete = func(name string) error { delete(f.keys, name); return nil }
	return f
}

func sameKey(a, b crypto.Signer) bool {
	return a.Public().(*ecdsa.PublicKey).Equal(b.Public())
}

func TestAutoUsesTPMWhenPresent(t *testing.T) {
	useFakeTPM(t, true)
	dir := t.TempDir()
	k, created, note, err := OpenOrCreate(dir, StoreAuto)
	if err != nil || !created || k.Store != StoreTPM || note != "" {
		t.Fatalf("OpenOrCreate = %v, %v, %q, %v", k, created, note, err)
	}
	if _, err := os.Stat(softwarePath(dir)); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a software key file was written for a TPM key")
	}
	again, err := Open(dir)
	if err != nil || again.Store != StoreTPM || !sameKey(k, again) {
		t.Errorf("Open after create = %v, %v", again, err)
	}
	// Signing in again keeps the same TPM key.
	k2, created, _, _ := OpenOrCreate(dir, StoreAuto)
	if created || !sameKey(k, k2) {
		t.Error("a second login replaced the TPM key")
	}
}

func TestAutoFallsBackToSoftware(t *testing.T) {
	useFakeTPM(t, false)
	dir := t.TempDir()
	k, created, note, err := OpenOrCreate(dir, StoreAuto)
	if err != nil || !created || k.Store != StoreSoftware {
		t.Fatalf("OpenOrCreate = %v, %v, %v", k, created, err)
	}
	if note == "" {
		t.Error("the fallback to software should be explained")
	}
	k2, created, _, _ := OpenOrCreate(dir, StoreAuto)
	if created || !sameKey(k, k2) {
		t.Error("the software key should be kept while there's no TPM")
	}
}

func TestTPMRequiredFailsWithoutOne(t *testing.T) {
	useFakeTPM(t, false)
	if _, _, _, err := OpenOrCreate(t.TempDir(), StoreTPM); !errors.Is(err, ErrNoTPM) {
		t.Errorf("err = %v, want ErrNoTPM", err)
	}
}

// An existing software key (from before key.json) is upgraded to the TPM,
// and the key file is deleted.
func TestUpgradeFromLegacySoftwareKey(t *testing.T) {
	fake := useFakeTPM(t, false)
	dir := t.TempDir()
	if _, _, err := LoadOrCreate(softwarePath(dir)); err != nil {
		t.Fatal(err)
	}
	legacy, err := Open(dir) // no key.json yet
	if err != nil || legacy.Store != StoreSoftware {
		t.Fatalf("legacy Open = %v, %v", legacy, err)
	}

	fake.present = true
	k, created, note, err := OpenOrCreate(dir, StoreAuto)
	if err != nil || !created || k.Store != StoreTPM || note == "" {
		t.Fatalf("upgrade = %v, %v, %q, %v", k, created, note, err)
	}
	if _, err := os.Stat(softwarePath(dir)); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the old software key file was left behind")
	}
}

func TestSwitchToSoftwareDeletesTPMKey(t *testing.T) {
	fake := useFakeTPM(t, true)
	dir := t.TempDir()
	if _, _, _, err := OpenOrCreate(dir, StoreTPM); err != nil {
		t.Fatal(err)
	}
	k, created, _, err := OpenOrCreate(dir, StoreSoftware)
	if err != nil || !created || k.Store != StoreSoftware {
		t.Fatalf("switch = %v, %v", k, err)
	}
	if len(fake.keys) != 0 {
		t.Error("the TPM key wasn't deleted")
	}
}

func TestOpenWithoutKey(t *testing.T) {
	useFakeTPM(t, true)
	if _, err := Open(filepath.Join(t.TempDir(), "none")); !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("err = %v, want ErrKeyNotFound", err)
	}
}

// A TPM key keeps working after its folder moves, and switching away
// deletes it by its recorded name.
func TestTPMKeySurvivesFolderMove(t *testing.T) {
	fake := useFakeTPM(t, true)
	parent := t.TempDir()
	oldDir, newDir := filepath.Join(parent, "before"), filepath.Join(parent, "shoossh")
	k, _, _, err := OpenOrCreate(oldDir, StoreAuto)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(oldDir, newDir); err != nil {
		t.Fatal(err)
	}
	moved, created, _, err := OpenOrCreate(newDir, StoreAuto)
	if err != nil || created || !sameKey(k, moved) {
		t.Fatalf("after the move: created %v, same key %v, %v", created, err == nil && sameKey(k, moved), err)
	}
	if _, _, _, err := OpenOrCreate(newDir, StoreSoftware); err != nil {
		t.Fatal(err)
	}
	if len(fake.keys) != 0 {
		t.Error("the moved TPM key wasn't deleted")
	}
}

func TestTPMKeyNamesDifferPerDirectory(t *testing.T) {
	if tpmKeyName("/a/shoossh") == tpmKeyName("/b/shoossh") {
		t.Error("two directories share a TPM key name")
	}
}
