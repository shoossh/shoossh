package main

import (
	"path/filepath"
	"testing"
)

func TestHostsFile(t *testing.T) {
	f := hostsFile(filepath.Join(t.TempDir(), "allowed_hosts"))
	if f.Has("SHA256:abc") {
		t.Error("empty file has a host")
	}
	if err := f.Add("SHA256:abc", "web1"); err != nil {
		t.Fatal(err)
	}
	if err := f.Add("SHA256:abc", "web1"); err != nil {
		t.Fatal(err)
	}
	if err := f.Add("SHA256:def", "db1"); err != nil {
		t.Fatal(err)
	}
	hosts, err := f.read()
	if err != nil || len(hosts) != 2 || hosts[0] != (allowedHost{"SHA256:abc", "web1"}) || !f.Has("SHA256:def") {
		t.Fatalf("read: %+v, %v", hosts, err)
	}
	if err := f.write(hosts[1:]); err != nil || f.Has("SHA256:abc") || !f.Has("SHA256:def") {
		t.Errorf("forget one: %v", err)
	}
}
