package entra

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// By default the callback gets a system-chosen port on localhost, served on
// every loopback address the system has, so a browser reaches it whether
// "localhost" means 127.0.0.1 or ::1 to it.
func TestListenLoopbackAnyPort(t *testing.T) {
	u, lns, err := listenLoopback(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, ln := range lns {
			ln.Close()
		}
	}()
	if u.Hostname() != "localhost" || u.Path != RedirectPath || u.Port() == "" || u.Port() == "0" {
		t.Fatalf("redirect URI = %s", u)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })}
	defer server.Close()
	for _, ln := range lns {
		go server.Serve(ln)
		if p := fmt.Sprint(ln.Addr().(*net.TCPAddr).Port); p != u.Port() {
			t.Errorf("listener on port %s, redirect URI says %s", p, u.Port())
		}
	}
	for _, ln := range lns {
		resp, err := http.Get("http://" + ln.Addr().String() + RedirectPath)
		if err != nil {
			t.Fatalf("%s: %v", ln.Addr(), err)
		}
		resp.Body.Close()
	}
	t.Logf("listening on %d address(es) at %s", len(lns), u)

	// Two sign-ins at once get different ports.
	u2, lns2, err := listenLoopback(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range lns2 {
		ln.Close()
	}
	if u2.Port() == u.Port() {
		t.Error("a second sign-in got the same port")
	}
}

func TestListenLoopbackRejectsNonLoopback(t *testing.T) {
	_, _, err := listenLoopback([]string{"http://example.com:3000/login-callback"}, 0)
	if err == nil || !strings.Contains(err.Error(), "localhost") {
		t.Errorf("err = %v", err)
	}
}

func TestListenLoopbackFixedPort(t *testing.T) {
	// Find a free port, then ask for it.
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	u, lns, err := listenLoopback(nil, port)
	if err != nil {
		t.Fatal(err)
	}
	if u.Port() != fmt.Sprint(port) || u.Hostname() != "localhost" {
		t.Errorf("redirect URI = %s, want port %d", u, port)
	}
	// The port is taken now: a second sign-in on it fails clearly.
	if _, _, err := listenLoopback(nil, port); err == nil || !strings.Contains(err.Error(), fmt.Sprint(port)) {
		t.Errorf("second listen on a busy port: %v", err)
	}
	for _, ln := range lns {
		ln.Close()
	}
	if _, _, err := listenLoopback(nil, 70000); err == nil {
		t.Error("port 70000 accepted")
	}
}

// Configured redirect URIs: lookalike hosts and non-http are rejected, and
// the first free one is used.
func TestListenFixed(t *testing.T) {
	for _, bad := range []string{
		"http://localhost.example.com:3000/cb", "http://127.0.0.1.example.com:3000/cb",
		"https://localhost:3000/cb", "http://localhost/cb", "http://10.0.0.1:3000/cb",
	} {
		if _, _, err := listenLoopback([]string{bad}, 0); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	free, _ := net.Listen("tcp4", "127.0.0.1:0")
	freePort := free.Addr().(*net.TCPAddr).Port
	free.Close()
	u, lns, err := listenLoopback([]string{
		"http://" + busy.Addr().String() + "/login-callback",
		fmt.Sprintf("http://127.0.0.1:%d/login-callback", freePort),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lns[0].Close()
	if u.Port() != strconv.Itoa(freePort) {
		t.Errorf("used %s, want port %d", u, freePort)
	}
}
