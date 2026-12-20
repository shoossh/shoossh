package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
)

func TestPrivilegeSwitchesItselfOff(t *testing.T) {
	var p privilege
	now := time.Now()
	if !p.active(now).IsZero() {
		t.Fatal("on before being switched on")
	}
	p.set(now.Add(time.Hour))
	if got := p.active(now); !got.Equal(now.Add(time.Hour)) {
		t.Errorf("active = %s", got)
	}
	if !p.active(now.Add(time.Hour)).IsZero() {
		t.Error("still on when the time is up")
	}
	if !p.active(now).IsZero() {
		t.Error("came back on after switching itself off")
	}
}

func TestPrivilegedExtension(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(key)
	if err != nil {
		t.Fatal(err)
	}
	var p privilege
	renewals := 0
	servePrivileged(a, &p, func() { renewals++ })
	ask := func(minutes int) privilegedReply {
		t.Helper()
		req, _ := json.Marshal(privilegedRequest{Minutes: minutes})
		out, err := a.Control().Extension(extPrivileged, req)
		if err != nil {
			t.Fatal(err)
		}
		var reply privilegedReply
		if err := json.Unmarshal(out[1:], &reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}

	for _, bad := range []int{-1, 8*60 + 1} {
		if r := ask(bad); r.Error == "" || renewals != 0 {
			t.Errorf("%d minutes: %+v, %d renewals", bad, r, renewals)
		}
	}
	r := ask(60)
	if r.Error != "" || time.Until(r.Until) < 59*time.Minute || time.Until(r.Until) > time.Hour {
		t.Errorf("an hour: %+v", r)
	}
	if !p.active(time.Now()).Equal(r.Until) || renewals != 1 {
		t.Errorf("not switched on, or not renewed (%d)", renewals)
	}
	if r := ask(0); r.Error != "" || !r.Until.IsZero() || !p.active(time.Now()).IsZero() || renewals != 2 {
		t.Errorf("off: %+v, %d renewals", r, renewals)
	}
}

// A server the agent is forwarded to can't switch privileged access on:
// the extension isn't answered on the socket ssh forwards.
func TestPrivilegedExtensionNotForwarded(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(key)
	if err != nil {
		t.Fatal(err)
	}
	var p privilege
	servePrivileged(a, &p, func() {})
	req, _ := json.Marshal(privilegedRequest{Minutes: 60})
	if _, err := a.Conn().Extension(extPrivileged, req); err == nil {
		t.Error("privileged access switched on through the forwarded socket")
	}
	if !p.active(time.Now()).IsZero() {
		t.Error("privileged access is on")
	}
}
