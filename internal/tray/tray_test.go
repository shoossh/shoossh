package tray

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/shoossh/shoossh/internal/agent"
)

func TestDescribe(t *testing.T) {
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.Local)
	later, soon, past := now.Add(time.Hour), now.Add(45*time.Minute), now.Add(-time.Minute)
	cases := []struct {
		name    string
		st      *agent.Status
		running bool
		kind    Kind
		want    string // in the headline or detail
		signIn  bool
	}{
		{"no agent", &agent.Status{State: agent.StateOK, CertExpires: later}, false, KindStopped, "isn't running", false},
		{"no status yet", nil, true, KindBusy, "Starting", false},
		{"ok", &agent.Status{State: agent.StateOK, Identity: "dc@example.com", CertExpires: later, NextAttempt: soon},
			true, KindOK, "valid until 10:00 am, renews at 9:45 am", false},
		{"retrying, still valid", &agent.Status{State: agent.StateRetrying, CertExpires: later, NextAttempt: now.Add(30 * time.Second)},
			true, KindBusy, "retrying at 9:00 am", false},
		{"retrying, expired", &agent.Status{State: agent.StateRetrying, NextAttempt: now.Add(time.Minute)},
			true, KindAttention, "No certificate", false},
		{"sign-in required", &agent.Status{State: agent.StateSignInRequired}, true, KindAttention, "Sign-in required", true},
		{"ok but expired", &agent.Status{State: agent.StateOK, CertExpires: past}, true, KindBusy, "expired", false},
	}
	for _, c := range cases {
		v := Describe(c.st, c.running, now)
		if v.Kind != c.kind || v.SignInNeeded != c.signIn {
			t.Errorf("%s: kind %v, sign-in %v; want %v, %v", c.name, v.Kind, v.SignInNeeded, c.kind, c.signIn)
		}
		if !strings.Contains(v.Headline+" "+v.Detail, c.want) {
			t.Errorf("%s: %q / %q doesn't mention %q", c.name, v.Headline, v.Detail, c.want)
		}
		if v.Tooltip == "" || strings.Contains(v.Tooltip, "shoossh: ") || tipLen(v) > maxTooltip {
			t.Errorf("%s: tooltip %q", c.name, v.Tooltip)
		}
	}
}

// tipLen is the tooltip's length as Windows counts it.
func tipLen(v View) int { return len(utf16.Encode([]rune(v.Tooltip))) }

// Every tooltip fits whole, with the longest times, whatever the state; the
// account is whole or left out.
func TestTooltipFits(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 50, 0, 0, time.Local)
	at := func(m int) time.Time { return now.Add(time.Duration(m) * time.Minute) }
	for _, state := range []agent.State{agent.StateStarting, agent.StateOK, agent.StateRetrying, agent.StateSignInRequired, agent.StateSignedOut} {
		for _, expires := range []int{70, -1} {
			for _, privileged := range []bool{false, true} {
				for _, account := range []string{"", "al@ex.com", "firstname.lastname@example.com", strings.Repeat("é", 200)} {
					st := &agent.Status{State: state, Identity: account, CertExpires: at(expires), NextAttempt: at(75)}
					if privileged {
						st.PrivilegedUntil = at(80)
					}
					v := Describe(st, true, now)
					for _, v := range []View{v, v.Locked(), v.SigningIn(at(75)), v.SigningInSilently(), Describe(nil, false, now)} {
						if strings.Contains(v.Tooltip, "…") || v.Tooltip == "" || tipLen(v) > maxTooltip {
							t.Errorf("%s: %d: %q", state, tipLen(v), v.Tooltip)
						}
						if v.Privileged != "" && !strings.Contains(v.Tooltip, "\nPrivileged until 12:10 pm") {
							t.Errorf("%s: privileged access not shown: %q", state, v.Tooltip)
						}
					}
				}
			}
		}
	}
	st := &agent.Status{State: agent.StateOK, Identity: "firstname.lastname@example.com", CertExpires: at(70), NextAttempt: at(55)}
	if v := Describe(st, true, now); v.Tooltip != "Valid until 12:00 pm\nfirstname.lastname@example.com" {
		t.Errorf("signed in: %q", v.Tooltip)
	}
	if got := truncate(strings.Repeat("😀", 10), 9); got != "😀😀😀😀…" {
		t.Errorf("truncate = %q", got)
	}
}

func TestIconsDiffer(t *testing.T) {
	seen := map[string]Kind{}
	for k := KindOK; k <= KindLocked; k++ {
		img := Render(k, 32)
		// Corners are transparent, the centre opaque, and the swoosh white.
		if img.NRGBAAt(0, 0).A != 0 || img.NRGBAAt(16, 16).A != 255 {
			t.Errorf("%v: corner alpha %d, centre alpha %d", k, img.NRGBAAt(0, 0).A, img.NRGBAAt(16, 16).A)
		}
		white := 0
		for y := 0; y < 32; y++ {
			for x := 0; x < 32; x++ {
				if c := img.NRGBAAt(x, y); c.R == 255 && c.G == 255 && c.B == 255 && c.A == 255 {
					white++
				}
			}
		}
		if white < 20 || white > 400 {
			t.Errorf("%v: %d white pixels; the swoosh is missing or swamps the icon", k, white)
		}
		key := string(img.Pix)
		if other, dup := seen[key]; dup {
			t.Errorf("%v and %v have the same icon", k, other)
		}
		seen[key] = k
	}
}

func TestPNG(t *testing.T) {
	img, err := png.Decode(bytes.NewReader(PNG(KindOK, 64)))
	if err != nil || img.Bounds().Dx() != 64 {
		t.Fatalf("PNG: %v, %v", img, err)
	}
}

// The .ico has a valid directory and well-formed DIB entries.
func TestICO(t *testing.T) {
	ico := ICO(KindAttention)
	le := binary.LittleEndian
	if le.Uint16(ico[0:]) != 0 || le.Uint16(ico[2:]) != 1 || int(le.Uint16(ico[4:])) != len(icoSizes) {
		t.Fatalf("bad ICONDIR % x", ico[:6])
	}
	for i, size := range icoSizes {
		e := ico[6+16*i:]
		if int(e[0]) != size || int(e[1]) != size || le.Uint16(e[6:]) != 32 {
			t.Errorf("entry %d: % x", i, e[:16])
		}
		n, off := int(le.Uint32(e[8:])), int(le.Uint32(e[12:]))
		if off+n > len(ico) {
			t.Fatalf("entry %d runs past the end", i)
		}
		d := ico[off : off+n]
		maskStride := ((size + 31) / 32) * 4
		if le.Uint32(d[0:]) != 40 || int(int32(le.Uint32(d[4:]))) != size || int(int32(le.Uint32(d[8:]))) != 2*size ||
			n != 40+size*size*4+maskStride*size {
			t.Errorf("entry %d: bad DIB header or size %d", i, n)
		}
		// Bottom-left pixel is a transparent corner: alpha 0 and mask bit set.
		if d[40+3] != 0 || d[40+size*size*4]&0x80 == 0 {
			t.Errorf("entry %d: corner isn't transparent", i)
		}
	}
}

// Signed in and a valid certificate get green dots; trouble doesn't.
func TestDots(t *testing.T) {
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.Local)
	later := now.Add(time.Hour)
	cases := []struct {
		name             string
		st               *agent.Status
		running          bool
		headline, detail Dot
	}{
		{"ok", &agent.Status{State: agent.StateOK, CertExpires: later, NextAttempt: later}, true, DotGood, DotGood},
		{"retrying, still valid", &agent.Status{State: agent.StateRetrying, CertExpires: later}, true, DotGood, DotBusy},
		{"retrying, expired", &agent.Status{State: agent.StateRetrying}, true, DotBad, DotNone},
		{"sign-in required", &agent.Status{State: agent.StateSignInRequired}, true, DotBad, DotNone},
		{"no agent", nil, false, DotOff, DotNone},
		{"starting", nil, true, DotBusy, DotNone},
		{"signed out", &agent.Status{State: agent.StateSignedOut}, true, DotOff, DotNone},
	}
	for _, c := range cases {
		v := Describe(c.st, c.running, now)
		if v.HeadlineDot != c.headline || v.DetailDot != c.detail {
			t.Errorf("%s: dots %v, %v; want %v, %v", c.name, v.HeadlineDot, v.DetailDot, c.headline, c.detail)
		}
	}
}

func TestDotImages(t *testing.T) {
	img := RenderDot(DotGood, 16)
	if c := img.NRGBAAt(8, 8); c != kindColours[KindOK] {
		t.Errorf("centre %v, want green", c)
	}
	if c := img.NRGBAAt(0, 0); c.A != 0 {
		t.Errorf("corner not transparent: %v", c)
	}
	if c := RenderDot(DotNone, 16).NRGBAAt(8, 8); c.A != 0 {
		t.Errorf("DotNone drew %v", c)
	}
	if _, err := png.Decode(bytes.NewReader(DotPNG(DotBad, 16))); err != nil {
		t.Error(err)
	}
	ico := DotICO(DotGood)
	if binary.LittleEndian.Uint16(ico[4:]) != uint16(len(icoSizes)) {
		t.Errorf("ico holds %d images", binary.LittleEndian.Uint16(ico[4:]))
	}
}

// While the tray's sign-in waits in the browser, the headline says so,
// in bold.
func TestSigningIn(t *testing.T) {
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.Local)
	until := now.Add(5 * time.Minute)
	for _, st := range []*agent.Status{
		{State: agent.StateSignInRequired},
		{State: agent.StateSignedOut},
		{State: agent.StateOK, Identity: "dc@example.com", CertExpires: now.Add(time.Hour), NextAttempt: now},
		nil,
	} {
		v := Describe(st, true, now).SigningIn(until)
		if v.Kind != KindAttention || v.HeadlineDot != DotBad {
			t.Errorf("%v: kind %v, dot %v; want attention, bad", st, v.Kind, v.HeadlineDot)
		}
		if v.Headline != "Finish signing in in your browser" || v.Detail != "Waiting for you there until 9:05 am" || !v.HeadlineBold {
			t.Errorf("%v: %q / %q, bold %v", st, v.Headline, v.Detail, v.HeadlineBold)
		}
		if Describe(st, true, now).HeadlineBold {
			t.Errorf("%v: bold before signing in", st)
		}
		if !strings.HasPrefix(v.Tooltip, "Finish signing in in your browser") ||
			strings.Contains(v.Tooltip, "Choose Sign in") || tipLen(v) > maxTooltip {
			t.Errorf("%v: tooltip %q", st, v.Tooltip)
		}
	}
	// Privileged access stays on show, in the tooltip too.
	st := &agent.Status{State: agent.StateOK, CertExpires: now.Add(time.Hour), PrivilegedUntil: now.Add(time.Hour)}
	v := Describe(st, true, now).SigningIn(until)
	if v.Privileged == "" || !strings.Contains(v.Tooltip, "\nPrivileged until ") ||
		!strings.Contains(v.Tooltip, "Finish signing in in your browser") {
		t.Errorf("privileged: %q", v.Tooltip)
	}
}

// Signed out: offer Sign in, but don't sign in by itself; no Sign out.
func TestDescribeSignedOut(t *testing.T) {
	v := Describe(&agent.Status{State: agent.StateSignedOut}, true, time.Now())
	if v.Headline != "Signed out" || !v.SignInNeeded || !v.SignedOut || v.SignedIn {
		t.Errorf("%+v", v)
	}
	ok := Describe(&agent.Status{State: agent.StateOK, CertExpires: time.Now().Add(time.Hour)}, true, time.Now())
	if !ok.SignedIn || ok.SignedOut {
		t.Errorf("ok: %+v", ok)
	}
}

func TestDescribePrivileged(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.Local)
	st := &agent.Status{State: agent.StateOK, Identity: "alice@example.com",
		CertExpires: now.Add(10 * time.Minute), NextAttempt: now.Add(10 * time.Minute), PrivilegedUntil: now.Add(10 * time.Minute)}
	v := Describe(st, true, now)
	if v.Privileged != "Privileged access on until 10:10 am (0:10 remaining)" || v.Tooltip != "Valid until 10:10 am\nPrivileged until 10:10 am" {
		t.Errorf("on: %q, tooltip %q", v.Privileged, v.Tooltip)
	}
	if v := Describe(st, true, now.Add(10*time.Minute)); v.Privileged != "" {
		t.Errorf("time up: %q", v.Privileged)
	}
	if v := Describe(st, false, now); v.Privileged != "" {
		t.Errorf("agent not running: %q", v.Privileged)
	}
	st.PrivilegedUntil = time.Time{}
	if v := Describe(st, true, now); v.Privileged != "" {
		t.Errorf("off: %q", v.Privileged)
	}
}

func TestClock(t *testing.T) {
	for in, want := range map[time.Time]string{
		time.Date(2026, 12, 13, 0, 5, 0, 0, time.Local):   "12:05 am",
		time.Date(2026, 12, 13, 9, 45, 0, 0, time.Local):  "9:45 am",
		time.Date(2026, 12, 13, 12, 0, 0, 0, time.Local):  "12:00 pm",
		time.Date(2026, 12, 13, 23, 40, 0, 0, time.Local): "11:40 pm",
	} {
		if got := Clock(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestRemaining(t *testing.T) {
	for d, want := range map[time.Duration]string{
		83 * time.Minute:             "1:23",
		4 * time.Hour:                "4:00",
		10 * time.Second:             "0:01",
		82*time.Minute + time.Second: "1:23",
		0:                            "0:00",
		-time.Minute:                 "0:00",
	} {
		if got := Remaining(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}

// Locked, the view says so first and still says who is signed in.
func TestLockedView(t *testing.T) {
	now := time.Now()
	st := &agent.Status{State: agent.StateOK, Identity: "alice@example.com", CertExpires: now.Add(time.Hour)}
	v := Describe(st, true, now).Locked()
	if v.Kind != KindLocked || !strings.HasPrefix(v.Headline, "Locked") || v.Detail != "Signed in as alice@example.com" || !v.SignedIn {
		t.Errorf("%+v", v)
	}
	if !strings.Contains(v.Tooltip, "Locked") {
		t.Errorf("tooltip %q", v.Tooltip)
	}
}
