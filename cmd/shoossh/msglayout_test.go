package main

import (
	"strconv"
	"strings"
	"testing"
)

func TestLayoutMessage(t *testing.T) {
	// Every character 1 wide, bold 2, so placement is easy to check.
	measure := func(s string, bold bool) int32 {
		if bold {
			return int32(2 * len(s))
		}
		return int32(len(s))
	}
	var m message
	m.add("Log in as ")
	m.name("root")
	m.add(" on ")
	m.name("web1")
	m.add(".\n\nAllow it?")
	got, h := layoutMessage(m, 40, 10, measure)
	var b strings.Builder
	for _, p := range got {
		w := ""
		if p.bold {
			w = "*"
		}
		b.WriteString(strings.Join([]string{w + p.text + w, strconv.Itoa(int(p.x)), strconv.Itoa(int(p.y))}, ","))
		b.WriteString(" ")
	}
	// "Log in as " is 10 wide and bold root 8, so on is at 19 and web1 at
	// 22; the full stop sticks to web1; a blank line, then Allow.
	want := "Log,0,0 in,4,0 as,7,0 *root*,10,0 on,19,0 *web1*,22,0 .,30,0 Allow,0,20 it?,6,20 "
	if b.String() != want {
		t.Errorf("layout:\n got %s\nwant %s", b.String(), want)
	}
	if h != 30 {
		t.Errorf("height = %d, want 30", h)
	}

	// Words of one font on a line join, with the spaces between them.
	b.Reset()
	for _, p := range joinWords(got, measure) {
		b.WriteString("[" + p.text + "]" + strconv.Itoa(int(p.x)))
	}
	if want := "[Log in as]0[root]10[on]19[web1]22[.]30[Allow it?]0"; b.String() != want {
		t.Errorf("joined: %s, want %s", b.String(), want)
	}

	// Narrow: words wrap at spaces, never inside "web1." .
	got, _ = layoutMessage(m, 12, 10, measure)
	for i, p := range got {
		if p.text == "." && (got[i-1].text != "web1" || got[i-1].y != p.y) {
			t.Errorf("the full stop left its word: %+v", got)
		}
		if p.x > 0 && p.x+measure(p.text, p.bold) > 12 && p.text != "." {
			t.Errorf("%q overflows at x=%d", p.text, p.x)
		}
	}
	if got, h := layoutMessage(nil, 10, 10, measure); got != nil || h != 0 {
		t.Errorf("empty: %v %d", got, h)
	}
}
