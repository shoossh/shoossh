package main

import "testing"

func TestClientAddress(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.2.150 2222 192.168.2.20 51515": "192.168.2.20:51515",
		"::1 22 2001:db8::7 40000":              "[2001:db8::7]:40000",
		"127.0.0.1 2225 127.0.0.1 40636":        "127.0.0.1:40636",
		"10.0.0.1 22 not-an-ip 1":               `"10.0.0.1 22 not-an-ip 1"`,
		"10.0.0.1 22 10.0.0.2 99999":            `"10.0.0.1 22 10.0.0.2 99999"`,
		"x\ny":                                  `"x\ny"`,
	} {
		if got := clientAddress(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}
