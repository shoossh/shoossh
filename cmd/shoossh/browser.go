package main

import (
	"fmt"
	"net/url"
)

// checkWebURL rejects anything but an absolute http or https URL, so a
// URL can't make the shell open a file or run a program.
func checkWebURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("not a web address: %q", raw)
	}
	return nil
}
