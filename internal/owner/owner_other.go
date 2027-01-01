//go:build !unix

// Package owner checks who can change a file or folder.
package owner

import (
	"errors"
	"io/fs"
)

// Check always fails: nothing that relies on it runs on other systems, so
// there nothing is trusted because of it.
func Check(fs.FileInfo, ...int) error {
	return errors.New("can't be checked on this system")
}
