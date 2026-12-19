//go:build !unix

package verify

import (
	"errors"
	"io/fs"
)

// safeOwner: the verifier runs only on Unix, so drop-ins are never trusted
// elsewhere.
func safeOwner(fs.FileInfo, int) error {
	return errors.New("can't be checked on this system")
}
