//go:build unix

package verify

import (
	"fmt"
	"io/fs"
	"syscall"
)

// safeOwner checks that fi, from Lstat, belongs to uid and that group and
// others can't write to it, as sshd's StrictModes does.
func safeOwner(fi fs.FileInfo, uid int) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("has no owner information")
	}
	if int(st.Uid) != uid {
		return fmt.Errorf("is owned by uid %d, not %d", st.Uid, uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("is writable by group or others")
	}
	return nil
}
