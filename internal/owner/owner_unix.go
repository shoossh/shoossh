//go:build unix

// Package owner checks who can change a file or folder, as sshd's
// StrictModes does.
package owner

import (
	"fmt"
	"io/fs"
	"syscall"
)

// Check checks that fi belongs to one of uids, and that group and others
// can't write to it.
func Check(fi fs.FileInfo, uids ...int) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("has no owner information")
	}
	known := false
	want := ""
	for i, uid := range uids {
		known = known || int(st.Uid) == uid
		if i > 0 {
			want += " or "
		}
		want += fmt.Sprint(uid)
	}
	if !known {
		return fmt.Errorf("is owned by uid %d, not %s", st.Uid, want)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("is writable by group or others")
	}
	return nil
}
