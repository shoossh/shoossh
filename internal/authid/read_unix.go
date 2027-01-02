//go:build unix

package authid

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// maxAuthorizedIdentities caps how much of the file is read.
const maxAuthorizedIdentities = 64 << 10

// ReadAuthorizedIdentities reads the authorized_identities file at rel
// inside home, for the user with uid. A missing file is no rules and no
// error. Like sshd's StrictModes, the home directory, each directory below
// it and the file must be owned by uid or root and not writable by group or
// others; nothing below the home directory may be a symlink. Each step is
// opened relative to the last with O_NOFOLLOW and checked on the open file,
// so nothing can be swapped in between the check and the read, even when
// root reads the file.
//
// Lines that aren't <tenant-id>:<object-id> are skipped and reported in
// warnings, by line number only: the file's contents are never logged.
func ReadAuthorizedIdentities(home string, uid int, rel string) (rules []Rule, warnings []string, err error) {
	if !path.IsAbs(home) {
		return nil, nil, fmt.Errorf("home directory %q is not an absolute path", home)
	}
	parts := strings.Split(path.Clean(rel), "/")
	if path.IsAbs(rel) || len(parts) == 0 || parts[0] == ".." || parts[0] == "." {
		return nil, nil, fmt.Errorf("authorized_identities path %q must be inside the home directory", rel)
	}
	full := path.Join(home, rel)

	// The home directory itself may be reached through symlinks, as
	// /home often is; what it resolves to must still be safe.
	dir, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return missing(err, home)
	}
	if err := checkOwner(dir, uid, home, true); err != nil {
		unix.Close(dir)
		return nil, nil, err
	}
	for i, name := range parts {
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if last {
			flags |= unix.O_NONBLOCK // a FIFO mustn't hang the login
		} else {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(dir, name, flags, 0)
		unix.Close(dir)
		at := path.Join(append([]string{home}, parts[:i+1]...)...)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return nil, nil, fmt.Errorf("%s is a symlink or not a directory; ignoring %s", at, full)
			}
			return missing(err, at)
		}
		if err := checkOwner(next, uid, at, !last); err != nil {
			unix.Close(next)
			return nil, nil, err
		}
		dir = next
	}
	f := os.NewFile(uintptr(dir), full)
	defer f.Close()
	return parseAuthorizedIdentities(io.LimitReader(f, maxAuthorizedIdentities), full)
}

// missing turns "doesn't exist" into no rules; other errors are returned.
func missing(err error, at string) ([]Rule, []string, error) {
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	return nil, nil, fmt.Errorf("open %s: %w", at, err)
}

// checkOwner checks an open file's owner, permissions and type.
func checkOwner(fd, uid int, at string, wantDir bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat %s: %w", at, err)
	}
	switch {
	case wantDir && st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%s is not a directory", at)
	case !wantDir && st.Mode&unix.S_IFMT != unix.S_IFREG:
		return fmt.Errorf("%s is not a regular file", at)
	case int(st.Uid) != uid && st.Uid != 0:
		return fmt.Errorf("%s is owned by uid %d, not the user or root; ignoring it", at, st.Uid)
	case st.Mode&0o022 != 0:
		return fmt.Errorf("%s is writable by group or others (mode %04o); ignoring it", at, st.Mode&0o7777)
	}
	return nil
}

func parseAuthorizedIdentities(r io.Reader, file string) (rules []Rule, warnings []string, err error) {
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		var opts Options
		if IsOptions(f[0]) {
			o, oerr := ParseOptions(f[0])
			if oerr != nil {
				// Not the error itself: it quotes the option, and warnings
				// mustn't show the file's contents.
				warnings = append(warnings, fmt.Sprintf("%s:%d has an option shoossh doesn't know, or a malformed one, such as a typo in privilege=\"required\"; skipped", file, n))
				continue
			}
			opts = o
			if f = f[1:]; len(f) == 0 {
				warnings = append(warnings, fmt.Sprintf("%s:%d has options but no identity; skipped", file, n))
				continue
			}
		}
		if group, isGroup, err := ParseGroup(f[0]); isGroup {
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s:%d needs a group's name after the %%; skipped", file, n))
				continue
			}
			rules = append(rules, Rule{Options: opts, Group: group, Source: fmt.Sprintf("%s:%d", file, n)})
			continue
		}
		id, err := Parse(f[0])
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s:%d is not <tenant-id>:<object-id> <upn>; skipped", file, n))
			continue
		}
		if len(f) < 2 || !ValidUPN(f[1]) {
			warnings = append(warnings, fmt.Sprintf("%s:%d needs the user's UPN after the identity; skipped", file, n))
			continue
		}
		rules = append(rules, Rule{Options: opts, Identity: id, UPN: f[1], Source: fmt.Sprintf("%s:%d", file, n)})
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", file, err)
	}
	return rules, warnings, nil
}
