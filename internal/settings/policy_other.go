//go:build !windows

package settings

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/shoossh/shoossh/internal/owner"
)

// PolicyFile holds the organisation's locked values outside Windows, in
// the same form as the user's settings file. There's no installer layer.
var PolicyFile = "/etc/shoossh/client.json"

// PolicyOwner is the uid PolicyFile and its folder must belong to: root,
// but for tests.
var PolicyOwner = 0

func policySettings() (Settings, error)  { return readFile(PolicyFile) }
func installSettings() (Settings, error) { return Settings{}, nil }

// checkFiles checks that nobody else can change the settings, and returns
// an error if they could. The policy file and its folder must be root's, as
// the file applies to every user; the user's file, theirs or root's, as ssh
// requires of ~/.ssh/config. Neither file need exist.
func checkFiles(userFile string) error {
	for _, p := range []string{filepath.Dir(PolicyFile), PolicyFile} {
		if err := checkFile(p, os.Lstat, PolicyOwner); err != nil {
			return fmt.Errorf("%w. Only root may be able to change %s: ask this computer's administrator to check it", err, PolicyFile)
		}
	}
	if err := checkFile(userFile, os.Stat, os.Geteuid(), 0); err != nil {
		return fmt.Errorf("%w. Only you may be able to change it: check what's in it, then run: chmod 600 %s", err, userFile)
	}
	return nil
}

func checkFile(path string, stat func(string) (fs.FileInfo, error), uids ...int) error {
	fi, err := stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", path)
	}
	if err := owner.Check(fi, uids...); err != nil {
		return fmt.Errorf("%s %w", path, err)
	}
	return nil
}
