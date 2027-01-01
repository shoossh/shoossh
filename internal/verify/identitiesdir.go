package verify

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shoossh/shoossh/internal/owner"
)

// maxDropIn caps how much of a drop-in file is read.
const maxDropIn = 64 << 10

// loadIdentitiesDir adds the allow lines of the *.conf files in
// IdentitiesDir, which must, like the files, belong to uid (root, but
// for tests). A missing directory is fine; anything wrong with it or with
// a file is a warning, and only skips what's wrong.
func (c *Config) loadIdentitiesDir(uid int) {
	dir := c.IdentitiesDir
	if dir == "" || dir == "none" {
		return
	}
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return
	case err != nil:
		c.warn("%v; its grants are ignored", err)
		return
	case fi.Mode()&fs.ModeSymlink != 0:
		c.warn("%s is a symlink; its grants are ignored", dir)
		return
	case !fi.IsDir():
		c.warn("%s is not a directory; ignored", dir)
		return
	}
	if err := owner.Check(fi, uid); err != nil {
		c.warn("%s %v; its grants are ignored", dir, err)
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		c.warn("%v; its grants are ignored", err)
		return
	}
	var names []string
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".conf") && !strings.HasPrefix(n, ".") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		path := filepath.Join(dir, n)
		rules, err := c.readDropIn(path, uid)
		if err != nil {
			c.warn("%v; the file is ignored", err)
			continue
		}
		c.Allow = append(c.Allow, rules...)
	}
}

// readDropIn reads one drop-in file: allow lines only, all valid.
func (c *Config) readDropIn(path string, uid int) ([]Rule, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := owner.Check(fi, uid); err != nil {
		return nil, fmt.Errorf("%s %v", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return c.parseDropIn(io.LimitReader(f, maxDropIn), path)
}

// parseDropIn parses a drop-in file's allow lines; any invalid line, or
// any other directive, makes it fail whole.
func (c *Config) parseDropIn(r io.Reader, path string) ([]Rule, error) {
	var rules []Rule
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] != "allow" {
			return nil, fmt.Errorf("%s:%d: only allow lines may go here, not %q", path, n, fields[0])
		}
		r, err := parseAllow(fields, n)
		if err != nil {
			return nil, fmt.Errorf("%s:%v", path, strings.TrimPrefix(err.Error(), "line "))
		}
		if err := c.checkTenant(r); err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, n, err)
		}
		r.File = path
		rules = append(rules, r)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return rules, nil
}

func (c *Config) warn(format string, a ...any) {
	c.Warnings = append(c.Warnings, fmt.Sprintf(format, a...))
}
