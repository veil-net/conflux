//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// CheckDataDir verifies that a custom DataNode storage directory is safe to hand to anchord:
// absolute, existing, not a symlink (and containing no symlinked ancestors), owned by root or
// allowedUID, not world-writable, and not group-writable by an unrelated group.
func CheckDataDir(path string, allowedUID int) error {
	if path == "" || strings.ContainsRune(path, 0) {
		return errors.New("data dir must be a non-empty path without NUL bytes")
	}

	if !filepath.IsAbs(path) {
		return fmt.Errorf("data dir %q must be an absolute path", path)
	}

	clean := filepath.Clean(path)

	fi, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("data dir %q: %w", clean, err)
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("data dir %q must not be a symlink", clean)
	}

	if !fi.IsDir() {
		return fmt.Errorf("data dir %q is not a directory", clean)
	}

	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return fmt.Errorf("resolve data dir %q: %w", clean, err)
	}

	if resolved != clean {
		return fmt.Errorf("data dir %q traverses a symlink (resolves to %q)", clean, resolved)
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("data dir %q: cannot read ownership metadata", clean)
	}

	uid := int(st.Uid)
	if uid != 0 && uid != allowedUID {
		return fmt.Errorf("data dir %q is owned by uid %d, want 0 or %d", clean, uid, allowedUID)
	}

	mode := fi.Mode().Perm()
	if mode&0o002 != 0 {
		return fmt.Errorf("data dir %q must not be world-writable (mode %04o)", clean, mode)
	}

	if mode&0o020 != 0 {
		gid := int(st.Gid)
		allowedGID := lookupPrimaryGID(allowedUID)
		if gid != 0 && (allowedGID < 0 || gid != allowedGID) {
			return fmt.Errorf("data dir %q must not be group-writable by gid %d (mode %04o)", clean, gid, mode)
		}
	}

	return nil
}

func lookupPrimaryGID(uid int) int {
	if uid == os.Getuid() {
		return os.Getgid()
	}

	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return -1
	}

	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return -1
	}

	return gid
}
