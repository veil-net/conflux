//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// CheckDataDir verifies that a custom DataNode storage directory is safe to hand to anchord:
// absolute, containing no ".." segments, existing as a non-symlink directory, with no symlinked
// ancestors (allowing macOS's OS symlinks /var -> /private/var and /tmp -> /private/tmp), and
// with both leaf and every ancestor owned by root or allowedUID and free of untrusted write
// permissions (sticky world-writable system dirs such as /tmp are permitted as ancestors).
func CheckDataDir(path string, allowedUID int) error {
	if path == "" || strings.ContainsRune(path, 0) {
		return errors.New("data dir must be a non-empty path without NUL bytes")
	}

	if !filepath.IsAbs(path) {
		return fmt.Errorf("data dir %q must be an absolute path", path)
	}

	if hasDotDotSegment(path) {
		return fmt.Errorf("data dir %q must not contain '..' path segments", path)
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

	if resolved != clean && !isDarwinSystemAlias(clean, resolved) {
		return fmt.Errorf("data dir %q traverses a symlink (resolves to %q)", clean, resolved)
	}

	allowedGID := lookupPrimaryGID(allowedUID)

	// Check leaf (strict: sticky bit does NOT excuse a world-writable data dir leaf).
	if err := checkDirOwnerMode(resolved, fi, allowedUID, allowedGID, false); err != nil {
		return err
	}

	// Check every ancestor up to "/".
	for cur := filepath.Dir(resolved); ; {
		afi, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("data dir ancestor %q: %w", cur, err)
		}

		if afi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("data dir ancestor %q must not be a symlink", cur)
		}

		if err := checkDirOwnerMode(cur, afi, allowedUID, allowedGID, true); err != nil {
			return fmt.Errorf("data dir ancestor: %w", err)
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}

		cur = parent
	}

	return nil
}

func hasDotDotSegment(path string) bool {
	for seg := range strings.SplitSeq(path, string(filepath.Separator)) {
		if seg == ".." {
			return true
		}
	}

	return false
}

// isDarwinSystemAlias reports whether clean is a standard macOS /var/... or /tmp/... path
// whose only symlink resolution is the OS /private prefix.
func isDarwinSystemAlias(clean, resolved string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}

	if clean == "/var" || clean == "/tmp" || strings.HasPrefix(clean, "/var/") || strings.HasPrefix(clean, "/tmp/") {
		return resolved == "/private"+clean
	}

	return false
}

func checkDirOwnerMode(dir string, fi os.FileInfo, allowedUID, allowedGID int, allowStickyWorld bool) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("data dir %q: cannot read ownership metadata", dir)
	}

	uid := int(st.Uid)
	if uid != 0 && uid != allowedUID {
		return fmt.Errorf("data dir %q is owned by uid %d, want 0 or %d", dir, uid, allowedUID)
	}

	mode := fi.Mode()
	perm := mode.Perm()
	sticky := allowStickyWorld && mode&os.ModeSticky != 0

	if perm&0o002 != 0 && !sticky {
		return fmt.Errorf("data dir %q must not be world-writable (mode %04o)", dir, perm)
	}

	if perm&0o020 != 0 && !sticky {
		gid := int(st.Gid)
		if gid != 0 && (allowedGID < 0 || gid != allowedGID) {
			return fmt.Errorf("data dir %q must not be group-writable by gid %d (mode %04o)", dir, gid, perm)
		}
	}

	return nil
}

func lookupPrimaryGID(uid int) int {
	if uid == os.Geteuid() {
		return os.Getegid()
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
