//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/paths"
)

// CheckDataDir verifies that a custom DataNode storage directory on Windows is absolute,
// contains no ".." segments, exists as a directory, has no symlink/junction/reparse point
// on itself or any ancestor, is owned by SYSTEM, Administrators, or the current user, and
// its DACL does not grant write/create/delete/ACL rights to untrusted SIDs.
func CheckDataDir(path string, _ int) error {
	return CheckDataDirWithSID(path, nil)
}

// CheckDataDirWithSID is CheckDataDir with an optional extra trusted SID (such as the
// installation's NT SERVICE\conflux SID when anchord runs as its dropped account).
func CheckDataDirWithSID(path string, extraSID *windows.SID) error {
	if path == "" || strings.ContainsRune(path, 0) {
		return errors.New("data dir must be a non-empty path without NUL bytes")
	}

	if !filepath.IsAbs(path) {
		return fmt.Errorf("data dir %q must be an absolute path", path)
	}

	for seg := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return fmt.Errorf("data dir %q must not contain '..' path segments", path)
		}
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

	// Reject reparse points / junctions on every ancestor up to the volume root.
	// paths.SecurityInfo opens the leaf without following reparse points and rejects it.
	for cur := filepath.Dir(clean); cur != clean; {
		if err := checkNoReparsePoint(cur); err != nil {
			return err
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}

		cur = parent
	}

	sd, err := paths.SecurityInfo(clean, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("data dir %q security info: %w", clean, err)
	}

	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("data dir %q: cannot read owner SID", clean)
	}

	isTrusted := func(sid *windows.SID) bool {
		return paths.IsAdmin(sid) || paths.IsCurrentUser(sid) || (extraSID != nil && sid.Equals(extraSID))
	}

	if !isTrusted(owner) {
		return fmt.Errorf("data dir %q owner %s is not SYSTEM, Administrators, the current user, or the service SID", clean, owner)
	}

	if err := paths.CheckTrustedDACL(clean, sd, isTrusted); err != nil {
		return fmt.Errorf("data dir %w", err)
	}

	return nil
}

func checkNoReparsePoint(p string) error {
	p16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return fmt.Errorf("data dir %q: %w", p, err)
	}

	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return fmt.Errorf("data dir %q: %w", p, err)
	}

	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("data dir %q must not be or traverse a reparse point or junction", p)
	}

	return nil
}
