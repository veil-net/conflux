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
// exists as a directory, is not a symlink or reparse point, and is owned by SYSTEM,
// Administrators, or the current process user.
func CheckDataDir(path string, _ int) error {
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

	p16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return fmt.Errorf("data dir %q: %w", clean, err)
	}

	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return fmt.Errorf("data dir %q: %w", clean, err)
	}

	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("data dir %q must not be a reparse point or junction", clean)
	}

	sd, err := paths.SecurityInfo(clean, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("data dir %q owner: %w", clean, err)
	}

	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("data dir %q: cannot read owner SID", clean)
	}

	if !owner.Equals(paths.SystemSID()) && !paths.IsAdmin(owner) {
		if tok, terr := windows.OpenCurrentProcessToken(); terr == nil {
			defer tok.Close()
			if tu, uerr := tok.GetTokenUser(); uerr == nil && owner.Equals(tu.User.Sid) {
				return nil
			}
		}

		return fmt.Errorf("data dir %q owner %s is not SYSTEM, Administrators, or the current user", clean, owner)
	}

	return nil
}
