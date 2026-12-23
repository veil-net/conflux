//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/paths"
)

// CheckDataDir verifies that a custom DataNode storage directory on Windows is absolute,
// contains no ".." segments, exists as a directory, has no symlink/junction/reparse point
// on itself or any ancestor, is owned by SYSTEM, Administrators, or the current user, and
// its DACL does not grant write/create/delete/ACL rights to untrusted SIDs.
func CheckDataDir(path string, _ int) error {
	if path == "" || strings.ContainsRune(path, 0) {
		return errors.New("data dir must be a non-empty path without NUL bytes")
	}

	if !filepath.IsAbs(path) {
		return fmt.Errorf("data dir %q must be an absolute path", path)
	}

	for seg := range strings.SplitSeq(path, `\`) {
		if seg == ".." {
			return fmt.Errorf("data dir %q must not contain '..' path segments", path)
		}
	}

	for seg := range strings.SplitSeq(path, `/`) {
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

	// Reject reparse points / junctions on the leaf and every ancestor up to the volume root.
	for cur := clean; ; {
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

	var (
		currentSID *windows.SID
		tok        windows.Token
	)
	if terr := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); terr == nil {
		defer tok.Close()
		if tu, uerr := tok.GetTokenUser(); uerr == nil {
			currentSID = tu.User.Sid
		}
	}

	isTrusted := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(paths.SystemSID()) || paths.IsAdmin(sid) || (currentSID != nil && sid.Equals(currentSID)))
	}

	if !isTrusted(owner) {
		return fmt.Errorf("data dir %q owner %s is not SYSTEM, Administrators, or the current user", clean, owner)
	}

	if err := checkTrustedDACL(clean, sd, isTrusted); err != nil {
		return err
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

// fileDeleteChild is Win32 FILE_DELETE_CHILD (not exported by x/sys/windows v0.51.0).
const fileDeleteChild = 0x0040

const untrustedWriteMask = windows.GENERIC_ALL | windows.GENERIC_WRITE |
	windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
	windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
	fileDeleteChild | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER

func checkTrustedDACL(dir string, sd *windows.SECURITY_DESCRIPTOR, isTrusted func(*windows.SID) bool) error {
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("data dir %q: missing or unreadable DACL", dir)
	}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("data dir %q: read ACE %d: %w", dir, i, err)
		}

		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if uint32(ace.Mask)&untrustedWriteMask == 0 {
				continue
			}

			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !isTrusted(sid) {
				return fmt.Errorf("data dir %q DACL grants write/delete access to untrusted SID %s", dir, sid)
			}
		case 0x05, 0x09, 0x0B: // ACCESS_ALLOWED_OBJECT, ACCESS_ALLOWED_CALLBACK, ACCESS_ALLOWED_CALLBACK_OBJECT
			return fmt.Errorf("data dir %q DACL contains unsupported allow ACE type 0x%02x", dir, ace.Header.AceType)
		}
	}

	return nil
}
