//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/paths"
)

// fileDeleteChild is Win32 FILE_DELETE_CHILD (not exported by x/sys/windows v0.51.0).
const fileDeleteChild = 0x0040

// ancestorUntrustedMask matches the write/delete/ACL rights that would let an untrusted
// SID rename, delete, or re-ACL an ancestor directory. Create-only FILE_APPEND_DATA and
// read/traverse rights stay allowed so standard OS ancestors (e.g. C:\, C:\ProgramData)
// remain valid.
const ancestorUntrustedMask = windows.GENERIC_ALL | windows.GENERIC_WRITE |
	fileDeleteChild | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER

// trustedInstallerSID returns NT SERVICE\TrustedInstaller, which owns standard OS
// ancestors such as C:\, C:\ProgramData, C:\Program Files, and C:\Users.
var trustedInstallerSID = sync.OnceValue(func() *windows.SID {
	sid, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
	if err != nil {
		return nil
	}

	return sid
})

// CheckDataDir verifies that a custom DataNode storage directory on Windows is absolute,
// contains no ".." segments, exists as a directory, has no symlink/junction/reparse point
// on itself or any ancestor, is owned by SYSTEM, Administrators, or the current user (with
// ancestors also allowing NT SERVICE\TrustedInstaller), its leaf DACL does not grant
// write/create/delete/ACL rights to untrusted SIDs, and its ancestors do not grant
// delete/ACL/generic-write rights to untrusted SIDs.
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

	isTrusted := func(sid *windows.SID) bool {
		return paths.IsAdmin(sid) || paths.IsCurrentUser(sid) || (extraSID != nil && sid.Equals(extraSID))
	}

	tiSID := trustedInstallerSID()
	isTrustedAncestor := func(sid *windows.SID) bool {
		return isTrusted(sid) || (tiSID != nil && sid.Equals(tiSID))
	}

	// Reject reparse points / junctions, untrusted owners, and untrusted delete/ACL/
	// generic-write DACL grants on every ancestor up to the volume root.
	for cur := filepath.Dir(clean); cur != clean; {
		if err := checkNoReparsePoint(cur); err != nil {
			return err
		}

		asd, err := paths.SecurityInfo(cur, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return fmt.Errorf("data dir ancestor %q security info: %w", cur, err)
		}

		aowner, _, err := asd.Owner()
		if err != nil || aowner == nil {
			return fmt.Errorf("data dir ancestor %q: cannot read owner SID", cur)
		}

		if !isTrustedAncestor(aowner) {
			return fmt.Errorf("data dir ancestor %q owner %s is not SYSTEM, Administrators, TrustedInstaller, the current user, or the service SID", cur, aowner)
		}

		if err := checkAncestorDACL(cur, asd, isTrustedAncestor); err != nil {
			return fmt.Errorf("data dir ancestor %w", err)
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}

		cur = parent
	}

	// paths.SecurityInfo opens the leaf without following reparse points and rejects it.
	sd, err := paths.SecurityInfo(clean, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("data dir %q security info: %w", clean, err)
	}

	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("data dir %q: cannot read owner SID", clean)
	}

	if !isTrusted(owner) {
		return fmt.Errorf("data dir %q owner %s is not SYSTEM, Administrators, the current user, or the service SID", clean, owner)
	}

	if err := paths.CheckTrustedDACL(clean, sd, isTrusted); err != nil {
		return fmt.Errorf("data dir %w", err)
	}

	return nil
}

// checkAncestorDACL mirrors paths.CheckTrustedDACL for ancestor directories: it requires
// a non-empty DACL, skips inherit-only ACEs (which do not apply to the ancestor itself),
// rejects unsupported allow ACE types, and refuses DELETE/FILE_DELETE_CHILD/WRITE_DAC/
// WRITE_OWNER/GENERIC_ALL/GENERIC_WRITE grants to untrusted SIDs while permitting
// create-only FILE_APPEND_DATA and read/traverse rights.
func checkAncestorDACL(path string, sd *windows.SECURITY_DESCRIPTOR, isTrusted func(*windows.SID) bool) error {
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return fmt.Errorf("%q: missing, empty, or unreadable DACL", path)
	}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%q: read ACE %d: %w", path, i, err)
		}

		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				continue
			}

			if uint32(ace.Mask)&ancestorUntrustedMask == 0 {
				continue
			}

			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !isTrusted(sid) {
				return fmt.Errorf("%q DACL grants write/delete/ACL access to untrusted SID %s", path, sid)
			}
		case 0x05, 0x09, 0x0B: // ACCESS_ALLOWED_OBJECT, ACCESS_ALLOWED_CALLBACK, ACCESS_ALLOWED_CALLBACK_OBJECT
			return fmt.Errorf("%q DACL contains unsupported allow ACE type 0x%02x", path, ace.Header.AceType)
		}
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
