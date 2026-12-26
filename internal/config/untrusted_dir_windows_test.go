//go:build windows

package config

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/paths"
)

func TestCheckDataDirWindows(t *testing.T) {
	base := t.TempDir()

	// Valid Administrators-owned protected directory passes.
	good := filepath.Join(base, "good")
	if err := (paths.Dirs{Root: good}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(good): %v", err)
	}

	if err := CheckDataDir(good, 0); err != nil {
		t.Fatalf("CheckDataDir(good): %v", err)
	}

	// Junction as leaf is rejected.
	leafJunction := filepath.Join(base, "leaf-junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", leafJunction, good).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J leaf: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(leafJunction) })

	if err := CheckDataDir(leafJunction, 0); err == nil {
		t.Error("CheckDataDir accepted NTFS junction leaf, want error")
	}

	// Junction as ancestor is rejected.
	sub := filepath.Join(good, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := CheckDataDir(filepath.Join(leafJunction, "sub"), 0); err == nil {
		t.Error("CheckDataDir accepted NTFS junction ancestor, want error")
	}

	// Untrusted SID write ACE is rejected.
	widened := filepath.Join(base, "widened")
	if err := (paths.Dirs{Root: widened}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(widened): %v", err)
	}

	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}

	sd, err := paths.SecurityInfo(widened, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}

	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.FILE_WRITE_DATA,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(users),
		},
	}}, dacl)
	if err != nil {
		t.Fatal(err)
	}

	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := paths.SetSecurityInfo(widened, info, nil, acl); err != nil {
		t.Fatal(err)
	}

	if err := CheckDataDir(widened, 0); err == nil {
		t.Error("CheckDataDir accepted directory granting Users FILE_WRITE_DATA, want error")
	}

	// Mixed-separator ".." segments are rejected before Clean.
	for _, bad := range []string{
		filepath.Join(base, "safe") + `/..\other`,
		filepath.Join(base, "safe") + `\../other`,
	} {
		if err := CheckDataDir(bad, 0); err == nil {
			t.Errorf("CheckDataDir accepted mixed-separator '..' path %q, want error", bad)
		}
	}

	// Missing directory, relative path, and regular file are rejected.
	if err := CheckDataDir(filepath.Join(base, "missing"), 0); err == nil {
		t.Error("CheckDataDir accepted missing dir, want error")
	}
	if err := CheckDataDir(`relative\data`, 0); err == nil {
		t.Error("CheckDataDir accepted relative path, want error")
	}

	regFile := filepath.Join(base, "file.txt")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(regFile, 0); err == nil {
		t.Error("CheckDataDir accepted regular file, want error")
	}

	// Wrong owner (LOCAL SERVICE) is rejected when extraSID is nil, and accepted when
	// extraSID matches the owner.
	wrongOwner := filepath.Join(base, "wrong-owner")
	if err := (paths.Dirs{Root: wrongOwner}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(wrong-owner): %v", err)
	}
	lsSID, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	setOwnerWithRestorePrivilege(t, wrongOwner, lsSID)
	t.Cleanup(func() {
		if admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
			setOwnerWithRestorePrivilege(t, wrongOwner, admins)
		}
	})
	if err := CheckDataDir(wrongOwner, 0); err == nil {
		t.Error("CheckDataDir accepted directory owned by LOCAL SERVICE, want error")
	}
	if err := CheckDataDirWithSID(wrongOwner, lsSID); err != nil {
		t.Errorf("CheckDataDirWithSID(wrongOwner, lsSID) = %v, want nil", err)
	}

	// Empty DACL is rejected.
	emptyACLDir := filepath.Join(base, "dir with spaces")
	if err := (paths.Dirs{Root: emptyACLDir}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(emptyACLDir): %v", err)
	}
	emptyACL := make([]byte, 8)
	emptyACL[0] = 2 // ACL_REVISION
	binary.LittleEndian.PutUint16(emptyACL[2:4], uint16(len(emptyACL)))
	emptySD, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	if err := emptySD.SetDACL((*windows.ACL)(unsafe.Pointer(&emptyACL[0])), true, false); err != nil {
		t.Fatal(err)
	}
	if err := paths.CheckTrustedDACL(emptyACLDir, emptySD, paths.IsAdmin); err == nil {
		t.Error("CheckTrustedDACL accepted empty DACL, want error")
	} else {
		if !strings.Contains(err.Error(), "missing, empty, or unreadable DACL") {
			t.Errorf("CheckTrustedDACL error %q does not contain %q", err, "missing, empty, or unreadable DACL")
		}
		if !strings.Contains(err.Error(), strconv.Quote(emptyACLDir)) {
			t.Errorf("CheckTrustedDACL error %q does not quote path %q", err, emptyACLDir)
		}
	}

	// Unsupported allow ACE types (0x05, 0x09, 0x0B) are rejected.
	for _, aceType := range []byte{0x05, 0x09, 0x0B} {
		buf := make([]byte, 24)
		buf[0] = 2 // ACL_REVISION
		binary.LittleEndian.PutUint16(buf[2:4], uint16(len(buf)))
		binary.LittleEndian.PutUint16(buf[4:6], 1) // AceCount = 1
		buf[8] = aceType
		binary.LittleEndian.PutUint16(buf[10:12], 16) // AceSize = 16
		sd, err := windows.NewSecurityDescriptor()
		if err != nil {
			t.Fatal(err)
		}
		if err := sd.SetDACL((*windows.ACL)(unsafe.Pointer(&buf[0])), true, false); err != nil {
			t.Fatal(err)
		}
		if err := paths.CheckTrustedDACL(emptyACLDir, sd, paths.IsAdmin); err == nil {
			t.Errorf("CheckTrustedDACL accepted unsupported allow ACE type 0x%02x, want error", aceType)
		} else if !strings.Contains(err.Error(), strconv.Quote(emptyACLDir)) {
			t.Errorf("CheckTrustedDACL error %q does not quote path %q", err, emptyACLDir)
		}
	}

	// Quoted path with spaces in CheckDataDir error.
	spacedMissing := filepath.Join(base, "missing with spaces")
	if err := CheckDataDir(spacedMissing, 0); err == nil {
		t.Error("CheckDataDir accepted missing path with spaces, want error")
	} else if !strings.Contains(err.Error(), strconv.Quote(spacedMissing)) {
		t.Errorf("CheckDataDir error %q does not quote path %q", err, spacedMissing)
	}

	// Empty DACL on disk is also rejected by CheckDataDir.
	origEmptySD, err := paths.SecurityInfo(emptyACLDir, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := origEmptySD.DACL(); err != nil {
		t.Fatal(err)
	}
	ctrl, _, err := origEmptySD.Control()
	if err != nil {
		t.Fatal(err)
	}
	restoreInfo := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if ctrl&windows.SE_DACL_PROTECTED != 0 {
		restoreInfo |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		restoreInfo |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	t.Cleanup(func() {
		if origDACL, _, err := origEmptySD.DACL(); err == nil {
			// Restore via SetNamedSecurityInfo rather than paths.SetSecurityInfo:
			// an empty DACL denies FILE_READ_ATTRIBUTES, which openNoReparse requests,
			// whereas the owner retains implicit WRITE_DAC to restore the original DACL.
			if err := windows.SetNamedSecurityInfo(emptyACLDir, windows.SE_FILE_OBJECT, restoreInfo, nil, nil, origDACL, nil); err != nil {
				t.Errorf("restore DACL on %s: %v", emptyACLDir, err)
			}
		}
	})
	if err := paths.SetSecurityInfo(emptyACLDir, info, nil, (*windows.ACL)(unsafe.Pointer(&emptyACL[0]))); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(emptyACLDir, 0); err == nil {
		t.Error("CheckDataDir accepted directory with empty DACL, want error")
	} else if !strings.Contains(err.Error(), strconv.Quote(emptyACLDir)) {
		t.Errorf("CheckDataDir error %q does not quote path %q", err, emptyACLDir)
	}
}

func setOwnerWithRestorePrivilege(t *testing.T, path string, sid *windows.SID) {
	t.Helper()

	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()

	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString("SeRestorePrivilege")
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		t.Fatal(err)
	}

	set := func(attrs uint32) {
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: attrs}
		if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}

	set(windows.SE_PRIVILEGE_ENABLED)
	defer set(0)

	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil); err != nil {
		t.Fatalf("set owner on %s: %v", path, err)
	}
}

func TestCheckDataDirAncestorsWindows(t *testing.T) {
	base := t.TempDir()

	// Clean ancestor chain control: Admin-owned protected child under an Admin-owned
	// protected parent (with a Users (CI)(WD,AD,WEA,WA) ACE modeling C:\ProgramData's
	// real default security descriptor).
	cleanParent := filepath.Join(base, "clean-parent")
	if err := (paths.Dirs{Root: cleanParent}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(cleanParent): %v", err)
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	cleanParentSD, err := paths.SecurityInfo(cleanParent, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	cleanParentDACL, _, err := cleanParentSD.DACL()
	if err != nil {
		t.Fatal(err)
	}
	authUsers, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		t.Fatal(err)
	}
	appendACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.CONTAINER_INHERIT_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(users),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT | windows.INHERIT_ONLY_ACE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(authUsers),
			},
		},
	}, cleanParentDACL)
	if err != nil {
		t.Fatal(err)
	}
	protDACL := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := paths.SetSecurityInfo(cleanParent, protDACL, nil, appendACL); err != nil {
		t.Fatal(err)
	}
	cleanChild := filepath.Join(cleanParent, "child")
	if err := (paths.Dirs{Root: cleanChild}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(cleanChild): %v", err)
	}
	if err := CheckDataDir(cleanChild, 0); err != nil {
		t.Errorf("CheckDataDir(cleanChild) with (CI)(WD,AD,WEA,WA) parent = %v, want nil", err)
	}

	// Read-only check against a default Windows runner's real %ProgramData% directory
	// (e.g. C:\ProgramData), checking both owner and DACL as CheckDataDirWithSID does.
	if pd := os.Getenv("ProgramData"); pd != "" {
		pdSD, err := paths.SecurityInfo(pd, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("SecurityInfo(%q): %v", pd, err)
		}
		tiSID := trustedInstallerSID()
		isTrustedAncestor := func(sid *windows.SID) bool {
			return paths.IsAdmin(sid) || paths.IsCurrentUser(sid) || (tiSID != nil && sid.Equals(tiSID))
		}
		owner, _, err := pdSD.Owner()
		if err != nil || owner == nil || !isTrustedAncestor(owner) {
			t.Errorf("ProgramData %q owner %v (err %v) rejected by isTrustedAncestor", pd, owner, err)
		}
		if err := checkAncestorDACL(pd, pdSD, isTrustedAncestor); err != nil {
			t.Errorf("checkAncestorDACL(%q) = %v, want nil", pd, err)
		}
	}

	// Untrusted-owner parent holding an Admin-owned protected child is rejected.
	badOwnerParent := filepath.Join(base, "bad-owner-parent")
	if err := (paths.Dirs{Root: badOwnerParent}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(badOwnerParent): %v", err)
	}
	badOwnerChild := filepath.Join(badOwnerParent, "child")
	if err := (paths.Dirs{Root: badOwnerChild}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll(badOwnerChild): %v", err)
	}
	lsSID, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	setOwnerWithRestorePrivilege(t, badOwnerParent, lsSID)
	t.Cleanup(func() {
		if admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
			setOwnerWithRestorePrivilege(t, badOwnerParent, admins)
		}
	})
	if err := CheckDataDir(badOwnerChild, 0); err == nil {
		t.Error("CheckDataDir accepted child under LOCAL SERVICE-owned parent, want error")
	}

	// Admin-owned parent granting Users delete/ACL/full-control rights is rejected.
	for name, perm := range map[string]windows.ACCESS_MASK{
		"DELETE":            windows.DELETE,
		"FILE_DELETE_CHILD": paths.FileDeleteChild,
		"WRITE_DAC":         windows.WRITE_DAC,
		"WRITE_OWNER":       windows.WRITE_OWNER,
		"GENERIC_ALL":       windows.GENERIC_ALL,
	} {
		t.Run("parent-"+name, func(t *testing.T) {
			parent := filepath.Join(base, "bad-dacl-"+name)
			if err := (paths.Dirs{Root: parent}).EnsureAll(); err != nil {
				t.Fatalf("EnsureAll(parent): %v", err)
			}
			child := filepath.Join(parent, "child")
			if err := (paths.Dirs{Root: child}).EnsureAll(); err != nil {
				t.Fatalf("EnsureAll(child): %v", err)
			}
			sd, err := paths.SecurityInfo(parent, windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			dacl, _, err := sd.DACL()
			if err != nil {
				t.Fatal(err)
			}
			acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
				AccessPermissions: perm,
				AccessMode:        windows.GRANT_ACCESS,
				Inheritance:       windows.NO_INHERITANCE,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
					TrusteeValue: windows.TrusteeValueFromSID(users),
				},
			}}, dacl)
			if err != nil {
				t.Fatal(err)
			}
			if err := paths.SetSecurityInfo(parent, protDACL, nil, acl); err != nil {
				t.Fatal(err)
			}
			if err := CheckDataDir(child, 0); err == nil {
				t.Errorf("CheckDataDir accepted child under parent granting Users %s, want error", name)
			}
		})
	}
}
