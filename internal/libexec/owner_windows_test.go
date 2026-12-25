//go:build windows

package libexec

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/anchor"
	"github.com/veil-net/conflux/internal/anchortest"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// TestIntactChecksDACLsOnWindows: anchorctl.exe must stay restricted to SYSTEM and
// Administrators, while anchord.exe may carry non-admin read+execute (as drop_windows.go
// grants NT SERVICE\conflux) but must not carry any non-admin write, modify, delete, or
// ACL-modification ACE.
func TestIntactChecksDACLsOnWindows(t *testing.T) {
	anchortest.Require(t)

	d := pathstest.Root(t)

	tools, err := Intact(d)
	if err != nil {
		t.Fatalf("Intact: %v", err)
	}

	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}

	serviceSID, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}

	addACE := func(path string, sid *windows.SID, access windows.ACCESS_MASK) {
		t.Helper()

		sd, err := paths.SecurityInfo(path, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}

		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}

		acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
			AccessPermissions: access,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		}}, dacl)
		if err != nil {
			t.Fatal(err)
		}

		info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
		if err := paths.SetSecurityInfo(path, info, nil, acl); err != nil {
			t.Fatal(err)
		}
	}

	// Control: NT SERVICE\conflux-style read+execute on anchord.exe stays accepted.
	addACE(tools.Anchord, serviceSID, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE)

	if _, ok := oursInfo(tools.Anchord, len(anchor.Anchord())); !ok {
		t.Fatal("oursInfo refused anchord.exe with non-admin read+execute ACE")
	}

	if err := paths.Restrict(tools.Anchord, false); err != nil {
		t.Fatal(err)
	}

	// anchorctl.exe must reject even read+execute granted to a non-admin SID.
	for _, mask := range []windows.ACCESS_MASK{
		windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE,
		windows.GENERIC_WRITE,
	} {
		addACE(tools.Anchorctl, users, mask)

		if _, ok := oursInfo(tools.Anchorctl, len(anchor.Anchorctl())); ok {
			t.Errorf("oursInfo accepted anchorctl.exe with Users mask %#x", mask)
		}

		again, err := Intact(d)
		if err != nil {
			t.Fatalf("Intact after widening anchorctl.exe with %#x: %v", mask, err)
		}

		if !paths.AdminsAlone(again.Anchorctl) {
			t.Errorf("Intact left widened DACL on anchorctl.exe after mask %#x", mask)
		}

		tools = again
	}

	// anchord.exe must reject any non-admin write, modify, delete, or ACL-modification ACE.
	const fileDeleteChild = 0x0040
	for _, mask := range []windows.ACCESS_MASK{
		windows.FILE_WRITE_DATA,
		windows.FILE_APPEND_DATA,
		windows.FILE_WRITE_EA,
		windows.FILE_WRITE_ATTRIBUTES,
		fileDeleteChild,
		windows.DELETE,
		windows.WRITE_DAC,
		windows.WRITE_OWNER,
		windows.GENERIC_WRITE,
		windows.GENERIC_ALL,
	} {
		addACE(tools.Anchord, users, mask)

		if _, ok := oursInfo(tools.Anchord, len(anchor.Anchord())); ok {
			t.Errorf("oursInfo accepted anchord.exe with Users mask %#x", mask)
		}

		again, err := Intact(d)
		if err != nil {
			t.Fatalf("Intact after widening anchord.exe with %#x: %v", mask, err)
		}

		if !paths.AdminsAlone(again.Anchord) {
			t.Errorf("Intact left widened DACL on anchord.exe after mask %#x", mask)
		}

		tools = again
	}

	// Empty DACL is rejected on both binaries and triggers re-extraction.
	emptyACL := make([]byte, 8)
	emptyACL[0] = 2 // ACL_REVISION
	binary.LittleEndian.PutUint16(emptyACL[2:4], uint16(len(emptyACL)))
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	for _, tc := range []struct {
		name string
		path string
		size int
	}{
		{"anchord.exe", tools.Anchord, len(anchor.Anchord())},
		{"anchorctl.exe", tools.Anchorctl, len(anchor.Anchorctl())},
	} {
		if err := paths.SetSecurityInfo(tc.path, info, nil, (*windows.ACL)(unsafe.Pointer(&emptyACL[0]))); err != nil {
			t.Fatalf("SetSecurityInfo empty DACL on %s: %v", tc.name, err)
		}

		if _, ok := oursInfo(tc.path, tc.size); ok {
			t.Errorf("oursInfo accepted %s with empty DACL", tc.name)
		}

		again, err := Intact(d)
		if err != nil {
			t.Fatalf("Intact after clearing DACL on %s: %v", tc.name, err)
		}

		tools = again
	}

	// Unsupported allow ACE types (0x05, 0x09, 0x0B) are rejected by CheckTrustedDACL.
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
		if err := paths.CheckTrustedDACL(tools.Anchord, sd, paths.IsAdmin); err == nil {
			t.Errorf("CheckTrustedDACL accepted unsupported allow ACE type 0x%02x on anchord.exe", aceType)
		}
	}
}
