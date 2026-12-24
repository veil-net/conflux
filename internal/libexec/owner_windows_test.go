//go:build windows

package libexec

import (
	"testing"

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
	for _, mask := range []windows.ACCESS_MASK{
		windows.FILE_WRITE_DATA,
		windows.FILE_APPEND_DATA,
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
}
