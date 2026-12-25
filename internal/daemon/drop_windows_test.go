package daemon

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestRestrictTokenRemovesPrivileges: the token anchord is started with keeps no privilege
// but SeChangeNotify -- above all not SeImpersonate, the way back to SYSTEM that LOCAL
// SERVICE holds -- and its default DACL names SYSTEM and the service's SID alone. Asked of
// this process's own token, which on an Administrator's runner holds SeImpersonate too: the
// logon itself needs SYSTEM, and the restriction is the same either way.
func TestRestrictTokenRemovesPrivileges(t *testing.T) {
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &own); err != nil {
		t.Fatal(err)
	}
	defer own.Close()

	sid, err := serviceSID("conflux")
	if err != nil {
		t.Fatal(err)
	}

	tok, err := restrictToken(own, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()

	notify := privilegeLUID(t, "SeChangeNotifyPrivilege")
	impersonate := privilegeLUID(t, "SeImpersonatePrivilege")

	held := privileges(t, tok)
	for _, luid := range held {
		switch luid {
		case impersonate:
			t.Error("the restricted token still holds SeImpersonatePrivilege")
		case notify:
		default:
			t.Errorf("the restricted token still holds privilege %v", luid)
		}
	}

	if len(held) > 1 {
		t.Errorf("the restricted token holds %d privileges, want SeChangeNotify alone", len(held))
	}

	b := tokenInfo(t, tok, windows.TokenDefaultDacl)
	dacl := (*struct{ DefaultDacl *windows.ACL })(unsafe.Pointer(&b[0])).DefaultDacl

	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if !hasACE(dacl, sid) || !hasACE(dacl, system) || dacl.AceCount != 2 {
		t.Errorf("the default DACL has %d entries, want SYSTEM and the service's SID alone", dacl.AceCount)
	}
}

// TestNewLogonSIDIsOneOfItsOwn: the logon SID anchord's logon is given ahead of the
// service SID is a logon SID, S-1-5-5-X-Y, and a fresh one each time it is drawn.
func TestNewLogonSIDIsOneOfItsOwn(t *testing.T) {
	a, err := newLogonSID()
	if err != nil {
		t.Fatal(err)
	}

	b, err := newLogonSID()
	if err != nil {
		t.Fatal(err)
	}

	for _, sid := range []*windows.SID{a, b} {
		if s := sid.String(); !strings.HasPrefix(s, "S-1-5-5-") || strings.Count(s, "-") != 5 {
			t.Errorf("newLogonSID is %s, want S-1-5-5-X-Y", sid)
		}
	}

	if a.Equals(b) {
		t.Errorf("newLogonSID drew %s twice", a)
	}
}

// privileges are the privileges tok holds, enabled or not.
func privileges(t *testing.T, tok windows.Token) []windows.LUID {
	t.Helper()

	b := tokenInfo(t, tok, windows.TokenPrivileges)
	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&b[0]))

	held := make([]windows.LUID, 0, tp.PrivilegeCount)
	for _, p := range tp.AllPrivileges() {
		held = append(held, p.Luid)
	}

	return held
}

func privilegeLUID(t *testing.T, name string) windows.LUID {
	t.Helper()

	var luid windows.LUID

	n, _ := windows.UTF16PtrFromString(name)
	if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
		t.Fatal(err)
	}

	return luid
}

func tokenInfo(t *testing.T, tok windows.Token, class uint32) []byte {
	t.Helper()

	var n uint32
	_ = windows.GetTokenInformation(tok, class, nil, 0, &n)

	b := make([]byte, n)
	if err := windows.GetTokenInformation(tok, class, &b[0], n, &n); err != nil {
		t.Fatal(err)
	}

	return b
}

// TestServiceSID: the SID Windows gives a service, against one everybody knows, and the same
// whatever the name's case.
func TestServiceSID(t *testing.T) {
	sid, err := serviceSID("TrustedInstaller")
	if err != nil {
		t.Fatal(err)
	}

	if got, want := sid.String(), "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; got != want {
		t.Errorf("serviceSID(TrustedInstaller) = %s, want %s", got, want)
	}

	lower, err := serviceSID("conflux")
	if err != nil {
		t.Fatal(err)
	}

	upper, err := serviceSID("CONFLUX")
	if err != nil {
		t.Fatal(err)
	}

	if !lower.Equals(upper) {
		t.Error("a service's SID does not depend on how its name is cased")
	}
}

// TestCopyTreeLeavesAnInRootLinkBehind: what the account left in its directory is copied for
// SYSTEM only as regular files. A symbolic link to another file in the same directory, which
// an os.Root alone would follow since it leads nowhere outside, is left behind, and copyFile,
// handed the link's name as a link put in a file's place between the walk and the open would
// hand it, copies nothing.
func TestCopyTreeLeavesAnInRootLinkBehind(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()

	if err := os.WriteFile(filepath.Join(from, "bootstrap.json"), []byte("peers"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink("bootstrap.json", filepath.Join(from, "realmlinks")); err != nil {
		t.Fatal(err)
	}

	if err := copyTree(from, to, Privilege{}); err != nil {
		t.Fatal(err)
	}

	if b, err := os.ReadFile(filepath.Join(to, "bootstrap.json")); err != nil || string(b) != "peers" {
		t.Errorf("bootstrap.json = %q, %v; want %q", b, err, "peers")
	}

	if _, err := os.Lstat(filepath.Join(to, "realmlinks")); !os.IsNotExist(err) {
		t.Errorf("the link was copied by the walk (%v)", err)
	}

	src, err := os.OpenRoot(from)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	dst, err := os.OpenRoot(to)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	if err := copyFile(src, dst, "realmlinks", Privilege{}); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Lstat(filepath.Join(to, "realmlinks")); !os.IsNotExist(err) {
		t.Errorf("copyFile copied what the link points at (%v)", err)
	}
}

func TestDACLAllowsAccess(t *testing.T) {
	svcSID, err := serviceSID("conflux")
	if err != nil {
		t.Fatal(err)
	}

	lsSID, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("dirOwnRights allows", func(t *testing.T) {
		dacl, err := aclFromSDDL("D:(A;;" + dirOwnRights + ";;;" + svcSID.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		if !daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
			t.Error("daclAllowsAccess rejected dirOwnRights grant for service SID")
		}
	})

	t.Run("inherit-only ACE does not apply to dir itself", func(t *testing.T) {
		dacl, err := aclFromSDDL("D:(A;OICIIO;GA;;;" + svcSID.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		if daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
			t.Error("daclAllowsAccess accepted inherit-only ACE for directory itself")
		}
	})

	t.Run("deny on LOCAL SERVICE overrides later allow on service SID", func(t *testing.T) {
		dacl, err := aclFromSDDL("D:(D;;FW;;;" + lsSID.String() + ")(A;;GA;;;" + svcSID.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		if daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
			t.Error("daclAllowsAccess ignored preceding deny ACE on LOCAL SERVICE")
		}
	})

	t.Run("generic all on LOCAL SERVICE allows", func(t *testing.T) {
		dacl, err := aclFromSDDL("D:(A;;GA;;;" + lsSID.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		if !daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
			t.Error("daclAllowsAccess rejected GENERIC_ALL grant for LOCAL SERVICE")
		}
	})

	t.Run("read-only grant rejected", func(t *testing.T) {
		dacl, err := aclFromSDDL("D:(A;;GRGX;;;" + svcSID.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		if daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
			t.Error("daclAllowsAccess accepted read+execute only grant")
		}
	})

	for _, group := range []struct {
		name string
		sid  string
	}{
		{"Everyone", "S-1-1-0"},
		{"Authenticated Users", "S-1-5-11"},
		{"SERVICE", "S-1-5-6"},
		{"LOCAL", "S-1-2-0"},
		{"BUILTIN Users", "S-1-5-32-545"},
	} {
		t.Run("deny on "+group.name+" overrides later allow on service SID", func(t *testing.T) {
			dacl, err := aclFromSDDL("D:(D;;FW;;;" + group.sid + ")(A;;GA;;;" + svcSID.String() + ")")
			if err != nil {
				t.Fatal(err)
			}
			if daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
				t.Errorf("daclAllowsAccess ignored preceding deny ACE on %s (%s)", group.name, group.sid)
			}
		})
	}

	allowSD, err := aclFromSDDL("D:(A;;GA;;;" + svcSID.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	hdr := unsafe.Slice((*byte)(unsafe.Pointer(allowSD)), 8)
	allowSize := binary.LittleEndian.Uint16(hdr[2:4])
	allowACE := unsafe.Slice((*byte)(unsafe.Pointer(allowSD)), allowSize)[8:] // skip 8-byte ACL header to copy the ACCESS_ALLOWED_ACE

	for _, aceType := range []byte{0x06, 0x0A, 0x0C} {
		t.Run(fmt.Sprintf("unsupported deny ACE type 0x%02x rejected", aceType), func(t *testing.T) {
			buf := make([]byte, 8+16+len(allowACE))
			buf[0] = 2 // ACL_REVISION
			binary.LittleEndian.PutUint16(buf[2:4], uint16(len(buf)))
			binary.LittleEndian.PutUint16(buf[4:6], 2) // AceCount = 2
			buf[8] = aceType
			binary.LittleEndian.PutUint16(buf[10:12], 16) // AceSize = 16
			copy(buf[24:], allowACE)
			dacl := (*windows.ACL)(unsafe.Pointer(&buf[0]))
			if daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
				t.Errorf("daclAllowsAccess accepted unsupported deny ACE type 0x%02x followed by allow", aceType)
			}
		})
	}
}
