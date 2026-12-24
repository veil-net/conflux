//go:build windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
}
