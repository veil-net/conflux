package paths

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestEnsureAllGivesTheRootToAdministrators: the root is made SYSTEM's and
// Administrators', with a DACL %ProgramData%'s grants to Users cannot flow back into,
// and what is created beneath it afterwards inherits that.
func TestEnsureAllGivesTheRootToAdministrators(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".conflux")

	d := Dirs{Root: root}
	if err := d.EnsureAll(); err != nil {
		t.Fatalf("EnsureAll: %v", err)
	}

	sd, owner, err := ownership(root)
	if err != nil {
		t.Fatal(err)
	}

	if control, _, err := sd.Control(); err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the root's DACL is not protected, so the parent's grants still apply")
	}

	if !Trusted(root) {
		t.Errorf("the root is owned by %s", owner)
	}

	// Idempotent: a second call finds it already done.
	if err := d.EnsureAll(); err != nil {
		t.Fatalf("EnsureAll again: %v", err)
	}

	f := d.TokenFile()
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if !Trusted(f) {
		t.Error("a file created beneath the root is not trusted")
	}
}

// TestEnsureAllTakesBackAWidenedDACL: a root that is Administrators' and protected, but whose
// DACL somebody gave to another account, is restricted again rather than taken as done.
func TestEnsureAllTakesBackAWidenedDACL(t *testing.T) {
	d := Dirs{Root: filepath.Join(t.TempDir(), ".conflux")}
	if err := d.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	widen(t, d.Root)

	if OnlyAdmins(d.Root) {
		t.Fatal("a DACL granting Users reads as SYSTEM's and the Administrators' alone")
	}

	if err := d.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	if !OnlyAdmins(d.Root) {
		t.Error("EnsureAll left the root granting Users")
	}
}

// TestAWidenedDACLIsTakenBackBesideAnchordsFiles: what anchord's own account wrote in the
// directories it writes, anchor\, data\ and run\anchord\, is that account's, and is no reason to
// refuse a root whose DACL somebody widened: the root is restricted again, rather than refused
// at every start for ever. anchor.root\ and data.root\ are SYSTEM's, so a file another account
// owns there is refused as anywhere else, and each of the directories is still held to the rule
// itself.
func TestAWidenedDACLIsTakenBackBesideAnchordsFiles(t *testing.T) {
	d := Dirs{Root: filepath.Join(t.TempDir(), ".conflux")}
	if err := d.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	for _, dir := range []string{d.AnchorDir(), d.RootAnchorDir(), d.DataDir(), d.RootDataDir(), d.DaemonRun()} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// lsFile is a file in dir that LOCAL SERVICE owns, as anchord running as that account leaves.
	lsFile := func(dir, name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}

		giveTo(t, path, windows.WinLocalServiceSid)

		if Trusted(path) {
			t.Fatal("a file LOCAL SERVICE owns reads as trusted")
		}

		return path
	}

	lsFile(d.AnchorDir(), "bootstrap.json")
	lsFile(d.DataDir(), "wal.log")
	lsFile(d.DaemonRun(), "sock.lock")

	widen(t, d.Root)

	if err := d.EnsureAll(); err != nil {
		t.Fatalf("EnsureAll beside anchord's own files: %v", err)
	}

	if !OnlyAdmins(d.Root) {
		t.Error("EnsureAll left the root granting Users")
	}

	// In anchor.root and data.root, which LOCAL SERVICE writes nothing in, its file is another account's.
	for _, tc := range []struct{ dir, name string }{
		{d.RootAnchorDir(), "bootstrap.json"},
		{d.RootDataDir(), "wal.log"},
	} {
		foreign := lsFile(tc.dir, tc.name)
		widen(t, d.Root)

		if err := d.EnsureAll(); err == nil {
			t.Errorf("EnsureAll took a root whose %s holds a file another account owns", tc.dir)
		}

		if err := os.Remove(foreign); err != nil {
			t.Fatal(err)
		}
	}

	// One of those directories made by another account is refused, as anything else is.
	for _, dir := range []string{d.RootAnchorDir(), d.RootDataDir(), d.DataDir()} {
		giveTo(t, dir, windows.WinLocalServiceSid)
		widen(t, d.Root)

		if err := d.EnsureAll(); err == nil {
			t.Errorf("EnsureAll took a root whose %s another account owns", dir)
		}

		giveTo(t, dir, windows.WinBuiltinAdministratorsSid)
	}
}

// widen gives path a protected DACL granting Users full control, as somebody with the right
// to change it might.
func widen(t *testing.T, path string) {
	t.Helper()

	users := wellKnown(windows.WinBuiltinUsersSid)

	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.GRANT_ACCESS,
		Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(users)},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// giveTo makes the well-known account sid the owner of path: naming an owner other than
// oneself takes SeRestorePrivilege, which an Administrator holds and enables here for the
// one call.
func giveTo(t *testing.T, path string, sid windows.WELL_KNOWN_SID_TYPE) {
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

	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION,
		wellKnown(sid), nil, nil, nil); err != nil {
		t.Fatalf("give %s to another account: %v", path, err)
	}
}

func TestRestrictedFilesAreTrusted(t *testing.T) {
	f := filepath.Join(t.TempDir(), "anchord.exe")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Restrict(f, false); err != nil {
		t.Fatalf("Restrict: %v", err)
	}

	if !Trusted(f) {
		t.Error("a file Restrict has just made Administrators' is not trusted")
	}
}

// TestJunctionsAreRefused: an NTFS directory junction pointing to an Administrators-owned,
// protected directory is a reparse point and must not pass Trusted, OnlyAdmins, or EnsureAll --
// neither as the root itself nor planted inside a root being secured.
func TestJunctionsAreRefused(t *testing.T) {
	base := t.TempDir()

	target := filepath.Join(base, "target")
	if err := (Dirs{Root: target}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll target: %v", err)
	}

	if !OnlyAdmins(target) || !Trusted(target) {
		t.Fatal("target is not Administrators-owned and protected")
	}

	junction := filepath.Join(base, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(junction) })

	if Trusted(junction) {
		t.Error("Trusted accepted an NTFS directory junction")
	}

	if OnlyAdmins(junction) {
		t.Error("OnlyAdmins accepted an NTFS directory junction")
	}

	if err := (Dirs{Root: junction}).EnsureAll(); err == nil {
		t.Error("EnsureAll accepted an NTFS directory junction as root")
	}

	// A junction planted inside a widened root is refused during EnsureAll's walk too.
	root := filepath.Join(base, ".conflux")
	if err := (Dirs{Root: root}).EnsureAll(); err != nil {
		t.Fatalf("EnsureAll root: %v", err)
	}

	planted := filepath.Join(root, "sub")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", planted, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J inside root: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(planted) })

	widen(t, root)

	if err := (Dirs{Root: root}).EnsureAll(); err == nil {
		t.Error("EnsureAll accepted a widened root containing an NTFS directory junction")
	}
}

func TestRestrictHandle(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	f, err := root.OpenFile("orig.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	origPath := filepath.Join(dir, "orig.txt")
	movedPath := filepath.Join(dir, "moved.txt")
	if err := os.Rename(origPath, movedPath); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(origPath, []byte("decoy"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := RestrictHandle(windows.Handle(f.Fd()), false); err != nil {
		t.Fatalf("RestrictHandle(file): %v", err)
	}
	runtime.KeepAlive(f)
	runtime.KeepAlive(root)

	if !OnlyAdmins(movedPath) {
		t.Errorf("OnlyAdmins(%s) = false, want true", movedPath)
	}
	if OnlyAdmins(origPath) {
		t.Errorf("OnlyAdmins(%s) = true, want false", origPath)
	}

	subDir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}

	dirPtr, err := windows.UTF16PtrFromString(subDir)
	if err != nil {
		t.Fatal(err)
	}

	dirH, err := windows.CreateFile(
		dirPtr,
		windows.FILE_GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(%s): %v", subDir, err)
	}

	err = RestrictHandle(dirH, true)
	_ = windows.CloseHandle(dirH)
	if err != nil {
		t.Fatalf("RestrictHandle(dir): %v", err)
	}

	if !OnlyAdmins(subDir) {
		t.Errorf("OnlyAdmins(%s) = false, want true", subDir)
	}

	sd, err := SecurityInfo(subDir, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("SecurityInfo(%s): %v", subDir, err)
	}

	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("%s DACL = %v (err=%v), want non-empty DACL", subDir, dacl, err)
	}

	const wantInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	const wantInheritOnly = wantInherit | windows.INHERIT_ONLY_ACE
	var sawSystemSelf, sawAdminsSelf, sawSystemInherit, sawAdminsInherit bool
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%d): %v", i, err)
		}
		flags := ace.Header.AceFlags
		var isSelf, isInherit bool
		switch flags {
		case 0:
			isSelf = true
		case wantInherit:
			isSelf = true
			isInherit = true
		case wantInheritOnly:
			isInherit = true
		default:
			t.Errorf("ACE %d AceFlags = 0x%x, want 0x0, 0x%x, or 0x%x", i, flags, wantInherit, wantInheritOnly)
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(SystemSID()) {
			sawSystemSelf = sawSystemSelf || isSelf
			sawSystemInherit = sawSystemInherit || isInherit
		}
		if sid.Equals(AdministratorsSID()) {
			sawAdminsSelf = sawAdminsSelf || isSelf
			sawAdminsInherit = sawAdminsInherit || isInherit
		}
	}
	if !sawSystemSelf {
		t.Errorf("%s DACL missing self SYSTEM ACE", subDir)
	}
	if !sawAdminsSelf {
		t.Errorf("%s DACL missing self Administrators ACE", subDir)
	}
	if !sawSystemInherit {
		t.Errorf("%s DACL missing inheritable SYSTEM ACE", subDir)
	}
	if !sawAdminsInherit {
		t.Errorf("%s DACL missing inheritable Administrators ACE", subDir)
	}

	var errno syscall.Errno
	if err := RestrictHandle(windows.InvalidHandle, false); err == nil {
		t.Error("RestrictHandle(InvalidHandle) succeeded, want error")
	} else if !errors.As(err, &errno) {
		t.Errorf("RestrictHandle(InvalidHandle) error = %T (%v), want syscall.Errno", err, err)
	}
}
