package paths

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows a mode is nothing: Go maps Chmod onto the read-only attribute, and
// %ProgramData% lets Users read everything below it and create files and folders in
// it. So conflux replaces the ownership and the DACL instead, and checks them where
// it trusts what it finds.

var (
	sidSystem = wellKnown(windows.WinLocalSystemSid)
	sidAdmins = wellKnown(windows.WinBuiltinAdministratorsSid)
)

// SystemSID and AdministratorsSID are LocalSystem's and the Administrators group's SIDs, for
// what else conflux grants or checks them by.
func SystemSID() *windows.SID         { return sidSystem }
func AdministratorsSID() *windows.SID { return sidAdmins }

func wellKnown(t windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	sid, err := windows.CreateWellKnownSid(t)
	if err != nil {
		panic("paths: " + err.Error())
	}

	return sid
}

// Restrict makes path belong to SYSTEM and Administrators alone: Administrators own
// it, and a protected DACL grants the two of them full control and nobody else
// anything. A directory's grant is inherited by what it holds.
//
// The owner is set rather than left to the creating token, so that everything conflux
// writes passes Trusted whatever the machine's default-owner policy says. Protected is
// the half that matters for the DACL: without it the parent's ACEs are merged back in
// and the restriction is cosmetic.
func Restrict(path string, dir bool) error {
	return restrictTo(path, dir, sidAdmins,
		trustee{sidSystem, windows.TRUSTEE_IS_USER},
		trustee{sidAdmins, windows.TRUSTEE_IS_GROUP},
	)
}

// RestrictToOwner makes path the current account's alone, as a 0600 file or a 0700
// directory is on Unix: a protected DACL granting full control to the account running
// conflux, and to SYSTEM and Administrators, who can take any file anyway. It is for what
// conflux writes for whoever runs it rather than for the machine -- a private key `conflux
// cert` writes, by anybody -- where Restrict, SYSTEM and Administrators alone, would lock an
// ordinary user out of their own file. The owner is left as the creating token made it.
func RestrictToOwner(path string, dir bool) error {
	user := currentUser()
	if user == nil {
		return errors.New("the account this process runs as could not be read from its token")
	}

	return restrictTo(path, dir, nil,
		trustee{user, windows.TRUSTEE_IS_USER},
		trustee{sidSystem, windows.TRUSTEE_IS_USER},
		trustee{sidAdmins, windows.TRUSTEE_IS_GROUP},
	)
}

type trustee struct {
	sid  *windows.SID
	kind windows.TRUSTEE_TYPE
}

func restrictTo(path string, dir bool, owner *windows.SID, trustees ...trustee) error {
	acl, info, err := buildRestrictedACL(dir, owner, trustees...)
	if err != nil {
		return err
	}

	return SetSecurityInfo(path, info, owner, acl)
}

func buildRestrictedACL(dir bool, owner *windows.SID, trustees ...trustee) (*windows.ACL, windows.SECURITY_INFORMATION, error) {
	inherit := uint32(windows.NO_INHERITANCE)
	if dir {
		inherit = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}

	entries := make([]windows.EXPLICIT_ACCESS, 0, len(trustees))
	for _, t := range trustees {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inherit,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  t.kind,
				TrusteeValue: windows.TrusteeValueFromSID(t.sid),
			},
		})
	}

	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, 0, err
	}

	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner != nil {
		info |= windows.OWNER_SECURITY_INFORMATION
	}

	return acl, info, nil
}

// RestrictHandle applies Restrict's ownership and protected SYSTEM+Administrators DACL
// to the exact file object pinned by h, reopening it relative to h via NtCreateFile so
// the security descriptor update cannot follow a renamed path or swapped parent.
func RestrictHandle(h windows.Handle, dir bool) error {
	owner := sidAdmins
	acl, info, err := buildRestrictedACL(dir, owner,
		trustee{sidSystem, windows.TRUSTEE_IS_USER},
		trustee{sidAdmins, windows.TRUSTEE_IS_GROUP},
	)
	if err != nil {
		return err
	}

	objName := &windows.NTUnicodeString{}
	oa := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: h,
		ObjectName:    objName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}

	var reopened windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	ntErr := windows.NtCreateFile(
		&reopened,
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.WRITE_DAC|windows.WRITE_OWNER|windows.SYNCHRONIZE,
		oa,
		&iosb,
		nil,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN,
		windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT,
		0,
		0,
	)
	runtime.KeepAlive(objName)
	if ntErr != nil {
		var status windows.NTStatus
		if errors.As(ntErr, &status) {
			return status.Errno()
		}

		return ntErr
	}
	defer func() { _ = windows.CloseHandle(reopened) }()

	return windows.SetSecurityInfo(reopened, windows.SE_FILE_OBJECT, info, owner, nil, acl, nil)
}

// openNoReparse opens path without following reparse points and refuses any NTFS junction
// or symbolic link, so reading or writing a security descriptor cannot be redirected to a
// target elsewhere on the machine.
func openNoReparse(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}

	h, err := windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return 0, err
	}

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)

		return 0, err
	}

	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)

		return 0, fmt.Errorf("%s is a reparse point", path)
	}

	return h, nil
}

// SetSecurityInfo writes path's security descriptor through a handle opened without
// following reparse points, refusing any NTFS junction or symbolic link.
func SetSecurityInfo(path string, info windows.SECURITY_INFORMATION, owner *windows.SID, dacl *windows.ACL) error {
	// READ_CONTROL is required by advapi32 SetSecurityInfo (AccRewriteSetHandleRights)
	// when reading existing control/DACL state before applying PROTECTED_DACL_SECURITY_INFORMATION.
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if info&windows.DACL_SECURITY_INFORMATION != 0 {
		access |= windows.WRITE_DAC
	}

	if info&windows.OWNER_SECURITY_INFORMATION != 0 {
		access |= windows.WRITE_OWNER
	}

	h, err := openNoReparse(path, access)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil)
}

// SecurityInfo reads path's security descriptor through a handle opened without following
// reparse points, refusing any reparse point (NTFS junction or symbolic link) so a check
// cannot be pointed at an Administrators-owned target elsewhere on the machine.
func SecurityInfo(path string, info windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	h, err := openNoReparse(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, info)
	if err != nil {
		return nil, err
	}

	if sd == nil {
		return nil, fmt.Errorf("no security descriptor on %s", path)
	}

	return sd, nil
}

// Trusted reports whether path is owned by SYSTEM, Administrators or the account
// running conflux -- by somebody who could have written it anyway. Restrict makes
// Administrators the owner of everything conflux writes, so another owner is another
// account's file, and whoever owns a file can grant themselves the right to change it:
// a binary about to run as SYSTEM, found with such an owner, is not run.
func Trusted(path string) bool {
	sd, err := SecurityInfo(path, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}

	owner, _, err := sd.Owner()

	return err == nil && (IsAdmin(owner) || IsCurrentUser(owner))
}

// ownership is path's security descriptor, its owner and its DACL read in one call, and the
// owner in it.
func ownership(path string) (*windows.SECURITY_DESCRIPTOR, *windows.SID, error) {
	sd, err := SecurityInfo(path, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, err
	}

	owner, _, err := sd.Owner()
	if err != nil {
		return nil, nil, err
	}

	if owner == nil {
		return nil, nil, fmt.Errorf("no owner on %s", path)
	}

	return sd, owner, nil
}

// secure gives a conflux root its ownership and DACL, once, and refuses one another
// account made.
//
// A directory conflux did not create is one somebody else may have filled before it
// looked -- with a binary for the service to run, or a manifest whose key they hold --
// and taking it over would adopt whatever is inside. The account running conflux is
// accepted as well as SYSTEM and Administrators: an administrator's own directory,
// under a policy that makes the creator its owner, is repaired rather than refused.
//
// What it holds is held to the same rule before it is repaired. Until the root has its
// own DACL it has %ProgramData%'s, under which Users may create folders in it, and a
// folder another account made there keeps that owner through the new DACL -- an owner
// can always grant itself the rest -- so the service would go on writing its token or its
// state into a place that account controls. All but what the directories anchord's
// account writes hold, anchor\, data\ and run\anchord\: it owns what it writes in them, and the
// supervisor reads that as untrusted and makes it again -- the socket's directory afresh at
// every start, anchor\ copied from and never adopted by root, and data\ left persistent in place
// (neither remade nor copied across privilege flips). anchor.root\ and
// data.root\ are SYSTEM's, a root anchord's, which that account writes nothing in, so what they
// hold is held to the rule as the rest is. The directories themselves are held to it too.
func secure(dir string) error {
	d := Dirs{Root: dir}

	return secureDir(dir, true, d.AnchorDir(), d.DataDir(), d.DaemonRun())
}

// secureRunDir ensures RunDir itself has a protected SYSTEM+Administrators DACL when it
// already existed before EnsureAll ran, walking run\ for foreign entries (including
// run\anchord itself) while skipping descent into run\anchord's contents, where LOCAL SERVICE
// writes its socket and lock and which is replaced at every start.
func secureRunDir(dir string) error {
	return secureDir(dir, false, filepath.Join(dir, "anchord"))
}

func secureDir(dir string, repairHint bool, skip ...string) error {
	sd, owner, err := ownership(dir)
	if err != nil {
		return fmt.Errorf("read the ownership of %s: %w", dir, err)
	}

	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("read the ownership of %s: %w", dir, err)
	}

	admin := IsAdmin(owner)
	if admin && control&windows.SE_DACL_PROTECTED != 0 && grantsAdminsAlone(sd) {
		return nil
	}

	if !admin && !IsCurrentUser(owner) {
		account, domain, _, _ := owner.LookupAccount("")
		hint := ""
		if repairHint {
			hint = ". If conflux left it, run elevated by that same account, running any conflux command " +
				"that way once repairs it; an account that is not an administrator cannot"
		}

		return fmt.Errorf(
			"%s belongs to %s\\%s (%s), not to SYSTEM or the Administrators, so conflux did not create it and "+
				"will not use what is in it.\n  Remove it, then run this again as Administrator%s",
			dir, domain, account, owner, hint)
	}

	if err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		switch {
		case err != nil || path == dir:
			return err
		case !Trusted(path):
			return fmt.Errorf(
				"%s was made by another account before conflux secured %s, so conflux will not use it.\n"+
					"  Remove it, then run this again as Administrator", path, dir)
		case e.IsDir() && slices.ContainsFunc(skip, func(s string) bool { return strings.EqualFold(s, path) }):
			return fs.SkipDir
		}

		return nil
	}); err != nil {
		return err
	}

	return Restrict(dir, true)
}

// OnlyAdmins reports whether path belongs to SYSTEM or the Administrators and its DACL grants
// the two of them and nobody else: what Restrict made it, rather than a grant somebody added
// since, or an owner who could add one.
func OnlyAdmins(path string) bool {
	sd, owner, err := ownership(path)
	if err != nil || !IsAdmin(owner) {
		return false
	}

	control, _, err := sd.Control()

	return err == nil && control&windows.SE_DACL_PROTECTED != 0 && grantsAdminsAlone(sd)
}

// AdminsAlone reports whether path is owned by SYSTEM, Administrators, or the current user
// and its effective DACL grants access to SYSTEM and Administrators alone, whether the DACL
// is protected itself or inherited from a protected parent directory (e.g. a manually placed
// wintun.dll inside the protected conflux root).
func AdminsAlone(path string) bool {
	sd, owner, err := ownership(path)

	return err == nil && (IsAdmin(owner) || IsCurrentUser(owner)) && grantsAdminsAlone(sd)
}

// NoNonAdminWrite reports whether path is owned by SYSTEM, Administrators, or the current
// user and its effective DACL is non-empty and grants no write, modify, delete, WRITE_DAC,
// WRITE_OWNER, GENERIC_WRITE, or GENERIC_ALL access to any SID other than SYSTEM or
// Administrators. Read and execute grants (such as NT SERVICE\conflux on anchord.exe)
// remain allowed.
func NoNonAdminWrite(path string) bool {
	sd, owner, err := ownership(path)
	if err != nil || (!IsAdmin(owner) && !IsCurrentUser(owner)) {
		return false
	}

	return CheckTrustedDACL(path, sd, IsAdmin) == nil
}

// FileDeleteChild is Win32 FILE_DELETE_CHILD (not exported by x/sys/windows v0.51.0).
const FileDeleteChild = 0x0040

const untrustedWriteMask = windows.GENERIC_ALL | windows.GENERIC_WRITE |
	windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
	windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
	FileDeleteChild | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER

// CheckTrustedDACL verifies that sd carries a non-empty DACL and grants no write, modify,
// delete, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, or GENERIC_ALL access to any SID for
// which isTrusted returns false. Unsupported allow ACE types are rejected.
func CheckTrustedDACL(path string, sd *windows.SECURITY_DESCRIPTOR, isTrusted func(*windows.SID) bool) error {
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
			if uint32(ace.Mask)&untrustedWriteMask == 0 {
				continue
			}

			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !isTrusted(sid) {
				return fmt.Errorf("%q DACL grants write/delete access to untrusted SID %s", path, sid)
			}
		case 0x05, 0x09, 0x0B: // ACCESS_ALLOWED_OBJECT, ACCESS_ALLOWED_CALLBACK, ACCESS_ALLOWED_CALLBACK_OBJECT
			return fmt.Errorf("%q DACL contains unsupported allow ACE type 0x%02x", path, ace.Header.AceType)
		}
	}

	return nil
}

// IsAdmin reports whether sid is SYSTEM or the built-in Administrators group.
func IsAdmin(sid *windows.SID) bool {
	return sid != nil && (sid.Equals(sidSystem) || sid.Equals(sidAdmins))
}

// grantsAdminsAlone reports whether the DACL in sd grants SYSTEM and the Administrators and
// nobody else: what Restrict gave it, rather than a grant somebody added beside theirs since,
// which a protected DACL keeps as faithfully as it keeps conflux's.
func grantsAdminsAlone(sd *windows.SECURITY_DESCRIPTOR) bool {
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return false
	}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil {
			return false
		}

		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !IsAdmin(sid) {
			return false
		}
	}

	return true
}

// IsCurrentUser reports whether sid is the account this process runs as.
func IsCurrentUser(sid *windows.SID) bool {
	user := currentUser()

	return user != nil && sid != nil && user.Equals(sid)
}

// currentUser is the account this process runs as, read from its token once: Trusted asks
// for every file it checks, and the answer cannot change while the process runs.
var currentUser = sync.OnceValue(func() *windows.SID {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil
	}

	return user.User.Sid
})
