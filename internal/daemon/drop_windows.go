package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/service"
	"golang.org/x/sys/windows"
)

// On Windows anchord runs in userspace mode as LOCAL SERVICE, logged on by the supervisor
// with conflux's own service SID added as a group, every privilege but SeChangeNotify
// removed, and a default DACL that names only SYSTEM and that SID -- so what it creates,
// and the process itself, are reachable by nothing else that runs as LOCAL SERVICE. A TUN
// needs SYSTEM, for wintun, and gets it.

// workDir leaves anchord where a service's child starts.
const workDir = ""

// dropState holds the token the next anchord is started with, from dropTo to the start,
// and the sets anchord -h has started from under one.
type dropState struct {
	token  windows.Token
	smoked map[string]bool

	// sd is the descriptor anchord's process and thread are created with. The attributes
	// CreateProcess reads hold it as a uintptr, which keeps nothing alive, and it is on the
	// Go heap: held here, it outlives every start that names it.
	sd *windows.SECURITY_DESCRIPTOR
}

// confluxSID is the SID of the installation's own service, NT SERVICE\conflux, which the
// token, anchord's process and thread, and the account's directories and files are made for:
// a function of the service's name alone, asked of Windows once.
var confluxSID = sync.OnceValues(func() (*windows.SID, error) { return serviceSID(service.ServiceName) })

var (
	advapi32                    = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserExExW          = advapi32.NewProc("LogonUserExExW")
	procCreateRestrictedToken   = advapi32.NewProc("CreateRestrictedToken")
	procAllocateLocallyUniqueID = advapi32.NewProc("AllocateLocallyUniqueId")
)

const (
	logon32LogonService    = 5 // LOGON32_LOGON_SERVICE
	logon32ProviderDefault = 0
	disableMaxPrivilege    = 0x1 // DISABLE_MAX_PRIVILEGE: all privileges but SeChangeNotify removed

	// The account's rights on the two directories it is given, on the directory itself:
	// list, traverse, create files and subdirectories, delete what is in it, read and
	// write attributes -- and not DELETE, WRITE_DAC or WRITE_OWNER on it.
	dirOwnRights = "0x1201ff"
)

// canDrop has nothing to check before the drop here: the supervisor is SYSTEM, and dropTo's
// logon is what says whether LOCAL SERVICE can be given anchord.
func canDrop(*Privilege) string { return "" }

// dropTo makes the token anchord runs as, and checks that anchord starts under it.
func (s *Supervisor) dropTo(ctx context.Context, p *Privilege) string {
	sid, err := confluxSID()
	if err != nil {
		return "could not form the service's SID: " + err.Error()
	}

	tok, err := localServiceToken(sid)
	if err != nil {
		s.report().Warn("could not log anchord on as LOCAL SERVICE: %v", err)

		return "the supervisor could not log anchord on as LOCAL SERVICE: " + firstLine(err)
	}

	s.releaseDrop()
	s.drop.token = tok

	p.As = `NT AUTHORITY\LOCAL SERVICE`

	for _, g := range []struct {
		path   string
		access windows.ACCESS_MASK
	}{
		{s.tools.Dir, windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE},
		{s.tools.Anchord, windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE},
	} {
		if err := grantSID(g.path, sid, g.access); err != nil {
			s.releaseDrop()

			return "could not let LOCAL SERVICE run anchord: " + firstLine(err)
		}
	}

	if err := s.smoke(ctx, *p); err != nil {
		if ctx.Err() == nil {
			s.report().Warn("%v", err)
		}
		s.releaseDrop()

		return "anchord does not start as LOCAL SERVICE on this host: " + firstLine(err)
	}

	return ""
}

// localServiceToken logs LOCAL SERVICE on with the service SID added, and takes every
// privilege but SeChangeNotify out of it: LOCAL SERVICE holds SeImpersonate, which is the
// well-known way back to SYSTEM, and a privilege merely disabled can be enabled again.
func localServiceToken(sid *windows.SID) (windows.Token, error) {
	if err := enablePrivileges("SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"); err != nil {
		return 0, err
	}

	if err := procLogonUserExExW.Find(); err != nil {
		return 0, err
	}

	// The groups the SCM gives a service's own logon: a logon SID of its own, which the LSA
	// adds none of once groups are asked for, and the service SID, enabled and an owner and
	// not mandatory, as a service carries it. In that order: a service SID that is the
	// first NT AUTHORITY SID asked for is refused as access denied.
	logonSID, err := newLogonSID()
	if err != nil {
		return 0, err
	}

	groups := struct {
		GroupCount uint32
		Groups     [2]windows.SIDAndAttributes
	}{GroupCount: 2}
	groups.Groups[0] = windows.SIDAndAttributes{
		Sid: logonSID,
		Attributes: windows.SE_GROUP_MANDATORY | windows.SE_GROUP_ENABLED_BY_DEFAULT |
			windows.SE_GROUP_ENABLED | windows.SE_GROUP_LOGON_ID,
	}
	groups.Groups[1] = windows.SIDAndAttributes{
		Sid:        sid,
		Attributes: windows.SE_GROUP_ENABLED | windows.SE_GROUP_OWNER,
	}

	user, _ := windows.UTF16PtrFromString("LocalService")
	domain, _ := windows.UTF16PtrFromString("NT AUTHORITY")

	var logon windows.Token

	r, _, err := procLogonUserExExW.Call(
		uintptr(unsafe.Pointer(user)), uintptr(unsafe.Pointer(domain)), 0,
		logon32LogonService, logon32ProviderDefault,
		uintptr(unsafe.Pointer(&groups)), uintptr(unsafe.Pointer(&logon)), 0, 0, 0, 0)
	if r == 0 {
		return 0, fmt.Errorf("LogonUserExExW: %w", err)
	}
	defer logon.Close()

	return restrictToken(logon, sid)
}

// newLogonSID is S-1-5-5-X-Y, for a locally unique id drawn for it: a logon SID no other
// token carries.
func newLogonSID() (*windows.SID, error) {
	var luid windows.LUID

	if r, _, err := procAllocateLocallyUniqueID.Call(uintptr(unsafe.Pointer(&luid))); r == 0 {
		return nil, fmt.Errorf("AllocateLocallyUniqueId: %w", err)
	}

	return windows.StringToSid(fmt.Sprintf("S-1-5-5-%d-%d", uint32(luid.HighPart), luid.LowPart))
}

// restrictToken is tok with every privilege but SeChangeNotify removed -- removed, not
// disabled, so the process it starts cannot enable one again -- with sid as the owner of
// what that process creates, where tok carries sid as a group it may own with, and a
// default DACL that names only SYSTEM and sid.
func restrictToken(tok windows.Token, sid *windows.SID) (windows.Token, error) {
	var restricted windows.Token

	r, _, err := procCreateRestrictedToken.Call(uintptr(tok), disableMaxPrivilege,
		0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted)))
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", err)
	}

	// The SID owns what anchord creates, rather than LOCAL SERVICE, whose every other
	// process would otherwise have an owner's rights on it.
	//
	// Best effort, and not a reason to give up the drop: localServiceToken adds the SID with
	// SE_GROUP_OWNER, so this holds for the token anchord is started with, and where it did
	// not, what the default DACL below grants SYSTEM and the SID alone still bounds what the
	// owner could do. Every drop that fails runs anchord as SYSTEM instead, which would trade
	// this narrower gap for a wider one.
	owner := struct{ Owner *windows.SID }{sid}
	_ = windows.SetTokenInformation(restricted, windows.TokenOwner,
		(*byte)(unsafe.Pointer(&owner)), uint32(unsafe.Sizeof(owner)))

	dacl, err := aclFromSDDL("D:(A;;GA;;;SY)(A;;GA;;;" + sid.String() + ")")
	if err == nil {
		info := struct{ DefaultDacl *windows.ACL }{dacl}
		err = windows.SetTokenInformation(restricted, windows.TokenDefaultDacl,
			(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	}

	if err != nil {
		restricted.Close()

		return 0, fmt.Errorf("set the token's default DACL: %w", err)
	}

	return restricted, nil
}

// enablePrivileges turns on, in this process's own token, what logging another account on
// and starting a process as it take. SYSTEM holds all three.
func enablePrivileges(names ...string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()

	for _, name := range names {
		var luid windows.LUID

		n, _ := windows.UTF16PtrFromString(name)
		if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}

		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}

		// One this process does not hold is not an error here: the logon that needs it
		// refuses, naming it, and anchord runs as the supervisor instead.
		if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}

	return nil
}

func aclFromSDDL(sddl string) (*windows.ACL, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}

	dacl, _, err := sd.DACL()

	return dacl, err
}

// smoke starts anchord -h under the token once for each set: a token the system will not
// start it under -- a window station it may not open, a policy -- says so here, and
// anchord runs as SYSTEM, as it always has.
func (s *Supervisor) smoke(ctx context.Context, p Privilege) error {
	key := s.tools.SetID
	if s.drop.smoked[key] {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.tools.Anchord, "-h")
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = s.procAttrFor(p)
	cmd.Env = anchordEnv(p, "")

	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("anchord -h as LOCAL SERVICE: %w\n%s", err, strings.TrimSpace(string(out)))
	}

	if s.drop.smoked == nil {
		s.drop.smoked = map[string]bool{}
	}

	s.drop.smoked[key] = true

	return nil
}

// procAttrFor is anchord's process attributes: its own process group, and for the
// account the token, with a process and thread that SYSTEM, Administrators and the
// service SID may open and nothing else that runs as LOCAL SERVICE may.
func (s *Supervisor) procAttrFor(p Privilege) *syscall.SysProcAttr {
	attr := procAttr()

	if !p.Account || s.drop.token == 0 {
		return attr
	}

	attr.Token = syscall.Token(s.drop.token)

	if s.drop.sd == nil {
		sid, err := confluxSID()
		if err != nil {
			return attr
		}

		sd, err := windows.SecurityDescriptorFromString(
			"O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + sid.String() + ")(A;;RC;;;OW)")
		if err != nil {
			return attr
		}

		s.drop.sd = sd
	}

	attr.ProcessAttributes = securityAttributes(s.drop.sd)
	attr.ThreadAttributes = securityAttributes(s.drop.sd)

	return attr
}

// securityAttributes points at sd, which the caller keeps alive for as long as the
// attributes may be read.
func securityAttributes(sd *windows.SECURITY_DESCRIPTOR) *syscall.SecurityAttributes {
	return &syscall.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		SecurityDescriptor: uintptr(unsafe.Pointer(sd)),
	}
}

// releaseDrop closes the token once the process it was for has started with it.
func (s *Supervisor) releaseDrop() {
	if s.drop.token != 0 {
		s.drop.token.Close()
		s.drop.token = 0
	}

	s.drop.sd = nil
}

func startProcess(cmd *exec.Cmd, _ Privilege, _ <-chan struct{}) error { return cmd.Start() }

// freshDaemonRun makes anchord's run directory afresh: the service SID's, with its rights
// set as it is created and never propagated over anything the account wrote; SYSTEM's and
// Administrators' alone for a SYSTEM anchord.
func (s *Supervisor) freshDaemonRun(p Privilege) error {
	dir := s.Dirs.DaemonRun()

	if err := os.RemoveAll(dir); err != nil {
		return err
	}

	return makeAnchorDir(dir, p)
}

// killLeftovers is the job's on Windows: each anchord has one of its own, closed when it
// is gone, which ends everything it started.
func (s *Supervisor) killLeftovers() {}

// makeAnchorDir creates path for p's identity, with its security descriptor set as it is
// created.
func makeAnchorDir(path string, p Privilege) error {
	if !p.Account {
		if err := os.Mkdir(path, 0o700); err != nil {
			return err
		}

		return paths.Restrict(path, true)
	}

	ssid, err := confluxSID()
	if err != nil {
		return err
	}

	sid := ssid.String()
	sddl := "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;" + dirOwnRights + ";;;" + sid + ")" +
		"(A;OICIIO;FA;;;" + sid + ")(A;OICI;RC;;;OW)"

	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}

	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}

	return windows.CreateDirectory(name, &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	})
}

// anchorDirFor reports whether path is the directory p's identity is given.
func anchorDirFor(path string, p Privilege) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() {
		return false
	}

	return !p.Account || grantsServiceSID(path)
}

func grantsServiceSID(path string) bool {
	sid, err := confluxSID()
	if err != nil {
		return false
	}

	sd, err := paths.SecurityInfo(path, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}

	dacl, _, err := sd.DACL()

	return err == nil && hasACE(dacl, sid)
}

func hasACE(dacl *windows.ACL, sid *windows.SID) bool {
	if dacl == nil {
		return false
	}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}

		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			return true
		}
	}

	return false
}

// grantSID adds sid to path's DACL with access, on that object alone. Only ever on what
// SYSTEM and Administrators alone can write -- the set directory, anchord.exe, the
// daemon's configuration -- so nothing is propagated over anything the account wrote.
func grantSID(path string, sid *windows.SID, access windows.ACCESS_MASK) error {
	sd, err := paths.SecurityInfo(path, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}

	if hasACE(dacl, sid) {
		return nil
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
		return err
	}

	return paths.SetSecurityInfo(path,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, acl)
}

// ownFile has nothing to do: a file created in the account's directory inherits its
// grant, and is owned by the SID the token names.
func ownFile(*os.File, Privilege) error { return nil }

func checkDataDir(dir string, p Privilege) error {
	var extra *windows.SID
	if p.Account {
		sid, err := confluxSID()
		if err != nil {
			return fmt.Errorf("could not form the service's SID: %w", err)
		}

		extra = sid
	}

	return config.CheckDataDirWithSID(dir, extra)
}

// FILE_WRITE_DATA (0x0002) is FILE_ADD_FILE and FILE_APPEND_DATA (0x0004) is FILE_ADD_SUBDIRECTORY.
const dataDirRequiredAccess = uint32(windows.FILE_TRAVERSE | windows.FILE_LIST_DIRECTORY | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA)

func checkDataDirAccess(dir string, p Privilege) error {
	if !p.Account {
		return nil
	}

	svcSID, err := confluxSID()
	if err != nil {
		return fmt.Errorf("could not form the service's SID: %w", err)
	}

	lsSID, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		return fmt.Errorf("could not form LOCAL SERVICE SID: %w", err)
	}

	sd, err := paths.SecurityInfo(dir, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read DACL on %s: %w", dir, err)
	}

	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("directory %s has no readable DACL for %s", dir, p.As)
	}

	if !daclAllowsAccess(dacl, dataDirRequiredAccess, svcSID, lsSID) {
		return fmt.Errorf("directory %s does not grant write and traverse access to %s (service SID %s); grant access or choose another --data-dir",
			dir, p.As, svcSID)
	}

	return nil
}

// expandDirAccess maps generic access bits to their directory-specific equivalents.
func expandDirAccess(mask uint32) uint32 {
	if mask&windows.GENERIC_ALL != 0 {
		mask |= windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_GENERIC_EXECUTE
	}

	if mask&windows.GENERIC_WRITE != 0 {
		mask |= windows.FILE_GENERIC_WRITE
	}

	if mask&windows.GENERIC_EXECUTE != 0 {
		mask |= windows.FILE_GENERIC_EXECUTE
	}

	if mask&windows.GENERIC_READ != 0 {
		mask |= windows.FILE_GENERIC_READ
	}

	return mask
}

// localServiceGroupSIDs returns the well-known group SIDs carried by localServiceToken so
// deny ACEs targeting any of them are evaluated against the token.
var localServiceGroupSIDs = sync.OnceValues(func() ([]*windows.SID, error) {
	types := []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid,             // S-1-1-0 (Everyone)
		windows.WinAuthenticatedUserSid, // S-1-5-11 (Authenticated Users)
		windows.WinServiceSid,           // S-1-5-6 (SERVICE)
		windows.WinLocalSid,             // S-1-2-0 (LOCAL)
		windows.WinBuiltinUsersSid,      // S-1-5-32-545 (BUILTIN\Users)
	}

	out := make([]*windows.SID, 0, len(types))
	for _, t := range types {
		sid, err := windows.CreateWellKnownSid(t)
		if err != nil {
			return nil, err
		}

		out = append(out, sid)
	}

	return out, nil
})

func sidMatchesAny(sid *windows.SID, targets []*windows.SID) bool {
	for _, target := range targets {
		if target != nil && sid.Equals(target) {
			return true
		}
	}

	return false
}

// daclAllowsAccess evaluates dacl in ACE order (skipping INHERIT_ONLY_ACE entries) and
// reports whether the combined matching ACEs for sids grant every bit in want without a
// preceding matching deny ACE (for sids or localServiceToken's well-known groups)
// overriding them. Unsupported deny ACE types and GetAce errors fail closed.
func daclAllowsAccess(dacl *windows.ACL, want uint32, sids ...*windows.SID) bool {
	if dacl == nil {
		return false
	}

	denyGroups, err := localServiceGroupSIDs()
	if err != nil {
		return false
	}

	var allowed, denied uint32

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil {
			return false
		}

		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}

		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE, windows.ACCESS_ALLOWED_ACE_TYPE:
		case 0x06, 0x0A, 0x0C: // ACCESS_DENIED_OBJECT, ACCESS_DENIED_CALLBACK, ACCESS_DENIED_CALLBACK_OBJECT
			return false
		default:
			continue
		}

		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		mask := expandDirAccess(uint32(ace.Mask))
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			if sidMatchesAny(sid, sids) || sidMatchesAny(sid, denyGroups) {
				denied |= mask &^ allowed
			}
		} else if sidMatchesAny(sid, sids) {
			allowed |= mask &^ denied
		}
	}

	return allowed&want == want
}

// writeDaemonFile writes anchord's -config: SYSTEM's and Administrators', and readable by
// the service SID when anchord runs as its account.
func writeDaemonFile(path string, data []byte, p Privilege) error {
	if err := config.WriteFileAtomic(path, data, 0o600); err != nil {
		return err
	}

	if !p.Account {
		return nil
	}

	sid, err := confluxSID()
	if err != nil {
		return err
	}

	return grantSID(path, sid, windows.FILE_GENERIC_READ)
}
