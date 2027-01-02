//go:build !windows

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/veil-net/conflux/internal/account"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"golang.org/x/sys/unix"
)

// dropState is what the platform keeps between starts: the grants anchord -h has run under.
type dropState struct {
	smoked map[string]bool
}

// workDir is where anchord runs: nowhere of anybody's, so a relative path resolves to
// nothing private.
const workDir = "/"

// account is the account anchord is handed to: the installation's, or an ephemeral run's
// own.
func (s *Supervisor) account() string {
	if s.ephemeral {
		return account.EphemeralName()
	}

	return account.Name()
}

// canDrop says what keeps this supervisor from handing anchord to an account at all, before
// anything is done for it, or "": it is root, and on Linux holds what handing over takes,
// with what p asks for that it does not hold taken out of p (canGive).
func canDrop(p *Privilege) string {
	if os.Geteuid() != 0 {
		return "the supervisor is not root, so there is no other account it could give anchord"
	}

	return canGive(p)
}

// dropTo settles whether the supervisor can hand anchord to the account canDrop allowed, and
// fills in which account that is. "" is yes; anything else is why not.
func (s *Supervisor) dropTo(ctx context.Context, p *Privilege) string {
	a, err := account.EnsureNamed(s.account())
	if err != nil {
		s.report().Warn("%v", err)

		return "the account it runs as could not be used: " + firstLine(err)
	}

	p.As, p.UID, p.GID = a.Name, a.UID, a.GID

	if err := s.grantTraverse(*p); err != nil {
		s.report().Warn("%v", err)

		return "could not let " + a.Name + " reach anchord: " + firstLine(err)
	}

	if err := s.smoke(ctx, *p); err != nil {
		if ctx.Err() == nil {
			s.report().Warn("%v", err)
		}

		return a.Name + " cannot run anchord on this host: " + firstLine(err)
	}

	// Last, once the account is known to run anchord, so a drop that fails above leaves the
	// devices as they were.
	if p.BPF == BPFOwn {
		if err := grantBPF(a.GID); err != nil {
			s.report().Warn("could not give %s read access to /dev/bpf*: %v", a.Name, err)

			return "could not give " + a.Name + " read access to /dev/bpf*, which observing needs: " + firstLine(err)
		}
	}

	return ""
}

// grantTraverse lets the account pass through the root and its run directory, which list
// nothing to it, to the one binary in them it runs and the socket directory it serves.
// The root is traversed once and every directory and binary beneath it is opened relative
// to that descriptor without following symlinks for libexec, the tool set, or anchord
// (symlink chains bounded and checked hop-by-hop for the root and run directory). A pair
// in memory is no file of the root's: the account runs it through its own descriptor.
func (s *Supervisor) grantTraverse(p Privilege) error {
	return s.grantTraverseAs(p, 0)
}

func (s *Supervisor) grantTraverseAs(p Privilege, uid int) error {
	rootFile, rootInfo, err := openDirAt(-1, s.Dirs.Root, uid, true)
	if err != nil {
		return err
	}
	defer func() { _ = rootFile.Close() }()

	if _, err := ownFD(rootFile, rootInfo, uid, p.GID, 0o710); err != nil {
		return err
	}

	runDir := s.Dirs.RunDir()
	if filepath.Dir(runDir) == s.Dirs.Root {
		runFile, runInfo, err := openDirAt(int(rootFile.Fd()), filepath.Base(runDir), uid, true)
		if err != nil {
			return err
		}
		_, err = ownFD(runFile, runInfo, uid, p.GID, 0o710)
		_ = runFile.Close()
		if err != nil {
			return err
		}
	} else if _, err := ownDirAs(runDir, uid, p.GID, 0o710, true); err != nil {
		return err
	}

	if s.tools.Dir == "" {
		return nil
	}

	libexec := s.Dirs.Libexec()
	relDir, relDirErr := filepath.Rel(libexec, s.tools.Dir)
	relBin, relBinErr := filepath.Rel(s.tools.Dir, s.tools.Anchord)

	var changed bool
	if filepath.Dir(libexec) == s.Dirs.Root &&
		relDirErr == nil && relBinErr == nil &&
		isSingleChild(relDir) && isSingleChild(relBin) {
		changed, err = ownToolsAt(int(rootFile.Fd()), filepath.Base(libexec), libexec, relDir, s.tools.Dir, relBin, s.tools.Anchord, uid, p.GID)
	} else {
		for _, dir := range []string{libexec, s.tools.Dir} {
			if _, err = ownDirAs(dir, uid, p.GID, 0o710, false); err != nil {
				return err
			}
		}

		changed, err = ownFileAs(s.tools.Anchord, uid, p.GID, 0o750)
	}

	// Its owner and mode are in the record of the pair held to this build's bytes, which Intact
	// took this start: recorded again, so the next start takes the pair on a stat as well.
	if changed {
		s.tools.Reverified()
	}

	return err
}

func isSingleChild(rel string) bool {
	return rel != "" && rel != "." && rel != ".." && !strings.ContainsRune(rel, filepath.Separator)
}

func ownDirChild(parentFD int, name, fullPath string, uid, gid int, mode fs.FileMode) (*os.File, error) {
	fd, err := unix.Openat(parentFD, name, dirOpenFlags, 0)
	if err != nil {
		return nil, err
	}

	f := os.NewFile(uintptr(fd), fullPath)

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()

		return nil, err
	}

	if _, err := ownFD(f, fi, uid, gid, mode); err != nil {
		_ = f.Close()

		return nil, err
	}

	return f, nil
}

func ownToolsAt(rootFD int, binName, libexec, setName, setDir, anchordName, anchordPath string, uid, gid int) (bool, error) {
	binFile, err := ownDirChild(rootFD, binName, libexec, uid, gid, 0o710)
	if err != nil {
		return false, err
	}
	defer func() { _ = binFile.Close() }()

	setFile, err := ownDirChild(int(binFile.Fd()), setName, setDir, uid, gid, 0o710)
	if err != nil {
		return false, err
	}
	defer func() { _ = setFile.Close() }()

	return ownFileAt(int(setFile.Fd()), anchordName, anchordPath, uid, gid, 0o750)
}

// maxSymlinkHops bounds hop-by-hop symlink resolution in openDirAt.
const maxSymlinkHops = 16

const dirOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func splitDirComponents(path string) []string {
	var out []string
	for part := range strings.SplitSeq(path, "/") {
		if part != "" && part != "." {
			out = append(out, part)
		}
	}

	return out
}

func readlinkAt(dirFD int, name string) (string, error) {
	for size := 256; ; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(dirFD, name, buf)
		if err != nil {
			return "", err
		}

		if n < len(buf) {
			return string(buf[:n]), nil
		}

		if size >= 1<<16 {
			return "", syscall.ENAMETOOLONG
		}
	}
}

// openDirAt opens directory path relative to startFD (or "/" when absolute, "." when
// startFD < 0) component-by-component with openat(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC).
// When followSymlink is true, symlinks are resolved hop-by-hop relative to the current
// directory descriptor so trailing slashes and ".." across symlinked parents follow kernel
// semantics. When followSymlink is false, a symlink at the leaf is refused without following
// it, while ancestor symlinks are still verified and traversed. All symlinks (including
// root-owned ancestors) count toward maxSymlinkHops to prevent cycles. On non-final
// components, root-owned ancestor symlinks (e.g. /var -> private/var) are permitted when
// uid != 0; the final target symlink and directory must belong to uid. startFD is borrowed
// and never closed by openDirAt.
func openDirAt(startFD int, path string, uid int, followSymlink bool) (*os.File, fs.FileInfo, error) {
	if path == "" {
		return nil, nil, syscall.ENOENT
	}

	var (
		curFD   int
		ownsCur bool
		err     error
	)

	switch {
	case filepath.IsAbs(path):
		curFD, err = unix.Open("/", dirOpenFlags, 0)
		ownsCur = true
	case startFD >= 0:
		curFD = startFD
		ownsCur = false
	default:
		curFD, err = unix.Open(".", dirOpenFlags, 0)
		ownsCur = true
	}

	if err != nil {
		return nil, nil, err
	}

	defer func() {
		if ownsCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	rest := splitDirComponents(path)
	hops := 0

	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]

		nextFD, openErr := unix.Openat(curFD, name, dirOpenFlags, 0)
		if openErr == nil {
			if ownsCur {
				_ = unix.Close(curFD)
			}
			curFD = nextFD
			ownsCur = true

			continue
		}

		if name == ".." || (!errors.Is(openErr, syscall.ELOOP) && !errors.Is(openErr, syscall.ENOTDIR) && !errors.Is(openErr, syscall.EMLINK)) {
			return nil, nil, openErr
		}

		if !followSymlink && len(rest) == 0 {
			return nil, nil, openErr
		}

		var st unix.Stat_t
		if err := unix.Fstatat(curFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, nil, openErr
		}

		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			return nil, nil, openErr
		}

		strictUID := len(rest) == 0
		if int(st.Uid) != uid && (strictUID || uid == 0 || st.Uid != 0) {
			return nil, nil, fmt.Errorf("symlink %s (%s) is not owned by uid %d", path, name, uid)
		}

		hops++

		if hops > maxSymlinkHops {
			return nil, nil, fmt.Errorf("too many symlinks resolving %s: %w", path, syscall.ELOOP)
		}

		target, err := readlinkAt(curFD, name)
		if err != nil {
			return nil, nil, err
		}

		if strings.HasPrefix(target, "/") {
			rootFD, err := unix.Open("/", dirOpenFlags, 0)
			if err != nil {
				return nil, nil, err
			}

			if ownsCur {
				_ = unix.Close(curFD)
			}
			curFD = rootFD
			ownsCur = true
		}

		rest = append(splitDirComponents(target), rest...)
	}

	if !ownsCur {
		dupFD, err := unix.FcntlInt(uintptr(curFD), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, nil, err
		}
		curFD = dupFD
		ownsCur = true
	}

	f := os.NewFile(uintptr(curFD), path)
	curFD = -1

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()

		return nil, nil, err
	}

	return f, fi, nil
}

// ownDirAs gives directory path to uid and gid at mode through a single open directory
// descriptor obtained via openDirAt. On non-final components, root-owned ancestor symlinks
// (e.g. /var -> private/var) are allowed when uid != 0; all symlinks count toward
// maxSymlinkHops to prevent cycles. When followSymlink is false, a symlink at the leaf is
// refused while ancestor symlinks are still verified and traversed.
func ownDirAs(path string, uid, gid int, mode fs.FileMode, followSymlink bool) (bool, error) {
	f, fi, err := openDirAt(-1, path, uid, followSymlink)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	return ownFD(f, fi, uid, gid, mode)
}

// ownFileAs gives regular file path to uid and gid at mode through a single open descriptor
// without following symlinks, verifying it belongs to uid and changing only what differs.
func ownFileAs(path string, uid, gid int, mode fs.FileMode) (bool, error) {
	return ownFileAt(unix.AT_FDCWD, path, path, uid, gid, mode)
}

func ownFileAt(dirFD int, name, fullPath string, uid, gid int, mode fs.FileMode) (bool, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}

	f := os.NewFile(uintptr(fd), fullPath)
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return false, err
	}

	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", fullPath)
	}

	return ownFD(f, fi, uid, gid, mode)
}

// ownFD verifies an open descriptor belongs to uid, then gives it to uid and gid at mode,
// changing only what differs.
func ownFD(f *os.File, fi fs.FileInfo, uid, gid int, mode fs.FileMode) (bool, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false, fmt.Errorf("read ownership of %s: no ownership on this filesystem", f.Name())
	}

	if int(st.Uid) != uid {
		return false, fmt.Errorf("%s belongs to uid %d, want uid %d", f.Name(), st.Uid, uid)
	}

	changed := false

	if int(st.Gid) != gid {
		if err := f.Chown(uid, gid); err != nil {
			return false, err
		}

		changed = true
	}

	if fi.Mode()&paths.ModeBits != mode {
		if err := f.Chmod(mode); err != nil {
			return changed, err
		}

		return true, nil
	}

	return changed, nil
}

// ownStat gives a regular file the caller already Lstat'd to uid and gid at mode, changing
// only what differs.
func ownStat(path string, fi fs.FileInfo, uid, gid int, mode fs.FileMode) (bool, error) {
	changed := false

	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid || int(st.Gid) != gid {
		if err := os.Lchown(path, uid, gid); err != nil {
			return false, err
		}

		changed = true
	}

	if fi.Mode()&paths.ModeBits != mode {
		if err := os.Chmod(path, mode); err != nil {
			return changed, err
		}

		return true, nil
	}

	return changed, nil
}

// smoke runs anchord -h as the account once for each set and each grant, so that a host
// that will not let the account run it -- a root it cannot pass through, a filesystem
// mounted noexec for it, a user namespace with no uid for it, a policy -- says so before
// the start that depends on it, and anchord runs as the supervisor instead.
func (s *Supervisor) smoke(ctx context.Context, p Privilege) error {
	key := fmt.Sprint(s.tools.SetID, p.UID, p.GID, p.Groups, p.Caps, p.NoNewPrivs)
	if s.drop.smoked[key] {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.tools.Anchord, "-h")
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = s.procAttrFor(p)
	cmd.Env = anchordEnv(p, "")
	cmd.Dir = workDir

	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out

	err := startProcess(cmd, p, nil)
	if err == nil {
		err = cmd.Wait()
	}

	if err != nil {
		if s.tools.Dir != "" {
			if blocker := unsearchable(s.tools.Anchord, p); blocker != "" {
				return fmt.Errorf("%s cannot pass through %s to run anchord: %w", p.As, blocker, err)
			}
		}

		return fmt.Errorf("anchord -h as %s: %w\n%s", p.As, err, strings.TrimSpace(out.String()))
	}

	if s.drop.smoked == nil {
		s.drop.smoked = map[string]bool{}
	}

	s.drop.smoked[key] = true

	return nil
}

// modePermFor returns the POSIX rwx triple (0..7) applicable to p for an entry with stat st
// and mode, following POSIX owner -> group (primary or supplementary) -> other precedence.
func modePermFor(st *syscall.Stat_t, mode os.FileMode, p Privilege) os.FileMode {
	perm := mode.Perm()
	switch {
	case int(st.Uid) == p.UID:
		return (perm >> 6) & 0o7
	case int(st.Gid) == p.GID || slices.Contains(p.Groups, int(st.Gid)):
		return (perm >> 3) & 0o7
	default:
		return perm & 0o7
	}
}

// unsearchable is the first directory above path the account may not pass through, or "".
func unsearchable(path string, p Privilege) string {
	dirs := []string{}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
		if dir == filepath.Dir(dir) {
			break
		}
	}

	slices.Reverse(dirs)

	for _, dir := range dirs {
		fi, err := os.Stat(dir)
		if err != nil {
			return dir
		}

		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}

		if modePermFor(st, fi.Mode(), p)&0o1 == 0 {
			return dir
		}
	}

	return ""
}

// procAttrFor is anchord's process attributes for p: its own process group always, and
// for the account its uid, its gid, exactly the supplementary groups decided and no
// others, and on Linux the capabilities.
func (s *Supervisor) procAttrFor(p Privilege) *syscall.SysProcAttr {
	attr := procAttr()

	if !p.Account {
		return attr
	}

	groups := make([]uint32, 0, len(p.Groups))
	for _, g := range p.Groups {
		groups = append(groups, uint32(g))
	}

	attr.Credential = &syscall.Credential{Uid: uint32(p.UID), Gid: uint32(p.GID), Groups: groups}
	withCaps(attr, p.Caps)

	return attr
}

// freshDaemonRun makes anchord's run directory afresh, for p's identity. Nothing of the
// account's is running by now, and the run directory around it is root's, so its name
// cannot be changed under this.
func (s *Supervisor) freshDaemonRun(p Privilege) error {
	dir := s.Dirs.DaemonRun()

	if err := os.RemoveAll(dir); err != nil {
		return err
	}

	return makeAnchorDir(dir, p)
}

// killLeftovers ends whatever runs as the account, which only an anchord that ran as it,
// or something it started, can be: one that left anchord's process group outlives it, and
// could hold the socket's lock, or its name, against the next.
func (s *Supervisor) killLeftovers() {
	if os.Geteuid() != 0 {
		return
	}

	a, err := account.LookupNamed(s.account())
	if err != nil || a == nil {
		return
	}

	if err := account.Kill(a.UID); err != nil {
		s.report().Warn("%v", err)
	}
}

// anchorDirFor reports whether path is a directory, not a link, of p's identity.
func anchorDirFor(path string, p Privilege) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() {
		return false
	}

	want := os.Geteuid()
	if p.Account {
		want = p.UID
	}

	st, ok := fi.Sys().(*syscall.Stat_t)

	return ok && int(st.Uid) == want
}

// makeAnchorDir creates path for p's identity. Its parent is a root-only directory
// (the root or run/), so it is given away by its name.
func makeAnchorDir(path string, p Privilege) error {
	if err := os.Mkdir(path, 0o700); err != nil {
		return err
	}

	if p.Account {
		return os.Lchown(path, p.UID, p.GID)
	}

	return nil
}

// ownFile gives an open file to p's identity, through its descriptor.
func ownFile(f *os.File, p Privilege) error {
	if !p.Account {
		return nil
	}

	return f.Chown(p.UID, p.GID)
}

// owner is the uid and gid anchord's own files are written for: the account's, or -1 to
// leave them the supervisor's.
func owner(p Privilege) (uid, gid int) {
	if !p.Account {
		return -1, -1
	}

	return p.UID, p.GID
}

func checkDataDir(dir string, p Privilege) error {
	return config.CheckDataDir(dir, dataAllowedUID(p))
}

func dataAllowedUID(p Privilege) int {
	if p.Account {
		return p.UID
	}

	return os.Geteuid()
}

func checkDataDirAccess(dir string, p Privilege) error {
	if !p.Account {
		return nil
	}

	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("must not be a symlink")
	}

	if !fi.IsDir() {
		return errors.New("is not a directory")
	}

	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		mode := fi.Mode().Perm()
		if modePermFor(st, fi.Mode(), p)&0o7 != 0o7 {
			qAs := config.ShellWord(p.As)
			qDir := config.ShellWord(dir)
			remedy := fmt.Sprintf("chown %s %s", qAs, qDir)
			switch {
			case int(st.Uid) == p.UID:
				remedy = fmt.Sprintf("chmod u+rwx %s", qDir)
			case (mode>>6)&0o7 != 0o7:
				remedy = fmt.Sprintf("chown %s %s && chmod u+rwx %s", qAs, qDir, qDir)
			}

			return fmt.Errorf("is not accessible (rwx) to %s (mode %04o, owner %d:%d); run %s or choose another --data-dir",
				p.As, mode, st.Uid, st.Gid, remedy)
		}
	}

	if blocker := unsearchable(dir, p); blocker != "" {
		return fmt.Errorf("ancestor directory %s is not traversable (+x) by %s; grant execute permission or choose another --data-dir",
			blocker, p.As)
	}

	return nil
}

// releaseDrop is nothing to release here.
func (s *Supervisor) releaseDrop() {}

// writeDaemonFile writes anchord's -config for p's identity: 0600 and its own, given on
// the descriptor before the rename, so it is never readable to anybody else.
func writeDaemonFile(path string, data []byte, p Privilege) error {
	uid, gid := owner(p)

	return config.WriteFileAtomicAs(path, data, 0o600, uid, gid)
}
