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
// Every directory and binary is verified to belong to root and changed through an open
// descriptor via ownDirAs and ownFileAs (symlink chains bounded and checked hop-by-hop
// for the root and run directory; no symlinks followed for libexec or anchord). A pair in
// memory is no file of the root's: the account runs it through its own descriptor.
func (s *Supervisor) grantTraverse(p Privilege) error {
	for _, dir := range []string{s.Dirs.Root, s.Dirs.RunDir()} {
		if _, err := ownAs(dir, 0, p.GID, 0o710); err != nil {
			return err
		}
	}

	if s.tools.Dir == "" {
		return nil
	}

	for _, dir := range []string{s.Dirs.Libexec(), s.tools.Dir} {
		if _, err := ownDirAs(dir, 0, p.GID, 0o710, false); err != nil {
			return err
		}
	}

	changed, err := ownFileAs(s.tools.Anchord, 0, p.GID, 0o750)

	// Its owner and mode are in the record of the pair held to this build's bytes, which Intact
	// took this start: recorded again, so the next start takes the pair on a stat as well.
	if changed {
		s.tools.Reverified()
	}

	return err
}

// ownAs gives directory path (or a directory a uid-owned symlink points to) to uid and gid
// at mode through a single open directory descriptor, changing only what differs, and says
// whether it changed anything.
func ownAs(path string, uid, gid int, mode fs.FileMode) (bool, error) {
	return ownDirAs(path, uid, gid, mode, true)
}

// maxSymlinkHops bounds hop-by-hop symlink resolution in ownDirAs.
const maxSymlinkHops = 16

// ownDirAs gives directory path to uid and gid at mode through a single open directory
// descriptor. When followSymlink is true, symlinks are resolved hop-by-hop (up to
// maxSymlinkHops) requiring every intermediate symlink and the final target directory to
// belong to uid; otherwise a symlink is refused without following it.
func ownDirAs(path string, uid, gid int, mode fs.FileMode, followSymlink bool) (bool, error) {
	cur := path
	if followSymlink {
		for hops := 0; ; hops++ {
			lfi, err := os.Lstat(cur)
			if err != nil {
				return false, err
			}

			if lfi.Mode()&os.ModeSymlink == 0 {
				break
			}

			if hops >= maxSymlinkHops {
				return false, fmt.Errorf("too many symlinks resolving %s: %w", path, syscall.ELOOP)
			}

			st, ok := lfi.Sys().(*syscall.Stat_t)
			if !ok || int(st.Uid) != uid {
				return false, fmt.Errorf("symlink %s is not owned by uid %d", cur, uid)
			}

			target, err := os.Readlink(cur)
			if err != nil {
				return false, err
			}

			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}

			cur = target
		}
	}

	fd, err := unix.Open(cur, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}

	f := os.NewFile(uintptr(fd), cur)
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return false, err
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false, fmt.Errorf("read ownership of %s: no ownership on this filesystem", cur)
	}

	if int(st.Uid) != uid {
		return false, fmt.Errorf("%s belongs to uid %d, want uid %d", cur, st.Uid, uid)
	}

	return ownFD(f, fi, uid, gid, mode)
}

// ownFileAs gives regular file path to uid and gid at mode through a single open descriptor
// without following symlinks, verifying it belongs to uid and changing only what differs.
func ownFileAs(path string, uid, gid int, mode fs.FileMode) (bool, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}

	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return false, err
	}

	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false, fmt.Errorf("read ownership of %s: no ownership on this filesystem", path)
	}

	if int(st.Uid) != uid {
		return false, fmt.Errorf("%s belongs to uid %d, want uid %d", path, st.Uid, uid)
	}

	return ownFD(f, fi, uid, gid, mode)
}

// ownFD gives an open descriptor to uid and gid at mode, changing only what differs.
func ownFD(f *os.File, fi fs.FileInfo, uid, gid int, mode fs.FileMode) (bool, error) {
	changed := false

	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid || int(st.Gid) != gid {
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
			remedy := fmt.Sprintf("chown %s %s", p.As, dir)
			switch {
			case int(st.Uid) == p.UID:
				remedy = fmt.Sprintf("chmod u+rwx %s", dir)
			case (mode>>6)&0o7 != 0o7:
				remedy = fmt.Sprintf("chown %s %s && chmod u+rwx %s", p.As, dir, dir)
			}

			return fmt.Errorf("is not accessible (rwx) to %s (mode %04o, owner %d:%d); run '%s' or choose another --data-dir",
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
