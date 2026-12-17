//go:build linux

package daemon

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"syscall"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"golang.org/x/sys/unix"
)

// routerRecordDir is the directory anchor keeps its Linux router record in
// (/run/anchor-router/record). Overridden only in tests.
var routerRecordDir = "/run/anchor-router"

// routerRecordRootUID is the UID treated as root when deciding whether an existing
// routerRecordDir and its record file came from an earlier root run. Always 0 in
// production; overridden only in tests running as a non-root user.
var routerRecordRootUID uint32

const routerRecordName = "record"

// prepareRouterRecord ensures routerRecordDir exists and belongs to p's account for an
// installed Linux TUN anchord that holds CAP_NET_ADMIN, so anchor can persist and clean up its
// crash-recovery router record without root. If routerRecordDir was owned by root (e.g. from an
// earlier root run) and holds a root-owned, single-link regular record file, its ownership and
// mode are handed over too, without following symlinks or re-owning files inside an already
// account-owned directory. Best-effort: failures warn and never block starting anchord (for
// instance on a read-only /run).
func prepareRouterRecord(p Privilege, report Reporter) {
	if !p.Account || !slices.Contains(p.Caps, capNetAdmin) {
		return
	}

	created := false
	dirFD, err := os.OpenFile(routerRecordDir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		if mkErr := os.Mkdir(routerRecordDir, 0o700); mkErr == nil {
			created = true
		} else if !errors.Is(mkErr, fs.ErrExist) {
			report.Warn("could not create %s for %s: %v", routerRecordDir, p.As, mkErr)

			return
		}

		dirFD, err = os.OpenFile(routerRecordDir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	}
	if err != nil {
		if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
			report.Warn("%s is not a directory; leaving it untouched", routerRecordDir)
		} else {
			report.Warn("could not open %s: %v", routerRecordDir, err)
		}

		return
	}
	defer dirFD.Close()

	dirFI, err := dirFD.Stat()
	if err != nil {
		report.Warn("could not inspect %s: %v", routerRecordDir, err)

		return
	}

	st, ok := dirFI.Sys().(*syscall.Stat_t)
	if !ok {
		report.Warn("could not inspect owner of %s; leaving it untouched", routerRecordDir)

		return
	}

	if st.Uid != routerRecordRootUID && int(st.Uid) != p.UID {
		report.Warn("%s is owned by uid %d (not root or %s); leaving it untouched", routerRecordDir, st.Uid, p.As)

		return
	}

	wasRoot := st.Uid == routerRecordRootUID

	// Tighten directory mode before any handover or chown so the directory is never exposed
	// under wider or special mode bits, and hand over any root-owned record file while the
	// directory is still root-owned 0700 (never re-owning inside an account-writable directory).
	if dirFI.Mode()&paths.ModeBits != 0o700 {
		if err := dirFD.Chmod(0o700); err != nil {
			report.Warn("could not set mode on %s: %v", routerRecordDir, err)

			return
		}
	}

	if wasRoot && !created {
		handOverRouterRecord(dirFI, p, report)
	}

	if int(st.Uid) != p.UID || int(st.Gid) != p.GID {
		if err := dirFD.Chown(p.UID, p.GID); err != nil {
			report.Warn("could not give %s to %s: %v", routerRecordDir, p.As, err)

			return
		}
	}
}

// handOverRouterRecord hands over a pre-existing root-owned regular record file (e.g. from a
// crashed root run) while routerRecordDir is still root-owned 0700, through an os.Root handle
// and a config.OpenUntrusted descriptor verified with Lstat + SameFile + single link + root
// ownership so symlinks, hard links, FIFOs, and non-root files are never followed, blocked on,
// or re-owned.
func handOverRouterRecord(dirFI fs.FileInfo, p Privilege, report Reporter) {
	root, err := os.OpenRoot(routerRecordDir)
	if err != nil {
		report.Warn("could not open %s: %v", routerRecordDir, err)

		return
	}
	defer root.Close()

	if rfi, err := root.Stat("."); err != nil || !os.SameFile(dirFI, rfi) {
		report.Warn("%s changed while opening; leaving it untouched", routerRecordDir)

		return
	}

	lfi, err := root.Lstat(routerRecordName)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			report.Warn("could not inspect %s/%s: %v", routerRecordDir, routerRecordName, err)
		}

		return
	}

	if !lfi.Mode().IsRegular() {
		report.Warn("%s/%s is not a regular file; leaving it untouched", routerRecordDir, routerRecordName)

		return
	}

	f, err := root.OpenFile(routerRecordName, config.OpenUntrusted, 0)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			report.Warn("could not open %s/%s: %v", routerRecordDir, routerRecordName, err)
		}

		return
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		report.Warn("could not stat %s/%s: %v", routerRecordDir, routerRecordName, err)

		return
	}

	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		report.Warn("%s/%s changed during handoff; leaving it untouched", routerRecordDir, routerRecordName)

		return
	}

	rst, ok := ffi.Sys().(*syscall.Stat_t)
	if !ok || rst.Nlink != 1 || rst.Uid != routerRecordRootUID {
		report.Warn("%s/%s is not a single-link root-owned file; leaving it untouched", routerRecordDir, routerRecordName)

		return
	}

	if ffi.Mode()&paths.ModeBits != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			report.Warn("could not set mode on %s/%s: %v", routerRecordDir, routerRecordName, err)

			return
		}
	}

	if int(rst.Uid) != p.UID || int(rst.Gid) != p.GID {
		if err := f.Chown(p.UID, p.GID); err != nil {
			report.Warn("could not give %s/%s to %s: %v", routerRecordDir, routerRecordName, p.As, err)
		}
	}
}

// RemoveRouterRecordDir removes routerRecordDir only if it is an empty directory, ignoring a
// missing directory or a non-empty one (so a crashed router's record is preserved). Uses rmdir(2)
// directly so a regular file or symlink at routerRecordDir is never unlinked.
func RemoveRouterRecordDir() error {
	err := unix.Rmdir(routerRecordDir)
	if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) {
		return nil
	}

	return err
}
