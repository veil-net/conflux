//go:build linux

package daemon

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// routerRecordDir is the directory anchor keeps its Linux router record in
// (/run/anchor-router/record). Overridden only in tests.
var routerRecordDir = "/run/anchor-router"

const routerRecordName = "record"

// prepareRouterRecord ensures routerRecordDir exists and belongs to p's account whenever a
// dropped Linux anchord holds CAP_NET_ADMIN (installed or ephemeral), so anchor can persist and
// clean up its crash-recovery router record without root. If a regular record file from an
// earlier root run already sits inside it, its ownership and mode are handed over too, without
// following symlinks. Best-effort: failures warn and never block starting anchord (for instance
// on a read-only /run).
func prepareRouterRecord(p Privilege, report Reporter) {
	if !p.Account || !slices.Contains(p.Caps, capNetAdmin) {
		return
	}

	fi, err := os.Lstat(routerRecordDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(routerRecordDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			report.Warn("could not create %s for %s: %v", routerRecordDir, p.As, err)

			return
		}

		fi, err = os.Lstat(routerRecordDir)
		if err != nil {
			report.Warn("could not inspect %s: %v", routerRecordDir, err)

			return
		}
	case err != nil:
		report.Warn("could not inspect %s: %v", routerRecordDir, err)

		return
	}

	if !fi.IsDir() {
		report.Warn("%s is not a directory; leaving it untouched", routerRecordDir)

		return
	}

	if _, err := ownAs(routerRecordDir, p.UID, p.GID, 0o700); err != nil {
		report.Warn("could not give %s to %s: %v", routerRecordDir, p.As, err)

		return
	}

	// Hand over a pre-existing regular record file (e.g. from a crashed root run) through an
	// os.Root handle and an O_RDONLY|O_NONBLOCK descriptor verified with Lstat + SameFile so
	// symlinks and FIFOs are never followed or blocked on.
	root, err := os.OpenRoot(routerRecordDir)
	if err != nil {
		report.Warn("could not open %s: %v", routerRecordDir, err)

		return
	}
	defer root.Close()

	if rfi, err := root.Stat("."); err != nil || !os.SameFile(fi, rfi) {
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

	f, err := root.OpenFile(routerRecordName, os.O_RDONLY|unix.O_NONBLOCK, 0)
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

	if st, ok := ffi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != p.UID || int(st.Gid) != p.GID {
		if err := f.Chown(p.UID, p.GID); err != nil {
			report.Warn("could not give %s/%s to %s: %v", routerRecordDir, routerRecordName, p.As, err)

			return
		}
	}

	if ffi.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			report.Warn("could not set mode on %s/%s: %v", routerRecordDir, routerRecordName, err)
		}
	}
}

// RemoveRouterRecordDir removes routerRecordDir only if it is empty, ignoring a missing
// directory or a non-empty one (so a crashed router's record is preserved).
func RemoveRouterRecordDir() error {
	err := os.Remove(routerRecordDir)
	if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) {
		return nil
	}

	return err
}
