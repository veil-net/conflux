// Package libexec puts the embedded anchor pair on disk so it can be run.
//
// The directory is content-addressed: <root>/bin/<setID>/, where setID names both
// binaries and the platform. That one decision removes four separate problems at
// once. An upgraded conflux writes a new directory instead of over the file a
// running anchord has open, so there is no ETXTBSY on Unix and no sharing violation
// on Windows. Two conflux processes racing produce the same path. A stale set is
// identifiable and sweepable. And "is it already extracted" is three stats rather
// than a read of fifty-odd megabytes on every invocation: setID is stamped at build time
// (anchor.Digests).
//
// It is emphatically not os.TempDir(), which fails four ways for a service: systemd's
// PrivateTmp= gives the service a different /tmp than the CLI, so each extracts a
// copy the other cannot see; /tmp is noexec on hardened hosts; systemd-tmpfiles
// deletes it under a running daemon; and a LocalSystem service's %TEMP% is
// C:\Windows\Temp.
package libexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/veil-net/conflux/anchor"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// completeMarker is written last. Its presence is what distinguishes a finished
// directory from one a crash left half-written.
const completeMarker = ".complete"

// extractionLock, in the bin directory, is held by whatever extracts a set or discards one.
const extractionLock = ".lock"

// smokeTimeout bounds the one-off check that the extracted binary actually runs.
const smokeTimeout = 10 * time.Second

// Tools are the pair: extracted into Dir, or held in memory (InMemory), where Dir is "".
type Tools struct {
	Dir       string
	Anchord   string
	Anchorctl string
	SetID     string
}

// ErrNoMemoryExec is a pair that cannot be run from memory here.
var ErrNoMemoryExec = errors.New("this system will not run a program from memory")

func unsupportedErr() error {
	return fmt.Errorf(
		"this conflux was built for %s/%s and carries no anchor binaries for it", runtime.GOOS, runtime.GOARCH)
}

// Ensure extracts this build's pair if it is not already there, and returns the
// paths. Idempotent, atomic, and safe against another conflux doing the same thing.
func Ensure(d paths.Dirs) (*Tools, error) {
	if !anchor.Supported {
		return nil, unsupportedErr()
	}

	root := d.Libexec()
	t := toolsIn(d)

	// The hot path: every conflux invocation reaches here, including a bare
	// pass-through, so it is three stats and nothing more.
	if t.complete() {
		return t, nil
	}

	// The directories every other conflux command makes, secured as they are made: on
	// Windows the root takes %ProgramData%'s DACL, which lets Users create folders in it,
	// until something gives it its own, and a pass-through or a status may be the first
	// conflux to run here.
	if err := d.EnsureAll(); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", root, err)
	}

	unlock, err := flock.Acquire(filepath.Join(root, extractionLock))
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Another process may have finished while we waited for the lock.
	if t.complete() {
		return t, nil
	}

	already, err := extract(root, t.Dir, t)
	if err != nil {
		return nil, err
	}

	if !already {
		// A set that will not run is not kept: left whole, the next conflux would take it as done
		// and fail with a bare "permission denied" at every start, where this says why.
		if err := smoke(t); err != nil {
			_ = os.RemoveAll(t.Dir)

			return nil, err
		}

		// Written only after smoke succeeds (while still holding the extraction lock), so
		// lock-free readers never see an unverified extraction.
		marker := fmt.Sprintf("setID %s\nplatform %s/%s\n", t.SetID, runtime.GOOS, runtime.GOARCH)
		if err := config.WriteFileAtomic(filepath.Join(t.Dir, completeMarker), []byte(marker), 0o600); err != nil {
			_ = os.RemoveAll(t.Dir)

			return nil, fmt.Errorf("write the completion marker: %w", err)
		}
	}

	return t, nil
}

// toolsIn is where this build's pair is, or would be, extracted under d.
func toolsIn(d paths.Dirs) *Tools {
	setID := anchor.SetID()

	return toolsAt(filepath.Join(d.Libexec(), setID), setID)
}

// toolsAt is the pair setID names as it is, or would be, written into dir.
func toolsAt(dir, setID string) *Tools {
	return &Tools{
		Dir:       dir,
		Anchord:   filepath.Join(dir, exeName("anchord")),
		Anchorctl: filepath.Join(dir, exeName("anchorctl")),
		SetID:     setID,
	}
}

// ErrNotExtracted is a pair Extracted did not find whole.
var ErrNotExtracted = errors.New("the anchor binaries are not extracted there")

// Extracted is this build's pair under d when a whole extraction of it is there, and
// writes nothing: for a root another process owns -- an ephemeral run's -- which a reader
// must not fill while its owner may be clearing it.
func Extracted(d paths.Dirs) (*Tools, error) {
	if !anchor.Supported {
		return nil, unsupportedErr()
	}

	t := toolsIn(d)
	if !t.complete() {
		return nil, ErrNotExtracted
	}

	return t, nil
}

// ForUsage is an anchorctl to ask what a command takes, for help that must leave nothing
// behind: this build's, extracted under d, where a whole extraction is there and executable;
// otherwise one in memory, where the platform runs one from there (AnchorctlInMemory); and
// otherwise a copy in a private temporary directory, which done removes, and which is the
// account's that asked -- on Windows SYSTEM's and the Administrators' alone, as the extracted
// pair is, would not run for a user who is not elevated. Never d's own directories: help
// making them would make again, after an uninstall, what it removed, 50-odd MB of binaries in
// it, and on Windows, asked by an account that is not an administrator, would leave the root
// that account's, which every later install refuses (EnsureAll).
//
// temporary says which it is: true for the copy, gone once done is called, so a caller must
// wait for it to finish first; false for the extraction or the one in memory, which outlast
// this process -- the one in memory as well, since the kernel opens its file before exec
// closes its descriptor -- and can replace it, and where done does nothing.
func ForUsage(d paths.Dirs) (bin string, done func(), temporary bool, err error) {
	if !anchor.Supported {
		return "", nil, false, unsupportedErr()
	}

	t := toolsIn(d)
	if infos, ok := t.completeInfo(); ok && canExec(t.Anchorctl, infos[1]) {
		return t.Anchorctl, func() {}, false, nil
	}

	if t, err := AnchorctlInMemory(); err == nil {
		return t.Anchorctl, func() {}, false, nil
	}

	dir, err := os.MkdirTemp("", "conflux-usage-")
	if err != nil {
		return "", nil, false, err
	}

	if err := paths.RestrictToOwner(dir, true); err != nil {
		_ = os.RemoveAll(dir)

		return "", nil, false, err
	}

	bin = filepath.Join(dir, exeName("anchorctl"))
	if err := writeExecutable(bin, anchor.Anchorctl(), paths.RestrictToOwner, false); err != nil {
		_ = os.RemoveAll(dir)

		return "", nil, false, err
	}

	return bin, func() { _ = os.RemoveAll(dir) }, true, nil
}

// complete reports whether the directory holds a finished extraction of exactly
// this pair. The sizes are checked as well as the marker, because a truncated write
// that still managed to place the marker is the one failure a marker alone misses.
//
// And on every platform, that each binary is a regular file (never a symlink) written by
// a trusted owner with restricted permissions -- this account or root and mode subset of
// 0750 on anchord and 0700 on anchorctl (executable by owner) on Unix; this account,
// SYSTEM or the Administrators with NoNonAdminWrite on anchord.exe and AdminsAlone on
// anchorctl.exe on Windows -- since a
// set directory is named for content anybody can compute, and one another account made
// first, marker and sizes and all, would otherwise be run as root or SYSTEM. One that
// fails any of this is extracted again.
func (t *Tools) complete() bool {
	_, ok := t.completeInfo()

	return ok
}

func (t *Tools) completeInfo() ([2]os.FileInfo, bool) {
	if _, err := os.Stat(filepath.Join(t.Dir, completeMarker)); err != nil {
		return [2]os.FileInfo{}, false
	}

	fiD, ok := oursInfo(t.Anchord, len(anchor.Anchord()))
	if !ok {
		return [2]os.FileInfo{}, false
	}

	fiC, ok := oursInfo(t.Anchorctl, len(anchor.Anchorctl()))
	if !ok {
		return [2]os.FileInfo{}, false
	}

	return [2]os.FileInfo{fiD, fiC}, true
}

func oursInfo(path string, size int) (os.FileInfo, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(size) || !trustedOwner(path, fi) {
		return nil, false
	}

	return fi, true
}

func extract(root, target string, t *Tools) (bool, error) {
	staging, err := os.MkdirTemp(root, ".staging-*")
	if err != nil {
		return false, fmt.Errorf("create a staging directory in %s: %w", root, err)
	}

	defer os.RemoveAll(staging) // no-op once the rename has moved it

	if err := paths.Restrict(staging, true); err != nil {
		return false, fmt.Errorf("restrict %s: %w", staging, err)
	}

	staged := toolsAt(staging, t.SetID)

	// Side by side: each is its own file and its own fsync, and on a real disk the
	// fsync is most of what an extraction costs.
	var (
		wg     sync.WaitGroup
		ctlErr error
	)

	wg.Go(func() { ctlErr = writeExecutable(staged.Anchorctl, anchor.Anchorctl(), paths.Restrict, true) })

	err = writeExecutable(staged.Anchord, anchor.Anchord(), paths.Restrict, true)

	wg.Wait()

	if err := errors.Join(err, ctlErr); err != nil {
		return false, err
	}

	// Held to this build's bytes already, which are what was just written from it: recorded as
	// the two files are now, restricted and out of quarantine, which the rename keeps, so the
	// supervisor's Intact takes the set on a stat rather than reading back what it wrote.
	staged.Reverified()

	if err := os.Rename(staging, target); err != nil {
		// Another conflux may have won the race between our lock check and here (for
		// example across a network filesystem where the local .lock does not serialize
		// separate hosts).
		if t.complete() {
			return true, nil
		}

		// Or the target exists and is incomplete -- a power cut mid-write, or a
		// truncated binary. Rename will not replace a non-empty directory, so the
		// debris has to go first. Safe here because we hold the lock, and because
		// an incomplete set is by definition one nothing is running from.
		if _, statErr := os.Lstat(target); statErr == nil {
			if rmErr := os.RemoveAll(target); rmErr != nil {
				return false, fmt.Errorf("replace the incomplete extraction at %s: %w", target, rmErr)
			}

			if err := os.Rename(staging, target); err != nil {
				return false, fmt.Errorf("install %s: %w", target, err)
			}

			return false, nil
		}

		return false, fmt.Errorf("install %s: %w", target, err)
	}

	return false, nil
}

// writeExecutable writes one binary and closes it before anyone can exec it, and gives it
// to whoever restrict does: paths.Restrict for the machine's, paths.RestrictToOwner for the
// account's.
//
// The Close is not tidiness. On Linux, exec of a file that is still open for writing
// anywhere in the system fails with ETXTBSY, and a deferred Close inside a loop is
// exactly how that bug is usually written.
func writeExecutable(path string, content []byte, restrict func(string, bool) error, syncFile bool) error {
	prefault(content)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}

	if _, err := f.Write(content); err != nil {
		f.Close()

		return fmt.Errorf("write %s: %w", path, err)
	}

	if syncFile {
		if err := f.Sync(); err != nil {
			f.Close()

			return fmt.Errorf("sync %s: %w", path, err)
		}
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}

	if err := restrict(path, false); err != nil {
		return fmt.Errorf("restrict %s: %w", path, err)
	}

	// macOS marks files written by a quarantined process, and an inherited
	// quarantine on a binary a daemon execs is a dialog nobody will ever see.
	clearQuarantine(path)

	return nil
}

// prefault reads one byte of every page of b, so the embedded binary is mapped in before
// the write that copies it out.
//
// The pair is part of this executable and is paged in on first touch. Touched here, in a
// pass of reads, the kernel maps the pages in batches around each fault; touched by the
// write instead, it takes them one at a time inside the copy, which made a cold extraction
// about half as slow again once nothing read the pair beforehand.
func prefault(b []byte) {
	var x byte

	for i := 0; i < len(b); i += pageSize {
		x ^= b[i]
	}

	touched.Store(uint32(x)) // kept, so the reads cannot be compiled away
}

var (
	pageSize = os.Getpagesize()
	touched  atomic.Uint32
)

// smoke runs the extracted anchorctl once, so that a filesystem which will not
// execute it says so here rather than at the point a daemon fails to start.
func smoke(t *Tools) error {
	ctx, cancel := context.WithTimeout(context.Background(), smokeTimeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, t.Anchorctl, "help").CombinedOutput()
	if err == nil {
		return nil
	}

	// A bare "permission denied" on a 0700 file owned by the caller, a SIGKILL from
	// macOS code-signature rejection, or Windows Defender quarantine (ERROR_VIRUS_*)
	// is the most confusing failure in this whole design, so name what causes it.
	text := strings.TrimSpace(string(out))

	if isExecBlocked(err) {
		if text != "" {
			return fmt.Errorf("%s\n%s", cannotExecute(t.Dir), text)
		}

		return fmt.Errorf("%s (%w)", cannotExecute(t.Dir), err)
	}

	if text != "" {
		return fmt.Errorf("the extracted anchorctl in %s did not run: %w\n%s", t.Dir, err, text)
	}

	return fmt.Errorf("the extracted anchorctl in %s did not run: %w", t.Dir, err)
}

func isExecBlocked(err error) bool {
	if errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "permission denied") {
		return true
	}

	switch runtime.GOOS {
	case "darwin":
		return strings.Contains(err.Error(), "signal: killed")
	case "windows":
		const (
			errVirusInfected = syscall.Errno(225)
			errVirusDeleted  = syscall.Errno(226)
		)

		return errors.Is(err, errVirusInfected) || errors.Is(err, errVirusDeleted)
	default:
		return false
	}
}

// WintunDLL is Windows' driver, which wintun.Ensure places beside anchord in the set
// directory: the one file there that is not this package's.
const WintunDLL = "wintun.dll"

// transientAge is how long something made beside a running supervisor may still be in use,
// rather than left by a crash: a set or a staging directory a newer conflux extracted (Sweep),
// or a temporary file a write is still making, in the root or in the live set.
const transientAge = time.Hour

// Transient reports whether e was modified within transientAge, so may still be in use beside
// a running supervisor rather than left by a crash: the one test of that age, for Sweep and for
// the daemon's tidy of the root alike.
func Transient(e os.DirEntry) bool {
	info, err := e.Info()

	return err == nil && time.Since(info.ModTime()) < transientAge
}

// Sweep keeps the bin directory to what conflux put there: t, with nothing in it but the
// pair, its markers, Windows' driver and a write in progress (tidySet); the extraction lock;
// and a set or a staging directory made in the last transientAge, which a newer conflux
// running a command beside this supervisor -- the first `status` after an upgrade -- may be
// using until the service restarts onto it. Everything else goes: an older set, a crash's staging, and anything
// nothing here wrote.
//
// Only the supervisor calls it, once it holds its own set. Best-effort throughout: a
// directory that will not go is probably in use.
func Sweep(t *Tools) {
	if t == nil || t.Dir == "" {
		return
	}

	root, keep := filepath.Dir(t.Dir), t.SetID

	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}

	for _, e := range entries {
		switch name := e.Name(); {
		case name == keep:
			tidySet(t)
		case name == extractionLock && e.Type().IsRegular():
		case e.IsDir() && Transient(e):
		default:
			_ = os.RemoveAll(filepath.Join(root, name))
		}
	}
}

// tidySet removes from t's directory everything but the pair, its markers and the driver, and
// a temporary file young enough to be an atomic write's in progress beside the sweep --
// wintun.Ensure placing the driver, which the first cycle's start does while Sweep may still
// run -- as the daemon spares the root's.
func tidySet(t *Tools) {
	entries, err := os.ReadDir(t.Dir)
	if err != nil {
		return
	}

	anchord, anchorctl := filepath.Base(t.Anchord), filepath.Base(t.Anchorctl)

	for _, e := range entries {
		switch name := e.Name(); {
		case name == anchord, name == anchorctl, name == completeMarker,
			name == verifiedMarker, name == WintunDLL:
		case strings.HasPrefix(name, config.TempPrefix) && Transient(e):
		default:
			_ = os.RemoveAll(filepath.Join(t.Dir, name))
		}
	}
}

func exeName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}

	return base
}
