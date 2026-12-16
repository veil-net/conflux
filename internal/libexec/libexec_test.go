package libexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/veil-net/conflux/anchor"
	"github.com/veil-net/conflux/internal/anchortest"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

func TestEnsureExtractsAndRuns(t *testing.T) {
	anchortest.Require(t)

	d := pathstest.Root(t)

	tools, err := Ensure(d)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	if tools.SetID != anchor.SetID() {
		t.Errorf("SetID = %q, want %q", tools.SetID, anchor.SetID())
	}

	if !strings.HasSuffix(filepath.Dir(tools.Anchord), tools.SetID) {
		t.Errorf("Anchord is at %s, which is not under the set directory", tools.Anchord)
	}

	for _, p := range []string{tools.Anchord, tools.Anchorctl} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}

		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o100 == 0 {
			t.Errorf("%s is mode %o and not executable", p, fi.Mode().Perm())
		}
	}

	// The point of all of it: the thing on disk is the thing that runs.
	out, err := exec.Command(tools.Anchorctl, "help").CombinedOutput()
	if err != nil {
		t.Fatalf("the extracted anchorctl did not run: %v\n%s", err, out)
	}

	if !strings.Contains(string(out), "anchorctl") {
		t.Errorf("anchorctl help said something unexpected:\n%s", out)
	}
}

// TestEnsureIsIdempotent asserts the hot path does no work. Every conflux
// invocation calls Ensure, including a bare pass-through, so a second call that
// rewrote the pair would make the CLI feel broken.
func TestEnsureIsIdempotent(t *testing.T) {
	anchortest.Require(t)

	d := pathstest.Root(t)

	first, err := Ensure(d)
	if err != nil {
		t.Fatalf("first Ensure: %v", err)
	}

	before, err := os.Stat(first.Anchord)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	second, err := Ensure(d)
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}

	if second.Dir != first.Dir {
		t.Errorf("second Ensure chose %s, first chose %s", second.Dir, first.Dir)
	}

	after, err := os.Stat(second.Anchord)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if !before.ModTime().Equal(after.ModTime()) {
		t.Error("the second Ensure rewrote the binary; it should have been a stat and nothing else")
	}
}

// TestEnsureIsConcurrencySafe is the boot case: the service and an operator both
// starting conflux at once. All of them must agree on one directory, and none must
// see a half-written binary.
func TestEnsureIsConcurrencySafe(t *testing.T) {
	anchortest.Require(t)

	d := pathstest.Root(t)

	const n = 8

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		paths = make([]string, 0, n)
		errs  = make([]error, 0, n)
	)

	for range n {
		wg.Add(1)

		go func() {
			defer wg.Done()

			tools, err := Ensure(d)

			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				errs = append(errs, err)

				return
			}

			paths = append(paths, tools.Anchord)
		}()
	}

	wg.Wait()

	if len(errs) > 0 {
		t.Fatalf("%d of %d concurrent Ensure calls failed: %v", len(errs), n, errs[0])
	}

	for _, p := range paths {
		if p != paths[0] {
			t.Fatalf("concurrent callers disagreed: %s and %s", p, paths[0])
		}
	}

	// And exactly one set directory exists, with no staging debris left behind.
	entries, err := os.ReadDir(d.Libexec())
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".staging-") {
			t.Errorf("a staging directory survived: %s", e.Name())
		}
	}
}

// TestEnsureRepairsATruncatedExtraction: a marker alone is not proof. A power cut
// mid-write can leave a short binary, and re-running must fix it rather than trust
// the marker and hand back a corpse.
func TestEnsureRepairsATruncatedExtraction(t *testing.T) {
	anchortest.Require(t)

	d := pathstest.Root(t)

	tools, err := Ensure(d)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	if err := os.WriteFile(tools.Anchord, []byte("truncated"), 0o700); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	again, err := Ensure(d)
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}

	fi, err := os.Stat(again.Anchord)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if fi.Size() != int64(len(anchor.Anchord())) {
		t.Errorf("anchord is %d bytes after repair, want %d", fi.Size(), len(anchor.Anchord()))
	}
}

// TestSweepKeepsOnlyWhatIsConfluxs: Sweep keeps its own set, with nothing in it but the pair,
// its markers and Windows' driver, and a temporary file young enough to be a write in progress
// there -- the driver being placed -- and a set or a staging directory made in the last hour,
// which a newer conflux mid-command may be using; everything else in the bin directory goes, a
// temporary file a crash left in the set among it.
func TestSweepKeepsOnlyWhatIsConfluxs(t *testing.T) {
	root := t.TempDir()

	age := map[string]time.Duration{
		"own":            48 * time.Hour,
		"recent":         30 * time.Minute,
		"old":            2 * time.Hour,
		".staging-fresh": time.Minute,
		".staging-stale": 2 * time.Hour,
	}

	for name, a := range age {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}

		then := time.Now().Add(-a)
		if err := os.Chtimes(dir, then, then); err != nil {
			t.Fatal(err)
		}
	}

	files := []string{extractionLock, "stray", "own/anchord", "own/anchorctl", "own/" + completeMarker, "own/" + verifiedMarker,
		"own/wintun.dll", "own/stray"}
	for _, name := range files {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// An atomic write's, in progress, and one a crash left an hour and more ago.
	for name, a := range map[string]time.Duration{"own/" + config.TempPrefix + "fresh": 0, "own/" + config.TempPrefix + "stale": 2 * time.Hour} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		then := time.Now().Add(-a)
		if err := os.Chtimes(path, then, then); err != nil {
			t.Fatal(err)
		}
	}

	own := &Tools{Dir: filepath.Join(root, "own"), SetID: "own",
		Anchord: filepath.Join(root, "own", "anchord"), Anchorctl: filepath.Join(root, "own", "anchorctl")}
	Sweep(own)

	for name, kept := range map[string]bool{
		"own": true, "recent": true, ".staging-fresh": true, "old": false, ".staging-stale": false,
		extractionLock: true, "stray": false, "own/anchord": true, "own/anchorctl": true, "own/" + completeMarker: true,
		"own/" + verifiedMarker: true, "own/wintun.dll": true, "own/stray": false,
		"own/" + config.TempPrefix + "fresh": true, "own/" + config.TempPrefix + "stale": false,
	} {
		if _, err := os.Stat(filepath.Join(root, name)); (err == nil) != kept {
			t.Errorf("%s: kept = %v, want %v", name, err == nil, kept)
		}
	}
}

// TestUsageMakesNothing: help, asked where nothing is extracted -- before an install, after an
// uninstall, by an account that cannot read the installation -- runs an anchorctl in memory or
// a temporary one it removes, and makes none of the installation's directories. Where a whole
// extraction is there it is the one used, and nothing is removed.
func TestUsageMakesNothing(t *testing.T) {
	anchortest.Require(t)

	t.Cleanup(paths.UseRoot(filepath.Join(t.TempDir(), "never")))

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)

	d := paths.Default()

	bin, done, temporary, err := ForUsage(d)
	if err != nil {
		t.Fatalf("ForUsage: %v", err)
	}

	if inMemory := strings.HasPrefix(bin, "/proc/self/fd/"); temporary == inMemory {
		t.Errorf("ForUsage gave %s, temporary %v", bin, temporary)
	}

	if out, err := exec.Command(bin, "help").CombinedOutput(); err != nil || !strings.Contains(string(out), "anchorctl") {
		t.Fatalf("the temporary anchorctl did not answer help: %v\n%s", err, out)
	}

	done()

	if temporary {
		if _, err := os.Stat(filepath.Dir(bin)); !os.IsNotExist(err) {
			t.Errorf("help left temporary directory %s behind (%v)", filepath.Dir(bin), err)
		}
	}

	if entries, _ := os.ReadDir(tmp); len(entries) > 0 {
		t.Errorf("help left %d entries in the temporary directory after done", len(entries))
	}

	if _, err := os.Stat(d.Root); !os.IsNotExist(err) {
		t.Errorf("asking for usage made the installation's directories (%v)", err)
	}

	if err := d.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	tools, err := Ensure(d)
	if err != nil {
		t.Fatal(err)
	}

	bin, done, temporary, err = ForUsage(d)
	if err != nil {
		t.Fatal(err)
	}

	done()

	if bin != tools.Anchorctl || temporary {
		t.Errorf("usage ran %s, temporary %v, where %s is extracted", bin, temporary, tools.Anchorctl)
	}

	if _, err := os.Stat(bin); err != nil {
		t.Errorf("done removed the extracted anchorctl: %v", err)
	}
}

// TestForUsageSkipsUnexecutableExtraction: an extracted anchorctl the caller cannot execute
// (e.g. a root-owned 0700 binary reached by an unprivileged user, or a mode lacking execute
// bits) must not be returned by ForUsage; it falls through to memory or a temporary copy.
func TestForUsageSkipsUnexecutableExtraction(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}

	anchortest.Require(t)

	d := pathstest.Root(t)
	tools, err := Ensure(d)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	if err := os.Chmod(tools.Anchorctl, 0o600); err != nil {
		t.Fatal(err)
	}

	bin, done, _, err := ForUsage(d)
	if err != nil {
		t.Fatalf("ForUsage: %v", err)
	}
	defer done()

	if bin == tools.Anchorctl {
		t.Fatalf("ForUsage returned unexecutable extracted binary %s", bin)
	}

	if out, err := exec.Command(bin, "help").CombinedOutput(); err != nil || !strings.Contains(string(out), "anchorctl") {
		t.Fatalf("fallback anchorctl %s did not answer help: %v\n%s", bin, err, out)
	}
}

// TestOursRejectsSymlink: oursInfo() must inspect the path itself with Lstat and require a
// regular file, never trusting a symlink pointing to another file of the expected size.
func TestOursRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("abcd"), 0o700); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, ok := oursInfo(link, 4); ok {
		t.Errorf("oursInfo(%s, 4) accepted a symlink", link)
	}
}

// TestCanExecRequiresExecuteBit: on Unix, canExec must require at least one execute
// permission bit in the file's mode in addition to access(X_OK), because macOS root
// access(X_OK) returns 0 on a 0600 file.
func TestCanExecRequiresExecuteBit(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}

	dir := t.TempDir()

	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	plainFI, err := os.Lstat(plain)
	if err != nil {
		t.Fatal(err)
	}

	execFile := filepath.Join(dir, "exec")
	if err := os.WriteFile(execFile, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	execFI, err := os.Lstat(execFile)
	if err != nil {
		t.Fatal(err)
	}

	if !canExec(execFile, execFI) {
		t.Errorf("canExec(%s, 0700) = false, want true", execFile)
	}

	if canExec(plain, plainFI) {
		t.Errorf("canExec(%s, 0600) = true, want false", plain)
	}

	// Simulate macOS root where access(X_OK) succeeds even though the mode is 0600.
	if canExec(execFile, plainFI) {
		t.Errorf("canExec(%s, 0600) = true, want false", execFile)
	}
}
