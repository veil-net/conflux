package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomicSetsModeBeforeContent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not meaningful on windows; the DACL is")
	}

	path := filepath.Join(t.TempDir(), "secret")

	if err := WriteFileAtomic(path, []byte("seed"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 600", got)
	}
}

// TestWriteFileAtomicNarrowsAnExistingFile is the case a plain os.WriteFile gets
// wrong: it keeps the mode of a file that already exists, so a manifest that was
// once 0644 stays world-readable forever.
func TestWriteFileAtomicNarrowsAnExistingFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not meaningful on windows; the DACL is")
	}

	path := filepath.Join(t.TempDir(), "secret")

	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatalf("seed the file: %v", err)
	}

	if err := WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o after rewriting a 0644 file, want 600", got)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	if string(b) != "new" {
		t.Errorf("content = %q, want %q", b, "new")
	}
}

// TestWriteFileAtomicLeavesNoTempFiles guards against the rename path leaking a
// .tmp-* sibling on every write, which over a year of renewals would be thousands.
func TestWriteFileAtomicLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conflux.json")

	for range 3 {
		if err := WriteFileAtomic(path, []byte("{}"), 0o600); err != nil {
			t.Fatalf("WriteFileAtomic: %v", err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	if len(entries) != 1 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}

		t.Errorf("directory holds %v, want only conflux.json", names)
	}
}

// TestWriteFileAtomicPreservesOnFailure asserts the promise the whole function
// exists for: a failed write leaves the previous content, never a truncated file.
func TestWriteFileAtomicPreservesOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conflux.json")

	if err := WriteFileAtomic(path, []byte("good"), 0o600); err != nil {
		t.Fatalf("first write: %v", err)
	}

	// A directory that cannot be written to is the reachable way to fail between
	// "the old file exists" and "the new one is in place".
	if runtime.GOOS != "windows" && unwritable(t, dir) {
		if err := WriteFileAtomic(path, []byte("bad"), 0o600); err == nil {
			t.Fatal("WriteFileAtomic succeeded into a read-only directory")
		}
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	if string(b) != "good" {
		t.Errorf("content = %q after a failed write, want the previous %q", b, "good")
	}
}

// unwritable makes dir read-only and reports whether that actually took.
//
// The premise, checked rather than assumed. chmod succeeds for root and root writes
// anyway, so as root this half of the test was asserting nothing -- and it did not
// skip, it failed, which is a worse way to assert nothing. That cost nothing while CI
// was hosted VMs whose runner user is unprivileged; it is a red build the moment the
// suite runs somewhere the runner process is root, which is what a self-hosted machine
// may well be.
//
// The rest of the test is unaffected and still runs: whatever happened to the write,
// the previous content must still be there afterwards.
func unwritable(t *testing.T, dir string) bool {
	t.Helper()

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Skipf("cannot make the directory read-only here: %v", err)
	}

	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	probe := filepath.Join(dir, ".writable-probe")
	if err := os.WriteFile(probe, nil, 0o600); err == nil {
		_ = os.Remove(probe)
		t.Log("this directory is still writable after chmod 0500 -- running as root, " +
			"so there is no unwritable case here to exercise")

		return false
	}

	return true
}

func TestWriteFileAtomicIn(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// Invalid base names are refused without creating any files.
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`} {
		if err := WriteFileAtomicIn(root, bad, []byte("x"), 0o600); err == nil {
			t.Errorf("WriteFileAtomicIn(%q) succeeded, want error", bad)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("after invalid bases, dir has %v (err %v); want empty", entries, err)
	}

	// Narrow existing 0644 file to 0600 and replace content.
	target := filepath.Join(dir, "s3.ini")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomicIn(root, "s3.ini", []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomicIn narrow: %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "new" {
		t.Fatalf("content = %q, %v; want new", b, err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	// Replacing a symlinked leaf must unlink/replace the symlink itself without modifying its target.
	if runtime.GOOS != "windows" {
		outsideDir := t.TempDir()
		outside := filepath.Join(outsideDir, "victim")
		if err := os.WriteFile(outside, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}
		sym := filepath.Join(dir, "sym.ini")
		if err := os.Symlink(outside, sym); err != nil {
			t.Fatal(err)
		}
		if err := WriteFileAtomicIn(root, "sym.ini", []byte("replaced"), 0o600); err != nil {
			t.Fatalf("WriteFileAtomicIn symlink leaf: %v", err)
		}
		lfi, err := os.Lstat(sym)
		if err != nil {
			t.Fatal(err)
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			t.Errorf("sym.ini remained a symlink after WriteFileAtomicIn")
		}
		if b, err := os.ReadFile(outside); err != nil || string(b) != "keep-me" {
			t.Errorf("outside target modified: %q, %v", b, err)
		}
		if b, err := os.ReadFile(sym); err != nil || string(b) != "replaced" {
			t.Errorf("sym.ini content = %q, %v; want replaced", b, err)
		}
	}

	// Existing directory target fails rename, preserves directory, and cleans up .tmp-* files.
	subDir := filepath.Join(dir, "existing-dir")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomicIn(root, "existing-dir", []byte("nope"), 0o600); err == nil {
		t.Error("WriteFileAtomicIn succeeded over an existing directory")
	}
	if fi, err := os.Stat(subDir); err != nil || !fi.IsDir() {
		t.Errorf("existing directory not preserved: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if len(e.Name()) >= len(TempPrefix) && e.Name()[:len(TempPrefix)] == TempPrefix {
			t.Errorf("leaked temp file %s after failed rename", e.Name())
		}
	}
}

func TestProbeWritableIn(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	if err := ProbeWritableIn(root); err != nil {
		t.Fatalf("ProbeWritableIn: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("ProbeWritableIn left files: %v", entries)
	}

	// Negative control: a read-only directory (non-root Unix) or closed *os.Root must fail.
	roDir := t.TempDir()
	if runtime.GOOS != "windows" && unwritable(t, roDir) {
		roRoot, err := os.OpenRoot(roDir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = roRoot.Close() }()
		if err := ProbeWritableIn(roRoot); err == nil {
			t.Error("ProbeWritableIn succeeded on a read-only directory")
		}
	}

	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ProbeWritableIn(root); err == nil {
		t.Error("ProbeWritableIn succeeded on a closed *os.Root")
	}
}

func TestWriteFileAtomicInAndProbeParentSwap(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	movedDir := filepath.Join(base, "moved")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(realDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	if err := os.Rename(realDir, movedDir); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		swapTarget := filepath.Join(base, "swap-target")
		if err := os.MkdirAll(swapTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(swapTarget, realDir); err != nil {
			t.Fatal(err)
		}
	}

	if err := ProbeWritableIn(root); err != nil {
		t.Fatalf("ProbeWritableIn after parent swap: %v", err)
	}

	if err := WriteFileAtomicIn(root, "s3.ini", []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomicIn after parent swap: %v", err)
	}

	movedFile := filepath.Join(movedDir, "s3.ini")
	b, err := os.ReadFile(movedFile)
	if err != nil || string(b) != "secret" {
		t.Fatalf("movedDir/s3.ini = %q, %v; want secret", b, err)
	}
	assertOnlyAdmins(t, movedFile)

	if entries, err := os.ReadDir(realDir); err != nil || len(entries) != 0 {
		t.Errorf("swapped realDir has %v (err %v); want empty", entries, err)
	}
}
