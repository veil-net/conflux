//go:build !windows

package config

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// TestReadUntrusted: a file the account could have made anything of is read only when it
// is one regular file of its own, under the size asked.
func TestReadUntrusted(t *testing.T) {
	dir := t.TempDir()

	content := `{"subnets": []}`
	ok := filepath.Join(dir, "subnets.json")
	if err := os.WriteFile(ok, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if b, err := ReadUntrusted(ok, 1<<20); err != nil || string(b) != content {
		t.Errorf("ReadUntrusted = %q, %v", b, err)
	}

	if b, err := ReadUntrusted(ok, int64(len(content))); err != nil || string(b) != content {
		t.Errorf("ReadUntrusted at exact bound = %q, %v", b, err)
	}

	if b, err := ReadUntrusted(ok, math.MaxInt64); err != nil || string(b) != content {
		t.Errorf("ReadUntrusted at math.MaxInt64 = %q, %v", b, err)
	}

	if _, err := ReadUntrusted(ok, int64(len(content))-1); err == nil {
		t.Error("a file one byte past the size asked was read")
	}

	if _, err := ReadUntrusted(ok, 4); err == nil {
		t.Error("a file past the size asked was read")
	}

	// A file that yields more bytes than Stat reported (e.g. a file grown after Stat, or a
	// procfs virtual file whose Stat size is 0) must be refused rather than silently truncated.
	if runtime.GOOS == "linux" {
		if b, err := ReadUntrusted("/proc/self/stat", 4); err == nil {
			t.Errorf("ReadUntrusted(/proc/self/stat, 4) silently truncated to %q", b)
		}
	}

	secret := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(secret, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}

	hard := filepath.Join(dir, "hard")
	if err := os.Link(secret, hard); err != nil {
		t.Fatal(err)
	}

	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{link, hard, fifo} {
		if b, err := ReadUntrusted(path, 1<<20); err == nil {
			t.Errorf("%s was read: %q", filepath.Base(path), b)
		}
	}
}
