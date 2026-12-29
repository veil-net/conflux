//go:build !windows

package config

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestReadUntrustedIn(t *testing.T) {
	base := t.TempDir()
	meta := filepath.Join(base, "meta")
	if err := os.MkdirAll(meta, 0o700); err != nil {
		t.Fatal(err)
	}

	content := "[default]\naws_access_key_id = VNTEST\n"
	if err := os.WriteFile(filepath.Join(meta, "s3.creds"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := ReadUntrustedIn(base, filepath.Join("meta", "s3.creds"), 64<<10)
	if err != nil || string(b) != content {
		t.Fatalf("ReadUntrustedIn valid = %q, %v", b, err)
	}

	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "s3.creds"), 8); err == nil {
		t.Error("ReadUntrustedIn exceeded max size but succeeded")
	}

	// Reject bad segments.
	for _, rel := range []string{"", ".", "..", "../etc/passwd", "meta/../meta/s3.creds", "meta/./s3.creds", `meta\s3.creds`, "meta:s3.creds", "/etc/passwd"} {
		if _, err := ReadUntrustedIn(base, rel, 64<<10); err == nil {
			t.Errorf("ReadUntrustedIn(%q) succeeded, want error", rel)
		}
	}

	// Symlink parent directory must be refused.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "s3.creds"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(base, "symmeta")
	if err := os.Symlink(outside, symParent); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("symmeta", "s3.creds"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn followed symlink parent directory")
	}

	// Symlink leaf file must be refused.
	symLeaf := filepath.Join(meta, "sym.creds")
	if err := os.Symlink(filepath.Join(outside, "s3.creds"), symLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "sym.creds"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn followed symlink leaf file")
	}

	// Hardlink leaf file must be refused.
	hardLeaf := filepath.Join(meta, "hard.creds")
	if err := os.Link(filepath.Join(outside, "s3.creds"), hardLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "hard.creds"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn read hardlinked leaf file")
	}

	// Intra-root parent symlink must be refused even though target stays inside base.
	realMeta := filepath.Join(base, "realmeta")
	if err := os.MkdirAll(realMeta, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realMeta, "s3.creds"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	inRootParent := filepath.Join(base, "inrootmeta")
	if err := os.Symlink(realMeta, inRootParent); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("inrootmeta", "s3.creds"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn followed intra-root symlink parent directory")
	}

	// Intra-root leaf symlink must be refused even though target stays inside base.
	inRootLeaf := filepath.Join(meta, "inrootleaf.creds")
	if err := os.Symlink(filepath.Join(meta, "s3.creds"), inRootLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "inrootleaf.creds"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn followed intra-root symlink leaf file")
	}

	// 3-segment path where segment "b" is a regular file must report the full joined path a/b.
	segA := filepath.Join(base, "a")
	if err := os.MkdirAll(segA, 0o700); err != nil {
		t.Fatal(err)
	}
	segB := filepath.Join(segA, "b")
	if err := os.WriteFile(segB, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("a", "b", "c"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn(a/b/c) succeeded when b is a file")
	} else if want := segB; !strings.Contains(err.Error(), want) {
		t.Errorf("ReadUntrustedIn(a/b/c) error = %q, want path %q", err.Error(), want)
	}

	// FIFO parent and leaf must be refused without blocking.
	fifoParent := filepath.Join(base, "fifometa")
	if err := syscall.Mkfifo(fifoParent, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("fifometa", "s3.creds"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn accepted FIFO parent")
	}
	fifoLeaf := filepath.Join(meta, "fifo.creds")
	if err := syscall.Mkfifo(fifoLeaf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("meta", "fifo.creds"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn accepted FIFO leaf")
	}
}
