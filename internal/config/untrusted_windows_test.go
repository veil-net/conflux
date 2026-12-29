//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

	b, err := ReadUntrustedIn(base, `meta\s3.creds`, 64<<10)
	if err != nil || string(b) != content {
		t.Fatalf("ReadUntrustedIn valid backslash = %q, %v", b, err)
	}

	b, err = ReadUntrustedIn(base, "meta/s3.creds", 64<<10)
	if err != nil || string(b) != content {
		t.Fatalf("ReadUntrustedIn valid slash = %q, %v", b, err)
	}

	if _, err := ReadUntrustedIn(base, `meta\s3.creds`, 8); err == nil {
		t.Error("ReadUntrustedIn exceeded max size but succeeded")
	}

	// Reject bad segments, backslash traversal, drive-relative paths, and ADS ':'.
	for _, rel := range []string{
		"", ".", "..", `..\secret`, "../secret", `meta\..\meta\s3.creds`, `meta\.\s3.creds`,
		`C:s3.creds`, `C:\s3.creds`, `meta\s3.creds:stream`, `meta:stream\s3.creds`,
	} {
		if _, err := ReadUntrustedIn(base, rel, 64<<10); err == nil {
			t.Errorf("ReadUntrustedIn(%q) succeeded, want error", rel)
		}
	}

	// 3-segment path where segment "b" is a regular file must report the full joined path a\b.
	segA := filepath.Join(base, "a")
	if err := os.MkdirAll(segA, 0o700); err != nil {
		t.Fatal(err)
	}
	segB := filepath.Join(segA, "b")
	if err := os.WriteFile(segB, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrustedIn(base, filepath.Join("a", "b", "c"), 64<<10); err == nil {
		t.Error("ReadUntrustedIn(a\\b\\c) succeeded when b is a file")
	} else if !strings.Contains(err.Error(), segB) {
		t.Errorf("ReadUntrustedIn(a\\b\\c) error = %q, want path %q", err.Error(), segB)
	}

	// Directory leaf must be refused.
	if _, err := ReadUntrustedIn(base, "meta", 64<<10); err == nil {
		t.Error("ReadUntrustedIn accepted directory leaf")
	}

	// Symlink parent and leaf must be refused when the host allows creating them.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "s3.creds"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(base, "symmeta")
	if err := os.Symlink(outside, symParent); err == nil {
		if _, err := ReadUntrustedIn(base, filepath.Join("symmeta", "s3.creds"), 64<<10); err == nil {
			t.Error("ReadUntrustedIn followed symlink parent directory")
		}
	}
	symLeaf := filepath.Join(meta, "sym.creds")
	if err := os.Symlink(filepath.Join(outside, "s3.creds"), symLeaf); err == nil {
		if _, err := ReadUntrustedIn(base, filepath.Join("meta", "sym.creds"), 64<<10); err == nil {
			t.Error("ReadUntrustedIn followed symlink leaf file")
		}
	}
}
