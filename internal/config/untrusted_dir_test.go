//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckDataDirUnix(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	good := filepath.Join(base, "data")
	if err := os.Mkdir(good, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := CheckDataDir(good, os.Getuid()); err != nil {
		t.Fatalf("CheckDataDir(good): %v", err)
	}

	// Non-existent.
	if err := CheckDataDir(filepath.Join(base, "missing"), os.Getuid()); err == nil {
		t.Error("expected error for missing dir")
	}

	// Relative path.
	if err := CheckDataDir("relative/data", os.Getuid()); err == nil {
		t.Error("expected error for relative path")
	}

	// Regular file.
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(file, os.Getuid()); err == nil {
		t.Error("expected error for regular file")
	}

	// Symlink directory.
	link := filepath.Join(base, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(link, os.Getuid()); err == nil {
		t.Error("expected error for symlink dir")
	}

	// Symlinked ancestor.
	nested := filepath.Join(good, "sub")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(filepath.Join(link, "sub"), os.Getuid()); err == nil {
		t.Error("expected error for symlinked ancestor")
	}

	// World-writable.
	world := filepath.Join(base, "world")
	if err := os.Mkdir(world, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(world, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(world, os.Getuid()); err == nil {
		t.Error("expected error for world-writable dir")
	}

	// Wrong owner UID when running non-root.
	if os.Getuid() != 0 {
		if err := CheckDataDir(good, os.Getuid()+1); err == nil {
			t.Error("expected error for mismatched UID")
		}
	}
}
