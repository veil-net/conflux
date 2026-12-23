//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckDataDirSecurity(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(dir, os.Geteuid()); err != nil {
		t.Errorf("CheckDataDir(valid sticky ancestor): %v", err)
	}

	// Raw .. segment rejected before Clean.
	if err := CheckDataDir(dir+"/../"+filepath.Base(dir), os.Geteuid()); err == nil {
		t.Error("CheckDataDir accepted raw '..' segment, want error")
	}

	// Symlinked ancestor rejected.
	realSub := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(realSub, "leaf"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realSub, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(filepath.Join(link, "leaf"), os.Geteuid()); err == nil {
		t.Error("CheckDataDir accepted symlinked ancestor, want error")
	}

	// World-writable leaf rejected even with sticky bit.
	worldLeaf := filepath.Join(dir, "world")
	if err := os.Mkdir(worldLeaf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldLeaf, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(worldLeaf, os.Geteuid()); err == nil {
		t.Error("CheckDataDir accepted sticky world-writable leaf, want error")
	}
}
