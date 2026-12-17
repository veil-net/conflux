//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// TestPlaceReplacesSymlinkAndHardLinkWithoutTouchingSource: if the boot service path in
// .conflux is a symlink or hard link pointing at the installed binary outside .conflux,
// PlaceFrom must replace it with an independent 0700 copy and leave the source's mode alone.
func TestPlaceReplacesSymlinkAndHardLinkWithoutTouchingSource(t *testing.T) {
	d := pathstest.Root(t)
	src := filepath.Join(t.TempDir(), "conflux")

	if err := os.WriteFile(src, []byte("conflux-binary-payload"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(src, 0o755); err != nil {
		t.Fatal(err)
	}

	dst := d.ServiceExecutable()

	// Case 1: dst is a symlink to src.
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}

	if _, err := PlaceFrom(d, src); err != nil {
		t.Fatalf("PlaceFrom over symlink: %v", err)
	}

	if fi, err := os.Lstat(dst); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Errorf("dst is still a symlink after PlaceFrom (fi=%v, err=%v)", fi, err)
	}

	if fi, err := os.Stat(src); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("src mode changed to %#o after PlaceFrom over symlink, want 0755", fi.Mode().Perm())
	}

	// Case 2: dst is a hard link to src.
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}

	if err := os.Link(src, dst); err != nil {
		t.Fatal(err)
	}

	if _, err := PlaceFrom(d, src); err != nil {
		t.Fatalf("PlaceFrom over hard link: %v", err)
	}

	srcInfo, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}

	dstInfo, err := os.Lstat(dst)
	if err != nil {
		t.Fatal(err)
	}

	if os.SameFile(srcInfo, dstInfo) {
		t.Error("dst still shares an inode with src after PlaceFrom over hard link")
	}

	if srcInfo.Mode().Perm() != 0o755 {
		t.Errorf("src mode changed to %#o after PlaceFrom over hard link, want 0755", srcInfo.Mode().Perm())
	}
}
