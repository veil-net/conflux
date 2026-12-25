//go:build !windows

package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type syntheticDirInfo struct {
	mode fs.FileMode
	uid  uint32
	gid  uint32
}

func (s syntheticDirInfo) Name() string       { return "dir" }
func (s syntheticDirInfo) Size() int64        { return 0 }
func (s syntheticDirInfo) Mode() fs.FileMode  { return s.mode }
func (s syntheticDirInfo) ModTime() time.Time { return time.Time{} }
func (s syntheticDirInfo) IsDir() bool        { return s.mode.IsDir() }
func (s syntheticDirInfo) Sys() any           { return &syscall.Stat_t{Uid: s.uid, Gid: s.gid} }

func TestCheckDataDirUnix(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}

	good := filepath.Join(base, "data")
	if err := os.Mkdir(good, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := CheckDataDir(good, os.Geteuid()); err != nil {
		t.Fatalf("CheckDataDir(good): %v", err)
	}

	// Non-existent.
	if err := CheckDataDir(filepath.Join(base, "missing"), os.Geteuid()); err == nil {
		t.Error("expected error for missing dir")
	}

	// Relative path.
	if err := CheckDataDir("relative/data", os.Geteuid()); err == nil {
		t.Error("expected error for relative path")
	}

	// Raw .. segment rejected before Clean.
	if err := CheckDataDir(base+"/../"+filepath.Base(base), os.Geteuid()); err == nil {
		t.Error("CheckDataDir accepted raw '..' segment, want error")
	}

	// Regular file.
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(file, os.Geteuid()); err == nil {
		t.Error("expected error for regular file")
	}

	// Symlink directory.
	link := filepath.Join(base, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(link, os.Geteuid()); err == nil {
		t.Error("expected error for symlink dir")
	}

	// Symlinked ancestor.
	nested := filepath.Join(good, "sub")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckDataDir(filepath.Join(link, "sub"), os.Geteuid()); err == nil {
		t.Error("expected error for symlinked ancestor")
	}

	// World-writable leaf rejected, including with sticky bit.
	world := filepath.Join(base, "world")
	if err := os.Mkdir(world, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o777, os.ModeSticky | 0o777} {
		if err := os.Chmod(world, mode); err != nil {
			t.Fatal(err)
		}
		if err := CheckDataDir(world, os.Geteuid()); err == nil {
			t.Errorf("CheckDataDir accepted leaf mode %v, want error", mode)
		}
	}

	// Wrong owner UID when running non-root.
	if os.Geteuid() != 0 {
		if err := CheckDataDir(good, os.Geteuid()+1); err == nil {
			t.Error("expected error for mismatched UID")
		}
	}

	// Group-writable with a foreign GID: test deterministically via checkDirOwnerMode
	// so this subtest never skips regardless of supplementary groups or privileges.
	t.Run("group-writable-foreign-gid", func(t *testing.T) {
		grp := filepath.Join(base, "group-writable")
		if err := os.Mkdir(grp, 0o700); err != nil {
			t.Fatal(err)
		}

		fiForeign := syntheticDirInfo{mode: os.ModeDir | 0o770, uid: 1000, gid: 2000}
		if err := checkDirOwnerMode(grp, fiForeign, 1000, 1000, false); err == nil {
			t.Error("checkDirOwnerMode accepted group-writable leaf with foreign gid 2000, want error")
		}
		if err := checkDirOwnerMode(grp, fiForeign, 1000, 1000, true); err == nil {
			t.Error("checkDirOwnerMode accepted non-sticky group-writable ancestor with foreign gid 2000, want error")
		}
		if err := checkDirOwnerMode(grp, fiForeign, 1000, -1, false); err == nil {
			t.Error("checkDirOwnerMode accepted group-writable leaf with unknown allowedGID, want error")
		}

		if err := checkDirOwnerMode(grp, syntheticDirInfo{mode: os.ModeDir | 0o770, uid: 1000, gid: 0}, 1000, 1000, false); err != nil {
			t.Errorf("checkDirOwnerMode rejected gid 0: %v", err)
		}
		if err := checkDirOwnerMode(grp, syntheticDirInfo{mode: os.ModeDir | 0o770, uid: 1000, gid: 1000}, 1000, 1000, false); err != nil {
			t.Errorf("checkDirOwnerMode rejected matching allowedGID: %v", err)
		}
		if err := checkDirOwnerMode(grp, syntheticDirInfo{mode: os.ModeDir | os.ModeSticky | 0o770, uid: 1000, gid: 2000}, 1000, 1000, true); err != nil {
			t.Errorf("checkDirOwnerMode rejected sticky ancestor: %v", err)
		}

		if os.Geteuid() == 0 {
			if err := os.Chown(grp, 0, 65534); err != nil {
				t.Fatalf("os.Chown foreign gid 65534: %v", err)
			}
			if err := os.Chmod(grp, 0o770); err != nil {
				t.Fatal(err)
			}
			if err := CheckDataDir(grp, 0); err == nil {
				t.Error("CheckDataDir accepted group-writable dir with foreign gid 65534, want error")
			}
		}
	})
}
