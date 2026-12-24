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

	// Group-writable with a foreign GID (when a supplementary group is available).
	t.Run("group-writable-foreign-gid", func(t *testing.T) {
		groups, err := os.Getgroups()
		if err != nil {
			t.Skipf("os.Getgroups: %v", err)
		}

		egid := os.Getegid()
		foreignGID := -1
		for _, g := range groups {
			if g != 0 && g != egid {
				foreignGID = g
				break
			}
		}

		if foreignGID < 0 {
			t.Skip("no supplementary group different from egid")
		}

		grp := filepath.Join(base, "group-writable")
		if err := os.Mkdir(grp, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(grp, -1, foreignGID); err != nil {
			t.Skipf("os.Chown foreign gid %d: %v", foreignGID, err)
		}
		if err := os.Chmod(grp, 0o770); err != nil {
			t.Fatal(err)
		}

		if err := CheckDataDir(grp, os.Geteuid()); err == nil {
			t.Errorf("CheckDataDir accepted group-writable dir with foreign gid %d, want error", foreignGID)
		}
	})
}
