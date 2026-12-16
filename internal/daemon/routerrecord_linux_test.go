//go:build linux

package daemon

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func withRouterRecordDir(t *testing.T, dir string) {
	t.Helper()

	was := routerRecordDir
	routerRecordDir = dir
	t.Cleanup(func() { routerRecordDir = was })
}

func droppedNetAdmin() Privilege {
	return Privilege{
		Account: true,
		As:      "conflux",
		UID:     os.Geteuid(),
		GID:     os.Getegid(),
		Caps:    []string{capNetAdmin},
	}
}

func otherGroup() (int, bool) {
	gids, err := os.Getgroups()
	if err != nil {
		return 0, false
	}

	for _, g := range gids {
		if g != os.Getegid() {
			return g, true
		}
	}

	return 0, false
}

func TestPrepareRouterRecordSkipsWithoutAccountOrNetAdmin(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "anchor-router")
	withRouterRecordDir(t, dir)

	w := &warnings{}
	prepareRouterRecord(Privilege{Account: false, Caps: []string{capNetAdmin}}, w)
	prepareRouterRecord(Privilege{Account: true, UID: os.Geteuid(), GID: os.Getegid(), Caps: []string{capNetRaw}}, w)

	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("prepareRouterRecord created %s when not applicable: %v", dir, err)
	}

	if len(w.said) != 0 {
		t.Fatalf("unexpected warnings: %q", w.said)
	}
}

func TestPrepareRouterRecordCreatesMissingDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "anchor-router")
	withRouterRecordDir(t, dir)

	w := &warnings{}
	prepareRouterRecord(droppedNetAdmin(), w)

	if len(w.said) != 0 {
		t.Fatalf("unexpected warnings: %q", w.said)
	}

	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("dir not created: %v", err)
	}

	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, want 0700 dir", fi.Mode())
	}

	st := fi.Sys().(*syscall.Stat_t)
	if int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
		t.Fatalf("dir owner = %d:%d, want %d:%d", st.Uid, st.Gid, os.Geteuid(), os.Getegid())
	}
}

func TestPrepareRouterRecordHandsOverExistingDirAndRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "anchor-router")
	withRouterRecordDir(t, dir)

	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	rec := filepath.Join(dir, routerRecordName)
	if err := os.WriteFile(rec, []byte("rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(rec, 0o644); err != nil {
		t.Fatal(err)
	}

	var changedGID bool
	if g, ok := otherGroup(); ok {
		if os.Lchown(dir, -1, g) == nil && os.Lchown(rec, -1, g) == nil {
			changedGID = true
		}
	}

	w := &warnings{}
	prepareRouterRecord(droppedNetAdmin(), w)

	if len(w.said) != 0 {
		t.Fatalf("unexpected warnings: %q", w.said)
	}

	dfi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}

	if dfi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %#o, want 0700", dfi.Mode().Perm())
	}

	rfi, err := os.Lstat(rec)
	if err != nil {
		t.Fatal(err)
	}

	if rfi.Mode().Perm() != 0o600 {
		t.Errorf("record mode = %#o, want 0600", rfi.Mode().Perm())
	}

	if changedGID {
		dst := dfi.Sys().(*syscall.Stat_t)
		rst := rfi.Sys().(*syscall.Stat_t)

		if int(dst.Gid) != os.Getegid() {
			t.Errorf("dir gid = %d, want %d", dst.Gid, os.Getegid())
		}

		if int(rst.Gid) != os.Getegid() {
			t.Errorf("record gid = %d, want %d", rst.Gid, os.Getegid())
		}
	}
}

func TestPrepareRouterRecordRefusesSymlinkedDir(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "victim")

	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(base, "anchor-router")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	withRouterRecordDir(t, link)

	w := &warnings{}
	prepareRouterRecord(droppedNetAdmin(), w)

	if len(w.said) == 0 {
		t.Fatal("expected warning for symlinked routerRecordDir")
	}

	fi, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}

	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("symlink target was modified: mode = %#o, want 0755", fi.Mode().Perm())
	}
}

func TestPrepareRouterRecordRefusesSymlinkedRecord(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim")

	if err := os.WriteFile(victim, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(base, "anchor-router")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(victim, filepath.Join(dir, routerRecordName)); err != nil {
		t.Fatal(err)
	}

	withRouterRecordDir(t, dir)

	w := &warnings{}
	prepareRouterRecord(droppedNetAdmin(), w)

	if len(w.said) == 0 {
		t.Fatal("expected warning for symlinked record file")
	}

	fi, err := os.Lstat(victim)
	if err != nil {
		t.Fatal(err)
	}

	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("symlinked record target was modified: mode = %#o, want 0644", fi.Mode().Perm())
	}
}

func TestPrepareRouterRecordDegradesGracefullyOnReadOnlyParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions")
	}

	parent := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(parent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })

	dir := filepath.Join(parent, "anchor-router")
	withRouterRecordDir(t, dir)

	w := &warnings{}
	prepareRouterRecord(droppedNetAdmin(), w)

	if len(w.said) == 0 {
		t.Fatal("expected warning when parent directory is read-only")
	}

	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected entry at %s: %v", dir, err)
	}
}

func TestRemoveRouterRecordDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "anchor-router")
	withRouterRecordDir(t, dir)

	// Missing directory is a no-op.
	if err := RemoveRouterRecordDir(); err != nil {
		t.Fatalf("RemoveRouterRecordDir on missing dir: %v", err)
	}

	// Empty directory is removed.
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := RemoveRouterRecordDir(); err != nil {
		t.Fatalf("RemoveRouterRecordDir on empty dir: %v", err)
	}

	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty dir was not removed: %v", err)
	}

	// Non-empty directory (crashed router record) is preserved with no error.
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	rec := filepath.Join(dir, routerRecordName)
	if err := os.WriteFile(rec, []byte("rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RemoveRouterRecordDir(); err != nil {
		t.Fatalf("RemoveRouterRecordDir on non-empty dir: %v", err)
	}

	if _, err := os.Lstat(rec); err != nil {
		t.Fatalf("crashed router record was not preserved: %v", err)
	}
}
