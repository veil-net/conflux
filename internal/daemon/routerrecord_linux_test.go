//go:build linux

package daemon

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/libexec"
)

func withRouterRecordDir(t *testing.T, dir string) {
	t.Helper()

	was := routerRecordDir
	routerRecordDir = dir
	t.Cleanup(func() { routerRecordDir = was })
}

func withRouterRecordRootUID(t *testing.T, uid uint32) {
	t.Helper()

	was := routerRecordRootUID
	routerRecordRootUID = uid
	t.Cleanup(func() { routerRecordRootUID = was })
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
	withRouterRecordRootUID(t, uint32(os.Geteuid()))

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
	withRouterRecordRootUID(t, uint32(os.Geteuid()))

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

func TestPrepareRouterRecordRefusesHardLinkedRecord(t *testing.T) {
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

	if err := os.Link(victim, filepath.Join(dir, routerRecordName)); err != nil {
		t.Fatal(err)
	}

	withRouterRecordDir(t, dir)
	withRouterRecordRootUID(t, uint32(os.Geteuid()))

	w := &warnings{}
	prepareRouterRecord(droppedNetAdmin(), w)

	if len(w.said) == 0 {
		t.Fatal("expected warning for hard-linked record file")
	}

	fi, err := os.Lstat(victim)
	if err != nil {
		t.Fatal(err)
	}

	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("hard-linked record target was modified: mode = %#o, want 0644", fi.Mode().Perm())
	}
}

func TestPrepareRouterRecordSkipsRecordWhenDirAlreadyOwnedByAccount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "anchor-router")
	withRouterRecordDir(t, dir)
	if os.Geteuid() == 0 {
		withRouterRecordRootUID(t, 1)
	}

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

	if rfi.Mode().Perm() != 0o644 {
		t.Fatalf("record inside account-owned dir was re-owned/chmodded: mode = %#o, want 0644 untouched", rfi.Mode().Perm())
	}
}

func TestPrepareRouterRecordRefusesOtherNonRootOwner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "anchor-router")
	withRouterRecordDir(t, dir)
	if os.Geteuid() == 0 {
		withRouterRecordRootUID(t, 2)
	}

	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	p := droppedNetAdmin()
	p.UID = os.Geteuid() + 1

	w := &warnings{}
	prepareRouterRecord(p, w)

	if len(w.said) == 0 || !strings.Contains(w.said[0], "leaving it untouched") {
		t.Fatalf("warnings = %q, want warning leaving dir owned by another non-root uid untouched", w.said)
	}

	dfi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}

	if dfi.Mode().Perm() != 0o755 {
		t.Fatalf("dir owned by another non-root uid was modified: mode = %#o, want 0755", dfi.Mode().Perm())
	}
}

func TestRemoveRouterRecordDirRefusesRegularFileAndSymlink(t *testing.T) {
	t.Run("regular file", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "anchor-router")
		if err := os.WriteFile(f, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}

		withRouterRecordDir(t, f)

		if err := RemoveRouterRecordDir(); err == nil {
			t.Fatal("RemoveRouterRecordDir succeeded on a regular file")
		}

		if _, err := os.Lstat(f); err != nil {
			t.Fatalf("regular file at routerRecordDir was unlinked: %v", err)
		}
	})

	t.Run("symlink to empty dir", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "victim")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}

		link := filepath.Join(base, "anchor-router")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		withRouterRecordDir(t, link)

		if err := RemoveRouterRecordDir(); err == nil {
			t.Fatal("RemoveRouterRecordDir succeeded on a symlink")
		}

		if _, err := os.Lstat(link); err != nil {
			t.Fatalf("symlink at routerRecordDir was unlinked: %v", err)
		}

		if _, err := os.Lstat(target); err != nil {
			t.Fatalf("symlink target was removed: %v", err)
		}
	})
}

func TestPrepareRouterRecordScopedToInstalledTUN(t *testing.T) {
	t.Run("exec does not touch routerRecordDir for ephemeral runs", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "anchor-router")
		withRouterRecordDir(t, dir)

		d := dirs(t)
		s := &Supervisor{
			Dirs:      d,
			ephemeral: true,
			tools:     &libexec.Tools{Anchord: os.Args[0], Anchorctl: os.Args[0]},
			ctl:       &anchorctl.Ctl{Token: "tok"},
			tail:      newRing(tailLines),
		}

		c, err := s.exec(droppedNetAdmin(), anchordArgs(d), false)
		if err == nil && c != nil {
			s.shutdown(c)
		}

		if _, statErr := os.Lstat(dir); !errors.Is(statErr, fs.ErrNotExist) {
			t.Fatalf("ephemeral exec created %s: %v", dir, statErr)
		}
	})

	for _, tc := range []struct {
		name      string
		mode      config.Mode
		ephemeral bool
		wantDir   bool
	}{
		{name: "installed proxy with CAP_NET_ADMIN", mode: config.ModeProxy, ephemeral: false, wantDir: false},
		{name: "installed seed with CAP_NET_ADMIN", mode: config.ModeSeed, ephemeral: false, wantDir: false},
		{name: "ephemeral TUN with CAP_NET_ADMIN", mode: config.ModeTUN, ephemeral: true, wantDir: false},
		{name: "installed TUN with CAP_NET_ADMIN", mode: config.ModeTUN, ephemeral: false, wantDir: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "anchor-router")
			withRouterRecordDir(t, dir)

			d := dirs(t)
			cfg := &config.Config{Mode: tc.mode, Taints: []string{"t"}}
			if tc.mode == config.ModeSeed {
				cfg.Port = 4700
			}

			if err := config.Save(d, cfg); err != nil {
				t.Fatal(err)
			}

			s := &Supervisor{
				Dirs:       d,
				ephemeral:  tc.ephemeral,
				decidePriv: func(*config.Config) Privilege { return droppedNetAdmin() },
				tools:      &libexec.Tools{Anchord: os.Args[0], Anchorctl: os.Args[0]},
				ctl:        &anchorctl.Ctl{Token: "tok"},
				tail:       newRing(tailLines),
			}

			_, c, err := s.spawn(t.Context())
			if err == nil && c != nil {
				s.shutdown(c)
			}

			_, statErr := os.Lstat(dir)
			gotDir := statErr == nil
			if gotDir != tc.wantDir {
				t.Fatalf("routerRecordDir exists = %v (err=%v), want %v", gotDir, statErr, tc.wantDir)
			}
		})
	}
}
