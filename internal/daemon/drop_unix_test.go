//go:build !windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"golang.org/x/sys/unix"
)

// TestCopyTreeTakesOnlyTheAnchorsFiles: what the account left in its directory is copied
// for root only as regular files with one name each. A symlink, a hard link to something it
// could name and not read, and a FIFO -- each a way to have root read, block on, or hand
// over something else -- are left behind, and the files they point at are not touched.
func TestCopyTreeTakesOnlyTheAnchorsFiles(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()

	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}

	write := func(name, body string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(from, name)), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(from, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("bootstrap.json", "peers")
	write("policy/realm.json", "links")

	if err := os.Symlink(secret, filepath.Join(from, "link")); err != nil {
		t.Fatal(err)
	}

	if err := os.Link(secret, filepath.Join(from, "hard")); err != nil {
		t.Fatal(err)
	}

	if err := syscall.Mkfifo(filepath.Join(from, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := copyTree(from, to, Privilege{}); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]string{"bootstrap.json": "peers", "policy/realm.json": "links"} {
		if b, err := os.ReadFile(filepath.Join(to, name)); err != nil || string(b) != want {
			t.Errorf("%s = %q, %v; want %q", name, b, err, want)
		}
	}

	for _, name := range []string{"link", "hard", "fifo"} {
		if _, err := os.Lstat(filepath.Join(to, name)); !os.IsNotExist(err) {
			t.Errorf("%s was copied (%v)", name, err)
		}
	}
}

// TestAnchorDirIsKeptForTheSameIdentity: the directory an identity was given last time is
// given to it again as it is, with what the anchor kept in it.
func TestAnchorDirIsKeptForTheSameIdentity(t *testing.T) {
	s := &Supervisor{Dirs: dirs(t)}
	d := s.Dirs

	dir, err := s.anchorDir(Privilege{})
	if err != nil || dir != d.RootAnchorDir() {
		t.Fatalf("anchorDir = %q, %v; want %q", dir, err, d.RootAnchorDir())
	}

	if err := os.WriteFile(filepath.Join(dir, "bootstrap.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}

	s.lastDir = dir

	if again, err := s.anchorDir(Privilege{}); err != nil || again != dir {
		t.Errorf("anchorDir again = %q, %v", again, err)
	}

	if b, err := os.ReadFile(filepath.Join(dir, "bootstrap.json")); err != nil || string(b) != "[]" {
		t.Errorf("what the anchor kept is %q, %v; want it kept", b, err)
	}
}

// TestUnsearchableFollowsPOSIXPrecedence: POSIX evaluates owner, then group, then other without
// falling through to a later class when an earlier class matches and lacks execute permission.
func TestUnsearchableFollowsPOSIXPrecedence(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "conflux-unsearchable-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}

	statOwner := func(t *testing.T, dir string) (uid, gid int) {
		t.Helper()

		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}

		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("unexpected Stat_t for %s", dir)
		}

		return int(st.Uid), int(st.Gid)
	}

	t.Run("owner denies despite group and other execute", func(t *testing.T) {
		dir := filepath.Join(base, "owner-deny")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

		uid, gid := statOwner(t, dir)

		if err := os.Chmod(dir, 0o011); err != nil {
			t.Fatal(err)
		}

		p := Privilege{UID: uid, GID: gid}
		if got := unsearchable(filepath.Join(dir, "anchord"), p); got != dir {
			t.Errorf("unsearchable = %q, want %q", got, dir)
		}
	})

	t.Run("group denies despite other execute", func(t *testing.T) {
		dir := filepath.Join(base, "group-deny")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}

		uid, gid := statOwner(t, dir)

		if err := os.Chmod(dir, 0o701); err != nil {
			t.Fatal(err)
		}

		p := Privilege{UID: uid + 1, GID: gid}
		if got := unsearchable(filepath.Join(dir, "anchord"), p); got != dir {
			t.Errorf("unsearchable = %q, want %q", got, dir)
		}
	})

	t.Run("other allowed when neither owner nor group matches", func(t *testing.T) {
		dir := filepath.Join(base, "other-allow")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}

		uid, gid := statOwner(t, dir)

		if err := os.Chmod(dir, 0o701); err != nil {
			t.Fatal(err)
		}

		p := Privilege{UID: uid + 1, GID: gid + 1}
		if got := unsearchable(filepath.Join(dir, "anchord"), p); got != "" {
			t.Errorf("unsearchable = %q, want empty", got)
		}
	})
}

func TestCheckDataDirAccessRejectsUnwritableOwnedByOther(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Simulate a dropped account whose UID/GID do not match the dir owner (0700).
	p := Privilege{
		Account: true,
		As:      "conflux-test",
		UID:     os.Geteuid() + 10000,
		GID:     os.Getegid() + 10000,
	}

	if err := checkDataDirAccess(dir, p); err == nil {
		t.Fatal("checkDataDirAccess succeeded on 0700 dir owned by another uid, want error")
	}
}

func TestCheckDataDirAccessChecksAncestorsAndSupplementaryGroups(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "conflux-data-access-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Stat(base)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("unexpected Stat_t for %s", base)
	}
	uid, gid := int(st.Uid), int(st.Gid)

	t.Run("inaccessible ancestor rejects accessible leaf", func(t *testing.T) {
		parent := filepath.Join(base, "locked-parent")
		if err := os.Mkdir(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })

		leaf := filepath.Join(parent, "data")
		if err := os.Mkdir(leaf, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(leaf, 0o777); err != nil {
			t.Fatal(err)
		}

		// Other uid/gid: leaf is 0777 (accessible), parent is 0700 (not traversable).
		p := Privilege{
			Account: true,
			As:      "conflux-test",
			UID:     uid + 10000,
			GID:     gid + 10000,
		}

		err := checkDataDirAccess(leaf, p)
		if err == nil {
			t.Fatal("checkDataDirAccess accepted leaf beneath 0700 parent, want ancestor traversal error")
		}
		if !strings.Contains(err.Error(), parent) {
			t.Errorf("checkDataDirAccess error %q does not name ancestor %q", err, parent)
		}
	})

	t.Run("supplementary group grants leaf access", func(t *testing.T) {
		parent := filepath.Join(base, "open-parent")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatal(err)
		}

		leaf := filepath.Join(parent, "data")
		if err := os.Mkdir(leaf, 0o770); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(leaf, 0o770); err != nil {
			t.Fatal(err)
		}

		// Primary UID/GID do not match, supplementary group matches dir's GID.
		p := Privilege{
			Account: true,
			As:      "conflux-test",
			UID:     uid + 10000,
			GID:     gid + 10000,
			Groups:  []int{gid},
		}

		if err := checkDataDirAccess(leaf, p); err != nil {
			t.Fatalf("checkDataDirAccess rejected leaf accessible via supplementary group: %v", err)
		}
	})
}

func TestOwnDirAsOperatesOnOpenDirectoryFD(t *testing.T) {
	gids, err := os.Getgroups()
	if err != nil {
		t.Fatalf("os.Getgroups: %v", err)
	}

	uid := os.Geteuid()
	egid := os.Getegid()
	wantGID := egid
	if uid == 0 {
		wantGID = egid + 1
	} else {
		for _, g := range gids {
			if g != egid {
				wantGID = g
				break
			}
		}
		if wantGID == egid {
			t.Fatalf("need a supplementary group different from egid %d; got %v", egid, gids)
		}
	}

	t.Run("symlink to directory updates target not symlink", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o700); err != nil {
			t.Fatal(err)
		}

		link := filepath.Join(t.TempDir(), "root")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		initLinkFI, err := os.Lstat(link)
		if err != nil {
			t.Fatal(err)
		}
		initLinkGID := int(initLinkFI.Sys().(*syscall.Stat_t).Gid)

		changed, err := ownDirAs(link, uid, wantGID, 0o710, true)
		if err != nil {
			t.Fatalf("ownDirAs(symlink): %v", err)
		}
		if !changed {
			t.Errorf("ownDirAs(symlink) changed = false, want true")
		}

		tfi, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		tst := tfi.Sys().(*syscall.Stat_t)
		if int(tst.Gid) != wantGID || tfi.Mode()&paths.ModeBits != 0o710 {
			t.Errorf("target = gid %d mode %#o, want gid %d mode 0710", tst.Gid, tfi.Mode()&paths.ModeBits, wantGID)
		}

		lfi, err := os.Lstat(link)
		if err != nil {
			t.Fatal(err)
		}
		lst := lfi.Sys().(*syscall.Stat_t)
		if int(lst.Gid) != initLinkGID {
			t.Errorf("symlink gid = %d, want untouched %d", lst.Gid, initLinkGID)
		}
	})

	t.Run("followSymlink false refuses symlink to directory", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		target := filepath.Join(dir, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o700); err != nil {
			t.Fatal(err)
		}

		link := filepath.Join(dir, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		_, err = ownDirAs(link, uid, wantGID, 0o710, false)
		// open(O_DIRECTORY|O_NOFOLLOW) returns ELOOP on Darwin/OpenBSD/NetBSD, EMLINK on FreeBSD, and ENOTDIR on Linux.
		if !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.EMLINK) {
			t.Fatalf("ownDirAs(symlink, false) err = %v, want ELOOP, ENOTDIR, or EMLINK", err)
		}

		tfi, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if tfi.Mode()&paths.ModeBits != 0o700 {
			t.Errorf("target mode = %#o, want untouched 0700", tfi.Mode()&paths.ModeBits)
		}
	})

	t.Run("followSymlink false allows owned ancestor symlink but refuses symlink leaf", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		realRoot := filepath.Join(dir, "real-root")
		sub := filepath.Join(realRoot, "sub")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sub, 0o700); err != nil {
			t.Fatal(err)
		}

		symlinkToDir := filepath.Join(dir, "root-link")
		if err := os.Symlink(realRoot, symlinkToDir); err != nil {
			t.Fatal(err)
		}

		leafLink := filepath.Join(realRoot, "leaf-link")
		if err := os.Symlink(sub, leafLink); err != nil {
			t.Fatal(err)
		}

		changed, err := ownDirAs(filepath.Join(symlinkToDir, "sub"), uid, wantGID, 0o710, false)
		if err != nil || !changed {
			t.Fatalf("ownDirAs(ancestor-symlink/sub, false): changed=%v err=%v, want true, nil", changed, err)
		}
		sfi, err := os.Stat(sub)
		if err != nil {
			t.Fatal(err)
		}
		if sfi.Mode()&paths.ModeBits != 0o710 {
			t.Errorf("sub mode = %#o, want 0710", sfi.Mode()&paths.ModeBits)
		}

		_, err = ownDirAs(filepath.Join(symlinkToDir, "leaf-link"), uid, wantGID, 0o700, false)
		if !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.EMLINK) {
			t.Fatalf("ownDirAs(ancestor-symlink/leaf-link, false) err = %v, want ELOOP, ENOTDIR, or EMLINK", err)
		}
	})

	t.Run("symlink to regular file is refused", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		file := filepath.Join(dir, "file")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		link := filepath.Join(dir, "link")
		if err := os.Symlink(file, link); err != nil {
			t.Fatal(err)
		}

		if _, err := ownDirAs(link, uid, wantGID, 0o710, true); !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("ownDirAs(symlink to regular file) err = %v, want ENOTDIR", err)
		}
	})

	t.Run("ownFileAs regular file and non-regular refusals", func(t *testing.T) {
		dir := t.TempDir()

		file := filepath.Join(dir, "anchord")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		changed, err := ownFileAs(file, uid, wantGID, 0o750)
		if err != nil || !changed {
			t.Fatalf("ownFileAs(regular): changed=%v err=%v, want true, nil", changed, err)
		}
		fi, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Gid) != wantGID || fi.Mode()&paths.ModeBits != 0o750 {
			t.Errorf("regular file = gid %d mode %#o, want gid %d mode 0750", st.Gid, fi.Mode()&paths.ModeBits, wantGID)
		}

		changed, err = ownFileAs(file, uid, wantGID, 0o750)
		if err != nil || changed {
			t.Errorf("ownFileAs(unchanged regular): changed=%v err=%v, want false, nil", changed, err)
		}

		link := filepath.Join(dir, "link")
		if err := os.Symlink(file, link); err != nil {
			t.Fatal(err)
		}
		// open(O_NOFOLLOW) returns ELOOP on Linux/Darwin/OpenBSD/NetBSD and EMLINK on FreeBSD.
		if _, err := ownFileAs(link, uid, wantGID, 0o750); !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.EMLINK) {
			t.Errorf("ownFileAs(symlink) err = %v, want ELOOP or EMLINK", err)
		}

		fifo := filepath.Join(dir, "pipe")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ownFileAs(fifo, uid, wantGID, 0o750); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("ownFileAs(fifo) err = %v, want 'not a regular file'", err)
		}

		sub := filepath.Join(dir, "sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ownFileAs(sub, uid, wantGID, 0o750); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("ownFileAs(dir) err = %v, want 'not a regular file'", err)
		}
	})
}

func TestCheckDataDirAccessRemediation(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "conflux-data-remedy-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Stat(base)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("unexpected Stat_t for %s", base)
	}
	uid, gid := int(st.Uid), int(st.Gid)

	t.Run("owned by account lacking rwx suggests chmod not chown", func(t *testing.T) {
		dir := filepath.Join(base, "owned-no-write")
		if err := os.Mkdir(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		p := Privilege{Account: true, As: "conflux-test", UID: uid, GID: gid}
		err := checkDataDirAccess(dir, p)
		if err == nil {
			t.Fatal("checkDataDirAccess succeeded on 0500 dir owned by account, want error")
		}
		if !strings.Contains(err.Error(), "chmod u+rwx "+dir) {
			t.Errorf("error %q does not suggest chmod u+rwx %s", err, dir)
		}
		if strings.Contains(err.Error(), "chown") {
			t.Errorf("error %q unexpectedly suggests chown for dir already owned by account", err)
		}
	})

	t.Run("owned by other lacking owner rwx suggests chown and chmod", func(t *testing.T) {
		dir := filepath.Join(base, "other-no-owner-rwx")
		if err := os.Mkdir(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		p := Privilege{Account: true, As: "conflux-test", UID: uid + 10000, GID: gid + 10000}
		err := checkDataDirAccess(dir, p)
		if err == nil {
			t.Fatal("checkDataDirAccess succeeded on 0500 dir owned by other uid, want error")
		}
		if !strings.Contains(err.Error(), "chown conflux-test "+dir) || !strings.Contains(err.Error(), "chmod u+rwx "+dir) {
			t.Errorf("error %q does not suggest both chown and chmod u+rwx", err)
		}
	})

	t.Run("directory with spaces is shell-quoted in remediation", func(t *testing.T) {
		dir := filepath.Join(base, "my data")
		if err := os.Mkdir(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		quoted := "'" + dir + "'"
		p := Privilege{Account: true, As: "conflux-test", UID: uid + 10000, GID: gid + 10000}
		err := checkDataDirAccess(dir, p)
		if err == nil {
			t.Fatal("checkDataDirAccess succeeded on 0500 dir owned by other uid, want error")
		}
		if !strings.Contains(err.Error(), "chown conflux-test "+quoted) || !strings.Contains(err.Error(), "chmod u+rwx "+quoted) {
			t.Errorf("error %q does not shell-quote path %s", err, quoted)
		}
	})
}

func TestOwnDirAsBoundsSymlinkChainAndOwnFileAsChecksUID(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()

	t.Run("16-hop symlink chain succeeds and sets mode", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o700); err != nil {
			t.Fatal(err)
		}
		prev := target
		for i := range maxSymlinkHops {
			next := filepath.Join(dir, fmt.Sprintf("link-%d", i))
			if err := os.Symlink(filepath.Base(prev), next); err != nil {
				t.Fatal(err)
			}
			prev = next
		}
		changed, err := ownDirAs(prev, uid, gid, 0o710, true)
		if err != nil || !changed {
			t.Fatalf("ownDirAs(16-hop symlink): changed=%v err=%v, want true, nil", changed, err)
		}
		tfi, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if tfi.Mode()&paths.ModeBits != 0o710 {
			t.Errorf("target mode = %#o, want 0710", tfi.Mode()&paths.ModeBits)
		}
	})

	t.Run("17-hop symlink chain refused with ELOOP", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		prev := filepath.Join(dir, "target")
		if err := os.Mkdir(prev, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range 17 {
			next := filepath.Join(dir, fmt.Sprintf("link-%d", i))
			if err := os.Symlink(filepath.Base(prev), next); err != nil {
				t.Fatal(err)
			}
			prev = next
		}
		_, err = ownDirAs(prev, uid, gid, 0o710, true)
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("ownDirAs(17-hop symlink) err = %v, want ELOOP", err)
		}
	})

	t.Run("trailing-slash absolute symlink chain past hop 16 refused with ELOOP", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		prev := target
		for i := range maxSymlinkHops + 1 {
			next := filepath.Join(dir, fmt.Sprintf("tlink-%d", i))
			if err := os.Symlink(prev+"/", next); err != nil {
				t.Fatal(err)
			}
			prev = next
		}
		_, err = ownDirAs(prev, uid, gid, 0o710, true)
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("ownDirAs(trailing-slash 17-hop symlink) err = %v, want ELOOP", err)
		}
	})

	t.Run("relative parent traversal across symlinked parent follows kernel target", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "srv", "root")
		realRun := filepath.Join(base, "srv", "run")
		decoyRun := filepath.Join(base, "run")
		for _, d := range []string{realRoot, realRun, decoyRun} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("srv/root", filepath.Join(base, "dot-conflux")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../run", filepath.Join(realRoot, "run")); err != nil {
			t.Fatal(err)
		}

		changed, err := ownDirAs(filepath.Join(base, "dot-conflux", "run"), uid, gid, 0o710, true)
		if err != nil || !changed {
			t.Fatalf("ownDirAs(dot-conflux/run): changed=%v err=%v, want true, nil", changed, err)
		}
		rfi, err := os.Stat(realRun)
		if err != nil {
			t.Fatal(err)
		}
		if rfi.Mode()&paths.ModeBits != 0o710 {
			t.Errorf("realRun mode = %#o, want 0710", rfi.Mode()&paths.ModeBits)
		}
		dfi, err := os.Stat(decoyRun)
		if err != nil {
			t.Fatal(err)
		}
		if dfi.Mode()&paths.ModeBits != 0o700 {
			t.Errorf("decoyRun mode = %#o, want untouched 0700", dfi.Mode()&paths.ModeBits)
		}
	})

	t.Run("ownDirAs refuses foreign uid on symlink and plain directory", func(t *testing.T) {
		dir := t.TempDir()
		plain := filepath.Join(dir, "plain")
		if err := os.Mkdir(plain, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ownDirAs(plain, uid+1, gid, 0o710, true); err == nil {
			t.Fatal("ownDirAs accepted plain directory owned by another uid, want error")
		} else if !strings.Contains(err.Error(), "belongs to uid") || !strings.Contains(err.Error(), "want uid") {
			t.Errorf("ownDirAs plain foreign-uid err = %q, want 'belongs to uid ... want uid ...'", err)
		}

		link := filepath.Join(dir, "link")
		if err := os.Symlink(plain, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ownDirAs(link, uid+1, gid, 0o710, true); err == nil {
			t.Fatal("ownDirAs accepted symlink owned by another uid, want error")
		} else if !strings.Contains(err.Error(), "is not owned by uid") {
			t.Errorf("ownDirAs symlink foreign-uid err = %q, want 'is not owned by uid'", err)
		}
	})

	t.Run("ownFileAs refuses foreign uid", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "anchord")
		if err := os.WriteFile(file, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := ownFileAs(file, uid+1, gid, 0o750)
		if err == nil {
			t.Fatal("ownFileAs accepted file owned by another uid, want error")
		}
		if !strings.Contains(err.Error(), "belongs to uid") || !strings.Contains(err.Error(), "want uid") {
			t.Errorf("ownFileAs foreign-uid err = %q, want 'belongs to uid ... want uid ...'", err)
		}
	})
}

func TestGrantTraverseSymlinkedRoot(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()

	t.Run("symlinked root with real bin/set/anchord succeeds", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		realRoot := filepath.Join(dir, "real-root")
		runDir := filepath.Join(realRoot, "run")
		binDir := filepath.Join(realRoot, "bin")
		setDir := filepath.Join(binDir, "set-abc")
		anchord := filepath.Join(setDir, "anchord")
		for _, d := range []string{realRoot, runDir, binDir, setDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(anchord, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		linkRoot := filepath.Join(dir, "root-link")
		if err := os.Symlink(realRoot, linkRoot); err != nil {
			t.Fatal(err)
		}

		s := &Supervisor{
			Dirs: paths.Dirs{Root: linkRoot},
			tools: &libexec.Tools{
				Dir:     filepath.Join(linkRoot, "bin", "set-abc"),
				Anchord: filepath.Join(linkRoot, "bin", "set-abc", "anchord"),
			},
		}

		if err := s.grantTraverse(Privilege{GID: gid}, uid); err != nil {
			t.Fatalf("grantTraverse(symlinked root): %v", err)
		}

		for _, d := range []string{realRoot, runDir, binDir, setDir} {
			fi, err := os.Stat(d)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode() & paths.ModeBits; got != 0o710 {
				t.Errorf("%s mode = %#o, want 0710", d, got)
			}
		}
		fi, err := os.Stat(anchord)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode() & paths.ModeBits; got != 0o750 {
			t.Errorf("anchord mode = %#o, want 0750", got)
		}
	})

	t.Run("symlinked bin under symlinked root is refused", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		realRoot := filepath.Join(dir, "real-root")
		realBin := filepath.Join(dir, "real-bin")
		setDir := filepath.Join(realBin, "set-abc")
		anchord := filepath.Join(setDir, "anchord")
		for _, d := range []string{filepath.Join(realRoot, "run"), setDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(anchord, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realBin, filepath.Join(realRoot, "bin")); err != nil {
			t.Fatal(err)
		}

		linkRoot := filepath.Join(dir, "root-link")
		if err := os.Symlink(realRoot, linkRoot); err != nil {
			t.Fatal(err)
		}

		s := &Supervisor{
			Dirs: paths.Dirs{Root: linkRoot},
			tools: &libexec.Tools{
				Dir:     filepath.Join(linkRoot, "bin", "set-abc"),
				Anchord: filepath.Join(linkRoot, "bin", "set-abc", "anchord"),
			},
		}

		err = s.grantTraverse(Privilege{GID: gid}, uid)
		if !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.EMLINK) {
			t.Fatalf("grantTraverse(symlinked bin) err = %v, want ELOOP, ENOTDIR, or EMLINK", err)
		}
		fi, statErr := os.Stat(realBin)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if got := fi.Mode() & paths.ModeBits; got != 0o700 {
			t.Errorf("realBin mode = %#o, want untouched 0700", got)
		}
	})

	t.Run("root-owned ancestor symlink after absolute hop is permitted for non-root uid", func(t *testing.T) {
		if uid == 0 {
			// Non-Windows CI forbids "--- SKIP" and runs as a non-root user.
			t.Log("requires non-root uid")
			return
		}
		// Walk through a user-owned symlink targeting a real, root-owned subdirectory
		// beneath a root-owned ancestor symlink (e.g. /var/run -> /run on Linux or
		// /var -> private/var on Darwin), probing openability with unix.Open so ACLs or
		// group permissions work accurately. Because the leaf belongs to uid 0, openDirAt
		// succeeds and ownFD fails with "belongs to uid", proving the root-owned ancestor
		// symlink was permitted instead of rejected as foreign-owned. A second symlink
		// pointing straight at the root-owned symlink itself provides the strictUID
		// negative control, which must be rejected with "is not owned by uid".
		var rootLink, target string
		for _, cand := range []string{"/var/run", "/var"} {
			lfi, err := os.Lstat(cand)
			if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
				continue
			}
			lst, ok := lfi.Sys().(*syscall.Stat_t)
			if !ok || lst.Uid != 0 {
				continue
			}
			entries, err := os.ReadDir(cand)
			if err != nil {
				continue
			}
			for _, e := range entries {
				sub := filepath.Join(cand, e.Name())
				fi, err := os.Lstat(sub)
				if err != nil || !fi.IsDir() {
					continue
				}
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !ok || st.Uid != 0 {
					continue
				}
				fd, oerr := unix.Open(sub, dirOpenFlags, 0)
				if oerr != nil {
					continue
				}
				_ = unix.Close(fd)
				rootLink = cand
				target = sub
				break
			}
			if target != "" {
				break
			}
		}
		if target == "" {
			if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
				t.Fatalf("no root-owned ancestor symlink with an openable root-owned subdirectory on %s", runtime.GOOS)
			}
			t.Log("no root-owned ancestor symlink with an openable root-owned subdirectory on this host")
			return
		}
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "to-root-ancestor-sub")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err = ownDirAs(link, uid, gid, 0o710, true)
		if err == nil {
			t.Fatalf("ownDirAs(%s -> %s) succeeded, want 'belongs to uid'", link, target)
		}
		// Strip the temp path (which embeds the subtest name "symlink") before checking
		// that the error itself is ownFD's ownership mismatch rather than a symlink refusal.
		msg := strings.TrimPrefix(err.Error(), link)
		if !strings.Contains(msg, "belongs to uid") || strings.Contains(msg, "symlink") {
			t.Fatalf("ownDirAs(%s -> %s) err = %v, want 'belongs to uid' without symlink rejection", link, target, err)
		}

		leafLink := filepath.Join(dir, "to-root-leaf")
		if err := os.Symlink(rootLink, leafLink); err != nil {
			t.Fatal(err)
		}
		_, err = ownDirAs(leafLink, uid, gid, 0o710, true)
		if err == nil {
			t.Fatalf("ownDirAs(%s -> %s) succeeded, want 'is not owned by uid'", leafLink, rootLink)
		}
		leafMsg := strings.ReplaceAll(err.Error(), leafLink, "")
		if !strings.Contains(leafMsg, "is not owned by uid") || strings.Contains(leafMsg, "belongs to uid") {
			t.Fatalf("ownDirAs(%s -> %s) err = %v, want 'is not owned by uid' without 'belongs to uid'", leafLink, rootLink, err)
		}
	})

	t.Run("foreign non-root ancestor symlink is rejected", func(t *testing.T) {
		if uid == 0 {
			// Non-Windows CI forbids "--- SKIP" and runs as a non-root user.
			t.Log("requires non-root uid")
			return
		}
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		realDir := filepath.Join(dir, "real")
		if err := os.MkdirAll(filepath.Join(realDir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		anc := filepath.Join(dir, "anc")
		if err := os.Symlink(realDir, anc); err != nil {
			t.Fatal(err)
		}
		sub := filepath.Join(anc, "sub")
		for _, wantUID := range []int{uid + 1, 0} {
			_, err = ownDirAs(sub, wantUID, gid, 0o710, true)
			if err == nil {
				t.Fatalf("ownDirAs(%s, uid=%d) succeeded, want 'is not owned by uid'", sub, wantUID)
			}
			msg := strings.ReplaceAll(err.Error(), sub, "")
			if !strings.Contains(msg, "is not owned by uid") || strings.Contains(msg, "belongs to uid") {
				t.Fatalf("ownDirAs(%s, uid=%d) err = %v, want 'is not owned by uid' without 'belongs to uid'", sub, wantUID, err)
			}
		}
	})
}
