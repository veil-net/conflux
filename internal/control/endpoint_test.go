//go:build linux || darwin

package control

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
)

// TestTheControlSocketIsTheGroupsAlone: the channel is a socket outside .conflux, owned by the
// supervisor's account (root, under the service), group the control group, mode 0660 -- so the
// kernel lets only root and the group's members connect -- in a directory nobody else can write,
// so nobody else can put a socket of their own in its place. One left by a supervisor that died
// is replaced, and one a closed listener leaves is gone.
func TestTheControlSocketIsTheGroupsAlone(t *testing.T) {
	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(reachable(t), "conflux")
	path := filepath.Join(dir, "control.sock")

	// A directory others could write, and a socket left behind.
	if err := os.MkdirAll(dir, 0o777); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, nil, 0o666); err != nil {
		t.Fatal(err)
	}

	ln, err := Listen(path, g.Name)
	if err != nil {
		t.Fatal(err)
	}

	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	st := fi.Sys().(*syscall.Stat_t)
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 ||
		int(st.Uid) != os.Geteuid() || strconv.Itoa(int(st.Gid)) != g.Gid {
		t.Errorf("the socket is %v, owner %d group %d; want a socket, 0660, owner %d group %s",
			fi.Mode(), st.Uid, st.Gid, os.Geteuid(), g.Gid)
	}

	di, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}

	ds := di.Sys().(*syscall.Stat_t)
	if !di.IsDir() || di.Mode().Perm() != 0o755 || int(ds.Uid) != os.Geteuid() {
		t.Errorf("its directory is %v, owner %d; want 0755, owner %d", di.Mode(), ds.Uid, os.Geteuid())
	}

	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("a closed channel left its socket: %v", err)
	}
}

// TestTheDefaultEndpointIsOutsideTheRoot: the socket is where the platform keeps a running
// service's sockets, never in .conflux, which stays root's alone.
func TestTheDefaultEndpointIsOutsideTheRoot(t *testing.T) {
	want := map[string]string{"linux": "/run/conflux/control.sock", "darwin": "/var/run/conflux/control.sock"}

	for goos, p := range want {
		if got := PathFor(goos); got != p {
			t.Errorf("%s: %q, want %q", goos, got, p)
		}
	}
}

// TestASocketTheGroupCannotBeGivenIsRefused: a socket that cannot be given to the control group
// is not served at all, rather than served as the account's own. Only an account that is not
// root can be refused a group, so as root there is nothing to see.
func TestASocketTheGroupCannotBeGivenIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give a file any group")
	}

	gids, err := os.Getgroups()
	if err != nil || os.Getegid() == 0 || slices.Contains(gids, 0) {
		t.Skipf("this account (gid %d, groups %v) is in group 0", os.Getegid(), gids)
	}

	path := filepath.Join(reachable(t), "c", "control.sock")

	ln, err := Listen(path, groupOf(t, 0))
	if err == nil {
		_ = ln.Close()

		t.Fatalf("a socket the control group %s cannot be given was served", groupOf(t, 0))
	}

	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the refused socket was left at %s: %v", path, err)
	}
}

// TestOwnDirClearsSpecialModeBitsAndRepairsGID: ownDir strips special mode bits (sticky/setgid)
// even when Perm() is already 0755, and repairs a directory's group when it differs from egid.
func TestOwnDirClearsSpecialModeBitsAndRepairsGID(t *testing.T) {
	dir := filepath.Join(reachable(t), "conflux-own")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o755|os.ModeSticky); err != nil {
		t.Fatal(err)
	}

	var changedGID bool
	if gids, err := os.Getgroups(); err == nil {
		for _, g := range gids {
			if g != os.Getegid() {
				if err := os.Lchown(dir, -1, g); err == nil {
					changedGID = true
					break
				}
			}
		}
	}

	if err := ownDir(dir); err != nil {
		t.Fatalf("ownDir: %v", err)
	}

	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}

	if got := fi.Mode() &^ fs.ModeDir; got != 0o755 {
		t.Errorf("ownDir left mode %v (%#o), want 0755 with no special bits", fi.Mode(), got)
	}

	if changedGID {
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Gid) != os.Getegid() {
			t.Errorf("ownDir left gid %d, want %d", st.Gid, os.Getegid())
		}
	}
}

// TestOwnDirRefusesSymlinkToDir: ownDir opens with O_NOFOLLOW|O_DIRECTORY and refuses a symlink
// even when it points at an existing directory, leaving the target untouched.
func TestOwnDirRefusesSymlinkToDir(t *testing.T) {
	base := reachable(t)
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o700); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	err := ownDir(link)
	// open(O_DIRECTORY|O_NOFOLLOW) returns ELOOP on Darwin/OpenBSD/NetBSD, EMLINK on FreeBSD, and ENOTDIR on Linux.
	if !errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.EMLINK) {
		t.Fatalf("ownDir(symlink) err = %v, want ELOOP, ENOTDIR, or EMLINK", err)
	}

	fi, statErr := os.Stat(target)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("target mode = %#o, want untouched 0700", fi.Mode().Perm())
	}
}

// TestRemoveEndpointRemovesSocketAndEmptyDirOnly: RemoveEndpoint deletes the socket and its
// parent directory when empty, is idempotent when either is already gone, and refuses to delete
// a directory that holds other entries.
func TestRemoveEndpointRemovesSocketAndEmptyDirOnly(t *testing.T) {
	dir := filepath.Join(reachable(t), "conflux-rm")
	sock := filepath.Join(dir, "control.sock")

	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RemoveEndpoint(sock); err != nil {
		t.Fatalf("RemoveEndpoint: %v", err)
	}

	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty parent directory remained: %v", err)
	}

	// Idempotent when already gone.
	if err := RemoveEndpoint(sock); err != nil {
		t.Fatalf("second RemoveEndpoint: %v", err)
	}

	// Non-empty directory: removes socket, preserves sibling file and returns an error.
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	sibling := filepath.Join(dir, "keep")
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(sibling, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RemoveEndpoint(sock); err == nil {
		t.Fatal("RemoveEndpoint succeeded on a non-empty directory")
	}

	if _, err := os.Lstat(sock); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("socket was not removed: %v", err)
	}

	if _, err := os.Lstat(sibling); err != nil {
		t.Errorf("sibling file was removed: %v", err)
	}
}
