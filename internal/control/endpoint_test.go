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
