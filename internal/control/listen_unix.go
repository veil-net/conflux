//go:build linux || darwin

package control

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/veil-net/conflux/internal/paths"
)

// Listen serves the channel at path, a socket owned by this process's account (root, under the
// service) and group, mode 0660, so the kernel lets only root and the group's members connect,
// in a directory this account owns and nobody else can write, made 0755 if it has to be made
// and given back that owner and mode if it was changed, so that nobody else can put a socket of
// their own at path. Whatever is at path is replaced: the caller holds serve.lock, so it is one a
// supervisor left that is no longer running. Close removes the socket.
func Listen(path, group string) (Listener, error) {
	gid, err := groupID(group)
	if err != nil {
		return nil, fmt.Errorf("the control group %s: %w", group, err)
	}

	dir := filepath.Dir(path)
	if err := ownDir(dir); err != nil {
		return nil, err
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove the socket a supervisor left at %s: %w", path, err)
	}

	// Bound under the process's umask until the two calls below: systemd's unit sets 0077, and
	// launchd leaves 022. Neither lets anybody but root connect, which takes write.
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}

	ln.SetUnlinkOnClose(true)

	err = os.Lchown(path, -1, int(gid))
	if err == nil {
		err = os.Chmod(path, 0o660)
	}

	if err != nil {
		_ = ln.Close()

		return nil, fmt.Errorf("give %s to the control group %s: %w", path, group, err)
	}

	return unixListener{ln}, nil
}

// ownDir makes dir, or gives it back, this account's own and 0755: a directory a link stands
// in for is refused, since what it points at is somebody else's to change.
func ownDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}

	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}

	if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
		if err := os.Lchown(dir, os.Geteuid(), os.Getegid()); err != nil {
			return fmt.Errorf("take back %s, which another account owns: %w", dir, err)
		}
	}

	if fi.Mode()&paths.ModeBits != 0o755 {
		return os.Chmod(dir, 0o755)
	}

	return nil
}

// RemoveEndpoint removes the control socket at path and its empty parent directory, ignoring
// paths that are already gone. It never removes other entries in the directory.
func RemoveEndpoint(path string) error {
	if path == "" {
		return nil
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if err := os.Remove(filepath.Dir(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	return nil
}

type unixListener struct{ ln *net.UnixListener }

func (l unixListener) Accept() (Conn, error) {
	c, err := l.ln.AcceptUnix()
	if err != nil {
		return nil, err
	}

	return unixConn{c}, nil
}

func (l unixListener) Close() error { return l.ln.Close() }

type unixConn struct{ *net.UnixConn }
