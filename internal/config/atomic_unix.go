//go:build !windows

package config

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"

	"github.com/veil-net/conflux/internal/paths"
)

// euid is the account conflux writes as: os.Geteuid, a variable only so a test that cannot give a
// file to another account can make its own file look like one.
var euid = os.Geteuid

// WriteFileIfChanged is WriteFileAtomic, with perm, unless path holds data already, and reports
// whether it wrote. What conflux puts back at every start -- the boot service's registration
// above all -- is written only where it was changed, so an unchanged file keeps its inode and
// its mtime and nothing watching it sees a change. One that holds data with another mode is
// given perm back where it is, which is no write: a registration made group- or world-writable
// since is the service manager running whatever its writer names. One that holds data and
// another account owns is written: its owner can make it writable or write it whenever it
// likes, and the file written in its place is the writer's.
//
// Unix alone: every registration it writes is a file a Unix service manager reads, and the
// SCM keeps the Windows service's itself.
func WriteFileIfChanged(path string, data []byte, perm fs.FileMode) (bool, error) {
	switch same, err := holds(path, data, perm); {
	case err != nil:
		return false, err
	case same:
		return false, nil
	}

	if err := WriteFileAtomic(path, data, perm); err != nil {
		return false, err
	}

	return true, nil
}

// holds reports whether path holds data already, in a file that can stay: only a regular
// file of the writer's own, since another account owning it can make it writable or write
// it whenever it likes, and a symlink or FIFO is never followed or blocked on. One of ours
// is given perm back where its mode is another, through the descriptor its bytes were read
// from, so the file compared is the one whose mode changes. A file that cannot be opened or
// read holds nothing, and is written.
func holds(path string, data []byte, perm fs.FileMode) (bool, error) {
	f, err := os.OpenFile(path, OpenUntrusted, 0)
	if err != nil {
		return false, nil
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !ownedRegular(fi) || fi.Size() != int64(len(data)) {
		return false, nil
	}

	// One byte past data is enough to catch a file that grew after Stat.
	buf := make([]byte, len(data)+1)
	n, err := io.ReadFull(f, buf)
	if (err != io.EOF && err != io.ErrUnexpectedEOF) || !bytes.Equal(buf[:n], data) {
		return false, nil
	}

	if err := repairMode(f, fi, path, perm); err != nil {
		return false, err
	}

	return true, nil
}

// EnsureOwnedMode reports whether the open regular file f is owned by conflux's effective
// account and held to perm (including setuid/setgid/sticky bits). One of ours whose
// mode differs is given perm back through f, so the file inspected is the one whose
// mode changes.
func EnsureOwnedMode(f *os.File, path string, perm fs.FileMode) (bool, error) {
	fi, err := f.Stat()
	if err != nil || !ownedRegular(fi) {
		return false, nil
	}

	if err := repairMode(f, fi, path, perm); err != nil {
		return false, err
	}

	return true, nil
}

func ownedRegular(fi os.FileInfo) bool {
	if !fi.Mode().IsRegular() {
		return false
	}

	st, ok := fi.Sys().(*syscall.Stat_t)

	return ok && int(st.Uid) == euid()
}

func repairMode(f *os.File, fi os.FileInfo, path string, perm fs.FileMode) error {
	if fi.Mode()&paths.ModeBits == perm {
		return nil
	}

	if err := f.Chmod(perm); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}

	return nil
}
