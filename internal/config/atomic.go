package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/veil-net/conflux/internal/paths"
)

// TempPrefix begins the name of the temporary file every atomic write makes beside its target
// and renames over it: what the supervisor's tidy spares while it is young enough to be a
// write in progress.
const TempPrefix = ".tmp-"

// WriteFileAtomic replaces path with data, or leaves what was there.
//
// A crash, a full disk or a kill between the open and the write must not produce a
// truncated conflux.json or -- far worse -- a truncated manifest.b64, which would
// destroy an identity that has no second copy. So: write a sibling temporary file,
// fsync it, rename over the target, then fsync the directory so the rename itself
// survives a power cut.
//
// The mode is set on the file descriptor before any content reaches it. Writing
// and then chmod'ing leaves a window in which the secret exists at the umask's
// mode, and on a shared machine that window is the whole vulnerability.
func WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	return writeAtomicAs(path, perm, -1, -1, data)
}

// WriteFileAtomicAs is WriteFileAtomic for a file that belongs to uid and gid, given to
// them on the descriptor before any content reaches it, as the mode is: anchord's own
// configuration, which carries credentials and which anchord, running as its own account,
// has to be able to read. -1 leaves either as the creating process's.
func WriteFileAtomicAs(path string, data []byte, perm fs.FileMode, uid, gid int) error {
	return writeAtomicAs(path, perm, uid, gid, data)
}

// WriteFileAtomicIn is WriteFileAtomic anchored to dir via os.OpenRoot so neither the
// temporary file creation nor the rename can follow a symlinked parent directory or leaf.
func WriteFileAtomicIn(dir, base string, data []byte, perm fs.FileMode) (err error) {
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, '/') || strings.ContainsRune(base, '\\') || strings.ContainsRune(base, filepath.Separator) {
		return fmt.Errorf("invalid target file name %q", base)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open directory %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	tmp, tmpBase, err := createTempInRoot(root, dir, perm)
	if err != nil {
		return err
	}

	tmpPath := filepath.Join(dir, tmpBase)
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = root.Remove(tmpBase)
		}
	}()

	if err = finishAtomicTemp(tmp, tmpPath, perm, -1, -1, data); err != nil {
		return err
	}

	if err = root.Rename(tmpBase, base); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpPath, filepath.Join(dir, base), err)
	}

	paths.SyncDir(dir)

	return nil
}

// ProbeWritableIn verifies that dir accepts exclusive temporary file creation and removal
// through os.OpenRoot using TempPrefix, without touching any existing file.
func ProbeWritableIn(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open directory %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	tmp, tmpBase, err := createTempInRoot(root, dir, 0o600)
	if err != nil {
		return err
	}

	_ = tmp.Close()
	if err := root.Remove(tmpBase); err != nil {
		return fmt.Errorf("remove probe file %s: %w", filepath.Join(dir, tmpBase), err)
	}

	return nil
}

func createTempInRoot(root *os.Root, dir string, perm fs.FileMode) (*os.File, string, error) {
	var buf [8]byte
	for range 32 {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, "", fmt.Errorf("generate temp name in %s: %w", dir, err)
		}

		tmpBase := TempPrefix + hex.EncodeToString(buf[:])
		f, err := root.OpenFile(tmpBase, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			return f, tmpBase, nil
		}

		if !errors.Is(err, fs.ErrExist) {
			return nil, "", fmt.Errorf("create temp file in %s: %w", dir, err)
		}
	}

	return nil, "", fmt.Errorf("create temp file in %s: too many collisions", dir)
}

func writeAtomicAs(path string, perm fs.FileMode, uid, gid int, chunks ...[]byte) (err error) {
	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, TempPrefix+"*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}

	tmpName := tmp.Name()

	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	if err = finishAtomicTemp(tmp, tmpName, perm, uid, gid, chunks...); err != nil {
		return err
	}

	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpName, path, err)
	}

	paths.SyncDir(dir)

	return nil
}

func finishAtomicTemp(tmp *os.File, tmpName string, perm fs.FileMode, uid, gid int, chunks ...[]byte) error {
	// Set ownership before widening permissions so the file is never exposed to root's
	// group before its final gid is applied, and so fchown cannot clear mode bits set by fchmod.
	if uid >= 0 || gid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", tmpName, err)
		}
	}

	// Explicitly, and before the write: CreateTemp is 0600 before umask, which is
	// neither reliably what we want nor reliably narrower.
	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}

	// On Windows the chmod above is a no-op. Restrict by ownership and DACL instead,
	// and do it while the file is still empty and under its temporary name.
	if perm&0o077 == 0 {
		if err := paths.Restrict(tmpName, false); err != nil {
			return fmt.Errorf("restrict %s: %w", tmpName, err)
		}
	}

	for _, c := range chunks {
		if _, err := tmp.Write(c); err != nil {
			return fmt.Errorf("write %s: %w", tmpName, err)
		}
	}

	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}

	return nil
}

// RemoveIfThere removes path, and a path already gone is success: what every caller that
// withdraws a file means, since it may never have been written.
func RemoveIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	return nil
}
