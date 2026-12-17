//go:build !windows

package service

import (
	"math"
	"os"

	"github.com/veil-net/conflux/internal/config"
)

// serviceFileOK reports whether an already-opened copy of the service executable
// is owned by conflux's effective account and held to 0700 (repairing a widened
// mode on our own file through the descriptor).
func serviceFileOK(f *os.File, path string) bool {
	ok, err := config.EnsureOwnedMode(f, path, 0o700)

	return err == nil && ok
}

// ensureServiceMode verifies or repairs an in-place service executable when src == dst.
// Returns ok=false when dst is not a single-link regular file owned by our effective
// account so PlaceFrom falls through to copyExecutable and replaces it atomically.
func ensureServiceMode(path string) (bool, error) {
	f, err := os.OpenFile(path, config.OpenUntrusted, 0)
	if err != nil {
		if fi, lerr := os.Lstat(path); lerr == nil && !fi.Mode().IsRegular() {
			return false, nil
		}

		return false, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return false, err
	}

	if !config.Untrusted(fi, math.MaxInt64) {
		return false, nil
	}

	return config.EnsureOwnedMode(f, path, 0o700)
}
