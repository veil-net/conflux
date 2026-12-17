//go:build windows

package service

import (
	"math"
	"os"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
)

// serviceFileOK reports whether the service executable at path is owned by and
// restricted to SYSTEM and Administrators alone.
func serviceFileOK(_ *os.File, path string) bool {
	return paths.OnlyAdmins(path)
}

// ensureServiceMode restricts an in-place service executable to SYSTEM and
// Administrators when src == dst. Returns ok=false when dst is not a single-link
// regular file owned by a trusted account so PlaceFrom falls through to
// copyExecutable and replaces it with an independent copy.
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

	if !config.Untrusted(fi, math.MaxInt64) || !config.SingleLink(f) {
		return false, nil
	}

	if paths.OnlyAdmins(path) {
		return true, nil
	}

	if !paths.Trusted(path) {
		return false, nil
	}

	if err := paths.Restrict(path, false); err != nil {
		return false, err
	}

	return true, nil
}
