//go:build windows

package service

import (
	"os"

	"github.com/veil-net/conflux/internal/paths"
)

// serviceFileOK reports whether the service executable at path is owned by and
// restricted to SYSTEM and Administrators alone.
func serviceFileOK(_ *os.File, path string) bool {
	return paths.OnlyAdmins(path)
}

// ensureServiceMode restricts an in-place service executable to SYSTEM and
// Administrators when src == dst. Returns ok=false when dst is owned by an
// untrusted account so PlaceFrom falls through to copyExecutable and replaces it.
func ensureServiceMode(path string) (bool, error) {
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
