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
// Administrators when src == dst.
func ensureServiceMode(path string) error {
	if paths.OnlyAdmins(path) {
		return nil
	}

	return paths.Restrict(path, false)
}
