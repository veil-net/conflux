//go:build !windows

package service

import (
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
func ensureServiceMode(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = config.EnsureOwnedMode(f, path, 0o700)

	return err
}
