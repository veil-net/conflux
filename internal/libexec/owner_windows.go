//go:build windows

package libexec

import (
	"os"

	"github.com/veil-net/conflux/internal/paths"
)

func canExec(path string, _ os.FileInfo) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}

	_ = f.Close()

	return true
}

func trustedOwner(path string, _ os.FileInfo) bool {
	return paths.Trusted(path)
}
