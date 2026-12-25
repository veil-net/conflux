//go:build windows

package libexec

import (
	"os"
	"path/filepath"
	"strings"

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
	// anchord.exe may carry NT SERVICE\conflux read+execute (granted by drop_windows.go),
	// so non-admin read/execute ACEs remain allowed while any non-admin write, delete, or
	// ACL-modification ACE triggers re-extraction. anchorctl.exe must stay admins-only.
	if strings.EqualFold(filepath.Base(path), "anchord.exe") {
		return paths.NoNonAdminWrite(path)
	}

	return paths.AdminsAlone(path)
}
