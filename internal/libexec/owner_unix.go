//go:build !windows

package libexec

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/veil-net/conflux/internal/paths"
)

func canExec(path string, fi os.FileInfo) bool {
	return fi.Mode().Perm()&0o111 != 0 && unix.Access(path, unix.X_OK) == nil
}

func trustedOwner(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}

	// Extracted binaries are 0700 (or 0750 for anchord after grantTraverse).
	// Reject non-executable, group/world-writable, world-accessible, or special-bit modes
	// so Ensure and Intact re-extract rather than trusting or re-recording a widened file.
	m := fi.Mode() & paths.ModeBits
	if m&0o100 == 0 || m&^0o750 != 0 {
		return false
	}

	uid := int(st.Uid)

	return uid == 0 || uid == os.Geteuid()
}
