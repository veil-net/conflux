//go:build !windows

package libexec

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func canExec(path string, fi os.FileInfo) bool {
	return fi.Mode().Perm()&0o111 != 0 && unix.Access(path, unix.X_OK) == nil
}

func trustedOwner(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}

	uid := int(st.Uid)

	return uid == os.Geteuid() || uid == 0
}
