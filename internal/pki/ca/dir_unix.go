//go:build !windows

package ca

import (
	"fmt"
	"os"
	"syscall"
)

// checkOwner refuses a non-directory or one another account owns, without rejecting a
// widened mode that makeDir is about to narrow to 0700.
func checkOwner(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}

	switch {
	case !st.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	case st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()):
		return fmt.Errorf("%s belongs to another account, so it is not this account's CA to use", dir)
	}

	return nil
}

// checkDir refuses a CA directory another account owns, or one others may write: whoever can
// write it can replace the CA's certificate, its key or its record of what it issued.
func checkDir(dir string) error {
	if err := checkOwner(dir); err != nil {
		return err
	}

	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}

	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by others (%v), so its CA could have been changed by them: "+
			"make it 0700 (chmod 700 %s) if nobody did", dir, st.Mode().Perm(), dir)
	}

	return nil
}
