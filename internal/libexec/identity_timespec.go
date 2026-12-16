//go:build darwin || freebsd

package libexec

import (
	"os"
	"strconv"
	"syscall"
)

// appendFileIdentity appends what changes when a file's content does or it is replaced: its
// inode, and its modification and change times, the second of which no write can set back.
func appendFileIdentity(dst []byte, fi os.FileInfo) []byte {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return append(dst, fi.ModTime().String()...)
	}

	dst = strconv.AppendUint(dst, uint64(st.Ino), 10)
	dst = append(dst, ' ')
	dst = strconv.AppendInt(dst, fi.ModTime().UnixNano(), 10)
	dst = append(dst, ' ')
	dst = strconv.AppendInt(dst, int64(st.Ctimespec.Sec), 10)
	dst = append(dst, '.')
	dst = strconv.AppendInt(dst, int64(st.Ctimespec.Nsec), 10)

	return dst
}
