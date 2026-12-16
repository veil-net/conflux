//go:build windows

package libexec

import (
	"os"
	"strconv"
	"syscall"
)

// appendFileIdentity appends what changes when a file's content does or it is replaced: its
// creation and last write times.
func appendFileIdentity(dst []byte, fi os.FileInfo) []byte {
	a, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return append(dst, fi.ModTime().String()...)
	}

	dst = strconv.AppendUint(dst, uint64(a.CreationTime.HighDateTime), 10)
	dst = append(dst, '.')
	dst = strconv.AppendUint(dst, uint64(a.CreationTime.LowDateTime), 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, uint64(a.LastWriteTime.HighDateTime), 10)
	dst = append(dst, '.')
	dst = strconv.AppendUint(dst, uint64(a.LastWriteTime.LowDateTime), 10)

	return dst
}
