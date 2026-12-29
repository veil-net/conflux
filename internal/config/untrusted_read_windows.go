//go:build windows

package config

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func readUntrustedIn(dir string, segs []string, max int64) ([]byte, error) {
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

	curPath := dir
	for _, seg := range segs[:len(segs)-1] {
		curPath = filepath.Join(curPath, seg)

		p, err := windows.UTF16PtrFromString(curPath)
		if err != nil {
			return nil, fmt.Errorf("%s is not a directory conflux reads: %w", curPath, err)
		}

		h, err := windows.CreateFile(p, windows.GENERIC_READ, shareAll, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: curPath, Err: err}
		}

		var info windows.ByHandleFileInformation
		ierr := windows.GetFileInformationByHandle(h, &info)
		_ = windows.CloseHandle(h)
		if ierr != nil {
			return nil, &os.PathError{Op: "stat", Path: curPath, Err: ierr}
		}

		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return nil, fmt.Errorf("%s is not a directory conflux reads", curPath)
		}
	}

	fullPath := filepath.Join(curPath, segs[len(segs)-1])

	p, err := windows.UTF16PtrFromString(fullPath)
	if err != nil {
		return nil, fmt.Errorf("%s is not a file conflux reads: %w", fullPath, err)
	}

	h, err := windows.CreateFile(p, windows.GENERIC_READ, shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}

	f := os.NewFile(uintptr(h), fullPath)
	defer f.Close()

	return readOpenedUntrusted(f, fullPath, max)
}
