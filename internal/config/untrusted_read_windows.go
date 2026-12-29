//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func ntOpenError(path string, err error) error {
	var status windows.NTStatus
	if errors.As(err, &status) {
		err = status.Errno()
	}

	return &os.PathError{Op: "open", Path: path, Err: err}
}

func readUntrustedIn(dir string, segs []string, max int64) ([]byte, error) {
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, fmt.Errorf("%s is not a directory conflux reads: %w", dir, err)
	}

	curH, err := windows.CreateFile(dirPtr, windows.FILE_GENERIC_READ, shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer func() {
		if curH != 0 && curH != windows.InvalidHandle {
			_ = windows.CloseHandle(curH)
		}
	}()

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(curH, &info); err != nil {
		return nil, &os.PathError{Op: "stat", Path: dir, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, fmt.Errorf("%s is not a directory conflux reads", dir)
	}

	curPath := dir
	for _, seg := range segs[:len(segs)-1] {
		curPath = filepath.Join(curPath, seg)

		ustr, err := windows.NewNTUnicodeString(seg)
		if err != nil {
			return nil, fmt.Errorf("%s is not a directory conflux reads: %w", curPath, err)
		}

		oa := &windows.OBJECT_ATTRIBUTES{
			Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
			RootDirectory: curH,
			ObjectName:    ustr,
			Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		}

		var nextH windows.Handle
		var iosb windows.IO_STATUS_BLOCK
		ntErr := windows.NtCreateFile(
			&nextH,
			windows.FILE_GENERIC_READ,
			oa,
			&iosb,
			nil,
			0,
			shareAll,
			windows.FILE_OPEN,
			windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT,
			0,
			0,
		)
		runtime.KeepAlive(ustr)
		if ntErr != nil {
			return nil, ntOpenError(curPath, ntErr)
		}

		var segInfo windows.ByHandleFileInformation
		if ierr := windows.GetFileInformationByHandle(nextH, &segInfo); ierr != nil {
			_ = windows.CloseHandle(nextH)
			return nil, &os.PathError{Op: "stat", Path: curPath, Err: ierr}
		}

		if segInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || segInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = windows.CloseHandle(nextH)
			return nil, fmt.Errorf("%s is not a directory conflux reads", curPath)
		}

		_ = windows.CloseHandle(curH)
		curH = nextH
	}

	leaf := segs[len(segs)-1]
	fullPath := filepath.Join(curPath, leaf)

	ustr, err := windows.NewNTUnicodeString(leaf)
	if err != nil {
		return nil, fmt.Errorf("%s is not a file conflux reads: %w", fullPath, err)
	}

	oa := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: curH,
		ObjectName:    ustr,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}

	var leafH windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	ntErr := windows.NtCreateFile(
		&leafH,
		windows.FILE_GENERIC_READ,
		oa,
		&iosb,
		nil,
		0,
		shareAll,
		windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT,
		0,
		0,
	)
	runtime.KeepAlive(ustr)
	if ntErr != nil {
		return nil, ntOpenError(fullPath, ntErr)
	}

	_ = windows.CloseHandle(curH)
	curH = 0

	f := os.NewFile(uintptr(leafH), fullPath)
	defer f.Close()

	return readOpenedUntrusted(f, fullPath, max)
}
