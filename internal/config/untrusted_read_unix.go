//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func readUntrustedIn(dir string, segs []string, max int64) ([]byte, error) {
	curFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	curPath := dir
	for _, seg := range segs[:len(segs)-1] {
		curPath = filepath.Join(curPath, seg)

		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EMLINK) {
				return nil, fmt.Errorf("%s is not a directory conflux reads: %w", curPath, err)
			}

			return nil, &os.PathError{Op: "openat", Path: curPath, Err: err}
		}

		_ = unix.Close(curFD)
		curFD = nextFD
	}

	leaf := segs[len(segs)-1]
	fullPath := filepath.Join(curPath, leaf)

	leafFD, err := unix.Openat(curFD, leaf, OpenUntrusted|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: fullPath, Err: err}
	}

	_ = unix.Close(curFD)
	curFD = -1

	f := os.NewFile(uintptr(leafFD), fullPath)
	defer f.Close()

	return readOpenedUntrusted(f, fullPath, max)
}
