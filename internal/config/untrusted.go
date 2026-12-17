package config

import (
	"fmt"
	"io"
	"math"
	"os"
)

// ReadUntrusted reads a file in a directory another account can write -- anchord's own
// anchor directory, which belongs to the account it runs as -- without trusting the name:
// opened as OpenUntrusted says, and read only when Untrusted takes it, it has no second name,
// and it is no more than max bytes. So the supervisor or an administrator reading it cannot
// be turned into reading, or waiting on, whatever the account pointed the name at.
func ReadUntrusted(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, OpenUntrusted, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}

	if !Untrusted(fi, max) || !oneName(f) {
		return nil, fmt.Errorf("%s is not a file conflux reads", path)
	}

	var r io.Reader = f
	if max < math.MaxInt64 {
		r = io.LimitReader(f, max+1)
	}

	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, max)
	}

	return b, nil
}

// SingleLink reports whether f is a single-link file (no hard-link alias). Must be paired
// with Untrusted(fi, max): on Unix, Untrusted checks Nlink == 1 from FileInfo and SingleLink
// is a no-op; on Windows, SingleLink inspects the open handle's link count.
func SingleLink(f *os.File) bool { return oneName(f) }
