package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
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

	return readOpenedUntrusted(f, path, max)
}

// ReadUntrustedIn reads rel under dir using os.OpenRoot and OpenUntrusted on every parent
// directory segment and the leaf file, refusing empty/./.. segments, ':' or raw '\' on
// non-Windows, symlinks, hardlinks, non-regular files, and files larger than max bytes.
func ReadUntrustedIn(dir, rel string, max int64) ([]byte, error) {
	if rel == "" {
		return nil, errors.New("relative path must not be empty")
	}

	if filepath.IsAbs(rel) {
		return nil, fmt.Errorf("%s must be a relative path", rel)
	}

	rawCheck := rel
	if filepath.Separator == '\\' {
		rawCheck = strings.ReplaceAll(rawCheck, `\`, "/")
	} else if strings.ContainsRune(rawCheck, '\\') {
		return nil, fmt.Errorf("%s contains invalid path separator", rel)
	}

	if strings.ContainsRune(rawCheck, ':') {
		return nil, fmt.Errorf("%s contains invalid character ':'", rel)
	}

	segs := strings.Split(rawCheck, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("%s contains invalid path segment %q", rel, seg)
		}
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	cur := root
	for _, seg := range segs[:len(segs)-1] {
		df, err := cur.OpenFile(seg, OpenUntrusted, 0)
		if err != nil {
			return nil, err
		}

		fi, serr := df.Stat()
		_ = df.Close()
		if serr != nil {
			return nil, serr
		}

		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is not a directory conflux reads", filepath.Join(dir, seg))
		}

		next, err := cur.OpenRoot(seg)
		if err != nil {
			return nil, err
		}

		if cur != root {
			_ = cur.Close()
		}

		cur = next
	}

	if cur != root {
		defer func() { _ = cur.Close() }()
	}

	leaf := segs[len(segs)-1]
	f, err := cur.OpenFile(leaf, OpenUntrusted, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return readOpenedUntrusted(f, filepath.Join(dir, rel), max)
}

func readOpenedUntrusted(f *os.File, display string, max int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}

	if !Untrusted(fi, max) || !oneName(f) {
		return nil, fmt.Errorf("%s is not a file conflux reads", display)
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
		return nil, fmt.Errorf("%s exceeds %d bytes", display, max)
	}

	return b, nil
}

// SingleLink reports whether f is a single-link file (no hard-link alias). Must be paired
// with Untrusted(fi, max): on Unix, Untrusted checks Nlink == 1 from FileInfo and SingleLink
// is a no-op; on Windows, SingleLink inspects the open handle's link count.
func SingleLink(f *os.File) bool { return oneName(f) }
