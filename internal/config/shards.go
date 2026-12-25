package config

import (
	"os"
	"path/filepath"
)

// WalkShards visits every regular file under dir/shards without following symlinks
// (including intra-root symlinks). Returning false from fn stops the walk early.
func WalkShards(dir string, fn func(os.DirEntry) bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()

	walkRootShards(root, "shards", fn)
}

func walkRootShards(root *os.Root, rel string, fn func(os.DirEntry) bool) bool {
	f, err := root.OpenFile(rel, OpenUntrusted, 0)
	if err != nil {
		return true
	}
	defer f.Close()

	if fi, err := f.Stat(); err != nil || !fi.IsDir() {
		return true
	}

	for {
		entries, err := f.ReadDir(64)
		for _, e := range entries {
			if e.Type().IsRegular() {
				if !fn(e) {
					return false
				}

				continue
			}

			if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				if !walkRootShards(root, filepath.Join(rel, e.Name()), fn) {
					return false
				}
			}
		}

		if err != nil || len(entries) == 0 {
			return true
		}
	}
}
