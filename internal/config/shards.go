package config

import (
	"os"
	"path/filepath"
)

// WalkShards visits every regular file under dir/shards without following symlinks
// (including intra-root symlinks). Returning false from fn stops the walk early.
// Traversal is iterative and closes each directory before descending into children,
// holding at most one subdirectory descriptor open at a time.
func WalkShards(dir string, fn func(os.DirEntry) bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()

	stack := []string{"shards"}
	for len(stack) > 0 {
		rel := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		sub, ok := readShardDir(root, rel, fn)
		if !ok {
			return
		}

		for i := len(sub) - 1; i >= 0; i-- {
			stack = append(stack, sub[i])
		}
	}
}

func readShardDir(root *os.Root, rel string, fn func(os.DirEntry) bool) ([]string, bool) {
	f, err := root.OpenFile(rel, OpenUntrusted, 0)
	if err != nil {
		return nil, true
	}
	defer f.Close()

	if fi, err := f.Stat(); err != nil || !fi.IsDir() {
		return nil, true
	}

	var sub []string

	for {
		entries, err := f.ReadDir(64)
		for _, e := range entries {
			if e.Type().IsRegular() {
				if !fn(e) {
					return nil, false
				}

				continue
			}

			if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				sub = append(sub, filepath.Join(rel, e.Name()))
			}
		}

		if err != nil || len(entries) == 0 {
			return sub, true
		}
	}
}
