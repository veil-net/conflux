package config

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestWalkShardsDeepAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	const depth = 160

	deep := filepath.Join(dir, "shards")
	for range depth {
		deep = filepath.Join(deep, "a")
	}
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "deep.shard"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		outside := t.TempDir()
		secretFile := filepath.Join(outside, "secret.shard")
		if err := os.WriteFile(secretFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "shards", "linkdir")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretFile, filepath.Join(dir, "shards", "link.shard")); err != nil {
			t.Fatal(err)
		}
	}

	var found []string
	WalkShards(dir, func(e os.DirEntry) bool {
		found = append(found, e.Name())
		return true
	})

	if want := []string{"deep.shard"}; !slices.Equal(found, want) {
		t.Fatalf("WalkShards found %v (depth=%d), want %v", found, depth, want)
	}

	// Verify early stop stops traversal cleanly.
	if err := os.WriteFile(filepath.Join(deep, "other.shard"), []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	WalkShards(dir, func(e os.DirEntry) bool {
		calls++
		return !strings.HasSuffix(e.Name(), ".shard")
	})
	if calls != 1 {
		t.Errorf("WalkShards called fn %d times after returning false, want 1", calls)
	}
}
