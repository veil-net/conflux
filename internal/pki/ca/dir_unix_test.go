//go:build !windows

package ca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/pki"
)

// TestADirectoryOthersMayWriteIsRefused: a CA whose directory became group-writable is not
// opened; one made in an empty 0775 directory is narrowed to 0700.
func TestADirectoryOthersMayWriteIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	if err := os.Mkdir(dir, 0o775); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}

	c, err := Init(dir, InitOptions{
		Name: "Test", Org: "Conflux, Tests", RootAlg: pki.MLDSA87,
		RootDays: 3650, LeafDays: 90, CRLDays: 7, Passphrase: pass,
	}, now)
	if err != nil {
		t.Fatalf("Init into pre-existing 0775 empty directory: %v", err)
	}
	c.Close()

	if st, _ := os.Stat(c.Dir); st.Mode().Perm() != 0o700 {
		t.Errorf("the CA directory is %04o, want 0700", st.Mode().Perm())
	}

	if err := os.Chmod(c.Dir, 0o770); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(c.Dir); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Errorf("a group-writable CA: %v", err)
	}
}
