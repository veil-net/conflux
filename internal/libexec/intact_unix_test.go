//go:build !windows

package libexec

import (
	"io/fs"
	"os"
	"testing"

	"github.com/veil-net/conflux/internal/anchortest"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// TestIntactReExtractsWidenedOrUnexecutableMode: an extracted binary whose Unix mode was widened
// (group/world writable, world readable, or special bits) or stripped of owner-execute must not
// be accepted on the hot path or re-recorded into .verified; Intact must extract it again at 0700.
// 0750 (what grantTraverse gives anchord) stays accepted.
func TestIntactReExtractsWidenedOrUnexecutableMode(t *testing.T) {
	anchortest.Require(t)

	d := pathstest.Root(t)

	tools, err := Intact(d)
	if err != nil {
		t.Fatalf("Intact: %v", err)
	}

	// Control: 0750 (grantTraverse's mode for anchord) is accepted without re-extraction.
	if err := os.Chmod(tools.Anchord, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, ok := oursInfo(tools.Anchord, len(mustRead(t, tools.Anchord))); !ok {
		t.Fatal("oursInfo refused 0750, which grantTraverse sets on anchord")
	}

	for _, bad := range []fs.FileMode{0o600, 0o770, 0o777, 0o700 | fs.ModeSetuid} {
		if err := os.Chmod(tools.Anchord, bad); err != nil {
			t.Fatalf("chmod %#o: %v", bad, err)
		}

		again, err := Intact(d)
		if err != nil {
			t.Fatalf("Intact after chmod %#o: %v", bad, err)
		}

		fi, err := os.Lstat(again.Anchord)
		if err != nil {
			t.Fatal(err)
		}

		if got := fi.Mode() & paths.ModeBits; got != 0o700 {
			t.Errorf("after chmod %#o, Intact left mode %#o, want 0700", bad, got)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
