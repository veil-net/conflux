//go:build darwin

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLaunchdRemoveReportsPlistErrors: a launchctl bootout refusal is forgiven once the
// plist is gone, while a RemoveIfThere error is always returned -- even when exists(plist)
// is false (for example ENOTDIR when a parent path component is a regular file).
func TestLaunchdRemoveReportsPlistErrors(t *testing.T) {
	onPath(t, map[string]string{
		"launchctl": `#!/bin/sh
case "$1" in
bootout)
  echo 'Could not find service "org.veilnet.conflux" in domain for system' >&2
  exit 113 ;;
print)
  exit 113 ;;
*)
  exit 0 ;;
esac
`,
	})

	var l launchd

	t.Run("plist removed", func(t *testing.T) {
		plist := filepath.Join(t.TempDir(), Label+".plist")
		if err := os.WriteFile(plist, []byte("<plist/>\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := l.remove(plist); err != nil {
			t.Errorf("remove = %v; want nil, bootout refusal forgiven once plist is gone", err)
		}

		if _, err := os.Lstat(plist); !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", plist, err)
		}
	})

	t.Run("plist left behind", func(t *testing.T) {
		plist := filepath.Join(t.TempDir(), Label+".plist")
		if err := os.MkdirAll(filepath.Join(plist, "held"), 0o755); err != nil {
			t.Fatal(err)
		}

		err := l.remove(plist)
		if err == nil || !strings.Contains(err.Error(), plist) || !strings.Contains(err.Error(), "Could not find service") {
			t.Errorf("remove = %v; want both plist removal error and bootout refusal", err)
		}
	})

	t.Run("remove error with exists false", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "LaunchDaemons")
		if err := os.WriteFile(parent, nil, 0o644); err != nil {
			t.Fatal(err)
		}

		// A regular file where the parent directory belongs causes both os.Stat (exists)
		// and os.Remove (RemoveIfThere) to fail with ENOTDIR, even as root.
		plist := filepath.Join(parent, Label+".plist")

		err := l.remove(plist)
		if err == nil || !strings.Contains(err.Error(), plist) {
			t.Errorf("remove = %v; want RemoveIfThere error naming %s", err, plist)
		}

		if err != nil && strings.Contains(err.Error(), "Could not find service") {
			t.Errorf("remove = %v; want bootout refusal forgiven when exists(plist) is false", err)
		}
	})
}
