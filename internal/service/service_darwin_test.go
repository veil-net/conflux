//go:build darwin

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestLaunchdRemoveReportsUnloadTimeout(t *testing.T) {
	onPath(t, map[string]string{
		"launchctl": `#!/bin/sh
case "$1" in
bootout)
  echo 'Boot-out failed: 5: Input/output error' >&2
  exit 5 ;;
print)
  exit 0 ;;
*)
  exit 0 ;;
esac
`,
	})

	l := launchd{unloadTimeout: 20 * time.Millisecond}

	plist := filepath.Join(t.TempDir(), Label+".plist")
	if err := os.WriteFile(plist, []byte("<plist/>\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := l.remove(plist)
	if err == nil || !strings.Contains(err.Error(), "Boot-out failed") || !strings.Contains(err.Error(), "did not unload") {
		t.Errorf("remove = %v; want both bootout error and unload timeout", err)
	}
	if _, statErr := os.Lstat(plist); !os.IsNotExist(statErr) {
		t.Errorf("%s is still there (%v)", plist, statErr)
	}
}

func TestLaunchdEnableIfDisabled(t *testing.T) {
	for _, tc := range []struct {
		name       string
		output     string
		wantEnable bool
	}{
		{
			name:       "disabled word",
			output:     "\t\"org.veilnet.conflux\" => disabled\n",
			wantEnable: true,
		},
		{
			name:       "true bool",
			output:     "\t\"org.veilnet.conflux\" => true\n",
			wantEnable: true,
		},
		{
			name:       "enabled word",
			output:     "\t\"org.veilnet.conflux\" => enabled\n",
			wantEnable: false,
		},
		{
			name:       "false bool",
			output:     "\t\"org.veilnet.conflux\" => false\n",
			wantEnable: false,
		},
		{
			name:       "other label disabled",
			output:     "\t\"org.example.other\" => disabled\n",
			wantEnable: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logFile := filepath.Join(t.TempDir(), "calls.log")
			onPath(t, map[string]string{
				"launchctl": `#!/bin/sh
echo "$*" >> "` + logFile + `"
if [ "$1" = print-disabled ]; then
  printf '%s' '` + tc.output + `'
fi
exit 0
`,
			})

			enableIfDisabled()

			raw, err := os.ReadFile(logFile)
			if err != nil {
				t.Fatal(err)
			}
			gotEnable := strings.Contains(string(raw), "enable "+target)
			if gotEnable != tc.wantEnable {
				t.Errorf("enable called = %v, want %v (calls: %q)", gotEnable, tc.wantEnable, string(raw))
			}
		})
	}
}

func TestLaunchdRestartBranches(t *testing.T) {
	for _, tc := range []struct {
		name      string
		printExit string
		wantCall  string
		avoidCall string
	}{
		{
			name:      "not loaded uses bootstrap",
			printExit: "113",
			wantCall:  "bootstrap system " + plistPath,
			avoidCall: "kickstart",
		},
		{
			name:      "loaded uses kickstart",
			printExit: "0",
			wantCall:  "kickstart -k " + target,
			avoidCall: "bootstrap",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logFile := filepath.Join(t.TempDir(), "calls.log")
			onPath(t, map[string]string{
				"launchctl": `#!/bin/sh
echo "$*" >> "` + logFile + `"
if [ "$1" = print ]; then
  exit ` + tc.printExit + `
fi
exit 0
`,
			})

			var l launchd
			if err := l.Restart(); err != nil {
				t.Fatalf("Restart: %v", err)
			}

			raw, err := os.ReadFile(logFile)
			if err != nil {
				t.Fatal(err)
			}
			calls := string(raw)
			if !strings.Contains(calls, tc.wantCall) {
				t.Errorf("calls = %q, want %q", calls, tc.wantCall)
			}
			if strings.Contains(calls, tc.avoidCall) {
				t.Errorf("calls = %q, unexpectedly contained %q", calls, tc.avoidCall)
			}
		})
	}
}
