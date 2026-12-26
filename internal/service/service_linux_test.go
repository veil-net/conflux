package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTheUnitsFourDropinDirectoriesAreRemoved: systemd reads drop-ins for the unit from /etc and
// from /run, an administrator's and systemctl set-property's (system.control) alike, persistent
// and for the boot, and any of them would make the unit that runs other than the one conflux
// writes. Another unit's are left alone.
func TestTheUnitsFourDropinDirectoriesAreRemoved(t *testing.T) {
	root := t.TempDir()

	dirs := []string{
		"etc/systemd/system/conflux.service.d",
		"etc/systemd/system.control/conflux.service.d",
		"run/systemd/system/conflux.service.d",
		"run/systemd/system.control/conflux.service.d",
	}

	const otherDir = "etc/systemd/system.control/other.service.d"

	for _, dir := range append(dirs, otherDir) {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(root, dir, "50-CPUWeight.conf"), []byte("[Service]\nCPUWeight=50\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if found, err := removeDropins(root); err != nil || !found {
		t.Fatalf("removeDropins = %v, %v; want the drop-ins found and removed", found, err)
	}

	for _, dir := range dirs {
		if _, err := os.Lstat(filepath.Join(root, dir)); !os.IsNotExist(err) {
			t.Errorf("/%s is still there (%v)", dir, err)
		}
	}

	if _, err := os.Stat(filepath.Join(root, otherDir)); err != nil {
		t.Errorf("another unit's drop-ins went too: %v", err)
	}

	if found, err := removeDropins(root); err != nil || found {
		t.Errorf("removeDropins with none left = %v, %v; want nothing found", found, err)
	}
}

// TestRemoveDropinsReportsLstatErrors: a missing drop-in directory is ignored,
// while any other Lstat failure (such as ENOTDIR when a parent path component is
// a regular file) is reported rather than silently skipped.
func TestRemoveDropinsReportsLstatErrors(t *testing.T) {
	root := t.TempDir()

	parent := filepath.Join(root, "etc/systemd")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}

	// A regular file where a parent directory belongs forces Lstat of
	// etc/systemd/system/conflux.service.d to fail with ENOTDIR, even as root.
	if err := os.WriteFile(filepath.Join(parent, "system"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	// A second drop-in directory under /run must still be found and removed.
	runDropin := filepath.Join(root, "run/systemd/system/conflux.service.d")
	if err := os.MkdirAll(runDropin, 0o755); err != nil {
		t.Fatal(err)
	}

	found, err := removeDropins(root)
	if err == nil || !strings.Contains(err.Error(), "etc/systemd/system/conflux.service.d") {
		t.Errorf("removeDropins = (%v, %v); want Lstat error naming the blocked drop-in path", found, err)
	}

	if !found {
		t.Error("removeDropins reported found=false; want true for the /run drop-in it removed")
	}

	if _, statErr := os.Lstat(runDropin); !os.IsNotExist(statErr) {
		t.Errorf("%s is still there (%v)", runDropin, statErr)
	}
}

// TestRemoveSaysWhatItCouldNotRemove: what systemctl says is forgiven once the unit's file is
// gone -- a disable fails for a unit whose file went first -- but a file Remove could not remove
// is a trace of conflux left on the machine, said whatever became of the unit file.
func TestRemoveSaysWhatItCouldNotRemove(t *testing.T) {
	// A systemctl of the test's own, which answers every call and refuses a disable as systemd
	// does once the unit file is gone.
	onPath(t, map[string]string{
		"systemctl": "#!/bin/sh\n[ \"$1\" = disable ] && { echo 'Unit file conflux.service does not exist.' >&2; exit 1; }\nexit 0\n",
	})

	const dropin = "/etc/systemd/system.control/conflux.service.d"

	// registered is a root holding the unit, its wants link and a drop-in, with the one path
	// stuck, if any, a directory holding a file: a removal that cannot take it, root or not.
	registered := func(stuck string) string {
		root := t.TempDir()

		for _, dir := range []string{filepath.Dir(unitPath), filepath.Dir(wantsPath), dropin} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		if err := os.WriteFile(filepath.Join(root, dropin, "50-CPUWeight.conf"), nil, 0o644); err != nil {
			t.Fatal(err)
		}

		for _, path := range []string{unitPath, wantsPath} {
			var err error

			switch {
			case path == stuck:
				err = os.MkdirAll(filepath.Join(root, path, "held"), 0o755)
			case path == unitPath:
				err = os.WriteFile(filepath.Join(root, path), []byte("[Unit]\n"), 0o644)
			default:
				err = os.Symlink(unitPath, filepath.Join(root, path))
			}

			if err != nil {
				t.Fatal(err)
			}
		}

		return root
	}

	gone := func(root string, paths ...string) {
		t.Helper()

		for _, path := range paths {
			if _, err := os.Lstat(filepath.Join(root, path)); !os.IsNotExist(err) {
				t.Errorf("%s is still there (%v)", path, err)
			}
		}
	}

	t.Run("everything removed", func(t *testing.T) {
		root := registered("")

		if err := remove(root); err != nil {
			t.Errorf("remove = %v; want nil, the disable's refusal forgiven with the unit gone", err)
		}

		gone(root, unitPath, wantsPath, dropin)
	})

	t.Run("a wants link left", func(t *testing.T) {
		root := registered(wantsPath)

		err := remove(root)
		if err == nil || !strings.Contains(err.Error(), wantsPath) {
			t.Errorf("remove = %v; want the wants link it could not remove said, though the unit file went", err)
		}

		if err != nil && strings.Contains(err.Error(), "does not exist") {
			t.Errorf("remove = %v; want the disable's refusal forgiven, the unit file gone", err)
		}

		gone(root, unitPath, dropin)
	})

	t.Run("the unit file left", func(t *testing.T) {
		root := registered(unitPath)

		err := remove(root)
		if err == nil || !strings.Contains(err.Error(), unitPath) || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("remove = %v; want the unit file it could not remove and systemctl's refusal both said", err)
		}

		gone(root, wantsPath, dropin)
	})
}

func TestInstallSkipReloadFastPath(t *testing.T) {
	setupRoot := func(t *testing.T) (root, unit, wants, logFile string) {
		t.Helper()

		root = t.TempDir()
		for _, dir := range []string{
			filepath.Join(root, "run/systemd/system"),
			filepath.Join(root, filepath.Dir(unitPath)),
			filepath.Join(root, filepath.Dir(wantsPath)),
		} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		unit = filepath.Join(root, unitPath)
		wants = filepath.Join(root, wantsPath)
		logFile = filepath.Join(t.TempDir(), "systemctl.log")

		onPath(t, map[string]string{
			"systemctl": "#!/bin/sh\necho \"$*\" >> \"" + logFile + "\"\nexit 0\n",
		})

		return root, unit, wants, logFile
	}

	const exe = "/usr/local/bin/conflux"
	args := []string{"serve"}

	t.Run("unchanged unit and matching wants link skips reload and enable", func(t *testing.T) {
		root, unit, wants, logFile := setupRoot(t)
		if err := os.WriteFile(unit, []byte(systemdUnit(exe, args)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(unit, wants); err != nil {
			t.Fatal(err)
		}

		if err := install(root, exe, args...); err != nil {
			t.Fatalf("install: %v", err)
		}

		if raw, err := os.ReadFile(logFile); err == nil && len(raw) > 0 {
			t.Errorf("systemctl was called (%q); want fast path to skip daemon-reload and enable", string(raw))
		}
	})

	t.Run("drop-in present triggers reload and enable", func(t *testing.T) {
		root, unit, wants, logFile := setupRoot(t)
		if err := os.WriteFile(unit, []byte(systemdUnit(exe, args)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(unit, wants); err != nil {
			t.Fatal(err)
		}

		dropin := filepath.Join(root, dropinDirs[0])
		if err := os.MkdirAll(dropin, 0o755); err != nil {
			t.Fatal(err)
		}

		if err := install(root, exe, args...); err != nil {
			t.Fatalf("install: %v", err)
		}

		raw, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatal(err)
		}
		calls := string(raw)
		if !strings.Contains(calls, "daemon-reload") || !strings.Contains(calls, "enable "+unitName) {
			t.Errorf("systemctl calls = %q; want daemon-reload and enable %s", calls, unitName)
		}
	})

	t.Run("changed unit triggers reload and enable", func(t *testing.T) {
		root, unit, wants, logFile := setupRoot(t)
		if err := os.WriteFile(unit, []byte("[Unit]\nDescription=old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(unit, wants); err != nil {
			t.Fatal(err)
		}

		if err := install(root, exe, args...); err != nil {
			t.Fatalf("install: %v", err)
		}

		raw, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatal(err)
		}
		calls := string(raw)
		if !strings.Contains(calls, "daemon-reload") || !strings.Contains(calls, "enable "+unitName) {
			t.Errorf("systemctl calls = %q; want daemon-reload and enable %s", calls, unitName)
		}
	})
}

func TestDescribePropertyParsing(t *testing.T) {
	t.Run("not installed", func(t *testing.T) {
		if got := describe(t.TempDir()); got != "not installed" {
			t.Errorf("describe = %q, want %q", got, "not installed")
		}
	})

	t.Run("installed parses ActiveState and UnitFileState", func(t *testing.T) {
		root := t.TempDir()
		unit := filepath.Join(root, unitPath)
		if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unit, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		onPath(t, map[string]string{
			"systemctl": "#!/bin/sh\nprintf 'ActiveState=active\\nUnitFileState=enabled\\n'\n",
		})

		want := "active (systemd: conflux.service, enabled at boot)"
		if got := describe(root); got != want {
			t.Errorf("describe = %q, want %q", got, want)
		}
	})

	for _, tc := range []struct {
		name string
		out  string
		want string
	}{
		{
			name: "empty output defaults to unknown",
			out:  "",
			want: "unknown (systemd: conflux.service, unknown at boot)",
		},
		{
			name: "empty values ignored",
			out:  "ActiveState=\nUnitFileState=disabled\n",
			want: "unknown (systemd: conflux.service, disabled at boot)",
		},
		{
			name: "ignores unrelated keys",
			out:  "SubState=running\nActiveState=activating\nUnitFileState=static\n",
			want: "activating (systemd: conflux.service, static at boot)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseSystemdDescribe(tc.out); got != tc.want {
				t.Errorf("parseSystemdDescribe = %q, want %q", got, tc.want)
			}
		})
	}
}
