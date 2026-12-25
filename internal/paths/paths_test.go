package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTheRootIsTheMachinesDotConflux: everything conflux keeps is in one directory, .conflux,
// at an absolute path in the platform's place for a service's data, and every file and
// directory the supervisor or a command writes is inside it.
func TestTheRootIsTheMachinesDotConflux(t *testing.T) {
	r := platformRoot()

	if !filepath.IsAbs(r) || filepath.Base(r) != ".conflux" {
		t.Fatalf("platformRoot() = %q, want an absolute path to a directory named .conflux", r)
	}

	d := Dirs{Root: r}

	for _, p := range []string{
		d.ConfigFile(), d.StateFile(), d.ManifestFile(), d.DaemonConfigFile(), d.AnchorDir(), d.RootAnchorDir(),
		d.DataDir(), d.RootDataDir(),
		d.ServiceExecutable(), d.Libexec(), d.RunDir(), d.DaemonRun(), d.Socket(), d.TokenFile(), d.PrivilegeFile(),
		d.LockFile(), d.ServeLockFile(), d.DaemonPIDFile(), d.ReadyFile(), d.RefusedFile(), d.RCPidFile(),
		d.DownFile(),
	} {
		if rel, err := filepath.Rel(r, p); err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			t.Errorf("%s is not inside %s", p, r)
		}
	}
}

// TestUseRootMovesDefaultAndPutsItBack: the one way a test roots conflux elsewhere, an
// ephemeral run beside it rather than in the system's run directory.
func TestUseRootMovesDefaultAndPutsItBack(t *testing.T) {
	dir := t.TempDir()

	restore := UseRoot(dir)
	if got := Default().Root; got != dir {
		t.Errorf("Default().Root = %q under UseRoot, want %q", got, dir)
	}

	if got := EphemeralRoot(); got != dir+"-ephemeral" {
		t.Errorf("EphemeralRoot() = %s under UseRoot, want %s", got, dir+"-ephemeral")
	}

	restore()

	if got := Default().Root; got != platformRoot() {
		t.Errorf("Default().Root = %q after restore, want the platform's %q", got, platformRoot())
	}
}

func TestContains(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "custom-data")
	missing := filepath.Join(root, "does-not-exist", "nested")
	sibling := root + "-other"
	outside := t.TempDir()

	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}

	linkInside := filepath.Join(root, "link-out")
	if err := os.Symlink(outside, linkInside); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	linkToRoot := filepath.Join(outside, "link-root")
	if err := os.Symlink(root, linkToRoot); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	linkOutSub := filepath.Join(outside, "sub")
	if err := os.MkdirAll(linkOutSub, 0o700); err != nil {
		t.Fatal(err)
	}

	linkOutDeep := filepath.Join(root, "link-out-sub")
	if err := os.Symlink(linkOutSub, linkOutDeep); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	danglingLink := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(outside, "nonexistent"), danglingLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	loopA := filepath.Join(root, "loop-a")
	loopB := filepath.Join(root, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	cases := []struct {
		name   string
		root   string
		target string
		want   bool
	}{
		{"empty root", "", child, false},
		{"empty target", root, "", false},
		{"same dir", root, root, true},
		{"child dir", root, child, true},
		{"missing nested child", root, missing, true},
		{"missing nested child under symlinked root", linkToRoot, filepath.Join(linkToRoot, "does-not-exist", "nested"), true},
		{"dotdot escape", root, filepath.Join(root, "..", filepath.Base(outside)), false},
		{"sibling prefix", root, sibling, false},
		{"outside dir", root, outside, false},
		{"symlink escaping root", root, linkInside, false},
		{"symlink escaping root missing child", root, filepath.Join(linkInside, "sub"), false},
		{"symlink escaping root then dotdot missing", root, linkOutDeep + string(filepath.Separator) + ".." + string(filepath.Separator) + "missing", false},
		{"dangling symlink escaping root", root, danglingLink, false},
		{"dangling symlink escaping root nested", root, filepath.Join(danglingLink, "nested"), false},
		{"symlink loop", root, loopA, false},
		{"symlink loop nested", root, filepath.Join(loopA, "nested"), false},
		{"target via symlink to root", root, filepath.Join(linkToRoot, "custom-data"), true},
		{"root via symlink", linkToRoot, child, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Contains(tc.root, tc.target); got != tc.want {
				t.Errorf("Contains(%q, %q) = %v, want %v", tc.root, tc.target, got, tc.want)
			}
		})
	}
}

func TestAbsPreservingDotDotFor(t *testing.T) {
	winVol := func(p string) string {
		if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
			return p[:2]
		}
		if len(p) >= 5 && isWinPathSep(p[0]) && isWinPathSep(p[1]) {
			rest := p[2:]
			i := strings.IndexAny(rest, `\/`)
			if i <= 0 {
				return ""
			}
			afterServer := rest[i+1:]
			j := strings.IndexAny(afterServer, `\/`)
			if j < 0 {
				return p
			}
			if j == 0 {
				return ""
			}
			return p[:2+i+1+j]
		}
		return ""
	}

	winWD := func() (string, error) { return `C:\work\app`, nil }
	winDriveCwd := func(vol string) (string, error) {
		if strings.EqualFold(vol, "D:") {
			return `D:\`, nil
		}
		return vol + `\drive\cwd`, nil
	}

	cases := []struct {
		name   string
		goos   string
		in     string
		wd     func() (string, error)
		drive  func(string) (string, error)
		want   string
		wantOK bool
	}{
		{"windows absolute backslash", "windows", `C:\a\..\b`, winWD, winDriveCwd, `C:\a\..\b`, true},
		{"windows absolute slash", "windows", `C:/a/../b`, winWD, winDriveCwd, `C:/a/../b`, true},
		{"windows root-relative backslash", "windows", `\outside\..\x`, winWD, winDriveCwd, `C:\outside\..\x`, true},
		{"windows root-relative slash", "windows", `/outside/../x`, winWD, winDriveCwd, `C:/outside/../x`, true},
		{"windows root-relative with unc wd", "windows", `\outside`, func() (string, error) { return `\\srv\share\dir`, nil }, winDriveCwd, `\\srv\share\outside`, true},
		{"windows drive-relative with dotdot", "windows", `C:foo\..\bar`, winWD, winDriveCwd, `C:\drive\cwd\foo\..\bar`, true},
		{"windows drive-relative at drive root", "windows", `D:foo\..\bar`, winWD, winDriveCwd, `D:\foo\..\bar`, true},
		{"windows bare drive", "windows", `C:`, winWD, winDriveCwd, `C:\drive\cwd`, true},
		{"windows relative", "windows", `sub\..\leaf`, winWD, winDriveCwd, `C:\work\app\sub\..\leaf`, true},
		{"windows unc full", "windows", `\\srv\share\a\..\b`, winWD, winDriveCwd, `\\srv\share\a\..\b`, true},
		{"windows unc root", "windows", `\\srv\share`, winWD, winDriveCwd, `\\srv\share`, true},
		{"windows malformed unc", "windows", `\\srv`, winWD, winDriveCwd, "", false},
		{"unix absolute", "linux", `/a/../b`, func() (string, error) { return `/wd`, nil }, nil, `/a/../b`, true},
		{"unix relative", "linux", `sub/../leaf`, func() (string, error) { return `/wd`, nil }, nil, `/wd/sub/../leaf`, true},
		{"unix relative from root", "linux", `sub/../leaf`, func() (string, error) { return `/`, nil }, nil, `/sub/../leaf`, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := absPreservingDotDotFor(tc.goos, tc.in, winVol, tc.wd, tc.drive)
			if ok != tc.wantOK || got != tc.want {
				t.Errorf("absPreservingDotDotFor(%q, %q) = (%q, %v), want (%q, %v)",
					tc.goos, tc.in, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
