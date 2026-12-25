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

func TestCheckOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	child := filepath.Join(root, "custom-data")
	missingOutside := filepath.Join(outside, "does-not-exist", "nested")

	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}

	danglingLink := filepath.Join(outside, "dangling")
	if err := os.Symlink(filepath.Join(outside, "nonexistent"), danglingLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	loopA := filepath.Join(outside, "loop-a")
	loopB := filepath.Join(outside, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	cases := []struct {
		name    string
		root    string
		target  string
		wantErr string
	}{
		{"outside path", root, outside, ""},
		{"missing normal outside dir", root, missingOutside, ""},
		{"equal to root", root, root, "must be outside"},
		{"inside root", root, child, "must be outside"},
		{"dangling symlink", root, danglingLink, "cannot be safely checked"},
		{"symlink loop", root, loopA, "cannot be safely checked"},
		{"empty root", "", outside, "cannot be safely checked"},
		{"empty target", root, "", "cannot be safely checked"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckOutsideRoot(tc.root, tc.target)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("CheckOutsideRoot(%q, %q) = %v, want nil", tc.root, tc.target, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("CheckOutsideRoot(%q, %q) = %v, want error containing %q", tc.root, tc.target, err, tc.wantErr)
			}
		})
	}
}

func TestAbsPreservingDotDotFor(t *testing.T) {
	// Mirror Go 1.27's internal/filepathlite/path_windows.go volumeNameLen so
	// malformed UNC and NT/device prefixes behave as they do on real Windows.
	pathHasPrefixFold := func(s, prefix string) bool {
		if len(s) < len(prefix) {
			return false
		}
		for i := range len(prefix) {
			if isWinPathSep(prefix[i]) {
				if !isWinPathSep(s[i]) {
					return false
				}
			} else if !strings.EqualFold(s[i:i+1], prefix[i:i+1]) {
				return false
			}
		}
		return len(s) == len(prefix) || isWinPathSep(s[len(prefix)])
	}
	uncLen := func(p string, prefixLen int) int {
		count := 0
		for i := prefixLen; i < len(p); i++ {
			if isWinPathSep(p[i]) {
				count++
				if count == 2 {
					return i
				}
			}
		}
		return len(p)
	}
	validVol := func(p string, n int) string {
		for rest := p[:n]; rest != ""; {
			i := strings.IndexAny(rest, `\/`)
			part := rest
			if i >= 0 {
				part, rest = rest[:i], rest[i+1:]
			} else {
				rest = ""
			}
			if part == ".." {
				return ""
			}
		}
		return p[:n]
	}
	winVol := func(p string) string {
		switch {
		case len(p) >= 2 && p[1] == ':':
			return p[:2]
		case len(p) == 0 || !isWinPathSep(p[0]):
			return ""
		case pathHasPrefixFold(p, `\\.`) || pathHasPrefixFold(p, `\\?`) || pathHasPrefixFold(p, `\??`):
			if len(p) == 3 {
				return p[:3]
			}
			if pathHasPrefixFold(p[4:], "UNC") {
				return validVol(p, uncLen(p, len(`\\.\UNC\`)))
			}
			i := strings.IndexAny(p[4:], `\/`)
			if i < 0 {
				return validVol(p, len(p))
			}
			return validVol(p, 4+i)
		case len(p) >= 2 && isWinPathSep(p[1]):
			return validVol(p, uncLen(p, 2))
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
		{"windows unc forward slash", "windows", `//srv/share/a/../b`, winWD, winDriveCwd, `//srv/share/a/../b`, true},
		{"windows unc root", "windows", `\\srv\share`, winWD, winDriveCwd, `\\srv\share`, true},
		{"windows unc share with embedded dotdot", "windows", `\\srv\data..v2\child`, winWD, winDriveCwd, `\\srv\data..v2\child`, true},
		{"windows malformed unc server only", "windows", `\\srv`, winWD, winDriveCwd, "", false},
		{"windows malformed unc bare", "windows", `\\`, winWD, winDriveCwd, "", false},
		{"windows malformed unc trailing sep", "windows", `\\srv\`, winWD, winDriveCwd, "", false},
		{"windows malformed unc empty server", "windows", `\\\share`, winWD, winDriveCwd, "", false},
		{"windows malformed unc double sep", "windows", `\\srv\\foo`, winWD, winDriveCwd, "", false},
		{"windows malformed unc dotdot", "windows", `\\srv\..\foo`, winWD, winDriveCwd, "", false},
		{"windows nt global prefix", "windows", `\??\foo`, winWD, winDriveCwd, "", false},
		{"windows nt global drive", "windows", `\??\C:\foo`, winWD, winDriveCwd, "", false},
		{"windows nt global bare", "windows", `\??`, winWD, winDriveCwd, "", false},
		{"windows extended length prefix", "windows", `\\?\C:\foo`, winWD, winDriveCwd, "", false},
		{"windows device prefix", "windows", `\\.\pipe\foo`, winWD, winDriveCwd, "", false},
		{"windows device prefix unc", "windows", `\\.\UNC\srv\share`, winWD, winDriveCwd, "", false},
		{"windows device prefix slash", "windows", `//?/C:/foo`, winWD, winDriveCwd, "", false},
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
