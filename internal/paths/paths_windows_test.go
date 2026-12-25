package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTheRootIsNotTheEnvironments: the root and the installed conflux are where Windows keeps
// ProgramData and Program Files, not where the environment of whoever runs conflux says, which
// would otherwise move the root -- and the copy of conflux the service runs as SYSTEM -- into a
// directory of their choosing.
func TestTheRootIsNotTheEnvironments(t *testing.T) {
	root, installed := platformRoot(), InstalledExecutable()

	elsewhere := t.TempDir()
	t.Setenv("ProgramData", elsewhere)
	t.Setenv("ProgramFiles", elsewhere)

	if got := platformRoot(); got != root || strings.HasPrefix(got, elsewhere) {
		t.Errorf("with %%ProgramData%% at %s the root is %s, not %s", elsewhere, got, root)
	}

	if got := InstalledExecutable(); got != installed || strings.HasPrefix(got, elsewhere) {
		t.Errorf("with %%ProgramFiles%% at %s the installed conflux is %s, not %s", elsewhere, got, installed)
	}

	if filepath.Base(root) != ".conflux" || !filepath.IsAbs(root) {
		t.Errorf("the root is %s, want an absolute .conflux", root)
	}
}

func TestContainsWindowsRootAndDriveRelative(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Chdir(root)

	// Root-relative paths resolve against the drive root, not cwd.
	if Contains(root, `\outside`) {
		t.Errorf("Contains(%q, %q) = true, want false", root, `\outside`)
	}
	if Contains(root, `/outside`) {
		t.Errorf("Contains(%q, %q) = true, want false", root, `/outside`)
	}

	// Drive-relative path resolves against that drive's cwd.
	vol := filepath.VolumeName(root)
	if vol != "" {
		if !Contains(root, vol+"child") {
			t.Errorf("Contains(%q, %q) = false, want true", root, vol+"child")
		}
		if Contains(root, vol+`..\`+filepath.Base(root)+`-outside`) {
			t.Errorf("Contains accepted drive-relative escape from %q", root)
		}
	}

	// Malformed UNC and NT/device prefixes fail closed.
	for _, bad := range []string{
		`\\srv`,
		`\\`,
		`\\srv\`,
		`\\\share`,
		`\\srv\\foo`,
		`\\srv\..\foo`,
		`\??\foo`,
		`\??\C:\foo`,
		`\??`,
		`\\?\` + child,
		`\\.\pipe\foo`,
		`\\.\UNC\srv\share`,
		`//?/C:/foo`,
	} {
		if Contains(root, bad) {
			t.Errorf("Contains(%q, %q) = true, want false", root, bad)
		}
	}
}

func TestCheckOutsideRootWindowsDevicePaths(t *testing.T) {
	root := t.TempDir()

	for _, bad := range []string{
		`\\?\` + filepath.Join(root, "custom"),
		`\\.\` + filepath.Join(root, "custom"),
		`\??\` + filepath.Join(root, "custom"),
		`\\?\C:\outside`,
	} {
		err := CheckOutsideRoot(root, bad)
		if err == nil {
			t.Errorf("CheckOutsideRoot(%q, %q) = nil, want error", root, bad)
			continue
		}
		if !strings.Contains(err.Error(), "Windows device") {
			t.Errorf("CheckOutsideRoot(%q, %q) = %q, want Windows device prefix error", root, bad, err)
		}
	}
}
