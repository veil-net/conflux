package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// removalService is a registered service that records whether it was removed.
type removalService struct {
	noService
	removed *bool
}

func (r removalService) Remove() error { *r.removed = true; return nil }

// TestRemovalIsRefusedWhileAnEphemeralRunIsLive: uninstall and reset remove the account a live
// ephemeral run's anchord runs as, so the run refuses each, --yes or not, before anything of the
// installation or the run is removed, and the refusal names the verb typed.
func TestRemovalIsRefusedWhileAnEphemeralRunIsLive(t *testing.T) {
	for verb, other := range map[string]string{"uninstall": "reset", "reset": "uninstall"} {
		t.Run(verb, func(t *testing.T) {
			e := startingEphemeral(t)

			// Before the verb runs at all: past the refusal it removes the machine's accounts,
			// and uninstall its installed conflux, which are not the test's.
			if _, live := liveEphemeral(); !live {
				t.Fatalf("the run is not seen as live, so %s would not be refused", verb)
			}

			d := paths.Default()
			if err := d.EnsureAll(); err != nil {
				t.Fatal(err)
			}

			if err := config.Save(d, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}); err != nil {
				t.Fatal(err)
			}

			var removed bool

			withServices(t, removalService{removed: &removed})
			asRoot(t, true)

			_, errOut, code := capture(t, verb, "--yes")
			if code != ExitUsage || !strings.Contains(errOut, "an ephemeral anchor is running from "+e.Root) ||
				!strings.Contains(errOut, verb+" removes") || strings.Contains(errOut, other) {
				t.Errorf("%s --yes beside a live run exited %d:\n%s", verb, code, errOut)
			}

			if removed {
				t.Error("the boot service was removed")
			}

			for _, p := range []string{d.ConfigFile(), e.ServeLockFile(), e.Socket()} {
				if _, err := os.Stat(p); err != nil {
					t.Errorf("%s did not survive the refused %s: %v", p, verb, err)
				}
			}
		})
	}
}

// TestUninstallTakesAStaleEphemeralRoot: the root a killed ephemeral run left is stale, and
// one a run holds is not.
func TestUninstallTakesAStaleEphemeralRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "e")

	if err := (paths.Dirs{Root: root}).EnsureAll(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(paths.Dirs{Root: root}.ServeLockFile(), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if d, run := ephemeralAt(root); run != staleRun || d.Root != root {
		t.Fatalf("ephemeralAt(%s) = %v, %v: a killed run's root is not taken for stale", root, d, run)
	}

	unlock, err := flock.Acquire(paths.Dirs{Root: root}.ServeLockFile())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	if _, run := ephemeralAt(root); run == staleRun {
		t.Error("a root a run holds is taken for stale")
	}
}

// TestUninstallReachesTheMachineOnlyThroughItsSeams: the two steps of uninstall that reach past
// the root -- the accounts conflux made, which reset removes too, and the installed conflux --
// go through variables a test replaces, and TestMain replaces them for every test, so no test
// run on a real machine, a CI runner's included, can remove its accounts or its conflux.
func TestUninstallReachesTheMachineOnlyThroughItsSeams(t *testing.T) {
	var accounts, installation bool

	wasA, wasI := uninstallAccounts, uninstallInstallation
	uninstallAccounts = func() error { accounts = true; return nil }
	uninstallInstallation = func() error { installation = true; return nil }

	t.Cleanup(func() { uninstallAccounts, uninstallInstallation = wasA, wasI })

	withServices(t, noService{})
	asRoot(t, true)

	t.Cleanup(paths.UseRoot(t.TempDir()))

	if _, errOut, code := capture(t, "uninstall", "--yes"); code != ExitOK {
		t.Fatalf("uninstall --yes exited %d:\n%s", code, errOut)
	}

	if !accounts || !installation {
		t.Errorf("uninstall went past its seams: accounts %v, installation %v", accounts, installation)
	}
}

// failingRemove is a registered boot service whose removal fails.
type failingRemove struct{ noService }

func (failingRemove) Remove() error { return errors.New("systemctl disable failed") }

// TestAFailedUninstallKeepsConflux: the installed conflux is what finishes an uninstall that
// failed part way, so a step that fails keeps it, and the error says so; every other step before
// it is still taken.
func TestAFailedUninstallKeepsConflux(t *testing.T) {
	d, _, accounts, installation := installedMachine(t, alphaDoc, "anchorabc")
	withServices(t, failingRemove{})

	_, errOut, code := capture(t, "uninstall", "--yes")
	if code != ExitError || *installation {
		t.Errorf("uninstall --yes with a removal that fails exited %d, removing the installed conflux: %v\n%s",
			code, *installation, errOut)
	}

	if !strings.Contains(errOut, "systemctl disable failed") || !strings.Contains(errOut, "conflux uninstall") {
		t.Errorf("the failed uninstall does not say what failed and that conflux was kept to finish it:\n%s", errOut)
	}

	if _, err := os.Stat(d.Root); !errors.Is(err, os.ErrNotExist) || !*accounts {
		t.Errorf("a step after the failed one was not taken: root %v, accounts removed %v", err, *accounts)
	}
}
