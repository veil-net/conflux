package cli

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// installedMachine roots conflux in a directory of the test's own, as root, with a
// configuration, the credential doc and a state naming the anchor anchorID (none where it is
// empty, as after an enrol that never started), and a boot service that records its removal;
// the two steps that reach past the root record whether they ran.
func installedMachine(t *testing.T, doc, anchorID string) (d paths.Dirs, removed, accounts, installation *bool) {
	t.Helper()

	d = pathstest.Root(t)
	asRoot(t, true)

	if err := config.Save(d, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}); err != nil {
		t.Fatal(err)
	}

	holdCredential(t, d, doc)

	if anchorID != "" {
		if err := config.SaveState(d, &config.State{AnchorID: anchorID}); err != nil {
			t.Fatal(err)
		}
	}

	removed, accounts, installation = new(bool), new(bool), new(bool)

	withServices(t, removalService{removed: removed})

	wasA, wasI := uninstallAccounts, uninstallInstallation
	uninstallAccounts = func() error { *accounts = true; return nil }
	uninstallInstallation = func() error { *installation = true; return nil }

	t.Cleanup(func() { uninstallAccounts, uninstallInstallation = wasA, wasI })

	return d, removed, accounts, installation
}

// TestResetLeavesConfluxAsInstalled: reset takes every step uninstall takes but the last -- the
// boot service, the root with the configuration, the identity and the state in it, the accounts
// conflux made -- and leaves the conflux the installer put on PATH, so the machine is as the
// install script left it.
func TestResetLeavesConfluxAsInstalled(t *testing.T) {
	d, removed, accounts, installation := installedMachine(t, alphaDoc, "anchorabc")

	if _, errOut, code := capture(t, "reset", "--yes"); code != ExitOK {
		t.Fatalf("reset --yes exited %d:\n%s", code, errOut)
	}

	if !*removed || !*accounts {
		t.Errorf("reset left the boot service (removed %v) or the accounts (removed %v)", *removed, *accounts)
	}

	if *installation {
		t.Error("reset removed the installed conflux")
	}

	if _, err := os.Stat(d.Root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("reset left %s: %v", d.Root, err)
	}
}

// TestResetAsksFirst: reset destroys the identity, so off a terminal it is refused without
// --yes, as uninstall is, and changes nothing; the refusal names --yes and reset. At a
// terminal it names the anchor and asks, and anything but a yes changes nothing.
func TestResetAsksFirst(t *testing.T) {
	d, removed, accounts, _ := installedMachine(t, alphaDoc, "anchorabc")

	_, errOut, code := capture(t, "reset")
	if code != ExitUsage || !strings.Contains(errOut, "--yes") || !strings.Contains(errOut, "reset") ||
		strings.Contains(errOut, "uninstall") {
		t.Errorf("reset off a terminal exited %d, want %d naming --yes and reset alone:\n%s", code, ExitUsage, errOut)
	}

	answer(t, "n\n")

	out, errOut, code := capture(t, "reset")
	if code != ExitUsage || !strings.Contains(out, "anchorabc") || !strings.Contains(out, "[y/N]") {
		t.Errorf("reset answered no at a terminal exited %d, want %d, having asked about anchorabc:\n%s%s",
			code, ExitUsage, out, errOut)
	}

	if *removed || *accounts || !config.HasManifest(d) {
		t.Errorf("a refused reset changed something: service removed %v, accounts %v, manifest kept %v",
			*removed, *accounts, config.HasManifest(d))
	}

	answer(t, "y\n")

	if _, errOut, code := capture(t, "reset"); code != ExitOK || config.HasManifest(d) {
		t.Errorf("reset answered yes at a terminal exited %d, manifest kept %v:\n%s", code, config.HasManifest(d), errOut)
	}
}

// TestResetOnAMachineNeverStarted: a machine as the installer left it has nothing to reset,
// asks nothing, and exits 0, so a script can run it twice.
func TestResetOnAMachineNeverStarted(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))
	asRoot(t, true)

	for range 2 {
		if _, errOut, code := capture(t, "reset"); code != ExitOK {
			t.Errorf("reset of a machine never started exited %d:\n%s", code, errOut)
		}
	}
}

// TestResetSaysWhatItCannotUndo: the credential is gone from the machine, but not from its
// issuer, which conflux cannot reach to revoke it; reset says so of whatever credential it
// deleted, started or not, with the expiry the credential states, how it could end sooner
// where its issuer can end it, that it is over where it has expired, and how to start again.
func TestResetSaysWhatItCannotUndo(t *testing.T) {
	// What the state mirrors, which only the unreadable document leaves to be read.
	stateNotAfter := time.Date(2126, 11, 13, 4, 12, 0, 0, time.UTC)
	expired := strings.Replace(alphaDoc, `"notAfter": "2126-09-13T04:12:00.000Z"`, `"notAfter": "2020-09-13T04:12:00.000Z"`, 1)

	for _, c := range []struct {
		name, doc, anchorID string
		want, not           []string
	}{
		{"alpha", alphaDoc, "anchorabc",
			[]string{"anchorabc", "still valid", "2126-09-13T04:12:00Z", "cannot be revoked"}, []string{"revoke it there", "expired"}},
		{"a guardian's", guardianDoc, "anchorabc",
			[]string{"anchorabc", "still valid", "2126-10-13T04:12:00Z", "revoke it there"}, []string{"cannot be revoked"}},
		{"enrolled, never started", guardianDoc, "",
			[]string{"This machine's credential", "still valid", "revoke it there"}, nil},
		{"expired", expired, "anchorabc",
			[]string{"anchorabc", "expired", "2020-09-13T04:12:00Z"}, []string{"still valid", "revoke"}},
		{"fixed-term", ghostNodeDoc, "anchorabc",
			[]string{"anchorabc", "still valid", "2126-10-03T11:25:49Z", "fixed-term"},
			[]string{"revoke it there", "cannot be revoked"}},
		{"unreadable, its expiry in the state", "not json", "anchorabc",
			[]string{"anchorabc", "still valid", stateNotAfter.Format(time.RFC3339), "revoke it there"},
			[]string{"cannot be revoked", "fixed-term"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, _, _, _ := installedMachine(t, c.doc, c.anchorID)

			if c.anchorID != "" {
				if err := config.SaveState(d, &config.State{AnchorID: c.anchorID, NotAfter: stateNotAfter}); err != nil {
					t.Fatal(err)
				}
			}

			out, errOut, code := capture(t, "reset", "--yes")
			if code != ExitOK {
				t.Fatalf("reset --yes exited %d:\n%s", code, errOut)
			}

			for _, want := range append(c.want, "conflux up, proxy, seed, datanode or observe", "conflux enrol") {
				if !strings.Contains(out, want) {
					t.Errorf("reset's closing message does not say %q:\n%s", want, out)
				}
			}

			for _, not := range c.not {
				if strings.Contains(out, not) {
					t.Errorf("reset's closing message says %q:\n%s", not, out)
				}
			}
		})
	}
}

// TestAFailedResetSaysWhatFailed: a step that fails is said, every step after it is still
// taken, and reset can be run again to finish, as uninstall can; the credential is gone all the
// same, so what is said of it is said too, since a second run has nothing left to say it of.
func TestAFailedResetSaysWhatFailed(t *testing.T) {
	d, _, accounts, _ := installedMachine(t, alphaDoc, "anchorabc")
	withServices(t, failingRemove{})

	out, errOut, code := capture(t, "reset", "--yes")
	if code != ExitError || !strings.Contains(errOut, "systemctl disable failed") || !strings.Contains(errOut, "conflux reset") {
		t.Errorf("a reset whose removal fails exited %d:\n%s", code, errOut)
	}

	if _, err := os.Stat(d.Root); !errors.Is(err, os.ErrNotExist) || !*accounts {
		t.Errorf("a step after the failed one was not taken: root %v, accounts removed %v", err, *accounts)
	}

	if !strings.Contains(out, "anchorabc") || !strings.Contains(out, "still valid") {
		t.Errorf("a failed reset that deleted the credential does not say it is still valid:\n%s", out)
	}
}

// TestResetTakesAKilledEphemeralRunsRoot: what a killed ephemeral run left behind is conflux's
// too, and goes with the rest.
func TestResetTakesAKilledEphemeralRunsRoot(t *testing.T) {
	installedMachine(t, alphaDoc, "anchorabc")

	e := paths.Dirs{Root: paths.EphemeralRoot()}
	if err := e.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(e.ServeLockFile(), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, errOut, code := capture(t, "reset", "--yes"); code != ExitOK {
		t.Fatalf("reset --yes exited %d:\n%s", code, errOut)
	}

	if _, err := os.Stat(e.Root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("reset left the killed run's root %s: %v", e.Root, err)
	}
}

// TestResetNeedsRoot: what reset removes is root's -- the boot service, the root, the accounts --
// so without root it is refused for privilege, and removes nothing.
func TestResetNeedsRoot(t *testing.T) {
	d, removed, accounts, _ := installedMachine(t, alphaDoc, "anchorabc")
	asRoot(t, false)

	if _, errOut, code := capture(t, "reset", "--yes"); code != ExitDenied {
		t.Errorf("reset without root exited %d, want %d:\n%s", code, ExitDenied, errOut)
	}

	if *removed || *accounts || !config.HasManifest(d) {
		t.Errorf("a reset refused for privilege removed something: service %v, accounts %v", *removed, *accounts)
	}
}

// TestResetCallsRemoveRouterRecordDir: reset and uninstall ask the daemon package to clean up an
// empty Linux router record directory.
func TestResetCallsRemoveRouterRecordDir(t *testing.T) {
	installedMachine(t, alphaDoc, "anchorabc")

	called := false
	was := removeRouterRecordDir
	removeRouterRecordDir = func() error { called = true; return nil }

	t.Cleanup(func() { removeRouterRecordDir = was })

	if _, errOut, code := capture(t, "reset", "--yes"); code != ExitOK {
		t.Fatalf("reset --yes exited %d:\n%s", code, errOut)
	}

	if !called {
		t.Error("reset did not invoke removeRouterRecordDir")
	}
}
