package cli

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
)

// resetMachine roots conflux in a directory of the test's own, as root, with a configuration,
// a credential and a state naming the anchor, and a boot service that records its removal; the
// two steps that reach past the root record whether they ran.
func resetMachine(t *testing.T) (d paths.Dirs, removed, accounts, installation *bool) {
	t.Helper()

	t.Cleanup(paths.UseRoot(t.TempDir()))
	asRoot(t, true)

	d = paths.Default()
	if err := d.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	if err := config.Save(d, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}); err != nil {
		t.Fatal(err)
	}

	if err := config.SaveManifest(d, config.Envelope("a manifest")); err != nil {
		t.Fatal(err)
	}

	if err := config.SaveState(d, &config.State{AnchorID: "anchorabc"}); err != nil {
		t.Fatal(err)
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
	d, removed, accounts, installation := resetMachine(t)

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
// --yes, as uninstall is, and changes nothing; the refusal names --yes.
func TestResetAsksFirst(t *testing.T) {
	d, removed, accounts, _ := resetMachine(t)

	_, errOut, code := capture(t, "reset")
	if code != ExitUsage || !strings.Contains(errOut, "--yes") {
		t.Errorf("reset off a terminal exited %d, want %d naming --yes:\n%s", code, ExitUsage, errOut)
	}

	if *removed || *accounts || !config.HasManifest(d) {
		t.Errorf("a refused reset changed something: service removed %v, accounts %v, manifest kept %v",
			*removed, *accounts, config.HasManifest(d))
	}
}

// TestResetIsRefusedWhileAnEphemeralRunIsLive: reset removes the account a live ephemeral
// run's anchord runs as, so the run refuses it, as it refuses uninstall.
func TestResetIsRefusedWhileAnEphemeralRunIsLive(t *testing.T) {
	e := startingEphemeral(t)

	var removed bool

	withServices(t, removalService{removed: &removed})
	asRoot(t, true)

	_, errOut, code := capture(t, "reset", "--yes")
	if code != ExitUsage || !strings.Contains(errOut, "an ephemeral anchor is running from "+e.Root) {
		t.Errorf("reset --yes beside a live run exited %d:\n%s", code, errOut)
	}

	if removed {
		t.Error("the boot service was removed")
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
// issuer, which conflux cannot reach to revoke it; reset says so, and how to start again.
func TestResetSaysWhatItCannotUndo(t *testing.T) {
	resetMachine(t)

	out, errOut, code := capture(t, "reset", "--yes")
	if code != ExitOK {
		t.Fatalf("reset --yes exited %d:\n%s", code, errOut)
	}

	for _, want := range []string{"anchorabc", "valid", "revoke", "conflux up", "conflux enrol"} {
		if !strings.Contains(out, want) {
			t.Errorf("reset's closing message does not say %q:\n%s", want, out)
		}
	}
}

// TestAFailedResetSaysWhatFailed: a step that fails is said, and reset can be run again to
// finish, as uninstall can.
func TestAFailedResetSaysWhatFailed(t *testing.T) {
	resetMachine(t)
	withServices(t, failingRemove{})

	_, errOut, code := capture(t, "reset", "--yes")
	if code != ExitError || !strings.Contains(errOut, "systemctl disable failed") || !strings.Contains(errOut, "conflux reset") {
		t.Errorf("a reset whose removal fails exited %d:\n%s", code, errOut)
	}
}
