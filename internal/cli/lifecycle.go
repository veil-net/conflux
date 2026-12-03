package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/service"
	"github.com/veil-net/conflux/internal/ui"
	"github.com/veil-net/conflux/internal/wintun"
)

// uninstallAccounts and uninstallInstallation are uninstall's two steps that reach past the
// root to the machine itself -- the accounts conflux made, and the conflux the installer put
// in place -- and variables only so that every test stands in for them (TestMain): a test run
// on a real machine, a CI runner's included, never removes its accounts or its conflux.
var (
	uninstallAccounts     = removeAccount
	uninstallInstallation = removeInstallation
)

// services is the platform's boot manager, and a variable only so the tests can stand in
// for it: there is one service per machine, and no test may register, start or remove it.
var services = service.New

// runInstall registers the boot service, and nothing else.
//
// This is the minimal building block: `up` and `proxy` call it after writing their
// configuration, so there is one code path for "register and run" and one for
// "configure, persist, then register and run". Run on its own with no configuration
// it registers the service, says plainly that there is nothing to start, and exits
// zero -- it did what it was asked. No configuration is invented.
func runInstall(ctx context.Context, args []string) int {
	fs := verbFlags("install", "conflux install — register the boot service\n\n"+
		"  conflux install\n\n"+
		"Registers the service so this machine rejoins at boot. If a configuration\n"+
		"already exists it is also started; if not, nothing is invented.\n")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("registering the boot service", "install", args); err != nil {
		return fail(err)
	}

	d := paths.Default()
	if err := d.EnsureAll(); err != nil {
		return fail(err)
	}

	return install(ctx, d, true)
}

// install registers the service. standalone distinguishes `conflux install` typed by
// a person, which reports and may start, from the internal call `up` and `proxy`
// make, which is silent and leaves starting to the caller. Either has created the
// directories already.
func install(ctx context.Context, d paths.Dirs, standalone bool) int {
	mgr := services()

	exe, err := service.Place(d)
	if err != nil {
		return fail(err)
	}

	if err := register(mgr, exe); err != nil {
		return fail(err)
	}

	if !standalone {
		return ExitOK
	}

	cfg, err := config.Load(d)
	if err != nil {
		if !os.IsNotExist(err) {
			return fail(err)
		}

		ui.Printf("The boot service is registered and will start at boot.\n" +
			"There is no configuration yet, so there is nothing to start now.\n\n" +
			configureHint + "\n\n" +
			"Each writes the configuration and starts it.\n")

		return ExitOK
	}

	return startFromConfig(ctx, d, mgr, cfg, "install")
}

// register names exe, the copy Place made, as the boot service, defined as this conflux
// defines it: an upgraded conflux's definition reaches the service the next time it is
// placed. Nothing at all when the definition is the one already there.
func register(mgr service.Manager, exe string) error {
	return mgr.Install(exe, "serve")
}

// startFromConfig starts the anchor this machine is already configured for.
//
// Shared by `install` and `start` so the two cannot drift into starting differently,
// the same argument the daemon's one bring-up makes for `up`, `proxy` and every boot. The caller
// has already established that a configuration exists and that the service is
// registered; this is only the starting.
func startFromConfig(ctx context.Context, d paths.Dirs, mgr service.Manager, cfg *config.Config, verb string) int {
	ui.Printf("Starting from the configuration in %s.\n", d.ConfigFile())

	// Through restartWith rather than mgr.Restart, so this path clears the readiness
	// marker like every other one does. Calling Restart directly here is exactly how a
	// marker comes to be trustworthy on one path and stale on another.
	since, err := restartWith(d, mgr)
	if err != nil {
		return fail(err)
	}

	st, err := waitFor(ctx, d, cfg, since)
	if err != nil {
		return fail(err)
	}

	report(d, cfg, st, verb)

	return ExitOK
}

// runStart starts the anchor now, from the configuration already on disk.
//
// The counterpart to down, and the reason it exists: down leaves the boot
// registration and the configuration in place, so there has to be a word for "bring
// that back now" that is not a reboot.
//
// Mode-agnostic on purpose. `up` would do for a TUN machine, but it is not a resume:
// it re-decides the configuration, and on a userspace machine it changes the mode and
// drops the proxies. A machine serving eight ports cannot be brought back by retyping
// eight specs correctly from memory.
func runStart(ctx context.Context, args []string) int {
	fs := verbFlags("start", "conflux start — start the anchor now, from the saved configuration\n\n"+
		"  conflux start\n\n"+
		"The counterpart to conflux down. Starts whatever this machine is already\n"+
		"configured for, in whichever mode it names, and asks nothing. Nothing is\n"+
		"enrolled and no configuration is invented.\n")

	// anchorctl has a start of its own, and it is the one that takes flags: it
	// builds an anchor from arguments the caller supplies. conflux's starts the one
	// its configuration already describes, which is the whole difference and the
	// reason it takes none. Resolve by shape, the way renew does.
	if hint := anchorctlFlag(fs, args); hint != "" {
		ui.Errf("%q is anchorctl's start, not conflux's.\n\n"+
			"  conflux start starts the anchor this machine is already configured for:\n\n"+
			"    conflux start\n\n"+
			"  To build an anchor from arguments of your own, that is anchorctl's, one word away:\n\n"+
			"    conflux anchorctl start %s", hint, strings.Join(args, " "))

		return ExitUsage
	}

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("starting the service", "start", args); err != nil {
		return fail(err)
	}

	d := paths.Default()

	mgr := services()

	installed, err := mgr.Installed()
	if err != nil {
		return fail(err)
	}

	// Like down, start is defined against an installed service. Registering one here
	// would be install's job done quietly, and a machine that gained a boot service
	// because somebody typed "start" is a surprise at the next reboot rather than now.
	if !installed {
		ui.Errf("conflux is not installed here, so there is no service to start.\n\n" +
			"  conflux install                     register the boot service, and start it if configured\n" +
			configureHint)

		return ExitUnavailable
	}

	// The same 78 the supervisor exits with, and for the same reason: there is a
	// service here and nothing for it to run.
	cfg, err := config.Load(d)
	if err != nil {
		if !os.IsNotExist(err) {
			return fail(err)
		}

		ui.Errf("There is no configuration on this machine, so there is nothing to start.\n\n" + configureHint)

		return ExitNoConfig
	}

	// The service runs its own copy of conflux, and this one may be newer: replacing the
	// binary and typing start is how an upgrade reaches the service -- the copy, and the
	// definition the service is registered with, which a newer conflux may write
	// differently.
	exe, err := service.Place(d)
	if err != nil {
		return fail(err)
	}

	if err := register(mgr, exe); err != nil {
		return fail(err)
	}

	// No check for "already running". mgr.Restart covers both, and a start that
	// refused a running anchor would be answering a question nobody asked -- the
	// caller wants it up, and it ends up up.
	return startFromConfig(ctx, d, mgr, cfg, "start")
}

// runDown stops the anchor now and leaves everything else alone.
//
// The whole distinction from uninstall is in what it does not touch: the boot
// registration stays, the configuration stays, the identity stays. The next reboot
// brings the machine back exactly as it was, with nothing typed.
func runDown(_ context.Context, args []string) int {
	fs := verbFlags("down", "conflux down — stop the anchor now; a reboot brings it back\n\n"+
		"  conflux down\n\n"+
		"Leaves the boot service registered and the configuration in place. To remove\n"+
		"those and the identity as well, that is conflux reset, and conflux uninstall\n"+
		"removes conflux too.\n")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("stopping the service", "down", args); err != nil {
		return fail(err)
	}

	mgr := services()

	installed, err := mgr.Installed()
	if err != nil {
		return fail(err)
	}

	// down is defined against an installed service. Without one there is nothing
	// for a reboot to bring back, so the word would be a lie.
	if !installed {
		ui.Errf("conflux is not installed here, so there is nothing to bring back afterwards.\n\n" +
			"  conflux status     what this machine thinks it is doing\n" +
			"  conflux install    register the boot service\n" +
			"  conflux up         join, and register it")

		return ExitUnavailable
	}

	if err := mgr.Stop(); err != nil {
		return fail(err)
	}

	ui.Printf("Stopped. The boot service is still registered and the configuration is intact,\n" +
		"so the next reboot brings this machine back exactly as it was.\n\n" +
		"  conflux start      start it again now\n" +
		"  conflux reset      remove it and its identity, and keep conflux\n" +
		"  conflux uninstall  remove it and conflux itself\n")

	return ExitOK
}

// runUninstall is the reverse of install, and it destroys the identity: everything reset
// removes, and then conflux itself.
func runUninstall(_ context.Context, args []string) int {
	fs := verbFlags("uninstall", "conflux uninstall — remove the boot service, the configuration, the identity and conflux itself\n\n"+
		"  conflux uninstall [--yes]\n\n"+
		"Nothing of conflux is left on the machine: conflux itself goes last, from where the\n"+
		"installer put it, and stays when a step before it fails, so that this can be run\n"+
		"again to finish. This deletes the credential, and there is no other copy of it\n"+
		"anywhere. conflux reset does all of this but the last step, and keeps conflux.\n\n")

	yes := fs.Bool("yes", false, "do not ask for confirmation")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("removing the boot service", "uninstall", args); err != nil {
		return fail(err)
	}

	d := paths.Default()

	if exit, ok := mayRemove(d, "uninstall", *yes,
		"The identity and the overlay address are gone, and conflux with them. Installing conflux\n"+
			"again and running conflux up draws new ones, and every machine that knew this one by its\n"+
			"address will not find it."); !ok {
		return exit
	}

	// conflux itself is what finishes a removal that failed part way, so it stays until
	// everything before it is gone.
	if err := removeAllButConflux(d); err != nil {
		return fail(fmt.Errorf("%w\n  conflux itself was kept, at %s, so that conflux uninstall can be run again to finish",
			err, paths.InstalledExecutable()))
	}

	// Last, what the install script put in place: the conflux on PATH, which may be this one.
	if err := uninstallInstallation(); err != nil {
		return fail(err)
	}

	ui.Printf("Removed. Nothing of conflux is left on this machine: the boot service, the\n" +
		"configuration, the identity and the conflux on PATH are gone. Installing it again and\n" +
		"running conflux up draws a new identity and a new overlay address.\n")

	return ExitOK
}

// runReset leaves the machine as the install script left it: everything uninstall removes but
// the conflux on PATH, which stays to start again from -- with a new identity, or a credential
// an issuer gave, which enrol refuses while another is installed.
func runReset(_ context.Context, args []string) int {
	fs := verbFlags("reset", "conflux reset — remove the boot service, the configuration and the identity, and keep conflux\n\n"+
		"  conflux reset [--yes]\n\n"+
		"Leaves this machine as the install script left it, as if conflux had never been\n"+
		"started: the boot service, the configuration, the credential and the identity in it,\n"+
		"the anchor's record of its realm and the accounts conflux made all go, and conflux\n"+
		"stays where the installer put it. This deletes the credential, and there is no other\n"+
		"copy of it anywhere; its issuer still honours it until it expires, which nothing here\n"+
		"can change. Then conflux up, proxy, seed or observe draws a new identity, and\n"+
		"conflux enrol --manifest FILE installs one an issuer gave. A step that fails can be\n"+
		"finished by running it again.\n\n")

	yes := fs.Bool("yes", false, "do not ask for confirmation")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("removing the boot service", "reset", args); err != nil {
		return fail(err)
	}

	d := paths.Default()

	// What the closing message says of the credential, read before it goes.
	st, _ := config.LoadState(d)

	if exit, ok := mayRemove(d, "reset", *yes,
		"The identity and the overlay address are gone; conflux stays. Running conflux up again\n"+
			"draws new ones, and every machine that knew this one by its address will not find it."); !ok {
		return exit
	}

	if err := removeAllButConflux(d); err != nil {
		return fail(fmt.Errorf("%w\n  conflux reset can be run again to finish", err))
	}

	ui.Printf("Reset. This machine is as the install script left it: the boot service, the\n" +
		"configuration, the identity and the accounts conflux made are gone, and conflux stays.\n")

	if st != nil && st.AnchorID != "" {
		until := "until it expires"
		if !st.NotAfter.IsZero() {
			until = "until " + st.NotAfter.Format(time.RFC3339)
		}

		ui.Printf("\nThe credential of %s is still valid at its issuer %s: nothing here can\n"+
			"withdraw it. A guardian's renews no further once the guardian refuses it, so revoke it there.\n",
			st.AnchorID, until)
	}

	ui.Printf("\n  conflux up, proxy, seed or observe   start again, with a new identity\n" +
		"  conflux enrol --manifest FILE       install a credential an issuer gave this machine\n")

	return ExitOK
}

// mayRemove refuses verb while an ephemeral run is live, since what it removes includes the
// account the run's anchord runs as, and asks before an identity is destroyed (confirmRemoval);
// ok is false with the exit to return where it may not go on.
func mayRemove(d paths.Dirs, verb string, yes bool, gone string) (exit int, ok bool) {
	// The run ends itself, with its anchor, when it is stopped.
	if e, live := liveEphemeral(); live {
		ui.Errf("an ephemeral anchor is running from %s.\n"+
			"  Stop it first (Ctrl-C where it runs): %s removes the account it runs as", e.Root, verb)

		return ExitUsage, false
	}

	if !confirmRemoval(d, verb, yes, gone) {
		return ExitUsage, false
	}

	return ExitOK, true
}

// removeAllButConflux removes everything conflux put on the machine but conflux itself: what
// reset removes, and what uninstall removes before conflux.
//
// Each step tolerates its own failure: a half-removed installation must always be finishable,
// so nothing stops at the first complaint. Remove stops the service on every platform before
// it deregisters it.
func removeAllButConflux(d paths.Dirs) error {
	errs := []error{services().Remove()}

	// Whatever anchord a supervisor that died left running out of the root,
	// once the service's own supervisor has let go of it.
	daemon.Reap(d, 35*time.Second)

	// And what an ephemeral run that was killed left: its anchord, where nothing ended it with
	// the run (macOS and the BSDs), and its root -- the token, and the pair where it could not
	// run from memory -- which nothing else removes before a reboot. Under the root's lock, as
	// a run's own clean-up is, so one starting now is not emptied out from under itself.
	if e, stale := staleEphemeral(paths.EphemeralRoot()); stale {
		errs = append(errs, removeEphemeralRoot(e))
	}

	// Windows' driver, while the set that holds the library to remove it with is still there;
	// it stays while any adapter, anybody's, is in use.
	errs = append(errs, wintun.DeleteDriver(d))

	errs = append(errs, os.RemoveAll(d.Root))

	// The account anchord ran as, once nothing runs as it, if conflux made it.
	errs = append(errs, uninstallAccounts())

	return errors.Join(errs...)
}

// removeEphemeralRoot stops whatever anchord a killed ephemeral run left in its root, and
// removes the root as a run removes its own, unless a run holds it by now.
func removeEphemeralRoot(e paths.Dirs) error {
	unlock, ok, err := flock.TryAcquire(e.ServeLockFile())
	if err != nil || !ok {
		return err
	}

	_, reapErr := daemon.ReapOrphan(e)

	return errors.Join(reapErr, daemon.RemoveEphemeralRoot(e, unlock))
}

// confirmRemoval makes the irreversible part of verb explicit before it happens: gone is what
// is lost, said at a terminal.
func confirmRemoval(d paths.Dirs, verb string, yes bool, gone string) bool {
	if yes || !config.HasManifest(d) {
		return true
	}

	if !ui.IsTerminal() {
		ui.Errf("this deletes the credential and there is no other copy.\n"+
			"  Pass --yes to say so explicitly; a scripted %s will not destroy an identity by default.", verb)

		return false
	}

	ui.Printf("\nThis deletes this machine's credential, and there is no other copy.\n\n")

	if st, err := config.LoadState(d); err == nil && st.AnchorID != "" {
		ui.Field("anchor", st.AnchorID)
	}

	ui.Printf("\n%s\n\n", gone)

	return ui.Confirm("Continue?")
}
