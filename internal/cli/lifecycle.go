package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/account"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/service"
	"github.com/veil-net/conflux/internal/ui"
	"github.com/veil-net/conflux/internal/wintun"
)

// installControlGroup, uninstallControlGroup, uninstallAccounts and uninstallInstallation are
// the steps that reach past the root to the machine itself -- the control group, made by every
// install and removed by reset and uninstall, the accounts conflux made, a step of reset and
// uninstall, and the conflux the installer put in place, uninstall's alone -- and variables only
// so that every test stands in for them (TestMain): a test run on a real machine, a CI runner's
// included, never makes or removes its groups or accounts, or removes its conflux.
var (
	installControlGroup   = account.EnsureControlGroup
	uninstallControlGroup = account.RemoveControlGroup
	uninstallAccounts     = removeAccount
	uninstallInstallation = removeInstallation
	removeRouterRecordDir = daemon.RemoveRouterRecordDir
)

// services is the platform's boot manager, and a variable only so the tests can stand in
// for it: there is one service per machine, and no test may register, start or remove it.
var services = service.New

// runInstall registers the boot service, and nothing else.
//
// This is the minimal building block: `up`, `proxy`, `seed`, `datanode` and `observe` call its install,
// through bring, after writing their configuration, so there is one code path for "register
// and run" and one for "configure, persist, then register and run". Run on its own with no
// configuration it registers the service, says plainly that there is nothing to start, and
// exits zero -- it did what it was asked. No configuration is invented.
func runInstall(ctx context.Context, args []string) int {
	fs := verbFlags("install", "Usage: conflux install\n\n"+
		"Register the system boot service. Starts the node immediately if a configuration\n"+
		"already exists, or starts the service to serve the control channel where supported.\n")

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
// a person, which reports and may start, from the internal call bring makes for `up`,
// `proxy`, `seed`, `datanode` and `observe`, which is silent and leaves starting to the caller.
// Either has created the directories already.
func install(ctx context.Context, d paths.Dirs, standalone bool) int {
	mgr := services()

	// The group the control channel serves, before the service that serves it: whoever installs
	// the app that uses the channel adds its user to it once install has returned.
	if err := installControlGroup(); err != nil {
		return fail(err)
	}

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

		return installUnconfigured(d, mgr)
	}

	return startFromConfig(ctx, d, mgr, cfg, "install")
}

// installUnconfigured is install's word for a machine with nothing to start. Where the control
// channel is served, the service is started all the same, so the channel answers as install
// returns, and an app hands the first credential in over it; elsewhere it starts at boot.
func installUnconfigured(d paths.Dirs, mgr service.Manager) int {
	if control.Path() == "" {
		ui.Printf("The boot service is registered and will start at boot.\n" +
			"There is no configuration yet, so there is nothing to start now.\n\n" +
			configureHint + "\n\n" +
			"Each writes the configuration and starts it.\n")

		return ExitOK
	}

	if _, err := restartWith(d, mgr); err != nil {
		return fail(err)
	}

	ui.Printf("The boot service is registered and running, with nothing to start yet: members of\n"+
		"%s can start it over the control channel once there is a configuration.\n\n"+
		configureHint+"\n\n"+
		"Each writes the configuration and starts it.\n", account.ControlGroup())

	return ExitOK
}

// register names exe, the copy Place made, as the boot service, defined as this conflux
// defines it: an upgraded conflux's definition reaches the service the next time it is
// placed. Under launchd it also unloads the job, whatever its definition, so that the next
// Restart bootstraps it afresh (test/service-host.sh reads launchd's count of spawns since down
// on that). Elsewhere it puts the definition in place and stops and starts nothing.
func register(mgr service.Manager, exe string) error {
	return mgr.Install(exe, "serve")
}

// startFromConfig starts the anchor this machine is already configured for.
//
// Shared by `install` and `start` so the two cannot drift into starting differently, the
// same argument the daemon's one bring-up makes for `up`, `proxy`, `seed` and every boot. The
// caller has already established that a configuration exists and that the service is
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

// noConfiguration is start's answer on a machine with a service and nothing for it to run.
const noConfiguration = "There is no configuration on this machine, so there is nothing to start."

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
	fs := verbFlags("start", "Usage: conflux start\n\n"+
		"Start the overlay node from the saved configuration.\n")

	if hint := anchorctlFlag(fs, args); hint != "" {
		ui.Errf("unknown flag %q: 'conflux start' takes no flags and starts from the saved configuration.", hint)

		return ExitUsage
	}

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if asMember() {
		return memberVerb(ctx, "start", args)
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
		return notInstalled("start")
	}

	// The same 78 the supervisor exits with, and for the same reason: there is a
	// service here and nothing for it to run.
	cfg, err := config.Load(d)
	if err != nil {
		if !os.IsNotExist(err) {
			return fail(err)
		}

		ui.Errf("%s\n\n%s", noConfiguration, configureHint)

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
// registration stays, the configuration stays, the identity stays. Where the control channel
// is served, the service stays running too, serving it, and the anchor stays stopped through
// restarts and reboots until something starts it (keptDown); on the BSDs the service is
// stopped, and the next reboot brings the machine back exactly as it was.
func runDown(ctx context.Context, args []string) int {
	head := "Usage: conflux down\n\n" +
		"Stop the overlay node now while keeping the boot service and configuration.\n" +
		"The next reboot will start it again. Use 'conflux reset' or 'conflux uninstall'\n" +
		"to remove configuration and identity.\n"

	if control.Path() != "" {
		head = "Usage: conflux down\n\n" +
			"Stop the overlay node and keep it stopped across restarts and reboots until\n" +
			"'conflux start'. The boot service stays running to serve the control channel.\n" +
			"Use 'conflux reset' or 'conflux uninstall' to remove configuration and identity.\n"
	}

	fs := verbFlags("down", head)

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if asMember() {
		return memberVerb(ctx, "down", args)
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
		return notInstalled("down")
	}

	if control.Path() != "" {
		return keptDown(paths.Default(), mgr)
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

// keptDown is root's down where the control channel is served: the machine is kept down
// (daemon.MarkDown), and the service restarted, so that the supervisor it starts serves the
// channel and starts no anchor. A restart rather than a word over the channel, so that it works
// whatever the running supervisor is doing, and the same through a reboot. The service is given
// this conflux first, as start gives it, so that what it restarts into is one that keeps a down;
// and a restart that fails takes back the record this down wrote, so that a down that did not
// happen now does not happen at the next reboot either. A record an earlier down wrote stays.
func keptDown(d paths.Dirs, mgr service.Manager) int {
	exe, err := service.Place(d)
	if err != nil {
		return fail(err)
	}

	if err := register(mgr, exe); err != nil {
		return fail(err)
	}

	wasDown := daemon.IsDown(d)

	if err := daemon.MarkDown(d); err != nil {
		return fail(err)
	}

	if err := mgr.Restart(); err != nil {
		if wasDown {
			return fail(err)
		}

		if clearErr := daemon.ClearDown(d); clearErr != nil {
			err = errors.Join(err, fmt.Errorf("and the record that keeps it down is still there: %w", clearErr))
		}

		return fail(err)
	}

	sayKeptDown()

	return ExitOK
}

// sayKeptDown is what down says where the control channel is served, whoever asked for it.
func sayKeptDown() {
	ui.Printf("Stopped, and kept stopped: no anchor starts, through a restart or a reboot, until\n" +
		"conflux start. The boot service runs on, serving the control channel, and the\n" +
		"configuration is intact.\n\n" +
		"  conflux start      start it again now\n" +
		"  conflux reset      remove it and its identity, and keep conflux\n" +
		"  conflux uninstall  remove it and conflux itself\n")
}

// notInstalled is start's and down's answer where conflux is not installed: there is no service
// to start, and nothing to bring back afterwards.
func notInstalled(verb string) int {
	if verb == "start" {
		ui.Errf("conflux is not installed here, so there is no service to start.\n\n" +
			"  conflux install                     Register the boot service and start if configured\n" +
			configureHint)
	} else {
		ui.Errf("conflux is not installed here, so there is nothing to bring back afterwards.\n\n" +
			"  conflux status     what this machine thinks it is doing\n" +
			"  conflux install    register the boot service\n" +
			"  conflux up         join, and register it")
	}

	return ExitUnavailable
}

// runUninstall is the reverse of install, and it destroys the identity: everything reset
// removes, and then conflux itself.
func runUninstall(_ context.Context, args []string) int {
	fs := verbFlags("uninstall", "Usage: conflux uninstall [--yes]\n\n"+
		"Remove the boot service, configuration, credential/identity, service accounts, and\n"+
		"the installed conflux binary. Deleting the credential is irreversible. Use\n"+
		"'conflux reset' to keep the conflux binary installed.\n\n")

	yes := fs.Bool("yes", false, "do not ask for confirmation")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("removing the boot service", "uninstall", args); err != nil {
		return fail(err)
	}

	d := paths.Default()

	if !mayRemove(d, credentialIn(d), "uninstall", *yes,
		"The identity and the overlay address are gone, and conflux with them. Installing conflux\n"+
			"again and running conflux up draws new ones, and every machine that knew this one by its\n"+
			"address will not find it.") {
		return ExitUsage
	}

	// conflux itself is what finishes a removal that failed part way, so it stays until
	// everything before it is gone.
	keptGroup, err := removeAllButConflux(d)
	if err != nil {
		ui.Printf("%s", keptGroup)

		return fail(fmt.Errorf("%w\n  conflux itself was kept, at %s, so that conflux uninstall can be run again to finish",
			err, paths.InstalledExecutable()))
	}

	// Last, what the install script put in place: the conflux on PATH, which may be this one.
	if err := uninstallInstallation(); err != nil {
		ui.Printf("%s", keptGroup)

		return fail(err)
	}

	if keptGroup != "" {
		ui.Printf("Removed. The boot service, the configuration, the identity and the conflux on\n"+
			"PATH are gone. Installing it again and running conflux up draws a new identity and a\n"+
			"new overlay address.\n\n%s", keptGroup)

		return ExitOK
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
	fs := verbFlags("reset", "Usage: conflux reset [--yes]\n\n"+
		"Remove the boot service, configuration, credential/identity, and service accounts\n"+
		"while keeping the installed conflux binary. Deleting the credential is irreversible\n"+
		"(the issuer still honours it until expiry).\n\n")

	yes := fs.Bool("yes", false, "do not ask for confirmation")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("removing the boot service", "reset", args); err != nil {
		return fail(err)
	}

	d := paths.Default()

	// What the closing message says of the credential, read before it goes.
	held := credentialIn(d)

	if !mayRemove(d, held, "reset", *yes,
		"The identity and the overlay address are gone; conflux stays. Running conflux up again, or\n"+
			"conflux enrol --manifest FILE, draws new ones, and every machine that knew this one by its\n"+
			"address will not find it.") {
		return ExitUsage
	}

	keptGroup, err := removeAllButConflux(d)
	if err != nil {
		// The credential is gone whatever failed, and a second run has nothing to say it of.
		if !config.HasManifest(d) {
			ui.Printf("%s", held.note(time.Now()))
		}

		ui.Printf("%s", keptGroup)

		return fail(fmt.Errorf("%w\n  conflux reset can be run again to finish", err))
	}

	if keptGroup != "" {
		ui.Printf("Reset. The boot service, the configuration, the identity and the accounts conflux\n"+
			"made are gone, and conflux stays.\n\n%s", keptGroup)
	} else {
		ui.Printf("Reset. This machine is as the install script left it: the boot service, the\n" +
			"configuration, the identity, the accounts conflux made and the control group are gone,\n" +
			"and conflux stays.\n")
	}

	if note := held.note(time.Now()); note != "" {
		ui.Printf("\n%s", note)
	}

	ui.Printf("\n  conflux up, proxy, seed, datanode or observe   start again, with a new identity\n" +
		"  conflux enrol --manifest FILE                 install a credential an issuer gave this machine\n")

	return ExitOK
}

// heldOnMachine is what reset and uninstall know of the credential they are about to delete,
// read once, before it goes: whether there is one, the document where it can be read, and the
// anchor it made and the expiry the state mirrored, where one has started under it.
type heldOnMachine struct {
	held     bool
	doc      *enrol.Manifest
	anchorID string
	notAfter time.Time
}

// credentialIn reads what d holds of its credential.
func credentialIn(d paths.Dirs) heldOnMachine {
	h := heldOnMachine{held: config.HasManifest(d)}
	if !h.held {
		return h
	}

	// Unreadable is still a credential deleted: the note says less of it.
	h.doc, _ = heldCredential(d)

	if st, err := config.LoadState(d); err == nil {
		h.anchorID, h.notAfter = st.AnchorID, st.NotAfter
	}

	return h
}

// note is what deleting the credential cannot undo, as of now, or nothing where none was held:
// its issuer honours it until it expires, and only the issuer can end it sooner.
func (h heldOnMachine) note(now time.Time) string {
	if !h.held {
		return ""
	}

	who := "This machine's credential"
	if h.anchorID != "" {
		who = "The credential of " + h.anchorID
	}

	// The state holds the expiry of the chain anchor last took, the document's but where the app
	// pushed a renewal for a start that has not come, so it stands in where the document cannot
	// be read.
	notAfter := h.notAfter
	if h.doc != nil {
		notAfter = h.doc.NotAfter()
	}

	if !notAfter.IsZero() && !now.Before(notAfter) {
		return fmt.Sprintf("%s expired at %s, and nothing honours it any more.\n",
			who, notAfter.Format(time.RFC3339))
	}

	until := "until it expires"
	if !notAfter.IsZero() {
		until = "until " + notAfter.Format(time.RFC3339)
	}

	note := fmt.Sprintf("%s is still valid at its issuer\n%s, and nothing here can withdraw it.", who, until)

	switch {
	case h.doc == nil:
		note += "\nWhere its issuer can revoke it, revoke it there."
	case h.doc.Alpha():
		note += "\nAn alpha credential cannot be revoked."
	case h.doc.Renews():
		note += "\nIts issuer renews it no further once it refuses it, so revoke it there."
	default:
		note += "\nIt is fixed-term: nothing renews it, so no issuer can refuse it sooner."
	}

	return note + "\n"
}

// mayRemove refuses verb while an ephemeral run is live, since what it removes includes the
// account the run's anchord runs as, and asks before the credential h describes is destroyed
// (confirmRemoval); false where verb may not go on, a usage mistake.
func mayRemove(d paths.Dirs, h heldOnMachine, verb string, yes bool, gone string) bool {
	// The run ends itself, with its anchor, when it is stopped.
	if e, live := liveEphemeral(); live {
		ui.Errf("an ephemeral anchor is running from %s.\n"+
			"  Stop it first (Ctrl-C where it runs): %s removes the account it runs as", e.Root, verb)

		return false
	}

	return confirmRemoval(d, h, verb, yes, gone)
}

// removeAllButConflux removes everything conflux put on the machine but conflux itself: what
// reset removes, and what uninstall removes before conflux.
//
// Each step tolerates its own failure: a half-removed installation must always be finishable,
// so nothing stops at the first complaint. Remove stops the service on every platform before
// it deregisters it.
func removeAllButConflux(d paths.Dirs) (keptGroup string, err error) {
	errs := []error{services().Remove()}

	// Whatever anchord a supervisor that died left running out of the root,
	// once the service's own supervisor has let go of it.
	daemon.Reap(d, 35*time.Second)

	// Any stale Unix control socket and its empty parent directory, and an empty Linux router
	// record directory (a non-empty router record dir is preserved for host crash recovery).
	if p := controlPath(); p != "" {
		errs = append(errs, control.RemoveEndpoint(p))
	}

	errs = append(errs, removeRouterRecordDir())

	// And what an ephemeral run that was killed left: its anchord, where nothing ended it with
	// the run (macOS and the BSDs), and its root -- the token, and the pair where it could not
	// run from memory -- which nothing else removes before a reboot. Under the root's lock, as
	// a run's own clean-up is, so one starting now is not emptied out from under itself.
	ephemeralLive := false
	switch e, run := ephemeralAt(paths.EphemeralRoot()); run {
	case staleRun:
		if err := removeEphemeralRoot(e); err != nil {
			errs = append(errs, err)
			if errors.Is(err, errEphemeralHeld) {
				ephemeralLive = true
			}
		}
	case liveRun:
		ephemeralLive = true
		errs = append(errs, fmt.Errorf("an ephemeral run is active in %s; stop it first", e.Root))
	}

	// Windows' driver, while the set that holds the library to remove it with is still there;
	// it stays while any adapter, anybody's, is in use.
	errs = append(errs, wintun.DeleteDriver(d))

	errs = append(errs, os.RemoveAll(d.Root))

	// The account anchord ran as, once nothing runs as it, if conflux made it, and the control
	// group, members and all, but where it is some account's primary group. Skip account removal
	// if an ephemeral run became live after mayRemove, so its account is not deleted under it.
	if !ephemeralLive {
		errs = append(errs, uninstallAccounts())
	}

	livedIn, groupErr := uninstallControlGroup()
	errs = append(errs, groupErr)

	if len(livedIn) > 0 {
		keptGroup = fmt.Sprintf("The group %s is left: it is the primary group of %s, which would be left\n"+
			"with no group of its own. Remove it once that account has another.\n",
			account.ControlGroup(), strings.Join(livedIn, ", "))
	}

	return keptGroup, errors.Join(errs...)
}

var errEphemeralHeld = errors.New("ephemeral run lock held")

// removeEphemeralRoot stops whatever anchord a killed ephemeral run left in its root, and
// removes the root as a run removes its own, returning errEphemeralHeld if a run holds the lock.
func removeEphemeralRoot(e paths.Dirs) error {
	unlock, ok, err := flock.TryAcquire(e.ServeLockFile())
	if err != nil {
		return err
	}

	if !ok {
		return fmt.Errorf("%w: an ephemeral run holds %s; stop it first", errEphemeralHeld, e.Root)
	}

	_, reapErr := daemon.ReapOrphan(e)

	return errors.Join(reapErr, daemon.RemoveEphemeralRoot(e, unlock))
}

type dataSummary struct {
	shards int
	bytes  int64
}

// localDataSummary counts DataNode shard files and total bytes under <root>/data/shards,
// <root>/data.root/shards, and customDir/shards when customDir is contained within d.Root
// (deduplicated against the two default directories, including via os.SameFile for
// case-insensitive filesystems). It also reports whether customDir is external to d.Root
// (and therefore never deleted by reset or uninstall).
func localDataSummary(d paths.Dirs, customDir string) (dataSummary, bool) {
	var (
		sum      dataSummary
		external bool
	)

	bases := []string{d.DataDir(), d.RootDataDir()}
	if customDir != "" {
		if paths.Contains(d.Root, customDir) {
			dup := false

			for _, b := range bases {
				if sameFile(b, customDir) {
					dup = true

					break
				}
			}

			if !dup {
				bases = append(bases, customDir)
			}
		} else {
			external = true
		}
	}

	for _, base := range bases {
		walkShardDir(base, &sum)
	}

	return sum, external
}

// walkShardDir counts regular shard files under base/shards without following symlinks
// (matching daemon.hasShards).
func walkShardDir(base string, sum *dataSummary) {
	root, err := os.OpenRoot(base)
	if err != nil {
		return
	}
	defer root.Close()

	walkRootShards(root, "shards", sum)
}

func walkRootShards(root *os.Root, rel string, sum *dataSummary) {
	f, err := root.OpenFile(rel, config.OpenUntrusted, 0)
	if err != nil {
		return
	}
	defer f.Close()

	if fi, err := f.Stat(); err != nil || !fi.IsDir() {
		return
	}

	for {
		entries, err := f.ReadDir(64)
		for _, e := range entries {
			if e.Type().IsRegular() {
				if fi, err := e.Info(); err == nil {
					sum.shards++
					sum.bytes += fi.Size()
				}

				continue
			}

			if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				walkRootShards(root, filepath.Join(rel, e.Name()), sum)
			}
		}

		if err != nil || len(entries) == 0 {
			break
		}
	}
}

// confirmRemoval makes the irreversible parts of verb explicit before they happen:
// deleting the credential and/or local DataNode shards.
func confirmRemoval(d paths.Dirs, h heldOnMachine, verb string, yes bool, gone string) bool {
	var customDir string
	if cfg, err := config.Load(d); err == nil && cfg.Data != nil && cfg.Data.Dir != "" {
		customDir = cfg.Data.Dir
	}

	ds, external := localDataSummary(d, customDir)

	var externalDir string
	if external {
		externalDir = customDir
	}

	if yes || (!h.held && ds.shards == 0) {
		if externalDir != "" {
			ui.Errf("note: custom external --data-dir %s is left untouched.", externalDir)
		}

		return true
	}

	if !atTerminal() {
		if h.held {
			ui.Errf("this deletes the credential and there is no other copy.")
		}

		if ds.shards > 0 {
			ui.Errf("this deletes %d local DataNode shard file(s) (%d bytes) under %s.", ds.shards, ds.bytes, d.Root)
		}

		if externalDir != "" {
			ui.Errf("note: custom external --data-dir %s is left untouched.", externalDir)
		}

		ui.Errf("  Pass --yes to say so explicitly; a scripted %s will not destroy data or an identity by default.", verb)

		return false
	}

	if h.held {
		ui.Printf("\nThis deletes this machine's credential, and there is no other copy.\n\n")

		if h.anchorID != "" {
			ui.Field("anchor", h.anchorID)
		}

		ui.Printf("\n%s\n\n", gone)
	}

	if ds.shards > 0 {
		ui.Printf("\nWARNING: This deletes %d local DataNode shard file(s) (%d bytes) under %s.\n", ds.shards, ds.bytes, d.Root)
	}

	if externalDir != "" {
		ui.Printf("Note: custom external --data-dir %s will be left untouched.\n", externalDir)
	}

	if ds.shards > 0 || externalDir != "" {
		ui.Println()
	}

	return ui.Confirm("Continue?")
}
