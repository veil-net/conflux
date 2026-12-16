package cli

import (
	"context"
	"flag"
	"fmt"
	"runtime"
	"strings"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
)

// runObserve is conflux's observe, and anchorctl has one too.
//
// conflux's decides what the machine runs: the daemon's observer and no anchor, inventorying
// the cryptography of the host's own traffic -- which services it reaches, serves or passes
// on, over which protocols, and whether each key exchange is post-quantum. The observer runs
// under this machine's credential, as an identity its realm admits, so a machine with none is
// enrolled as up enrols one: in the taint --taint names, or a minted one, and renewed for the
// life of the identity as an anchor's credential is. The observer runs until it is stopped
// and starts again at every boot; each record of a flow is sent to the collector the export
// names as it is made, and kept in the daemon's inventory whether or not one is.
// anchorctl's observe starts and stops the observer of a running daemon, and reports on it.
//
// The collision is resolved by shape, as conflux proxy's is: conflux observe takes its own
// flags and no argument, and every other flag ahead of the "--" that ends the flags (splitFlags),
// such as anchorctl's -start, -stop and -socket, is answered with where it belongs rather than
// guessed at. Bare, it is conflux's, which is the one shape that matters: an anchorctl user typing it
// for a report would stop an anchor this machine runs, so that switch is confirmed first.
func runObserve(ctx context.Context, args []string) int {
	f := newObserveFlags()

	if hint := f.anchorctls(args); hint != "" {
		ui.Errf("%s", hint)

		return ExitUsage
	}

	if exit, ok := flagsAlone(f.fs, args); !ok {
		return exit
	}

	// Before anything is asked or written: where anchor has no capture there is nothing
	// this command could start.
	if err := config.ObserverSupported(hostOS); err != nil {
		ui.Errf("%v", err)

		return ExitUsage
	}

	if err := needsRoot("registering the boot service", "observe", args); err != nil {
		return fail(err)
	}

	d := paths.Default()
	if err := d.EnsureAll(); err != nil {
		return fail(err)
	}

	cfg, err := loadOrNew(d)
	if err != nil {
		return fail(err)
	}

	typed := typedFlags(f.fs)

	if err := chooseExport(cfg, typed, *f.export, *f.exportInsecure); err != nil {
		return fail(err)
	}

	if *f.api != "" {
		if err := config.CheckAPIURL(*f.api); err != nil {
			return fail(fmt.Errorf("apiBaseUrl (--api): %w", err))
		}
	}

	// The credential the observer runs under is the machine's, decided as up decides it: the
	// taints of the one held, or for a machine with none the --taint asked for or one minted.
	// Validate --taint (and check against a held credential) before confirming or announcing
	// dropped proxies, without minting a taint yet.
	held, err := heldCredential(d)
	if err != nil {
		return fail(err)
	}

	given := unique(f.taints)
	if err := config.ValidateTaints(given); err != nil {
		return fail(err)
	}

	if held != nil {
		want := given
		if len(want) == 0 {
			want = cfg.Taints
		}

		if err := held.CheckTaints(want); err != nil {
			return fail(err)
		}
	}

	if cfg.Anchor() && cfg.Mode != "" && !confirmObserving(cfg, *f.yes) {
		return ExitUsage
	}

	// What only an anchor in userspace serves, and the next `conflux proxy` names again; up
	// drops them the same way.
	if len(cfg.Proxies) > 0 {
		ui.Errf("the %d proxied service(s) this machine served are dropped: a reverse proxy is an anchor's,\n"+
			"  and this machine runs none. conflux proxy publishes them again.", len(cfg.Proxies))

		cfg.Proxies = nil
	}

	cfg.Mode = config.ModeObserve
	cfg.Observer = &config.Observer{Loopback: *f.loopback, HideNames: *f.hideNames}

	if *f.api != "" {
		cfg.APIBaseURL = *f.api
	}

	if err := chooseTaints(cfg, f.taints, held); err != nil {
		return fail(err)
	}

	return bring(ctx, d, cfg, "observe", false)
}

// hostOS is the platform the observer's support is decided for: this one, outside a test of
// another's.
var hostOS = runtime.GOOS

// confirmObserving makes the switch from an anchor explicit before it happens: the anchor
// stops and this machine leaves its realm, though its identity and settings are kept for the
// next up, proxy or seed. Asked at a terminal; off one, only --yes says so, so a script that meant
// anchorctl's report never stops an anchor.
func confirmObserving(cfg *config.Config, yes bool) bool {
	if yes {
		return true
	}

	shape := "a network interface"

	switch cfg.Mode {
	case config.ModeProxy:
		shape = "userspace"
	case config.ModeSeed:
		shape = "a seed, in userspace"
	}

	what := fmt.Sprintf("this machine runs an anchor (%s). Observing alone stops it: the machine leaves its realm\n"+
		"  until the next conflux up, proxy or seed, which come back with the identity and settings kept.\n"+
		"  conflux up --observe, conflux proxy --observe or conflux seed --observe observes beside\n"+
		"  the anchor instead, and conflux anchorctl observe reports on a running observer.", shape)

	if !atTerminal() {
		ui.Errf("%s\n  Pass --yes to say so explicitly; a scripted observe will not stop an anchor by default.", what)

		return false
	}

	ui.Printf("\n%s\n\n", strings.Replace(what, "this machine", "This machine", 1))

	return ui.Confirm("Stop the anchor and observe?")
}

// observeFlags is conflux observe's flag set, and the one list of what it takes, which the
// check that hands anchorctl's flags back reads.
type observeFlags struct {
	fs *flag.FlagSet

	loopback, hideNames, exportInsecure, yes *bool
	export, api                              *string
	taints                                   repeated
}

func newObserveFlags() *observeFlags {
	fs := verbFlags("observe", "conflux observe — inventory the cryptography of this host's traffic, with no anchor\n\n"+
		"  conflux observe [--taint T] [--api URL] [--loopback] [--hide-names] [--export HOST:PORT [--export-insecure]] [--yes]\n\n"+
		"Runs the daemon's observer and nothing else. The host copies the start of every flow\n"+
		"its interfaces carry to it, and it records which services the host reaches, serves\n"+
		"or passes on, over which protocols, and whether each key exchange is post-quantum,\n"+
		"hybrid, classical or none, and which side held it back. It carries nothing, so it\n"+
		"can slow or break nothing.\n\n"+
		"It runs under this machine's credential, as an identity its realm admits: a machine\n"+
		"with none is enrolled as conflux up enrols one, in the taint --taint names or a\n"+
		"minted one, and the credential is renewed for the life of the identity.\n\n"+
		"It runs until it is stopped, and from every boot. With --export, or an export with\n"+
		"flows in conflux.json, each record goes to that collector as it is made; either way\n"+
		"the daemon keeps an inventory of them, which conflux inventory prints.\n\n"+
		"On a machine running an anchor this stops it, and asks first. To observe beside an\n"+
		"anchor, conflux up --observe or conflux proxy --observe.\n\n")

	f := &observeFlags{fs: fs}

	f.loopback = fs.Bool("loopback", false, "observe the loopback interfaces too; Windows' capture never sees them")

	f.hideNames = fs.Bool("hide-names", false,
		"leave the names flows were reached by -- a server name, a DNS answer's -- out of the records and the inventory")
	f.export = fs.String("export", "", exportUsage)
	f.exportInsecure = fs.Bool("export-insecure", false, exportInsecureUsage)
	f.yes = fs.Bool("yes", false, "stop the anchor this machine runs without asking: it leaves its realm, and keeps its identity and settings")
	f.api = fs.String("api", "", "enrolment API base URL")
	fs.Var(&f.taints, "taint", taintUsage)

	return f
}

// anchorctls returns what to say about the first flag that is not one of conflux observe's
// own, or "", as splitFlags reads the flags: a flag's value is its own, whatever it looks like,
// and the "--" that is none ends the flags. What is no flag's spelling (flagName), and every
// word after "--", is left to the flag set: bad syntax, or an argument observe does not take.
func (f *observeFlags) anchorctls(args []string) string {
	if helpFirst(f.fs, args) {
		return ""
	}

	_, _, a := splitFlags(f.fs, args)
	if a == "" {
		return ""
	}

	switch name, _ := flagName(a); name {
	case "start":
		return "-start is anchorctl's observe, which starts the observer of a running daemon until it next starts.\n\n" +
			"  conflux observe                  this machine observes, from now and from every boot\n" +
			"  conflux up --observe             ... beside an anchor with an interface\n" +
			"  conflux anchorctl observe -start anchorctl's own, uninterpreted"
	case "stop":
		return "-stop is anchorctl's observe, which stops the observer until the daemon next starts.\n\n" +
			"  conflux down                     stop everything now; conflux start brings it back\n" +
			"  conflux up --no-observe          keep the anchor, and stop observing for good\n" +
			"  conflux anchorctl observe -stop  anchorctl's own, uninterpreted"
	}

	return fmt.Sprintf("%q is not one of conflux observe's flags, which conflux observe -h lists.\n\n"+
		"  anchorctl's observe, which reports on the observer of a running daemon, is here:\n\n"+
		"    conflux anchorctl observe %s", a, strings.Join(args, " "))
}

// The export flags' help, shared by observe, up, proxy and seed.
const (
	exportUsage = "send telemetry, and each record the observer makes, to the OTLP/gRPC collector at `HOST:PORT`; " +
		"conflux.json's export block keeps its headers and TLS settings"
	exportInsecureUsage = "reach the --export collector in plaintext rather than TLS"
)

// registerObserver adds the observer's flags to up, proxy and seed, read through typedFlags.
func registerObserver(fs *flag.FlagSet) {
	fs.Bool("observe", false, "run the observer beside the anchor: an inventory of the cryptography of this host's traffic")
	fs.Bool("no-observe", false, "stop observing")
	fs.Bool("observe-loopback", false, "observe the loopback interfaces too; implies --observe")
	fs.Bool("observe-hide-names", false, "leave the names flows were reached by out of the records; implies --observe")
	fs.String("export", "", exportUsage)
	fs.Bool("export-insecure", false, exportInsecureUsage)
}

// chooseObserver resolves up's, proxy's and seed's observer flags against what is configured.
//
// Naming the observer at all -- --observe or either of its options -- says what it is now,
// as anchorctl's observe -start does: an option not given is off. Naming nothing keeps what
// is configured, which is how every re-run keeps its settings, and --no-observe is the way
// back.
func chooseObserver(cfg *config.Config, fs *flag.FlagSet, typed map[string]bool) error {
	on := func(name string) bool { return typed[name] && fs.Lookup(name).Value.String() == "true" }

	named := typed["observe"] || typed["observe-loopback"] || typed["observe-hide-names"]

	switch {
	case named && typed["no-observe"]:
		return fmt.Errorf("--no-observe and --observe contradict each other")
	case typed["no-observe"]:
		cfg.Observer = nil
	case named:
		cfg.Observer = &config.Observer{Loopback: on("observe-loopback"), HideNames: on("observe-hide-names")}
	}

	if cfg.Observer != nil {
		if err := config.ObserverSupported(hostOS); err != nil {
			return err
		}
	}

	return chooseExport(cfg, typed, fs.Lookup("export").Value.String(), on("export-insecure"))
}

// chooseExport points the export at --export's collector, with flows -- each record the
// observer makes, of the host's interfaces and of the overlay beside an anchor, and each
// circuit the anchor relays, which is all flows carries without the observer -- and metrics
// on, keeping everything else conflux.json says of it: headers and TLS material, which are
// credentials and never taken on a command line, the other signals, the intervals.
func chooseExport(cfg *config.Config, typed map[string]bool, endpoint string, insecure bool) error {
	if !typed["export"] {
		if typed["export-insecure"] {
			return fmt.Errorf("--export-insecure says how to reach the collector --export names; give --export too")
		}

		return nil
	}

	e := config.Export{}
	if cfg.Export != nil {
		e = *cfg.Export
	}

	e.Enabled, e.Endpoint, e.Flows, e.Metrics = true, endpoint, true, true

	if typed["export-insecure"] {
		e.Insecure = insecure
	}

	if err := e.Validate(); err != nil {
		return fmt.Errorf("--export %s: %w", endpoint, err)
	}

	cfg.Export = &e

	return nil
}
