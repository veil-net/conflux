package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/service"
	"github.com/veil-net/conflux/internal/ui"
)

// bring is the tail `up`, `proxy`, `seed`, `datanode` and `observe` share: validate, persist, register
// the boot service, start, and report.
//
// The order is deliberate. The configuration is written before the service is
// registered and before anything starts, so that a machine which fails halfway
// through still comes back to the right state at its next boot rather than to
// nothing.
//
// subnetsSet is whether the command set the served list. If it did, a list a member's
// Subnets order set since is dropped before the restart, so the one just set is served.
func bring(ctx context.Context, d paths.Dirs, cfg *config.Config, verb string, subnetsSet bool) int {
	if err := cfg.Validate(); err != nil {
		return fail(err)
	}

	if err := saveConfig(d, cfg); err != nil {
		return fail(err)
	}

	if subnetsSet {
		if err := dropSubnetsOrder(d); err != nil {
			return fail(err)
		}
	}

	// Windows needs the driver before an interface can exist: fetched here as well as by the
	// supervisor's start, so one that cannot be had is said before the service is installed.
	if err := daemon.FetchDriver(ctx, d, cfg); err != nil {
		return fail(err)
	}

	if code := install(ctx, d, false); code != ExitOK {
		return code
	}

	ui.Printf("\nStarting.\n")

	since, err := restartService(d)
	if err != nil {
		return fail(err)
	}

	started, err := waitFor(ctx, d, cfg, since)
	if err != nil {
		return fail(err)
	}

	report(d, cfg, started, verb)

	return ExitOK
}

// saveConfig writes cfg under the machine's lock, which the supervisor holds as it rewrites
// conflux.json in its own form at a start (config.Canonical): without it, a start that read
// the file before this write would put the old one back. It is root's own configuring, which
// a machine the app installed refuses until it is reset (errAppsMachine): asked again here,
// under the lock, since the app may have installed one after cfg was read.
func saveConfig(d paths.Dirs, cfg *config.Config) error {
	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return err
	}
	defer unlock()

	if there, err := config.Load(d); err == nil && there.AppInstalled() {
		return errAppsMachine
	}

	return config.Save(d, cfg)
}

// errAppsMachine is root's configuring of a machine the control channel's install-credential
// installed, for an app: the app's until conflux reset, so that its identity, the marks and
// what it set are never kept under an administrator's configuration.
var errAppsMachine = errors.New("the app that installed this machine owns its configuration.\n" +
	"  Run `conflux reset` first, which leaves the machine as the install script left it, its\n" +
	"  credential, the boot service and the control group gone, and configure it then")

// restartService hands the machine to the boot service rather than running an
// anchor from this process.
//
// One supervisor, whatever started it. A `conflux up` that ran its own daemon would
// leave two ideas of what is running -- the service manager's and ours -- and they
// would disagree the moment either changed.
func restartService(d paths.Dirs) (time.Time, error) {
	return restartWith(d, services())
}

// restartWith withdraws the down a machine is kept in (daemon.MarkDown), since every caller
// starts the anchor, then the readiness marker and the last supervisor's refusal, and then
// restarts, in that order, and answers when it asked for the restart.
//
// The order is the whole of what makes the marker worth reading. A marker left by the
// supervisor that is about to be replaced would let waitFor return a status for
// an anchor on its way out -- reporting success for one that is seconds from being torn
// down. Removing it first means the marker that appears afterwards can only have been
// written by the instance this restart started. The refusal likewise, and the time says
// which supervisor's a refusal is: one started before it is the old one's, which on
// launchd, rc and the Windows SCM can still give up after the clear (daemon.MarkRefused).
//
// A restart the service manager says failed, where the new supervisor recorded why it gave
// the anchor up, fails with that reason: systemd's Type=notify fails `systemctl restart` when
// the supervisor ends before the anchor is up, and what systemctl says is not why.
//
// One function so the two callers cannot drift: every path that restarts the service and
// then waits for an anchor goes through here.
func restartWith(d paths.Dirs, mgr service.Manager) (time.Time, error) {
	// Fatal, unlike what follows: a down left in place starts nothing.
	if err := daemon.ClearDown(d); err != nil {
		return time.Time{}, err
	}

	if err := daemon.ClearForRestart(d); err != nil {
		// Not fatal. A marker that will not go costs waitFor one status call it was going
		// to make anyway, which is exactly what the fallback is for; a refusal that will not
		// go is the old supervisor's, which the time below tells from the new one's.
		ui.Errf("could not clear the last start's readiness marker or refusal: %v", err)
	}

	since := time.Now()

	err := mgr.Restart()
	if err != nil {
		if why, ok := refusedSince(d, since); ok {
			return since, refusal(why, againUp)
		}
	}

	return since, err
}

// refusedSince is why the supervisor gave the anchor up, where it is one started since, and
// whether it did.
func refusedSince(d paths.Dirs, since time.Time) (string, bool) {
	started, why, ok := daemon.Refused(d)

	return why, ok && !started.Before(since)
}

// againUp and againEphemeral are what a machine without an IPv4, on a host without IPv6, is
// told to do: conflux's own command, where anchor's words name anchorctl's flag. An ephemeral
// run keeps nothing, so it is the run that is given one.
const (
	againUp        = "give this machine an IPv4:  conflux up --ipv4 ADDRESS"
	againEphemeral = "give the run an IPv4:  run it again with --ipv4 ADDRESS"
)

// refusal is the error a start fails with where the supervisor gave the anchor up: its own
// words, anchor's among them, and for a host without IPv6 given no IPv4 (daemon.NeedsIPv4) what
// to run instead, again.
func refusal(why, again string) error {
	if daemon.NeedsIPv4(why) {
		why += "\n  " + again
	}

	return errors.New(why)
}

// startWait is how long a start waits for the anchor to come up.
const startWait = 90 * time.Second

// errKeptDown is a start that a down came after: the machine is kept down, and no anchor comes.
var errKeptDown = errors.New("a conflux down came after this start, and keeps the machine down; conflux start brings it back")

// waitFor waits until the supervisor has up what the configuration runs -- an anchor, or
// observing alone the observer -- or says why not: as soon as a supervisor started since the
// restart records that it gave the anchor up (daemon.MarkRefused), as soon as a down that came
// after it keeps the machine down (errKeptDown), and otherwise after startWait. Beside an anchor the observer is not waited for: the anchor is what the
// machine is for, and report says what the observer is doing, refused or not.
//
// Two signals, and having both is the point. The supervisor writes a readiness marker the
// instant the anchor is up, which a stat notices within a tick; the status call is the
// fallback, kept at one a second because it forks anchorctl and because it is the only
// thing that still works if a marker never arrives at all. systemd's Type=notify makes
// `systemctl restart` return only once the anchor is up, so on Linux the first call
// already succeeds; launchd, rc and the Windows SCM give no such signal.
func waitFor(ctx context.Context, d paths.Dirs, cfg *config.Config,
	since time.Time) (anchorctl.Status, error) {
	// tick is how often the marker is looked for; fallback is how often anchorctl is
	// asked when it is not there.
	const (
		tick     = 100 * time.Millisecond
		fallback = time.Second
	)

	deadline := time.Now().Add(startWait)

	var (
		ctl      *anchorctl.Ctl
		marked   bool
		nextPoll = time.Now()
		last     anchorctl.Status
	)

	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		// The marker only ever pulls the next status call forward, and only once. If it
		// appears and the call behind it fails anyway, the cadence stays at one a second
		// rather than becoming ten.
		if !marked && daemon.IsReady(d) {
			marked = true
			nextPoll = time.Now()
		}

		if !time.Now().Before(nextPoll) {
			nextPoll = time.Now().Add(fallback)

			// The supervisor gave the anchor up, for a reason no wait changes. Looked for at
			// the status call's pace: a second late costs nothing beside ninety.
			if why, ok := refusedSince(d, since); ok {
				return anchorctl.Status{}, refusal(why, againUp)
			}

			// A down that came after this start keeps the machine down: no anchor is coming.
			if daemon.IsDown(d) {
				return anchorctl.Status{}, errKeptDown
			}

			// No socket yet means anchord has not opened its control socket: skip extracting
			// or forking anchorctl until there is something to talk to.
			if _, err := os.Stat(d.Socket()); err == nil {
				if ctl == nil {
					if ctl, err = runCtl(d); err != nil {
						return anchorctl.Status{}, err
					}
				} else {
					// The token is rewritten by the supervisor on every start, so re-read it
					// on subsequent polls rather than keeping an older start's token.
					ctl.Token, _ = readToken(d)
				}

				st, err := ctl.Status(ctx)
				if err == nil && up(cfg, st) {
					return st, nil
				}

				if err == nil {
					last = st
				}
			}
		}

		if time.Now().After(deadline) {
			what := "no anchor came up"
			if !cfg.Anchor() {
				what = "the observer did not start"
				if last.Observer.Note != "" {
					what += " (" + last.Observer.Note + ")"
				}
			}

			return anchorctl.Status{}, fmt.Errorf(
				"the service started but %s within %.0fs.\n"+
					"  see what it said:  %s", what, startWait.Seconds(), journalHint())
		}

		select {
		case <-ctx.Done():
			return anchorctl.Status{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// up says whether status shows what the configuration runs up: the anchor, or observing
// alone the observer.
func up(cfg *config.Config, st anchorctl.Status) bool {
	if cfg.Anchor() {
		return st.Running
	}

	return st.Observer.Running
}

// reportExit prints this machine's exit and gateway settings, or nothing when it has none.
func reportExit(cfg *config.Config) {
	switch {
	case cfg.ServeExit && cfg.Gateway:
		ui.Field("exit", "serving a way out to the public internet for the realm (gateway mode — forward-only)")
	case cfg.ServeExit:
		ui.Field("exit", "serving a way out to the public internet for the realm")
	case cfg.Gateway:
		ui.Field("gateway", "forward-only")
	case cfg.UseExit:
		ui.Field("exit", "sending this machine's internet traffic over the overlay")
	}
}

// fallbackListenNote describes the stream-fallback listener, preferring the bound
// address reported by a running anchor (important when configured as :0).
func fallbackListenNote(cfg *config.Config, reported string) string {
	addr := reported
	if addr == "" {
		addr = cfg.FallbackListen
	}

	if addr == "" {
		return ""
	}

	var details []string
	switch {
	case cfg.FallbackDomain != "":
		details = append(details, "ACME "+cfg.FallbackDomain)
	case cfg.FallbackCert != "":
		details = append(details, "cert "+cfg.FallbackCert)
	default:
		details = append(details, "self-signed")
	}

	if cfg.FallbackPath != "" {
		details = append(details, "path "+cfg.FallbackPath)
	}

	if len(cfg.FallbackAdvertise) > 0 {
		details = append(details, "advertise "+strings.Join(cfg.FallbackAdvertise, ", "))
	}

	return addr + " (" + strings.Join(details, ", ") + ")"
}

// report is what a person sees when it worked.
func report(d paths.Dirs, cfg *config.Config, st anchorctl.Status, verb string) {
	var held *enrol.Manifest

	ui.Println()

	if cfg.Anchor() {
		held, _ = heldCredential(d)
		reportAnchorRows(d, cfg, st, held)
	}

	reportObserver(cfg, st.Observer)

	ui.Field("service", services().Describe())

	reportPrivilege(d, true)

	ui.Println()

	// Only after a command that just decided the taint.
	if verb == "up" || verb == "proxy" {
		sayReachable(cfg, held)
	}

	if cfg.Observer != nil {
		ui.Printf("What it has seen, by service and key exchange:  conflux inventory   (-cbom for a CycloneDX CBOM)\n")
	}
}

// sayReachable says how another machine reaches this one, for an anchor that serves something
// -- no seed, which serves nothing at its taint -- and only on the alpha realm, held the alpha
// credential, or none yet, where --taint is how a machine joins: an issued credential's taints
// are its issuer's to grant. One --taint per name: the flag takes one, and a comma inside one
// is refused.
func sayReachable(cfg *config.Config, held *enrol.Manifest) {
	if cfg.Mode == config.ModeSeed || cfg.Mode == config.ModeDataNode || len(cfg.Taints) == 0 || (held != nil && !held.Alpha()) {
		return
	}

	ui.Printf("Reachable from any machine that runs:  conflux up --taint %s\n", strings.Join(cfg.Taints, " --taint "))
}

// reportAnchorRows is what report says of the anchor, run under the credential held.
func reportAnchorRows(d paths.Dirs, cfg *config.Config, st anchorctl.Status, held *enrol.Manifest) {
	ui.Field("anchor", st.ID)

	for _, a := range st.Overlay {
		ui.Field("overlay", a)
	}

	// What it serves: a seed keeps an IPv4, subnets and exits for up and proxy, and serves none.
	served := cfg.Served()

	// anchor lists the IPv4 apart from the overlay addresses: it never reaches the
	// overlay, which carries it translated.
	if ip := served.OverlayIPv4(); ip != "" {
		ui.Field("ipv4", ip)
	}

	// Before the mode, because it is what the mode is running over, and because on
	// a link the absence of an underlay address is the surprising part: an anchor
	// here advertises no way to be reached, which is the truth about a cable.
	if cfg.Uplink != "" {
		ui.Field("uplink", cfg.Uplink+" — no socket bound, no address advertised")
	}

	switch cfg.Mode {
	case config.ModeSeed:
		ui.Field("seed", seedLine(cfg, st.ID, held))
	case config.ModeDataNode:
		if cfg.NeedsTUN() {
			ui.Field("interface", interfaceLine(runtime.GOOS, cfg.TUNName, st.Interface))
		}
		ui.Field("datanode", "enabled")
	case config.ModeTUN:
		ui.Field("interface", interfaceLine(runtime.GOOS, cfg.TUNName, st.Interface))
	default:
		for _, p := range cfg.Proxies {
			ui.Field("serving", p)
		}
	}

	reportSubnets(d, served)

	// Said whenever it is true, never when it is false. conflux goes to some trouble
	// not to become an internet exit by accident, and a machine that is one should
	// not need a config file read to find out.
	reportExit(served)

	reportMediumRows(cfg, st.FallbackListen)

	if !st.WorksUntil.IsZero() {
		ui.Field("credential", fmt.Sprintf("valid until %s (%s)",
			st.WorksUntil.Format(time.RFC3339), ui.Until(st.WorksUntil)))
	}
}

// reportMediumRows prints the taint, bootstrap override and stream-fallback rows shared
// between bring-up reports and conflux status.
func reportMediumRows(cfg *config.Config, reportedFallbackListen string) {
	ui.Field("taint", joinTaints(cfg.Taints))

	// Only when overridden. Silence here means the manifest's own list, which is
	// the normal case and not a missing setting.
	if len(cfg.Peers) > 0 {
		ui.Field("peers", strings.Join(cfg.Peers, ", ")+" — overriding the enrolled list")
	}

	if note := fallbackListenNote(cfg, reportedFallbackListen); note != "" {
		ui.Field("fallback", note)
	}

	if len(cfg.FallbackPeers) > 0 {
		ui.Field("fallback peers", strings.Join(cfg.FallbackPeers, ", ")+" — overriding the enrolled list")
	}

	if cfg.FallbackAfter != "" {
		ui.Field("fallback after", cfg.FallbackAfter)
	}
}

// seedLine is what a seed is to the realm: the --peers entry the machines that bootstrap from
// it name, its AnchorID and port, with HOST for whatever address they reach this machine at,
// which conflux cannot know, and ANCHORID where the anchor has not said its own yet. The port
// is conflux.json's, else the one held, its credential, lists, which anchor binds then. On a
// link there is no port, and nothing to name.
func seedLine(cfg *config.Config, id string, held *enrol.Manifest) string {
	if cfg.Uplink != "" {
		return "a bootstrap entry and relay for the realm, over " + cfg.Uplink
	}

	port := daemon.ListenPort(cfg, held.ListenPort())
	if port == 0 {
		return "a bootstrap entry and relay for the realm, on a port the kernel picks at every start"
	}

	if id == "" {
		id = "ANCHORID"
	}

	return fmt.Sprintf("a bootstrap entry and relay for the realm: --peers %s@HOST:%d", id, port)
}

// reportObserver says what the observer is doing and where its records go, for a machine
// that observes: the row anchorctl's status gives it, with what it was asked for.
func reportObserver(cfg *config.Config, o anchorctl.Observer) {
	if cfg.Observer == nil {
		return
	}

	note := o.Note
	if note == "" {
		note = "not reported by the daemon"
	}

	ui.Field("observer", note)

	var with []string
	if cfg.Observer.Loopback {
		with = append(with, "loopback included")
	}

	if cfg.Observer.HideNames {
		with = append(with, "names hidden")
	}

	if len(with) > 0 {
		ui.Field("", strings.Join(with, ", "))
	}

	ui.Field("records", recordsNote(cfg))
}

// recordsNote says where the observer's records go: to a collector as each is made, or
// nowhere but the daemon's inventory, and how to change that.
func recordsNote(cfg *config.Config) string {
	if cfg.Exports() {
		return "each sent to " + cfg.Export.Endpoint + " as it is made, and kept in the inventory"
	}

	return "kept here, in the daemon's inventory until it restarts; --export HOST:PORT sends each to a collector"
}

// reportSubnets says what this machine forwards: the configured list, or the one a
// member's Subnets order set in its place.
func reportSubnets(d paths.Dirs, cfg *config.Config) {
	if o, err := readSubnetsOrder(d); err == nil && o != nil {
		served := strings.Join(o.Subnets, ", ")
		if served == "" {
			served = "nothing"
		}

		// A seed or dedicated datanode forwards none of conflux.json's, so the order replaces nothing there.
		again := ", in place of conflux.json's; --subnet or --no-subnet sets it again"
		switch cfg.Mode {
		case config.ModeSeed:
			again = ", where a seed forwards nothing of its own; conflux seed run again drops it"
		case config.ModeDataNode:
			again = ", where a data node forwards nothing of its own; conflux datanode run again drops it"
		}

		ui.Field("forwarding", served+" — set by an order from "+o.By+" at "+o.At.Format(time.RFC3339)+again)

		return
	}

	for _, s := range cfg.Subnets {
		ui.Field("forwarding", s)
	}
}

// interfaceLine is the interface a TUN machine gets, as far as conflux can say.
//
// The anchor's own answer when it has given one: `anchorctl status` names the interface
// it holds, as the platform named it, on every platform. Short of that, what was asked
// for. A name is a request, which Linux and Windows honour, and with none anchor asks for
// its own, `anchor` and the start of its AnchorID. macOS only ever makes utunN and the BSDs
// tunN: a name of that form asks for that unit, and anything else, or none, takes the
// first free one.
func interfaceLine(goos, configured, reported string) string {
	if reported != "" {
		return reported
	}

	var family string

	switch goos {
	case "darwin":
		family = "utun"
	case "freebsd", "openbsd":
		family = "tun"
	default:
		if configured == "" {
			return "the anchor's own name: anchor and the start of its ID"
		}

		return configured
	}

	if unit, ok := strings.CutPrefix(configured, family); ok && unit != "" && strings.Trim(unit, "0123456789") == "" {
		return configured
	}

	return "the first free " + family + "N, which " + goos + " numbers itself"
}

// joinTaints is the taint set for a status line.
func joinTaints(t []string) string {
	if len(t) == 0 {
		return "none: the realm's default compartment"
	}

	return strings.Join(t, ",")
}

// journalHint names where the supervisor's output is.
func journalHint() string {
	return services().LogHint()
}
