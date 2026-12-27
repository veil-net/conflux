package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/veil-net/conflux/internal/account"
	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/privcheck"
	"github.com/veil-net/conflux/internal/ui"
	"github.com/veil-net/conflux/internal/wintun"
)

// channel is how the machine's supervisor serves the control channel, or nil where the platform
// serves none (the BSDs): the control group put back if it has gone -- the channel's socket and
// pipe are its alone -- then the channel served for it until the supervisor ends.
func channel(d paths.Dirs) func(*daemon.Supervisor) (func(), error) {
	path := control.Path()
	if path == "" {
		return nil
	}

	return func(sup *daemon.Supervisor) (func(), error) {
		if err := installControlGroup(); err != nil {
			return nil, err
		}

		group := account.ControlGroup()

		ln, err := control.Listen(path, group)
		if err != nil {
			return nil, err
		}

		ui.Printf("serving the control channel at %s, for %s\n", path, group)

		ctx, cancel := context.WithCancel(context.Background())

		var wg sync.WaitGroup

		wg.Go(func() { control.Serve(ctx, ln, group, controlHandler{sup: sup, d: d}) })

		return func() { cancel(); wg.Wait() }, nil
	}
}

// controlPath is where the CLI reaches the control channel: a variable, so a test serves one of
// its own.
var controlPath = control.Path

// stopWait is the longest the supervisor takes to end the anchor running before a start: its
// close over the socket, then SIGTERM and SIGKILL past it (the daemon's stop and kill timeouts).
const stopWait = 40 * time.Second

// reportTimeout bounds the run of root's conflux status for a member's report: it asks the
// daemon twice, each a fork, and on a machine that answers it takes a second.
const reportTimeout = 30 * time.Second

// statusReport is what root's conflux status prints, on stdout and stderr in the order it said
// it, and its exit: this conflux run again as root with status, so that a member's status
// prints what root's does. A variable, so a test stands in for the run.
var statusReport = func(ctx context.Context) (string, int) {
	exe, err := os.Executable()
	if err != nil {
		return err.Error() + "\n", ExitError
	}

	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()

	var out bytes.Buffer

	cmd := exec.CommandContext(ctx, exe, "status")
	cmd.Stdout, cmd.Stderr = &out, &out

	var exit *exec.ExitError

	switch err := cmd.Run(); {
	case err == nil:
		return out.String(), ExitOK
	case errors.As(err, &exit) && ctx.Err() == nil:
		return out.String(), exit.ExitCode()
	default:
		return out.String() + "conflux status: " + err.Error() + "\n", ExitError
	}
}

// asMember is whether this conflux asks the supervisor over the control channel for what root
// would do itself: it is not root (SYSTEM, an elevated Administrator), and the platform serves
// a channel.
func asMember() bool { return !privcheck.Elevated() && controlPath() != "" }

// memberStatus is a member's status: what root's prints, and its exit, asked of the supervisor;
// false where the channel does not answer it -- nothing serves it, or this account is not in
// the group -- and the machine is read as root's status reads it.
func memberStatus(ctx context.Context) (int, bool) {
	a, err := control.Ask(ctx, controlPath(), control.Request{Op: control.OpStatus, Report: true})
	if err != nil || !a.OK {
		return 0, false
	}

	ui.Printf("%s", a.Report)

	return a.ReportExit, true
}

// memberVerb is start or down asked of the supervisor over the control channel, said as root's
// is said: where nothing serves the channel, that conflux is not installed, or, where it is,
// that root is needed to start its service; where this account may not use it, that it is the
// control group's, or root's.
func memberVerb(ctx context.Context, verb string, args []string) int {
	what, op := "stopping the service", control.OpDown
	if verb == "start" {
		what, op = "starting the service", control.OpStart
	}

	// As long as the supervisor may take to answer: a start's stop of the anchor running, its
	// wait for the new one, and the report, and a margin for requests acted on before it.
	ctx, cancel := context.WithTimeout(ctx, stopWait+startWait+reportTimeout+60*time.Second)
	defer cancel()

	a, err := control.Ask(ctx, controlPath(), control.Request{Op: op, Report: verb == "start"})

	switch {
	case errors.Is(err, control.ErrNotServing):
		if installed, _ := services().Installed(); !installed {
			return notInstalled(verb)
		}

		return fail(needsRoot(what, verb, args))
	case errors.Is(err, control.ErrDenied), err == nil && a.Reason == control.ReasonNotMember:
		priv := "root"
		if runtime.GOOS == "windows" {
			priv = "Administrator"
		}

		return fail(denied{fmt.Errorf("%w\n  or, as a member of %s, without %s",
			needsRoot(what, verb, args), account.ControlGroup(), priv)})
	case err != nil:
		return fail(err)
	case a.Reason == control.ReasonNotConfigured:
		ui.Errf("%s\n\n%s", noConfiguration, configureHint)

		return ExitNoConfig
	case !a.OK:
		detail := a.Detail
		if detail == "" {
			detail = a.Reason
		}

		ui.Errf("%s", detail)

		return ExitError
	}

	if verb == "down" {
		sayKeptDown()

		return ExitOK
	}

	ui.Printf("Starting from the configuration in %s.\n\n%s", paths.Default().ConfigFile(), a.Report)

	return ExitOK
}

// controlHandler answers the control channel for the supervisor serving it.
type controlHandler struct {
	sup supervisor
	d   paths.Dirs
}

// supervisor is what the channel asks of the supervisor serving it: a *daemon.Supervisor, but in
// a test.
type supervisor interface {
	Start(ctx context.Context) (since time.Time, err error)
	Down(ctx context.Context) error
	ReplaceIdentity(ctx context.Context, write func() error) (since time.Time, err error)
	RestartUnlessDown(ctx context.Context) (since time.Time, started bool, err error)
	RenewalDue(chainDigest string) bool
	ClearRenewalDue(expectedChain string)
}

// startedWait is how the channel waits for a start it asked for: waitFor, but in a test, which
// has no anchor to wait for.
var startedWait = waitFor

// startedUp waits for a start the channel asked for (startedWait), then for that start to have
// written what it records under the root's lock -- the AnchorID and the window, and where the app
// renews the credential anchor's reading of its expiry (bringUp) -- since the anchor is up before
// it has: the status answered after is the one the start left. That wait is startsWrites at most,
// then the status is answered as it is, so a start never waits out another holder of the lock --
// a renewal of a credential conflux renews, its issuer slow -- nor past the supervisor's stop.
func startedUp(ctx context.Context, d paths.Dirs, cfg *config.Config, since time.Time) error {
	if _, err := startedWait(ctx, d, cfg, since); err != nil {
		return err
	}

	deadline := time.NewTimer(startsWrites)
	defer deadline.Stop()

	ticker := time.NewTicker(lockPoll)
	defer ticker.Stop()

	for {
		unlock, ok, err := flock.TryAcquire(d.LockFile())
		if err != nil {
			return err
		}

		if ok {
			unlock()

			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return nil
		case <-ticker.C:
		}
	}
}

// lockPoll is how often startedUp looks again for the root's lock.
const lockPoll = 50 * time.Millisecond

// startsWrites is how long startedUp waits for a start's writes, at most, before it answers as
// the machine is: bringUp's are a status call and two files, and anything that holds the lock
// longer is another's.
var startsWrites = 5 * time.Second

func (h controlHandler) Status(ctx context.Context, report bool) control.Answer {
	a := control.Answer{OK: true, Status: machineStatusWith(h.d, h.sup)}

	if report {
		a.Report, a.ReportExit = statusReport(ctx)
	}

	return a
}

// machineStatusWith is what the channel's status says of d's machine: the service, the readiness
// marker, and the configuration, credential and state root's status reads, each field left out
// where there is nothing for it to say.
func machineStatusWith(d paths.Dirs, sup supervisor) *control.Status {
	installed, _ := services().Installed()

	st := &control.Status{Installed: installed, Running: daemon.IsReady(d)}

	cfg, err := config.Load(d)
	if err != nil {
		return st
	}

	st.Mode, st.Exit, st.Taint = string(cfg.Mode), cfg.UseExit, strings.Join(cfg.Taints, ",")
	st.InstalledBy = control.InstalledByAdmin
	if cfg.AppInstalled() {
		st.InstalledBy = control.InstalledByApp
	}

	if runtime.GOOS == "windows" {
		if wintun.Ready(d) {
			st.Wintun = control.WintunReady
		} else {
			st.Wintun = control.WintunMissing
		}
	}

	state, _ := config.LoadState(d)
	if state != nil {
		st.AnchorID = state.AnchorID
	}

	held, _ := heldCredential(d)
	if held == nil {
		return st
	}

	st.CredentialExpiry = held.NotAfter()

	switch {
	case cfg.AppRenewed():
		st.Renewal = control.RenewalAppPushed
		if sup != nil {
			digest := held.ChainDigest()
			if state != nil && state.ChainTaken != "" {
				digest = state.ChainTaken
			}

			st.RenewalDue = sup.RenewalDue(digest)
		}
	case !held.Renews():
		st.Renewal = control.RenewalFixedTerm
	case state != nil && state.LastRenewalError != "":
		st.Renewal, st.RenewalFailingSince = control.RenewalFailing, state.LastRenewalTry
	default:
		st.Renewal = control.RenewalOK
	}

	return st
}

// Start starts the configured anchor, keeping it started across restarts, and answers once it
// is up -- with the status, and the report where it was asked for -- or why not: as root's start
// does, without restarting the service that serves the channel.
func (h controlHandler) Start(ctx context.Context, report bool) control.Answer {
	cfg, err := config.Load(h.d)

	switch {
	case os.IsNotExist(err):
		return control.Answer{Reason: control.ReasonNotConfigured, Detail: noConfiguration}
	case err != nil:
		return control.Failed(err.Error())
	}

	since, err := h.sup.Start(ctx)
	if err != nil {
		return control.Failed(err.Error())
	}

	if err := startedUp(ctx, h.d, cfg, since); err != nil {
		return control.Failed(err.Error())
	}

	return h.Status(ctx, report)
}

// Down stops the anchor and keeps it stopped, through restarts and reboots, and answers with the
// status once it has stopped: the supervisor goes on serving the channel.
func (h controlHandler) Down(ctx context.Context) control.Answer {
	if err := h.sup.Down(ctx); err != nil {
		return control.Failed(err.Error())
	}

	return control.Answer{OK: true, Status: machineStatusWith(h.d, h.sup)}
}

// peersTimeout bounds `anchorctl peers -wide -ids` for the control channel's peers operation.
const peersTimeout = 15 * time.Second

// listRunningPeers queries reachable data-exchange peers from the running daemon; a variable so
// tests stand in for anchorctl.
var listRunningPeers = func(ctx context.Context, d paths.Dirs) ([]anchorctl.Peer, error) {
	ctx, cancel := context.WithTimeout(ctx, peersTimeout)
	defer cancel()

	ctl, err := runCtl(d)
	if err != nil {
		return nil, err
	}

	return ctl.Peers(ctx)
}

// Peers lists reachable peers eligible for data exchange without exposing daemon tokens or non-data
// nodes. When no anchor is running it answers OK with no peers.
func (h controlHandler) Peers(ctx context.Context) control.Answer {
	if !daemon.IsReady(h.d) {
		return control.Answer{OK: true}
	}

	list, err := listRunningPeers(ctx, h.d)
	if err != nil {
		return control.Failed(err.Error())
	}

	if len(list) == 0 {
		return control.Answer{OK: true}
	}

	peers := make([]control.Peer, len(list))
	for i, p := range list {
		peers[i] = control.Peer{
			ID:           p.ID,
			OverlayIPv6:  p.OverlayIPv6,
			OverlayIPv4:  p.OverlayIPv4,
			Connected:    p.Connected,
			OffersRelay:  p.OffersRelay,
			Carrier:      p.Carrier,
			Reachability: p.Reachability,
			RTT:          p.RTT,
		}
	}

	return control.Answer{OK: true, Peers: peers}
}
