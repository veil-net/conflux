package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
)

// The supervisor is what the service manager actually runs.
//
//	systemd / launchd / rc / SCM
//	  └── conflux serve                  root, or SYSTEM
//	        ├── anchord -socket … -config …   as its own account wherever that costs nothing; see privilege.go
//	        ├── the renewal timer, under the credential: beside an anchor, or observing alone
//	        ├── the watcher: a lost anchor, on an uplink an ended link, and an observer whose capture ended
//	        └── the restart loop
//
// Registering anchord itself as the service was the obvious alternative and does not
// work: anchord is configured with nothing and holds no anchor until something calls
// start over its socket, so a supervisor has to exist, and it may as well be the
// thing the service manager watches.

const (
	// readyTimeout bounds how long a daemon has to come up before conflux gives up
	// on it. Generous, because a loaded Raspberry Pi is slower than it looks.
	readyTimeout = 30 * time.Second

	// stopTimeout bounds closing the anchor over the socket, where that is how it is
	// closed: a daemon no signal reaches, and an uplink being reopened.
	stopTimeout = 20 * time.Second

	// killTimeout is how long after SIGTERM before SIGKILL. The same budget as the
	// socket's close, because on a signal anchord does that close itself -- the anchor,
	// then its control plane's 5s grace, then 5s to flush telemetry -- and it stays
	// inside the unit's 30s TimeoutStopSec.
	killTimeout = 20 * time.Second

	// tailLines is how much of the daemon's own output to keep, so a failure can be
	// reported in its words rather than as an exit code.
	tailLines = 64
)

// Supervisor runs anchord and keeps the configured anchor inside it.
type Supervisor struct {
	Dirs     paths.Dirs
	Reporter Reporter

	// Ready is closed once the service has started: the anchor is up, or, beside one that
	// does not come up, the observer is. The service integrations use it to tell the service
	// manager the unit has actually started.
	Ready chan struct{}

	// Drop lets the supervisor start anchord as its own unprivileged account where its
	// mode and the host allow. The service sets it; a test leaves it off, so a test run
	// as root makes no account.
	Drop bool

	// Reconcile, where set, puts the boot service back to what this conflux registers. Run
	// calls it once serve.lock is held, so a supervisor refused for another's changes nothing
	// of the service the other keeps. The service sets it; a test and an ephemeral run leave
	// it nil.
	Reconcile func()

	// Channel, where set, serves the control channel for this supervisor: called once serve.lock
	// is held, it starts serving and returns how to stop, or why it cannot serve, which is said
	// and tried again (channelRetry, doubling to a minute) until the supervisor ends, an anchor
	// running or not: a channel that cannot be served never costs the anchor, so nobody who can
	// make the name it serves at can keep the machine down. A supervisor that has one, once it
	// serves, never ends of its own accord: with nothing to start, a configuration it refuses, or
	// an anchor it gave up on, it waits for Start. The
	// service sets it where the platform serves a channel; a test and an ephemeral run leave it
	// nil.
	Channel func(*Supervisor) (stop func(), err error)

	// extract is how the pair is had: libexec.Intact, but in a test.
	extract func(paths.Dirs) (*libexec.Tools, error)

	// decidePriv overrides s.privilegeFor in tests.
	decidePriv func(*config.Config) Privilege

	// onEvent, where set in a test, is called after watchEvents processes an app-renewed
	// cred-renewal-due event.
	onEvent func(kind, detail string)

	// channelRetry and retry are the first waits before the channel, and a start that failed
	// short of the anchor, are tried again: channelRetryDelay and retryDelay, but in a test.
	channelRetry, retry time.Duration

	// wake is a start asked for -- Start's, RestartUnlessDown's and ReplaceIdentity's -- which the
	// waiting supervisor takes; stopRun ends the anchor's run of the
	// moment, where there is one, and runEnded is closed once that run has ended. Whether a run
	// starts is decided under mu, against the down record, so Down either finds the run to stop
	// or keeps it from starting.
	mu       sync.Mutex
	wake     chan struct{}
	stopRun  context.CancelFunc
	runEnded chan struct{}

	// held keeps any run from starting while ReplaceIdentity puts another identity in place,
	// heldOff says a start met it, which the hold's end makes whatever becomes of the write, and
	// replacing has one ReplaceIdentity at a time.
	held, heldOff bool
	replacing     sync.Mutex

	// renewalDue records that anchor emitted cred-renewal-due for an app-renewed credential,
	// tied to renewalDueChain (the chain digest it fired on) and renewalDueExpiry (the RFC3339
	// expiry from the event detail, whole-second precision) so a delayed event for an older
	// chain is ignored and an early event for a hot-installed chain survives ClearRenewalDue on
	// the replaced chain until state.json/manifest.b64 catch up. Two distinct chains expiring
	// within the same second cannot be distinguished by the event detail alone.
	renewalDue       bool
	renewalDueChain  string
	renewalDueExpiry time.Time

	tools *libexec.Tools
	ctl   *anchorctl.Ctl
	tail  *ring
	once  sync.Once

	// priv is what the running anchord was started with, decided what it was decided to
	// be given before anything was done to give it that (privilegeFor), and lastDir the
	// anchor directory the last one was given, which the next starts from when it is
	// given the other.
	priv    Privilege
	decided Privilege
	lastDir string

	// respawn ends the cycle so the next starts anchord with what it now needs.
	respawn chan struct{}

	// observing is whether the running anchord was started to observe: what shutdown stops
	// before it kills a daemon it cannot signal.
	observing bool

	// dataRunning is whether the supervisor started the managed DataNode in this cycle.
	dataRunning bool

	// ephemeral is set by an ephemeral run, which uses the process plumbing below and none
	// of the persistence: anchord is handed to the ephemeral account rather than the
	// installation's, ends with this process however this process ends, where the platform
	// can say so at the start (Linux; Windows ends it with its job anyway), and leaves the
	// macOS BPF devices to the installation. See ephemeral.go.
	ephemeral bool

	drop dropState

	// started is when Run began, which a refusal it records carries.
	started time.Time
}

func (s *Supervisor) report() Reporter {
	if s.Reporter == nil {
		return nopReporter{}
	}

	return s.Reporter
}

// signalReady records that an anchor is up, for the two things that need to know.
//
// The channel is closed once, because that is what the service integrations want: launchd
// and the Windows SCM are told the unit started, and telling them twice means nothing. The
// marker file is written on every cycle, because a crash-and-restart clears it on the way
// down and the next `conflux status` or `conflux up` would otherwise wait out its fallback
// for an anchor that is already running.
func (s *Supervisor) signalReady(id string) {
	if err := MarkReady(s.Dirs, id); err != nil {
		// Never fatal. The marker is an optimisation over a status call that still
		// works, so losing it costs a second of polling and not a start.
		s.report().Warn("could not record readiness: %v", err)
	}

	s.signalStarted()
}

// signalStarted tells the service manager the unit has started, and writes no marker. It is
// the observer's, beside an anchor that does not come up: the service is doing what it
// can, and a manager still waiting for it would fail the start -- systemd after
// TimeoutStartSec, taking the observer and its inventory down with it -- which is the one
// thing an anchor that cannot come up must not do. The marker waits for the anchor, since
// what reads it is waiting for one.
func (s *Supervisor) signalStarted() {
	s.once.Do(func() {
		if s.Ready != nil {
			close(s.Ready)
		}
	})
}

// refused records err as why the supervisor gave up on the anchor (MarkRefused). Never fatal:
// without the record a waiter waits out its timeout, as it did.
func (s *Supervisor) refused(err error) {
	if markErr := MarkRefused(s.Dirs, s.started, err); markErr != nil {
		s.report().Warn("could not record why the anchor was given up: %v", markErr)
	}
}

// clearReady withdraws the marker. Best effort: a stale marker costs one status call,
// which is what the fallback is for.
func (s *Supervisor) clearReady() { _ = ClearReady(s.Dirs) }

// Run starts anchord, brings the anchor up, and keeps both going until the context
// is cancelled.
//
// It ends on a refusal for good -- a configuration it will not start on, or a start refused
// three times in a row -- having recorded why (MarkRefused), for whatever waits for the anchor
// to say. Having nothing to start is no refusal: nothing waits for it.
func (s *Supervisor) Run(ctx context.Context) error {
	s.started = time.Now()

	return s.ended(s.run(ctx))
}

// ended records err where it is a refusal for good, and returns it.
func (s *Supervisor) ended(err error) error {
	if Permanent(err) && !errors.Is(err, ErrNotConfigured) {
		s.refused(err)
	}

	return err
}

// run is Run before the record.
func (s *Supervisor) run(ctx context.Context) error {
	if err := s.Dirs.EnsureAll(); err != nil {
		return err
	}

	// One supervisor per root, held for as long as this one runs: what it does next is stop
	// the anchord the last one left, and two would each take the other's for that. First,
	// so a second is told that whatever else about the root it would refuse.
	unlock, ok, err := flock.TryAcquire(s.Dirs.ServeLockFile())
	if err != nil {
		return err
	}

	if !ok {
		return fmt.Errorf("another conflux supervisor is already serving %s; "+
			"stop it first (conflux down)", s.Dirs.Root)
	}
	defer unlock()

	if err := s.Dirs.CheckSocketLen(); err != nil {
		return &permanentError{err: err}
	}

	switch pid, err := ReapOrphan(s.Dirs); {
	case err != nil:
		s.report().Warn("%v", err)
	case pid != 0:
		s.report().Warn("stopped anchord (pid %d), left running by a supervisor that ended without stopping it", pid)
	}

	if p, ok := RecordedPrivilege(s.Dirs); ok {
		s.lastDir = p.Dir
	}

	// Emptied, now that the anchord its record named is stopped: the run directory is on
	// disk with the rest of the root, so a marker, a token or a socket written before a
	// crash or a power cut is still there, and nothing here is up yet. A marker saying
	// otherwise is a lie the whole readiness mechanism rests on not telling.
	if err := removeExcept(s.Dirs.RunDir(), nothing); err != nil {
		return err
	}

	// conflux.json, read once, and refused as every reader refuses it; otherwise written back
	// in conflux's own form, with state.json, under the lock every writer of either holds.
	cfgErr := s.canonical()

	// The registration and the copy it runs, and the rest of the root, put back whatever the
	// configuration said, so a service with nothing to start yet still runs this conflux, and a
	// start that stops leaves the root as one that runs does: what is neither conflux's nor
	// anchor's goes, and the root's own files get their owner and modes back -- never their
	// bytes, so a file refused for good is left as it was written. A file that will not go is
	// said and left, and costs no start.
	if s.Reconcile != nil {
		s.Reconcile()
	}

	if err := s.tidyRoot(); err != nil {
		s.report().Warn("could not put %s back to what conflux keeps there: %v", s.Dirs.Root, err)
	}

	if s.Channel != nil {
		defer s.serveChannel(ctx)()

		return s.serve(ctx, cfgErr)
	}

	// Nothing to supervise, or nothing it will start on, before anything is extracted.
	// Distinguished from a failure so the unit can stop instead of restarting into the
	// same answer every five seconds.
	if cfgErr != nil {
		return cfgErr
	}

	sweep, err := s.prepareRun()
	if err != nil {
		return err
	}
	defer sweep()

	return s.loop(ctx)
}

// channelRetryDelay is the first wait before a channel that could not be served is tried again,
// and retryDelay before a start that failed short of the anchor is: each doubles to a minute.
const (
	channelRetryDelay = 5 * time.Second
	retryDelay        = 5 * time.Second
	maxRetryDelay     = time.Minute
)

// serveChannel serves the control channel (Channel), or says why it cannot and tries again in the
// background until it can or ctx ends, and returns how to stop serving it.
func (s *Supervisor) serveChannel(ctx context.Context) (stop func()) {
	stopChannel, err := s.Channel(s)
	if err == nil {
		return stopChannel
	}

	s.report().Warn("the control channel is not served, and is tried again until it is: %v", err)

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		defer close(done)

		for delay := orDefault(s.channelRetry, channelRetryDelay); ; delay = min(2*delay, maxRetryDelay) {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()

				return
			case <-t.C:
			}

			// Channel says it serves, as at the first try.
			if stopChannel, err = s.Channel(s); err == nil {
				return
			}
		}
	}()

	return func() {
		cancel()
		<-done

		if stopChannel != nil {
			stopChannel()
		}
	}
}

// orDefault is d, or def where d is unset.
func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}

	return def
}

// serve is run for a supervisor that serves the control channel: the anchor is run while there is
// a configuration to start it from and the machine is not kept down (IsDown), and otherwise --
// none, one refused, an anchor given up on, a down -- the supervisor waits, serving, for Start,
// which reads the configuration again and starts it afresh, an anchor running included. A start
// that fails short of the anchor and not for good -- the configuration not read, the pair not
// extracted, a token not written -- is tried again (retryDelay, doubling to a minute), as the
// service manager would restart a supervisor that ended on it. It ends only when ctx does.
func (s *Supervisor) serve(ctx context.Context, cfgErr error) error {
	s.mu.Lock()
	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}
	s.mu.Unlock()

	var sweep func()

	defer func() {
		if sweep != nil {
			sweep()
		}
	}()

	backoff := orDefault(s.retry, retryDelay)

	for {
		err := cfgErr

		// Kept down: skip extracting/verifying the pair until Start clears the down record;
		// keptDown checks IsDown and drains any stale wake under s.mu so a concurrent Start
		// (which clears down and wakes under s.mu) is never dropped.
		if err == nil && s.keptDown() {
			s.report().Step("kept down (conflux down): starting nothing until conflux start")
		} else {
			// Each start has the pair held to this build's digests again, as a supervisor that ended
			// and was started again would: a binary changed on disk since is extracted again rather
			// than run.
			if err == nil {
				if sweep != nil {
					sweep()
				}

				sweep, err = s.prepareRun()
			}

			if err == nil {
				err = s.runUnlessDown(ctx)
			}
		}

		if ctx.Err() != nil {
			return nil
		}

		// A Start that came while this start was being prepared is a start of its own, which
		// reads the configuration again and dates what it waits for from itself.
		if errors.Is(err, errStartedAgain) {
			s.started = time.Now()
			cfgErr = s.canonical()

			continue
		}

		// Having nothing to start is no refusal: nothing waits for it.
		if err != nil && !errors.Is(err, ErrNotConfigured) {
			s.report().Warn("%v", s.ended(err))
		}

		// The service is running, serving the channel, whatever runs under it.
		s.signalStarted()

		var again <-chan time.Time

		if err != nil && !Permanent(err) {
			s.report().Step("trying again in %s", backoff)
			again = time.After(backoff)
			backoff = min(2*backoff, maxRetryDelay)
		} else {
			backoff = orDefault(s.retry, retryDelay)
		}

		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
			backoff = orDefault(s.retry, retryDelay)
		case <-again:
		}

		// A start of its own, for what waits for it to say: a refusal it records is this one's.
		s.started = time.Now()
		cfgErr = s.canonical()
	}
}

// keptDown reports whether the machine is kept down under mu and, when it is, drains any stale
// wake so serve does not immediately spin back into the kept-down check. Checking IsDown and
// draining wake under the same lock guarantees a concurrent Start is never dropped.
func (s *Supervisor) keptDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !IsDown(s.Dirs) {
		return false
	}

	select {
	case <-s.wake:
	default:
	}

	return true
}

// errStartedAgain is runUnlessDown giving way to a Start that came while its start was prepared.
var errStartedAgain = errors.New("started again")

// runUnlessDown runs the anchor until it ends or is stopped (Start, Down), unless the machine is
// kept down, which is decided under mu so that a Down either sees this run to stop or keeps it
// from starting. Kept down, it starts nothing and returns nil; held by ReplaceIdentity, it starts
// nothing either, and the hold's end starts it.
func (s *Supervisor) runUnlessDown(ctx context.Context) error {
	run, stop := context.WithCancel(ctx)
	defer stop()

	ended := make(chan struct{})
	defer close(ended)

	s.mu.Lock()

	// A Start that came while this one was being prepared: left waiting, it would start the
	// anchor again once this run ended, a run given up on included; taken as this run, the run
	// would be dated, and would read the configuration, before it. So this start gives way to it.
	select {
	case <-s.wake:
		s.mu.Unlock()

		return errStartedAgain
	default:
	}

	if s.held {
		s.heldOff = true
		s.mu.Unlock()
		s.report().Step("a new credential is being installed: starting once it is in place, or once it is not")

		return nil
	}

	if IsDown(s.Dirs) {
		s.mu.Unlock()
		s.report().Step("kept down (conflux down): starting nothing until conflux start")

		return nil
	}

	s.stopRun, s.runEnded = stop, ended
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.stopRun, s.runEnded = nil, nil
		s.mu.Unlock()
	}()

	return s.loop(run)
}

// Start withdraws a down (ClearDown) and the last start's readiness and refusal (ClearForRestart),
// then has the supervisor read the configuration again and start the anchor it describes, ending
// the run of the moment first: what the control channel's start asks of a supervisor that serves
// it. It returns once that run has ended -- so that what is waited for afterwards is the new
// anchor, never the old one still answering -- or ctx has, with the time from which a readiness
// or a refusal recorded is this start's. What it withdraws, and which run it ends, are decided
// under mu, so that a Down comes wholly before it, and is withdrawn, or wholly after, and keeps
// the machine down; the wait for that run to end is outside it, since the run's own end takes it.
func (s *Supervisor) Start(ctx context.Context) (since time.Time, err error) {
	since, _, err = s.start(ctx, true)

	return since, err
}

// RestartUnlessDown is Start for a machine that is not kept down: the anchor started again on
// the configuration as it now is, which exit asks for once it has changed it, and whether it was.
// One kept down is left down, nothing started; that is decided under mu, as Start's withdrawal
// is, so a Down comes wholly before it, and is kept, or wholly after.
func (s *Supervisor) RestartUnlessDown(ctx context.Context) (since time.Time, started bool, err error) {
	return s.start(ctx, false)
}

// start is Start, withdrawing a down where withdraw is set, and otherwise starting nothing on a
// machine kept down; and whether it started.
func (s *Supervisor) start(ctx context.Context, withdraw bool) (since time.Time, started bool, err error) {
	s.mu.Lock()

	if !withdraw && IsDown(s.Dirs) {
		s.mu.Unlock()

		return time.Time{}, false, nil
	}

	since, err = s.startHeld()
	if err != nil {
		s.mu.Unlock()

		return time.Time{}, false, err
	}

	stop, ended := s.stopRun, s.runEnded
	s.mu.Unlock()

	return since, true, waitRun(ctx, stop, ended)
}

// ReplaceIdentity has the supervisor run another identity: what the control channel's
// install-credential asks of it. It ends the anchor's run of the moment and starts no other
// while write puts the new identity in place -- so one identity never runs while another is on
// disk -- then removes what the old anchor kept in its directories, which describes the realm
// and the peers of an identity no longer held, as the reset a swap stands in for would, unless
// the identity written is the one there, in the same realm and tree; and then
// withdraws a down and starts what write left, as Start does, returning at once with the time
// from which a readiness or a refusal recorded is this start's.
//
// A write that fails or panics, or a ctx that ends before the old run has, starts again the run it
// ended, and a start it held off; the write is to leave what it found where it fails. One
// ReplaceIdentity at a time; a Start or a Down asked meanwhile is
// taken as asked before it, as one that came wholly before a Start is.
func (s *Supervisor) ReplaceIdentity(ctx context.Context, write func() error) (since time.Time, err error) {
	s.replacing.Lock()
	defer s.replacing.Unlock()

	s.mu.Lock()

	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}

	s.held = true
	stop, ended := s.stopRun, s.runEnded
	s.mu.Unlock()

	// Any way out but the identity written -- a ctx ended, a write failed or panicked -- ends
	// the hold, starting again what it stopped or held off.
	written := false

	defer func() {
		if !written {
			s.release(stop != nil)
		}
	}()

	if err := waitRun(ctx, stop, ended); err != nil {
		return time.Time{}, err
	}

	before := holdingOn(s.Dirs)

	if err := write(); err != nil {
		return time.Time{}, err
	}

	written = true

	// What the anchor kept is its identity's in its realm and tree: kept for the same identity in
	// the same realm and tree written again, and gone with one that is no longer held there.
	if before == ([3]string{}) || holdingOn(s.Dirs) != before {
		if err := errors.Join(removeExcept(s.Dirs.AnchorDir(), nothing), removeExcept(s.Dirs.RootAnchorDir(), nothing)); err != nil {
			s.report().Warn("could not remove what the last anchor kept: %v", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.held, s.heldOff = false, false
	s.renewalDue, s.renewalDueChain, s.renewalDueExpiry = false, "", time.Time{}

	if since, err = s.startHeld(); err != nil {
		// The down is left; the wake starts nothing on it, as a start held off on it would.
		s.wakeUp()
	}

	return since, err
}

// startHeld withdraws a down (ClearDown) and the last start's readiness and refusal
// (ClearForRestart), and has the waiting supervisor start, returning the time from which a
// readiness or a refusal recorded is this start's: what Start and ReplaceIdentity end with. The
// caller holds mu.
func (s *Supervisor) startHeld() (since time.Time, err error) {
	if err := ClearDown(s.Dirs); err != nil {
		return time.Time{}, err
	}

	if err := ClearForRestart(s.Dirs); err != nil {
		s.report().Warn("could not clear the last start's record (%v); waiting for this start anyway", err)
	}

	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}

	since = time.Now()
	s.wakeUp()

	return since, nil
}

// holdingOn is the identity, realm and tree of the credential d holds (enrol.Manifest.Holding),
// or nothing where it holds none it can read.
func holdingOn(d paths.Dirs) [3]string {
	if m := storedManifest(d); m != nil {
		return m.Holding()
	}

	return [3]string{}
}

// release ends ReplaceIdentity's hold, starting again the run it ended, where it ended one, and
// the start it held off, where one met it.
func (s *Supervisor) release(restart bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if restart || s.heldOff {
		s.wakeUp()
	}

	s.held, s.heldOff = false, false
}

// wakeUp has the waiting supervisor start, as Start does. The caller holds mu.
func (s *Supervisor) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Down keeps the machine down: it records so (MarkDown), so that no start of this supervisor or of
// the next starts an anchor, and stops the anchor's run of the moment, returning once that run has
// ended -- the anchor and its daemon stopped -- or ctx has. The supervisor goes on serving.
func (s *Supervisor) Down(ctx context.Context) error {
	s.mu.Lock()

	if err := MarkDown(s.Dirs); err != nil {
		s.mu.Unlock()

		return err
	}

	stop, ended := s.stopRun, s.runEnded
	s.mu.Unlock()

	return waitRun(ctx, stop, ended)
}

// waitRun asks an active run (if any) to stop and waits until it ends or ctx is cancelled.
func waitRun(ctx context.Context, stop context.CancelFunc, ended <-chan struct{}) error {
	if stop == nil {
		return nil
	}

	stop()

	select {
	case <-ended:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// prepareRun has the pair, held to this build's digests, and the token anchorctl reaches it with,
// and returns how to wait for the sweep of older sets it starts.
func (s *Supervisor) prepareRun() (wait func(), err error) {
	extract := s.extract
	if extract == nil {
		extract = libexec.Intact
	}

	// Held to this build's digests, not only found whole: anchord runs from here as root,
	// or as an account root gives what it needs, and a binary changed on disk is extracted
	// again rather than run.
	tools, err := extract(s.Dirs)
	if err != nil {
		return nil, err
	}

	// This supervisor is the one running the service now, so no other set is in use by it.
	// Beside the start, which it need not delay, and finished before Run returns.
	var sweep sync.WaitGroup

	sweep.Go(func() { libexec.Sweep(tools) })

	s.tools = tools
	s.tail = newRing(tailLines)

	token, err := s.freshToken()
	if err != nil {
		sweep.Wait()

		return nil, err
	}

	s.ctl = &anchorctl.Ctl{
		Bin:    tools.Anchorctl,
		Socket: s.Dirs.Socket(),
		Token:  token,
		SetID:  tools.SetID,
	}

	return sweep.Wait, nil
}

// canonical reads conflux.json under the lock, as loadConfig decides, and rewrites it and
// state.json in conflux's form: a hand edit that is valid takes effect, and leaves behind
// nothing conflux does not know. What loadConfig refuses is returned, and never rewritten. A
// rewrite that fails is said, and costs the start nothing: the file read is the one it runs.
func (s *Supervisor) canonical() error {
	unlock, err := flock.Acquire(s.Dirs.LockFile())
	if err != nil {
		return err
	}
	defer unlock()

	cfg, raw, err := loadConfig(s.Dirs)
	if err != nil {
		return err
	}

	if err := config.Canonical(s.Dirs, cfg, raw); err != nil {
		s.report().Warn("could not write conflux.json and state.json in conflux's form: %v", err)
	}

	return nil
}

// loop is spawn, bring up, watch, back off, repeat.
func (s *Supervisor) loop(ctx context.Context) error {
	backoff := time.Second

	const maxBackoff = 30 * time.Second

	var permanentFailures int

	for {
		startedAt := time.Now()

		err := s.cycle(ctx)

		if ctx.Err() != nil {
			return nil
		}

		// A configuration anchor itself refuses will be refused again in five
		// seconds and in five hours. Give up after a few so the service manager
		// shows a failed unit rather than a hot loop nobody is watching.
		if Permanent(err) {
			var dataRefused *dataNodeRefusedError
			if errors.As(err, &dataRefused) {
				return err
			}

			permanentFailures++
			if permanentFailures >= 3 {
				return fmt.Errorf("anchord will not start with this configuration: %w", err)
			}
		} else {
			permanentFailures = 0
		}

		if err != nil {
			s.report().Warn("%v", err)
		}

		// A daemon that ran healthily for a while and then died is not in a crash
		// loop; start its backoff over.
		if time.Since(startedAt) > 5*time.Minute {
			backoff = time.Second
		}

		s.report().Step("restarting in %s", backoff)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}

		backoff = min(2*backoff, maxBackoff)
	}
}

// cycle is one daemon lifetime.
func (s *Supervisor) cycle(ctx context.Context) error {
	s.respawn = make(chan struct{}, 1)

	cfg, c, err := s.spawn(ctx)
	if err != nil {
		return err
	}

	defer s.shutdown(c)

	if err := s.waitReady(ctx, c); err != nil {
		return err
	}

	ready, anchorErr, err := s.up(ctx, cfg)
	if err != nil {
		return err
	}

	var dataErr error
	if anchorErr == nil && cfg.DataEnabled() {
		if err := s.startDataNode(ctx, cfg, s.priv); err != nil {
			if ctx.Err() != nil {
				return nil
			}

			if cfg.Mode == config.ModeDataNode && cfg.Observer == nil && Permanent(err) {
				return err
			}

			s.report().Warn("the data node did not come up, and will be retried: %v", err)
			dataErr = err
		}
	}

	switch {
	case !cfg.Anchor():
		s.signalReady("observer")
	case cfg.Mode == config.ModeDataNode && dataErr != nil:
		s.signalStarted()
	case ready != "":
		s.signalReady(ready)
	default:
		s.signalStarted()
	}

	// The timer, and the watcher that keeps an anchor in the daemon -- and on a link,
	// keeps the link carrying something -- and the observer observing. Both are finished
	// before the daemon is shut down, so neither writes state or talks to a daemon that the
	// next cycle has already replaced. A watcher that has given up on everything this
	// configuration runs ends both: there is nothing left to keep, or to renew a credential
	// for, until the service is started again. An observer outlives an anchor given up on,
	// and keeps both going. An anchor whose start failed beside the observer is the watcher's
	// from the start, its failure counted as a rebuild's.
	loops, stopLoops := context.WithCancel(ctx)

	var wg sync.WaitGroup

	defer func() {
		stopLoops()
		wg.Wait()
	}()

	// Beside an anchor and observing alone alike: both run under the credential, unless the app
	// renews it itself. Watch anchor events for any running anchor so cred-renewal-due either
	// wakes renewal immediately or flags renewalDue on the control channel for app-renewed creds.
	var renewWake chan struct{}
	if !cfg.AppRenewed() {
		if cfg.Anchor() {
			renewWake = make(chan struct{}, 1)
		}

		wg.Go(func() { s.renewLoop(loops, renewWake) })
	}

	if cfg.Anchor() {
		if cfg.AppRenewed() {
			if digest, expiry := currentChain(s.Dirs); digest != "" {
				s.mu.Lock()
				switch {
				case s.renewalDue && s.renewalDueChain != "" && s.renewalDueChain != digest:
					s.renewalDue, s.renewalDueChain, s.renewalDueExpiry = false, "", time.Time{}
				case s.renewalDue && s.renewalDueChain == "" && !s.renewalDueExpiry.IsZero() && !expiry.IsZero() && !s.renewalDueExpiry.Equal(expiry):
					s.renewalDue, s.renewalDueChain, s.renewalDueExpiry = false, "", time.Time{}
				}
				s.mu.Unlock()
			}
		}

		wg.Go(func() {
			s.watchEvents(loops, func(kind, detail string) {
				if kind != anchorctl.EventKindCredRenewalDue {
					return
				}

				if cfg.AppRenewed() {
					evExpiry, _ := anchorctl.ParseCredRenewalDueExpiry(detail)
					digest, curExpiry := currentChain(s.Dirs)
					s.MarkRenewalDueFor(digest, curExpiry, evExpiry)
					if s.onEvent != nil {
						s.onEvent(kind, detail)
					}

					return
				}

				select {
				case renewWake <- struct{}{}:
				default:
				}
			})
		})
	}

	var dataReady string
	if cfg.Mode == config.ModeDataNode && dataErr != nil {
		dataReady = ready
	}

	watchErr := make(chan error, 1)

	wg.Go(func() {
		gaveUp, err := s.watch(loops, cfg, checkInterval(cfg), anchorErr, dataErr, dataReady)
		if err != nil {
			watchErr <- err
		}

		if gaveUp {
			stopLoops()
		}
	})

	select {
	case <-ctx.Done():
		return nil
	case <-c.exited:
		return c.gone("unexpectedly", s.tail)
	case <-s.respawn:
		return errRespawn
	case err := <-watchErr:
		return err
	}
}

// up brings up in the daemon what the configuration runs -- the observer, then the anchor,
// both under the machine's credential -- and says what readiness to record: the anchor's ID,
// or nothing yet.
//
// An anchor that does not come up -- a start that fails, one refused for good, or on Windows a
// driver that cannot be had -- ends the cycle, unless the observer runs beside it: then the
// daemon is kept, and with it the observer and the inventory it holds, and the start's failure
// is handed back as anchorErr for the watcher, which brings the anchor up when it can, as it
// rebuilds one that is lost, and gives it up after rebuildRefusals refusals for good in a row,
// the start's counted among them. An anchor that cannot come up never takes the observer down.
// A credential that could not be had ends the cycle either way: the observer runs under it too.
func (s *Supervisor) up(ctx context.Context, cfg *config.Config) (id string, anchorErr, err error) {
	var (
		observe   func(config.Envelope) (string, error)
		observing bool
	)

	if cfg.Observer != nil {
		observe = func(env config.Envelope) (string, error) {
			id, err := s.startObserver(ctx, cfg, env)
			observing = err == nil

			return id, err
		}
	}

	driver := FetchDriver(ctx, s.Dirs, cfg)

	started, err := bringUp(ctx, s.Dirs, s.ctl, s.report(), s.priv.Dir, false, driver, observe)

	switch {
	case err == nil:
		if cfg.Anchor() {
			s.report().Step("anchor %s is up", started.ID)
		}

		return started.ID, nil, nil
	case ctx.Err() != nil:
		// A start the stop ended is no failure of it, and the cycle is ending: nothing is said,
		// and the decision is not asked again for a next cycle there will not be.
		return "", nil, err
	case s.redecided(ctx):
		// A start the decision no longer fits -- the first enrolment named a port only
		// root may bind -- is one the next cycle makes with what it needs. Not wrapped, so a
		// refusal for good does not count against the configuration.
		return "", nil, fmt.Errorf("%w: %v", errRespawn, err)
	case observing && cfg.Anchor():
		s.report().Warn("the anchor did not come up, and the observer goes on without it: %v", err)

		return "", err, nil
	default:
		return "", nil, err
	}
}

// startObserver starts the daemon's observer with what conflux.json asks of it, under env,
// and returns the AnchorID it observes as. anchord keeps no observer across a restart, so
// every daemon is asked afresh.
func (s *Supervisor) startObserver(ctx context.Context, cfg *config.Config, env config.Envelope) (string, error) {
	start, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()

	id, err := s.ctl.ObserveStart(start, env, *cfg.Observer)
	if err != nil {
		return "", fmt.Errorf("starting the observer: %w", err)
	}

	where := "kept in the daemon's inventory"
	if cfg.Exports() {
		where = "each sent to " + cfg.Export.Endpoint + " as it is made"
	}

	s.report().Step("observing; the records are %s", where)

	return id, nil
}

// anchordArgs is everything anchord is started with.
//
// A function rather than three lines inside spawn, so the argument vector can be
// asserted without starting a process. -config is what carries conflux.json's export
// block into the daemon on every start; see writeDaemonConfig. Nothing for the observer:
// anchord serves it unasked, and what gates it is the credential it starts under and the
// capture the host gives the account it runs as (privilege.go).
//
// No -token-file: the token arrives as ANCHORD_TOKEN (anchor's contract.Token), so the
// file the CLI reads it from stays root's whoever anchord runs as.
func anchordArgs(d paths.Dirs) []string {
	args := []string{
		"-socket", d.Socket(),
		"-config", d.DaemonConfigFile(),
	}

	if os.Getenv("CONFLUX_DEBUG") == "1" {
		args = append(args, "-v")
	}

	return args
}

// child is one anchord process, and whether it has gone.
//
// exited is closed rather than sent on, so every wait on the process -- for
// readiness, for the rest of the cycle, in shutdown -- sees the exit, however many
// of them look and in whatever order. A value sent once is taken by the first; the
// shutdown that came after it then waited forever for an exit already consumed, and
// a daemon that died was never restarted.
type child struct {
	cmd     *exec.Cmd
	exited  chan struct{}
	err     error  // Wait's answer, read only once exited is closed
	release func() // ends whatever anchord left behind it, once it has gone
}

// gone reports an exit nobody asked for, in anchord's own last words.
func (c *child) gone(when string, tail *ring) error {
	if c.err != nil {
		return fmt.Errorf("anchord exited %s: %w\n%s", when, c.err, tail)
	}

	return fmt.Errorf("anchord exited %s\n%s", when, tail)
}

// revokeBPF is RevokeBPF, replaced in tests to observe BPF revocation on spawn failure paths.
var revokeBPF = RevokeBPF

// spawn starts anchord, and returns the configuration it was started for.
//
// Its output goes to the supervisor's reporter and to the tail kept for failure
// messages, never straight to os.Stdout: a Windows service has no valid stdout handle
// to inherit, and the last few lines are what explains a startup failure an exit
// code alone cannot.
//
// Both streams go to one writer, which os/exec gives one descriptor and one copying
// goroutine rather than a pipe and a goroutine each -- and which keeps anchord's lines
// in the order it wrote them, so the tail reads as one account rather than two.
func (s *Supervisor) spawn(ctx context.Context) (*config.Config, *child, error) {
	// The daemon's own configuration, rendered from conflux.json on every spawn.
	//
	// Passed on every start rather than only when something is configured, so that
	// the file is what the daemon believes in both directions; see writeDaemonConfig.
	//
	// Validated before anchord reads any of it. A block anchord refuses is fatal to it at
	// startup, which would otherwise read as a daemon dying before it answered and be
	// retried for ever, where this is a file no retry changes.
	cfg, _, err := loadConfig(s.Dirs)
	if err != nil {
		return nil, nil, err
	}

	var p Privilege
	if s.decidePriv != nil {
		p = s.decidePriv(cfg)
	} else {
		p = s.privilegeFor(ctx, cfg, manifestPort(s))
	}
	defer s.releaseDrop()

	// The BPF devices the account was given for an earlier observer, or by dropTo above before a
	// prepare/write/exec failure, given back whenever anchord does not end up running with BPFOwn.
	// Nothing off macOS.
	revokedBPF := false
	started := false
	revokeBPFAccess := func() {
		if revokedBPF {
			return
		}

		revokedBPF = true
		if err := revokeBPF(); err != nil {
			s.report().Warn("could not give /dev/bpf* back to root alone: %v", err)
		}
	}
	defer func() {
		if !started || p.BPF != BPFOwn {
			revokeBPFAccess()
		}
	}()

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	// Whatever the account's directories need that the host will not let the supervisor
	// do, anchord runs as the supervisor instead, which loses nothing it had before.
	if err := s.prepare(&p); err != nil {
		if !p.Account {
			return nil, nil, err
		}

		s.report().Warn("could not prepare anchord's directories for %s: %v", p.As, err)

		p = asSupervisor("could not prepare its directories for its own account: " + firstLine(err))
		p.As = supervisorName()

		if err := s.prepare(&p); err != nil {
			return nil, nil, err
		}
	}

	if p.BPF != BPFOwn {
		revokeBPFAccess()
	}

	if err := writeDaemonConfig(s.Dirs, cfg, p); err != nil {
		return nil, nil, err
	}

	if !s.ephemeral && cfg.NeedsTUN() {
		prepareRouterRecord(p, s.report())
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	c, err := s.exec(p, anchordArgs(s.Dirs), cfg.Observer != nil)
	if err != nil {
		return nil, nil, err
	}

	started = true

	return cfg, c, nil
}

// exec starts anchord with args as p says, records it, and returns it running: the part of
// a spawn that does not depend on where its configuration came from.
func (s *Supervisor) exec(p Privilege, args []string, observing bool) (*child, error) {
	s.report().Step("starting anchord as %s", p)

	// Each anchord's last words are its own: the one before it has gone, its output drained.
	s.tail.reset()

	out := s.lines()

	cmd := exec.Command(s.tools.Anchord, args...) //nolint:gosec // our own extracted binary
	cmd.SysProcAttr = s.procAttrFor(p)
	cmd.Env = anchordEnv(p, s.ctl.Token)
	cmd.Dir = workDir
	cmd.Stdout, cmd.Stderr = out, out

	// What anchord started can hold its output open after it has gone; Wait gives up on
	// the pipe this long after the exit rather than waiting with it.
	cmd.WaitDelay = 5 * time.Second

	c := &child{cmd: cmd, exited: make(chan struct{})}

	// A parent-death signal is the forking thread's, not the process's: the thread that
	// starts anchord is held until anchord has gone, so the signal comes only when this
	// process ends.
	var hold <-chan struct{}
	if s.ephemeral {
		setParentDeath(cmd.SysProcAttr)

		hold = c.exited
	}

	err := startProcess(cmd, p, hold)
	s.releaseDrop()

	if err != nil {
		return nil, fmt.Errorf("start anchord as %s: %w", p.As, err)
	}

	release, err := bind(cmd.Process)
	if err != nil {
		s.report().Warn("anchord will not end with this process if it is killed: %v", err)
	}

	if err := recordDaemon(s.Dirs, cmd.Process.Pid, s.tools.Anchord); err != nil {
		s.report().Warn("could not record anchord's pid: %v", err)
	}

	if err := recordPrivilege(s.Dirs, p); err != nil {
		s.report().Warn("could not record what anchord runs as: %v", err)
	}

	s.priv, s.lastDir, s.observing = p, p.Dir, observing
	c.release = release

	// Wait returns once the output is drained, so the tail holds anchord's last words
	// by the time anybody reads it.
	go func() {
		c.err = cmd.Wait()
		out.Flush()
		close(c.exited)
	}()

	return c, nil
}

// lines is a writer for anchord's output, delivering it a line at a time to the tail
// and the reporter.
func (s *Supervisor) lines() *LineWriter {
	rep := s.Reporter

	return &LineWriter{Emit: func(line string) {
		s.tail.add(line)
		if rep != nil {
			rep.Step("anchord: %s", line)
		}
	}}
}

// LineWriter splits what is written to it into lines, and hands each to Emit without its line
// end. It takes no lock: anchord's is named for both its streams, which os/exec copies from one
// goroutine, so it is only ever written from one at a time. A writer that several goroutines
// share -- the Windows service's event log, which stands in for its output -- holds its own.
type LineWriter struct {
	Emit func(string)
	buf  []byte
}

// maxLine bounds a line that never ends, so a stream without newlines is still read
// out rather than held.
const maxLine = 64 << 10

func trimCR(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == '\r' {
		b = b[:len(b)-1]
	}

	return b
}

func (w *LineWriter) Write(p []byte) (int, error) {
	buffered := len(w.buf) > 0
	src := p
	if buffered {
		w.buf = append(w.buf, p...)
		src = w.buf
	}

	start := 0

	for {
		i := bytes.IndexByte(src[start:], '\n')
		if i < 0 {
			break
		}

		w.Emit(string(trimCR(src[start : start+i])))
		start += i + 1
	}

	if buffered {
		// What is left of an unfinished line goes back to the front, so the buffer is
		// reused rather than walked off the end of and reallocated.
		w.buf = w.buf[:copy(w.buf, w.buf[start:])]
	} else if start < len(p) {
		w.buf = append(w.buf, p[start:]...)
	}

	if len(w.buf) >= maxLine {
		w.Flush()
	}

	return len(p), nil
}

// Flush emits whatever is left of a line that ended without a newline.
func (w *LineWriter) Flush() {
	if len(w.buf) > 0 {
		w.Emit(string(trimCR(w.buf)))
	}

	w.buf = w.buf[:0]
}

// waitReady waits for the daemon to answer, and notices when it dies instead.
func (s *Supervisor) waitReady(ctx context.Context, c *child) error {
	deadline := time.Now().Add(readyTimeout)
	wait := 10 * time.Millisecond

	for {
		// The case a sleep can never catch: the child is already gone.
		select {
		case <-c.exited:
			return c.gone("before it was ready", s.tail)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if err := s.probe(ctx); err == nil {
			return nil
		} else if permanent := probeIsFatal(err); permanent != nil {
			return permanent
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("anchord did not answer on %s within %s\n%s",
				s.Dirs.Socket(), readyTimeout, s.tail.String())
		}

		select {
		case <-c.exited:
			return c.gone("before it was ready", s.tail)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}

		wait = min(2*wait, 250*time.Millisecond)
	}
}

// probe is a real readiness check and not a file test.
//
// A socket on disk proves nothing: a crashed daemon leaves one behind. Dialling
// proves something is listening. Only an authenticated status call proves that the
// socket is bound, that gRPC is serving, and that the token both sides hold agree.
func (s *Supervisor) probe(ctx context.Context) error {
	conn, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "unix", s.Dirs.Socket())
	if err != nil {
		return err
	}

	conn.Close()

	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	_, err = s.ctl.Status(ctx)

	return err
}

// probeIsFatal picks out the failures that retrying cannot fix.
func probeIsFatal(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return &permanentError{err: fmt.Errorf("cannot reach anchord's socket: %w\n  this usually means conflux is not running as root", err)}
	}

	var e *anchorctl.Error
	if errors.As(err, &e) && strings.Contains(strings.ToLower(e.Stderr), "token") {
		return &permanentError{err: fmt.Errorf("anchord refused conflux's bearer token: %w", e)}
	}

	return nil
}

// shutdown takes the daemon down with its anchor, and returns once it has gone.
//
// The anchor is closed first either way, so it says goodbye: an announced departure
// saves every peer from working it out by timeout. Where a signal can be delivered it
// is all that is sent, because anchord closes its anchor on SIGTERM, flushes its
// telemetry and exits -- the same close `anchorctl stop` asks for, without a process
// forked to ask it. Where none can (a Windows service has no console to deliver a
// control event to), the anchor is closed over the socket instead, and the daemon,
// holding nothing by then, is killed.
//
// Nothing is asked of a daemon that has already gone. There is no anchor left to close,
// and its pid has been reaped and may belong to something else by now.
func (s *Supervisor) shutdown(c *child) {
	s.clearReady()

	select {
	case <-c.exited:
	default:
		s.stop(c)
	}
	s.setDataRunning(false)

	// Whatever anchord started that outlived it: its job, on Windows, and on Unix what
	// still runs as its account.
	if c.release != nil {
		c.release()
	}

	if s.priv.Account {
		s.killLeftovers()
	}

	// Waited for, so the record no longer names a process of ours.
	forgetDaemon(s.Dirs)

	// A daemon that exits closes its socket and the file goes with it; one that was
	// killed leaves the file, and `conflux status` and pass-through read a socket file
	// as a daemon that is running.
	_ = os.Remove(s.Dirs.Socket())
}

// stop is shutdown for a daemon that is still running.
func (s *Supervisor) stop(c *child) {
	if terminate(c.cmd) {
		select {
		case <-c.exited:
			return
		case <-time.After(killTimeout):
			s.report().Warn("anchord did not exit in %s; killing it", killTimeout)
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)

		// The observer first: on Windows its capture is a kernel trace session, which
		// outlives a process that is killed and goes on copying every packet the host
		// carries until something stops it.
		if s.observing {
			if err := s.ctl.ObserveStop(ctx); err != nil {
				s.report().Warn("could not stop the observer cleanly: %v", err)
			}
		}

		if s.isDataRunning() {
			if err := s.ctl.DataStop(ctx); err != nil {
				s.report().Warn("could not stop the data node cleanly: %v", err)
			}
			s.setDataRunning(false)
		}

		if err := s.ctl.Stop(ctx); err != nil {
			s.report().Warn("could not close the anchor cleanly: %v", err)
		}

		cancel()
	}

	kill(c.cmd)
	<-c.exited
}

func (s *Supervisor) setDataRunning(v bool) {
	s.mu.Lock()
	s.dataRunning = v
	s.mu.Unlock()
}

func (s *Supervisor) isDataRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.dataRunning
}

// startDataNode prepares the DataNode storage directory and starts the managed DataNode.
// It never logs any S3 secret key.
func (s *Supervisor) startDataNode(ctx context.Context, cfg *config.Config, p Privilege) error {
	if !s.ephemeral && cfg.Data != nil && cfg.Data.S3CredentialsFile != "" {
		if err := config.CheckServiceS3CredentialsFile(s.Dirs.Root, cfg.Data.S3CredentialsFile, "data.s3CredentialsFile"); err != nil {
			return &permanentError{path: cfg.Data.S3CredentialsFile, err: err}
		}
	}

	dataDir, err := s.prepareDataDir(p, cfg)
	if err != nil {
		return err
	}

	startCtx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()

	if _, err := s.ctl.DataStart(startCtx, dataDir, cfg.Data); err != nil {
		return err
	}

	s.setDataRunning(true)
	s.report().Step("data node is up (%s)", dataDir)

	return nil
}

// renewLoop keeps the credential current for as long as the cycle runs: beside an anchor or
// observing alone, both run under it.
//
// It re-reads the state every round rather than trusting what it read before
// sleeping, so a renewal somebody ran by hand in between moves the next one along.
// After a renewal it waits minSleep, the floor of every wait, before it looks again,
// whether the renewal succeeded or failed: one that failed is retried then, and one that
// succeeded with a window already gone is not asked for again at once. A credential that
// does not renew ends the loop: the manifest cannot change while this process holds it,
// so asking again would only say the same thing every minute.
func (s *Supervisor) renewLoop(ctx context.Context, wake <-chan struct{}) {
	var (
		forced  bool
		lastTry time.Time
	)

	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		if ctx.Err() != nil {
			return
		}

		wait := minSleep

		switch st, err := config.LoadState(s.Dirs); {
		case err != nil:
			lastTry = time.Now()
			s.report().Warn("%v", err)
		case forced || dueAt(st.IssuedAt, st.NotAfter, time.Now()):
			err := RenewNow(ctx, s.Dirs, s.ctl, s.report())
			lastTry = time.Now()

			if errors.Is(err, ErrRenewedByApp) {
				// Nothing to keep current: the app pushes each renewal.
				return
			} else if ctx.Err() != nil {
				return
			} else if errors.Is(err, enrol.ErrDoesNotRenew) {
				s.report().Warn("%v", err)

				return
			} else if err != nil {
				s.report().Warn("renewal failed: %v", err)
			} else {
				forced = false

				// Drop any cred-renewal-due buffered while this renewal was in flight
				// so it does not immediately re-renew the brand-new credential.
				select {
				case <-wake:
				default:
				}
			}
		default:
			wait = sleepUntilRenewal(st.IssuedAt, st.NotAfter, time.Now())
		}

		// Go 1.23+ guarantees Timer.Reset drains any stale tick on channel-based timers.
		timer.Reset(wait)

		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-wake:
			forced = true

			if !lastTry.IsZero() {
				if rem := minSleep - time.Since(lastTry); rem > 0 {
					timer.Reset(rem)

					select {
					case <-ctx.Done():
						return
					case <-timer.C:
					}
				}
			}
		}
	}
}

// watchEvents streams `anchorctl events` while ctx is active, reconnecting with exponential
// backoff (1s..30s) if the stream ends unexpectedly.
func (s *Supervisor) watchEvents(ctx context.Context, onEvent func(kind, detail string)) {
	backoff := rebuildBackoffMin

	for ctx.Err() == nil {
		started := time.Now()
		_ = s.ctl.WatchEvents(ctx, onEvent)

		if ctx.Err() != nil {
			return
		}

		if time.Since(started) >= rebuildBackoffMax {
			backoff = rebuildBackoffMin
		}

		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()

			return
		case <-t.C:
		}

		backoff = min(2*backoff, rebuildBackoffMax)
	}
}

// freshToken writes a new bearer token for this daemon's lifetime.
//
// Fresh on every start rather than persisted: it authenticates a socket that is
// recreated anyway, rotating it costs nothing, and it means a token left behind by
// a crashed run can never authenticate against a new daemon.
func (s *Supervisor) freshToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	token := hex.EncodeToString(b)

	// No trailing newline: the file is read by conflux as well as by anchord.
	if err := config.WriteFileAtomic(s.Dirs.TokenFile(), []byte(token), 0o600); err != nil {
		return "", fmt.Errorf("write the control token: %w", err)
	}

	return token, nil
}

// Permanent reports whether err is a refusal no restart changes -- a configuration
// conflux or anchor will not start on -- as distinct from a failure the next start may
// not meet. `conflux serve` exits on it with the status the service manager does not
// restart.
//
// A file conflux itself refuses, an argument vector anchorctl refuses as a usage error,
// and what anchor refuses that conflux cannot check beforehand: a credential under a
// root other than the one these binaries are pinned to; a TUN the host will not give --
// no capability or no device, or the name held by another interface, which an
// --interface naming one already there meets on every start; a TUN on a host without
// IPv6 given no IPv4 (NeedsIPv4); a host that will not be set up to forward for the
// realm; and a list a Subnets order wrote that anchor cannot read.
// None frees itself inside thirty seconds of backoff, and failing in three puts the reason
// in front of somebody rather than burying it in the journal under a unit timeout.
//
// A served subnet the host is not attached to is deliberately absent. At boot that is
// usually an interface that has not come up yet, which a retry does fix.
func Permanent(err error) bool {
	if err == nil {
		return false
	}

	var refused *permanentError
	if errors.Is(err, ErrNotConfigured) || errors.As(err, &refused) {
		return true
	}

	var e *anchorctl.Error
	if !errors.As(err, &e) {
		return false
	}

	if exit := (*exec.ExitError)(nil); errors.As(e.Err, &exit) && exit.ExitCode() == 2 {
		return true
	}

	s := strings.ToLower(e.Stderr)

	for _, phrase := range []string{
		"is not the pinned genesis",
		"will not give this process a tun device",
		noIPv6,
		"could not be set up to forward for the realm",
		// A manifest whose taints are not the ones its chain grants: conflux starts on
		// the issuer's names and checks them first, so this is the issuer's mistake, and
		// a credential's taints never change.
		"does not grant this anchor's taints",
		// A credential missing CapProtect (ErrProtectCapability) or CapDataNode
		// (ErrDataNodeCapability): retrying the same credential will not grant it.
		"does not grant protect",
		"does not grant datanode",
		// A host that will not let the daemon capture, or a platform with no capture:
		// anchorctl's hint for REASON_CAPTURE_UNAVAILABLE, which no retry changes. The
		// privilege is the supervisor's to give at a spawn, and it gave what it could.
		"packet capture requires cap_net_raw",
		// A list a member's Subnets order wrote in the anchor directory that anchor cannot
		// read: it will not start until the file goes, which `conflux up --subnet` or
		// `--no-subnet` does (dropSubnetsOrder).
		"the subnet list a subnets order wrote",
		// A read-only filesystem (such as ProtectHome=read-only) will not become writable on retry.
		"read-only file system",
	} {
		if strings.Contains(s, phrase) {
			return true
		}
	}

	if (strings.Contains(s, "s3_credentials_file") || strings.Contains(s, "atomicfile:") || strings.Contains(s, "datanode:")) &&
		(strings.Contains(s, "permission denied") || strings.Contains(s, "access is denied")) {
		return true
	}

	// The kernel's answer to a TUN name another interface holds. Only a TUN's: a serial
	// line held by another process is as often a prober that lets go.
	return strings.Contains(s, "tundev: creating") && strings.Contains(s, "device or resource busy")
}

// noIPv6 is anchor's refusal of a TUN on a host whose kernel has no IPv6, given no IPv4
// (ErrTUNNeedsIPv4), as its message and anchorctl's hint for it both say it: the host's
// interface can hold only an IPv4, and the configuration names none.
const noIPv6 = "has no ipv6, so its interface can hold only an ipv4"

// NeedsIPv4 reports whether why, a refusal in the supervisor's words or anchorctl's, is
// anchor's for a TUN on a host without IPv6 given no IPv4, which an IPv4 for the machine
// answers.
func NeedsIPv4(why string) bool { return strings.Contains(strings.ToLower(why), noIPv6) }

// ring keeps the last n lines of the daemon's output, in n slots allocated once and reused
// for every anchord: every line anchord writes passes through here, and almost none is
// ever read.
type ring struct {
	mu    sync.Mutex
	lines []string
	next  int  // the slot the next line goes in, which holds the oldest once full
	full  bool // whether every slot has been written
}

func newRing(n int) *ring { return &ring{lines: make([]string, n)} }

// reset empties the ring for the next anchord, in the slots it has.
func (r *ring) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()

	clear(r.lines)
	r.next, r.full = 0, false
}

func (r *ring) add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.lines[r.next] = line

	if r.next++; r.next == len(r.lines) {
		r.next, r.full = 0, true
	}
}

func (r *ring) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	held := r.lines[:r.next]
	if r.full {
		held = append(r.lines[r.next:len(r.lines):len(r.lines)], r.lines[:r.next]...)
	}

	if len(held) == 0 {
		return "  (anchord said nothing)"
	}

	var b strings.Builder
	for i, l := range held {
		if i > 0 {
			b.WriteByte('\n')
		}

		b.WriteString("  anchord: ")
		b.WriteString(l)
	}

	return b.String()
}

// MarkRenewalDue records that anchor emitted cred-renewal-due for an app-renewed credential
// holding chainDigest, with no parsed expiry timestamp.
func (s *Supervisor) MarkRenewalDue(chainDigest string) {
	s.mu.Lock()
	s.renewalDue = true
	s.renewalDueChain = chainDigest
	s.renewalDueExpiry = time.Time{}
	s.mu.Unlock()
}

// MarkRenewalDueFor records a cred-renewal-due event carrying evExpiry (or zero when absent)
// against the active stored chain's digest and expiry. Delayed events expiring before the active
// chain are ignored; early events expiring after the active chain are stored pending (without
// binding to the old digest) so ClearRenewalDue on the replaced chain cannot erase them. When
// evExpiry is zero, an existing pending expiry is preserved unless curExpiry is strictly after
// it, in which case the untimestamped event supersedes it and binds to chainDigest.
func (s *Supervisor) MarkRenewalDueFor(chainDigest string, curExpiry, evExpiry time.Time) {
	if !curExpiry.IsZero() {
		curExpiry = curExpiry.UTC().Truncate(time.Second)
	}

	if evExpiry.IsZero() {
		s.mu.Lock()
		if s.renewalDue && s.renewalDueChain == "" && !s.renewalDueExpiry.IsZero() &&
			(curExpiry.IsZero() || !curExpiry.After(s.renewalDueExpiry)) {
			s.mu.Unlock()

			return
		}
		s.renewalDue = true
		s.renewalDueChain = chainDigest
		s.renewalDueExpiry = time.Time{}
		s.mu.Unlock()

		return
	}

	evExpiry = evExpiry.UTC().Truncate(time.Second)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.renewalDue && !s.renewalDueExpiry.IsZero() && evExpiry.Before(s.renewalDueExpiry) {
		return
	}

	switch {
	case !curExpiry.IsZero() && evExpiry.Before(curExpiry):
		return
	case !curExpiry.IsZero() && evExpiry.After(curExpiry):
		s.renewalDue = true
		s.renewalDueChain = ""
		s.renewalDueExpiry = evExpiry
	case curExpiry.IsZero() && chainDigest == "":
		s.renewalDue = true
		s.renewalDueChain = ""
		s.renewalDueExpiry = evExpiry
	default:
		s.renewalDue = true
		s.renewalDueChain = chainDigest
		s.renewalDueExpiry = evExpiry
	}
}

// RenewalDue reports whether cred-renewal-due was emitted for chainDigest (or for an unknown
// chain when either digest is empty and no pending expiry is recorded).
func (s *Supervisor) RenewalDue(chainDigest string) bool {
	s.mu.Lock()
	due, chain, exp := s.renewalDue, s.renewalDueChain, s.renewalDueExpiry
	s.mu.Unlock()

	if !due {
		return false
	}

	if chain != "" {
		return chainDigest == "" || chain == chainDigest
	}

	if exp.IsZero() {
		return true
	}

	// Pending for an incoming chain whose expiry is exp: read currentChain without holding s.mu.
	curDigest, curExpiry := currentChain(s.Dirs)
	if curExpiry.IsZero() {
		return false
	}

	if curExpiry.After(exp) {
		s.mu.Lock()
		if s.renewalDue && s.renewalDueChain == "" && s.renewalDueExpiry.Equal(exp) {
			s.renewalDue = false
			s.renewalDueChain = ""
			s.renewalDueExpiry = time.Time{}
		}
		s.mu.Unlock()

		return false
	}

	if !curExpiry.Equal(exp) {
		return false
	}

	if chainDigest != "" && curDigest != "" && curDigest != chainDigest {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.renewalDue || !s.renewalDueExpiry.Equal(exp) {
		return false
	}

	if s.renewalDueChain != "" {
		return chainDigest == "" || s.renewalDueChain == chainDigest
	}

	if curDigest != "" {
		s.renewalDueChain = curDigest
	}

	return true
}

// ClearRenewalDue clears any pending app-renewed cred-renewal-due flag when expectedChain
// is empty, matches the recorded chain digest, or the flag is untagged (no chain or expiry).
// A pending flag bound to an incoming expiry survives ClearRenewalDue for the replaced chain.
func (s *Supervisor) ClearRenewalDue(expectedChain string) {
	s.mu.Lock()
	if expectedChain == "" || s.renewalDueChain == expectedChain || (s.renewalDueChain == "" && s.renewalDueExpiry.IsZero()) {
		s.renewalDue = false
		s.renewalDueChain = ""
		s.renewalDueExpiry = time.Time{}
	}
	s.mu.Unlock()
}

// currentChain returns the SHA-256 digest and expiry (UTC, truncated to whole seconds to match
// anchor's RFC3339 cred-renewal-due detail) of the chain anchor last took (state.json), falling
// back to the stored manifest when state.json has no ChainTaken.
func currentChain(d paths.Dirs) (digest string, expiry time.Time) {
	if st, err := config.LoadState(d); err == nil && st.ChainTaken != "" {
		expiry = st.NotAfter
		if expiry.IsZero() {
			if m := storedManifest(d); m != nil && m.ChainDigest() == st.ChainTaken {
				expiry = m.NotAfter()
			}
		}

		if !expiry.IsZero() {
			expiry = expiry.UTC().Truncate(time.Second)
		}

		return st.ChainTaken, expiry
	}

	if m := storedManifest(d); m != nil {
		if !m.NotAfter().IsZero() {
			expiry = m.NotAfter().UTC().Truncate(time.Second)
		}

		return m.ChainDigest(), expiry
	}

	return "", time.Time{}
}
