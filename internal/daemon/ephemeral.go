package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/wintun"
)

// An ephemeral run is one anchor, in the foreground, from a credential held only in memory.
//
//	conflux up --ephemeral                    the terminal, or whatever started it
//	  └── anchord -socket …                   no -config; ends with conflux (Linux: a
//	                                          parent-death signal; Windows: its job)
//
// It is the Supervisor's opposite at every point the Supervisor exists for. Nothing is read
// from the machine's configuration and nothing is written to it: the enrolment response, or
// the manifest handed in, goes from this process's memory to anchorctl's stdin and from
// there inline to anchord, and is never a file. anchord gets no -dir, so the anchor keeps
// nothing either. When anchord ends, however it ends, the run ends: it is not restarted,
// the anchor is not rebuilt, and the root the run kept its socket and binaries in is
// removed. The one thing it shares with the Supervisor is the plumbing of a process: the
// spawn, the wait for readiness, the shutdown, the account anchord is handed to -- its own,
// conflux-ephemeral, which the installed supervisor never touches.

// Ephemeral runs one anchor until the context is cancelled or anchord ends.
type Ephemeral struct {
	// Dirs is the run's root (paths.Ephemeral), made and removed by Run.
	Dirs paths.Dirs

	// Config is what to run, built for this run and never saved.
	Config *config.Config

	// Manifest is a credential handed in, or nil to enrol in memory with Config's taints.
	Manifest config.Envelope

	Reporter Reporter

	// Drop hands anchord to the ephemeral account where conflux runs as root and the mode
	// and the host allow it, as the Supervisor hands it to the installation's.
	Drop bool

	// Up is told once the anchor is up.
	Up func(EphemeralUp)

	// tools and watchEvery are the tests': stand-ins for the extracted pair, and a watcher
	// that looks sooner than every 30 seconds.
	tools      *libexec.Tools
	watchEvery time.Duration
}

// pair is the anchor pair the run starts: in memory where the platform runs a program from
// there, so that no binary of it is ever on disk, and otherwise extracted into the run's root.
func (e *Ephemeral) pair() (*libexec.Tools, error) {
	t, err := libexec.InMemory()
	if err == nil {
		return t, nil
	}

	if runtime.GOOS == "linux" {
		e.report().Warn("the anchor binaries cannot run from memory here, so they are extracted into %s "+
			"for this run: %v", e.Dirs.Root, err)
	}

	return libexec.Ensure(e.Dirs)
}

// EphemeralUp is what an ephemeral run started, and what its anchor said of itself once it
// had: the status, where the daemon answered for it.
type EphemeralUp struct {
	Started   anchorctl.Started
	Status    anchorctl.Status
	Manifest  *enrol.Manifest
	Privilege Privilege

	// PairInMemory is a pair run from memory, with no file of it on disk.
	PairInMemory bool
}

// Run starts anchord, brings the anchor up, keeps its credential current in memory, and
// returns when the context is cancelled (ctx.Err() during startup, nil once running) or
// anchord or its anchor ends (why). Either way it stops anchord, removes the Wintun driver
// on Windows where no adapter still uses it, and removes the run's root before returning.
func (e *Ephemeral) Run(ctx context.Context) error {
	// Before anything is started: observing alone is the service's, and a run with no anchor
	// would start an observer and an export only to refuse after them.
	if !e.Config.Anchor() {
		return &permanentError{err: errors.New("an ephemeral run is an anchor: up, proxy, seed or datanode")}
	}

	if e.Config.Data != nil && e.Config.Data.Dir != "" {
		return &permanentError{err: errors.New("--data-dir cannot be used with --ephemeral")}
	}

	// First, before anything holding the credential can crash: a core dump would put the
	// identity seed on disk, which is the one thing this mode promises never happens.
	noCoreDumps()

	d := e.Dirs

	if err := d.EnsureAll(); err != nil {
		return err
	}

	unlock, ok, err := flock.TryAcquire(d.ServeLockFile())
	if err != nil {
		return err
	}

	if !ok {
		return &permanentError{err: fmt.Errorf("an ephemeral anchor is already running from %s; stop it first", d.Root)}
	}

	// A killed run's readiness marker is withdrawn before anything else: a reader that finds
	// the lock held takes the marker beside it for this run's. IsLiveReady refuses one whose
	// writer has gone anyway; this is for a writer's pid that something since was given.
	if err := ClearReady(d); err != nil {
		unlock()

		return err
	}

	// The root goes last, after anchord has gone, and under the lock, so a second run is
	// refused until there is nothing left of this one; on Windows the driver anchord's
	// interface installed goes with it (RemoveEphemeralRoot).
	defer func() {
		if err := RemoveEphemeralRoot(d, unlock); err != nil {
			e.report().Warn("%v", err)
		}
	}()

	if err := d.CheckSocketLen(); err != nil {
		return &permanentError{err: err}
	}

	s := &Supervisor{Dirs: d, Reporter: e.Reporter, Drop: e.Drop, ephemeral: true}

	// What a run killed before it could clean up left behind: its anchord, where nothing
	// ended it with that run (macOS and the BSDs), and the rest of its root.
	switch pid, err := ReapOrphan(d); {
	case err != nil:
		e.report().Warn("%v", err)
	case pid != 0:
		e.report().Warn("stopped anchord (pid %d), left running by an ephemeral run that ended without stopping it", pid)
	}

	s.killLeftovers()

	// And the directories made again, emptied of whatever it was.
	if err := clearKilled(d, e); err != nil {
		return err
	}

	if err := os.MkdirAll(d.RunDir(), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", d.RunDir(), err)
	}

	// A credential handed in is checked before anything starts, and its port read: the port
	// decides what anchord is given.
	env, m := e.Manifest, (*enrol.Manifest)(nil)
	if env != nil {
		if m, err = handedCredential(env, e.Config); err != nil {
			return err
		}
	}

	tools := e.tools
	if tools == nil {
		if tools, err = e.pair(); err != nil {
			return err
		}
	}

	s.tools = tools
	s.tail = newRing(tailLines)

	token, err := s.freshToken()
	if err != nil {
		return err
	}

	s.ctl = &anchorctl.Ctl{Bin: tools.Anchorctl, Socket: d.Socket(), Token: token, SetID: tools.SetID}

	p := s.privilegeFor(ctx, e.Config, m.ListenPort())
	defer s.releaseDrop()

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := s.freshDaemonRun(p); err != nil {
		return fmt.Errorf("prepare %s: %w", d.DaemonRun(), err)
	}

	c, err := s.exec(p, ephemeralArgs(d), e.Config.Observer != nil)
	if err != nil {
		return err
	}

	defer s.shutdown(c)

	if err := s.waitReady(ctx, c); err != nil {
		return err
	}

	// The credential first: the observer runs under it as well as the anchor.
	if env == nil {
		if env, m, err = enrolInMemory(ctx, e.Config, e.report()); err != nil {
			return err
		}
	}

	// Strip any issuer "export" block before piping the manifest to anchorctl so
	// ephemeral runs never apply an issuer's export block behind --export.
	startEnv, err := m.WithoutExport(env)
	if err != nil {
		return err
	}

	if e.Config.Observer != nil {
		if _, err := s.startObserver(ctx, e.Config, startEnv); err != nil {
			return err
		}
	}

	if x := e.Config.Export; x != nil && x.Enabled {
		if err := s.ctl.Export(ctx, x.Endpoint, x.Insecure, x.Signals()); err != nil {
			return fmt.Errorf("pointing the export at %s: %w", x.Endpoint, err)
		}
	}

	// Windows needs the driver beside anchord before an interface can exist.
	if err := FetchDriver(ctx, d, e.Config); err != nil {
		return err
	}

	started, err := s.ctl.Start(ctx, startEnv, anchorctl.ModeFromConfig(e.Config, ""))
	if err != nil {
		return err
	}

	if e.Config.DataEnabled() {
		if err := s.startDataNode(ctx, e.Config, p); err != nil {
			return err
		}
	}

	// Only now may another conflux reach the run, by status or pass-through: before it, the
	// root may still hold what a killed run left, and be being cleared of it. The marker goes
	// with the root.
	if err := MarkReady(d, started.ID); err != nil {
		return err
	}

	if e.Up != nil {
		up := EphemeralUp{Started: started, Manifest: m, Privilege: p, PairInMemory: tools.Dir == ""}
		if st := s.status(ctx); st != nil {
			up.Status = *st
		}

		e.Up(up)
	}

	every := e.watchEvery
	if every == 0 {
		every = checkInterval(e.Config)
	}

	return s.keepEphemeral(ctx, c, e.Config, m, started.ID, every)
}

func (e *Ephemeral) report() Reporter {
	if e.Reporter == nil {
		return nopReporter{}
	}

	return e.Reporter
}

// ephemeralArgs is what an ephemeral anchord is started with: the socket, and no -config,
// since nothing of the run is written; the export, where there is one, goes over the socket.
func ephemeralArgs(d paths.Dirs) []string {
	args := []string{"-socket", d.Socket()}

	if os.Getenv("CONFLUX_DEBUG") == "1" {
		args = append(args, "-v")
	}

	return args
}

// handedCredential is a credential an ephemeral run was handed, checked as a start checks
// one: readable, granting the taints the run asks for, and current, since nothing here could
// renew an expired one before it starts -- a renewal names the anchor by the AnchorID it
// reports once it has.
func handedCredential(env config.Envelope, cfg *config.Config) (*enrol.Manifest, error) {
	m, err := enrol.Decode(env)
	if err != nil {
		return nil, &permanentError{err: err}
	}

	if err := m.CheckTaints(cfg.Taints); err != nil {
		return nil, &permanentError{err: err}
	}

	if !m.NotAfter().IsZero() && !m.NotAfter().After(time.Now()) {
		return nil, &permanentError{err: fmt.Errorf(
			"the credential expired %s ago, and anchor will not start on an expired one; get a fresh one from its issuer",
			time.Since(m.NotAfter()).Round(time.Minute))}
	}

	return m, nil
}

// enrolInMemory draws a credential in cfg's taints and keeps it here: the response is the
// only copy, as it always is, and an ephemeral run means it to be lost with the run.
func enrolInMemory(ctx context.Context, cfg *config.Config, r Reporter) (config.Envelope, *enrol.Manifest, error) {
	if len(cfg.Taints) == 0 {
		return nil, nil, &permanentError{err: enrol.ErrNoTaints}
	}

	client := &enrol.Client{BaseURL: cfg.APIBase()}

	r.Step("enrolling, into memory alone")

	env, err := client.Enrol(ctx, cfg.Taints)
	if err != nil {
		return nil, nil, err
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return nil, nil, &permanentError{err: err}
	}

	if err := m.CheckTaints(cfg.Taints); err != nil {
		return nil, nil, &permanentError{err: err}
	}

	if skew, measured := client.Skew(); measured {
		if err := enrol.CheckSkew(skew, MaxSkew); err != nil {
			return nil, nil, err
		}
	}

	return env, m, nil
}

// keepEphemeral keeps the credential current until the context is cancelled, anchord ends,
// or its anchor does: renewing at two thirds of the window by the same body every renewal
// goes through, with the renewed manifest kept here and the chain handed to anchorctl on
// its stdin, and a failed renewal tried again every minute until the credential has run out.
// A credential that names nowhere to renew it runs to its expiry, and the run with it.
func (s *Supervisor) keepEphemeral(
	ctx context.Context, c *child, cfg *config.Config, m *enrol.Manifest, id string, every time.Duration,
) error {
	client := &enrol.Client{BaseURL: cfg.APIBase()}
	device := devicePath(cfg.Uplink)

	var zeroSince time.Time

	// One ticker for the watcher and one timer for the credential, each running on its own,
	// so neither restarts the other: a renewal is not put off by every look at the anchor. The
	// timer looks at once, as the supervisor's does, so a credential handed in due is renewed
	// now, and after that sleeps as untilRenewal says.
	watch := time.NewTicker(every)
	defer watch.Stop()

	renewal := time.NewTimer(0)
	defer renewal.Stop()

	evCtx, stopEvents := context.WithCancel(ctx)
	var evWG sync.WaitGroup
	defer func() {
		stopEvents()
		evWG.Wait()
	}()

	var renewWake chan struct{}
	if m.Renews() {
		renewWake = make(chan struct{}, 1)
		evWG.Go(func() {
			s.watchEvents(evCtx, func(kind, _ string) {
				if kind == anchorctl.EventKindCredRenewalDue {
					select {
					case renewWake <- struct{}{}:
					default:
					}
				}
			})
		})
	}

	var (
		forced  bool
		lastTry time.Time
	)

	// Go 1.23+ guarantees Timer.Reset drains any stale tick on channel-based timers.
	resetRenewal := func(d time.Duration) {
		renewal.Reset(d)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-c.exited:
			return c.gone("unexpectedly", s.tail)
		case <-watch.C:
			if why, _, _, _ := s.lost(ctx, cfg.Uplink, device, &zeroSince); why != "" {
				return fmt.Errorf("%s, and an ephemeral run does not bring one back", why)
			}
		case <-renewWake:
			if !m.Renews() {
				continue
			}

			forced = true

			if !lastTry.IsZero() {
				if rem := minSleep - time.Since(lastTry); rem > 0 {
					resetRenewal(rem)

					continue
				}
			}

			resetRenewal(0)
		case <-renewal.C:
			now := time.Now()

			switch {
			case !m.Renews() && !m.NotAfter().IsZero() && !now.Before(m.NotAfter()):
				return &permanentError{err: fmt.Errorf("the credential ran out at %s, and it names nowhere to renew it",
					m.NotAfter().UTC().Format(time.RFC3339))}
			case !m.Renews() || (!forced && !dueAt(m.IssuedAt(), m.NotAfter(), now)):
				// Woken early by the clamp, to look at the clock again rather than trust a
				// timer set hours ago.
				resetRenewal(untilRenewal(m))

				continue
			}

			next, chain, err := renewChain(ctx, client, m, id)
			if err == nil {
				err = installRenewal(ctx, s.ctl, cfg, chain)
			}

			lastTry = time.Now()

			if err != nil {
				if ctx.Err() != nil {
					return nil
				}

				if !m.NotAfter().IsZero() && !time.Now().Before(m.NotAfter()) {
					return fmt.Errorf("the credential ran out before it could be renewed: %w", err)
				}

				s.report().Warn("renewal failed; trying again in %s: %v", minSleep, err)
				resetRenewal(minSleep)

				continue
			}

			forced = false
			m = next

			// Drop any cred-renewal-due buffered while this renewal was in flight
			// so it does not immediately re-renew the brand-new credential.
			select {
			case <-renewWake:
			default:
			}

			s.report().Step("renewed, in memory; valid until %s", m.NotAfter().UTC().Format(time.RFC3339))
			resetRenewal(untilRenewal(m))
		}
	}
}

// untilRenewal is how long until m is next due, clamped as the supervisor's wait is
// (sleepUntilRenewal): never longer than maxSleep, so a clock that jumps is read again within
// hours, and never shorter than minSleep, so a renewal answered with a window already gone is
// not asked for again at once. One that does not renew is due at its expiry, which ends the
// run, and is not held off past it.
func untilRenewal(m *enrol.Manifest) time.Duration {
	if !m.Renews() {
		if m.NotAfter().IsZero() {
			return maxSleep
		}

		return min(max(time.Until(m.NotAfter()), 0), maxSleep)
	}

	return sleepUntilRenewal(m.IssuedAt(), m.NotAfter(), time.Now())
}

// RemoveEphemeralRoot removes the root of an ephemeral run whose lock unlock holds, and lets the
// lock go: the run's own end, and reset's or uninstall's for a run that was killed.
//
// First, on Windows, the Wintun driver a TUN run's interface installed, through the library
// that run placed in its root, while it is still there: Wintun keeps the driver while any
// adapter is in use, so an installed conflux's interface, or another program's, keeps it, which
// is no failure; any other answer comes back with the rest. Then everything but the lock,
// while it is held, so a run starting meanwhile is refused rather than emptied out from under
// itself. Then the lock file and the root: on Unix while the lock is still held, as the file
// goes on being under no name, so a run starting after makes a lock of its own; on Windows,
// where a file held open cannot be removed, once it is let go, and a run that took it in
// between keeps both, since removing either then fails. Where something will not go, the lock
// is kept, so the next run, reset or uninstall finds a root to clear, and the error names it.
func RemoveEphemeralRoot(d paths.Dirs, unlock func()) error {
	driver := deleteDriver(d)
	lock := d.ServeLockFile()

	if err := removeExcept(d.Root, named(filepath.Base(lock))); err != nil {
		unlock()

		return errors.Join(driver, err)
	}

	if runtime.GOOS == "windows" {
		unlock()
		ephemeralUnlocked()

		// Failing, as it should, where a run that started meanwhile holds them.
		_ = os.Remove(lock)
		_ = os.Remove(d.Root)

		return driver
	}

	err := os.Remove(lock)

	// Failing, as it should, where a run that started once the lock had no name holds it.
	_ = os.Remove(d.Root)

	unlock()
	ephemeralUnlocked()

	return errors.Join(driver, err)
}

// ephemeralUnlocked is a test's seam, where RemoveEphemeralRoot has let the lock go.
var ephemeralUnlocked = func() {}

// clearKilled empties a root of what a killed run left, all but the lock this run holds. A
// killed TUN run's driver goes first, through the library its root still holds, which nothing
// could remove it with once the root is cleared; Windows keeps it while any adapter is in use,
// which is no failure, and a failure is said and does not stop the run. A root holding no
// library removes no driver, as RemoveEphemeralRoot's does not: wintun.DeleteDriver finds
// none to remove it through.
func clearKilled(d paths.Dirs, e *Ephemeral) error {
	if err := deleteDriver(d); err != nil {
		e.report().Warn("%v", err)
	}

	return removeExcept(d.Root, named(filepath.Base(d.ServeLockFile())))
}

// deleteDriver is wintun.DeleteDriver, which tests replace: only Windows has a driver to remove.
var deleteDriver = wintun.DeleteDriver
