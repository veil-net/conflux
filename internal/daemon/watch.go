package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
)

// The watcher, and why it has to exist.
//
// The supervisor watches the anchord *process*, and two things strand an anchor without
// that process exiting. anchord can lose the anchor it holds -- an anchor that closes on
// its own empties the slot -- and carry on serving a socket with nothing behind it.
// (A realm's block is not one of them: a blocked anchor keeps running, outside the
// realm, and rebuilding it would change nothing.) And an anchor on an uplink reaches
// the realm over a link rather than a socket, and anchor does not reopen a link that
// ends: an unplugged adapter, a cable pulled, a far end power-cycled, and the anchor
// stays up holding a medium that carries nothing. Restarting it is the documented
// answer.
//
// Nothing else here would notice either. So on a desk somebody eventually types
// `conflux up`, and on the unattended deployments this exists for, nobody does.
const (
	// linkCheckInterval is how often an uplink's gauge is read instead. The metrics call
	// answers the status call's question as well -- a daemon with no anchor has no
	// metrics -- so a link costs no second poll.
	linkCheckInterval = 10 * time.Second

	// linkGrace is how long the connection count must stay at zero before the link
	// is called dead.
	//
	// Above anchor's own uplink dial timeout (45s) -- it starts a dial at most every five
	// seconds and up to one of jitter while it holds no connection, timed from the start
	// of the one before, so one that never answers is followed at once by the next -- so
	// a link still dialling is never mistaken for one that has ended, and above the ~25s a realm
	// handshake needs on a 9600-baud line -- the slowest speed conflux accepts. The cost
	// of being wrong is one restart; the cost of being hasty is a restart that
	// interrupts a handshake that was about to succeed.
	linkGrace = 90 * time.Second

	// rebuildRefusals is how many rebuilds in a row may be refused for good before the
	// watcher stops: the supervisor's own allowance for a start, for the same reason.
	rebuildRefusals = 3
)

var (
	// anchorCheckInterval is how often a daemon on the host's network is asked whether
	// it still holds an anchor: one status call, a fork and a socket round trip.
	anchorCheckInterval = 30 * time.Second

	// rebuildBackoffMin and rebuildBackoffMax bound how fast a failed rebuild is
	// retried. A link whose far end is simply switched off would otherwise restart every
	// 90 seconds forever.
	rebuildBackoffMin = 1 * time.Second
	rebuildBackoffMax = 30 * time.Second
)

// dataNodeRefusedError marks a permanent ModeDataNode refusal that already exhausted
// rebuildRefusals retries inside watch so loop() stops anchord immediately instead of
// respawning it for three more cycles.
type dataNodeRefusedError struct {
	err error
}

func (e *dataNodeRefusedError) Error() string { return e.err.Error() }
func (e *dataNodeRefusedError) Unwrap() error { return e.err }

func dataNodeRefusedErr(err error) error {
	return &dataNodeRefusedError{
		err: &permanentError{err: fmt.Errorf("this configuration will not start the data node: %w", err)},
	}
}

// watch keeps an anchor in the daemon, rebuilding it when it has gone or its link has
// ended, and the observer observing, starting it again when its capture has ended; it
// reports true once it has given up on everything the configuration runs, and a non-nil
// fatal error when ModeDataNode without an observer gives up on its data node -- or when
// ModeDataNode with an observer gives up on the observer after the data node has already
// given up, even if the anchor is still running -- so cycle() stops anchord cleanly rather
// than leaving it running unrenewed and unwatched.
//
// It gives up on a configuration that will not build an anchor, which a rebuild refused
// for good rebuildRefusals times in a row is -- a conflux.json edited under a running
// service, a credential that no longer grants its taints. Retrying that every thirty
// seconds for ever would fill the journal and change nothing; a restart of the service --
// `conflux start`, a reboot -- tries again, as it always would. An observer the host will
// not let capture is given up on the same way. Either one given up on leaves the other kept:
// the observer outlives an anchor's failures, renewed and watched as before, and an anchor
// outlives the observer's. With neither left there is nothing to keep.
//
// An anchor and an observer are kept apart: each has its own backoff and its own count of
// refusals, so one that keeps failing neither slows the other's retries nor counts against
// it. One status call a look answers both.
//
// every is how often it looks: checkInterval(cfg), which only a test shortens. start is the
// anchor's start that failed beside the observer, or nil: charged to the anchor as a rebuild's
// failure is, so a start refused for good is one of the refusals that give the anchor up.
// dataErr is a failed initial DataNode start, charged to the datanode keeper.
// readyID is non-empty when dedicated ModeDataNode deferred signalReady until DataNode comes up.
func (s *Supervisor) watch(ctx context.Context, cfg *config.Config, every time.Duration, start, dataErr error, readyID string) (bool, error) {
	device := devicePath(cfg.Uplink)

	anchor, observer, dataNode := newKeeper(), newKeeper(), newKeeper()
	anchoring, observing, dataKeeping := cfg.Anchor(), cfg.Observer != nil, cfg.DataEnabled()

	if start != nil {
		anchor.failed(start)
	}

	if dataErr != nil {
		dataNode.failed(dataErr)
	}

	// zeroSince is when the connection count was first seen at zero, or the zero
	// time when the link is carrying something.
	// pendingLinkReopen remembers a link-triggered rebuild whose attempt failed
	// (e.g. while an unplugged device was still absent), so the next rebuild that
	// succeeds after the device returns still increments LinkReopens even though
	// lost() then sees "anchord holds no anchor any more" (link=false).
	var (
		zeroSince         time.Time
		pendingLinkReopen bool
		dataRefused       error
	)

	checkData := func(ctx context.Context) (bool, error) {
		if err := s.ensureDataNode(ctx, cfg); err != nil {
			end, refused := s.handleDataStartErr(ctx, cfg, err, dataNode, &dataKeeping, observing)
			if end {
				return true, refused
			}

			if refused != nil && dataRefused == nil {
				dataRefused = refused
			}

			return false, nil
		}

		dataNode.ok()
		if readyID != "" {
			s.signalReady(readyID)
			readyID = ""
		}

		return false, nil
	}

	for {
		select {
		case <-ctx.Done():
			return false, nil
		case <-time.After(every):
		}

		// What status said this look, so the observer is read off the call the anchor's
		// check already made; nil where none was made or it was not answered.
		var (
			st              *anchorctl.Status
			anchorConfirmed bool
			dataChecked     bool
		)

		if anchoring && anchor.due() {
			why, link, confirmed, read := s.lost(ctx, cfg.Uplink, device, &zeroSince)
			st = read

			if why == "" {
				anchorConfirmed = confirmed
				if confirmed {
					anchor.ok()
					if read == nil && zeroSince.IsZero() {
						pendingLinkReopen = false
					}
				}
			} else {
				if link {
					pendingLinkReopen = true
				}

				deferReady := cfg.Mode == config.ModeDataNode
				res, rebuiltID := s.rebuildAnchor(ctx, cfg, why, pendingLinkReopen, anchor, deferReady)
				switch res {
				case respawned:
					return false, nil
				case gaveUp:
					if !observing {
						return true, nil
					}

					anchoring = false
					dataKeeping = false
					pendingLinkReopen = false
				case kept:
					// Whatever the state was, it is a fresh anchor now.
					zeroSince = time.Time{}
					pendingLinkReopen = false
					if cfg.Mode == config.ModeDataNode && rebuiltID != "" {
						readyID = rebuiltID
					}

					if dataKeeping {
						dataChecked = true
						if end, fatal := checkData(ctx); end {
							return true, fatal
						}
					}
				}

				st = nil
			}
		}

		if !dataChecked && dataKeeping && dataNode.due() {
			anchorUp := anchorConfirmed || (st != nil && st.Running)
			if !anchorUp && st == nil {
				st = s.status(ctx)
				anchorUp = st != nil && st.Running
			}

			if anchorUp {
				if end, fatal := checkData(ctx); end {
					return true, fatal
				}
			}
		}

		if observing && observer.due() {
			if st == nil {
				st = s.status(ctx)
			}

			if st == nil {
				continue
			}

			if !st.Observer.Failed() {
				observer.ok()

				continue
			}

			if !s.restartObserver(ctx, cfg, st.Observer, observer) {
				continue
			}

			if !anchoring || dataRefused != nil {
				return true, dataRefused
			}

			observing = false
		}
	}
}

func (s *Supervisor) ensureDataNode(ctx context.Context, cfg *config.Config) error {
	statusCtx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()

	dst, err := s.ctl.DataStatus(statusCtx)
	if err != nil {
		return err
	}

	if dst.Running {
		s.setDataRunning(true)

		return nil
	}

	s.setDataRunning(false)

	return s.startDataNode(ctx, cfg, s.priv)
}

func (s *Supervisor) handleDataStartErr(ctx context.Context, cfg *config.Config, err error, k *keeper, keeping *bool, observing bool) (bool, error) {
	if ctx.Err() != nil {
		return false, nil
	}

	if k.failed(err) {
		refused := dataNodeRefusedErr(err)
		*keeping = false
		s.report().Warn("%v\n  conflux stops restarting it until the service is started again", refused)

		if cfg.Mode == config.ModeDataNode {
			if observing {
				s.refused(refused)
				return false, refused
			}

			return true, refused
		}

		return false, nil
	}

	s.report().Warn("could not start the data node: %v", err)

	return false, nil
}

// outcome is what one attempt to bring something back came to.
type outcome int

const (
	kept      outcome = iota // it is back
	retrying                 // it is not, and is tried again after the backoff
	gaveUp                   // it has been refused for good too many times in a row
	respawned                // the decision no longer fits; the cycle starts anchord again
)

// rebuildAnchor rebuilds an anchor that is lost, and says what came of it.
func (s *Supervisor) rebuildAnchor(ctx context.Context, cfg *config.Config, why string, link bool, k *keeper, deferReady bool) (outcome, string) {
	s.clearReady()
	s.report().Warn("%s; rebuilding the anchor", why)

	id, err := s.rebuild(ctx, cfg, link, deferReady)
	if err == nil {
		s.report().Step("the anchor is back")
		k.ok()

		return kept, id
	}

	// A rebuild that comes back once the watcher's ctx has ended -- the service stopping, or the
	// cycle ending on anchord's exit, which loop logs -- is no failure of it: nothing is said or
	// counted, and the decision is not asked again. The watcher returns at its next look at ctx.
	// One that failed before then is taken below as any failure is, even one anchord's exit
	// failed: anchord closes its socket before it flushes its export and exits, and a crash can
	// beat the cycle to it.
	if ctx.Err() != nil {
		return retrying, ""
	}

	// A rebuild the decision no longer fits -- an uplink's device that has appeared with a
	// group anchord was not given -- is the cycle's to start again.
	if s.redecided(ctx) {
		s.report().Warn("could not rebuild the anchor: %v", err)
		s.requestRespawn()

		return respawned, ""
	}

	if k.failed(err) {
		s.refused(fmt.Errorf("this configuration will not build an anchor: %w", err))
		s.report().Warn("this configuration will not build an anchor: %v\n"+
			"  conflux stops rebuilding it until the service is started again", err)

		return gaveUp, ""
	}

	s.report().Warn("could not rebuild the anchor: %v", err)

	return retrying, ""
}

// restartObserver starts an observer whose capture ended again, under the credential on
// disk -- which a renewal since the cycle began has replaced -- and says whether to give up
// on it.
func (s *Supervisor) restartObserver(ctx context.Context, cfg *config.Config, was anchorctl.Observer, k *keeper) bool {
	if !cfg.Anchor() {
		s.clearReady()
	}

	s.report().Warn("the observer stopped (%s); starting it again", strings.TrimPrefix(was.Note, anchorctl.NotObservingPrefix))

	err := s.reloadObserver(ctx, cfg)
	if err == nil {
		if !cfg.Anchor() {
			s.signalReady("observer")
		}

		s.report().Step("the observer is back")
		k.ok()

		return false
	}

	// A start that comes back once the watcher's ctx has ended -- the service stopping, or the
	// cycle ending on anchord's exit, which loop logs -- is no failure of the observer: nothing
	// more is said or counted, and it is not given up. The watcher returns at its next look at
	// ctx. One that failed before then is taken below as any failure is, even one anchord's exit
	// failed, as a rebuild's is.
	if ctx.Err() != nil {
		return false
	}

	if k.failed(err) {
		if !cfg.Anchor() {
			s.refused(fmt.Errorf("the observer cannot start: %w", err))
		}

		s.report().Warn("the observer cannot start: %v\n"+
			"  conflux stops starting the observer until the service is started again", err)

		return true
	}

	s.report().Warn("could not start the observer again: %v", err)

	return false
}

// reloadObserver reads the stored manifest and starts the observer under conflux.lock, serialised
// against renewals and credential writes just as bringUp is.
func (s *Supervisor) reloadObserver(ctx context.Context, cfg *config.Config) error {
	unlock, err := acquireLock(ctx, s.Dirs.LockFile())
	if err != nil {
		return err
	}
	defer unlock()

	env, err := config.LoadManifest(s.Dirs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &permanentError{path: s.Dirs.ManifestFile(), err: err}
		}

		return fileErr(err)
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return &permanentError{path: s.Dirs.ManifestFile(), err: err}
	}

	env, err = m.WithoutExport(env)
	if err != nil {
		return err
	}

	_, err = s.startObserver(ctx, cfg, env)

	return err
}

// keeper is what the watcher holds for one thing it keeps running: how long to wait before
// trying it again, when it may be tried, and how many tries in a row were refused for good.
type keeper struct {
	backoff   time.Duration
	refusals  int
	notBefore time.Time
}

func newKeeper() *keeper { return &keeper{backoff: rebuildBackoffMin} }

// due says whether it may be looked at and tried again now.
func (k *keeper) due() bool { return !time.Now().Before(k.notBefore) }

// ok records that it is back.
func (k *keeper) ok() { *k = *newKeeper() }

// failed records a try that failed with err, holds the next off for the backoff, and says
// whether the tries refused for good have reached rebuildRefusals.
func (k *keeper) failed(err error) bool {
	if Permanent(err) {
		k.refusals++
	} else {
		k.refusals = 0
	}

	k.notBefore = time.Now().Add(k.backoff)
	k.backoff = min(2*k.backoff, rebuildBackoffMax)

	return k.refusals >= rebuildRefusals
}

// checkInterval is how often the watcher looks: the gauge on a link, status otherwise.
func checkInterval(cfg *config.Config) time.Duration {
	if cfg.Uplink != "" && cfg.Anchor() {
		return linkCheckInterval
	}

	return anchorCheckInterval
}

// status asks the daemon what it is doing, and is nil where it does not answer: that is
// the restart loop's business, not the watcher's.
func (s *Supervisor) status(ctx context.Context) *anchorctl.Status {
	probe, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()

	st, err := s.ctl.Status(probe)
	if err != nil {
		return nil
	}

	return &st
}

// lost says why the anchor needs rebuilding, whether its link is the reason, and whether
// the anchor was confirmed healthy on this tick; reason is "" while no rebuild is needed.
// It also returns what status said, where it was asked and answered.
//
// A daemon that does not answer returns ("", false, false, nil) — not confirmed healthy —
// so the caller does not reset its refusal counter and leaves daemon failures to the restart
// loop rather than rebuilding an anchor over a process problem.
func (s *Supervisor) lost(ctx context.Context, uplink, device string, zeroSince *time.Time) (reason string, link, confirmed bool, st *anchorctl.Status) {
	if uplink != "" {
		dead, reason, err := s.linkIsDead(ctx, device, zeroSince)
		if dead {
			return "the uplink " + uplink + " " + reason, true, false, nil
		}

		if err == nil {
			return "", false, true, nil
		}
	}

	// Asked when the gauge could not be read, or on the host's network at every tick: a
	// daemon holding no anchor answers status and nothing else.
	st = s.status(ctx)
	if st == nil {
		return "", false, false, nil
	}

	if st.Running {
		return "", false, true, st
	}

	return "anchord holds no anchor any more", false, false, st
}

// linkIsDead decides whether the link has ended, and says why. Its error is the gauge
// that could not be read, which says nothing about the link either way.
//
// Two signals. A device that has gone from the filesystem is unambiguous and
// immediate -- a USB serial adapter that was unplugged is simply not there any more.
// A connection count held at zero past the grace period is the general case, and the
// one that catches a device still present whose line has died.
func (s *Supervisor) linkIsDead(ctx context.Context, device string, zeroSince *time.Time) (bool, string, error) {
	if device != "" {
		if _, err := os.Stat(device); errors.Is(err, fs.ErrNotExist) {
			return true, "is gone from this machine", nil
		}
	}

	probe, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()

	conns, _, err := s.ctl.Metric(probe, anchorctl.MetricConnections)
	if err != nil {
		return false, "", err
	}

	if conns > 0 {
		*zeroSince = time.Time{}

		return false, "", nil
	}

	now := time.Now()
	if zeroSince.IsZero() {
		*zeroSince = now

		return false, "", nil
	}

	if now.Sub(*zeroSince) < linkGrace {
		return false, "", nil
	}

	return true, "has carried nothing for " + now.Sub(*zeroSince).Truncate(time.Second).String(), nil
}

// rebuild stops whatever anchor is left and builds it again from the configuration.
//
// bringUp rather than anything of its own: it is the path `up`, `proxy` and every
// boot already take, so a rebuilt anchor cannot be a subtly different one from the one
// a reboot would start. The daemon is untouched, so this costs one anchor's sessions
// and not the process.
//
// cfg is the cycle's, which decides whether Windows' driver is fetched (FetchDriver), before
// bringUp takes conflux.lock and reads the configuration again under it.
func (s *Supervisor) rebuild(ctx context.Context, cfg *config.Config, link, deferReady bool) (string, error) {
	stopCtx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()

	// Best effort, and nothing at all when the anchor is already gone. One holding a
	// medium that carries nothing is not worth keeping for a stop that cannot be
	// delivered.
	_ = s.ctl.Stop(stopCtx)

	driver := FetchDriver(ctx, s.Dirs, cfg)

	// An ended link's rebuild is counted in the state bringUp writes anyway, where status
	// reads it: a machine reopening its anchor every few minutes has a failing cable.
	started, err := bringUp(ctx, s.Dirs, s.ctl, s.report(), s.priv.Dir, link, driver, nil)
	if err != nil {
		return "", err
	}

	if !deferReady {
		s.signalReady(started.ID)
	}

	return started.ID, nil
}

// devicePath is the device an uplink spec names, or "" for a spec that names none.
//
// fd:N adopts a descriptor rather than opening anything, so there is no path to
// watch -- and conflux refuses that form anyway, since its own supervisor is what
// starts anchord and hands it nothing to adopt.
func devicePath(spec string) string {
	parsed, err := config.ParseUplinkSpec(spec)
	if err != nil {
		return ""
	}

	return parsed.Path
}
