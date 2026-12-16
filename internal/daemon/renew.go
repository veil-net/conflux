package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
)

// ErrRenewedByApp is a credential the app that installed it renews (config.Config.RenewedBy):
// conflux never asks its issuer for one, and waits for the app to push it.
var ErrRenewedByApp = errors.New("this credential is renewed by the app that installed it, " +
	"not by conflux: it waits for a renewal the app pushes")

// renewal is one successful exchange with the issuer, already on disk.
type renewal struct {
	m     *enrol.Manifest
	env   config.Envelope
	chain []byte
}

// renewStored asks the manifest's issuer for a fresh chain and writes it into the
// manifest on disk, recording the attempt and the clock in st for the caller to save.
//
// The one body every renewal goes through -- before a start, on the timer, and from
// `conflux renew` -- so none of them grows its own ordering. The caller holds the lock.
func renewStored(
	ctx context.Context, d paths.Dirs, st *config.State, client *enrol.Client, m *enrol.Manifest,
) (renewal, error) {
	now := time.Now().UTC()

	fail := func(err error) (renewal, error) {
		if ctx.Err() != nil {
			return renewal{}, err
		}

		st.LastRenewalTry = now
		st.LastRenewalError = err.Error()

		return renewal{}, err
	}

	next, chain, err := renewChain(ctx, client, m, st.AnchorID)

	if skew, measured := client.Skew(); measured {
		st.ClockSkew = skew
	}

	if err != nil {
		return fail(err)
	}

	env, err := next.Encode()
	if err != nil {
		return fail(err)
	}

	// On disk before it is installed anywhere. If the process dies between the two,
	// the next start uses the newer chain, which is correct; the other order would
	// leave a running anchor holding a credential no file records, and a reboot would
	// silently go back to the old one.
	if err := config.SaveManifest(d, env); err != nil {
		return fail(fmt.Errorf("save the renewed credential: %w", err))
	}

	st.LastRenewalTry = now
	st.LastRenewalError = ""
	st.IssuedAt, st.NotAfter = next.IssuedAt(), next.NotAfter()

	return renewal{m: next, env: env, chain: chain}, nil
}

// renewChain asks m's issuer for a fresh chain for anchorID, and returns m with it spliced
// in and the raw chain to install: the renewal itself, touching no file, so a caller that
// keeps nothing on disk renews by the same body as one that does. The client's measured
// skew is the caller's to read after.
func renewChain(
	ctx context.Context, client *enrol.Client, m *enrol.Manifest, anchorID string,
) (*enrol.Manifest, []byte, error) {
	// A scheme this build does not implement is refused rather than downgraded to
	// sending nothing, and names the value; see enrol.Auth.
	auth, err := m.Auth()
	if err != nil {
		return nil, nil, err
	}

	client.Auth = auth

	// The manifest's taints and never conflux.json's: they are what the credential
	// grants, and the running anchor refuses a chain granting any other set.
	got, err := client.Renew(ctx, m.RenewalURL(), anchorID, m.Taints())
	if err != nil {
		return nil, nil, err
	}

	next, err := m.WithRenewal(got, time.Now())
	if err != nil {
		return nil, nil, err
	}

	return next, got.Chain, nil
}

// installRenewal installs a renewed chain on what runs under it: the anchor, and the observer,
// which holds its credential apart from the anchor's and goes on observing past a lapse
// without exporting what it sees. Observing alone there is only the observer. Either one not
// running takes nothing, and that is no failure: it starts under the manifest on disk.
func installRenewal(ctx context.Context, ctl *anchorctl.Ctl, cfg *config.Config, chain []byte) error {
	var err error

	if cfg.Anchor() {
		err = ctl.Renew(ctx, chain)
	}

	if cfg.Observer != nil {
		err = errors.Join(err, ctl.ObserveRenew(ctx, chain))
	}

	return err
}

// Pushed is what InstallPushed found: whether an anchor was running to take the chain, when
// the chain it took expires by anchor's reading (zero where it said none), and the observer's
// refusal of it beside an anchor that took it, which runs on it however the observer answers.
type Pushed struct {
	anchorctl.Renewed

	ObserverErr error
}

// InstallPushed installs a chain the app pushed on what runs under cfg, as installRenewal does,
// and says what it found (Pushed). No anchor was running where anchord holds none -- which a
// readiness marker left by one that has just gone does not show -- and then nothing is installed
// or checked, and the caller starts one on the chain. err is the anchor's refusal, before the
// observer is asked, or observing alone the observer's.
func InstallPushed(ctx context.Context, ctl *anchorctl.Ctl, cfg *config.Config, chain []byte) (Pushed, error) {
	if !cfg.Anchor() {
		return Pushed{Renewed: anchorctl.Renewed{Ran: true}}, ctl.ObserveRenew(ctx, chain)
	}

	renewed, err := ctl.RenewRunning(ctx, chain)
	if err != nil || !renewed.Ran {
		return Pushed{Renewed: renewed}, err
	}

	p := Pushed{Renewed: renewed}
	if cfg.Observer != nil {
		p.ObserverErr = ctl.ObserveRenew(ctx, chain)
	}

	return p, nil
}

// RenewNow fetches a fresh chain and installs it on the running anchor and observer.
//
// Hot, via anchorctl renew, which calls SetRealmCred: the identity does not change
// and not one session is lost. A restart would cost every connection the anchor is
// holding, for a swap that needs none of that.
//
// A free function rather than a Supervisor method because two callers want it and
// only one of them is a supervisor: the timer inside `conflux serve`, and `conflux
// renew`, which is a separate process that only needs the socket of the one running.
func RenewNow(ctx context.Context, dirs paths.Dirs, ctl *anchorctl.Ctl, rep Reporter) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Against the supervisor's own timer and a bring-up, either of which may be doing
	// exactly this. Two renewals cost a credential each and can install them out of
	// order, which shows up later as an expiry moving backwards.
	unlock, err := flock.Acquire(dirs.LockFile())
	if err != nil {
		return err
	}

	defer unlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	if rep == nil {
		rep = nopReporter{}
	}

	cfg, err := config.Load(dirs)
	if err != nil {
		return err
	}

	// Refused before anything, and recorded as no failure: nothing failed.
	if cfg.AppRenewed() {
		return ErrRenewedByApp
	}

	st, err := config.LoadState(dirs)
	if err != nil {
		return fileErr(err)
	}

	if st.AnchorID == "" {
		return errors.New("no AnchorID recorded; the anchor has to have started at least once")
	}

	env, err := config.LoadManifest(dirs)
	if err != nil {
		return err
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return err
	}

	// Refused before renewStored, so it is not recorded as a renewal that failed:
	// nothing failed, and status saying "failing since" would send somebody looking
	// for an outage.
	if !m.Renews() {
		return fmt.Errorf("%w; it is valid until %s, and is replaced rather than renewed",
			enrol.ErrDoesNotRenew, m.NotAfter().Format(time.RFC3339))
	}

	held, heldUntil := st.IssuedAt, st.NotAfter

	got, err := renewStored(ctx, dirs, st, &enrol.Client{BaseURL: cfg.APIBase()}, m)
	if err == nil {
		if err = installRenewal(ctx, ctl, cfg, got.chain); err != nil {
			if ctx.Err() != nil {
				return err
			}

			// The renewed chain is on disk, so the next start runs on it, but the running
			// anchor still holds the old one. The state keeps describing that one, so a
			// renewal that was due is due again in a minute rather than three weeks after
			// the running chain has lapsed, and status says why.
			err = fmt.Errorf("install the renewed credential: %w", err)
			st.IssuedAt, st.NotAfter = held, heldUntil
			st.LastRenewalError = err.Error()
		}
	} else if ctx.Err() != nil {
		return err
	}

	if serr := config.SaveState(dirs, st); serr != nil {
		rep.Warn("could not record the renewal: %v", serr)
	}

	if err != nil {
		return err
	}

	rep.Step("credential renewed, valid until %s (%s)",
		st.NotAfter.Format(time.RFC3339), ui.Until(st.NotAfter))

	return nil
}
