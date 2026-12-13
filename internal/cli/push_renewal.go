package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// renewHot installs chain on what runs under cfg -- the anchor, by anchorctl renew -cred -, on
// its stdin, and the observer beside it -- and says whether an anchor was running to take it
// (daemon.InstallPushed): push-renewal's hot install, but in a test.
var renewHot = func(ctx context.Context, d paths.Dirs, cfg *config.Config, chain []byte) (daemon.Pushed, error) {
	ctl, err := runCtl(d)
	if err != nil {
		return daemon.Pushed{Renewed: anchorctl.Renewed{Ran: true}}, err
	}

	return daemon.InstallPushed(ctx, ctl, cfg, chain)
}

// pushes holds the one push-renewal under way, from its first look at the machine to the end
// of the start it asked for: a second, written while the first's start is still coming up, would
// otherwise have the first answered in the second's words, and be taken back to a chain no
// anchor checked. A push that finds one under way is answered at once rather than queued, so
// that waiting pushes never hold the places the channel serves members' start and down in.
var pushes = make(chan struct{}, 1)

// errPushUnderWay is a push that met another still under way.
var errPushUnderWay = errors.New("another push-renewal is under way, its start included; push again once it is answered")

// errNotAppRenewed is a push to a credential conflux renews itself, from its issuer: never
// overwritten from outside.
var errNotAppRenewed = errors.New("this machine's credential is renewed by conflux itself, from its issuer, " +
	"and the control channel takes a renewal only for one the app renews: one install-credential installed " +
	"with appRenewed")

// chainRefused is a renewal that is no renewal of the credential held: not the renew route's
// answer, or a chain anchor will not run this anchor on -- for another AnchorID, other taints
// or another place in the tree -- in anchor's own words.
type chainRefused struct{ err error }

func (e chainRefused) Error() string { return e.err.Error() }
func (e chainRefused) Unwrap() error { return e.err }

// PushRenewal is the control channel's push-renewal: a renewal of the credential the app renews,
// which the app had from the credential's issuer as the renew route answered it, installed on
// the running anchor hot, so no session drops, and then written into the stored manifest -- the
// chain, its expiry, and the issuer's bootstrap and fallback lists, as conflux's own renewal
// writes one -- so the next start runs on it. With no anchor running, as with a credential that
// expired waiting for this, the renewal is written and the anchor started on it, and one anchor
// refuses to start on is taken back, the old one put back and started again; a machine kept
// down is left down, the renewal written for its next start. The answer is the status.
//
// Refused, leaving the machine as it was: with nothing configured, not-configured; on an
// administrator's configuration, refused-admin-owned; for a credential conflux renews itself,
// refused-not-app-renewed; and for a renewal that is not the route's answer, or a chain the
// running anchor will not take, refused-chain, saying why.
func (h controlHandler) PushRenewal(ctx context.Context, req control.Request) control.Answer {
	select {
	case pushes <- struct{}{}:
		defer func() { <-pushes }()
	default:
		return control.Answer{Reason: control.ReasonBusy, Detail: errPushUnderWay.Error()}
	}

	// The supervisor stopping, while this one waited its turn to be acted on: nothing is written.
	if err := ctx.Err(); err != nil {
		return control.Failed(err.Error())
	}

	p, err := pushRenewal(ctx, h.d, []byte(req.Renewal))
	if err != nil {
		return pushRefusal(err)
	}

	if p.observerErr != nil {
		return control.Failed(fmt.Sprintf("the anchor runs on the pushed renewal, written for its next start, "+
			"but the observer beside it refused it: %v", p.observerErr))
	}

	if !p.hot {
		since, started, err := h.sup.RestartUnlessDown(ctx)
		if err != nil {
			return control.Failed(err.Error())
		}

		if started {
			status, err := startedWait(ctx, h.d, p.cfg, since)
			if err != nil {
				if why, ok := refusedSince(h.d, since); ok && anchorctl.CredRefusal(why) {
					return h.takeBack(ctx, p, why)
				}

				return control.Failed(err.Error())
			}

			if err := p.settle(h.d, status.WorksUntil); err != nil {
				return control.Failed("the anchor started on the pushed renewal, but anchor's reading of its expiry " +
					"could not be recorded: " + err.Error())
			}
		}
	}

	return h.Status(ctx, false)
}

// pushRefusal is the answer for a push pushRenewal refused, or failed.
func pushRefusal(err error) control.Answer {
	var chain chainRefused

	switch {
	case errors.Is(err, daemon.ErrNotConfigured):
		return control.Answer{Reason: control.ReasonNotConfigured, Detail: noConfiguration}
	case errors.Is(err, errNotAppRenewed):
		return control.Answer{Reason: control.ReasonNotAppRenewed, Detail: err.Error()}
	case errors.As(err, &chain):
		return control.Answer{Reason: control.ReasonChain, Detail: err.Error()}
	}

	return refusedFor(err)
}

// takeBack puts back the credential p replaced where anchor refused to start on the pushed one -- why, in the supervisor's words, anchor's among them --
// and starts the anchor again on it, as it was before the push, without waiting for it. Only
// a manifest that is still the pushed one is put back: one written since is somebody else's.
func (h controlHandler) takeBack(ctx context.Context, p pushed, why string) control.Answer {
	restored, err := p.restore(h.d)

	switch {
	case err != nil:
		return control.Failed(fmt.Sprintf("anchor refused the pushed renewal (%s), and the credential it replaced "+
			"could not be put back: %v", why, err))
	case !restored:
		return control.Answer{Reason: control.ReasonChain, Detail: why}
	}

	if _, _, err := h.sup.RestartUnlessDown(ctx); err != nil {
		why += fmt.Sprintf("\n  the credential it replaced was put back, but the anchor could not be started "+
			"again on it: %v", err)
	}

	return control.Answer{Reason: control.ReasonChain, Detail: why}
}

// pushed is a renewal pushRenewal took: installed on the running anchor (hot), or written for
// a start to run on; the configuration it runs under; and what it replaced, for a start refused
// on it to put back.
type pushed struct {
	hot bool
	cfg *config.Config

	was, now config.Envelope

	// What now was made of: the manifest it renews, the renewal and when it was issued, for
	// settle to make it again with anchor's reading of the expiry.
	base    *enrol.Manifest
	renewal enrol.Renewal
	at      time.Time

	// The observer's refusal of the chain, beside an anchor that took it.
	observerErr error
}

// pushRenewal takes renewal, the renew route's answer, under the root's lock: on the running
// anchor, then into the state's window, as anchor reads the chain, and the stored manifest; or,
// with no anchor running, into the stored manifest alone, the start that takes it recording its
// window. Refused before anything is asked or written: daemon.ErrNotConfigured, errAdminOwned,
// errNotAppRenewed, and chainRefused for a renewal that is not the route's answer, expires
// before the chain anchor last took, or that the running anchor refuses.
func pushRenewal(ctx context.Context, d paths.Dirs, renewal []byte) (pushed, error) {
	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return pushed{}, err
	}
	defer unlock()

	cfg, err := config.Load(d)
	if errors.Is(err, fs.ErrNotExist) && !config.HasManifest(d) {
		return pushed{}, daemon.ErrNotConfigured
	}

	if err := appsLoaded(d, cfg, err); err != nil {
		return pushed{}, err
	}

	if !cfg.AppRenewed() {
		return pushed{}, errNotAppRenewed
	}

	r, err := enrol.DecodeRenewal(renewal, time.Now())
	if err != nil {
		return pushed{}, chainRefused{err}
	}

	env, err := config.LoadManifest(d)
	if err != nil {
		return pushed{}, err
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return pushed{}, err
	}

	// The state's window is the chain anchor last took, hot or at a start: never one written for
	// a start that has not come.
	st, err := config.LoadState(d)
	if err != nil {
		return pushed{}, err
	}

	// An older renewal than the one anchor last took -- one replayed, or arriving after a later
	// one -- would move the expiry back: refused, running or not. The same one again, an app's
	// retry, is taken, and so is one expiring before a chain written for a start anchor has not
	// taken, as a machine kept down holds.
	if took := st.NotAfter; !took.IsZero() && r.NotAfter.Before(took) {
		return pushed{}, chainRefused{fmt.Errorf("the renewal expires %s, before the credential anchor last took, "+
			"which expires %s", r.NotAfter.UTC().Format(time.RFC3339), took.UTC().Format(time.RFC3339))}
	}

	at := time.Now()

	next, nextEnv, err := withRenewal(m, r, at)
	if err != nil {
		return pushed{}, err
	}

	p := pushed{hot: daemon.IsReady(d), cfg: cfg, was: env, now: nextEnv, base: m, renewal: r, at: at}

	// A marker left by an anchor that has just gone is no anchor: then nothing took the chain,
	// and it is started on, as with none running.
	if p.hot {
		got, err := renewHot(ctx, d, cfg, r.Chain)

		switch {
		case anchorctl.CredRefused(err):
			return pushed{}, chainRefused{fmt.Errorf("the running anchor refused the renewal: %w", err)}
		case err != nil:
			return pushed{}, fmt.Errorf("install the pushed renewal: %w", err)
		}

		p.hot, p.observerErr = got.Ran, got.ObserverErr

		// The expiry anchor reads in the chain it took, where it gave one, over the app's word.
		if p.hot && !got.WorksUntil.IsZero() && !got.WorksUntil.Equal(r.NotAfter) {
			p.renewal.NotAfter = got.WorksUntil

			if next, nextEnv, err = withRenewal(m, p.renewal, at); err != nil {
				return pushed{}, err
			}

			p.now = nextEnv
		}
	}

	// Taken: the state records its window, first, so that a write of the manifest that fails
	// leaves the next push held to the chain the anchor runs on. Otherwise the start that takes
	// it records it (bringUp).
	var errs []error

	if p.hot {
		st.IssuedAt, st.NotAfter, st.LastRenewalError = next.IssuedAt(), next.NotAfter(), ""

		if err := config.SaveState(d, st); err != nil {
			errs = append(errs, fmt.Errorf("the state could not record its window: %w", err))
		}
	}

	if err := config.SaveManifest(d, nextEnv); err != nil {
		errs = append(errs, fmt.Errorf("it could not be written for the next start: %w", err))
	}

	switch {
	case len(errs) > 0 && p.hot:
		return pushed{}, fmt.Errorf("the running anchor took the pushed renewal, but %w", errors.Join(errs...))
	case len(errs) > 0:
		return pushed{}, fmt.Errorf("the pushed renewal: %w", errors.Join(errs...))
	}

	return p, nil
}

// withRenewal is m renewed by r, issued at, and its encoding.
func withRenewal(m *enrol.Manifest, r enrol.Renewal, at time.Time) (*enrol.Manifest, config.Envelope, error) {
	next, err := m.WithRenewal(r, at)
	if err != nil {
		return nil, nil, err
	}

	env, err := next.Encode()
	if err != nil {
		return nil, nil, err
	}

	return next, env, nil
}

// settle records, once a start has taken p's chain, the expiry anchor reads in it -- until,
// from its status, zero where it gave none -- over the app's word, in the stored manifest and
// the state's window the start recorded, under the root's lock, where the manifest is still
// p.now.
func (p pushed) settle(d paths.Dirs, until time.Time) error {
	if until.IsZero() || until.Equal(p.renewal.NotAfter) {
		return nil
	}

	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return err
	}
	defer unlock()

	env, err := config.LoadManifest(d)
	if err != nil || !bytes.Equal(env, p.now) {
		return err
	}

	r := p.renewal
	r.NotAfter = until

	next, nextEnv, err := withRenewal(p.base, r, p.at)
	if err != nil {
		return err
	}

	st, err := config.LoadState(d)
	if err != nil {
		return err
	}

	st.IssuedAt, st.NotAfter = next.IssuedAt(), next.NotAfter()

	return errors.Join(config.SaveState(d, st), config.SaveManifest(d, nextEnv))
}

// restore puts p.was back under the root's lock, where the stored manifest is still p.now, and
// says whether it did. The state is as it was: a push that was not taken hot never wrote it.
func (p pushed) restore(d paths.Dirs) (bool, error) {
	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return false, err
	}
	defer unlock()

	env, err := config.LoadManifest(d)
	if err != nil {
		return false, err
	}

	if !bytes.Equal(env, p.now) {
		return false, nil
	}

	if err := config.SaveManifest(d, p.was); err != nil {
		return false, err
	}

	return true, nil
}
