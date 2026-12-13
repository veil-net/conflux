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
var renewHot = func(ctx context.Context, d paths.Dirs, cfg *config.Config, chain []byte) (bool, error, error) {
	ctl, err := runCtl(d)
	if err != nil {
		return true, err, nil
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
		return control.Failed(errPushUnderWay.Error())
	}

	// The supervisor stopping, while this one waited its turn to be read: nothing is written.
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
			if _, err := startedWait(ctx, h.d, p.cfg, since); err != nil {
				if why, ok := refusedSince(h.d, since); ok && anchorctl.CredRefusal(why) {
					return h.takeBack(ctx, p, why)
				}

				return control.Failed(err.Error())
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

// takeBack puts back the credential p replaced, and the state's window for it, where anchor
// refused to start on the pushed one -- why, in the supervisor's words, anchor's among them --
// and starts the anchor again on it, as it was before the push, without waiting for it. Only
// a manifest that is still the pushed one is put back: one written since is somebody else's.
func (h controlHandler) takeBack(ctx context.Context, p pushed, why string) control.Answer {
	restored, err := p.restore(h.d)
	if !restored {
		if err != nil {
			return control.Failed(fmt.Sprintf("anchor refused the pushed renewal (%s), and the credential it replaced "+
				"could not be put back: %v", why, err))
		}

		return control.Answer{Reason: control.ReasonChain, Detail: why}
	}

	// The credential is back, whatever became of the state's window: started again on it.
	if err != nil {
		why += fmt.Sprintf("\n  the credential it replaced was put back, but the state could not record its window: %v", err)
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

	// The state's window for was, and why its last renewal failed.
	issuedAt, notAfter time.Time
	lastError          string

	// The observer's refusal of the chain, beside an anchor that took it.
	observerErr error
}

// pushRenewal takes renewal, the renew route's answer, under the root's lock: on the running
// anchor, then into the stored manifest and the state; or, with no anchor running, into them
// alone. Refused before anything is asked or written: daemon.ErrNotConfigured, errAdminOwned,
// errNotAppRenewed, and chainRefused for a renewal that is not the route's answer or one the
// running anchor refuses.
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

	ready := daemon.IsReady(d)

	// An older renewal than the one the running anchor took -- one replayed, or arriving after a
	// later one -- would move the expiry back: refused. The same one again, an app's retry, is
	// taken. With nothing running the credential held may be one anchor never took, or will not
	// start on, which a renewal expiring earlier is how the app puts right: taken.
	if held := m.NotAfter(); ready && !held.IsZero() && r.NotAfter.Before(held) {
		return pushed{}, chainRefused{fmt.Errorf("the renewal expires %s, before the credential held, which expires %s",
			r.NotAfter.UTC().Format(time.RFC3339), held.UTC().Format(time.RFC3339))}
	}

	next, err := m.WithRenewal(r, time.Now())
	if err != nil {
		return pushed{}, err
	}

	nextEnv, err := next.Encode()
	if err != nil {
		return pushed{}, err
	}

	st, err := config.LoadState(d)
	if err != nil {
		return pushed{}, err
	}

	p := pushed{
		hot: ready, cfg: cfg, was: env, now: nextEnv,
		issuedAt: st.IssuedAt, notAfter: st.NotAfter, lastError: st.LastRenewalError,
	}

	// A marker left by an anchor that has just gone is no anchor: then nothing took the chain,
	// and it is started on, as with none running.
	if p.hot {
		ran, err, observerErr := renewHot(ctx, d, cfg, r.Chain)

		switch {
		case anchorctl.CredRefused(err):
			return pushed{}, chainRefused{fmt.Errorf("the running anchor refused the renewal: %w", err)}
		case err != nil:
			return pushed{}, fmt.Errorf("install the pushed renewal: %w", err)
		}

		p.hot, p.observerErr = ran, observerErr
	}

	// Where the anchor took it, a write that fails says so: the anchor runs on the renewal, and
	// the disk holds the credential it replaced until the app pushes again.
	took := ""
	if p.hot {
		took = ", though the running anchor took it"
	}

	if err := config.SaveManifest(d, nextEnv); err != nil {
		return pushed{}, fmt.Errorf("the pushed renewal could not be written for the next start%s: %w", took, err)
	}

	st.IssuedAt, st.NotAfter, st.LastRenewalError = next.IssuedAt(), next.NotAfter(), ""

	if err := config.SaveState(d, st); err != nil {
		return pushed{}, fmt.Errorf("the pushed renewal was written%s, but the state could not record its window: %w", took, err)
	}

	return p, nil
}

// restore puts p.was back, and the state's window for it, under the root's lock, where the
// stored manifest is still p.now, and says whether it did.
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

	st, err := config.LoadState(d)
	if err != nil {
		return false, err
	}

	if err := config.SaveManifest(d, p.was); err != nil {
		return false, err
	}

	st.IssuedAt, st.NotAfter, st.LastRenewalError = p.issuedAt, p.notAfter, p.lastError

	return true, config.SaveState(d, st)
}
