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

	if p.hot && p.oldDigest != "" && p.newDigest != p.oldDigest {
		h.sup.ClearRenewalDue(p.oldDigest)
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
			if err := startedUp(ctx, h.d, p.cfg, since); err != nil {
				if why, ok := refusedSince(h.d, since); ok && anchorctl.CredRefusal(why) {
					return h.takeBack(ctx, p, why)
				}

				return control.Failed(err.Error())
			}
		}

		if p.oldDigest != "" && p.newDigest != p.oldDigest {
			h.sup.ClearRenewalDue(p.oldDigest)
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

	oldDigest, newDigest string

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
	// one -- would move the expiry back: refused, running or not, judged by the expiry it states
	// against anchor's reading of the one it took (the state's window, and the chain it is of).
	// One expiring before a chain written for a start anchor has not taken, as a machine kept
	// down holds, is taken. So is the chain the manifest holds, pushed again, an app's retry:
	// where it is the chain anchor took, held to the window recorded when anchor took it
	// (anchor's reading where it gave one) whatever it states; where it is a manifest no older
	// than that, the expiry it states never moving the manifest's back.
	took, hot := st.NotAfter, daemon.IsReady(d)
	taken := st.ChainTaken != "" && st.ChainTaken == m.ChainDigest()

	// With an anchor running, a manifest holding another chain than the window's is one anchor
	// took as well, whose window could not be written: the next push is held to the later.
	if hot && !taken && m.NotAfter().After(took) {
		took = m.NotAfter()
	}

	// The expiry held: the window recorded when anchor took it (anchor's reading where it gave
	// one), where the manifest is that chain -- a start that could not write the reading there
	// leaves the manifest at the app's word -- else the manifest's.
	held := m.NotAfter()
	if taken {
		held = st.NotAfter
	}

	again := m.Holds(r.Chain) && !held.Before(took)

	if !took.IsZero() && r.NotAfter.Before(took) && !again {
		return pushed{}, chainRefused{fmt.Errorf("the renewal expires %s, before the credential anchor last took, "+
			"which expires %s", r.NotAfter.UTC().Format(time.RFC3339), took.UTC().Format(time.RFC3339))}
	}

	// The chain anchor took is held to the window recorded when it took it, whatever is stated;
	// another, to no earlier than the manifest's.
	if again && (taken || r.NotAfter.Before(held)) {
		r.NotAfter = held
	}

	next, err := m.WithRenewal(r, time.Now())
	if err != nil {
		return pushed{}, err
	}

	oldDigest := st.ChainTaken
	if oldDigest == "" {
		oldDigest = m.ChainDigest()
	}

	p := pushed{hot: hot, cfg: cfg, was: env, oldDigest: oldDigest, newDigest: enrol.ChainDigest(r.Chain)}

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
		if p.hot && !got.WorksUntil.IsZero() && !got.WorksUntil.Equal(next.NotAfter()) {
			next = next.WithNotAfter(got.WorksUntil)
		}
	}

	if p.now, err = next.Encode(); err != nil {
		return pushed{}, err
	}

	// Taken: the state records its window, first, so that a write of the manifest that fails
	// leaves the next push held to the chain the anchor runs on. Otherwise the start that takes
	// it records it (bringUp).
	var errs []error

	if p.hot {
		st.IssuedAt, st.NotAfter, st.LastRenewalError = next.IssuedAt(), next.NotAfter(), ""
		st.ChainTaken = enrol.ChainDigest(r.Chain)

		if err := config.SaveState(d, st); err != nil {
			errs = append(errs, fmt.Errorf("the state could not record its window: %w", err))
		}
	}

	if err := config.SaveManifest(d, p.now); err != nil {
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

// heldChainDigest returns the chain digest of the credential currently stored on d,
// preferring state.json's ChainTaken when present.
func heldChainDigest(d paths.Dirs) string {
	if st, err := config.LoadState(d); err == nil && st.ChainTaken != "" {
		return st.ChainTaken
	}

	if held, _ := heldCredential(d); held != nil {
		return held.ChainDigest()
	}

	return ""
}
