package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// renewHot installs chain on what runs under cfg -- the anchor, by anchorctl renew -cred -, on
// its stdin -- as conflux renew installs one it fetched: push-renewal's hot install, but in a
// test.
var renewHot = func(ctx context.Context, d paths.Dirs, cfg *config.Config, chain []byte) error {
	ctl, err := runCtl(d)
	if err != nil {
		return err
	}

	return daemon.InstallRenewal(ctx, ctl, cfg, chain)
}

// PushRenewal is the control channel's push-renewal: a renewal of the credential the app renews,
// which the app had from the credential's issuer as the renew route answered it, installed on
// the running anchor hot, so no session drops, and then written into the stored manifest -- the
// chain, its expiry, and the issuer's bootstrap and fallback lists, as conflux's own renewal
// writes one -- so the next start runs on it. With no anchor running, as with a credential that
// expired waiting for this, the renewal is written and the anchor started on it; a machine kept
// down is left down, the renewal written for its next start. The answer is the status.
func (h controlHandler) PushRenewal(ctx context.Context, req control.Request) control.Answer {
	r, err := enrol.DecodeRenewal([]byte(req.Renewal), time.Now())
	if err != nil {
		return control.Failed(err.Error())
	}

	p, err := pushRenewal(ctx, h.d, r)
	if err != nil {
		return control.Failed(err.Error())
	}

	if !p.hot {
		since, started, err := h.sup.RestartUnlessDown(ctx)
		if err != nil {
			return control.Failed(err.Error())
		}

		if started {
			if _, err := startedWait(ctx, h.d, p.cfg, since); err != nil {
				return control.Failed(err.Error())
			}
		}
	}

	return h.Status(ctx, false)
}

// pushed is a renewal pushRenewal took: installed on the running anchor (hot), or written for
// a start to run on; and the configuration it runs under.
type pushed struct {
	hot bool
	cfg *config.Config
}

// pushRenewal takes r under the root's lock: on the running anchor, then into the stored
// manifest and the state; or, with no anchor running, into them alone.
func pushRenewal(ctx context.Context, d paths.Dirs, r enrol.Renewal) (pushed, error) {
	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return pushed{}, err
	}
	defer unlock()

	cfg, err := config.Load(d)
	if err != nil {
		return pushed{}, err
	}

	env, err := config.LoadManifest(d)
	if err != nil {
		return pushed{}, err
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return pushed{}, err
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

	hot := daemon.IsReady(d)
	if hot {
		if err := renewHot(ctx, d, cfg, r.Chain); err != nil {
			return pushed{}, fmt.Errorf("install the pushed renewal: %w", err)
		}
	}

	if err := config.SaveManifest(d, nextEnv); err != nil {
		return pushed{}, fmt.Errorf("save the pushed renewal: %w", err)
	}

	st.IssuedAt, st.NotAfter, st.LastRenewalError = next.IssuedAt(), next.NotAfter(), ""

	if err := config.SaveState(d, st); err != nil {
		return pushed{}, fmt.Errorf("record the pushed renewal: %w", err)
	}

	return pushed{hot: hot, cfg: cfg}, nil
}
