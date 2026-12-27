package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// InstallCredential is the control channel's install-credential: the identity the machine runs
// replaced, in one step, by the one in the request's manifest, which an app was issued.
//
// The manifest is checked as `conflux enrol --manifest` checks one, all before anything is
// stopped or written: one that is refused answers its typed reason, and the machine is as it
// was. Then the supervisor stops the anchor running, the configuration and the credential are
// written under the root's lock, as enrol writes them -- TUN mode, the credential's taints,
// any valid export block without local TLS file paths, and the request's settings, the state
// forgetting the identity before -- and the new anchor is started, a down withdrawn. The answer
// is the status once it is up, or why it is not.
//
// Only over a configuration install-credential wrote, or none: one an administrator installed
// -- the machine is a conflux node already -- is refused-admin-owned, asked before the anchor is
// stopped and again under the lock the write holds.
func (h controlHandler) InstallCredential(ctx context.Context, req control.Request) control.Answer {
	plan, refused := planInstall(req, time.Now())
	if refused != nil {
		return *refused
	}

	if err := appsToChange(h.d); err != nil {
		return refusedFor(err)
	}

	since, err := h.sup.ReplaceIdentity(ctx, func() error { return plan.write(h.d) })
	if err != nil {
		return refusedFor(err)
	}

	if err := startedUp(ctx, h.d, plan.cfg, since); err != nil {
		return control.Failed(err.Error())
	}

	return h.Status(ctx, false)
}

// installPlan is an install-credential request checked: the credential, and the configuration
// it is written with.
type installPlan struct {
	env config.Envelope
	cfg *config.Config
}

// planInstall checks req's manifest as `conflux enrol --manifest` checks one, at now, and the two
// settings beside it, and returns what to write, or the answer that refuses it.
func planInstall(req control.Request, now time.Time) (*installPlan, *control.Answer) {
	refuse := func(reason string, err error) (*installPlan, *control.Answer) {
		return nil, &control.Answer{Reason: reason, Detail: err.Error()}
	}

	env := config.Envelope(strings.TrimSpace(req.Manifest))
	if len(env) == 0 {
		return refuse(control.ReasonManifest, errors.New("the request carries no manifest"))
	}

	m, err := enrol.Decode(env)
	if err != nil {
		return refuse(control.ReasonManifest, err)
	}

	if !m.NotAfter().After(now) {
		return refuse(control.ReasonManifest, fmt.Errorf(
			"the credential expired %s, and anchor will not start on an expired one", describeExpiry(m.NotAfter())))
	}

	// Where and how it renews, as enrol resolves both, where conflux renews it: a scheme this
	// build does not implement, or a renewal URL no renewal could reach, is refused now. The
	// app's to renew, it is neither conflux's to reach nor to authenticate, and nothing of the
	// API is configured for it.
	var base string

	if !req.AppRenewed {
		if _, err := m.Auth(); err != nil {
			return refuse(control.ReasonTree, err)
		}

		if base, err = chooseAPIBase(m, ""); err != nil {
			return refuse(control.ReasonTree, err)
		}
	}

	compartments, err := importedTaints(m)
	if err != nil {
		return refuse(control.ReasonTaints, err)
	}

	if err := beyondTheIdentity(m); err != nil {
		return refuse(control.ReasonManifest, err)
	}

	// The request's IPv4 is the app's, and the manifest's the issuer's: a bad one of the app's is
	// no refusal of the manifest. Valid overlay IPv4 addresses and CIDR prefixes not overlapping
	// reserved ranges are accepted, matching `conflux enrol` while blocking broad non-/0 hijack
	// ranges on the non-root control channel.
	address := req.IPv4
	if address == "" {
		if address = m.IPv4(); address != "" {
			if err := parseAppOverlayIPv4(address); err != nil {
				return refuse(control.ReasonManifest, fmt.Errorf("the manifest's ipv4, %w", err))
			}
		}
	} else if err := parseAppOverlayIPv4(address); err != nil {
		return nil, new(control.Failed("ipv4: " + err.Error()))
	}

	cfg := &config.Config{
		Mode: config.ModeTUN, Taints: compartments, UseExit: req.UseExit, APIBaseURL: base,
		InstalledBy: config.InstalledByApp,
	}

	if req.AppRenewed {
		cfg.RenewedBy = config.RenewedByApp
	}
	if address != "" {
		cfg.IPv4 = &address
	}

	if err := seedAppExport(cfg, m); err != nil {
		return refuse(control.ReasonManifest, err)
	}

	// What is left of the stream fallback once its listener is refused: the peers to fall back
	// to and when, which open nothing here.
	if err := seedFallback(cfg, m); err != nil {
		return refuse(control.ReasonManifest, err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, new(control.Failed(err.Error()))
	}

	return &installPlan{env: env, cfg: cfg}, nil
}

// beyondTheIdentity refuses what a manifest would set of the machine beyond the identity, an
// overlay IPv4 address or safe CIDR prefix, and a valid export block without local TLS file
// paths, which enrol installs from root's hand but install-credential, a member's, does not: a
// stream-fallback listener on any TCP port and the name it answers for, outboundOnly policy
// lockdown, and a UDP port only root may bind (enrol.Decode already rejects malformed types for
// those fields). What it leaves the member's -- the peers dialled (bootstrap, fallbackPeers,
// fallbackAfter), a port of 1024 or above, relay and LAN discovery, overlay IPv4 CIDRs not
// overlapping reserved ranges, and export blocks without local TLS file paths (checked by
// seedAppExport) -- opens no privilege.
func beyondTheIdentity(m *enrol.Manifest) error {
	if _, ok := m.Raw("outboundOnly"); ok {
		return errors.New("the manifest sets outboundOnly, a policy only conflux enrol installs")
	}

	for _, f := range []struct {
		name, value string
	}{
		{"fallbackListen", m.FallbackListen()},
		{"fallbackDomain", m.FallbackDomain()},
		{"fallbackPath", m.FallbackPath()},
	} {
		if f.value != "" {
			return fmt.Errorf("the manifest sets %s, a listener only conflux enrol installs", f.name)
		}
	}

	if raw, ok := m.Raw("listenPort"); ok {
		var port uint16
		_ = json.Unmarshal(raw, &port) // enrol.Decode already verified listenPort is in 0..65535

		if port > 0 && port < 1024 {
			return fmt.Errorf("the manifest's listenPort, %d, is one only root may bind: an app's credential takes 1024 or above", port)
		}
	}

	return nil
}

var reservedAppIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"), // includes 255.255.255.255/32
}

// parseAppOverlayIPv4 enforces ParseOverlayIPv4 and additionally refuses masked prefixes that
// overlap reserved IPv4 ranges on the non-root control channel (e.g. 10.0.0.1/1 or 126.0.0.1/7).
func parseAppOverlayIPv4(s string) error {
	p, err := config.ParseOverlayIPv4(s)
	if err != nil {
		return err
	}

	masked := p.Masked()
	for _, r := range reservedAppIPv4 {
		if masked.Overlaps(r) {
			return fmt.Errorf("%s overlaps reserved range %s", s, r)
		}
	}

	return nil
}

// seedAppExport validates and copies an app-installed manifest's export block into cfg. It
// rejects local TLS file paths regardless of enabled (since daemon/export.go:inlined reads
// secret paths whenever export is present) and before export.Validate so path refusals take
// precedence on double-faults.
func seedAppExport(cfg *config.Config, m *enrol.Manifest) error {
	raw := m.Export()
	if len(raw) == 0 {
		return nil
	}

	var export config.Export
	if err := json.Unmarshal(raw, &export); err != nil {
		return fmt.Errorf("the manifest's export block is not one conflux understands: %w", err)
	}

	for _, f := range []struct {
		name string
		sec  *config.Secret
	}{
		{"export.caCert.path", export.CACert},
		{"export.clientCert.path", export.ClientCert},
		{"export.clientKey.path", export.ClientKey},
	} {
		if f.sec != nil && f.sec.Path != "" {
			return fmt.Errorf("the manifest's %s names a local file path, which only conflux enrol installs; use inline PEM material", f.name)
		}
	}

	if err := export.Validate(); err != nil {
		return fmt.Errorf("the manifest's export block: %w", err)
	}

	cfg.Export = &export

	return nil
}

// write puts p in place under the root's lock, as enrol does: the configuration, then the state
// forgetting the identity before, then the credential. The configuration is p's alone: nothing of
// the one it replaces is kept. A write that fails partway puts back the configuration and the
// state it found, so that the identity there is never started under the new one's.
func (p *installPlan) write(d paths.Dirs) error {
	if err := d.EnsureAll(); err != nil {
		return err
	}

	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return err
	}
	defer unlock()

	if err := appsToChange(d); err != nil {
		return err
	}

	found, err := keep(d.ConfigFile(), d.StateFile())
	if err != nil {
		return err
	}

	if err := installImported(d, p.cfg, p.env); err != nil {
		return errors.Join(err, found.restore())
	}

	return nil
}

// installImported is saveImported, but in a test.
var installImported = saveImported

// kept is files as they were, a nil one absent.
type kept map[string][]byte

// keep reads the files named, as they are now.
func keep(names ...string) (kept, error) {
	k := make(kept, len(names))

	for _, name := range names {
		b, err := os.ReadFile(name)

		switch {
		case errors.Is(err, fs.ErrNotExist):
			k[name] = nil
		case err != nil:
			return nil, err
		default:
			k[name] = b
		}
	}

	return k, nil
}

// restore puts each file back as it was kept, removing one that was absent.
func (k kept) restore() error {
	var errs []error

	for name, b := range k {
		if b == nil {
			if err := config.RemoveIfThere(name); err != nil {
				errs = append(errs, err)
			}

			continue
		}

		if err := config.WriteFileAtomic(name, b, 0o600); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// errAdminOwned is a configuration the channel will not change: an administrator's.
var errAdminOwned = errors.New("this machine's conflux configuration was installed by an administrator, " +
	"and the control channel changes only one an app installed; an administrator changes it with conflux up")

// appsToChange is nil where the channel may change d's machine -- its configuration is one
// install-credential wrote, or there is none and no credential either -- and errAdminOwned where
// an administrator's is there: a configuration without the mark, one that cannot be read as
// the app's, or a credential with no configuration beside it.
func appsToChange(d paths.Dirs) error {
	cfg, err := config.Load(d)

	return appsLoaded(d, cfg, err)
}

// appsLoaded is appsToChange on the configuration config.Load already gave, cfg or err.
func appsLoaded(d paths.Dirs, cfg *config.Config, err error) error {
	switch {
	case err == nil && cfg.AppInstalled():
		return nil
	case errors.Is(err, fs.ErrNotExist) && !config.HasManifest(d):
		return nil
	}

	return errAdminOwned
}

// refusedFor is the answer for err: refused-admin-owned for errAdminOwned, failed otherwise.
func refusedFor(err error) control.Answer {
	if errors.Is(err, errAdminOwned) {
		return control.Answer{Reason: control.ReasonAdminOwned, Detail: err.Error()}
	}

	return control.Failed(err.Error())
}

// Exit is the control channel's exit: whether the machine sends its internet traffic over the
// overlay (--use-exit), set in the app's configuration, everything else in it kept, under the
// root's lock, and the anchor started again on it; the answer is the status once it is up. A
// machine kept down is left down, the setting written for its next start. Only the app's
// configuration is changed: an administrator's is refused-admin-owned, and none not-configured.
func (h controlHandler) Exit(ctx context.Context, on bool) control.Answer {
	cfg, err := setExit(h.d, on)

	switch {
	case errors.Is(err, fs.ErrNotExist):
		return control.Answer{Reason: control.ReasonNotConfigured, Detail: noConfiguration}
	case err != nil:
		return refusedFor(err)
	}

	since, started, err := h.sup.RestartUnlessDown(ctx)
	if err != nil {
		return control.Failed(err.Error())
	}

	if started {
		if err := startedUp(ctx, h.d, cfg, since); err != nil {
			return control.Failed(err.Error())
		}
	}

	return h.Status(ctx, false)
}

// setExit sets useExit in d's configuration, under the root's lock, where it is the app's, and
// returns it; fs.ErrNotExist where there is none.
func setExit(d paths.Dirs, on bool) (*config.Config, error) {
	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return nil, err
	}
	defer unlock()

	cfg, err := config.Load(d)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	if err := appsLoaded(d, cfg, err); err != nil {
		return nil, err
	}

	cfg.UseExit = on

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, config.Save(d, cfg)
}
