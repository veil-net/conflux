package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// renewedHot stands in for the running anchor's anchorctl renew: each chain it is handed, and
// what it answers -- the anchor's refusal, the observer's beside it, and gone, an anchord that
// holds no anchor though the marker says one runs -- and during, set, run as anchor takes it.
type renewedHot struct {
	chains      [][]byte
	err         error
	observerErr error
	gone        bool
	worksUntil  time.Time
	during      func()
}

// renewingHot has the handler's hot renewals go to a stand-in for the test.
func renewingHot(t *testing.T) *renewedHot {
	t.Helper()

	r := &renewedHot{}
	was := renewHot
	t.Cleanup(func() { renewHot = was })

	renewHot = func(_ context.Context, _ paths.Dirs, _ *config.Config, chain []byte) (daemon.Pushed, error) {
		r.chains = append(r.chains, chain)

		if r.during != nil {
			r.during()
		}

		if r.gone {
			return daemon.Pushed{}, nil
		}

		return daemon.Pushed{Renewed: anchorctl.Renewed{Ran: true, WorksUntil: r.worksUntil}, ObserverErr: r.observerErr}, r.err
	}

	return r
}

// renewalOf is the renew route's answer for chain, expiring at notAfter, with a bootstrap list.
func renewalOf(t *testing.T, chain string, notAfter time.Time, bootstrap ...string) string {
	t.Helper()

	b, err := json.Marshal(map[string]any{
		"chain": base64.StdEncoding.EncodeToString([]byte(chain)), "notAfter": notAfter.UTC().Format(time.RFC3339),
		"bootstrap": bootstrap,
	})
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// stored is the credential on disk, and the state beside it.
func storedCredential(t *testing.T, d paths.Dirs) (*enrol.Manifest, *config.State) {
	t.Helper()

	env, err := config.LoadManifest(d)
	if err != nil {
		t.Fatal(err)
	}

	m, err := enrol.Decode(env)
	if err != nil {
		t.Fatal(err)
	}

	st, err := config.LoadState(d)
	if err != nil {
		t.Fatal(err)
	}

	return m, st
}

// chainOf is m's chain, decoded.
func chainOf(t *testing.T, m *enrol.Manifest) string {
	t.Helper()

	env, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}

	doc, err := base64.StdEncoding.DecodeString(string(env))
	if err != nil {
		t.Fatal(err)
	}

	var raw struct{ Chain string }
	if err := json.Unmarshal(doc, &raw); err != nil {
		t.Fatal(err)
	}

	b, err := base64.StdEncoding.DecodeString(raw.Chain)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// appRenewedMachine is a handler over the stand-in supervisor on a machine the app installed a
// Kyber Veil credential on, the app's to renew, expiring in an hour, its anchor running.
func appRenewedMachine(t *testing.T) (controlHandler, paths.Dirs, *[]string) {
	t.Helper()

	h, d, asked := channelSwaps(t)

	// Expiring in an hour, so a renewal a test pushes is later than the credential held.
	doc := strings.Replace(betaDoc, `"notAfter": "2126-10-03T11:25:49.000Z"`,
		`"notAfter": "`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"`, 1)

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(doc), UseExit: true, AppRenewed: true,
	}); !a.OK {
		t.Fatalf("install-credential answered %+v", a)
	}

	// The root's lock is free once it is answered: one left held would hang the next push.
	unlock, ok, err := flock.TryAcquire(d.LockFile())
	if err != nil || !ok {
		t.Fatalf("the root's lock is held once install-credential is answered: %v, %v", ok, err)
	}

	unlock()

	*asked = nil

	return h, d, asked
}

// TestAPushedRenewalIsInstalledHot: push-renewal hands the chain of the renew route's answer to
// the running anchor (anchorctl renew -cred -, on stdin) and asks the supervisor nothing, so no
// session drops; the chain, its expiry and the issuer's bootstrap list are then written into the
// stored manifest, the identity as it was, and the state records the new window, so the next
// start runs on it. With no anchor running -- an expired credential waiting for its renewal --
// the renewal is written and the anchor started on it.
func TestAPushedRenewalIsInstalledHot(t *testing.T) {
	h, d, asked := appRenewedMachine(t)
	hot := renewingHot(t)

	before, st := storedCredential(t, d)
	notAfter := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)

	// A failure recorded before is no longer one once the app's renewal is in.
	st.LastRenewalError = "a failure from before"
	if err := config.SaveState(d, st); err != nil {
		t.Fatal(err)
	}

	a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "the renewed chain", notAfter, "seed.example:4700"),
	})
	if !a.OK || a.Status == nil {
		t.Fatalf("a push answered %+v", a)
	}

	if len(hot.chains) != 1 || string(hot.chains[0]) != "the renewed chain" {
		t.Errorf("the running anchor was handed %q", hot.chains)
	}

	if _, st := storedCredential(t, d); st.ChainTaken != enrol.ChainDigest([]byte("the renewed chain")) {
		t.Errorf("the state records the chain anchor took as %q", st.ChainTaken)
	}

	if len(*asked) != 0 {
		t.Errorf("a hot renewal asked the supervisor %q", *asked)
	}

	m, st := storedCredential(t, d)
	if chainOf(t, m) != "the renewed chain" || !m.NotAfter().Equal(notAfter) ||
		!slices.Equal(m.Bootstrap(), []string{"seed.example:4700"}) || m.Holding() != before.Holding() {
		t.Errorf("the stored credential after a push: chain %q, notAfter %s, bootstrap %q, holding %q",
			chainOf(t, m), m.NotAfter(), m.Bootstrap(), m.Holding())
	}

	if !st.NotAfter.Equal(notAfter) || st.LastRenewalError != "" {
		t.Errorf("the state records the window to %s, want %s, and the failure %q", st.NotAfter, notAfter, st.LastRenewalError)
	}

	// The observer beside the anchor refusing it: the anchor runs on it, so it is written, and
	// the answer says the observer refused it.
	hot.observerErr = errors.New("anchorctl observe -cred -: refused")

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain the observer refused", notAfter.Add(10*time.Minute)),
	}); a.Reason != control.ReasonFailed || !strings.Contains(a.Detail, "observer") {
		t.Errorf("a push the observer refused answered %+v, want failed naming the observer", a)
	}

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain the observer refused" || len(*asked) != 0 {
		t.Errorf("a push the anchor took and the observer refused: stored %q, the supervisor asked %q", chainOf(t, m), *asked)
	}

	hot.observerErr = nil

	// A marker left by an anchor that has gone: nothing took it, so it is started on.
	hot.gone = true

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain for an anchor gone", notAfter.Add(20*time.Minute)),
	}); !a.OK || !slices.Equal(*asked, []string{"restart"}) {
		t.Errorf("a push to an anchor gone answered %+v, the supervisor asked %q, want a restart", a, *asked)
	}

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain for an anchor gone" {
		t.Errorf("a push to an anchor gone left the stored chain %q", chainOf(t, m))
	}

	hot.gone, *asked = false, nil

	// Nothing running: written, and the anchor started on it.
	if err := daemon.ClearReady(d); err != nil {
		t.Fatal(err)
	}

	hot.chains = nil

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain for a stopped anchor", notAfter.Add(time.Hour)),
	}); !a.OK {
		t.Fatalf("a push with nothing running answered %+v", a)
	}

	if len(hot.chains) != 0 {
		t.Errorf("with nothing running, anchorctl renew was asked %q", hot.chains)
	}

	if !slices.Equal(*asked, []string{"restart"}) {
		t.Errorf("with nothing running, the supervisor was asked %q, want a restart", *asked)
	}

	// Written for the start, and the state's window left to the start that takes it.
	if m, st := storedCredential(t, d); chainOf(t, m) != "a chain for a stopped anchor" || !st.NotAfter.Equal(notAfter.Add(10*time.Minute)) {
		t.Errorf("with nothing running, the stored chain is %q and the state's window ends %s, want the one anchor took",
			chainOf(t, m), st.NotAfter)
	}

	// Kept down: written, and left down, as exit leaves it, nothing waited for.
	if err := daemon.MarkDown(d); err != nil {
		t.Fatal(err)
	}

	*asked = nil
	startedWait = func(context.Context, paths.Dirs, *config.Config, time.Time) (anchorctl.Status, error) {
		t.Error("a push to a machine kept down waited for a start")

		return anchorctl.Status{}, nil
	}

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain for a machine kept down", notAfter.Add(2*time.Hour)),
	}); !a.OK || !daemon.IsDown(d) {
		t.Fatalf("a push to a machine kept down answered %+v, kept down %v", a, daemon.IsDown(d))
	}

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain for a machine kept down" {
		t.Errorf("on a machine kept down, the stored chain is %q", chainOf(t, m))
	}

	// Root's status names the chain anchor last took, and the renewal waiting for the next start.
	out, _ := captureUI(t)
	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	_, st = storedCredential(t, d)
	held, err := heldCredential(d)
	reportCredentialWith(cfg, st, held, err)

	if want := "pushed for the next start, valid until " + notAfter.Add(2*time.Hour).Format(time.RFC3339); !strings.Contains(out.String(), want) {
		t.Errorf("root's status on a machine kept down says:\n%s\nwant %q", out, want)
	}

	if !slices.Equal(*asked, []string{"restart"}) {
		t.Errorf("a push to a machine kept down asked the supervisor %q, want the restart that starts nothing", *asked)
	}
}

// TestAnEarlierRenewalIsRefused: a renewal expiring before the credential anchor last took --
// replayed, or arriving after a later one -- is refused-chain, saying so, and the machine left as
// it was, whether the anchor runs or not; the same renewal again, an app's retry, is taken, and
// so is one expiring before a chain written for a start that has not come, as on a machine kept
// down, which the state's window, the chain anchor took, never records.
func TestAnEarlierRenewalIsRefused(t *testing.T) {
	h, d, asked := appRenewedMachine(t)
	hot := renewingHot(t)
	captureUI(t)

	later := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	push := func(chain string, notAfter time.Time) control.Answer {
		return h.PushRenewal(t.Context(), control.Request{Op: control.OpPushRenewal, Renewal: renewalOf(t, chain, notAfter)})
	}

	if a := push("the later chain", later); !a.OK {
		t.Fatalf("a push answered %+v", a)
	}

	earlier := func() {
		if a := push("an earlier chain", later.Add(-time.Hour)); a.Reason != control.ReasonChain ||
			!strings.Contains(a.Detail, "before the credential anchor last took") {
			t.Errorf("an earlier renewal answered %+v, want refused-chain saying it expires before", a)
		}
	}

	unchangedBy(t, d, asked, hot, earlier)

	if a := push("the later chain", later); !a.OK {
		t.Errorf("the same renewal again answered %+v", a)
	}

	// Nothing running, as after a down or a reboot: refused all the same.
	if err := daemon.ClearReady(d); err != nil {
		t.Fatal(err)
	}

	unchangedBy(t, d, asked, hot, earlier)

	// Kept down: a chain written for the next start is not one anchor took, so a renewal expiring
	// before it, but after the one anchor took, is taken.
	if err := daemon.MarkDown(d); err != nil {
		t.Fatal(err)
	}

	if a := push("a chain for the next start", later.Add(2*time.Hour)); !a.OK {
		t.Fatalf("a push to a machine kept down answered %+v", a)
	}

	if a := push("a chain expiring before it", later.Add(time.Hour)); !a.OK {
		t.Errorf("a renewal expiring before a chain anchor never took answered %+v", a)
	}

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain expiring before it" || !m.NotAfter().Equal(later.Add(time.Hour)) {
		t.Errorf("the stored chain is %q, expiring %s, want its own expiry, %s", chainOf(t, m), m.NotAfter(), later.Add(time.Hour))
	}
}

// TestPushesAreTakenOneAtATime: a push that meets another under way -- its start included -- is
// answered refused-busy at once, the machine as it was, rather than queued, so that neither is answered
// in the other's words, nor taken back to a chain no anchor checked, and waiting pushes never
// hold the places members' start and down are served in; and one read as the supervisor stops
// writes nothing.
func TestPushesAreTakenOneAtATime(t *testing.T) {
	h, d, asked := appRenewedMachine(t)
	hot := renewingHot(t)
	captureUI(t)

	push := func(ctx context.Context, chain string) control.Answer {
		return h.PushRenewal(ctx, control.Request{
			Op: control.OpPushRenewal, Renewal: renewalOf(t, chain, time.Now().Add(24*time.Hour)),
		})
	}

	underWay := func() {
		answered := make(chan control.Answer, 1)
		go func() { answered <- push(t.Context(), "a chain pushed meanwhile") }()

		select {
		case a := <-answered:
			if a.Reason != control.ReasonBusy || a.Detail == "" {
				t.Errorf("a push meeting another answered %+v, want %s with a detail", a, control.ReasonBusy)
			}
		case <-time.After(10 * time.Second):
			t.Error("a push meeting another queued behind it")
		}
	}

	// Nothing running: the first push waits for the start it asked for, and holds its place.
	if err := daemon.ClearReady(d); err != nil {
		t.Fatal(err)
	}

	waiting, release := make(chan struct{}), make(chan struct{})
	var released sync.Once
	t.Cleanup(func() { released.Do(func() { close(release) }) })

	startedWait = func(context.Context, paths.Dirs, *config.Config, time.Time) (anchorctl.Status, error) {
		close(waiting)
		<-release

		return anchorctl.Status{}, nil
	}

	done := make(chan control.Answer, 1)
	go func() { done <- push(t.Context(), "the first chain") }()

	select {
	case <-waiting:
	case <-time.After(10 * time.Second):
		t.Fatal("the first push never waited for its start")
	}

	unchangedBy(t, d, asked, hot, underWay)
	released.Do(func() { close(release) })

	select {
	case a := <-done:
		if !a.OK {
			t.Errorf("the first push answered %+v", a)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the first push never answered")
	}

	startedWait = func(context.Context, paths.Dirs, *config.Config, time.Time) (anchorctl.Status, error) {
		return anchorctl.Status{}, nil
	}

	// One read as the supervisor stops: nothing written, nothing asked.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	unchangedBy(t, d, asked, hot, func() {
		if a := push(ctx, "a chain pushed as the supervisor stops"); a.OK {
			t.Errorf("a push as the supervisor stops answered %+v", a)
		}
	})
}

// unchangedBy is whether push, given the machine d as it is now, leaves its credential, its
// state and its configuration as they were, and asks the supervisor and the running anchor
// nothing: what every refusal of a push holds to.
func unchangedBy(t *testing.T, d paths.Dirs, asked *[]string, hot *renewedHot, push func()) {
	t.Helper()

	files := func() []string {
		var out []string

		for _, f := range []string{d.ManifestFile(), d.StateFile(), d.ConfigFile()} {
			b, _ := os.ReadFile(f)
			out = append(out, string(b))
		}

		return out
	}

	before, n, chains := files(), len(*asked), len(hot.chains)

	push()

	if !slices.Equal(files(), before) {
		t.Error("the refusal changed the credential, the state or the configuration")
	}

	if len(*asked) != n || len(hot.chains) != chains {
		t.Errorf("the refusal asked the supervisor %q and the anchor %q", (*asked)[n:], hot.chains[chains:])
	}
}

// TestAPushIsRefusedForAConfluxRenewedCredential: a push renews only a credential the app renews.
// One conflux renews itself -- installed by install-credential without appRenewed -- is never
// overwritten from outside: refused-not-app-renewed. An administrator's configuration, or a
// credential with none beside it, is refused-admin-owned, and a machine with nothing configured
// is not-configured. Each asks the running anchor and the supervisor nothing, and leaves the
// machine as it was.
func TestAPushIsRefusedForAConfluxRenewedCredential(t *testing.T) {
	h, d, asked := channelSwaps(t)
	hot := renewingHot(t)
	captureUI(t)

	push := func(want string) func() {
		return func() {
			t.Helper()

			if a := h.PushRenewal(t.Context(), control.Request{
				Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain", time.Now().Add(24*time.Hour)),
			}); a.OK || a.Reason != want || a.Detail == "" {
				t.Errorf("a push answered %+v, want %s with a detail", a, want)
			}
		}
	}

	unchangedBy(t, d, asked, hot, push(control.ReasonNotConfigured))

	// The app's configuration, but conflux's credential to renew.
	if a := h.InstallCredential(t.Context(), control.Request{Op: control.OpInstallCredential, Manifest: b64(alphaDoc)}); !a.OK {
		t.Fatal(a)
	}

	unchangedBy(t, d, asked, hot, push(control.ReasonNotAppRenewed))

	// Whatever the renewal: the credential is not the app's to renew, before the renewal is read.
	unchangedBy(t, d, asked, hot, func() {
		if a := h.PushRenewal(t.Context(), control.Request{
			Op: control.OpPushRenewal, Renewal: `{"chain":"not base64!","notAfter":"2127-01-01T00:00:00Z"}`,
		}); a.Reason != control.ReasonNotAppRenewed {
			t.Errorf("a push of no renewal to a credential conflux renews answered %+v, want %s", a, control.ReasonNotAppRenewed)
		}
	})

	// An administrator's, as conflux enrol leaves one, even with the app's renewal mark left in it.
	if err := os.Remove(d.ConfigFile()); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(d.ManifestFile()); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "manifest.b64")
	if err := os.WriteFile(path, []byte(b64(alphaDoc)), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	cfg.RenewedBy = config.RenewedByApp
	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	unchangedBy(t, d, asked, hot, push(control.ReasonAdminOwned))

	// A credential with no configuration beside it.
	if err := os.Remove(d.ConfigFile()); err != nil {
		t.Fatal(err)
	}

	unchangedBy(t, d, asked, hot, push(control.ReasonAdminOwned))
}

// TestAPushForAnotherIdentityIsRefused: a renewal that is no renewal of the credential held is
// refused-chain, with the detail saying why, and the machine left as it was: one that is not the
// route's answer -- a chain not base64, an expiry passed -- before the anchor is asked anything;
// one the running anchor refuses, for another AnchorID, other taints or another tree, in
// anchor's own words, before anything is written; one it could not be asked about is failed, and
// nothing written. With no anchor running, a renewal anchor refuses the start on is taken back,
// the credential put back, the state as it was, and the anchor started again on it; a start
// refused for anything else, or that fails with no refusal, keeps it, and answers failed.
func TestAPushForAnotherIdentityIsRefused(t *testing.T) {
	h, d, asked := appRenewedMachine(t)
	hot := renewingHot(t)
	captureUI(t)

	refusedChain := func(renewal, detail string) func() {
		return func() {
			t.Helper()

			if a := h.PushRenewal(t.Context(), control.Request{Op: control.OpPushRenewal, Renewal: renewal}); a.OK ||
				a.Reason != control.ReasonChain || !strings.Contains(a.Detail, detail) {
				t.Errorf("a push answered %+v, want %s saying %q", a, control.ReasonChain, detail)
			}
		}
	}

	unchangedBy(t, d, asked, hot, refusedChain(`{"chain":"not base64!","notAfter":"2127-01-01T00:00:00Z"}`, "base64"))
	unchangedBy(t, d, asked, hot, refusedChain(renewalOf(t, "a chain", time.Now().Add(-time.Hour)), "has passed"))

	// The running anchor's refusal, in its words: asked, and nothing written.
	before, _ := os.ReadFile(d.ManifestFile())

	for words, stderr := range map[string]string{
		"names a different anchor": "anchorctl: cred: anchor: the realm credential was refused: " +
			"realm: credential names a different anchor",
		"names a different realm path": "anchorctl: anchor: the replacement credential names a different realm path; " +
			"re-delegating an anchor is a restart, not a renewal",
		"does not grant this anchor's taints": "anchorctl: anchor: the realm credential does not grant this anchor's taints; " +
			"moving an anchor's compartments is a restart, not a renewal",
	} {
		hot.err = &anchorctl.Error{Args: anchorctl.RenewArgs(), Stderr: stderr}

		refusedChain(renewalOf(t, "another anchor's chain", time.Now().Add(24*time.Hour)), words)()

		if after, _ := os.ReadFile(d.ManifestFile()); string(after) != string(before) {
			t.Errorf("a chain the running anchor refused (%s) was written", words)
		}
	}

	// One the anchor could not be asked about is no refusal of the chain, and nothing is written.
	for _, err := range []error{
		errors.New("the anchorctl beside the anchor could not be run"),
		&anchorctl.Error{Args: anchorctl.RenewArgs(), Stderr: "anchorctl: connection error: dial unix: connection refused\n" +
			"  is anchord running on that socket, and can it reach the peer?"},
	} {
		hot.err = err

		if a := h.PushRenewal(t.Context(), control.Request{
			Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain", time.Now().Add(24*time.Hour)),
		}); a.Reason != control.ReasonFailed {
			t.Errorf("a push the anchor could not be asked about (%v) answered %+v, want failed", err, a)
		}

		if after, _ := os.ReadFile(d.ManifestFile()); string(after) != string(before) {
			t.Errorf("a chain the anchor could not be asked about (%v) was written", err)
		}
	}

	// Nothing running: the start refused on the renewal takes it back. First a chain the anchor
	// took, so the state's window is one to keep.
	hot.err = nil

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "the chain the anchor took", time.Now().Add(12*time.Hour)),
	}); !a.OK {
		t.Fatalf("a push the anchor took answered %+v", a)
	}

	before, _ = os.ReadFile(d.ManifestFile())

	if err := daemon.ClearReady(d); err != nil {
		t.Fatal(err)
	}

	_, st := storedCredential(t, d)
	st.LastRenewalError = "a failure from before"

	if err := config.SaveState(d, st); err != nil {
		t.Fatal(err)
	}

	held, heldUntil := string(before), st.NotAfter
	if heldUntil.IsZero() {
		t.Fatal("no window recorded for the chain the anchor took")
	}

	refusing := func(why string) {
		startedWait = func(_ context.Context, d paths.Dirs, _ *config.Config, since time.Time) (anchorctl.Status, error) {
			why := errors.New(why)

			return anchorctl.Status{}, errors.Join(daemon.MarkRefused(d, since, why), why)
		}
	}

	refusing("anchorctl start: anchorctl: start: anchor: the realm credential was refused: " +
		"realm: credential names a different anchor; " + daemon.ErrRenewedByApp.Error())

	*asked = nil

	refusedChain(renewalOf(t, "a chain anchor will not start on", time.Now().Add(24*time.Hour)), "names a different anchor")()

	if after, _ := os.ReadFile(d.ManifestFile()); string(after) != held {
		t.Error("a renewal the start was refused on was kept")
	}

	if _, st := storedCredential(t, d); !st.NotAfter.Equal(heldUntil) || st.LastRenewalError != "a failure from before" {
		t.Errorf("the state records the window to %s and the failure %q after a refused renewal, want %s and the one before",
			st.NotAfter, st.LastRenewalError, heldUntil)
	}

	// Started again on the credential put back, as it was before the push.
	if !slices.Equal(*asked, []string{"restart", "restart"}) {
		t.Errorf("a renewal the start was refused on asked the supervisor %q, want a restart on it and one on the "+
			"credential put back", *asked)
	}

	// A credential written since the push -- another push, say -- is somebody else's: not put back
	// over, and nothing started again on it.
	startedWait = func(_ context.Context, d paths.Dirs, _ *config.Config, since time.Time) (anchorctl.Status, error) {
		if err := config.SaveManifest(d, config.Envelope(held)); err != nil {
			t.Fatal(err)
		}

		why := errors.New("anchorctl start: anchorctl: start: anchor: the realm credential was refused")

		return anchorctl.Status{}, errors.Join(daemon.MarkRefused(d, since, why), why)
	}

	*asked = nil

	refusedChain(renewalOf(t, "a chain replaced while it started", time.Now().Add(24*time.Hour)), "was refused")()

	if !slices.Equal(*asked, []string{"restart"}) {
		t.Errorf("a renewal replaced since the push asked the supervisor %q, want only the restart on it", *asked)
	}

	// A start refused for something other than the credential keeps it, and answers failed.
	refusing("anchord will not start with this configuration: tundev: creating conflux0: device or resource busy")

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain the host refused a start on", time.Now().Add(24*time.Hour)),
	}); a.Reason != control.ReasonFailed {
		t.Errorf("a start refused for the host answered %+v, want failed", a)
	}

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain the host refused a start on" {
		t.Errorf("a renewal whose start the host refused was taken back: %q", chainOf(t, m))
	}

	// A start that fails with nothing refused -- still coming up -- keeps it, though a refusal of
	// a credential is on record from a start before this one.
	startedWait = func(_ context.Context, d paths.Dirs, _ *config.Config, since time.Time) (anchorctl.Status, error) {
		why := errors.New("anchorctl start: anchorctl: start: anchor: the realm credential was refused")
		if err := daemon.MarkRefused(d, since.Add(-time.Minute), why); err != nil {
			t.Fatal(err)
		}

		return anchorctl.Status{}, errors.New("the anchor did not come up within 90s")
	}

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain slow to start on", time.Now().Add(24*time.Hour)),
	}); a.Reason != control.ReasonFailed {
		t.Errorf("a start that failed with nothing refused answered %+v, want failed", a)
	}

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain slow to start on" {
		t.Errorf("a renewal whose start failed with nothing refused was taken back: %q", chainOf(t, m))
	}
}

// TestTheExpiryIsAnchorsReadingOfTheChain: the window a push records is the one anchor reads in
// the chain it took, hot, from anchorctl renew, over the notAfter the app stated, so a renewal
// stating an expiry far past its chain's never holds the next one to it. With nothing running
// the start reads it (TestAStartRecordsTheWindowOfTheChainItTook).
func TestTheExpiryIsAnchorsReadingOfTheChain(t *testing.T) {
	h, d, _ := appRenewedMachine(t)
	hot := renewingHot(t)

	own := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	stated := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

	push := func(chain string, notAfter time.Time) control.Answer {
		return h.PushRenewal(t.Context(), control.Request{Op: control.OpPushRenewal, Renewal: renewalOf(t, chain, notAfter)})
	}

	hot.worksUntil = own

	if a := push("a chain stating far too much", stated); !a.OK {
		t.Fatalf("a push answered %+v", a)
	}

	if m, st := storedCredential(t, d); !m.NotAfter().Equal(own) || !st.NotAfter.Equal(own) {
		t.Errorf("hot, the stored expiry is %s and the state's %s, want anchor's reading, %s", m.NotAfter(), st.NotAfter, own)
	}

	// The next renewal is held to the chain's own expiry, not the one stated.
	hot.worksUntil = time.Time{}

	if a := push("the next chain", own.Add(time.Hour)); !a.OK {
		t.Errorf("a renewal after the chain's own expiry answered %+v", a)
	}

	// One stating less than its chain holds is held to anchor's reading of it; pushed again, an
	// app's retry, it is the same renewal, and taken.
	hot.worksUntil = own.Add(3 * time.Hour)

	for range 2 {
		if a := push("a chain stating too little", own.Add(2*time.Hour)); !a.OK {
			t.Errorf("a renewal stating less than its chain holds, pushed again, answered %+v", a)
		}
	}

	// Nothing running, the start reads it (bringUp; TestAStartRecordsTheWindowOfTheChainItTook).
}

// TestATakenPushThatCannotBeWrittenSaysSo: a renewal the running anchor took is recorded in the
// state's window first, which the next push is held to, so that a manifest that cannot then be
// written leaves the machine held to the chain it runs on; and the answer says anchor took it.
func TestATakenPushThatCannotBeWrittenSaysSo(t *testing.T) {
	h, d, _ := appRenewedMachine(t)
	hot := renewingHot(t)

	notAfter := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)

	// The manifest's place taken by a directory once it is read, so its write fails.
	hot.during = func() {
		if err := os.Remove(d.ManifestFile()); err != nil {
			t.Fatal(err)
		}

		if err := os.MkdirAll(filepath.Join(d.ManifestFile(), "in the way"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain that cannot be written", notAfter),
	})
	if a.OK || a.Reason != control.ReasonFailed ||
		!strings.Contains(a.Detail, "the running anchor took the pushed renewal, but") ||
		!strings.Contains(a.Detail, "could not be written") {
		t.Errorf("a push taken but not written answered %+v", a)
	}

	if st, err := config.LoadState(d); err != nil || !st.NotAfter.Equal(notAfter) {
		t.Errorf("the state's window ends %v (%v), want the chain anchor took, %s", st.NotAfter, err, notAfter)
	}
}

// TestARetryNeverMovesTheExpiryBack: the same chain pushed again is a retry only where the stored
// manifest is the chain anchor last took, or one no older than it, and never records an expiry
// earlier than the one held:
// a retry stating less, kept down, keeps the expiry; and an older chain the manifest still holds,
// because the write of a later one anchor took failed, is refused, not installed again.
func TestARetryNeverMovesTheExpiryBack(t *testing.T) {
	t.Run("stating less", func(t *testing.T) {
		h, d, _ := appRenewedMachine(t)
		hot := renewingHot(t)

		stated := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
		hot.worksUntil = stated.Add(3 * time.Hour)

		push := func(notAfter time.Time) control.Answer {
			return h.PushRenewal(t.Context(), control.Request{
				Op: control.OpPushRenewal, Renewal: renewalOf(t, "the chain", notAfter),
			})
		}

		if a := push(stated); !a.OK {
			t.Fatalf("a push answered %+v", a)
		}

		if err := errors.Join(daemon.ClearReady(d), daemon.MarkDown(d)); err != nil {
			t.Fatal(err)
		}

		if a := push(time.Now().Add(2 * time.Minute)); !a.OK {
			t.Fatalf("a retry stating less answered %+v", a)
		}

		if m, _ := storedCredential(t, d); !m.NotAfter().Equal(hot.worksUntil) {
			t.Errorf("a retry stating less left the stored expiry %s, want the one held, %s", m.NotAfter(), hot.worksUntil)
		}
	})

	// A chain written for a start that has not come, pushed again stating less, keeps the
	// manifest's expiry.
	t.Run("kept down, never taken", func(t *testing.T) {
		h, d, _ := appRenewedMachine(t)
		renewingHot(t)

		push := func(chain string, notAfter time.Time) control.Answer {
			return h.PushRenewal(t.Context(), control.Request{Op: control.OpPushRenewal, Renewal: renewalOf(t, chain, notAfter)})
		}

		// A window anchor took first, so the retry below states less than it.
		window := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
		if a := push("the chain anchor took", window); !a.OK {
			t.Fatalf("a push answered %+v", a)
		}

		if err := errors.Join(daemon.ClearReady(d), daemon.MarkDown(d)); err != nil {
			t.Fatal(err)
		}

		stated := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)

		if a := push("a chain for the next start", stated); !a.OK {
			t.Fatalf("a push to a machine kept down answered %+v", a)
		}

		if a := push("a chain for the next start", window.Add(-time.Hour)); !a.OK {
			t.Fatalf("a retry stating less than the window answered %+v", a)
		}

		if m, _ := storedCredential(t, d); !m.NotAfter().Equal(stated) {
			t.Errorf("a retry stating less left the stored expiry %s, want the one written, %s", m.NotAfter(), stated)
		}
	})

	// The chain anchor took, pushed again stating more than anchor read, is held to the reading:
	// the word never replaces anchor's reading of a chain it took.
	t.Run("stating more", func(t *testing.T) {
		h, d, _ := appRenewedMachine(t)
		hot := renewingHot(t)
		captureUI(t)

		stated := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
		hot.worksUntil = stated.Add(-3 * time.Hour)

		push := func() control.Answer {
			return h.PushRenewal(t.Context(), control.Request{
				Op: control.OpPushRenewal, Renewal: renewalOf(t, "the chain", stated),
			})
		}

		if a := push(); !a.OK {
			t.Fatalf("a push answered %+v", a)
		}

		if err := errors.Join(daemon.ClearReady(d), daemon.MarkDown(d)); err != nil {
			t.Fatal(err)
		}

		if a := push(); !a.OK {
			t.Fatalf("a retry stating more answered %+v", a)
		}

		m, st := storedCredential(t, d)
		if !m.NotAfter().Equal(hot.worksUntil) {
			t.Errorf("a retry stating more left the stored expiry %s, want anchor's reading, %s", m.NotAfter(), hot.worksUntil)
		}

		cfg, err := config.Load(d)
		if err != nil {
			t.Fatal(err)
		}

		out, _ := captureUI(t)
		reportCredentialWith(cfg, st, m, nil)

		if strings.Contains(out.String(), "pushed for the next start") {
			t.Errorf("root's status names the chain anchor took as waiting:\n%s", out)
		}
	})

	t.Run("an older chain the manifest kept", func(t *testing.T) {
		h, d, _ := appRenewedMachine(t)
		hot := renewingHot(t)

		push := func(chain string, notAfter time.Time) control.Answer {
			return h.PushRenewal(t.Context(), control.Request{Op: control.OpPushRenewal, Renewal: renewalOf(t, chain, notAfter)})
		}

		older := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
		if a := push("the older chain", older); !a.OK {
			t.Fatalf("a push answered %+v", a)
		}

		kept, err := os.ReadFile(d.ManifestFile())
		if err != nil {
			t.Fatal(err)
		}

		// The later chain is taken hot, and its write fails.
		hot.during = func() {
			if err := os.Remove(d.ManifestFile()); err != nil {
				t.Fatal(err)
			}

			if err := os.MkdirAll(filepath.Join(d.ManifestFile(), "in the way"), 0o700); err != nil {
				t.Fatal(err)
			}
		}

		if a := push("the later chain", older.Add(10*24*time.Hour)); a.OK {
			t.Fatalf("a push whose write failed answered %+v", a)
		}

		hot.during = nil

		if err := os.RemoveAll(d.ManifestFile()); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(d.ManifestFile(), kept, 0o600); err != nil {
			t.Fatal(err)
		}

		handed := len(hot.chains)

		if a := push("the older chain", older); a.Reason != control.ReasonChain {
			t.Errorf("the older chain the manifest kept, pushed again, answered %+v, want %s", a, control.ReasonChain)
		}

		if len(hot.chains) != handed {
			t.Errorf("the older chain was handed to the running anchor again: %q", hot.chains[handed:])
		}
	})
}

// TestAnOlderChainIsRefusedWhereTheStateWasNotWritten: a chain the running anchor took whose
// state's window could not be written leaves the manifest holding it, and the next push is held to
// that too: the chain before it, pushed again, is refused, not installed on the anchor running a
// later one.
func TestAnOlderChainIsRefusedWhereTheStateWasNotWritten(t *testing.T) {
	h, d, _ := appRenewedMachine(t)
	hot := renewingHot(t)

	push := func(chain string, notAfter time.Time) control.Answer {
		return h.PushRenewal(t.Context(), control.Request{Op: control.OpPushRenewal, Renewal: renewalOf(t, chain, notAfter)})
	}

	older := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
	if a := push("the older chain", older); !a.OK {
		t.Fatalf("a push answered %+v", a)
	}

	kept, err := os.ReadFile(d.StateFile())
	if err != nil {
		t.Fatal(err)
	}

	// The later chain is taken hot, and the state's write fails.
	hot.during = func() {
		if err := os.Remove(d.StateFile()); err != nil {
			t.Fatal(err)
		}

		if err := os.MkdirAll(filepath.Join(d.StateFile(), "in the way"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if a := push("the later chain", older.Add(10*24*time.Hour)); a.OK {
		t.Fatalf("a push whose state was not written answered %+v", a)
	}

	hot.during = nil

	if err := os.RemoveAll(d.StateFile()); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(d.StateFile(), kept, 0o600); err != nil {
		t.Fatal(err)
	}

	handed := len(hot.chains)

	if a := push("the older chain", older); a.Reason != control.ReasonChain {
		t.Errorf("the older chain, pushed again, answered %+v, want %s", a, control.ReasonChain)
	}

	if len(hot.chains) != handed {
		t.Errorf("the older chain was handed to the anchor running a later one: %q", hot.chains[handed:])
	}
}

// TestTheChainAnchorTookIsToldFromTheManifestsWord: the state records which chain its window is
// of, so where a start recorded anchor's reading of the chain it took but could not write it into
// the manifest, the expiry the manifest states is the app's word, not one anchor read: the same
// chain pushed again stating less is taken, held to anchor's reading, and so is an honest renewal
// after it, rather than refused against the word.
func TestTheChainAnchorTookIsToldFromTheManifestsWord(t *testing.T) {
	// started is a machine whose anchor runs a chain written while it was kept down, stating far
	// more than it holds, which the start took and read 31 days in, and could not write the
	// reading into the manifest: the state alone records it, as bringUp does.
	started := func(t *testing.T) (func(chain string, notAfter time.Time) control.Answer, paths.Dirs, time.Time) {
		h, d, _ := appRenewedMachine(t)
		renewingHot(t)

		push := func(chain string, notAfter time.Time) control.Answer {
			return h.PushRenewal(t.Context(), control.Request{Op: control.OpPushRenewal, Renewal: renewalOf(t, chain, notAfter)})
		}

		if err := errors.Join(daemon.ClearReady(d), daemon.MarkDown(d)); err != nil {
			t.Fatal(err)
		}

		if a := push("the chain", time.Now().Add(365*24*time.Hour)); !a.OK {
			t.Fatalf("a push to a machine kept down answered %+v", a)
		}

		reading := time.Now().Add(31 * 24 * time.Hour).Truncate(time.Second)

		st, err := config.LoadState(d)
		if err != nil {
			t.Fatal(err)
		}

		st.NotAfter, st.ChainTaken = reading, enrol.ChainDigest([]byte("the chain"))
		if err := errors.Join(config.SaveState(d, st), daemon.ClearDown(d), daemon.MarkReady(d, "anchorrunning")); err != nil {
			t.Fatal(err)
		}

		return push, d, reading
	}

	t.Run("an honest renewal", func(t *testing.T) {
		push, _, reading := started(t)

		if a := push("an honest renewal", reading.Add(14*24*time.Hour)); !a.OK {
			t.Errorf("an honest renewal after a chain whose reading the manifest missed answered %+v", a)
		}
	})

	t.Run("the same chain again", func(t *testing.T) {
		push, d, reading := started(t)

		if a := push("the chain", reading.Add(-time.Hour)); !a.OK {
			t.Errorf("the chain anchor runs, pushed again stating less, answered %+v", a)
		}

		if _, st := storedCredential(t, d); !st.NotAfter.Equal(reading) {
			t.Errorf("the retry left the window ending %s, want anchor's reading, %s", st.NotAfter, reading)
		}
	})
}

// TestTheWaitForAStartsWritesIsBounded: the wait for a start's writes has a bound of its own, so
// a start never waits out whatever else holds the root's lock past it -- a renewal of a credential
// conflux renews, its issuer slow -- and answers, as it is, once the bound has passed.
func TestTheWaitForAStartsWritesIsBounded(t *testing.T) {
	was := startsWrites
	t.Cleanup(func() { startsWrites = was })

	for _, tc := range []struct {
		name       string
		doc        string
		appRenewed bool
		stopped    bool
	}{
		{name: "a credential conflux renews", doc: ghostNodeDoc},
		{name: "one the app renews", doc: betaDoc, appRenewed: true},
		// The supervisor's stop, within the bound, ends the wait: failed.
		{name: "a stop meanwhile", doc: betaDoc, appRenewed: true, stopped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, d, _ := channelSwaps(t)

			if a := h.InstallCredential(t.Context(), control.Request{
				Op: control.OpInstallCredential, Manifest: b64(tc.doc), UseExit: true, AppRenewed: tc.appRenewed,
			}); !a.OK {
				t.Fatalf("install-credential answered %+v", a)
			}

			// Something else holds the root's lock once the start is up, and goes on holding it.
			release := make(chan struct{})
			held := make(chan struct{})
			done := make(chan struct{})
			var started atomic.Bool

			ctx, stop := context.WithCancel(t.Context())
			answered := make(chan control.Answer, 1)

			t.Cleanup(func() {
				stop()
				close(release)
				<-answered
				if started.Load() {
					<-done
				}
			})

			startedWait = func(context.Context, paths.Dirs, *config.Config, time.Time) (anchorctl.Status, error) {
				started.Store(true)
				go func() {
					defer close(done)

					unlock, ok, err := flock.TryAcquire(d.LockFile())
					if err != nil || !ok {
						t.Errorf("the root's lock: %v, %v", ok, err)
						close(held)

						return
					}
					defer unlock()

					close(held)
					<-release
				}()
				<-held

				return anchorctl.Status{Running: true}, nil
			}

			// Each case its own bound: a stop is told within one far past the test's wait.
			startsWrites = 300 * time.Millisecond
			if tc.stopped {
				startsWrites = time.Minute

				time.AfterFunc(100*time.Millisecond, stop)
			}

			go func() { answered <- h.Start(ctx, false) }()

			select {
			case a := <-answered:
				// Re-send a sentinel so t.Cleanup's <-answered always drains cleanly.
				answered <- control.Answer{}
				if a.OK == tc.stopped || tc.stopped && !strings.Contains(a.Detail, context.Canceled.Error()) {
					t.Errorf("start answered %+v", a)
				}
			case <-time.After(10 * time.Second):
				t.Error("start waited on the root's lock past its bound")
			}
		})
	}
}

// TestTheChannelAnswersAsTheStartLeftIt: the status an operation answers with, once the start it
// asked for is up, is read once that start has finished writing what it records -- the expiry
// anchor reads in the chain among it (bringUp) -- not while it is still writing: a cold push,
// start, exit and install-credential alike.
func TestTheChannelAnswersAsTheStartLeftIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		ask  func(h controlHandler, ctx context.Context, reads time.Time) control.Answer
	}{
		{name: "a cold push", ask: func(h controlHandler, ctx context.Context, reads time.Time) control.Answer {
			return h.PushRenewal(ctx, control.Request{
				Op: control.OpPushRenewal, Renewal: renewalOf(t, "a cold chain", reads.Add(time.Hour)),
			})
		}},
		{name: "start", ask: func(h controlHandler, ctx context.Context, _ time.Time) control.Answer {
			return h.Start(ctx, false)
		}},
		{name: "exit", ask: func(h controlHandler, ctx context.Context, _ time.Time) control.Answer {
			return h.Exit(ctx, false)
		}},
		{name: "install-credential", ask: func(h controlHandler, ctx context.Context, _ time.Time) control.Answer {
			return h.InstallCredential(ctx, control.Request{
				Op: control.OpInstallCredential, Manifest: b64(betaDoc), UseExit: true, AppRenewed: true,
			})
		}},
		// One conflux renews: the start's writes, the AnchorID among them, come after it is up too.
		{name: "install-credential conflux renews", ask: func(h controlHandler, ctx context.Context, _ time.Time) control.Answer {
			return h.InstallCredential(ctx, control.Request{
				Op: control.OpInstallCredential, Manifest: b64(ghostNodeDoc), UseExit: true,
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, d, _ := appRenewedMachine(t)
			hot := renewingHot(t)
			hot.gone = true

			reads := time.Now().Add(40 * 24 * time.Hour).Truncate(time.Second)
			finished := make(chan struct{})

			// The start is up, and bringUp, holding the root's lock, has yet to record anchor's
			// reading.
			startedWait = func(context.Context, paths.Dirs, *config.Config, time.Time) (anchorctl.Status, error) {
				// Never blocking: a lock held here is a lock leaked before.
				unlock, ok, err := flock.TryAcquire(d.LockFile())
				if err != nil || !ok {
					t.Errorf("the root's lock is held as the start comes up: %v, %v", ok, err)
					close(finished)

					return anchorctl.Status{}, errors.New("the root's lock is held")
				}

				go func() {
					defer close(finished)
					defer unlock()

					time.Sleep(200 * time.Millisecond)

					// Off the test's goroutine: t.Error, never t.Fatal.
					held, err := heldCredential(d)
					if err != nil || held == nil {
						t.Errorf("the stored credential: %v", err)

						return
					}

					st, err := config.LoadState(d)
					if err != nil {
						t.Error(err)

						return
					}

					next := held.WithNotAfter(reads)

					env, err := next.Encode()
					if err != nil {
						t.Error(err)

						return
					}

					// The AnchorID, which every start records, and the expiry, which one the app
					// renews records as anchor reads it.
					st.AnchorID, st.NotAfter = "anchorstarted", next.NotAfter()
					if err := errors.Join(config.SaveManifest(d, env), config.SaveState(d, st)); err != nil {
						t.Error(err)
					}
				}()

				return anchorctl.Status{Running: true}, nil
			}

			a := tc.ask(h, t.Context(), reads)

			select {
			case <-finished:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s answered %+v without the start it asked for", tc.name, a)
			}

			if !a.OK || a.Status == nil || a.Status.AnchorID != "anchorstarted" || !a.Status.CredentialExpiry.Equal(reads) {
				t.Errorf("%s answered %+v, want the AnchorID and expiry the start recorded, %s", tc.name, a, reads)
			}

			// And the lock is the root's again once it is answered.
			freed := make(chan struct{})
			go func() {
				if unlock, err := flock.Acquire(d.LockFile()); err == nil {
					unlock()
				}

				close(freed)
			}()

			select {
			case <-freed:
			case <-time.After(10 * time.Second):
				t.Error("the root's lock is still held once it is answered")
			}
		})
	}
}

// TestOnlyAWaitingPushedRenewalIsNamed: root's status names a renewal pushed for the next start
// only where the app renews the credential and the stored one is not the chain anchor last took
// -- told by the chain where the state records it, else by an expiry after its window -- and
// expires no earlier than it; never one anchor took, nor conflux's own.
func TestOnlyAWaitingPushedRenewalIsNamed(t *testing.T) {
	_, d, _ := appRenewedMachine(t)

	held, err := heldCredential(d)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	this, other := held.ChainDigest(), enrol.ChainDigest([]byte("another chain"))

	for _, tc := range []struct {
		name      string
		renewedBy string
		took      time.Time
		chain     string
		want      bool
	}{
		{name: "a pushed renewal waiting", renewedBy: config.RenewedByApp, took: held.NotAfter().Add(-time.Hour), want: true},
		{name: "the one anchor took", renewedBy: config.RenewedByApp, took: held.NotAfter()},
		{name: "conflux's own renewal", took: held.NotAfter().Add(-time.Hour)},
		// Told by the chain where the state records it: the chain anchor took, whatever its word.
		{name: "the chain anchor took, its word later", renewedBy: config.RenewedByApp, took: held.NotAfter().Add(-time.Hour), chain: this},
		{name: "another chain, its word later", renewedBy: config.RenewedByApp, took: held.NotAfter().Add(-time.Hour), chain: other, want: true},
		// A push stating the window's own expiry is taken, and waits.
		{name: "another chain, its word the same", renewedBy: config.RenewedByApp, took: held.NotAfter(), chain: other, want: true},
		// An older chain a failed write left in the manifest, beside one anchor took: none waits.
		{name: "another chain, its word earlier", renewedBy: config.RenewedByApp, took: held.NotAfter().Add(time.Hour), chain: other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := captureUI(t)
			cfg.RenewedBy = tc.renewedBy

			reportCredentialWith(cfg, &config.State{NotAfter: tc.took, ChainTaken: tc.chain}, held, nil)

			if got := strings.Contains(out.String(), "pushed for the next start"); got != tc.want {
				t.Errorf("root's status names a waiting renewal: %v, want %v:\n%s", got, tc.want, out)
			}
		})
	}
}

type dueSupervisor struct {
	swapping
	mu    sync.Mutex
	due   bool
	chain string
}

func (s *dueSupervisor) RenewalDue(d string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.due && (s.chain == "" || d == "" || s.chain == d)
}

func (s *dueSupervisor) ClearRenewalDue(expected string) {
	s.mu.Lock()
	if expected == "" || s.chain == "" || s.chain == expected {
		s.due = false
		s.chain = ""
	}
	s.mu.Unlock()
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

func TestControlStatusReportsAndPushClearsRenewalDue(t *testing.T) {
	h, d, asked := appRenewedMachine(t)
	sup := &dueSupervisor{swapping: swapping{t: t, d: d, asked: asked}, due: true, chain: heldChainDigest(d)}
	h.sup = sup
	renewingHot(t)

	st := h.Status(t.Context(), false)
	if !st.OK || st.Status.Renewal != control.RenewalAppPushed || !st.Status.RenewalDue {
		t.Fatalf("Status = %+v, want renewal=app-pushed renewalDue=true", st.Status)
	}

	// Pushing a renewal clears renewalDue.
	p := h.PushRenewal(t.Context(), control.Request{
		Op:      control.OpPushRenewal,
		Renewal: renewalOf(t, "fresh chain", time.Now().Add(48*time.Hour)),
	})
	if !p.OK || p.Status.RenewalDue {
		t.Fatalf("Status after PushRenewal = %+v (ok=%v, reason=%s, detail=%s), want renewalDue=false",
			p.Status, p.OK, p.Reason, p.Detail)
	}
}

func TestPushRenewalKeepsNewerChainRenewalDue(t *testing.T) {
	h, d, asked := appRenewedMachine(t)
	sup := &dueSupervisor{swapping: swapping{t: t, d: d, asked: asked}, due: true, chain: "newer-chain-digest"}
	h.sup = sup
	renewingHot(t)

	p := h.PushRenewal(t.Context(), control.Request{
		Op:      control.OpPushRenewal,
		Renewal: renewalOf(t, "fresh chain", time.Now().Add(48*time.Hour)),
	})
	if !p.OK {
		t.Fatalf("PushRenewal failed: ok=%v reason=%s detail=%s", p.OK, p.Reason, p.Detail)
	}

	if !sup.RenewalDue("newer-chain-digest") {
		t.Error("ClearRenewalDue(oldDigest) clobbered renewalDue for newer chain")
	}
}
