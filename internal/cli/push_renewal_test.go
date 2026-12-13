package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
)

// renewedHot stands in for the running anchor's anchorctl renew: each chain it is handed, and
// what it answers.
type renewedHot struct {
	chains [][]byte
	err    error
}

// renewingHot has the handler's hot renewals go to a stand-in for the test.
func renewingHot(t *testing.T) *renewedHot {
	t.Helper()

	r := &renewedHot{}
	was := renewHot
	t.Cleanup(func() { renewHot = was })

	renewHot = func(_ context.Context, _ paths.Dirs, _ *config.Config, chain []byte) error {
		r.chains = append(r.chains, chain)

		return r.err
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
// Kyber Veil credential on, the app's to renew, running.
func appRenewedMachine(t *testing.T) (controlHandler, paths.Dirs, *[]string) {
	t.Helper()

	h, d, asked := channelSwaps(t)

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(betaDoc), UseExit: true, AppRenewed: true,
	}); !a.OK {
		t.Fatalf("install-credential answered %+v", a)
	}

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

	before, _ := storedCredential(t, d)
	notAfter := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)

	a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "the renewed chain", notAfter, "seed.example:4700"),
	})
	if !a.OK || a.Status == nil {
		t.Fatalf("a push answered %+v", a)
	}

	if len(hot.chains) != 1 || string(hot.chains[0]) != "the renewed chain" {
		t.Errorf("the running anchor was handed %q", hot.chains)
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

	if !st.NotAfter.Equal(notAfter) {
		t.Errorf("the state records the window to %s, want %s", st.NotAfter, notAfter)
	}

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

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain for a stopped anchor" {
		t.Errorf("with nothing running, the stored chain is %q", chainOf(t, m))
	}

	// Kept down: written, and left down, as exit leaves it.
	if err := daemon.MarkDown(d); err != nil {
		t.Fatal(err)
	}

	if a := h.PushRenewal(t.Context(), control.Request{
		Op: control.OpPushRenewal, Renewal: renewalOf(t, "a chain for a machine kept down", notAfter.Add(2*time.Hour)),
	}); !a.OK || !daemon.IsDown(d) {
		t.Fatalf("a push to a machine kept down answered %+v, kept down %v", a, daemon.IsDown(d))
	}

	if m, _ := storedCredential(t, d); chainOf(t, m) != "a chain for a machine kept down" {
		t.Errorf("on a machine kept down, the stored chain is %q", chainOf(t, m))
	}
}
