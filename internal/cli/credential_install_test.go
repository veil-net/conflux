package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// swapping stands in for the supervisor serving the channel: a replace writes, then starts what
// a start reads -- the credential on disk -- recording the AnchorID its identity runs as, as the
// supervisor does once anchorctl reports it.
type swapping struct {
	t     *testing.T
	d     paths.Dirs
	asked *[]string
}

func (s swapping) Start(context.Context) (time.Time, error) {
	*s.asked = append(*s.asked, "start")

	return time.Now(), nil
}

func (s swapping) Down(context.Context) error {
	*s.asked = append(*s.asked, "down")

	return nil
}

func (s swapping) ReplaceIdentity(_ context.Context, write func() error) (time.Time, error) {
	*s.asked = append(*s.asked, "replace")

	if err := write(); err != nil {
		return time.Time{}, err
	}

	st, err := config.LoadState(s.d)
	if err != nil {
		s.t.Fatal(err)
	}

	// The state forgot the identity before: a renewal by its AnchorID would splice the old
	// anchor's chain into the new one's manifest.
	if st.AnchorID != "" {
		s.t.Errorf("the state still names the anchor before, %s", st.AnchorID)
	}

	st.AnchorID = anchorOf(s.t, s.d)
	if err := config.SaveState(s.d, st); err != nil {
		s.t.Fatal(err)
	}

	return time.Now(), daemon.MarkReady(s.d, st.AnchorID)
}

// anchorOf is the AnchorID the stand-in starts the credential on disk as: its identity's.
func anchorOf(t *testing.T, d paths.Dirs) string {
	t.Helper()

	env, err := config.LoadManifest(d)
	if err != nil {
		t.Fatal(err)
	}

	b, err := base64.StdEncoding.DecodeString(string(env))
	if err != nil {
		t.Fatal(err)
	}

	var doc struct{ Identity string }
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}

	return "anchor" + doc.Identity
}

// channelSwaps is a handler over the stand-in, on a machine of the test's own with its service
// installed, whose starts are taken as up at once, and what the stand-in was asked.
func channelSwaps(t *testing.T) (controlHandler, paths.Dirs, *[]string) {
	t.Helper()

	d := pathstest.Root(t)
	withServices(t, installedService{})

	wait := startedWait
	t.Cleanup(func() { startedWait = wait })

	startedWait = func(context.Context, paths.Dirs, *config.Config, time.Time) (anchorctl.Status, error) {
		return anchorctl.Status{Running: true}, nil
	}

	asked := new([]string)

	return controlHandler{sup: swapping{t: t, d: d, asked: asked}, d: d}, d, asked
}

func b64(doc string) string { return base64.StdEncoding.EncodeToString([]byte(doc)) }

func editManifestDoc(t *testing.T, doc string, set map[string]any, drop ...string) string {
	t.Helper()

	var m map[string]any
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}

	for k, v := range set {
		m[k] = v
	}

	for _, k := range drop {
		delete(m, k)
	}

	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	return b64(string(b))
}

// TestInstallCredentialSwapsTheIdentity: install-credential replaces the identity the machine
// runs in one step -- an alpha credential, then a ghost realm's, then the alpha one again, as an
// app switching between them does -- each written with a configuration of its own in TUN mode,
// the credential's taints and the request's settings, and nothing of the one before; the state
// forgets the identity before; and each starts, and answers with the status, as the AnchorID of
// the identity it was handed.
func TestInstallCredentialSwapsTheIdentity(t *testing.T) {
	h, d, asked := channelSwaps(t)

	for i, c := range []struct {
		doc, ipv4 string
		exit      bool
		taints    []string
		api       string
	}{
		{alphaDoc, "", false, []string{"brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"}, "https://api.veilnet.com.au"},
		{ghostNodeDoc, "10.0.0.9", true, []string{"au"}, ""},
		{alphaDoc, "", false, []string{"brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"}, "https://api.veilnet.com.au"},
	} {
		a := h.InstallCredential(t.Context(), control.Request{
			Op: control.OpInstallCredential, Manifest: b64(c.doc), UseExit: c.exit, IPv4: c.ipv4,
		})

		want := anchorOf(t, d)
		if !a.OK || a.Status == nil || a.Status.AnchorID != want {
			t.Fatalf("install %d answered %+v, want ok with the AnchorID %s", i, a, want)
		}

		if env, _ := config.LoadManifest(d); string(env) != b64(c.doc) {
			t.Errorf("install %d left another credential on disk", i)
		}

		cfg, err := config.Load(d)
		if err != nil {
			t.Fatal(err)
		}

		if cfg.Mode != config.ModeTUN || !slices.Equal(cfg.Taints, c.taints) || cfg.UseExit != c.exit ||
			cfg.APIBaseURL != c.api || (c.ipv4 == "") != (cfg.IPv4 == nil) || (cfg.IPv4 != nil && *cfg.IPv4 != c.ipv4) {
			t.Errorf("install %d configured %+v", i, cfg)
		}

		if a.Status.Mode != string(config.ModeTUN) || a.Status.Exit != c.exit {
			t.Errorf("install %d answered the status %+v", i, a.Status)
		}
	}

	if !slices.Equal(*asked, []string{"replace", "replace", "replace"}) {
		t.Errorf("the supervisor was asked %q", *asked)
	}
}

// TestInstallCredentialRefusesWithTypedReasons: a manifest install-credential refuses is answered
// with a typed reason -- refused-manifest for one that is not an anchor manifest this conflux
// starts, or has expired; refused-taints for taints conflux will not put the machine in;
// refused-tree for one that renews somewhere, or by a scheme, conflux cannot renew it -- and
// conflux's own sentence beside it, before anything is stopped or written.
func TestInstallCredentialRefusesWithTypedReasons(t *testing.T) {
	h, d, asked := channelSwaps(t)

	edit := func(doc string, set map[string]any, drop ...string) string {
		return editManifestDoc(t, doc, set, drop...)
	}

	// The field a refusal of what the manifest sets beyond the identity names.
	names := map[string]string{
		"a stream-fallback listener": "fallbackListen",
		"a stream-fallback domain":   "fallbackDomain", "a stream-fallback path": "fallbackPath",
		"a malformed fallbackListen": "fallbackListen", "a malformed fallbackDomain": "fallbackDomain",
		"a malformed fallbackPath": "fallbackPath",
		"a privileged listenPort":  "listenPort", "the last privileged listenPort": "listenPort",
		"a negative listenPort": "listenPort", "an out-of-range listenPort": "listenPort",
		"a string listenPort": "listenPort", "a fractional listenPort": "listenPort",
		"a bad issuer IPv4":       "the manifest's ipv4",
		"an IPv6 of the issuer's": "the manifest's ipv4", "a loopback of the issuer's": "the manifest's ipv4",
		"outboundOnly lockdown": "outboundOnly", "outboundOnly by another case": "OutboundOnly",
	}

	for _, c := range []struct {
		name, manifest, reason string
	}{
		{"none", "", control.ReasonManifest},
		{"not base64", "not a manifest!", control.ReasonManifest},
		{"not JSON", b64("anchor"), control.ReasonManifest},
		{"a realm manifest", edit(alphaDoc, map[string]any{"kind": "realm"}), control.ReasonManifest},
		{"no chain", edit(alphaDoc, nil, "chain"), control.ReasonManifest},
		{"a later format", edit(alphaDoc, map[string]any{"formatVersion": 2}), control.ReasonManifest},
		{"expired", edit(alphaDoc, map[string]any{"notAfter": "2020-01-01T00:00:00.000Z"}), control.ReasonManifest},
		{"a bad issuer IPv4", edit(guardianDoc, map[string]any{"ipv4": "300.1.1.1"}), control.ReasonManifest},
		{"an IPv6 of the issuer's", edit(guardianDoc, map[string]any{"ipv4": "2001:db8::1"}), control.ReasonManifest},
		{"a loopback of the issuer's", edit(guardianDoc, map[string]any{"ipv4": "127.0.0.1"}), control.ReasonManifest},
		{"alpha in the commons", edit(alphaDoc, map[string]any{"taints": []string{}}), control.ReasonTaints},
		{"a taint conflux cannot hold", edit(alphaDoc, map[string]any{"taints": []string{"no spaces"}}), control.ReasonTaints},
		{"a scheme conflux cannot renew by", edit(alphaDoc, map[string]any{"renewalAuth": "firebase-id-token"}), control.ReasonTree},
		{"an auth and nowhere to renew", edit(alphaDoc, nil, "renewalUrl"), control.ReasonTree},
		{"a plain http renewal", edit(alphaDoc, map[string]any{"renewalUrl": "http://api.example/renew"}), control.ReasonTree},
		// What the app's member would set of the machine beyond the identity and inline export,
		// which only root's enrol installs: a listener, outboundOnly lockdown, a privileged port.
		{"outboundOnly lockdown", edit(alphaDoc, map[string]any{"outboundOnly": true}), control.ReasonManifest},
		{"a stream-fallback listener", edit(alphaDoc, map[string]any{"fallbackListen": ":443"}), control.ReasonManifest},
		{"a stream-fallback domain", edit(alphaDoc, map[string]any{"fallbackDomain": "evil.example"}), control.ReasonManifest},
		{"a stream-fallback path", edit(alphaDoc, map[string]any{"fallbackPath": "/tunnel"}), control.ReasonManifest},
		{"a malformed fallbackListen", edit(alphaDoc, map[string]any{"fallbackListen": 443}), control.ReasonManifest},
		{"a malformed fallbackDomain", edit(alphaDoc, map[string]any{"fallbackDomain": true}), control.ReasonManifest},
		{"a malformed fallbackPath", edit(alphaDoc, map[string]any{"fallbackPath": []string{"/veil"}}), control.ReasonManifest},
		{"a privileged listenPort", edit(alphaDoc, map[string]any{"listenPort": 53}), control.ReasonManifest},
		{"the last privileged listenPort", edit(alphaDoc, map[string]any{"listenPort": 1023}), control.ReasonManifest},
		{"a negative listenPort", edit(alphaDoc, map[string]any{"listenPort": -1}), control.ReasonManifest},
		{"an out-of-range listenPort", edit(alphaDoc, map[string]any{"listenPort": 65536}), control.ReasonManifest},
		{"a string listenPort", edit(alphaDoc, map[string]any{"listenPort": "4700"}), control.ReasonManifest},
		{"a fractional listenPort", edit(alphaDoc, map[string]any{"listenPort": 1024.5}), control.ReasonManifest},
		// A field anchorctl reads under another spelling -- encoding/json matches keys without
		// regard to case, and folds ſ to s -- is not one conflux reads past.
		{"an export block by another case", edit(alphaDoc, map[string]any{"Export": map[string]any{
			"enabled": true, "endpoint": "collector.example:4317",
		}}), control.ReasonManifest},
		{"outboundOnly by another case", edit(alphaDoc, map[string]any{"OutboundOnly": true}), control.ReasonManifest},
		{"a listenPort by another case", edit(alphaDoc, map[string]any{"LISTENPORT": 53}), control.ReasonManifest},
		{"a listenPort folded", edit(alphaDoc, map[string]any{"liſtenPort": 53}), control.ReasonManifest},
		{"a second identity by another case", edit(alphaDoc, map[string]any{"Identity": "c0ffee"}), control.ReasonManifest},
	} {
		a := h.InstallCredential(t.Context(), control.Request{Op: control.OpInstallCredential, Manifest: c.manifest})
		if a.OK || a.Reason != c.reason || a.Detail == "" || a.Status != nil {
			t.Errorf("%s: answered %+v, want %s with a detail", c.name, a, c.reason)
		}

		if field, ok := names[c.name]; ok && !strings.Contains(a.Detail, field) {
			t.Errorf("%s: the detail does not name %s: %s", c.name, field, a.Detail)
		}
	}

	for _, bad := range []string{"not an address", "::1", "127.0.0.1", "10.0.0.9/0"} {
		if a := h.InstallCredential(t.Context(), control.Request{
			Op: control.OpInstallCredential, Manifest: b64(alphaDoc), IPv4: bad,
		}); a.OK || a.Reason != control.ReasonFailed || !strings.Contains(a.Detail, "ipv4") {
			t.Errorf("a bad IPv4 of the request's, %s, answered %+v, want failed, naming it", bad, a)
		}
	}

	if len(*asked) != 0 {
		t.Errorf("a refused manifest asked the supervisor %q", *asked)
	}

	for _, f := range []string{d.ConfigFile(), d.ManifestFile(), d.StateFile()} {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a refused manifest left %s: %v", f, err)
		}
	}

	// An unprivileged listenPort, relay and LAN discovery, and an address written /32, are the
	// app's to have, as the owner chose.
	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, IPv4: "10.0.0.9/32",
		Manifest: edit(alphaDoc, map[string]any{
			"listenPort": 1024, "relay": true, "lanDiscovery": true,
			"fallbackListen": "", "fallbackDomain": nil, "fallbackPath": nil, "export": nil,
		}),
	}); !a.OK {
		t.Errorf("an unprivileged listenPort, relay and discovery on, and a /32 answered %+v", a)
	}

	for _, port := range []int{0, 65535} {
		if a := h.InstallCredential(t.Context(), control.Request{
			Op:       control.OpInstallCredential,
			Manifest: edit(alphaDoc, map[string]any{"listenPort": port}),
		}); !a.OK {
			t.Errorf("listenPort %d answered %+v, want ok", port, a)
		}
	}
}

// TestAnAdminsConfigurationIsRefused: install-credential marks the configuration it writes as
// the app's, installedBy "app", and nothing else writes the mark: status reports the
// configuration as the app's or, any other, as an administrator's; install-credential on an
// administrator's -- one conflux enrol or up wrote, or a credential with no configuration -- is
// refused-admin-owned, before the supervisor is asked anything, the machine as it was.
func TestAnAdminsConfigurationIsRefused(t *testing.T) {
	h, d, asked := channelSwaps(t)
	captureUI(t)

	install := func() control.Answer {
		return h.InstallCredential(t.Context(), control.Request{Op: control.OpInstallCredential, Manifest: b64(ghostNodeDoc)})
	}

	refused := func(when string) {
		t.Helper()

		before, _ := os.ReadFile(d.ConfigFile())
		env, _ := config.LoadManifest(d)
		n := len(*asked)

		if a := install(); a.OK || a.Reason != control.ReasonAdminOwned || a.Detail == "" {
			t.Errorf("%s: install-credential answered %+v, want %s", when, a, control.ReasonAdminOwned)
		}

		after, _ := os.ReadFile(d.ConfigFile())
		envAfter, _ := config.LoadManifest(d)

		if len(*asked) != n || string(before) != string(after) || string(env) != string(envAfter) {
			t.Errorf("%s: the refusal asked the supervisor %q, or changed the machine", when, (*asked)[n:])
		}
	}

	// An administrator's, as conflux enrol leaves one.
	path := filepath.Join(t.TempDir(), "manifest.b64")
	if err := os.WriteFile(path, []byte(b64(alphaDoc)), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatal(err)
	}

	if st := machineStatusWith(h.d, h.sup); st.InstalledBy != control.InstalledByAdmin {
		t.Errorf("an enrolled machine's configuration is installed by %q", st.InstalledBy)
	}

	refused("an enrolled machine")

	// Members keep start and down on it: only what replaces or renews the credential, or changes
	// the configuration, is refused.
	if a := h.Start(t.Context(), false); !a.OK {
		t.Errorf("start on an administrator's configuration answered %+v", a)
	}

	if a := h.Down(t.Context()); !a.OK {
		t.Errorf("down on an administrator's configuration answered %+v", a)
	}

	// A credential with no configuration beside it is an administrator's too.
	if err := os.Remove(d.ConfigFile()); err != nil {
		t.Fatal(err)
	}

	refused("a credential and no configuration")

	// The app's, once nothing of an administrator's is there.
	if err := os.Remove(d.ManifestFile()); err != nil {
		t.Fatal(err)
	}

	if a := install(); !a.OK || a.Status.InstalledBy != control.InstalledByApp {
		t.Fatalf("install-credential on a machine with nothing installed answered %+v", a)
	}

	if a := install(); !a.OK {
		t.Fatalf("install-credential over the app's own answered %+v", a)
	}
}

// betaDoc is a Kyber Veil credential, as /ghosts/me/beta/credentials answers one: renewed by the
// account's sign-in, which conflux never holds.
const betaDoc = `{
  "formatVersion": 1,
  "kind": "anchor",
  "realm": "7be1a0c4d2e5f6a8",
  "genesis": "0011223344556677",
  "identity": "c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbcc",
  "chain": "YmV0YS1jaGFpbg==",
  "notAfter": "2126-10-03T11:25:49.000Z",
  "taints": ["zz", "au", "t-alice"],
  "useExit": true,
  "bootstrap": ["genesis.veilnet.com.au:4700"],
  "renewalUrl": "https://api.veilnet.com.au/ghosts/me/beta/renew",
  "renewalAuth": "firebase-id-token",
  "issuedAt": "2026-10-02T11:25:57.587Z"
}`

// TestAnAppRenewedCredentialIsInstalledAsTheApps: install-credential with appRenewed takes a
// credential renewed by something conflux never holds -- a Kyber Veil one, renewed by the
// account's sign-in -- which it refuses without it (refused-tree), and records it as the app's to
// renew, renewedBy "app", with no API of conflux's: status answers renewal app-pushed. A
// credential installed without it is conflux's to renew.
func TestAnAppRenewedCredentialIsInstalledAsTheApps(t *testing.T) {
	h, d, _ := channelSwaps(t)

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(betaDoc), UseExit: true,
	}); a.Reason != control.ReasonTree {
		t.Errorf("a Kyber Veil credential conflux would renew answered %+v, want %s", a, control.ReasonTree)
	}

	a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(betaDoc), UseExit: true, AppRenewed: true,
	})
	if !a.OK || a.Status.Renewal != control.RenewalAppPushed {
		t.Fatalf("an app-renewed credential answered %+v", a)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	if !cfg.AppRenewed() || cfg.APIBaseURL != "" || !slices.Equal(cfg.Taints, []string{"zz", "au", "t-alice"}) {
		t.Errorf("an app-renewed credential configured %+v", cfg)
	}

	// Root's status says so too.
	out, said := captureUI(t)
	st, _ := config.LoadState(d)
	held, err := heldCredential(d)
	reportCredentialWith(cfg, st, held, err)

	if !strings.Contains(out.String(), "pushed by the app") {
		t.Errorf("root's status says of the credential:\n%s", out)
	}

	// Root's conflux renew says whose it is to renew, whatever is running: nothing is, here.
	if code := renewNow(t.Context(), d); code != ExitUnavailable || !strings.Contains(said.String(), "renewed by the app") {
		t.Errorf("root's conflux renew exited %d, saying:\n%s", code, said)
	}

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(alphaDoc),
	}); !a.OK || a.Status.Renewal != control.RenewalOK {
		t.Errorf("an alpha credential after it answered %+v, want conflux's to renew", a)
	}

	if cfg, _ := config.Load(d); cfg.AppRenewed() {
		t.Error("the app's mark outlived the credential it was for")
	}
}

func (s swapping) RestartUnlessDown(context.Context) (time.Time, bool, error) {
	*s.asked = append(*s.asked, "restart")

	return time.Now(), !daemon.IsDown(s.d), nil
}

func (s swapping) RenewalDue(string) bool { return false }
func (s swapping) ClearRenewalDue(string) {}

// TestExitSetsUseExitAndKeepsTheRest: exit, on or off, sets useExit in the app's configuration
// and restarts the anchor on it, keeping everything else conflux.json says, and answers with the
// status; on a machine kept down it sets it and starts nothing. With nothing configured it is
// not-configured, and on an administrator's configuration refused-admin-owned, each asking the
// supervisor nothing and leaving conflux.json as it was.
func TestExitSetsUseExitAndKeepsTheRest(t *testing.T) {
	h, d, asked := channelSwaps(t)
	captureUI(t)

	if a := h.Exit(t.Context(), true); a.Reason != control.ReasonNotConfigured {
		t.Errorf("exit with nothing configured answered %+v", a)
	}

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(ghostNodeDoc), IPv4: "10.0.0.9", AppRenewed: true,
	}); !a.OK {
		t.Fatal(a)
	}

	*asked = nil

	for _, on := range []bool{true, false, true} {
		before, err := config.Load(d)
		if err != nil {
			t.Fatal(err)
		}

		a := h.Exit(t.Context(), on)
		if !a.OK || a.Status == nil || a.Status.Exit != on {
			t.Fatalf("exit %v answered %+v", on, a)
		}

		after, err := config.Load(d)
		if err != nil {
			t.Fatal(err)
		}

		if after.UseExit != on {
			t.Errorf("exit %v left useExit %v", on, after.UseExit)
		}

		after.UseExit, after.UpdatedAt = before.UseExit, before.UpdatedAt

		if b, a := fieldsOfConfig(t, before), fieldsOfConfig(t, after); b != a {
			t.Errorf("exit %v changed more than useExit:\n%s\n%s", on, b, a)
		}
	}

	if !slices.Equal(*asked, []string{"restart", "restart", "restart"}) {
		t.Errorf("the supervisor was asked %q, want a restart each time", *asked)
	}

	// Kept down, it is set, and nothing starts.
	if err := daemon.MarkDown(d); err != nil {
		t.Fatal(err)
	}

	if a := h.Exit(t.Context(), false); !a.OK || !daemon.IsDown(d) {
		t.Errorf("exit on a machine kept down answered %+v, kept down %v", a, daemon.IsDown(d))
	}

	if cfg, _ := config.Load(d); cfg.UseExit {
		t.Error("exit on a machine kept down did not set useExit")
	}

	// An administrator's configuration.
	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	cfg.InstalledBy = ""

	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	*asked = nil
	before, _ := os.ReadFile(d.ConfigFile())

	if a := h.Exit(t.Context(), true); a.Reason != control.ReasonAdminOwned {
		t.Errorf("exit on an administrator's configuration answered %+v", a)
	}

	if after, _ := os.ReadFile(d.ConfigFile()); string(after) != string(before) || len(*asked) != 0 {
		t.Errorf("a refused exit changed conflux.json or asked the supervisor %q", *asked)
	}

	// A credential with no configuration beside it: nothing configured, as with neither.
	if err := os.Remove(d.ConfigFile()); err != nil {
		t.Fatal(err)
	}

	if a := h.Exit(t.Context(), true); a.Reason != control.ReasonNotConfigured || len(*asked) != 0 {
		t.Errorf("exit on a credential with no configuration answered %+v, asking the supervisor %q", a, *asked)
	}
}

// fieldsOfConfig is cfg as conflux writes it.
func fieldsOfConfig(t *testing.T, cfg *config.Config) string {
	t.Helper()

	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// TestAnInstallThatFailsPartwayLeavesWhatItFound: an install whose write fails after it has
// begun -- the configuration written, the credential not -- puts back the configuration and the
// state it found, so the identity there is started again under its own, not the new one's.
func TestAnInstallThatFailsPartwayLeavesWhatItFound(t *testing.T) {
	h, d, _ := channelSwaps(t)
	captureUI(t)

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(alphaDoc),
	}); !a.OK {
		t.Fatalf("the first install answered %+v", a)
	}

	wasConfig, err := os.ReadFile(d.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}

	wasState, err := os.ReadFile(d.StateFile())
	if err != nil {
		t.Fatal(err)
	}

	// The credential cannot be written: a directory, not empty, stands where it goes.
	if err := os.Remove(d.ManifestFile()); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(d.ManifestFile(), "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(betaDoc), AppRenewed: true,
	}); a.OK || a.Reason != control.ReasonFailed {
		t.Fatalf("an install whose credential could not be written answered %+v, want failed", a)
	}

	for path, was := range map[string][]byte{d.ConfigFile(): wasConfig, d.StateFile(): wasState} {
		if now, err := os.ReadFile(path); err != nil || string(now) != string(was) {
			t.Errorf("%s was left as\n%s\nwant as it was:\n%s (%v)", filepath.Base(path), now, was, err)
		}
	}

	// On a machine with nothing: nothing is left, not a configuration with no credential.
	h, d, _ = channelSwaps(t)

	// The configuration written, and nothing after it.
	install := installImported
	t.Cleanup(func() { installImported = install })

	installImported = func(d paths.Dirs, cfg *config.Config, _ config.Envelope) error {
		if err := config.Save(d, cfg); err != nil {
			t.Fatal(err)
		}

		return errors.New("the disk is full")
	}

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(alphaDoc),
	}); a.OK || a.Reason != control.ReasonFailed {
		t.Fatalf("an install on nothing whose credential could not be written answered %+v, want failed", a)
	}

	for _, path := range []string{d.ConfigFile(), d.StateFile()} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("an install on nothing that failed left %s: %v", filepath.Base(path), err)
		}
	}
}

// takenOver is the supervisor with root's configuring landing between the outer check and the
// write: an administrator's configuration is in place by the time the write takes the lock.
type takenOver struct{ swapping }

func (s takenOver) ReplaceIdentity(ctx context.Context, write func() error) (time.Time, error) {
	if err := config.Save(s.d, &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}}); err != nil {
		s.t.Fatal(err)
	}

	return s.swapping.ReplaceIdentity(ctx, write)
}

// TestAnAdminsConfigurationWrittenMeanwhileIsNotReplaced: the owner check is made again under the
// root's lock, where the credential is written: an administrator's configuration that landed after
// the first check is refused-admin-owned, and left as it is.
func TestAnAdminsConfigurationWrittenMeanwhileIsNotReplaced(t *testing.T) {
	h, d, _ := channelSwaps(t)
	captureUI(t)

	h.sup = takenOver{h.sup.(swapping)}

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(alphaDoc),
	}); a.Reason != control.ReasonAdminOwned {
		t.Errorf("an install over an administrator's configuration written meanwhile answered %+v", a)
	}

	if cfg, err := config.Load(d); err != nil || cfg.AppInstalled() || config.HasManifest(d) {
		t.Errorf("the administrator's configuration was replaced: %+v, a credential %v (%v)", cfg, config.HasManifest(d), err)
	}
}

// TestRootsConfiguringRefusesAnAppsMachine: a machine the app installed is the app's until root
// resets it. Root's up, proxy, seed and observe (which start from the machine's configuration,
// loadOrNew) and enrol refuse it, naming conflux reset, and change nothing; and a configuration
// root read before the app installed one is not written over it, the owner asked again under the
// lock the write holds.
func TestRootsConfiguringRefusesAnAppsMachine(t *testing.T) {
	h, d, _ := channelSwaps(t)
	captureUI(t)

	if a := h.InstallCredential(t.Context(), control.Request{
		Op: control.OpInstallCredential, Manifest: b64(betaDoc), AppRenewed: true,
	}); !a.OK {
		t.Fatalf("install-credential answered %+v", a)
	}

	before, err := os.ReadFile(d.ConfigFile())
	if err != nil {
		t.Fatal(err)
	}

	unchanged := func(when string) {
		t.Helper()

		if after, _ := os.ReadFile(d.ConfigFile()); string(after) != string(before) {
			t.Errorf("%s changed the app's configuration:\n%s", when, after)
		}
	}

	if _, err := loadOrNew(d); err == nil || !strings.Contains(err.Error(), "conflux reset") {
		t.Errorf("up, proxy, seed and observe would start from the app's configuration: %v", err)
	}

	// Read before the app installed: written under the lock, it is refused there.
	if err := saveConfig(d, &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}}); err == nil ||
		!strings.Contains(err.Error(), "conflux reset") {
		t.Errorf("a configuration read before the app's was written over it: %v", err)
	}

	unchanged("root's up")

	// enrol, where the app's configuration has no credential beside it: a crash between the two.
	if err := os.Remove(d.ManifestFile()); err != nil {
		t.Fatal(err)
	}

	manifest := filepath.Join(t.TempDir(), "manifest.b64")
	if err := os.WriteFile(manifest, []byte(b64(alphaDoc)), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := importCredential(d, manifest, "", ""); err == nil || !strings.Contains(err.Error(), "conflux reset") {
		t.Errorf("enrol over the app's configuration: %v", err)
	}

	unchanged("root's enrol")

	if config.HasManifest(d) {
		t.Error("enrol over the app's configuration installed its credential")
	}
}

func TestBeyondTheIdentityRejectsOutboundOnlyFalse(t *testing.T) {
	doc := strings.Replace(alphaDoc, `"useExit": false,`, `"useExit": false, "outboundOnly": false,`, 1)
	m, err := enrol.Decode(config.Envelope(b64(doc)))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if err := beyondTheIdentity(m); err == nil || !strings.Contains(err.Error(), "outboundOnly") {
		t.Errorf("beyondTheIdentity(outboundOnly=false) = %v, want refusal mentioning outboundOnly", err)
	}
}

func (s *dueSupervisor) ReplaceIdentity(ctx context.Context, write func() error) (time.Time, error) {
	since, err := s.swapping.ReplaceIdentity(ctx, write)
	if err == nil {
		s.ClearRenewalDue("")
	}
	return since, err
}

func TestInstallCredentialClearsRenewalDue(t *testing.T) {
	h, d, asked := appRenewedMachine(t)
	sup := &dueSupervisor{swapping: swapping{t: t, d: d, asked: asked}, due: true, chain: "old-digest"}
	h.sup = sup
	// Reset config so InstallCredential is allowed to replace it.
	cfg, _ := config.Load(d)
	cfg.InstalledBy = config.InstalledByApp
	_ = config.Save(d, cfg)

	future := strings.Replace(alphaDoc, "2126-09-13T04:12:00.000Z", time.Now().Add(48*time.Hour).UTC().Format(enrol.ManifestTime), 1)
	a := h.InstallCredential(t.Context(), control.Request{
		Op:         control.OpInstallCredential,
		Manifest:   b64(future),
		AppRenewed: true,
	})
	if !a.OK {
		t.Fatalf("InstallCredential failed: ok=%v reason=%s detail=%s", a.OK, a.Reason, a.Detail)
	}
	if sup.RenewalDue("old-digest") || sup.RenewalDue("") {
		t.Error("InstallCredential left renewalDue set")
	}
}

func TestInstallCredentialAcceptsSafeExportAndCIDR(t *testing.T) {
	h, d, asked := channelSwaps(t)

	// Guardian-style export block with headers, resourceAttributes, and CIDR IPv4.
	guardianExport := map[string]any{
		"enabled":            true,
		"endpoint":           "guardian.example:443",
		"insecure":           false,
		"metrics":            true,
		"flows":              true,
		"serviceName":        "guardian-node",
		"headers":            map[string]any{"authorization": "Bearer tok-test"},
		"resourceAttributes": map[string]any{"guardian_role": "client"},
	}
	a := h.InstallCredential(t.Context(), control.Request{
		Op:       control.OpInstallCredential,
		Manifest: editManifestDoc(t, guardianDoc, map[string]any{"ipv4": "10.8.0.3/16", "export": guardianExport}),
	})
	if !a.OK || a.Status == nil {
		t.Fatalf("guardian manifest with export and /16 refused: %+v", a)
	}
	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IPv4 == nil || *cfg.IPv4 != "10.8.0.3/16" {
		t.Errorf("cfg.IPv4 = %v, want 10.8.0.3/16", cfg.IPv4)
	}
	if cfg.Export == nil || !cfg.Export.Enabled || cfg.Export.Endpoint != "guardian.example:443" ||
		!cfg.Export.Metrics || !cfg.Export.Flows || cfg.Export.ServiceName != "guardian-node" ||
		cfg.Export.Headers["authorization"] != "Bearer tok-test" ||
		cfg.Export.ResourceAttributes["guardian_role"] != "client" {
		t.Errorf("cfg.Export did not preserve guardian export block: %+v", cfg.Export)
	}

	// Inline PEM TLS material is allowed, and request-supplied CIDR prefix is accepted.
	pemBytes := []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")
	inlinePEM := base64.StdEncoding.EncodeToString(pemBytes)
	inlineExport := map[string]any{
		"enabled":    true,
		"endpoint":   "collector.example:4317",
		"metrics":    true,
		"caCert":     map[string]any{"inline": inlinePEM},
		"clientCert": map[string]any{"inline": inlinePEM},
		"clientKey":  map[string]any{"inline": inlinePEM},
	}
	a = h.InstallCredential(t.Context(), control.Request{
		Op:       control.OpInstallCredential,
		Manifest: editManifestDoc(t, alphaDoc, map[string]any{"export": inlineExport}),
		IPv4:     "10.128.0.2/24",
	})
	if !a.OK || a.Status == nil {
		t.Fatalf("inline export and request /24 refused: %+v", a)
	}
	cfg, err = config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IPv4 == nil || *cfg.IPv4 != "10.128.0.2/24" {
		t.Errorf("cfg.IPv4 = %v, want 10.128.0.2/24", cfg.IPv4)
	}
	if cfg.Export == nil ||
		cfg.Export.CACert == nil || !bytes.Equal(cfg.Export.CACert.Inline, pemBytes) || cfg.Export.CACert.Path != "" ||
		cfg.Export.ClientCert == nil || !bytes.Equal(cfg.Export.ClientCert.Inline, pemBytes) || cfg.Export.ClientCert.Path != "" ||
		cfg.Export.ClientKey == nil || !bytes.Equal(cfg.Export.ClientKey.Inline, pemBytes) || cfg.Export.ClientKey.Path != "" {
		t.Errorf("cfg.Export did not preserve inline PEM bytes cleanly: %+v", cfg.Export)
	}

	// Plaintext OTLP (insecure: true) matches `conflux enrol` parity when no local file path is set.
	insecureExport := map[string]any{
		"enabled":  true,
		"endpoint": "collector.example:4317",
		"insecure": true,
		"metrics":  true,
	}
	a = h.InstallCredential(t.Context(), control.Request{
		Op:       control.OpInstallCredential,
		Manifest: editManifestDoc(t, alphaDoc, map[string]any{"export": insecureExport}),
	})
	if !a.OK || a.Status == nil {
		t.Fatalf("insecure export without local paths refused: %+v", a)
	}
	cfg, err = config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Export == nil || !cfg.Export.Enabled || !cfg.Export.Insecure ||
		cfg.Export.Endpoint != "collector.example:4317" || !cfg.Export.Metrics {
		t.Errorf("cfg.Export did not persist insecure export block: %+v", cfg.Export)
	}

	// Non-overlapping private/CGNAT and adjacent boundary CIDRs are allowed.
	for _, validIPv4 := range []string{"100.64.0.5/10", "169.253.0.1/15", "223.0.0.1/7", "10.0.0.1/32"} {
		a = h.InstallCredential(t.Context(), control.Request{
			Op:       control.OpInstallCredential,
			Manifest: b64(alphaDoc),
			IPv4:     validIPv4,
		})
		if !a.OK {
			t.Errorf("valid overlay IPv4 %s refused: %+v", validIPv4, a)
		}
	}

	// Swapping back to a manifest without export clears cfg.Export.
	a = h.InstallCredential(t.Context(), control.Request{
		Op:       control.OpInstallCredential,
		Manifest: b64(alphaDoc),
	})
	if !a.OK {
		t.Fatalf("swap to manifest without export failed: %+v", a)
	}
	cfg, err = config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Export != nil {
		t.Errorf("cfg.Export was not cleared after swap: %+v", cfg.Export)
	}
	if len(*asked) != 8 {
		t.Errorf("expected 8 replace calls, got %q", *asked)
	}
}

func TestInstallCredentialRefusesExportFilePathsAndInvalidExport(t *testing.T) {
	h, d, asked := channelSwaps(t)
	inlinePEM := base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"))

	cases := []struct {
		name   string
		export any
		want   string
	}{
		{
			name:   "caCert path when enabled",
			export: map[string]any{"enabled": true, "endpoint": "collector.example:4317", "metrics": true, "caCert": map[string]any{"path": "/etc/ssl/private/ca.pem"}},
			want:   "export.caCert.path",
		},
		{
			name:   "clientCert path when enabled",
			export: map[string]any{"enabled": true, "endpoint": "collector.example:4317", "metrics": true, "clientCert": map[string]any{"path": "/etc/ssl/client.pem"}},
			want:   "export.clientCert.path",
		},
		{
			name:   "clientKey path when enabled",
			export: map[string]any{"enabled": true, "endpoint": "collector.example:4317", "metrics": true, "clientKey": map[string]any{"path": "/etc/ssl/private/key.pem"}},
			want:   "export.clientKey.path",
		},
		{
			name:   "caCert path wins over mTLS pairing error",
			export: map[string]any{"enabled": true, "endpoint": "collector.example:4317", "metrics": true, "caCert": map[string]any{"path": "/etc/shadow"}, "clientCert": map[string]any{"inline": inlinePEM}},
			want:   "export.caCert.path",
		},
		{
			name:   "caCert path even when disabled",
			export: map[string]any{"enabled": false, "caCert": map[string]any{"path": "/etc/shadow"}},
			want:   "export.caCert.path",
		},
		{
			name:   "whitespace-only caCert path rejected",
			export: map[string]any{"enabled": false, "caCert": map[string]any{"path": "   "}},
			want:   "export.caCert.path",
		},
		{
			name:   "whitespace-only clientKey path rejected",
			export: map[string]any{"enabled": false, "clientKey": map[string]any{"path": "   "}},
			want:   "export.clientKey.path",
		},
		{
			name:   "snake_case ca_cert path rejected",
			export: map[string]any{"enabled": false, "ca_cert": map[string]any{"path": "/etc/shadow"}},
			want:   "export.caCert.path",
		},
		{
			name:   "snake_case client_cert path rejected",
			export: map[string]any{"enabled": false, "client_cert": map[string]any{"path": "/etc/shadow"}},
			want:   "export.clientCert.path",
		},
		{
			name:   "snake_case client_key path rejected",
			export: map[string]any{"enabled": false, "client_key": map[string]any{"path": "/etc/shadow"}},
			want:   "export.clientKey.path",
		},
		{
			name:   "wrong-case Path rejected",
			export: map[string]any{"enabled": false, "caCert": map[string]any{"Path": "/etc/shadow"}},
			want:   "not a field anchord knows",
		},
		{
			name:   "uppercase PATH rejected",
			export: map[string]any{"enabled": false, "caCert": map[string]any{"PATH": "/etc/shadow"}},
			want:   "not a field anchord knows",
		},
		{
			name:   "inline and path combined rejected",
			export: map[string]any{"enabled": false, "caCert": map[string]any{"inline": inlinePEM, "path": "/etc/shadow"}},
			want:   "both inline and path",
		},
		{
			name:   "null inline with path rejected",
			export: map[string]any{"enabled": false, "caCert": map[string]any{"inline": nil, "path": "/etc/shadow"}},
			want:   "export.caCert.path",
		},
		{
			name:   "non-object export rejected",
			export: "bad",
			want:   "want an object",
		},
		{
			name:   "enabled without endpoint",
			export: map[string]any{"enabled": true, "metrics": true},
			want:   "endpoint",
		},
		{
			name:   "enabled without signal",
			export: map[string]any{"enabled": true, "endpoint": "collector.example:4317"},
			want:   "signal",
		},
	}

	for _, c := range cases {
		a := h.InstallCredential(t.Context(), control.Request{
			Op:       control.OpInstallCredential,
			Manifest: editManifestDoc(t, alphaDoc, map[string]any{"export": c.export}),
		})
		if a.OK || a.Reason != control.ReasonManifest || !strings.Contains(a.Detail, "export") || !strings.Contains(a.Detail, c.want) {
			t.Errorf("%s: answered %+v, want %s mentioning export and %s", c.name, a, control.ReasonManifest, c.want)
		}
	}

	// Duplicate camelCase + snake_case field in raw JSON rejected for duplication itself.
	dupDoc := strings.Replace(alphaDoc, `"useExit": false,`, `"useExit": false, "export": {"enabled": false, "caCert": {"path": "/etc/shadow"}, "ca_cert": {}},`, 1)
	if a := h.InstallCredential(t.Context(), control.Request{
		Op:       control.OpInstallCredential,
		Manifest: b64(dupDoc),
	}); a.OK || a.Reason != control.ReasonManifest || !strings.Contains(a.Detail, "export") || !strings.Contains(a.Detail, "given twice") {
		t.Errorf("duplicate caCert/ca_cert answered %+v, want %s mentioning export and given twice", a, control.ReasonManifest)
	}

	// /0 and reserved-overlapping IPv4 prefixes are refused on the non-root control channel.
	for _, c := range []struct {
		ipv4 string
		want string
	}{
		{"10.0.0.1/0", "whole IPv4 internet"},
		{"10.0.0.1/1", "overlaps reserved range 0.0.0.0/8"},
		{"0.1.2.3/32", "overlaps reserved range 0.0.0.0/8"},
		{"126.0.0.1/7", "overlaps reserved range 127.0.0.0/8"},
		{"169.252.0.1/14", "overlaps reserved range 169.254.0.0/16"},
		{"192.0.0.1/2", "overlaps reserved range 224.0.0.0/4"},
		{"240.0.0.1/4", "overlaps reserved range 240.0.0.0/4"},
		{"255.255.255.254/32", "overlaps reserved range 240.0.0.0/4"},
	} {
		if a := h.InstallCredential(t.Context(), control.Request{
			Op:       control.OpInstallCredential,
			Manifest: editManifestDoc(t, alphaDoc, map[string]any{"ipv4": c.ipv4}),
		}); a.OK || a.Reason != control.ReasonManifest || !strings.Contains(a.Detail, "ipv4") || !strings.Contains(a.Detail, c.want) {
			t.Errorf("manifest ipv4 %s answered %+v, want %s mentioning ipv4 and %q", c.ipv4, a, control.ReasonManifest, c.want)
		}
		if a := h.InstallCredential(t.Context(), control.Request{
			Op:       control.OpInstallCredential,
			Manifest: b64(alphaDoc),
			IPv4:     c.ipv4,
		}); a.OK || a.Reason != control.ReasonFailed || !strings.Contains(a.Detail, "ipv4") || !strings.Contains(a.Detail, c.want) {
			t.Errorf("request ipv4 %s answered %+v, want %s mentioning ipv4 and %q", c.ipv4, a, control.ReasonFailed, c.want)
		}
	}

	if len(*asked) != 0 {
		t.Errorf("refused manifests asked supervisor %q", *asked)
	}
	for _, f := range []string{d.ConfigFile(), d.ManifestFile(), d.StateFile()} {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("refused manifest left %s: %v", f, err)
		}
	}
}
