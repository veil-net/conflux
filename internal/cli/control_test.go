package cli

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// installedService is a registered boot service, which changes nothing it is asked to.
type installedService struct{ noService }

func (installedService) Installed() (bool, error) { return true, nil }

// fixedTermDoc is alphaDoc with no renewal fields: what an issuer that does not renew writes.
var fixedTermDoc = strings.NewReplacer(
	`"renewalUrl": "https://api.veilnet.com.au/ghosts/alpha/renew",`, "",
	`"renewalAuth": "anchor-id",`, "").Replace(alphaDoc)

// TestStatusAnswersTheContractFields: the channel's status answers what an app reads, by the
// names docs/control.md gives them -- whether the service is installed and what it runs is up,
// the mode, the exit, the anchor, its taints, when its credential expires and how it is renewed,
// and who installed the configuration -- read from the configuration, the credential, the state
// and the readiness marker, and leaves out what there is none of. Asked for the report, it
// answers what root's conflux status prints, and its exit.
func TestStatusAnswersTheContractFields(t *testing.T) {
	expiry := time.Date(2126, 9, 13, 4, 12, 0, 0, time.UTC)
	tried := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	wintun := map[bool]any{true: control.WintunMissing}[runtime.GOOS == "windows"]

	for name, tc := range map[string]struct {
		configured bool
		doc        string
		state      *config.State
		ready      bool
		want       map[string]any
	}{
		"running, renewing": {
			configured: true, doc: alphaDoc, ready: true,
			state: &config.State{AnchorID: "anchorabc", NotAfter: expiry},
			want: map[string]any{
				"installed": true, "running": true, "mode": "tun", "exit": true, "anchorId": "anchorabc",
				"taint": "t1,t2", "credentialExpiry": "2126-09-13T04:12:00Z", "renewal": "ok",
				"installedBy": "admin", "wintun": wintun,
			},
		},
		"stopped, a renewal failing": {
			configured: true, doc: alphaDoc,
			state: &config.State{AnchorID: "anchorabc", NotAfter: expiry, LastRenewalError: "no route", LastRenewalTry: tried},
			want: map[string]any{
				"installed": true, "running": false, "mode": "tun", "exit": true, "anchorId": "anchorabc",
				"taint": "t1,t2", "credentialExpiry": "2126-09-13T04:12:00Z", "renewal": "failing",
				"renewalFailingSince": "2026-12-10T08:00:00Z", "installedBy": "admin", "wintun": wintun,
			},
		},
		"a fixed-term credential, never started": {
			configured: true, doc: fixedTermDoc,
			want: map[string]any{
				"installed": true, "running": false, "mode": "tun", "exit": true, "taint": "t1,t2",
				"credentialExpiry": "2126-09-13T04:12:00Z", "renewal": "fixed-term", "installedBy": "admin",
				"wintun": wintun,
			},
		},
		"nothing configured": {
			want: map[string]any{"installed": true, "running": false, "exit": false},
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := pathstest.Root(t)
			withServices(t, installedService{})

			if tc.configured {
				cfg := &config.Config{Mode: config.ModeTUN, UseExit: true, Taints: []string{"t1", "t2"}}
				if err := config.Save(d, cfg); err != nil {
					t.Fatal(err)
				}
			}

			if tc.doc != "" {
				holdCredential(t, d, tc.doc)
			}

			if tc.state != nil {
				if err := config.SaveState(d, tc.state); err != nil {
					t.Fatal(err)
				}
			}

			if tc.ready {
				if err := daemon.MarkReady(d, "anchorabc"); err != nil {
					t.Fatal(err)
				}
			}

			for k, v := range tc.want {
				if v == nil {
					delete(tc.want, k)
				}
			}

			a := controlHandler{d: d}.Status(t.Context(), false)
			if !a.OK || a.Report != "" {
				t.Fatalf("status answered %+v", a)
			}

			if got := fieldsOf(t, a.Status); !maps.Equal(got, tc.want) {
				t.Errorf("status answered\n  %v\nwant\n  %v", got, tc.want)
			}
		})
	}

	t.Run("report", func(t *testing.T) {
		d := pathstest.Root(t)
		withServices(t, installedService{})

		was := statusReport
		statusReport = func(context.Context) (string, int) { return "conflux status, as root prints it\n", ExitNoConfig }

		t.Cleanup(func() { statusReport = was })

		a := controlHandler{d: d}.Status(t.Context(), true)
		if !a.OK || a.Report != "conflux status, as root prints it\n" || a.ReportExit != ExitNoConfig {
			t.Errorf("status asked for its report answered %+v", a)
		}
	})
}

// fieldsOf is st as the channel sends it, each field by its name.
func fieldsOf(t *testing.T, st *control.Status) map[string]any {
	t.Helper()

	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}

	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}

	return fields
}

// lifecycleService is a registered boot service that records what it is asked, and whether the
// machine was kept down when it was asked to restart.
type lifecycleService struct {
	noService

	d             paths.Dirs
	steps         *[]string
	downAtRestart *bool
	downAtInstall *bool
	restartFails  bool
}

func (s lifecycleService) Installed() (bool, error) { return true, nil }
func (s lifecycleService) Stop() error              { *s.steps = append(*s.steps, "stop"); return nil }

func (s lifecycleService) Install(string, ...string) error {
	*s.steps = append(*s.steps, "install")

	if s.downAtInstall != nil {
		*s.downAtInstall = daemon.IsDown(s.d)
	}

	return nil
}

func (s lifecycleService) Restart() error {
	*s.steps = append(*s.steps, "restart")
	*s.downAtRestart = daemon.IsDown(s.d)

	if s.restartFails {
		return errors.New("the service manager refused the restart")
	}

	return nil
}

// TestRootsDownKeepsTheServiceServing: where the control channel is served, root's down keeps the
// machine down -- the record a supervisor that serves the channel starts no anchor while it is
// there -- and restarts the service, which comes back serving the channel with nothing started,
// rather than stopping it; the BSDs, which serve no channel, stop the service as before, and a
// reboot brings it back. Whatever starts the anchor again -- start, install, and up, proxy, seed
// and observe -- withdraws the record first.
func TestRootsDownKeepsTheServiceServing(t *testing.T) {
	d := pathstest.Root(t)
	asRoot(t, true)

	var (
		steps               []string
		down, downAtInstall bool
	)

	withServices(t, lifecycleService{d: d, steps: &steps, downAtRestart: &down, downAtInstall: &downAtInstall})

	out, errOut, code := capture(t, "down")
	if code != ExitOK {
		t.Fatalf("down exited %d:\n%s%s", code, out, errOut)
	}

	if control.Path() == "" {
		if !slices.Equal(steps, []string{"stop"}) || daemon.IsDown(d) {
			t.Fatalf("down, serving no channel, took %q and kept down %v; want the service stopped", steps, daemon.IsDown(d))
		}

		return
	}

	// The service given this conflux, one that keeps a down, before it is restarted into it.
	if !slices.Equal(steps, []string{"install", "restart"}) || !down || downAtInstall {
		t.Fatalf("down took %q, the machine kept down at the registration: %v, at the restart: %v; want the "+
			"service registered, then the record, then a restart, kept down", steps, downAtInstall, down)
	}

	if strings.Contains(out, "reboot brings") {
		t.Errorf("down says a reboot brings the anchor back:\n%s", out)
	}

	// A start, through the one path every start takes, restarts with the record withdrawn.
	if _, err := restartWith(d, services()); err != nil {
		t.Fatal(err)
	}

	if down || daemon.IsDown(d) {
		t.Error("a start left the machine kept down")
	}

	// A down whose restart fails did not happen, and is not kept: no reboot keeps the machine down
	// for it.
	steps = nil
	withServices(t, lifecycleService{d: d, steps: &steps, downAtRestart: &down, restartFails: true})

	if _, _, code := capture(t, "down"); code == ExitOK {
		t.Error("down succeeded with its restart refused")
	}

	if daemon.IsDown(d) {
		t.Error("a down whose restart failed left the machine kept down")
	}

	// One that fails on a machine an earlier down keeps down leaves that down as it was.
	if err := daemon.MarkDown(d); err != nil {
		t.Fatal(err)
	}

	if _, _, code := capture(t, "down"); code == ExitOK {
		t.Error("down succeeded with its restart refused")
	}

	if !daemon.IsDown(d) {
		t.Error("a down whose restart failed took back the down an earlier one made")
	}
}

// TestTheChannelsStartAndDown: over the channel, down keeps the machine down and answers once the
// supervisor has stopped the anchor, and start, with nothing configured, is refused not-configured,
// with root's words, leaving the machine as it was.
func TestTheChannelsStartAndDown(t *testing.T) {
	d := pathstest.Root(t)
	withServices(t, installedService{})

	h := controlHandler{sup: &daemon.Supervisor{Dirs: d}, d: d}

	if a := h.Down(t.Context()); !a.OK || a.Status == nil || !daemon.IsDown(d) {
		t.Fatalf("down answered %+v, kept down %v", a, daemon.IsDown(d))
	}

	a := h.Start(t.Context(), false)
	if a.OK || a.Reason != control.ReasonNotConfigured || a.Detail != noConfiguration {
		t.Errorf("start with nothing configured answered %+v", a)
	}

	if !daemon.IsDown(d) {
		t.Error("a start refused withdrew the down")
	}
}

// TestUpdateMovesAServingSupervisorOntoTheNewConflux: where the control channel is served, the
// service runs while no anchor does -- nothing configured, or kept down -- so an update that finds
// no anchor running restarts it onto the new conflux rather than leave the old one serving the
// channel until a reboot; the machine kept down stays down. The BSDs, which serve no channel,
// leave a stopped service stopped.
func TestUpdateMovesAServingSupervisorOntoTheNewConflux(t *testing.T) {
	d := pathstest.Root(t)
	asRoot(t, true)

	var (
		steps []string
		down  bool
	)

	withServices(t, lifecycleService{d: d, steps: &steps, downAtRestart: &down})
	captureUI(t)

	if err := daemon.MarkDown(d); err != nil {
		t.Fatal(err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	if code := moveService(t.Context(), exe); code != ExitOK {
		t.Fatalf("moveService exited %d", code)
	}

	// The new conflux registered, as every update registers it, and, serving the channel, the
	// service restarted into it.
	want := []string{"install", "restart"}
	if control.Path() == "" {
		want = []string{"install"}
	}

	if !slices.Equal(steps, want) || !daemon.IsDown(d) {
		t.Errorf("an update with no anchor running took %q, kept down %v; want %q, kept down", steps, daemon.IsDown(d), want)
	}

	if control.Path() != "" && !down {
		t.Error("the update's restart withdrew the down")
	}
}

// TestControlHandlerPeers: peers answers OK with no peers when no anchor is running (without
// calling anchorctl), maps running peers to control.Peer entries when ready, and returns failed
// on unexpected errors.
func TestControlHandlerPeers(t *testing.T) {
	d := pathstest.Root(t)
	h := controlHandler{d: d}

	orig := listRunningPeers
	t.Cleanup(func() { listRunningPeers = orig })

	called := false
	listRunningPeers = func(context.Context, paths.Dirs) ([]anchorctl.Peer, error) {
		called = true

		return []anchorctl.Peer{{
			ID:           "anchordata1",
			OverlayIPv6:  "fd80::2",
			OverlayIPv4:  "10.8.0.2",
			Connected:    true,
			OffersRelay:  true,
			Carrier:      "udp",
			Reachability: "direct",
			RTT:          "19ms",
		}}, nil
	}

	if a := h.Peers(t.Context()); !a.OK || len(a.Peers) != 0 || called {
		t.Fatalf("stopped Peers() = %+v (called=%v), want empty OK without calling anchorctl", a, called)
	}

	if err := daemon.MarkReady(d, "anchorabc"); err != nil {
		t.Fatal(err)
	}

	a := h.Peers(t.Context())
	wantPeer := control.Peer{
		ID:           "anchordata1",
		OverlayIPv6:  "fd80::2",
		OverlayIPv4:  "10.8.0.2",
		Connected:    true,
		OffersRelay:  true,
		Carrier:      "udp",
		Reachability: "direct",
		RTT:          "19ms",
	}
	if !a.OK || !called || !slices.Equal(a.Peers, []control.Peer{wantPeer}) {
		t.Fatalf("ready Peers() = %+v (called=%v), want [%+v]", a, called, wantPeer)
	}

	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}

	wantJSON := `{"ok":true,"peers":[{"id":"anchordata1","overlayIpv6":"fd80::2","overlayIpv4":"10.8.0.2","connected":true,"offersRelay":true,"carrier":"udp","reachability":"direct","rtt":"19ms"}]}`
	if string(raw) != wantJSON {
		t.Fatalf("Peers JSON = %s, want %s", raw, wantJSON)
	}

	// Ready with empty peer list omits `peers`
	listRunningPeers = func(context.Context, paths.Dirs) ([]anchorctl.Peer, error) {
		return nil, nil
	}

	empty := h.Peers(t.Context())
	if !empty.OK || len(empty.Peers) != 0 {
		t.Fatalf("empty ready Peers() = %+v, want empty OK", empty)
	}

	rawEmpty, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}

	if string(rawEmpty) != `{"ok":true}` {
		t.Fatalf("empty Peers JSON = %s, want {\"ok\":true}", rawEmpty)
	}

	// Disconnected known peer keeps connected:false and omits empty optional fields
	listRunningPeers = func(context.Context, paths.Dirs) ([]anchorctl.Peer, error) {
		return []anchorctl.Peer{{ID: "anchorknown1"}}, nil
	}

	rawKnown, err := json.Marshal(h.Peers(t.Context()))
	if err != nil {
		t.Fatal(err)
	}

	if string(rawKnown) != `{"ok":true,"peers":[{"id":"anchorknown1","connected":false}]}` {
		t.Fatalf("known peer JSON = %s", rawKnown)
	}

	listRunningPeers = func(context.Context, paths.Dirs) ([]anchorctl.Peer, error) {
		return nil, errors.New("socket boom")
	}

	if a := h.Peers(t.Context()); a.OK || a.Reason != control.ReasonFailed || !strings.Contains(a.Detail, "socket boom") {
		t.Fatalf("error Peers() = %+v, want failed with detail", a)
	}
}
