package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

const renewTestAnchor = "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"

// issuer stands in for the renewal route. Its Date header is the clock conflux
// measures against, offset by skew; bootstrap is the list it answers with, and lapsed
// answers with a notAfter this machine's clock sees as gone and the issuer's, skew
// behind it, does not: a renewal that is taken, and is due again at once.
type issuer struct {
	srv       *httptest.Server
	calls     atomic.Int32
	skew      time.Duration
	fail      bool
	lapsed    bool
	chain     []byte
	bootstrap []string

	mu   sync.Mutex
	body string // the last request's
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	t.Setenv(config.InsecureAPIEnv, "1")

	is := &issuer{chain: []byte("a renewed chain"), bootstrap: []string{"api.veilnet.com.au:4700"}}
	is.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.calls.Add(1)
		w.Header().Set("Date", time.Now().Add(-is.skew).UTC().Format(http.TimeFormat))

		b, _ := io.ReadAll(r.Body)
		is.mu.Lock()
		is.body = string(b)
		is.mu.Unlock()

		if is.fail {
			http.Error(w, `{"message":"down"}`, http.StatusServiceUnavailable)

			return
		}

		notAfter := time.Now().Add(30 * 24 * time.Hour)
		if is.lapsed {
			notAfter = time.Now().Add(-is.skew / 2)
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"chain":     base64.StdEncoding.EncodeToString(is.chain),
			"notAfter":  notAfter.UTC().Format(time.RFC3339),
			"bootstrap": is.bootstrap,
		})
	}))
	t.Cleanup(is.srv.Close)

	return is
}

// asked is what the last request sent.
func (is *issuer) asked(t *testing.T) (req struct {
	AnchorID string   `json:"anchorId"`
	Taints   []string `json:"taints"`
},
) {
	t.Helper()
	is.mu.Lock()
	defer is.mu.Unlock()

	if err := json.Unmarshal([]byte(is.body), &req); err != nil {
		t.Fatalf("the request body %q: %v", is.body, err)
	}

	return req
}

// configOf is the configuration a test machine was saved with.
func configOf(t *testing.T, d paths.Dirs) *config.Config {
	t.Helper()

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	return cfg
}

// saveDoc stores a manifest document as the machine's credential.
func saveDoc(t *testing.T, d paths.Dirs, doc map[string]any) {
	t.Helper()

	b, _ := json.Marshal(doc)

	if err := config.SaveManifest(d, config.Envelope(base64.StdEncoding.EncodeToString(b))); err != nil {
		t.Fatal(err)
	}
}

// machine is a configured, enrolled machine whose credential was issued at issued and
// expires at expires, renewing against is.
func machine(t *testing.T, is *issuer, issued, expires time.Time) paths.Dirs {
	t.Helper()

	d := pathstest.Root(t)

	if err := config.Save(d, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}, APIBaseURL: is.srv.URL}); err != nil {
		t.Fatal(err)
	}

	if err := config.SaveState(d, &config.State{AnchorID: renewTestAnchor}); err != nil {
		t.Fatal(err)
	}

	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":      base64.StdEncoding.EncodeToString([]byte("the first chain")),
		"issuedAt":   issued.UTC().Format(enrol.ManifestTime),
		"notAfter":   expires.UTC().Format(enrol.ManifestTime),
		"taints":     []string{"t"},
		"bootstrap":  []string{"genesis.veilnet.com.au:4700"},
		"renewalUrl": is.srv.URL + "/ghosts/alpha/renew", "renewalAuth": "anchor-id",
	})

	return d
}

func stored(t *testing.T, d paths.Dirs) *enrol.Manifest {
	t.Helper()

	env, err := config.LoadManifest(d)
	if err != nil {
		t.Fatal(err)
	}

	m, err := enrol.Decode(env)
	if err != nil {
		t.Fatal(err)
	}

	return m
}

// TestRenewNowSplicesAndInstalls: the renewed chain is on disk, with the expiry and
// the moment it arrived, before it is installed; the state mirrors it and records the
// clock.
func TestRenewNowSplicesAndInstalls(t *testing.T) {
	is := newIssuer(t)
	is.skew = 10 * time.Minute

	d := machine(t, is, time.Now().Add(-5*24*time.Hour), time.Now().Add(2*24*time.Hour))
	before := time.Now()

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err != nil {
		t.Fatalf("RenewNow: %v", err)
	}

	m := stored(t, d)
	if m.IssuedAt().Before(before.Add(-time.Second)) || m.NotAfter().Before(time.Now().Add(29*24*time.Hour)) {
		t.Errorf("the manifest holds a window of %v to %v, want the renewed one", m.IssuedAt(), m.NotAfter())
	}

	st, err := config.LoadState(d)
	if err != nil {
		t.Fatal(err)
	}

	if !st.NotAfter.Equal(m.NotAfter()) || !st.IssuedAt.Equal(m.IssuedAt()) || st.LastRenewalError != "" {
		t.Errorf("the state (%v to %v, error %q) does not mirror the manifest", st.IssuedAt, st.NotAfter, st.LastRenewalError)
	}

	if st.ClockSkew < 9*time.Minute || st.ClockSkew > 11*time.Minute {
		t.Errorf("ClockSkew = %v, want about ten minutes", st.ClockSkew)
	}

	// What conflux does next depends on the window, and it is the renewed one: not due.
	if dueAt(st.IssuedAt, st.NotAfter, time.Now()) {
		t.Error("a credential renewed a moment ago reads as due again")
	}

	// The bootstrap list the issuer answered with is the next start's.
	if got := m.Bootstrap(); !slices.Equal(got, is.bootstrap) {
		t.Errorf("the manifest's bootstrap is %v, want the renewal's %v", got, is.bootstrap)
	}
}

// TestTheRenewedChainArrivesOnStdin: what the issuer answered is handed to anchorctl on
// stdin, byte for byte, and no file of it is left behind: a renewal writes the manifest it
// splices into, and nothing else.
func TestTheRenewedChainArrivesOnStdin(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-5*24*time.Hour), time.Now().Add(2*24*time.Hour))

	sent := filepath.Join(t.TempDir(), "sent")
	t.Setenv(fakeAnchorctlRenewedEnv, sent)

	before, err := os.ReadDir(d.Root)
	if err != nil {
		t.Fatal(err)
	}

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err != nil {
		t.Fatalf("RenewNow: %v", err)
	}

	got, err := os.ReadFile(sent)
	if err != nil {
		t.Fatalf("anchorctl renew was handed nothing: %v", err)
	}

	if !bytes.Equal(got, is.chain) {
		t.Errorf("anchorctl renew was handed %q, want the issuer's chain %q", got, is.chain)
	}

	after, err := os.ReadDir(d.Root)
	if err != nil {
		t.Fatal(err)
	}

	// What was there, and the lock every renewal takes: never a file of the chain.
	had := map[string]bool{d.LockFile(): true}
	for _, e := range before {
		had[filepath.Join(d.Root, e.Name())] = true
	}

	for _, e := range after {
		if p := filepath.Join(d.Root, e.Name()); !had[p] {
			t.Errorf("a renewal left %s behind", p)
		}
	}
}

// TestARenewalReachesTheObserver: anchor's observer holds its credential apart from the
// anchor's, so a renewal is installed on both where both run, the chain on stdin each time,
// and observing alone on the observer only: there is no anchor to install it on.
func TestARenewalReachesTheObserver(t *testing.T) {
	for name, mode := range map[string]config.Mode{"beside an anchor": config.ModeProxy, "observing alone": config.ModeObserve} {
		t.Run(name, func(t *testing.T) {
			is := newIssuer(t)
			d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

			cfg := configOf(t, d)
			cfg.Mode, cfg.Observer = mode, &config.Observer{}

			if err := config.Save(d, cfg); err != nil {
				t.Fatal(err)
			}

			log := filepath.Join(t.TempDir(), "anchorctl.log")
			t.Setenv(fakeAnchorctlLogEnv, log)

			cred := filepath.Join(t.TempDir(), "cred")
			t.Setenv(fakeAnchorctlCredEnv, cred)

			if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err != nil {
				t.Fatalf("RenewNow: %v", err)
			}

			if got, err := os.ReadFile(cred); err != nil || !bytes.Equal(got, is.chain) {
				t.Errorf("the observer was handed %q (%v), want the issuer's chain %q", got, err, is.chain)
			}

			if got, want := slices.Contains(ran(t, log), "renew"), mode != config.ModeObserve; got != want {
				t.Errorf("anchorctl renew run %v, want %v: %v", got, want, ran(t, log))
			}
		})
	}
}

// TestRenewalRestatesTheGrantedTaints: the issuer keeps no record of an alpha anchor's
// taints and the running anchor refuses a chain granting others, so a renewal asks for
// the ones the manifest names -- never conflux.json's, whatever it says.
func TestRenewalRestatesTheGrantedTaints(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	cfg := configOf(t, d)
	cfg.Taints = []string{"other"}

	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err != nil {
		t.Fatalf("RenewNow: %v", err)
	}

	if got := is.asked(t); got.AnchorID != renewTestAnchor || !slices.Equal(got.Taints, []string{"t"}) {
		t.Errorf("the renewal asked for %+v, want %s in [t]", got, renewTestAnchor)
	}

	if got := stored(t, d).Taints(); !slices.Equal(got, []string{"t"}) {
		t.Errorf("the renewed manifest grants %v, want [t] kept", got)
	}
}

// TestAnAnswerWithNoBootstrapKeepsTheList: a renewal whose answer carries no list conflux
// can use leaves the manifest's own, rather than a machine with nowhere to start from.
func TestAnAnswerWithNoBootstrapKeepsTheList(t *testing.T) {
	is := newIssuer(t)
	is.bootstrap = nil

	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err != nil {
		t.Fatalf("RenewNow: %v", err)
	}

	if got := stored(t, d).Bootstrap(); !slices.Equal(got, []string{"genesis.veilnet.com.au:4700"}) {
		t.Errorf("the manifest's bootstrap is %v, want its own kept", got)
	}
}

// TestAFailedRenewalIsRecorded: the error is kept for status, and the manifest is the
// one the anchor is running on.
func TestAFailedRenewalIsRecorded(t *testing.T) {
	is := newIssuer(t)
	is.fail = true

	d := machine(t, is, time.Now().Add(-5*24*time.Hour), time.Now().Add(2*24*time.Hour))
	chain := stored(t, d).NotAfter()

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err == nil {
		t.Fatal("RenewNow succeeded against an issuer that is down")
	}

	st, _ := config.LoadState(d)
	if st.LastRenewalError == "" || st.LastRenewalTry.IsZero() {
		t.Errorf("the failure was not recorded: %+v", st)
	}

	if !stored(t, d).NotAfter().Equal(chain) {
		t.Error("a failed renewal changed the stored credential")
	}
}

// TestAFailedInstallIsDueAgain: a renewed chain the running anchor would not take is
// kept on disk for the next start, but the state goes on describing the chain the anchor
// holds -- so the timer asks again rather than sleeping until the renewed one is due,
// and status says what failed.
func TestAFailedInstallIsDueAgain(t *testing.T) {
	is := newIssuer(t)

	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))
	t.Setenv(fakeAnchorctlFailEnv, "renew")

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err == nil {
		t.Fatal("RenewNow succeeded with an install the anchor refused")
	}

	if !stored(t, d).NotAfter().After(time.Now().Add(29 * 24 * time.Hour)) {
		t.Error("the renewed chain was not kept for the next start")
	}

	st, _ := config.LoadState(d)
	if !dueAt(st.IssuedAt, st.NotAfter, time.Now()) {
		t.Errorf("the state reads %v to %v, which is not due, so the timer would sleep past the running chain",
			st.IssuedAt, st.NotAfter)
	}

	if !strings.Contains(st.LastRenewalError, "refused") {
		t.Errorf("LastRenewalError = %q, want the install's refusal", st.LastRenewalError)
	}
}

// TestARenewalNothingRunningTakesStands: a renewal that nothing running takes is no failure.
// Beside an anchor that is not running -- one that could not start beside the observer, or one
// the watcher is rebuilding -- anchord answers it with "no anchor is running"; an observer
// stopped by hand holds no credential to install it on, and anchorctl says so, where the anchor
// beside it takes it. Either way what is not running starts on the renewed chain on disk: the
// renewal stands, the state mirrors it, and the timer's next look asks the issuer nothing,
// rather than renewing again every minute.
func TestARenewalNothingRunningTakesStands(t *testing.T) {
	for name, c := range map[string]struct {
		env, value string   // what the stand-in anchorctl says is not running
		observer   bool     // whether the machine observes
		ran        []string // what anchorctl was asked, to install the renewal
	}{
		"with no anchor running":             {env: fakeAnchorctlStatusEnv, value: "none", ran: []string{"renew"}},
		"beside an observer stopped by hand": {env: fakeAnchorctlObserverEnv, value: "stopped", observer: true, ran: []string{"renew", "observe"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(c.env, c.value)

			is := newIssuer(t)
			d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

			if c.observer {
				cfg := configOf(t, d)
				cfg.Observer = &config.Observer{}

				if err := config.Save(d, cfg); err != nil {
					t.Fatal(err)
				}
			}

			log := filepath.Join(t.TempDir(), "anchorctl.log")
			t.Setenv(fakeAnchorctlLogEnv, log)

			ctl := fakeCtl(t)

			if err := RenewNow(t.Context(), d, ctl, nil); err != nil {
				t.Errorf("RenewNow: %v", err)
			}

			if cmds := ran(t, log); !slices.Equal(cmds, c.ran) {
				t.Errorf("anchorctl ran %v; want %v", cmds, c.ran)
			}

			m := stored(t, d)

			st, err := config.LoadState(d)
			if err != nil {
				t.Fatal(err)
			}

			if !st.IssuedAt.Equal(m.IssuedAt()) || !st.NotAfter.Equal(m.NotAfter()) || st.LastRenewalError != "" {
				t.Errorf("the state (%v to %v, error %q) does not mirror the renewed manifest (%v to %v)",
					st.IssuedAt, st.NotAfter, st.LastRenewalError, m.IssuedAt(), m.NotAfter())
			}

			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()

			(&Supervisor{Dirs: d, ctl: ctl}).renewLoop(ctx, nil)

			if n := is.calls.Load(); n != 1 {
				t.Errorf("the issuer was asked %d times, want the one renewal", n)
			}
		})
	}
}

// TestTheTimerWaitsAfterARenewal: a renewal that succeeds is followed by minSleep at least
// before the timer looks again, as a failed one is, so an issuer answering with a window
// already gone is not asked again at once, and again, for as long as it answers so.
func TestTheTimerWaitsAfterARenewal(t *testing.T) {
	is := newIssuer(t)
	is.skew, is.lapsed = time.Minute, true

	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()

	(&Supervisor{Dirs: d, ctl: fakeCtl(t)}).renewLoop(ctx, nil)

	if n := is.calls.Load(); n != 1 {
		t.Errorf("the timer renewed %d times in 500ms, want once, then minSleep", n)
	}

	if st, err := config.LoadState(d); err != nil || st.LastRenewalError != "" {
		t.Errorf("the renewal did not succeed: %v %q", err, st.LastRenewalError)
	}
}

// TestAnEnrolmentIsKeptBeforeItIsRead: a document this build cannot read is still
// written -- it is the only copy of an identity -- and then refused, permanently.
func TestAnEnrolmentIsKeptBeforeItIsRead(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "1")

	d := pathstest.Root(t)

	future := base64.StdEncoding.EncodeToString([]byte(`{"formatVersion":2,"kind":"anchor"}`))

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"credentials": future})
	}))
	t.Cleanup(api.Close)

	cfg := &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}, APIBaseURL: api.URL}

	_, _, _, err := credential(t.Context(), d, &config.State{}, cfg, nopReporter{})
	if err == nil || !Permanent(err) {
		t.Fatalf("credential() = %v, want a permanent refusal", err)
	}

	b, err := os.ReadFile(d.ManifestFile())
	if err != nil || string(b) != future+"\n" {
		t.Errorf("the enrolment was not kept: %q, %v", b, err)
	}
}

// TestAStoredCredentialSpelledOtherwiseIsRefusedForGood: a credential stored before Decode
// refused a field anchor reads under another spelling is refused at every start, for good, and
// by a renewal, naming the key, as security.md says.
func TestAStoredCredentialSpelledOtherwiseIsRefusedForGood(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-time.Hour), time.Now().Add(29*24*time.Hour))

	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":    base64.StdEncoding.EncodeToString([]byte("the chain")),
		"issuedAt": time.Now().Add(-29 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"notAfter": time.Now().Add(time.Hour).UTC().Format(enrol.ManifestTime),
		"taints":   []string{"t"}, "liſtenPort": 53,
		"renewalUrl": is.srv.URL + "/ghosts/alpha/renew", "renewalAuth": "anchor-id",
	})

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	st, err := config.LoadState(d)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := credential(t.Context(), d, st, cfg, nopReporter{}); err == nil || !Permanent(err) || !strings.Contains(err.Error(), `"liſtenPort"`) {
		t.Errorf("a start answered %v, want a refusal for good naming the key", err)
	}

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); err == nil || !strings.Contains(err.Error(), `"liſtenPort"`) {
		t.Errorf("a renewal answered %v, want a refusal naming the key", err)
	}
}

// enroller stands in for POST /ghosts/alpha, answering with a document that grants
// grants, and recording what it was asked for.
func enroller(t *testing.T, grants []string) (*httptest.Server, *[]string, *atomic.Int32) {
	t.Helper()
	t.Setenv(config.InsecureAPIEnv, "1")

	var (
		asked []string
		calls atomic.Int32
	)

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)

		var in struct {
			Taints []string `json:"taints"`
		}

		_ = json.NewDecoder(r.Body).Decode(&in)
		asked = in.Taints

		doc, _ := json.Marshal(map[string]any{
			"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
			"chain":      base64.StdEncoding.EncodeToString([]byte("chain")),
			"issuedAt":   time.Now().UTC().Format(enrol.ManifestTime),
			"notAfter":   time.Now().Add(30 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
			"taints":     grants,
			"renewalUrl": "http://" + r.Host + "/ghosts/alpha/renew", "renewalAuth": "anchor-id",
		})

		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"credentials": base64.StdEncoding.EncodeToString(doc)})
	}))
	t.Cleanup(api.Close)

	return api, &asked, &calls
}

// TestAnEnrolmentAsksForTheConfiguredTaints: the taints conflux.json names are the
// request, so the credential that comes back commits to them.
func TestAnEnrolmentAsksForTheConfiguredTaints(t *testing.T) {
	d := dirs(t)
	api, asked, _ := enroller(t, []string{"office", "lab"})

	cfg := &config.Config{Mode: config.ModeProxy, Taints: []string{"office", "lab"}, APIBaseURL: api.URL}

	_, m, _, err := credential(t.Context(), d, &config.State{}, cfg, nopReporter{})
	if err != nil {
		t.Fatalf("credential() = %v", err)
	}

	if !slices.Equal(*asked, cfg.Taints) || !slices.Equal(m.Taints(), cfg.Taints) {
		t.Errorf("asked for %v and was granted %v, want %v both", *asked, m.Taints(), cfg.Taints)
	}
}

// TestAnEnrolmentWithNoTaintsIsRefused: conflux never asks the alpha realm for its
// shared compartment, so an emptied conflux.json is refused for good, with no call.
func TestAnEnrolmentWithNoTaintsIsRefused(t *testing.T) {
	d := dirs(t)
	api, _, calls := enroller(t, nil)

	cfg := &config.Config{Mode: config.ModeProxy, APIBaseURL: api.URL}

	_, _, _, err := credential(t.Context(), d, &config.State{}, cfg, nopReporter{})
	if !Permanent(err) || !errors.Is(err, enrol.ErrNoTaints) {
		t.Errorf("credential() = %v, want a permanent ErrNoTaints", err)
	}

	if calls.Load() != 0 {
		t.Errorf("made %d calls to the API, want none", calls.Load())
	}
}

// TestAnEnrolmentGrantingOtherTaintsIsKeptAndRefused: the response is the only copy of an
// identity, so it is kept even when the issuer granted other taints than were asked for --
// and the machine is refused for good, since no renewal can move it.
func TestAnEnrolmentGrantingOtherTaintsIsKeptAndRefused(t *testing.T) {
	d := dirs(t)
	api, _, _ := enroller(t, []string{"somebody-else"})

	cfg := &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}, APIBaseURL: api.URL}

	_, _, _, err := credential(t.Context(), d, &config.State{}, cfg, nopReporter{})

	var te *enrol.TaintsError
	if !Permanent(err) || !errors.As(err, &te) {
		t.Errorf("credential() = %v, want a permanent TaintsError", err)
	}

	if !config.HasManifest(d) {
		t.Error("the enrolment was not kept")
	}
}

// TestAPreTaintEnrolmentIsRefusedForGood: an alpha credential enrolled before the realm
// granted taints grants none, which anchor will not start under any taint conflux names
// and conflux will not start in the shared compartment. Refused for good, with no call,
// saying what draws a new one -- whatever conflux.json says.
func TestAPreTaintEnrolmentIsRefusedForGood(t *testing.T) {
	for name, configured := range map[string][]string{
		"configured with a taint": {"t"},
		"configured with none":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			is := newIssuer(t)
			d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

			doc := map[string]any{
				"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
				"chain":      base64.StdEncoding.EncodeToString([]byte("an old chain")),
				"issuedAt":   time.Now().Add(-25 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
				"notAfter":   time.Now().Add(5 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
				"taints":     []string{},
				"renewalUrl": is.srv.URL + "/ghosts/alpha/renew", "renewalAuth": "anchor-id",
			}
			saveDoc(t, d, doc)

			cfg := configOf(t, d)
			cfg.Taints = configured

			_, _, _, err := credential(t.Context(), d, &config.State{AnchorID: renewTestAnchor}, cfg, nopReporter{})
			if !Permanent(err) || !strings.Contains(err.Error(), "conflux reset") {
				t.Errorf("credential() = %v, want a permanent refusal naming the way out", err)
			}

			if is.calls.Load() != 0 {
				t.Errorf("made %d calls to the issuer, want none", is.calls.Load())
			}
		})
	}
}

// TestAnIssuedCredentialMayGrantNone: a guardian's credential granting no taints is its
// own realm's default compartment, and starts as it is.
func TestAnIssuedCredentialMayGrantNone(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now(), time.Now().Add(30*24*time.Hour))

	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":      base64.StdEncoding.EncodeToString([]byte("a guardian's chain")),
		"issuedAt":   time.Now().UTC().Format(enrol.ManifestTime),
		"notAfter":   time.Now().Add(30 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"taints":     []string{},
		"renewalUrl": is.srv.URL + "/nodes/x/credential", "renewalAuth": "node-secret", "renewalSecret": "x.y",
	})

	cfg := configOf(t, d)
	cfg.Taints = nil

	if _, _, _, err := credential(t.Context(), d, &config.State{AnchorID: renewTestAnchor}, cfg, nopReporter{}); err != nil {
		t.Errorf("credential() = %v, want a start in the realm's default compartment", err)
	}
}

// TestAStaleClockIsMeasuredAgain: a start whose credential is current makes no call,
// unless the clock was last measured wrong -- then it renews to measure again, so a
// fixed clock is not refused on an old figure, and a wrong one is still refused.
func TestAStaleClockIsMeasuredAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		skew    time.Duration
		refused bool
	}{
		"the clock was fixed":             {0, false},
		"within anchor's allowance":       {5 * time.Minute, false},
		"past a fresh credential's start": {20 * time.Minute, true},
	} {
		t.Run(name, func(t *testing.T) {
			is := newIssuer(t)
			is.skew = tc.skew

			d := machine(t, is, time.Now(), time.Now().Add(30*24*time.Hour))
			st := &config.State{AnchorID: renewTestAnchor, ClockSkew: 30 * time.Minute}

			_, _, _, err := credential(t.Context(), d, st, configOf(t, d), nopReporter{})

			if is.calls.Load() != 1 {
				t.Errorf("made %d calls to the issuer, want the one that measures", is.calls.Load())
			}

			var skew *enrol.SkewError
			if got := errors.As(err, &skew); got != tc.refused {
				t.Errorf("credential() = %v, want refused = %v", err, tc.refused)
			}
		})
	}
}

// TestAFixedTermCredentialIsNotRenewed: a manifest naming nowhere to renew it -- a node
// traveller minted for a century -- is asked nothing, at a start or by hand, even with
// its window two thirds gone and a clock last measured wrong. RenewNow says why, and
// records no failure, because nothing failed.
func TestAFixedTermCredentialIsNotRenewed(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-5*24*time.Hour), time.Now().Add(2*24*time.Hour))

	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":    base64.StdEncoding.EncodeToString([]byte("a node's chain")),
		"issuedAt": time.Now().Add(-5 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"notAfter": time.Now().Add(2 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"taints":   []string{"t"},
	})

	st := &config.State{AnchorID: renewTestAnchor, ClockSkew: 30 * time.Minute}
	if _, _, _, err := credential(t.Context(), d, st, configOf(t, d), nopReporter{}); err != nil {
		t.Errorf("credential() = %v, want a start from the credential as it is", err)
	}

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); !errors.Is(err, enrol.ErrDoesNotRenew) {
		t.Errorf("RenewNow = %v, want ErrDoesNotRenew", err)
	}

	if is.calls.Load() != 0 {
		t.Errorf("made %d calls to the issuer, want none", is.calls.Load())
	}

	if st, _ := config.LoadState(d); st.LastRenewalError != "" {
		t.Errorf("recorded a renewal failure for a credential that does not renew: %q", st.LastRenewalError)
	}
}

// TestAnExpiredFixedTermCredentialIsPermanent: anchor will not build an anchor on an
// expired chain, and nothing will renew this one, so a start is refused for good rather
// than retried for ever.
func TestAnExpiredFixedTermCredentialIsPermanent(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))

	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":    base64.StdEncoding.EncodeToString([]byte("a node's chain")),
		"issuedAt": time.Now().Add(-40 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"notAfter": time.Now().Add(-time.Hour).UTC().Format(enrol.ManifestTime),
		"taints":   []string{"t"},
	})

	_, _, _, err := credential(t.Context(), d, &config.State{AnchorID: renewTestAnchor}, configOf(t, d), nopReporter{})
	if !Permanent(err) || !errors.Is(err, enrol.ErrDoesNotRenew) {
		t.Errorf("credential() = %v, want a permanent refusal naming a credential that does not renew", err)
	}

	if is.calls.Load() != 0 {
		t.Errorf("made %d calls to the issuer, want none", is.calls.Load())
	}
}

// TestAnExpiredCredentialWithNoAnchorIDIsPermanent: a renewal names the anchor by the
// AnchorID a start reported, and anchor will not start on an expired chain, so a lapsed
// credential with none recorded -- never started, or its state lost -- cannot come back.
// Refused for good, with no call, rather than retried for ever.
func TestAnExpiredCredentialWithNoAnchorIDIsPermanent(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))

	_, _, _, err := credential(t.Context(), d, &config.State{}, configOf(t, d), nopReporter{})
	if !Permanent(err) || !strings.Contains(err.Error(), "no AnchorID") {
		t.Errorf("credential() = %v, want a permanent refusal naming the missing AnchorID", err)
	}

	if is.calls.Load() != 0 {
		t.Errorf("made %d calls to the issuer, want none", is.calls.Load())
	}
}

// TestAnAppRenewedCredentialIsNeverRenewedByConflux: a credential install-credential marked as
// the app's to renew (renewedBy "app") is never renewed by conflux -- not before a start that
// finds it due, nor by conflux renew or the timer -- and its issuer is asked nothing; one that
// has expired is refused for good at a start, which waits, with no call, for a renewal the app
// pushes.
func TestAnAppRenewedCredentialIsNeverRenewedByConflux(t *testing.T) {
	is := newIssuer(t)

	// Due: past two thirds of its window.
	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(2*24*time.Hour))

	cfg := configOf(t, d)
	cfg.RenewedBy = config.RenewedByApp

	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	if _, err := bringUp(t.Context(), d, fakeCtl(t), nopReporter{}, d.RootAnchorDir(), false, nil, nil); err != nil {
		t.Fatalf("a start on a current app-renewed credential: %v", err)
	}

	if err := RenewNow(t.Context(), d, fakeCtl(t), nil); !errors.Is(err, ErrRenewedByApp) {
		t.Errorf("conflux renew answered %v, want %v", err, ErrRenewedByApp)
	}

	// The timer: due, it ends at once rather than looking again every minute.
	timer := make(chan struct{})

	go func() {
		defer close(timer)

		(&Supervisor{Dirs: d, ctl: fakeCtl(t)}).renewLoop(t.Context(), nil)
	}()

	select {
	case <-timer:
	case <-time.After(5 * time.Second):
		t.Error("the renewal timer goes on beside an app-renewed credential")
	}

	// Expired: a start refuses it for good, and waits for the app.
	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":      base64.StdEncoding.EncodeToString([]byte("the first chain")),
		"issuedAt":   time.Now().Add(-31 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"notAfter":   time.Now().Add(-time.Hour).UTC().Format(enrol.ManifestTime),
		"taints":     []string{"t"},
		"renewalUrl": is.srv.URL + "/ghosts/me/beta/renew", "renewalAuth": "firebase-id-token",
	})

	_, err := bringUp(t.Context(), d, fakeCtl(t), nopReporter{}, d.RootAnchorDir(), false, nil, nil)
	if !Permanent(err) || !errors.Is(err, ErrRenewedByApp) {
		t.Errorf("a start on an expired app-renewed credential = %v, want a refusal for good waiting for the app", err)
	}

	if n := is.calls.Load(); n != 0 {
		t.Errorf("the issuer was asked %d times", n)
	}

	if st, _ := config.LoadState(d); st.LastRenewalError != "" {
		t.Errorf("the state records a renewal that failed: %s", st.LastRenewalError)
	}
}

// TestAChainAnchorRefusesIsRefusedForGoodWhenTheAppRenewsIt: a start anchor refuses for the
// credential -- for another AnchorID, say, as a renewal the app pushed could be -- is refused for
// good where the app renews the credential, since nothing conflux does changes it and only the
// app's next push can, and in anchor's words, so whoever waits for the start reads why. Where
// conflux renews it, the start is tried again, as any refusal that is not for good is: the
// control.
func TestAChainAnchorRefusesIsRefusedForGoodWhenTheAppRenewsIt(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-time.Hour), time.Now().Add(29*24*time.Hour))

	const refused = "anchorctl: start: anchor: the realm credential was refused: realm: credential names a different anchor"
	t.Setenv(fakeAnchorctlStartSaysEnv, refused)

	if _, err := bringUp(t.Context(), d, fakeCtl(t), nopReporter{}, d.RootAnchorDir(), false, nil, nil); err == nil || Permanent(err) {
		t.Errorf("a start refused for a credential conflux renews = %v, want one tried again", err)
	}

	cfg := configOf(t, d)
	cfg.RenewedBy = config.RenewedByApp

	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	_, err := bringUp(t.Context(), d, fakeCtl(t), nopReporter{}, d.RootAnchorDir(), false, nil, nil)
	if !Permanent(err) || !errors.Is(err, ErrRenewedByApp) || !strings.Contains(err.Error(), "names a different anchor") {
		t.Errorf("a start refused for an app-renewed credential = %v, want a refusal for good, in anchor's words, "+
			"waiting for the app", err)
	}

	// One not valid yet by the host's clock is tried again: the clock, set late at a boot, may be
	// what is wrong, and time fixes it.
	t.Setenv(fakeAnchorctlStartSaysEnv, "anchorctl: config: anchor: the realm credential was refused: "+
		"realm: credential is not valid yet")

	if _, err := bringUp(t.Context(), d, fakeCtl(t), nopReporter{}, d.RootAnchorDir(), false, nil, nil); err == nil || Permanent(err) {
		t.Errorf("a start refused for an app-renewed credential not valid yet = %v, want one tried again", err)
	}

	if n := is.calls.Load(); n != 0 {
		t.Errorf("the issuer was asked %d times", n)
	}
}

// TestAPushedChainIsInstalledOnlyOnARunningAnchor: a chain the app pushed is handed to the
// running anchor on stdin, and then to the observer beside it, whose refusal is told apart
// from the anchor's; where anchord holds no anchor, though a marker says one runs, nothing is
// installed and it says so, for the caller to start one on the chain; and the anchor's refusal
// is its own, the observer asked nothing.
func TestAPushedChainIsInstalledOnlyOnARunningAnchor(t *testing.T) {
	cfg := &config.Config{Mode: config.ModeProxy, Observer: &config.Observer{}}

	sent, observed := filepath.Join(t.TempDir(), "sent"), filepath.Join(t.TempDir(), "observed")
	t.Setenv(fakeAnchorctlRenewedEnv, sent)
	t.Setenv(fakeAnchorctlCredEnv, observed)
	t.Setenv(fakeAnchorctlObserverEnv, "running")

	p, err := InstallPushed(t.Context(), fakeCtl(t), cfg, []byte("the pushed chain"))
	if !p.Ran || err != nil || p.ObserverErr != nil || p.WorksUntil.Format(time.RFC3339) != fakeWorksUntil {
		t.Fatalf("a push to a running anchor = %+v, %v, want taken, working until %s", p, err, fakeWorksUntil)
	}

	for _, f := range []string{sent, observed} {
		if got, _ := os.ReadFile(f); string(got) != "the pushed chain" {
			t.Errorf("%s was handed %q", filepath.Base(f), got)
		}
	}

	// The observer's refusal, beside an anchor that took it.
	t.Setenv(fakeAnchorctlFailEnv, "observe")

	if p, err := InstallPushed(t.Context(), fakeCtl(t), cfg, []byte("a chain")); !p.Ran || err != nil || p.ObserverErr == nil {
		t.Errorf("a push the observer refused = %+v, %v, want the anchor's taken and the observer's refusal", p, err)
	}

	// The anchor's refusal: the observer is asked nothing.
	t.Setenv(fakeAnchorctlFailEnv, "renew")
	os.Remove(observed)

	if p, err := InstallPushed(t.Context(), fakeCtl(t), cfg, []byte("another chain")); !p.Ran || err == nil || p.ObserverErr != nil {
		t.Errorf("a push the anchor refused = %+v, %v, want its refusal alone", p, err)
	}

	if _, err := os.Stat(observed); err == nil {
		t.Error("the observer was handed a chain the anchor refused")
	}

	// No anchor in anchord: nothing installed, and it says so.
	t.Setenv(fakeAnchorctlFailEnv, "")
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	os.Remove(sent)

	if p, err := InstallPushed(t.Context(), fakeCtl(t), cfg, []byte("a chain for nothing")); p.Ran || err != nil || p.ObserverErr != nil {
		t.Errorf("a push with no anchor running = %+v, %v, want nothing taken and no error", p, err)
	}

	if _, err := os.Stat(observed); err == nil {
		t.Error("the observer was handed a chain with no anchor running")
	}
}

// TestAStartRecordsTheWindowOfTheChainItTook: a start records in the state the window of the
// chain anchor took, as push-renewal leaves it to for a chain written while nothing ran: the
// state's window is the chain anchor last took, which the next push is held to. Where the app
// renews it, the expiry is anchor's reading of the chain, from its status, over the app's word,
// in the state and the stored manifest both: a renewal written while the machine was kept down,
// stating an expiry its chain does not hold, would otherwise hold every later push to it.
func TestAStartRecordsTheWindowOfTheChainItTook(t *testing.T) {
	stated := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	reads, _ := time.Parse(time.RFC3339, fakeWorksUntil)

	for _, tc := range []struct {
		name       string
		renewedBy  string
		status     string
		worksUntil string
		want       time.Time
	}{
		{name: "anchor's reading over the app's word", renewedBy: config.RenewedByApp, status: "running", worksUntil: fakeWorksUntil, want: reads},
		{name: "the app's word where anchor reads none", renewedBy: config.RenewedByApp, status: "running", want: stated},
		// A status that fails leaves the start standing, the app's word with it.
		{name: "the app's word where anchor says nothing", renewedBy: config.RenewedByApp, worksUntil: fakeWorksUntil, want: stated},
		// Control: conflux's own renewal states the chain's expiry, from conflux's issuer.
		{name: "conflux's renewal at its word", status: "running", worksUntil: fakeWorksUntil, want: stated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			is := newIssuer(t)
			d := machine(t, is, time.Now().Add(-time.Hour), stated)

			cfg := configOf(t, d)
			cfg.RenewedBy = tc.renewedBy

			if err := config.Save(d, cfg); err != nil {
				t.Fatal(err)
			}

			// The window of a chain before it, which the start on the one written replaces.
			st, err := config.LoadState(d)
			if err != nil {
				t.Fatal(err)
			}

			st.IssuedAt, st.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)
			if err := config.SaveState(d, st); err != nil {
				t.Fatal(err)
			}

			issued := stored(t, d).IssuedAt()
			ctl := fakeCtl(t)
			t.Setenv(fakeAnchorctlStatusEnv, tc.status)
			t.Setenv(fakeAnchorctlWorksUntilEnv, tc.worksUntil)

			started, err := bringUp(t.Context(), d, ctl, nopReporter{}, d.RootAnchorDir(), false, nil, nil)
			if err != nil || started.ID != fakeAnchorID {
				t.Fatalf("a start came to %+v, %v", started, err)
			}

			if st, _ := config.LoadState(d); !st.NotAfter.Equal(tc.want) || !st.IssuedAt.Equal(issued) {
				t.Errorf("after a start the state's window is %s to %s, want %s to %s",
					st.IssuedAt, st.NotAfter, issued, tc.want)
			}

			if m := stored(t, d); !m.NotAfter().Equal(tc.want) || !m.IssuedAt().Equal(issued) {
				t.Errorf("after a start the manifest's window is %s to %s, want %s to %s",
					m.IssuedAt(), m.NotAfter(), issued, tc.want)
			}

			// And, where the app renews it, which chain the window is of.
			want := ""
			if tc.renewedBy == config.RenewedByApp {
				want = enrol.ChainDigest([]byte("the first chain"))
			}

			if st, _ := config.LoadState(d); st.ChainTaken != want {
				t.Errorf("after a start the state records the chain taken as %q, want %q", st.ChainTaken, want)
			}
		})
	}
}

// TestAStopDuringTheExpirysReadingSaysNothing: anchor's status failing as the start reads the
// expiry is warned of, the app's word standing; failing because a stop came, it is no failure to
// say.
func TestAStopDuringTheExpirysReadingSaysNothing(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-time.Hour), time.Now().Add(29*24*time.Hour))
	ctl := fakeCtl(t)
	t.Setenv(fakeAnchorctlStatusEnv, "") // the stand-in's status fails

	m, st := stored(t, d), &config.State{}

	for _, tc := range []struct {
		name    string
		stopped bool
		warned  int
	}{
		{name: "a status that fails", warned: 1},
		{name: "a stop meanwhile", stopped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			if tc.stopped {
				cancel()
			}
			defer cancel()

			w := &warnings{}
			readExpiry(ctx, d, ctl, w, m, st)

			if len(w.said) != tc.warned {
				t.Errorf("warned %q, want %d", w.said, tc.warned)
			}
		})
	}
}

// TestRenewNowOnCancelledContextLeavesStateClean: a cancelled context returns ctx.Err() without
// waiting on conflux.lock, and a cancellation mid-renewal leaves state.json untouched (no
// LastRenewalTry or LastRenewalError recorded).
func TestRenewNowOnCancelledContextLeavesStateClean(t *testing.T) {
	t.Run("cancelled before lock", func(t *testing.T) {
		is := newIssuer(t)
		d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

		unlock, err := flock.Acquire(d.LockFile())
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		done := make(chan error, 1)
		go func() { done <- RenewNow(ctx, d, fakeCtl(t), nopReporter{}) }()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("RenewNow = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("RenewNow blocked on conflux.lock despite cancelled context")
		}
	})

	t.Run("cancelled mid-renewal", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "1")

		var cancel context.CancelFunc

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cancel()
			select {
			case <-r.Context().Done():
			case <-t.Context().Done():
			}
			http.Error(w, "cancelled", http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv.Close)

		is := &issuer{srv: srv}
		d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

		var ctx context.Context
		ctx, cancel = context.WithCancel(t.Context())
		defer cancel()

		err := RenewNow(ctx, d, fakeCtl(t), nopReporter{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RenewNow = %v, want context.Canceled", err)
		}

		st, err := config.LoadState(d)
		if err != nil {
			t.Fatal(err)
		}

		if !st.LastRenewalTry.IsZero() || st.LastRenewalError != "" {
			t.Errorf("cancelled renewal polluted state.json: try=%v err=%q", st.LastRenewalTry, st.LastRenewalError)
		}
	})

	t.Run("cancelled racing with HTTP error returns ctx.Err", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "1")

		var (
			armed  atomic.Bool
			cancel context.CancelFunc
		)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			defer armed.Store(true)
			http.Error(w, `{"message":"down"}`, http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv.Close)

		is := &issuer{srv: srv}
		d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

		base, c := context.WithCancel(t.Context())
		cancel = c
		defer cancel()

		ctx := cancelOnErrContext{Context: base, cancel: cancel, armed: &armed}

		err := RenewNow(ctx, d, fakeCtl(t), nopReporter{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RenewNow = %v, want context.Canceled", err)
		}

		st, err := config.LoadState(d)
		if err != nil {
			t.Fatal(err)
		}

		if !st.LastRenewalTry.IsZero() || st.LastRenewalError != "" {
			t.Errorf("cancelled renewal polluted state.json: try=%v err=%q", st.LastRenewalTry, st.LastRenewalError)
		}
	})
}

// cancelOnErrContext cancels its underlying context on the first Err() check after armed is set,
// deterministically exercising the race where a request returns a non-context error just as ctx is
// cancelled.
type cancelOnErrContext struct {
	context.Context
	cancel context.CancelFunc
	armed  *atomic.Bool
}

func (c cancelOnErrContext) Err() error {
	if c.armed.Load() {
		c.cancel()
	}

	return c.Context.Err()
}

// TestRenewBeforeStartOnCancelledContextReturnsErrorWithoutWarning: cancelling ctx during
// renewBeforeStart aborts credential() with ctx.Err() without logging a warning or polluting state.
func TestRenewBeforeStartOnCancelledContextReturnsErrorWithoutWarning(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	cfg := configOf(t, d)
	st, err := config.LoadState(d)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	w := &warnings{}
	_, _, _, err = credential(ctx, d, st, cfg, w)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("credential = %v, want context.Canceled", err)
	}

	if len(w.said) != 0 {
		t.Errorf("warned on cancelled renewal: %q", w.said)
	}

	if !st.LastRenewalTry.IsZero() || st.LastRenewalError != "" {
		t.Errorf("cancelled renewal mutated state: try=%v err=%q", st.LastRenewalTry, st.LastRenewalError)
	}
}

// TestRenewLoopOnCancelledContextReturnsSilently: renewLoop returns without warning when ctx is
// cancelled before or during a due renewal.
func TestRenewLoopOnCancelledContextReturnsSilently(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	w := &warnings{}
	s := &Supervisor{Dirs: d, ctl: fakeCtl(t), Reporter: w}
	s.renewLoop(ctx, nil)

	if len(w.said) != 0 {
		t.Errorf("renewLoop warned on cancelled context: %q", w.said)
	}
}

// TestRenewLoopWakesOnEventAndRespectsMinSleep: a wake signal triggers immediate renewal even
// when the stored credential is nowhere near 2/3 of its lifetime, and a repeated signal right
// after does not bypass the minSleep anti-loop floor.
func TestRenewLoopWakesOnEventAndRespectsMinSleep(t *testing.T) {
	is := newIssuer(t)
	// Issued moments ago, expires in 30 days: timer alone would sleep ~6h (maxSleep).
	d := machine(t, is, time.Now(), time.Now().Add(30*24*time.Hour))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	wake := make(chan struct{}, 1)
	s := &Supervisor{Dirs: d, ctl: fakeCtl(t), Reporter: &warnings{}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.renewLoop(ctx, wake)
	}()

	wake <- struct{}{}
	eventually(t, "immediate event-driven renewal", func() bool {
		return is.calls.Load() == 1
	})

	// Second wake immediately after must be held off by minSleep.
	wake <- struct{}{}
	time.Sleep(150 * time.Millisecond)
	if got := is.calls.Load(); got != 1 {
		t.Errorf("issuer called %d times within minSleep, want 1", got)
	}

	cancel()
	<-done
}

func TestRenewLoopKeepsForcedOnTransientFailure(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "1")

	origMin := minSleep
	minSleep = 40 * time.Millisecond
	t.Cleanup(func() { minSleep = origMin })

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
		if n == 1 {
			http.Error(w, `{"message":"transient"}`, http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"chain":     base64.StdEncoding.EncodeToString([]byte("renewed chain")),
			"notAfter":  time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339),
			"bootstrap": []string{"api.veilnet.com.au:4700"},
		})
	}))
	t.Cleanup(srv.Close)

	is := &issuer{srv: srv}
	// Issued moments ago, expires in 30 days: would sleep ~6h if forced were cleared on failure.
	d := machine(t, is, time.Now(), time.Now().Add(30*24*time.Hour))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	wake := make(chan struct{}, 1)
	s := &Supervisor{Dirs: d, ctl: fakeCtl(t), Reporter: &warnings{}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.renewLoop(ctx, wake)
	}()

	wake <- struct{}{}
	eventually(t, "retried forced renewal succeeded", func() bool {
		return calls.Load() >= 2
	})

	cancel()
	<-done
}

// TestRenewLoopDrainsStaleWakeAfterSuccess: a cred-renewal-due buffered while a renewal is
// already in flight must be drained once that renewal succeeds, so it does not trigger a
// redundant second renewal after minSleep.
func TestRenewLoopDrainsStaleWakeAfterSuccess(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "1")

	origMin := minSleep
	minSleep = 40 * time.Millisecond
	t.Cleanup(func() { minSleep = origMin })

	started := make(chan struct{}, 1)
	release := make(chan struct{})

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
		}
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"chain":     base64.StdEncoding.EncodeToString([]byte("renewed chain")),
			"notAfter":  time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339),
			"bootstrap": []string{"api.veilnet.com.au:4700"},
		})
	}))
	t.Cleanup(srv.Close)

	is := &issuer{srv: srv}
	// Already due so the first renewal starts immediately.
	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	wake := make(chan struct{}, 1)
	s := &Supervisor{Dirs: d, ctl: fakeCtl(t), Reporter: &warnings{}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.renewLoop(ctx, wake)
	}()

	<-started
	// Buffer a stale wake while renewal #1 is in flight.
	wake <- struct{}{}
	close(release)

	time.Sleep(200 * time.Millisecond)
	cancel()
	<-done

	if got := calls.Load(); got != 1 {
		t.Errorf("issuer called %d times after stale in-flight wake, want 1", got)
	}
}
