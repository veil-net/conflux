package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/wintun"
)

// supervised is a supervisor over the stand-in anchord in the given mode, with the
// stand-in anchorctl behind it logging every command it runs to the returned file.
func supervised(t *testing.T, mode string) (*Supervisor, string) {
	t.Helper()
	t.Setenv(fakeAnchordEnv, mode)

	log := filepath.Join(t.TempDir(), "anchorctl.log")
	t.Setenv(fakeAnchorctlLogEnv, log)

	d := dirs(t)

	if err := config.Save(d, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	s := &Supervisor{Dirs: d, tools: &libexec.Tools{Anchord: os.Args[0]}, tail: newRing(tailLines), ctl: fakeCtl(t)}

	return s, log
}

// returns fails the test if f has not returned within a few seconds.
func returns(t *testing.T, what string, f func()) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		f()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return", what)
	}
}

// TestShutdownAfterTheDaemonHasGone: a daemon that died has been waited for already, by
// whichever wait noticed, and shutdown must not wait for that exit a second time. It
// did, forever, so a supervisor whose anchord crashed never restarted it.
func TestShutdownAfterTheDaemonHasGone(t *testing.T) {
	s, log := supervised(t, "1")

	_, c, err := s.spawn(t.Context())
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}

	if err := s.waitReady(t.Context(), c); err == nil {
		t.Fatal("waitReady reported a daemon that died as ready")
	}

	returns(t, "shutdown after the daemon exited", func() { s.shutdown(c) })

	// Both streams, in the order anchord wrote them, the unfinished last line included.
	if got, want := s.tail.String(), "  anchord: anchord starting\n  anchord: "+fakeAnchordLastWords; got != want {
		t.Errorf("the tail reads\n%s\nwant\n%s", got, want)
	}

	// Nothing is asked of a daemon that is not there.
	if b, _ := os.ReadFile(log); len(b) > 0 {
		t.Errorf("shutdown ran anchorctl %q against a daemon that had exited", b)
	}
}

// TestShutdownSignalsARunningDaemon: anchord closes its anchor on SIGTERM, so where a
// signal can be delivered it is the whole of shutdown -- the daemon exits of its own
// accord, not killed, and no anchorctl is forked to ask for the same close first.
func TestShutdownSignalsARunningDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	s, log := supervised(t, "serve")

	_, c, err := s.spawn(t.Context())
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}

	// Once it is listening, as a daemon the supervisor has probed is: a signal that
	// arrives before the handler is installed is the default one, and kills.
	eventually(t, "the stand-in anchord listening", func() bool {
		return strings.Contains(s.tail.String(), "anchord listening")
	})

	returns(t, "shutdown of a running daemon", func() { s.shutdown(c) })

	select {
	case <-c.exited:
	default:
		t.Fatal("shutdown returned with anchord still running")
	}

	if c.err != nil {
		t.Errorf("anchord did not exit on its signal: %v", c.err)
	}

	if b, _ := os.ReadFile(log); len(b) > 0 {
		t.Errorf("shutdown ran anchorctl %q to close an anchor SIGTERM closes", b)
	}
}

// TestTheTailKeepsTheLastLinesInOrder: the tail is the daemon's last words, oldest
// first, before and after it wraps.
func TestTheTailKeepsTheLastLinesInOrder(t *testing.T) {
	r := newRing(3)

	if got := r.String(); got != "  (anchord said nothing)" {
		t.Errorf("an empty tail reads %q", got)
	}

	want := map[int]string{
		1: "  anchord: 1",
		3: "  anchord: 1\n  anchord: 2\n  anchord: 3",
		5: "  anchord: 3\n  anchord: 4\n  anchord: 5",
		7: "  anchord: 5\n  anchord: 6\n  anchord: 7",
	}

	for i := 1; i <= 7; i++ {
		r.add(strconv.Itoa(i))

		if w, ok := want[i]; ok {
			if got := r.String(); got != w {
				t.Errorf("after %d lines the tail is\n%s\nwant\n%s", i, got, w)
			}
		}
	}
}

// TestTheTailIsEachDaemonsOwn: what a failure is reported in is the last anchord's own words,
// not those of one that died before it under the same supervisor.
func TestTheTailIsEachDaemonsOwn(t *testing.T) {
	s, _ := supervised(t, "1")

	for range 2 {
		_, c, err := s.spawn(t.Context())
		if err != nil {
			t.Fatalf("spawn: %v", err)
		}

		<-c.exited
		s.shutdown(c)
	}

	if got, want := s.tail.String(), "  anchord: anchord starting\n  anchord: "+fakeAnchordLastWords; got != want {
		t.Errorf("the second anchord's tail reads\n%s\nwant\n%s", got, want)
	}
}

// TestAConfigAnchordWouldRefuseIsNotStarted: anchord reads its -config at startup and
// will not come up on a block it refuses. Started anyway, that is a daemon dying before
// it answers, which the restart loop retries for ever; refused here, it is permanent,
// and the supervisor stops in three.
func TestAConfigAnchordWouldRefuseIsNotStarted(t *testing.T) {
	s, _ := supervised(t, "serve")

	if err := config.Save(s.Dirs, &config.Config{
		Mode: config.ModeProxy, Taints: []string{"t"},
		Export: &config.Export{Enabled: true, Endpoint: "collector", Metrics: true},
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	_, c, err := s.spawn(t.Context())
	if c != nil {
		s.shutdown(c)
		t.Fatal("anchord was started on a configuration it refuses")
	}

	if !Permanent(err) {
		t.Errorf("the refusal is not permanent, so it would be retried for ever: %v", err)
	}

	if _, statErr := os.Stat(s.Dirs.DaemonConfigFile()); statErr == nil {
		t.Error("the refused block was rendered for anchord anyway")
	}
}

// TestAConfigurationIsReadOneWayEverywhere: the supervisor's start, every spawn and every
// bring-up decide alike what a conflux.json they cannot use means -- none is nothing to
// start, one that will not parse is refused for good, and one that could not be read is
// tried again -- so a file broken under a running service is not retried for ever by one
// reader and refused by another.
func TestAConfigurationIsReadOneWayEverywhere(t *testing.T) {
	d := dirs(t)

	if _, _, err := loadConfig(d); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("no conflux.json: %v, want ErrNotConfigured", err)
	}

	if err := os.WriteFile(d.ConfigFile(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := loadConfig(d); !Permanent(err) {
		t.Errorf("a conflux.json that does not parse: %v, want it refused for good", err)
	}

	if err := os.Remove(d.ConfigFile()); err != nil {
		t.Fatal(err)
	}

	// A read that fails, which a directory in its place makes on every platform.
	if err := os.Mkdir(d.ConfigFile(), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, _, err := loadConfig(d); err == nil || Permanent(err) {
		t.Errorf("a conflux.json that could not be read: %v, want it tried again", err)
	}
}

// TestARefusedConfigurationIsLeftAsWritten: a conflux.json the start refuses -- one that does
// not parse, one a newer conflux wrote, one Validate refuses -- is refused for good and left
// exactly as it was written, so whoever edited it sees what they wrote; the start writes back
// in conflux's form only what it reads and takes.
func TestARefusedConfigurationIsLeftAsWritten(t *testing.T) {
	for name, raw := range map[string]string{
		"does not parse":    `{not json`,
		"a newer conflux's": `{"version":99,"mode":"proxy","taints":["t"]}`,
		"Validate refuses":  `{"version":1,"mode":"neither","taints":["t"],"proxys":["8080=127.0.0.1:1"]}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			d := dirs(t)

			if err := os.WriteFile(d.ConfigFile(), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}

			s := &Supervisor{Dirs: d}

			err := s.Run(t.Context())
			if !Permanent(err) {
				t.Errorf("Run = %v, want a refusal for good", err)
			}

			// Recorded as the loop's give-up is, for a `conflux start` waiting on it
			// (TestARefusalForGoodIsRecorded): start does not hold the file to Validate. Under
			// when this supervisor started, which a waiter holds against its restart.
			started, got, _ := Refused(d)
			if err != nil && got != err.Error() {
				t.Errorf("recorded %q, where the supervisor ended saying %q", got, err)
			}

			if !started.Equal(s.started) {
				t.Errorf("recorded under %v, where this supervisor started at %v", started, s.started)
			}

			if got, _ := os.ReadFile(d.ConfigFile()); string(got) != raw {
				t.Errorf("the refused conflux.json was rewritten:\n%s", got)
			}
		})
	}
}

// cycling runs one cycle of s in the background, and returns how to end it and wait, which
// hands back what the cycle returned.
func cycling(t *testing.T, s *Supervisor) (stop func() error) {
	t.Helper()

	var err error

	end := inBackground(t, "the cycle", func(ctx context.Context) { err = s.cycle(ctx) })

	return func() error {
		end()

		return err
	}
}

// inBackground runs f in the background under a context of its own, and returns how to stop
// it: that context cancelled, and f waited for, failing the test, saying what, if it has not
// returned within 15 s.
func inBackground(t *testing.T, what string, f func(context.Context)) (stop func()) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() {
		defer close(done)

		f(ctx)
	}()

	return func() {
		t.Helper()
		cancel()

		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatalf("%s did not return once stopped", what)
		}
	}
}

// eventually waits for cond, or fails the test saying what was waited for.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()

	for deadline := time.Now().Add(10 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("%s never happened", what)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// ran is the commands the stand-in anchorctl ran, in order.
func ran(t *testing.T, log string) []string {
	t.Helper()

	b, _ := os.ReadFile(log)

	return strings.Fields(string(b))
}

// credentialed gives the machine at d a current alpha credential in the taint "t", which
// renews nowhere a test reaches and is not due: a start reads it and asks nobody anything.
func credentialed(t *testing.T, d paths.Dirs) config.Envelope {
	t.Helper()

	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":      base64.StdEncoding.EncodeToString([]byte("the chain")),
		"issuedAt":   time.Now().Add(-time.Hour).UTC().Format(enrol.ManifestTime),
		"notAfter":   time.Now().Add(29 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"taints":     []string{"t"},
		"bootstrap":  []string{"genesis.veilnet.com.au:4700"},
		"renewalUrl": "https://api.invalid/ghosts/alpha/renew", "renewalAuth": "anchor-id",
	})

	env, err := config.LoadManifest(d)
	if err != nil {
		t.Fatal(err)
	}

	return env
}

// TestObservingAloneRunsUnderTheMachinesCredential: a machine that only observes starts the
// observer in its daemon under the machine's own credential -- the manifest, on anchorctl's
// stdin, never named in argv -- and nothing else: no anchor. It records the AnchorID the
// observer runs as, which is what the credential is renewed by, and is ready once the
// observer is.
func TestObservingAloneRunsUnderTheMachinesCredential(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlObserverEnv, "running")
	t.Setenv(fakeAnchordListenEnv, "1")

	observed := filepath.Join(t.TempDir(), "observed")
	t.Setenv(fakeAnchorctlObservedEnv, observed)

	s, log := supervised(t, "serve")

	if err := config.Save(s.Dirs, &config.Config{Mode: config.ModeObserve, Taints: []string{"t"}, Observer: &config.Observer{}}); err != nil {
		t.Fatal(err)
	}

	env := credentialed(t, s.Dirs)

	stop := cycling(t, s)

	eventually(t, "the readiness marker", func() bool { return IsReady(s.Dirs) })

	if b, _ := os.ReadFile(s.Dirs.ReadyFile()); !strings.Contains(string(b), "observer") {
		t.Errorf("the marker is %q, which does not say the observer is up", b)
	}

	if err := stop(); err != nil {
		t.Errorf("the cycle ended with %v", err)
	}

	cmds := ran(t, log)
	if !slices.Contains(cmds, "observe") {
		t.Fatalf("anchorctl ran %v: the observer was never started", cmds)
	}

	if slices.Contains(cmds, "start") {
		t.Errorf("anchorctl ran %v: observing alone started an anchor", cmds)
	}

	if got, _ := os.ReadFile(observed); string(got) != string(env) {
		t.Errorf("the observer was started with %q on stdin, want the machine's manifest", got)
	}

	if st, err := config.LoadState(s.Dirs); err != nil || st.AnchorID != fakeAnchorID {
		t.Errorf("the state records AnchorID %q (%v), want the one the observer runs as, %s", st.AnchorID, err, fakeAnchorID)
	}
}

// TestObservingAloneEnrolsFirst: a machine that only observes and holds no credential yet is
// enrolled in its configured taints before the observer starts, as an anchor's is, and the
// enrolment is kept.
func TestObservingAloneEnrolsFirst(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlObserverEnv, "running")
	t.Setenv(fakeAnchordListenEnv, "1")

	srv, asked, _ := enroller(t, []string{"t"})

	s, log := supervised(t, "serve")

	if err := config.Save(s.Dirs, &config.Config{
		Mode: config.ModeObserve, Taints: []string{"t"}, Observer: &config.Observer{}, APIBaseURL: srv.URL,
	}); err != nil {
		t.Fatal(err)
	}

	stop := cycling(t, s)

	eventually(t, "the readiness marker", func() bool { return IsReady(s.Dirs) })

	if err := stop(); err != nil {
		t.Errorf("the cycle ended with %v", err)
	}

	if !config.HasManifest(s.Dirs) {
		t.Error("observing alone with no credential started without enrolling")
	}

	if !slices.Equal(*asked, []string{"t"}) {
		t.Errorf("enrolled in %v, want the configured taints", *asked)
	}

	if cmds := ran(t, log); !slices.Contains(cmds, "observe") {
		t.Errorf("anchorctl ran %v: the observer was never started", cmds)
	}
}

// TestTheObserverOutlivesAnAnchorThatDoesNotComeUp: beside an anchor, the observer starts
// first, under the credential, and an anchor whose start then fails -- for now, refused for
// good, or on Windows for a driver that could not be had, which is fetched before the start
// takes conflux.lock (TestTheDriverIsFetchedOutsideTheLock) and so before the observer starts --
// leaves the daemon, the observer and its inventory running, for the watcher to bring the
// anchor up later, rather than ending the cycle and the inventory with it. A refusal for
// good is the watcher's to count, as a rebuild's are, which gives the anchor up after
// rebuildRefusals of them and keeps the observer (TestTheWatcherCountsTheStartsRefusal). The
// service manager is told the unit started, or systemd would fail it after TimeoutStartSec and
// take the observer down anyway; the marker, which says an anchor is up, is not written.
func TestTheObserverOutlivesAnAnchorThatDoesNotComeUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	for name, c := range map[string]struct {
		mode   config.Mode // the anchor's
		refuse string      // how the stand-in anchorctl refuses its start, or nothing
		driver error       // what fetching Windows' driver fails with, or nothing
		steps  []string    // the driver's fetch, the observer's start and anchorctl's start that ran, in order
	}{
		"whose start fails for now": {mode: config.ModeProxy, refuse: fakeAnchorctlFailEnv, steps: []string{"observe", "start"}},
		// An argument vector anchorctl will not take, exit 2.
		"whose start is refused for good": {mode: config.ModeProxy, refuse: fakeAnchorctlRefuseEnv,
			steps: []string{"observe", "start"}},
		// An interface on Windows, with wintun.net out of reach: no anchorctl start without it.
		"whose driver cannot be had": {mode: config.ModeTUN, driver: errors.New("wintun.net did not answer"),
			steps: []string{"wintun", "observe"}},
		// A seed with no port that stays, which conflux.json can say only when edited by hand.
		"a seed refused for its port": {mode: config.ModeSeed, steps: []string{"observe"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(fakeAnchorctlStatusEnv, "none")
			t.Setenv(fakeAnchorctlObserverEnv, "running")
			t.Setenv(fakeAnchordListenEnv, "1")

			if c.refuse != "" {
				t.Setenv(c.refuse, "start")
			}

			s, log := supervised(t, "serve")
			s.Ready = make(chan struct{})

			fetchingDriver(t, log, c.driver)

			cfg := &config.Config{Mode: c.mode, Taints: []string{"t"}, Observer: &config.Observer{}}
			if c.mode == config.ModeProxy {
				cfg.Proxies = []string{"8080=127.0.0.1:1"}
			}

			if err := config.Save(s.Dirs, cfg); err != nil {
				t.Fatal(err)
			}

			credentialed(t, s.Dirs)

			stop := cycling(t, s)

			// Closed once the anchor's start has failed and the cycle has decided to go on
			// without it.
			eventually(t, "the service manager being told the unit started", func() bool {
				select {
				case <-s.Ready:
					return true
				default:
					return false
				}
			})

			if IsReady(s.Dirs) {
				t.Error("ready with no anchor up")
			}

			if err := stop(); err != nil {
				t.Errorf("the cycle ended with %v, where the observer should have kept it running", err)
			}

			cmds := ran(t, log)
			if steps := slices.DeleteFunc(slices.Clone(cmds), func(cmd string) bool {
				return !slices.Contains([]string{"wintun", "observe", "start"}, cmd)
			}); !slices.Equal(steps, c.steps) {
				t.Errorf("anchorctl ran %v; want, of the driver's fetch and the two starts, %v", cmds, c.steps)
			}
		})
	}
}

// fetchingDriver stands in for wintun.Ensure, answering err, and records each fetch as "wintun"
// in log, where the stand-in anchorctl records its commands, so the order of the two is read
// off one log.
func fetchingDriver(t *testing.T, log string, err error) {
	t.Helper()

	ensureDriver = func(context.Context, paths.Dirs) error {
		f, openErr := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if openErr != nil {
			return openErr
		}

		defer f.Close()

		_, _ = fmt.Fprintln(f, "wintun")

		return err
	}

	t.Cleanup(func() { ensureDriver = wintun.Ensure })
}

// bringings are the two ways the supervisor brings an anchor up, each fetching Windows' driver
// before it takes conflux.lock: the cycle's start, and the watcher's rebuild. steps is what each
// runs of anchorctl, and the driver's fetch as "wintun", in order, for an interface.
var bringings = map[string]struct {
	bring func(context.Context, *Supervisor, *config.Config) error
	steps []string
}{
	"the start": {
		bring: func(ctx context.Context, s *Supervisor, cfg *config.Config) error {
			_, anchorErr, err := s.up(ctx, cfg)

			return errors.Join(anchorErr, err)
		},
		steps: []string{"wintun", "start"},
	},
	"a rebuild": {
		bring: func(ctx context.Context, s *Supervisor, cfg *config.Config) error {
			_, err := s.rebuild(ctx, cfg, false, false)
			return err
		},
		steps: []string{"stop", "wintun", "start"},
	},
}

// TestTheDriverIsFetchedOutsideTheLock: Windows' driver is part of the anchor's start, so the
// start fetches it, and so does a rebuild -- one the start could not have is the watcher's to
// fetch again, with the anchor -- each before anchorctl's start. And before either takes
// conflux.lock, so a first download that hangs -- up to wintun's 90-second timeout -- holds back
// neither `conflux renew` nor up's save of the configuration, which wait for that lock. The
// anchor starts once the driver is had.
func TestTheDriverIsFetchedOutsideTheLock(t *testing.T) {
	for name, b := range bringings {
		t.Run(name, func(t *testing.T) {
			s, log := supervised(t, "1")
			credentialed(t, s.Dirs)
			s.priv.Dir = s.Dirs.RootAnchorDir()

			cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}}
			if err := config.Save(s.Dirs, cfg); err != nil {
				t.Fatal(err)
			}

			fetching, fetched := make(chan struct{}), make(chan struct{})

			fetchingDriver(t, log, nil)
			logged := ensureDriver

			ensureDriver = func(ctx context.Context, d paths.Dirs) error {
				close(fetching)
				<-fetched

				return logged(ctx, d)
			}

			done := make(chan error, 1)

			go func() { done <- b.bring(t.Context(), s, cfg) }()

			select {
			case <-fetching:
			case err := <-done:
				t.Fatalf("brought up without fetching the driver: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("the driver was never fetched")
			}

			unlock, free, err := flock.TryAcquire(s.Dirs.LockFile())

			switch {
			case err != nil:
				t.Errorf("TryAcquire: %v", err)
			case free:
				unlock()
			default:
				t.Errorf("%s held conflux.lock while the driver was fetched", name)
			}

			close(fetched)

			select {
			case err := <-done:
				if err != nil {
					t.Errorf("%s: %v", name, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s did not finish once the driver was had", name)
			}

			if cmds := ran(t, log); !slices.Equal(cmds, b.steps) {
				t.Errorf("%s ran %v, want %v", name, cmds, b.steps)
			}
		})
	}
}

// warnings is a reporter that keeps what it was told to warn of.
type warnings struct {
	nopReporter

	mu   sync.Mutex
	said []string
}

func (w *warnings) Warn(format string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.said = append(w.said, fmt.Sprintf(format, args...))
}

// waitingForLock reports whether a goroutine of this process is in flock.Acquire, which takes no
// context and says nothing while it waits for a lock another holds; its stack says where it is.
func waitingForLock() bool {
	buf := make([]byte, 1<<20)

	return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "/internal/flock.Acquire(")
}

// TestAStopOnTheWayToTheLockGoesNoFurther: a stop that comes before the start, or a rebuild, holds
// conflux.lock ends it there: one that comes while Windows' driver is fetched, without waiting
// out the lock behind `conflux renew` for a start nothing wants any more, and one that comes
// while it waits for that lock, as soon as it has it. Neither starts the observer under a context
// already cancelled only to warn that it did not, starts the anchor, or writes the state.
func TestAStopOnTheWayToTheLockGoesNoFurther(t *testing.T) {
	for _, waits := range []bool{false, true} {
		when := "during the fetch"
		if waits {
			when = "while it waited for conflux.lock"
		}

		for name, b := range bringings {
			t.Run(name+", "+when, func(t *testing.T) {
				s, log := supervised(t, "1")
				credentialed(t, s.Dirs)
				s.priv.Dir = s.Dirs.RootAnchorDir()

				w := &warnings{}
				s.Reporter = w

				cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, Observer: &config.Observer{}}
				if err := config.Save(s.Dirs, cfg); err != nil {
					t.Fatal(err)
				}

				fetching := make(chan struct{})

				// Had at once where the stop is to come while the lock is waited for; held until
				// the stop otherwise.
				ensureDriver = func(ctx context.Context, _ paths.Dirs) error {
					close(fetching)

					if waits {
						return nil
					}

					<-ctx.Done()

					return ctx.Err()
				}

				t.Cleanup(func() { ensureDriver = wintun.Ensure })

				// `conflux renew`, holding conflux.lock meanwhile.
				unlock, err := flock.Acquire(s.Dirs.LockFile())
				if err != nil {
					t.Fatal(err)
				}

				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan error, 1)

				go func() { done <- b.bring(ctx, s, cfg) }()

				select {
				case <-fetching:
				case <-time.After(10 * time.Second):
					t.Fatal("the driver was never fetched")
				}

				if waits {
					eventually(t, name+" waiting for conflux.lock", waitingForLock)
				}

				cancel()

				if waits {
					// Let go, as `conflux renew` lets go: the lock is had only now.
					unlock()

					select {
					case err = <-done:
					case <-time.After(10 * time.Second):
						t.Fatalf("%s, stopped %s, did not return once it had the lock", name, when)
					}
				} else {
					select {
					case err = <-done:
						unlock()
					case <-time.After(10 * time.Second):
						t.Errorf("%s, stopped %s, waited for conflux.lock", name, when)
						unlock()

						err = <-done
					}
				}

				if !errors.Is(err, context.Canceled) {
					t.Errorf("%s, stopped %s, returned %v, want the stop", name, when, err)
				}

				if len(w.said) > 0 {
					t.Errorf("%s, stopped %s, warned %q", name, when, w.said)
				}

				if _, err := os.Stat(s.Dirs.StateFile()); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s, stopped %s, wrote %s (%v)", name, when, s.Dirs.StateFile(), err)
				}

				if cmds := ran(t, log); slices.Contains(cmds, "observe") || slices.Contains(cmds, "start") {
					t.Errorf("%s, stopped %s, went on to run anchorctl %v", name, when, cmds)
				}
			})
		}
	}
}

// TestAStopThatEndsABringUpIsNoFailure: a start, or the watcher's rebuild, that a stop ends is no
// failure of it. The start hands the stop back, and the rebuild warns of nothing past the lost
// anchor that began it. Neither asks whether anchord would now be started otherwise (redecided:
// conflux.json and the manifest read again, and on Linux firewall-cmd and iptables forked under
// timeouts the stop does not reach) for a cycle that is ending anyway: the decision here is not
// the one anchord was started from, so a redecided asked would end the cycle to start it again.
func TestAStopThatEndsABringUpIsNoFailure(t *testing.T) {
	s, _ := supervised(t, "1")
	s.decided = Privilege{Account: true}
	s.respawn = make(chan struct{}, 1)

	w := &warnings{}
	s.Reporter = w

	cfg := &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if id, anchorErr, err := s.up(ctx, cfg); id != "" || anchorErr != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("the start, stopped, = %q, %v, %v; want the stop alone", id, anchorErr, err)
	}

	why := "anchord holds no anchor any more"
	if got, _ := s.rebuildAnchor(ctx, cfg, why, false, newKeeper(), false); got != retrying {
		t.Errorf("the rebuild, stopped, came to %v, want retrying (%v), which the watcher's stop ends", got, retrying)
	}

	if want := []string{why + "; rebuilding the anchor"}; !slices.Equal(w.said, want) {
		t.Errorf("warned %q, want %q alone", w.said, want)
	}

	select {
	case <-s.respawn:
		t.Error("a stop asked for anchord to be started again")
	default:
	}
}

// TestNoCredentialNoObserver: the observer runs under the machine's credential, so beside an
// anchor whose enrolment nobody answers neither starts, and the cycle ends to be tried again.
func TestNoCredentialNoObserver(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(config.InsecureAPIEnv, "1")

	s, log := supervised(t, "serve")

	if err := config.Save(s.Dirs, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}, Observer: &config.Observer{},
		Proxies: []string{"8080=127.0.0.1:1"}, APIBaseURL: "http://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}

	var err error

	returns(t, "a cycle with no credential to observe under", func() { err = s.cycle(t.Context()) })

	if err == nil || Permanent(err) {
		t.Errorf("the cycle ended with %v, want a failure the next start may not meet", err)
	}

	if cmds := ran(t, log); slices.Contains(cmds, "observe") {
		t.Errorf("anchorctl ran %v: the observer was started with no credential", cmds)
	}
}

// TestAnObserverTheHostRefusesEndsObservingAlone: observing alone, a host that will not let
// the daemon capture is the cycle's failure, and a permanent one: no restart changes it.
func TestAnObserverTheHostRefusesEndsObservingAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlCaptureEnv, "1")
	t.Setenv(fakeAnchordListenEnv, "1")

	s, _ := supervised(t, "serve")

	if err := config.Save(s.Dirs, &config.Config{Mode: config.ModeObserve, Taints: []string{"t"}, Observer: &config.Observer{}}); err != nil {
		t.Fatal(err)
	}

	credentialed(t, s.Dirs)

	var err error

	returns(t, "a cycle the host refuses", func() { err = s.cycle(t.Context()) })

	if !Permanent(err) {
		t.Errorf("the cycle ended with %v, which is not refused for good", err)
	}
}

// TestARefusalForGoodIsRecorded: the supervisor that gives up on a start refused for good
// records why, in anchor's words, beside the readiness marker, as it ends (Run's ended; a
// configuration it refuses before any start is recorded the same way,
// TestARefusedConfigurationIsLeftAsWritten). A `conflux up`
// waiting for the anchor reads it there and fails at once with the reason, rather than waiting
// out its ninety seconds for an anchor nothing will start, or saying only that the service
// manager's start failed. Every refusal for good is recorded, not one in particular; the
// watcher's, which gives the anchor up beside an observer and keeps the service running, is
// held in TestTheWatcherCountsTheStartsRefusal.
func TestARefusalForGoodIsRecorded(t *testing.T) {
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlRefuseEnv, "start")
	t.Setenv(fakeAnchordListenEnv, "1")

	s, _ := supervised(t, "serve")
	credentialed(t, s.Dirs)

	if err := config.Save(s.Dirs, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"},
		Proxies: []string{"8080=127.0.0.1:1"}}); err != nil {
		t.Fatal(err)
	}

	if got := refusalOf(s.Dirs); got != "" {
		t.Fatalf("a refusal recorded before any start: %q", got)
	}

	err := s.ended(s.loop(t.Context()))
	if !Permanent(err) {
		t.Fatalf("the loop ended with %v, want a refusal for good", err)
	}

	got := refusalOf(s.Dirs)
	if !strings.Contains(got, "flag provided but not defined: -refused") {
		t.Errorf("recorded %q, which is not what anchorctl said", got)
	}

	if strings.TrimSpace(got) != strings.TrimSpace(err.Error()) {
		t.Errorf("recorded %q, where the supervisor ended saying %q", got, err)
	}
}

// refusalOf is the refusal the supervisor left for whoever waits for the anchor, or "".
func refusalOf(d paths.Dirs) string {
	_, why, _ := Refused(d)

	return why
}

// TestAFailureForNowIsNotRecorded: a supervisor that ends on what the next start may not meet --
// a conflux.json that could not be read, which a directory in its place makes on every
// platform -- records nothing, so a waiter does not fail a start a moment could have let through.
func TestAFailureForNowIsNotRecorded(t *testing.T) {
	d := dirs(t)

	if err := os.Mkdir(d.ConfigFile(), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := (&Supervisor{Dirs: d}).Run(t.Context()); err == nil || Permanent(err) {
		t.Fatalf("Run = %v, want a failure for now", err)
	}

	if got := refusalOf(d); got != "" {
		t.Errorf("recorded %q for a failure the next start may not meet", got)
	}
}

// TestSpawnRevokesBPFOnPrepareFailure: an early s.prepare(&p) failure in spawn still revokes
// /dev/bpf* access whenever p.BPF != BPFOwn (both on an initial non-account failure and after a
// BPFOwn account falls back to the supervisor and fails prepare).
func TestSpawnRevokesBPFOnPrepareFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		priv Privilege
	}{
		{name: "supervisor prepare failure", priv: Privilege{Account: false}},
		{name: "BPFOwn fallback prepare failure", priv: Privilege{Account: true, As: "conflux", UID: os.Geteuid(), GID: os.Getegid(), BPF: BPFOwn}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := supervised(t, "serve")
			s.decidePriv = func(*config.Config) Privilege { return tc.priv }

			// Block freshDaemonRun by replacing RunDir with a regular file so s.prepare fails.
			if err := os.RemoveAll(s.Dirs.RunDir()); err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(s.Dirs.RunDir(), []byte("not-a-dir"), 0o600); err != nil {
				t.Fatal(err)
			}

			var revoked int

			prev := revokeBPF
			revokeBPF = func() error {
				revoked++

				return nil
			}
			t.Cleanup(func() { revokeBPF = prev })

			if _, _, err := s.spawn(t.Context()); err == nil {
				t.Fatal("spawn succeeded despite broken RunDir")
			}

			if revoked != 1 {
				t.Fatalf("RevokeBPF called %d times on prepare failure, want 1", revoked)
			}
		})
	}
}

// TestSpawnRevokesBPFOnExecFailure: when prepare succeeds with BPFOwn and exec fails,
// spawn must still revoke /dev/bpf* rather than leaving it group-readable with no anchord.
func TestSpawnRevokesBPFOnExecFailure(t *testing.T) {
	s, _ := supervised(t, "serve")
	s.decidePriv = func(*config.Config) Privilege {
		return Privilege{Account: true, As: "conflux", UID: os.Geteuid(), GID: os.Getegid(), BPF: BPFOwn}
	}
	s.tools.Anchord = filepath.Join(t.TempDir(), "nonexistent-anchord")

	var revoked int
	prev := revokeBPF
	revokeBPF = func() error {
		revoked++

		return nil
	}
	t.Cleanup(func() { revokeBPF = prev })

	if _, _, err := s.spawn(t.Context()); err == nil {
		t.Fatal("spawn succeeded despite missing anchord binary")
	}

	if revoked != 1 {
		t.Fatalf("RevokeBPF called %d times on exec failure with BPFOwn, want 1", revoked)
	}
}

// TestProbeIsFatalReturnsPermanent: permission and token refusals from probeIsFatal must
// be Permanent so loop does not retry them indefinitely.
func TestProbeIsFatalReturnsPermanent(t *testing.T) {
	if err := probeIsFatal(os.ErrPermission); err == nil || !Permanent(err) {
		t.Errorf("probeIsFatal(ErrPermission) = %v (Permanent=%v), want Permanent error", err, Permanent(err))
	}

	tokenErr := &anchorctl.Error{Args: []string{"status"}, Stderr: "invalid bearer token"}
	if err := probeIsFatal(tokenErr); err == nil || !Permanent(err) {
		t.Errorf("probeIsFatal(token error) = %v (Permanent=%v), want Permanent error", err, Permanent(err))
	}

	if err := probeIsFatal(errors.New("connection refused")); err != nil {
		t.Errorf("probeIsFatal(transient) = %v, want nil", err)
	}
}

// TestModeDataNodeInitialPermanentFailureKeepsObserver: when ModeDataNode has an observer
// co-located, a permanent DataNode startup failure must not tear down the observer or exit
// the cycle; it records the failure for the watcher and keeps the observer running.
func TestModeDataNodeInitialPermanentFailureKeepsObserver(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchorctlObserverEnv, "running")
	t.Setenv(fakeAnchordListenEnv, "1")

	s, log := supervised(t, "serve")
	s.Ready = make(chan struct{})

	cfg := &config.Config{
		Mode:     config.ModeDataNode,
		Taints:   []string{"t"},
		Observer: &config.Observer{},
		Data:     &config.DataNode{Enabled: true, Dir: filepath.Join(t.TempDir(), "missing")},
	}
	if err := config.Save(s.Dirs, cfg); err != nil {
		t.Fatal(err)
	}

	credentialed(t, s.Dirs)

	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { done <- s.cycle(ctx) }()

	select {
	case err := <-done:
		t.Fatalf("cycle exited early instead of keeping observer alive: %v", err)
	case <-s.Ready:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("cycle neither signaled ready nor exited; ran=%v", ran(t, log))
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("cycle exited with error while observer should stay alive: %v", err)
	}

	if cmds := ran(t, log); !slices.Contains(cmds, "observe") {
		t.Errorf("observer was not started; anchorctl ran %v", cmds)
	}
}

// TestLoopModeDataNodePermanentFailureSingleCycle wires watch() -> watchErr -> cycle() -> loop()
// end-to-end for ModeDataNode without an observer: once DataNode fails permanently inside watch,
// loop() exits after a single cycle, records a single clean refusal without double-wrapping, and
// stops anchord cleanly.
func TestLoopModeDataNodePermanentFailureSingleCycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	origCheck, origMin, origMax := anchorCheckInterval, rebuildBackoffMin, rebuildBackoffMax
	anchorCheckInterval, rebuildBackoffMin, rebuildBackoffMax = time.Millisecond, time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() {
		anchorCheckInterval, rebuildBackoffMin, rebuildBackoffMax = origCheck, origMin, origMax
	})

	customDir := filepath.Join(t.TempDir(), "custom-data")
	if err := os.Mkdir(customDir, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchorctlDataEnv, "stopped")
	t.Setenv(fakeAnchordListenEnv, "1")

	s, log := supervised(t, "serve")
	s.Ready = make(chan struct{})

	cfg := &config.Config{
		Mode:   config.ModeDataNode,
		Taints: []string{"t"},
		Data:   &config.DataNode{Enabled: true, Dir: customDir},
	}
	if err := config.Save(s.Dirs, cfg); err != nil {
		t.Fatal(err)
	}

	credentialed(t, s.Dirs)

	// Remove customDir right after initial DataNode startup signals ready, so watch()
	// sees DataStatus=stopped and hits prepareDataDir's permanent error rebuildRefusals times.
	go func() {
		<-s.Ready
		_ = os.Remove(customDir)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	s.started = time.Now()
	err := s.ended(s.loop(ctx))
	if err == nil {
		t.Fatal("loop returned nil after permanent ModeDataNode failure inside watch")
	}
	if !Permanent(err) {
		t.Fatalf("loop err = %v (Permanent=false), want permanent error", err)
	}

	// Single cycle: anchorctl start ran exactly once (not respawned for 3 cycles).
	starts := 0
	for _, cmd := range ran(t, log) {
		if cmd == "start" {
			starts++
		}
	}
	if starts != 1 {
		t.Errorf("anchorctl start ran %d times, want 1 (calls=%v)", starts, ran(t, log))
	}

	// Clean single refusal without double-wrapped "anchord will not start with this configuration:".
	if strings.Contains(err.Error(), "anchord will not start with this configuration:") {
		t.Errorf("loop err double-wrapped: %q", err)
	}
	ref := refusalOf(s.Dirs)
	if !strings.Contains(ref, "this configuration will not start the data node:") {
		t.Errorf("refusalOf = %q, want data node refusal", ref)
	}
	if strings.Contains(ref, "anchord will not start with this configuration:") {
		t.Errorf("refusalOf double-wrapped: %q", ref)
	}

	// anchord must have been stopped when cycle() returned.
	if _, statErr := os.Stat(s.Dirs.DaemonPIDFile()); !os.IsNotExist(statErr) {
		t.Errorf("DaemonPIDFile still present after loop exited: %v", statErr)
	}
}

func TestPrepareDataDirRejectsInsideRoot(t *testing.T) {
	d := dirs(t)
	s := &Supervisor{Dirs: d, Reporter: &warnings{}}
	p := Privilege{Account: false, As: "root"}

	inside := filepath.Join(d.Root, "custom")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}

	linkDir := t.TempDir()
	link := filepath.Join(linkDir, "into-root")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	for name, dir := range map[string]string{
		"nested":   inside,
		"root":     d.Root,
		"managed":  d.DataDir(),
		"symlink":  link,
		"nonexist": filepath.Join(d.Root, "nested", "missing"),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{
				Mode: config.ModeDataNode,
				Data: &config.DataNode{Enabled: true, Dir: dir},
			}
			_, err := s.prepareDataDir(p, cfg)
			if err == nil {
				t.Fatalf("prepareDataDir(%q) = nil, want permanent error", dir)
			}
			if !Permanent(err) {
				t.Fatalf("prepareDataDir(%q) err = %v (Permanent=false), want permanent error", dir, err)
			}
			if !strings.Contains(err.Error(), "must be outside") || !strings.Contains(err.Error(), d.Root) {
				t.Errorf("prepareDataDir(%q) err = %q, want 'must be outside %s'", dir, err, d.Root)
			}
		})
	}
}

func TestStartDataNodeRejectsUnsafeS3CredsFilePermanently(t *testing.T) {
	d := dirs(t)
	s := &Supervisor{Dirs: d, Reporter: &warnings{}, ctl: fakeCtl(t)}
	p := Privilege{Account: false, As: "root"}

	cases := map[string]string{
		"inside root": filepath.Join(d.Root, "s3.ini"),
	}
	if runtime.GOOS == "linux" {
		cases["tmp"] = "/tmp/s3.ini"
		cases["var-tmp"] = "/var/tmp/s3.ini"
		cases["home"] = "/home/alice/s3.ini"
		cases["root-dir"] = "/root/s3.ini"
		cases["run-user"] = "/run/user/1000/s3.ini"
	}

	for name, creds := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{
				Mode: config.ModeDataNode,
				Data: &config.DataNode{
					Enabled:           true,
					S3Listen:          "127.0.0.1:9000",
					S3CredentialsFile: creds,
				},
			}
			err := s.startDataNode(t.Context(), cfg, p)
			if err == nil {
				t.Fatalf("startDataNode(%q) = nil, want permanent error", creds)
			}
			if !Permanent(err) {
				t.Fatalf("startDataNode(%q) err = %v (Permanent=false), want permanent error", creds, err)
			}
		})
	}
}
