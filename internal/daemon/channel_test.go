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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
)

// serving is a supervisor over the stand-in anchord and anchorctl, as supervised's, with a
// control channel that records whether it is being served, on a machine with no configuration.
func serving(t *testing.T) (s *Supervisor, served *atomic.Bool) {
	t.Helper()

	s, _ = supervised(t, "serve")

	if err := os.Remove(s.Dirs.ConfigFile()); err != nil {
		t.Fatal(err)
	}

	served = new(atomic.Bool)
	s.Ready = make(chan struct{})
	s.Channel = func(*Supervisor) (func(), error) {
		served.Store(true)

		return func() { served.Store(false) }, nil
	}
	s.extract = func(paths.Dirs) (*libexec.Tools, error) {
		return &libexec.Tools{Anchord: os.Args[0], Anchorctl: os.Args[0]}, nil
	}

	return s, served
}

// TestAnUnconfiguredSupervisorServesTheChannel: a supervisor that serves the control channel and
// has nothing to start does not end, as one without a channel does (ErrNotConfigured, exit 78,
// which no service manager restarts): it tells the service manager it has started, and waits,
// serving the channel. A configuration installed later is started by a Start, in the same
// supervisor: the service is not restarted.
func TestAnUnconfiguredSupervisorServesTheChannel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, served := serving(t)

	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())

	go func() { ended <- s.Run(ctx) }()

	eventually(t, "the channel served", served.Load)

	select {
	case <-s.Ready:
	case err := <-ended:
		t.Fatalf("with nothing to start, the supervisor ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the service manager was never told the supervisor had started")
	}

	select {
	case err := <-ended:
		t.Fatalf("with nothing to start, the supervisor ended: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	if IsReady(s.Dirs) {
		t.Fatal("a supervisor with nothing to start says an anchor is up")
	}

	if err := config.Save(s.Dirs, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}); err != nil {
		t.Fatal(err)
	}

	credentialed(t, s.Dirs)

	if _, err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	eventually(t, "the anchor started in the same supervisor", func() bool { return IsReady(s.Dirs) })

	cancel()

	select {
	case err := <-ended:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("the supervisor ended with %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the supervisor did not end once stopped")
	}

	if served.Load() {
		t.Error("the channel outlived the supervisor")
	}
}

// runServing runs s until the test ends, and fails the test if it ends before then.
func runServing(t *testing.T, s *Supervisor) {
	t.Helper()

	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())

	go func() { ended <- s.Run(ctx) }()

	t.Cleanup(func() {
		cancel()

		select {
		case <-ended:
		case <-time.After(15 * time.Second):
			t.Error("the supervisor did not end once stopped")
		}
	})

	select {
	case <-s.Ready:
	case err := <-ended:
		t.Fatalf("the supervisor ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the service manager was never told the supervisor had started")
	}
}

// configured gives s's machine a configuration and the credential it starts under.
func configured(t *testing.T, s *Supervisor) {
	t.Helper()

	if err := config.Save(s.Dirs, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}); err != nil {
		t.Fatal(err)
	}

	credentialed(t, s.Dirs)
}

// TestDownStopsTheAnchorAndKeepsTheChannel: down, asked of a supervisor that serves the channel,
// stops the anchor and has returned once it has, records that the machine is kept down, and
// leaves the supervisor running and serving; a start then brings the anchor back, in the same
// supervisor, once whoever asks for it has cleared the record.
func TestDownStopsTheAnchorAndKeepsTheChannel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, served := serving(t)
	configured(t, s)
	runServing(t, s)

	eventually(t, "the anchor up", func() bool { return IsReady(s.Dirs) })

	if err := s.Down(t.Context()); err != nil {
		t.Fatalf("Down: %v", err)
	}

	if IsReady(s.Dirs) {
		t.Error("down returned with the anchor still up")
	}

	if !IsDown(s.Dirs) {
		t.Error("down did not record that the machine is kept down")
	}

	time.Sleep(300 * time.Millisecond)

	if IsReady(s.Dirs) || !served.Load() {
		t.Fatalf("after down: the anchor up %v, the channel served %v; want down, served", IsReady(s.Dirs), served.Load())
	}

	if _, err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	if IsDown(s.Dirs) {
		t.Error("start left the machine kept down")
	}

	eventually(t, "the anchor back up in the same supervisor", func() bool { return IsReady(s.Dirs) })
}

// TestADownSurvivesARestart: a machine kept down stays down when its supervisor starts again --
// restarted, or at a boot -- whatever it is configured for: it serves the channel, tells the
// service manager it has started, and starts no anchor until the record is cleared and it is
// asked to.
func TestADownSurvivesARestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, served := serving(t)
	configured(t, s)

	if err := MarkDown(s.Dirs); err != nil {
		t.Fatal(err)
	}

	runServing(t, s)

	time.Sleep(500 * time.Millisecond)

	if IsReady(s.Dirs) || !served.Load() {
		t.Fatalf("a supervisor kept down: the anchor up %v, the channel served %v; want down, served",
			IsReady(s.Dirs), served.Load())
	}

	if _, err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	eventually(t, "the anchor up once started", func() bool { return IsReady(s.Dirs) })
}

// TestStartEndsTheRunningAnchorBeforeItReturns: a start asked of a supervisor whose anchor is up
// returns only once that anchor's run has ended, so that what the caller waits for next is the
// new anchor and never the old one still answering; then the new one comes up.
func TestStartEndsTheRunningAnchorBeforeItReturns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, _ := serving(t)
	configured(t, s)
	runServing(t, s)

	eventually(t, "the anchor up", func() bool { return IsReady(s.Dirs) })

	s.mu.Lock()
	old := s.runEnded
	s.mu.Unlock()

	if old == nil {
		t.Fatal("no run with the anchor up")
	}

	if _, err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	select {
	case <-old:
	default:
		t.Fatal("start returned with the run it ended still going")
	}

	// The old run's marker went with the start (ClearForRestart), and that run has ended: one
	// now is the new run's.
	eventually(t, "the anchor up again, from this start", func() bool { return IsReady(s.Dirs) })
}

// TestAChannelThatCannotBeServedCostsNoAnchor: a supervisor that cannot serve the control channel
// -- the group not made, the socket's directory replaced by a link, the pipe's name taken by somebody
// else -- runs the anchor anyway, and tries the channel again until it serves it.
func TestAChannelThatCannotBeServedCostsNoAnchor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, served := serving(t)
	configured(t, s)

	var tries atomic.Int32

	s.channelRetry = 10 * time.Millisecond
	s.Channel = func(*Supervisor) (func(), error) {
		if tries.Add(1) < 3 {
			return nil, errors.New("the pipe's name is taken")
		}

		served.Store(true)

		return func() { served.Store(false) }, nil
	}

	runServing(t, s)

	eventually(t, "the anchor up without the channel", func() bool { return IsReady(s.Dirs) })
	eventually(t, "the channel served once it could be", served.Load)
}

// TestAStartThatFailsShortOfTheAnchorIsTriedAgain: a start that fails before the anchor is run,
// and not for good -- the pair not extracted, say, on a disk full for a moment -- is tried again,
// as the service manager restarts a supervisor that ended on it, rather than left waiting for a
// conflux start.
func TestAStartThatFailsShortOfTheAnchorIsTriedAgain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, _ := serving(t)
	configured(t, s)

	var tries atomic.Int32

	s.retry = 10 * time.Millisecond
	s.extract = func(paths.Dirs) (*libexec.Tools, error) {
		if tries.Add(1) == 1 {
			return nil, errors.New("no space left on device")
		}

		return &libexec.Tools{Anchord: os.Args[0], Anchorctl: os.Args[0]}, nil
	}

	runServing(t, s)

	eventually(t, "the anchor up after the extraction failed once", func() bool { return IsReady(s.Dirs) })
}

// TestAStartWhileAStartIsPreparedIsAStartOfItsOwn: a Start that comes while the supervisor is
// still preparing a start -- extracting the pair -- is not folded into it: the supervisor prepares
// again, reading the configuration afresh, so what the Start waits for is dated from it.
func TestAStartWhileAStartIsPreparedIsAStartOfItsOwn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, _ := serving(t)
	configured(t, s)

	var tries atomic.Int32

	preparing, release := make(chan struct{}), make(chan struct{})

	s.extract = func(paths.Dirs) (*libexec.Tools, error) {
		if tries.Add(1) == 1 {
			close(preparing)
			<-release
		}

		return &libexec.Tools{Anchord: os.Args[0], Anchorctl: os.Args[0]}, nil
	}

	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())

	go func() { ended <- s.Run(ctx) }()

	t.Cleanup(func() {
		cancel()

		select {
		case <-ended:
		case <-time.After(15 * time.Second):
			t.Error("the supervisor did not end once stopped")
		}
	})

	select {
	case <-preparing:
	case err := <-ended:
		t.Fatalf("the supervisor ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the supervisor never prepared a start")
	}

	started := make(chan error, 1)

	go func() { _, err := s.Start(t.Context()); started <- err }()

	if err := <-started; err != nil {
		t.Fatal(err)
	}

	close(release)

	eventually(t, "the anchor up", func() bool { return IsReady(s.Dirs) })

	if n := tries.Load(); n < 2 {
		t.Errorf("the start that came while one was prepared was folded into it: prepared %d times, want 2", n)
	}
}

// TestAReplacedIdentityIsStartedWithNoOtherBesideIt: ReplaceIdentity, what install-credential
// asks of the supervisor, ends the anchor running before the new identity is written -- so no
// identity runs while another is on disk -- removes what the old anchor kept where the identity
// changed, and keeps it where the same one, in the same realm and tree, was written again, withdraws a down,
// and starts the identity written, in the same supervisor, as the AnchorID it was handed. One whose
// write fails leaves the identity there, and starts it again.
func TestAReplacedIdentityIsStartedWithNoOtherBesideIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchorctlByIDEnv, "1")

	s, _ := serving(t)
	configured(t, s)
	runServing(t, s)

	runs := func(id string) func() bool {
		return func() bool {
			st, err := config.LoadState(s.Dirs)

			return IsReady(s.Dirs) && err == nil && st.AnchorID == id
		}
	}

	eventually(t, "the first identity up", runs("anchoraa"))

	// What the old anchor kept, and a down the replace withdraws.
	kept := []string{filepath.Join(s.Dirs.AnchorDir(), "policy"), filepath.Join(s.Dirs.RootAnchorDir(), "realmlinks")}
	for _, f := range kept {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(f, []byte("of the identity before"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Over the anchor running: it has ended, and its daemon with it, before the write.
	if _, err := s.ReplaceIdentity(t.Context(), func() error {
		s.mu.Lock()
		running := s.runEnded != nil
		s.mu.Unlock()

		if running || IsReady(s.Dirs) {
			t.Error("the new identity was written while the old anchor ran")
		}

		replaced(t, s.Dirs, "cc")

		return nil
	}); err != nil {
		t.Fatalf("ReplaceIdentity: %v", err)
	}

	eventually(t, "the new identity up", runs("anchorcc"))

	for _, f := range kept {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("what the old anchor kept, %s, is left: %v", f, err)
		}
	}

	// Over a machine kept down: the down is withdrawn, and the identity written started.
	if err := s.Down(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, err := s.ReplaceIdentity(t.Context(), func() error {
		replaced(t, s.Dirs, "dd")

		return nil
	}); err != nil {
		t.Fatalf("ReplaceIdentity: %v", err)
	}

	if IsDown(s.Dirs) {
		t.Error("the replace left the machine kept down")
	}

	eventually(t, "the identity written over a down up", runs("anchordd"))

	// The same identity again -- an app sending its own credential once more -- keeps what its
	// anchor knows.
	for _, f := range kept {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(f, []byte("of this identity"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := s.ReplaceIdentity(t.Context(), func() error {
		replaced(t, s.Dirs, "dd")

		return nil
	}); err != nil {
		t.Fatalf("ReplaceIdentity: %v", err)
	}

	eventually(t, "the same identity up again", runs("anchordd"))

	for _, f := range kept {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("what the anchor of the same identity kept, %s, was removed: %v", f, err)
		}
	}

	// The same identity in another tree: what it kept is another realm's, and goes.
	if _, err := s.ReplaceIdentity(t.Context(), func() error {
		replacedIn(t, s.Dirs, "dd", "ee")

		return nil
	}); err != nil {
		t.Fatalf("ReplaceIdentity: %v", err)
	}

	eventually(t, "the same identity in another tree up", runs("anchordd"))

	for _, f := range kept {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("what the anchor kept in another tree, %s, is left: %v", f, err)
		}
	}

	// The same identity and tree in another realm: what it kept is that realm's, and goes.
	for _, f := range kept {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(f, []byte("of this realm"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := s.ReplaceIdentity(t.Context(), func() error {
		replacedAs(t, s.Dirs, "dd", "another realm", "ee")

		return nil
	}); err != nil {
		t.Fatalf("ReplaceIdentity: %v", err)
	}

	eventually(t, "the same identity in another realm up", runs("anchordd"))

	for _, f := range kept {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("what the anchor kept in another realm, %s, is left: %v", f, err)
		}
	}

	// A write that fails changes nothing: what ran runs again.
	failed := errors.New("the write failed")
	if _, err := s.ReplaceIdentity(t.Context(), func() error { return failed }); !errors.Is(err, failed) {
		t.Fatalf("a failed write answered %v", err)
	}

	eventually(t, "the identity there up again", runs("anchordd"))

	// A ctx that ends before the old run has: no write, and what ran runs again.
	ended, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := s.ReplaceIdentity(ended, func() error {
		t.Error("the write came after the ctx had ended")

		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a replace whose ctx ended answered %v", err)
	}

	s.mu.Lock()
	held := s.held
	s.mu.Unlock()

	if held {
		t.Error("a replace whose ctx ended still holds every start off")
	}

	eventually(t, "the identity there up after a replace whose ctx ended", runs("anchordd"))

	// A write that panics -- recovered, as the control channel recovers a handler's -- holds
	// nothing off for good: what ran runs again, and a start after it starts.
	func() {
		defer func() { _ = recover() }()

		_, _ = s.ReplaceIdentity(t.Context(), func() error { panic("the write panicked") })
	}()

	eventually(t, "the identity there up after a panicked write", runs("anchordd"))

	if _, err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	eventually(t, "the identity there up after a start", runs("anchordd"))
}

// TestAReplaceThatFailsWhileAStartIsPreparedStartsIt: a replace that comes while the supervisor
// is preparing a start, between runs, holds that start off; if its write then fails, the start
// held off is made, though no run was ended: the machine is not kept down, and is not left with
// no anchor until someone asks for one.
func TestAReplaceThatFailsWhileAStartIsPreparedStartsIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, _ := serving(t)
	configured(t, s)

	var tries atomic.Int32

	preparing, release := make(chan struct{}), make(chan struct{})

	s.extract = func(paths.Dirs) (*libexec.Tools, error) {
		if tries.Add(1) == 1 {
			close(preparing)
			<-release
		}

		return &libexec.Tools{Anchord: os.Args[0], Anchorctl: os.Args[0]}, nil
	}

	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())

	go func() { ended <- s.Run(ctx) }()

	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }

	t.Cleanup(func() {
		unblock()
		cancel()

		select {
		case <-ended:
		case <-time.After(15 * time.Second):
			t.Error("the supervisor did not end once stopped")
		}
	})

	select {
	case <-preparing:
	case err := <-ended:
		t.Fatalf("the supervisor ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the supervisor never prepared a start")
	}

	failed := errors.New("the write failed")

	if _, err := s.ReplaceIdentity(t.Context(), func() error {
		// The start being prepared goes on, and meets the hold.
		unblock()
		eventually(t, "serve met hold", func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()

			return s.heldOff
		})

		return failed
	}); !errors.Is(err, failed) {
		t.Fatalf("a failed write answered %v", err)
	}

	eventually(t, "the anchor up after the failed replace", func() bool { return IsReady(s.Dirs) })
}

// replaced writes, as install-credential does, a credential for identity in place of the one
// there, its state forgetting the identity before.
func replaced(t *testing.T, d paths.Dirs, identity string) {
	t.Helper()

	replacedIn(t, d, identity, "bb")
}

// replacedIn is replaced, the credential of the tree genesis.
func replacedIn(t *testing.T, d paths.Dirs, identity, genesis string) {
	t.Helper()

	replacedAs(t, d, identity, "", genesis)
}

// replacedAs is replacedIn, the credential naming realm where realm is not empty.
func replacedAs(t *testing.T, d paths.Dirs, identity, realm, genesis string) {
	t.Helper()

	doc := map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": identity, "genesis": genesis,
		"chain":    base64.StdEncoding.EncodeToString([]byte("the chain")),
		"issuedAt": time.Now().Add(-time.Hour).UTC().Format(enrol.ManifestTime),
		"notAfter": time.Now().Add(29 * 24 * time.Hour).UTC().Format(enrol.ManifestTime),
		"taints":   []string{"t"},
	}
	if realm != "" {
		doc["realm"] = realm
	}

	saveDoc(t, d, doc)

	st, err := config.LoadState(d)
	if err != nil {
		t.Fatal(err)
	}

	st.NewIdentity()

	if err := config.SaveState(d, st); err != nil {
		t.Fatal(err)
	}
}

// TestARestartLeavesAMachineKeptDown: RestartUnlessDown, what exit asks once it has changed the
// configuration, starts the anchor again on a machine that is not kept down, the run before
// ended first, and on one kept down starts nothing and leaves the down.
func TestARestartLeavesAMachineKeptDown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, _ := serving(t)
	configured(t, s)
	runServing(t, s)

	eventually(t, "the anchor up", func() bool { return IsReady(s.Dirs) })

	if _, started, err := s.RestartUnlessDown(t.Context()); err != nil || !started || IsReady(s.Dirs) {
		t.Fatalf("a restart answered started %v, %v, and returned with the anchor before still up: %v",
			started, err, IsReady(s.Dirs))
	}

	eventually(t, "the anchor up again", func() bool { return IsReady(s.Dirs) })

	if err := s.Down(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, started, err := s.RestartUnlessDown(t.Context()); err != nil || started {
		t.Fatalf("a restart of a machine kept down answered started %v, %v", started, err)
	}

	time.Sleep(300 * time.Millisecond)

	if IsReady(s.Dirs) || !IsDown(s.Dirs) {
		t.Errorf("a restart of a machine kept down: the anchor up %v, kept down %v", IsReady(s.Dirs), IsDown(s.Dirs))
	}
}

type stepCounter struct {
	substr string
	count  atomic.Int32
}

func (c *stepCounter) Step(format string, a ...any) {
	if strings.Contains(fmt.Sprintf(format, a...), c.substr) {
		c.count.Add(1)
	}
}

func (*stepCounter) Warn(string, ...any) {}

// TestKeptDownSkipsExtractAndDrainsStaleWake: a supervisor started while kept down skips
// extracting/verifying the pair until Start clears the down record, and drains any stale wake
// under s.mu so it does not immediately spin back into the kept-down branch.
func TestKeptDownSkipsExtractAndDrainsStaleWake(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlStatusEnv, "running")

	s, _ := serving(t)
	configured(t, s)

	var extracts atomic.Int32

	s.extract = func(paths.Dirs) (*libexec.Tools, error) {
		extracts.Add(1)

		return &libexec.Tools{Anchord: os.Args[0], Anchorctl: os.Args[0]}, nil
	}

	steps := &stepCounter{substr: "kept down"}
	s.Reporter = steps

	// Simulate a stale wake left by a Start that raced with Down before serve enters its loop.
	s.wake = make(chan struct{}, 1)
	s.wake <- struct{}{}

	if err := MarkDown(s.Dirs); err != nil {
		t.Fatal(err)
	}

	runServing(t, s)

	time.Sleep(200 * time.Millisecond)

	if n := extracts.Load(); n != 0 {
		t.Fatalf("extract called %d times while kept down, want 0", n)
	}

	if n := steps.count.Load(); n != 1 {
		t.Fatalf("kept-down branch ran %d times (stale wake not drained), want 1", n)
	}

	if _, err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	eventually(t, "the anchor up once started", func() bool { return IsReady(s.Dirs) })

	if n := extracts.Load(); n != 1 {
		t.Fatalf("extract called %d times after Start, want 1", n)
	}
}

func TestSupervisorRenewalDueLifecycle(t *testing.T) {
	s := &Supervisor{Dirs: dirs(t)}

	if s.RenewalDue("aaa") {
		t.Fatal("initial RenewalDue = true, want false")
	}

	s.MarkRenewalDue("aaa")
	if !s.RenewalDue("aaa") {
		t.Error("RenewalDue(aaa) = false, want true")
	}

	if s.RenewalDue("bbb") {
		t.Error("RenewalDue(bbb) = true for another chain, want false")
	}

	s.ClearRenewalDue("bbb")
	if !s.RenewalDue("aaa") {
		t.Error("RenewalDue(aaa) = false after ClearRenewalDue(bbb), want true")
	}

	s.ClearRenewalDue("aaa")
	if s.RenewalDue("aaa") {
		t.Error("RenewalDue(aaa) = true after ClearRenewalDue(aaa), want false")
	}

	s.MarkRenewalDue("ccc")
	s.ClearRenewalDue("")
	if s.RenewalDue("ccc") {
		t.Error("RenewalDue(ccc) = true after ClearRenewalDue(\"\"), want false")
	}
}

// saveAppCred writes an app-renewed manifest and state.json with ChainTaken/NotAfter for chain.
func saveAppCred(t *testing.T, d paths.Dirs, renewalURL string, chain []byte, notAfter time.Time) string {
	t.Helper()

	notAfter = notAfter.UTC().Truncate(time.Second)
	issued := notAfter.Add(-30 * 24 * time.Hour)
	saveDoc(t, d, map[string]any{
		"formatVersion": 1, "kind": "anchor", "identity": "aa", "genesis": "bb",
		"chain":      base64.StdEncoding.EncodeToString(chain),
		"issuedAt":   issued.Format(enrol.ManifestTime),
		"notAfter":   notAfter.Format(enrol.ManifestTime),
		"taints":     []string{"t"},
		"bootstrap":  []string{"genesis.veilnet.com.au:4700"},
		"renewalUrl": renewalURL, "renewalAuth": "anchor-id",
	})

	digest := enrol.ChainDigest(chain)
	st := &config.State{
		AnchorID:   "anc-test",
		IssuedAt:   issued,
		NotAfter:   notAfter,
		ChainTaken: digest,
	}
	if err := config.SaveState(d, st); err != nil {
		t.Fatal(err)
	}

	return digest
}

func appendEventLine(t *testing.T, path, line string) {
	t.Helper()

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
}

func TestAppRenewedCycleRenewalDue(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchordListenEnv, "1")

	t.Run("clears stale digest on cycle start", func(t *testing.T) {
		is := newIssuer(t)
		s, log := supervised(t, "serve")
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, RenewedBy: config.RenewedByApp}
		if err := config.Save(s.Dirs, cfg); err != nil {
			t.Fatal(err)
		}

		digestB := saveAppCred(t, s.Dirs, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-b"), time.Now().Add(30*24*time.Hour))
		s.MarkRenewalDue("stale-digest-a")

		s.Ready = make(chan struct{})
		stop := cycling(t, s)
		defer func() { _ = stop() }()

		select {
		case <-s.Ready:
		case <-time.After(5 * time.Second):
			t.Fatal("cycle did not become ready")
		}

		eventually(t, "watchEvents started", func() bool {
			return slices.Contains(ran(t, log), "events")
		})

		if s.RenewalDue("stale-digest-a") || s.RenewalDue(digestB) {
			t.Fatalf("stale renewalDue was not cleared at cycle start")
		}

		if got := is.calls.Load(); got != 0 {
			t.Fatalf("issuer renewals = %d, want 0 for app-renewed credential", got)
		}
	})

	t.Run("keeps matching digest on cycle start", func(t *testing.T) {
		is := newIssuer(t)
		s, log := supervised(t, "serve")
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, RenewedBy: config.RenewedByApp}
		if err := config.Save(s.Dirs, cfg); err != nil {
			t.Fatal(err)
		}

		digestA := saveAppCred(t, s.Dirs, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-a"), time.Now().Add(30*24*time.Hour))
		s.MarkRenewalDue(digestA)

		s.Ready = make(chan struct{})
		stop := cycling(t, s)
		defer func() { _ = stop() }()

		select {
		case <-s.Ready:
		case <-time.After(5 * time.Second):
			t.Fatal("cycle did not become ready")
		}

		eventually(t, "watchEvents started", func() bool {
			return slices.Contains(ran(t, log), "events")
		})

		if !s.RenewalDue(digestA) {
			t.Fatalf("matching renewalDue for %s was cleared at cycle start, want kept", digestA)
		}

		if got := is.calls.Load(); got != 0 {
			t.Fatalf("issuer renewals = %d, want 0 for app-renewed credential", got)
		}
	})

	t.Run("cred-renewal-due-once marks due without calling issuer", func(t *testing.T) {
		t.Setenv(fakeAnchorctlEventsEnv, "cred-renewal-due-once")

		is := newIssuer(t)
		s, _ := supervised(t, "serve")
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, RenewedBy: config.RenewedByApp}
		if err := config.Save(s.Dirs, cfg); err != nil {
			t.Fatal(err)
		}

		digestA := saveAppCred(t, s.Dirs, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-a"), time.Now().Add(30*24*time.Hour))

		s.Ready = make(chan struct{})
		stop := cycling(t, s)
		defer func() { _ = stop() }()

		select {
		case <-s.Ready:
		case <-time.After(5 * time.Second):
			t.Fatal("cycle did not become ready")
		}

		eventually(t, "renewalDue marked from cred-renewal-due-once", func() bool {
			return s.RenewalDue(digestA)
		})

		if got := is.calls.Load(); got != 0 {
			t.Fatalf("issuer renewals = %d, want 0 for app-renewed credential", got)
		}
	})
}

func TestAppRenewedCredRenewalDueRaces(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a console control event needs the console this test shares")
	}

	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchordListenEnv, "1")
	t.Setenv(fakeAnchorctlEventsEnv, "file")

	t.Run("delayed event for old chain A ignored after B stored", func(t *testing.T) {
		evFile := filepath.Join(t.TempDir(), "events.log")
		t.Setenv(fakeAnchorctlEventsFileEnv, evFile)

		is := newIssuer(t)
		s, log := supervised(t, "serve")
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, RenewedBy: config.RenewedByApp}
		if err := config.Save(s.Dirs, cfg); err != nil {
			t.Fatal(err)
		}

		tA := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
		tB := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
		digestB := saveAppCred(t, s.Dirs, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-b"), tB)

		// ClearRenewalDue for A already ran when push-renewal finished storing B.
		s.ClearRenewalDue(enrol.ChainDigest([]byte("chain-a")))

		processed := make(chan string, 1)
		s.onEvent = func(kind, detail string) {
			processed <- kind + ": " + detail
		}

		s.Ready = make(chan struct{})
		stop := cycling(t, s)
		defer func() { _ = stop() }()

		select {
		case <-s.Ready:
		case <-time.After(5 * time.Second):
			t.Fatal("cycle did not become ready")
		}

		eventually(t, "watchEvents started", func() bool {
			return slices.Contains(ran(t, log), "events")
		})

		appendEventLine(t, evFile, fmt.Sprintf("10:40:44  cred-renewal-due      this anchor's own credential expires at %s and is due for renewal", tA.Format(time.RFC3339)))

		select {
		case <-processed:
		case <-time.After(5 * time.Second):
			t.Fatal("delayed cred-renewal-due event for old chain A was not processed")
		}

		if s.RenewalDue(digestB) {
			t.Fatalf("delayed cred-renewal-due for old chain A (exp %s) marked new chain B (exp %s) as due", tA.Format(time.RFC3339), tB.Format(time.RFC3339))
		}
	})

	t.Run("early event for new chain B survives ClearRenewalDue(A) before B stored", func(t *testing.T) {
		evFile := filepath.Join(t.TempDir(), "events.log")
		t.Setenv(fakeAnchorctlEventsFileEnv, evFile)

		is := newIssuer(t)
		s, log := supervised(t, "serve")
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, RenewedBy: config.RenewedByApp}
		if err := config.Save(s.Dirs, cfg); err != nil {
			t.Fatal(err)
		}

		tA := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
		tB := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
		digestA := saveAppCred(t, s.Dirs, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-a"), tA)

		s.Ready = make(chan struct{})
		stop := cycling(t, s)
		defer func() { _ = stop() }()

		select {
		case <-s.Ready:
		case <-time.After(5 * time.Second):
			t.Fatal("cycle did not become ready")
		}

		eventually(t, "watchEvents started", func() bool {
			return slices.Contains(ran(t, log), "events")
		})

		// Event for B arrives right after renewHot installed B, before state.json/manifest.b64 hold B.
		appendEventLine(t, evFile, fmt.Sprintf("10:40:44  cred-renewal-due      this anchor's own credential expires at %s and is due for renewal", tB.Format(time.RFC3339)))

		eventually(t, "early event consumed", func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.renewalDue
		})

		if s.RenewalDue(digestA) {
			t.Fatalf("early cred-renewal-due for incoming chain B (exp %s) reported due for old chain A (exp %s)", tB.Format(time.RFC3339), tA.Format(time.RFC3339))
		}

		// A delayed event for A arriving before B is written must not clobber B's pending expiry.
		s.MarkRenewalDueFor(digestA, tA, tA)

		// push-renewal finishes writing B and clears A.
		digestB := saveAppCred(t, s.Dirs, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-b"), tB)
		s.ClearRenewalDue(digestA)

		if !s.RenewalDue(digestB) {
			t.Fatalf("early cred-renewal-due for incoming chain B (exp %s) was lost after ClearRenewalDue(%s)", tB.Format(time.RFC3339), digestA)
		}
	})

	t.Run("concurrent RenewalDue promotion returns true for all callers", func(t *testing.T) {
		is := newIssuer(t)
		tA := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
		tB := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)

		for range 50 {
			d := dirs(t)
			digestB := saveAppCred(t, d, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-b"), tB)
			s := &Supervisor{Dirs: d}
			s.MarkRenewalDueFor("digest-a", tA, tB)

			const workers = 16
			start := make(chan struct{})
			results := make(chan bool, workers)
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					<-start
					results <- s.RenewalDue(digestB)
				})
			}
			close(start)
			wg.Wait()
			close(results)

			for got := range results {
				if !got {
					t.Fatalf("concurrent RenewalDue(%s) returned false during promotion, want true", digestB)
				}
			}
			if !s.RenewalDue(digestB) {
				t.Fatalf("repeat RenewalDue(%s) after promotion returned false, want true", digestB)
			}
		}
	})

	t.Run("superseding chain C prunes pending expiry for B", func(t *testing.T) {
		is := newIssuer(t)
		d := dirs(t)
		tA := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
		tB := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Second)
		tC := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)

		s := &Supervisor{Dirs: d}
		s.MarkRenewalDueFor("digest-a", tA, tB)
		digestC := saveAppCred(t, d, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-c"), tC)

		if s.RenewalDue(digestC) {
			t.Fatalf("RenewalDue(%s) = true for superseding chain C (exp %s) with pending B (exp %s)", digestC, tC.Format(time.RFC3339), tB.Format(time.RFC3339))
		}

		s.mu.Lock()
		due, chain, exp := s.renewalDue, s.renewalDueChain, s.renewalDueExpiry
		s.mu.Unlock()
		if due || chain != "" || !exp.IsZero() {
			t.Fatalf("pending expiry for B was not pruned after superseding C: due=%v chain=%q exp=%s", due, chain, exp)
		}
	})

	t.Run("cycle reload on older stored chain A clears stale pending expiry for B", func(t *testing.T) {
		evFile := filepath.Join(t.TempDir(), "events.log")
		t.Setenv(fakeAnchorctlEventsFileEnv, evFile)

		is := newIssuer(t)
		s, log := supervised(t, "serve")
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, RenewedBy: config.RenewedByApp}
		if err := config.Save(s.Dirs, cfg); err != nil {
			t.Fatal(err)
		}

		tA := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
		tB := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
		digestA := saveAppCred(t, s.Dirs, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-a"), tA)

		// Unpersisted hot install of B left pending (true, "", tB) before cycle() restarted on stored A.
		s.MarkRenewalDueFor(digestA, tA, tB)

		s.Ready = make(chan struct{})
		stop := cycling(t, s)
		defer func() { _ = stop() }()

		select {
		case <-s.Ready:
		case <-time.After(5 * time.Second):
			t.Fatal("cycle did not become ready")
		}

		eventually(t, "watchEvents started", func() bool {
			return slices.Contains(ran(t, log), "events")
		})

		appendEventLine(t, evFile, fmt.Sprintf("10:40:44  cred-renewal-due      this anchor's own credential expires at %s and is due for renewal", tA.Format(time.RFC3339)))

		eventually(t, "renewalDue marked for reloaded chain A", func() bool {
			return s.RenewalDue(digestA)
		})
	})

	t.Run("untimestamped event does not clobber pending incoming expiry", func(t *testing.T) {
		is := newIssuer(t)
		d := dirs(t)
		tA := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
		tB := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
		digestA := saveAppCred(t, d, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-a"), tA)

		s := &Supervisor{Dirs: d}
		s.MarkRenewalDueFor(digestA, tA, tB)
		s.MarkRenewalDueFor(digestA, tA, time.Time{})

		digestB := saveAppCred(t, d, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-b"), tB)
		s.ClearRenewalDue(digestA)

		if !s.RenewalDue(digestB) {
			t.Fatalf("pending expiry for incoming chain B was clobbered by untimestamped event for A")
		}
	})

	t.Run("untimestamped event for superseding chain C replaces stale pending expiry B", func(t *testing.T) {
		is := newIssuer(t)
		d := dirs(t)
		tA := time.Now().Add(10 * 24 * time.Hour).UTC().Truncate(time.Second)
		tB := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Second)
		tC := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)

		s := &Supervisor{Dirs: d}
		s.MarkRenewalDueFor("digest-a", tA, tB)

		digestC := saveAppCred(t, d, is.srv.URL+"/ghosts/alpha/renew", []byte("chain-c"), tC)
		s.MarkRenewalDueFor(digestC, tC, time.Time{})

		if s.RenewalDue("other-digest") {
			t.Fatalf("RenewalDue(other-digest) = true after untimestamped event bound to %s, want false", digestC)
		}
		s.ClearRenewalDue("digest-b")
		if !s.RenewalDue(digestC) {
			t.Fatalf("RenewalDue(%s) = false after untimestamped event for superseding chain C (exp %s) with stale pending B (exp %s), want true", digestC, tC.Format(time.RFC3339), tB.Format(time.RFC3339))
		}
	})
}
