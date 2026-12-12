package daemon

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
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
	s.Start()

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

	if err := ClearDown(s.Dirs); err != nil {
		t.Fatal(err)
	}

	s.Start()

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

	if err := ClearDown(s.Dirs); err != nil {
		t.Fatal(err)
	}

	s.Start()

	eventually(t, "the anchor up once started", func() bool { return IsReady(s.Dirs) })
}
