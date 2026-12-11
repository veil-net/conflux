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
