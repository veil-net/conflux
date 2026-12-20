//go:build !windows

package ui

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestAskSecretCancelUnblocksRead: cancelling ctx while AskSecret is blocked reading must close
// the underlying pipe fd promptly rather than leaving a blocking read(2) holding it open (which
// calling tty.Fd() caused by switching tty into blocking mode).
func TestAskSecretCancelUnblocksRead(t *testing.T) {
	origOpen, origNoEcho, origErrw := OpenTerminal, setNoEcho, Errw
	Errw = io.Discard
	t.Cleanup(func() {
		OpenTerminal, setNoEcho, Errw = origOpen, origNoEcho, origErrw
	})

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	restored := false
	OpenTerminal = func() (*os.File, error) { return r, nil }
	setNoEcho = func(uintptr) (func(uintptr), error) {
		return func(uintptr) { restored = true }, nil
	}

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	if _, err := AskSecret(ctx, "Pass: "); !errors.Is(err, context.Canceled) {
		t.Fatalf("AskSecret = %v, want context.Canceled", err)
	}
	if !restored {
		t.Error("AskSecret did not restore echo")
	}

	// Poll the write end with POLLOUT for POLLERR|POLLHUP (Linux sets POLLERR, macOS/BSD set
	// POLLHUP when the read end closes; XNU's kqueue-backed poll(2) registers no kevent when
	// Events is 0, so request POLLOUT) without writing any byte that a leaked blocking read(2)
	// could swallow.
	deadline := time.Now().Add(2 * time.Second)
	closed := false
	for !closed && time.Now().Before(deadline) {
		var revents int16
		var pollErr error
		if err := withFD(w, func(fd uintptr) {
			pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
			_, pollErr = unix.Poll(pfd, 50)
			revents = pfd[0].Revents
		}); err != nil {
			t.Fatalf("withFD(w): %v", err)
		}
		if pollErr != nil && !errors.Is(pollErr, unix.EINTR) {
			t.Fatalf("poll: %v", pollErr)
		}
		if revents&(unix.POLLERR|unix.POLLHUP) != 0 {
			closed = true
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !closed {
		t.Fatal("pipe read end remained open after AskSecret returned on ctx cancel; reader goroutine leaked")
	}
}
