//go:build !windows

package ui

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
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
	setNoEcho = func(uintptr) (func(), error) {
		return func() { restored = true }, nil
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

	// Wait briefly for the reader goroutine to unwind after tty.Close(). If tty.Fd() switched
	// r into blocking mode, read(2) holds r open until a byte arrives, so the very first write
	// to w succeeds and is swallowed instead of failing with EPIPE.
	time.Sleep(50 * time.Millisecond)
	if n, err := w.Write([]byte{'x'}); err == nil {
		t.Fatalf("wrote %d byte(s) after AskSecret returned on ctx cancel; reader goroutine leaked and held fd open", n)
	}
}
