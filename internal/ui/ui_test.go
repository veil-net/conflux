package ui

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAskReadsLineByLine: a prompt that re-asks after a bad answer gets the next line
// of the same input, not an input its first read buffered away.
func TestAskReadsLineByLine(t *testing.T) {
	in, out := In, Out
	In, Out = strings.NewReader("first\nsecond\n"), io.Discard

	t.Cleanup(func() { In, Out = in, out })

	for _, want := range []string{"first", "second"} {
		got, err := Ask("? ")
		if err != nil || got != want {
			t.Fatalf("Ask() = %q, %v; want %q", got, err, want)
		}
	}

	if _, err := Ask("? "); err != io.EOF {
		t.Errorf("Ask() at the end of input returned %v, want io.EOF", err)
	}
}

type partialErrReader struct {
	data []byte
	err  error
}

func (r *partialErrReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, r.err
}

func TestAskSurfacesNonEOFReadErrorAfterPartialBytes(t *testing.T) {
	in, out := In, Out
	wantErr := errors.New("read broke")
	In, Out = &partialErrReader{data: []byte("y"), err: wantErr}, io.Discard
	t.Cleanup(func() { In, Out = in, out })

	if got, err := Ask("? "); !errors.Is(err, wantErr) {
		t.Fatalf("Ask() = %q, %v; want error %v", got, err, wantErr)
	}
}

// TestConfirmTakesOnlyAnExplicitYes: [y/N] defaults to no. Enter alone, end of input and any
// other word are a no; only y or yes, in any case, is a yes -- the question uninstall asks
// before it deletes the only copy of an identity, and update before it replaces the installed conflux.
func TestConfirmTakesOnlyAnExplicitYes(t *testing.T) {
	in, out := In, Out
	t.Cleanup(func() { In, Out = in, out })

	for answer, want := range map[string]bool{
		"y\n": true, "Y\n": true, "yes\n": true, "YES\n": true, " y \n": true,
		"n\n": false, "\n": false, "no\n": false, "maybe\n": false, "": false,
	} {
		In, Out = strings.NewReader(answer), io.Discard

		if got := Confirm("Go on?"); got != want {
			t.Errorf("Confirm answered %q = %v, want %v", answer, got, want)
		}
	}
}

// TestUntil: the last hour of a credential reads in minutes rather than as "0h", which
// said nothing was left while something was.
func TestUntil(t *testing.T) {
	for left, want := range map[time.Duration]string{
		30*24*time.Hour - time.Minute: "29d 23h",
		5*time.Hour + 30*time.Second:  "5h",
		40*time.Minute + time.Second:  "40m",
		30 * time.Second:              "0m",
		-time.Second:                  "expired",
	} {
		if got := Until(time.Now().Add(left)); got != want {
			t.Errorf("Until(now + %v) = %q, want %q", left, got, want)
		}
	}
}

func TestIsTerminalFileNil(t *testing.T) {
	if IsTerminalFile(nil) {
		t.Error("IsTerminalFile(nil) = true, want false")
	}
}

// TestAskSecret: returns ErrNoTerminal when no terminal can be opened, preserves spaces
// while trimming CR/LF endings, and restores echo and exits promptly on ctx cancellation.
func TestAskSecret(t *testing.T) {
	origOpen, origNoEcho, origErrw := OpenTerminal, setNoEcho, Errw
	Errw = io.Discard
	t.Cleanup(func() {
		OpenTerminal, setNoEcho, Errw = origOpen, origNoEcho, origErrw
	})

	// 1. ErrNoTerminal
	OpenTerminal = func() (*os.File, error) { return nil, os.ErrNotExist }
	if _, err := AskSecret(t.Context(), "Pass: "); !errors.Is(err, ErrNoTerminal) {
		t.Errorf("AskSecret with no terminal = %v, want ErrNoTerminal", err)
	}

	// 2. trimEnding preserves leading and trailing spaces
	for in, want := range map[string]string{
		"  secret  \r\n": "  secret  ",
		" leading\n":     " leading",
		"trailing \r\n":  "trailing ",
		"plain":          "plain",
		"\r\n":           "",
	} {
		if got := string(trimEnding([]byte(in))); got != want {
			t.Errorf("trimEnding(%q) = %q, want %q", in, got, want)
		}
	}

	// 3. Reading a secret preserves spaces and restores echo.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("  pass with spaces  \r\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()

	restored := false
	OpenTerminal = func() (*os.File, error) { return r, nil }
	setNoEcho = func(uintptr) (func(uintptr), error) {
		return func(uintptr) { restored = true }, nil
	}

	got, err := AskSecret(t.Context(), "Pass: ")
	if err != nil {
		t.Fatalf("AskSecret: %v", err)
	}
	if string(got) != "  pass with spaces  " {
		t.Errorf("AskSecret = %q, want %q", string(got), "  pass with spaces  ")
	}
	if !restored {
		t.Error("AskSecret did not restore echo")
	}

	// 4. Context cancellation returns ctx.Err() and restores echo.
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()

	restored = false
	OpenTerminal = func() (*os.File, error) { return r2, nil }

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := AskSecret(ctx, "Pass: "); !errors.Is(err, context.Canceled) {
		t.Errorf("AskSecret cancelled = %v, want context.Canceled", err)
	}
	if !restored {
		t.Error("cancelled AskSecret did not restore echo")
	}

	// 5. Passphrases longer than the 512-byte stack buffer flush across multiple chunks.
	longPass := strings.Repeat("aB3$", 300) + "  " // 1202 bytes, > 2x 512
	r3, w3, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w3.WriteString(longPass + "\r\n"); err != nil {
		t.Fatal(err)
	}
	w3.Close()

	restored = false
	OpenTerminal = func() (*os.File, error) { return r3, nil }

	gotLong, err := AskSecret(t.Context(), "Pass: ")
	if err != nil {
		t.Fatalf("AskSecret(>512 bytes): %v", err)
	}
	if string(gotLong) != longPass {
		t.Errorf("AskSecret(>512 bytes) len = %d, want %d (matches=%v)", len(gotLong), len(longPass), string(gotLong) == longPass)
	}
	if !restored {
		t.Error("AskSecret(>512 bytes) did not restore echo")
	}
}
