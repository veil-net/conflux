package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrNoTerminal is a secret asked for where nobody can type it.
var ErrNoTerminal = errors.New("there is no terminal to type a passphrase at")

// OpenTerminal opens the terminal a secret is read from; a test replaces it.
var OpenTerminal = openTerminal

// setNoEcho turns the terminal's echo off; a test replaces it when reading from a pipe.
var setNoEcho = noEcho

// AskSecret prints a prompt to stderr and reads one line from the controlling terminal
// without echoing it.
//
// The terminal itself, not stdin: stdin may be what is being read (a key piped in to be
// encrypted), and a secret is never taken from whatever happens to be there. The prompt goes
// to stderr, so stdout holds nothing but what is written. The line's ending is dropped and
// nothing else of it is: spaces in a passphrase are the passphrase's.
//
// Echo comes back however the read ends, a cancelled ctx included -- a terminal left silent
// after a Ctrl-C is the shell's to recover, and nobody knows to.
func AskSecret(ctx context.Context, prompt string) ([]byte, error) {
	tty, err := OpenTerminal()
	if err != nil {
		return nil, ErrNoTerminal
	}

	defer tty.Close()

	var (
		restore   func(uintptr)
		noEchoErr error
	)
	if err := withFD(tty, func(fd uintptr) { restore, noEchoErr = setNoEcho(fd) }); err != nil {
		return nil, fmt.Errorf("turning the terminal's echo off: %w", err)
	}
	if noEchoErr != nil {
		return nil, fmt.Errorf("turning the terminal's echo off: %w", noEchoErr)
	}

	defer func() { _ = withFD(tty, restore) }()

	fmt.Fprint(Errw, prompt)

	line, err := readSecret(ctx, tty)
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		fmt.Fprintln(Errw)
		clear(line)

		return nil, ctxErr
	}

	// The newline typed is not echoed where the terminal has no ECHONL: say it.
	if !echoesNewline {
		fmt.Fprintln(Errw)
	}

	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		clear(line)

		return nil, err
	}

	return line, nil
}

// readSecretFromReader reads one line in a goroutine so ctx cancellation returns promptly.
// On Unix, closing tty unblocks the read; on Windows, this is used only for non-console
// readers (such as pipes in tests), while real consoles use readConsoleSecret so Cancel/Close
// never blocks in poll.FD.Close.
func readSecretFromReader(ctx context.Context, tty *os.File) ([]byte, error) {
	type answer struct {
		line []byte
		err  error
	}

	got := make(chan answer)
	done := make(chan struct{})
	defer close(done)

	go func() {
		line, err := readSecretLine(tty)
		select {
		case got <- answer{line, err}:
		case <-done:
			clear(line)
		}
	}()

	select {
	case a := <-got:
		return a.line, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// readSecretLine reads one line directly into a cleared stack buffer without bufio's
// unzeroed internal buffer. Used on Unix terminals and for non-console readers (such as
// pipes in tests) on Windows; real Windows consoles use readConsoleSecret in
// secret_windows.go to stay cancellable and avoid stdlib readConsole's unzeroed buffers.
func readSecretLine(r io.Reader) ([]byte, error) {
	var (
		b       [1]byte
		buf     [512]byte
		n       int
		out     []byte
		readErr error
	)
	defer clear(b[:])
	defer clear(buf[:])

	flush := func() {
		if n == 0 {
			return
		}

		next := make([]byte, len(out)+n)
		copy(next, out)
		copy(next[len(out):], buf[:n])
		clear(out)
		clear(buf[:n])
		out = next
		n = 0
	}

	for {
		k, err := r.Read(b[:])
		if k > 0 {
			if b[0] == '\n' {
				break
			}

			if n == len(buf) {
				flush()
			}

			buf[n] = b[0]
			n++
		}

		if err != nil {
			readErr = err

			break
		}
	}

	flush()
	if out == nil {
		out = []byte{}
	}

	return trimEnding(out), readErr
}

func trimEnding(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}

	return b
}
