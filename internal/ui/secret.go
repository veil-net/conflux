package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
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
		// The newline typed is not echoed where the terminal has no ECHONL: say it.
		if !echoesNewline {
			fmt.Fprintln(Errw)
		}

		if a.err != nil && (!errors.Is(a.err, io.EOF) || len(a.line) == 0) {
			clear(a.line)

			return nil, a.err
		}

		return a.line, nil
	case <-ctx.Done():
		fmt.Fprintln(Errw)

		return nil, ctx.Err()
	}
}

// readSecretLine reads one line directly into a cleared stack buffer without bufio's
// unzeroed internal buffer.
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
