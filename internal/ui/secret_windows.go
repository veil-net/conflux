package ui

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// echoesNewline: a console with its echo off echoes no newline either.
const echoesNewline = false

const (
	consolePollMS     = 50
	inputEventKey     = 0x0001
	keyEventOffsetKey = 0
	keyEventOffsetChr = 10
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procPeekConsoleInputW = kernel32.NewProc("PeekConsoleInputW")
	procReadConsoleInputW = kernel32.NewProc("ReadConsoleInputW")

	errRecordNotConsumed = errors.New("console input record could not be consumed")
)

func consumeInputRecord(h windows.Handle, ops consoleOps, rec *[1]inputRecord) error {
	rn, err := ops.readInput(h, rec[:])
	clear(rec[:])
	if err != nil {
		return err
	}
	if rn == 0 {
		return errRecordNotConsumed
	}

	return nil
}

// inputRecord matches Win32 INPUT_RECORD on 32- and 64-bit Windows (20 bytes).
type inputRecord struct {
	eventType uint16
	_         uint16
	event     [16]byte
}

// keyChar returns the UTF-16 character if r is a key-down event carrying one.
func (r *inputRecord) keyChar() (uint16, bool) {
	if r.eventType != inputEventKey {
		return 0, false
	}

	keyDown := binary.LittleEndian.Uint32(r.event[keyEventOffsetKey : keyEventOffsetKey+4])
	uChar := binary.LittleEndian.Uint16(r.event[keyEventOffsetChr : keyEventOffsetChr+2])

	return uChar, keyDown != 0 && uChar != 0
}

type consoleOps struct {
	getMode     func(windows.Handle, *uint32) error
	setMode     func(windows.Handle, uint32) error
	wait        func(windows.Handle, uint32) (uint32, error)
	peek        func(windows.Handle, []inputRecord) (uint32, error)
	readInput   func(windows.Handle, []inputRecord) (uint32, error)
	readConsole func(windows.Handle, []uint16) (uint32, error)
}

var defaultConsoleOps = consoleOps{
	getMode: windows.GetConsoleMode,
	setMode: windows.SetConsoleMode,
	wait:    windows.WaitForSingleObject,
	peek: func(h windows.Handle, buf []inputRecord) (uint32, error) {
		return consoleInputCall(procPeekConsoleInputW, h, buf)
	},
	readInput: func(h windows.Handle, buf []inputRecord) (uint32, error) {
		return consoleInputCall(procReadConsoleInputW, h, buf)
	},
	readConsole: func(h windows.Handle, buf []uint16) (uint32, error) {
		var n uint32
		err := windows.ReadConsole(h, &buf[0], uint32(len(buf)), &n, nil)

		return n, err
	},
}

func consoleInputCall(proc *windows.LazyProc, h windows.Handle, buf []inputRecord) (uint32, error) {
	var n uint32
	ok, _, err := proc.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)),
	)
	if ok == 0 {
		return 0, err
	}

	return n, nil
}

// openTerminal is the console's input, whatever stdin is.
func openTerminal() (*os.File, error) { return os.OpenFile("CONIN$", os.O_RDWR, 0) }

// noEcho turns the console's echo off, keeping its line input and Ctrl-C, and returns what
// turns it back on.
func noEcho(fd uintptr) (func(uintptr), error) {
	h := windows.Handle(fd)

	var was uint32
	if err := windows.GetConsoleMode(h, &was); err != nil {
		return nil, err
	}

	quiet := was&^windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, quiet); err != nil {
		return nil, err
	}

	return func(fd uintptr) { _ = windows.SetConsoleMode(windows.Handle(fd), was) }, nil
}

// readSecret reads a line from a Windows console synchronously using WaitForSingleObject,
// PeekConsoleInputW, and ReadConsoleW into cleared buffers so ctx cancellation returns
// without blocking inside poll.FD.Close (which does not cancel console I/O) and without
// stdlib fd.readConsole's unzeroed heap buffers. Non-console readers fall back to
// readSecretFromReader.
func readSecret(ctx context.Context, tty *os.File) ([]byte, error) {
	var (
		console bool
		handle  windows.Handle
	)
	if err := withFD(tty, func(fd uintptr) {
		handle = windows.Handle(fd)
		console = isTerminal(fd)
	}); err == nil && console {
		return readConsoleSecret(ctx, handle, defaultConsoleOps)
	}

	return readSecretFromReader(ctx, tty)
}

func readConsoleSecret(ctx context.Context, h windows.Handle, ops consoleOps) ([]byte, error) {
	var mode uint32
	if err := ops.getMode(h, &mode); err != nil {
		return nil, err
	}

	// Clear ENABLE_LINE_INPUT while reading so WaitForSingleObject + PeekConsoleInputW +
	// ReadConsoleW return as each character arrives instead of blocking until Enter.
	rawMode := mode &^ windows.ENABLE_LINE_INPUT
	if rawMode != mode {
		if err := ops.setMode(h, rawMode); err != nil {
			return nil, err
		}
		defer func() { _ = ops.setMode(h, mode) }()
	}

	var (
		rec     [1]inputRecord
		u16     [512]uint16
		units   []uint16
		readErr error
	)
	defer clear(rec[:])
	defer clear(u16[:])
	defer func() { clear(units) }()

	done := false
	for !done {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		ev, err := ops.wait(h, consolePollMS)
		if err != nil {
			readErr = err

			break
		}
		if ev == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		if ev != windows.WAIT_OBJECT_0 {
			readErr = fmt.Errorf("waiting for console input: status %d", ev)

			break
		}

		n, err := ops.peek(h, rec[:])
		if err != nil {
			readErr = err

			break
		}
		if n == 0 {
			continue
		}

		if _, ok := rec[0].keyChar(); !ok {
			if readErr = consumeInputRecord(h, ops, &rec); readErr != nil {
				break
			}

			continue
		}
		peeked := rec[0]
		clear(rec[:])

		got, err := ops.readConsole(h, u16[:])
		if got == 0 && err == nil {
			// Only consume if the exact peeked record is still at the head of the queue,
			// so a record ReadConsole already consumed never causes readInput to block or drop the next key.
			pn, perr := ops.peek(h, rec[:])
			if perr != nil {
				readErr = perr
				clear(rec[:])
				peeked = inputRecord{}

				break
			}
			same := pn > 0 && rec[0] == peeked
			clear(rec[:])
			peeked = inputRecord{}
			if same {
				if readErr = consumeInputRecord(h, ops, &rec); readErr != nil {
					break
				}
			}

			continue
		}
		peeked = inputRecord{}
		for i := range int(got) {
			ch := u16[i]
			switch ch {
			case '\r', '\n':
				done = true
				if ch == '\r' && i+1 == int(got) {
					drainTrailingLF(ctx, h, ops, &rec)
				}
			case '\b', 0x7f:
				units = dropLastCodepoint(units)
			case 0x04, 0x1a:
				readErr = io.EOF
				done = true
			default:
				units = appendUnitCleared(units, ch)
			}
			if done {
				break
			}
		}
		clear(u16[:got])

		if err != nil {
			readErr = err

			break
		}
	}

	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, readErr
	}

	return trimEnding(encodeUTF16Cleared(units)), readErr
}

// drainTrailingLF discards a queued '\n' key-down record (and any intervening non-char
// records such as '\r' key-up) after a '\r' that ended the current ReadConsole call, so
// a split "\r\n" paste does not make a consecutive AskSecret call return immediately.
func drainTrailingLF(ctx context.Context, h windows.Handle, ops consoleOps, rec *[1]inputRecord) {
	for range 64 {
		if ctx.Err() != nil {
			return
		}

		n, err := ops.peek(h, rec[:])
		if err != nil || n == 0 {
			clear(rec[:])

			return
		}

		ch, ok := rec[0].keyChar()
		clear(rec[:])
		if ok {
			if ch == '\n' {
				_, _ = ops.readInput(h, rec[:])
				clear(rec[:])
			}

			return
		}

		if consumeInputRecord(h, ops, rec) != nil {
			return
		}
	}
}

func appendUnitCleared(units []uint16, ch uint16) []uint16 {
	if len(units) < cap(units) {
		return append(units, ch)
	}

	next := make([]uint16, len(units)+1, max(cap(units)*2, 64))
	copy(next, units)
	next[len(units)] = ch
	clear(units)

	return next
}

func dropLastCodepoint(units []uint16) []uint16 {
	if len(units) == 0 {
		return units
	}

	i := len(units) - 1
	if i > 0 && units[i-1] >= 0xD800 && units[i-1] <= 0xDBFF && units[i] >= 0xDC00 && units[i] <= 0xDFFF {
		clear(units[i-1:])

		return units[:i-1]
	}

	clear(units[i:])

	return units[:i]
}

func encodeUTF16Cleared(units []uint16) []byte {
	if len(units) == 0 {
		return []byte{}
	}

	runes := utf16.Decode(units)
	defer clear(runes)

	var enc [utf8.UTFMax]byte
	defer clear(enc[:])

	out := make([]byte, 0, len(units)*utf8.UTFMax)
	for _, r := range runes {
		n := utf8.EncodeRune(enc[:], r)
		out = append(out, enc[:n]...)
	}

	return out
}
