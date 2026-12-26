//go:build windows

package ui

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func keyRecord(keyDown uint32, ch uint16) inputRecord {
	var r inputRecord
	r.eventType = inputEventKey
	binary.LittleEndian.PutUint32(r.event[keyEventOffsetKey:keyEventOffsetKey+4], keyDown)
	binary.LittleEndian.PutUint16(r.event[keyEventOffsetChr:keyEventOffsetChr+2], ch)
	return r
}

func TestInputRecordLayout(t *testing.T) {
	if got := unsafe.Sizeof(inputRecord{}); got != 20 {
		t.Fatalf("sizeof(inputRecord) = %d, want 20", got)
	}
}

func TestReadConsoleSecretReadsClearsAndRestoresMode(t *testing.T) {
	initialMode := uint32(windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT)
	currentMode := initialMode
	var modes []uint32

	// Queue a non-char focus event, a key-up event, and then a key-down char event.
	events := []inputRecord{
		{eventType: 0x0010}, // FOCUS_EVENT
		keyRecord(0, 'x'),   // key up
		keyRecord(1, 'a'),   // key down
	}
	payload := utf16.Encode([]rune("  ab\b🚀\b c\r\n"))
	var (
		capturedU16 []uint16
		readCalls   int
		discarded   int
	)

	ops := consoleOps{
		getMode: func(_ windows.Handle, m *uint32) error {
			*m = currentMode
			return nil
		},
		setMode: func(_ windows.Handle, m uint32) error {
			currentMode = m
			modes = append(modes, m)
			return nil
		},
		wait: func(windows.Handle, uint32) (uint32, error) {
			return windows.WAIT_OBJECT_0, nil
		},
		peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
			if len(events) == 0 {
				return 0, nil
			}
			buf[0] = events[0]
			return 1, nil
		},
		readInput: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
			buf[0] = events[0]
			events = events[1:]
			discarded++
			return 1, nil
		},
		readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
			readCalls++
			if currentMode&windows.ENABLE_LINE_INPUT != 0 {
				t.Error("ENABLE_LINE_INPUT still set during readConsole")
			}
			n := copy(buf, payload)
			capturedU16 = buf[:n]
			return uint32(n), nil
		},
	}

	got, err := readConsoleSecret(t.Context(), 0, ops)
	if err != nil {
		t.Fatalf("readConsoleSecret: %v", err)
	}
	if string(got) != "  a c" {
		t.Errorf("readConsoleSecret = %q, want %q", string(got), "  a c")
	}
	if discarded != 2 {
		t.Errorf("discarded non-char events = %d, want 2", discarded)
	}
	if readCalls != 1 {
		t.Errorf("readConsole calls = %d, want 1", readCalls)
	}
	if !slices.Equal(modes, []uint32{windows.ENABLE_PROCESSED_INPUT, initialMode}) {
		t.Errorf("mode transitions = %v, want [%d %d]", modes, windows.ENABLE_PROCESSED_INPUT, initialMode)
	}
	for i, v := range capturedU16 {
		if v != 0 {
			t.Fatalf("capturedU16[%d] = %#x, want cleared (0)", i, v)
		}
	}
}

func TestReadConsoleSecretCancelRestoresMode(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	initialMode := uint32(windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT)
	currentMode := initialMode
	waits := 0

	ops := consoleOps{
		getMode: func(_ windows.Handle, m *uint32) error {
			*m = currentMode
			return nil
		},
		setMode: func(_ windows.Handle, m uint32) error {
			currentMode = m
			return nil
		},
		wait: func(windows.Handle, uint32) (uint32, error) {
			waits++
			if waits == 2 {
				cancel()
			}
			return uint32(windows.WAIT_TIMEOUT), nil
		},
		peek: func(windows.Handle, []inputRecord) (uint32, error) {
			t.Fatal("peek should not be called on WAIT_TIMEOUT")
			return 0, nil
		},
		readInput: func(windows.Handle, []inputRecord) (uint32, error) {
			t.Fatal("readInput should not be called on WAIT_TIMEOUT")
			return 0, nil
		},
		readConsole: func(windows.Handle, []uint16) (uint32, error) {
			t.Fatal("readConsole should not be called on WAIT_TIMEOUT")
			return 0, nil
		},
	}

	got, err := readConsoleSecret(ctx, 0, ops)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("readConsoleSecret = %q, %v; want context.Canceled", got, err)
	}
	if currentMode != initialMode {
		t.Errorf("console mode = %#x, want restored %#x", currentMode, initialMode)
	}
}

func TestReadConsoleSecretEOFWithPartialInput(t *testing.T) {
	initialMode := uint32(windows.ENABLE_PROCESSED_INPUT)
	payload := []uint16{'o', 'k', 0x04}

	ops := consoleOps{
		getMode: func(_ windows.Handle, m *uint32) error {
			*m = initialMode
			return nil
		},
		setMode: func(windows.Handle, uint32) error { return nil },
		wait: func(windows.Handle, uint32) (uint32, error) {
			return windows.WAIT_OBJECT_0, nil
		},
		peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
			buf[0] = keyRecord(1, 'o')
			return 1, nil
		},
		readInput: func(windows.Handle, []inputRecord) (uint32, error) { return 0, nil },
		readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
			return uint32(copy(buf, payload)), nil
		},
	}

	got, err := readConsoleSecret(t.Context(), 0, ops)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v, want io.EOF", err)
	}
	if string(got) != "ok" {
		t.Errorf("got = %q, want %q", string(got), "ok")
	}
}

func TestReadConsoleSecretEdgeCases(t *testing.T) {
	t.Run("readInput error stops loop", func(t *testing.T) {
		wantErr := errors.New("input failed")
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				buf[0] = inputRecord{eventType: 0x0010} // FOCUS_EVENT
				return 1, nil
			},
			readInput: func(windows.Handle, []inputRecord) (uint32, error) {
				return 0, wantErr
			},
			readConsole: func(windows.Handle, []uint16) (uint32, error) {
				t.Fatal("readConsole should not be called on non-char event")
				return 0, nil
			},
		}

		got, err := readConsoleSecret(t.Context(), 0, ops)
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
		if len(got) != 0 {
			t.Errorf("got = %q, want empty", got)
		}
	})

	t.Run("non-char readInput returning zero stops loop with non-EOF error", func(t *testing.T) {
		readInputCalls := 0
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				buf[0] = inputRecord{eventType: 0x0010} // FOCUS_EVENT
				return 1, nil
			},
			readInput: func(windows.Handle, []inputRecord) (uint32, error) {
				readInputCalls++
				return 0, nil
			},
			readConsole: func(windows.Handle, []uint16) (uint32, error) {
				t.Fatal("readConsole should not be called on non-char event")
				return 0, nil
			},
		}

		got, err := readConsoleSecret(t.Context(), 0, ops)
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("err = %v, want non-EOF error", err)
		}
		if got != nil {
			t.Errorf("got = %#v, want nil", got)
		}
		if readInputCalls != 1 {
			t.Errorf("readInputCalls = %d, want 1", readInputCalls)
		}
	})

	t.Run("readConsole returning zero consumes stuck record", func(t *testing.T) {
		events := []inputRecord{
			keyRecord(1, 'z'), // stuck record causing ReadConsole -> (0, nil)
			keyRecord(1, 'o'),
		}
		readCalls := 0
		discarded := 0
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				if len(events) == 0 {
					return 0, nil
				}
				buf[0] = events[0]
				return 1, nil
			},
			readInput: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				buf[0] = events[0]
				events = events[1:]
				discarded++
				return 1, nil
			},
			readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
				readCalls++
				if readCalls == 1 {
					return 0, nil
				}
				return uint32(copy(buf, []uint16{'o', 'k', '\r'})), nil
			},
		}

		got, err := readConsoleSecret(t.Context(), 0, ops)
		if err != nil {
			t.Fatalf("readConsoleSecret: %v", err)
		}
		if string(got) != "ok" {
			t.Errorf("got = %q, want %q", string(got), "ok")
		}
		if discarded != 1 {
			t.Errorf("discarded stuck records = %d, want 1", discarded)
		}
	})

	t.Run("split CRLF paste drained across consecutive reads", func(t *testing.T) {
		events := []inputRecord{
			keyRecord(1, 'a'),
			keyRecord(0, '\r'),
			keyRecord(1, '\n'),
			keyRecord(1, 'b'),
		}
		chunks := [][]uint16{
			{'a', '\r'},
			{'b', '\r'},
		}
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				if len(events) == 0 {
					return 0, nil
				}
				buf[0] = events[0]
				return 1, nil
			},
			readInput: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				buf[0] = events[0]
				events = events[1:]
				return 1, nil
			},
			readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
				chunk := chunks[0]
				chunks = chunks[1:]
				// Consume the matching key-down record(s) up to '\r'.
				if len(events) > 0 && events[0].eventType == inputEventKey {
					events = events[1:]
				}
				return uint32(copy(buf, chunk)), nil
			},
		}

		first, err := readConsoleSecret(t.Context(), 0, ops)
		if err != nil {
			t.Fatalf("first readConsoleSecret: %v", err)
		}
		if string(first) != "a" {
			t.Errorf("first = %q, want %q", string(first), "a")
		}

		second, err := readConsoleSecret(t.Context(), 0, ops)
		if err != nil {
			t.Fatalf("second readConsoleSecret: %v", err)
		}
		if string(second) != "b" {
			t.Errorf("second = %q, want %q", string(second), "b")
		}
	})

	t.Run("ctx cancellation error skips UTF-16 encoding", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				buf[0] = keyRecord(1, 'p')
				return 1, nil
			},
			readInput: func(windows.Handle, []inputRecord) (uint32, error) { return 0, nil },
			readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
				calls++
				cancel()
				return uint32(copy(buf, []uint16{'p', 'w'})), ctx.Err()
			},
		}

		got, err := readConsoleSecret(ctx, 0, ops)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if got != nil {
			t.Errorf("got = %#v, want nil (UTF-16 encoding skipped on cancel)", got)
		}
		if calls != 1 {
			t.Errorf("readConsole calls = %d, want 1", calls)
		}
	})

	t.Run("readConsole returning zero after consuming record with empty queue skips readInput", func(t *testing.T) {
		events := []inputRecord{keyRecord(1, 'z')}
		readCalls := 0
		readInputCalls := 0
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				if len(events) == 0 {
					return 0, nil
				}
				buf[0] = events[0]
				return 1, nil
			},
			readInput: func(windows.Handle, []inputRecord) (uint32, error) {
				readInputCalls++
				t.Fatal("readInput should not be called when queue is empty after readConsole consumed the record")
				return 0, nil
			},
			readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
				readCalls++
				if readCalls == 1 {
					events = events[1:]
					return 0, nil
				}
				return uint32(copy(buf, []uint16{'o', 'k', '\r'})), nil
			},
		}

		var got []byte
		var err error
		ctx, cancel := context.WithCancel(t.Context())
		ops.wait = func(windows.Handle, uint32) (uint32, error) {
			if readCalls == 1 {
				cancel()
			}
			return windows.WAIT_OBJECT_0, nil
		}
		got, err = readConsoleSecret(ctx, 0, ops)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if got != nil {
			t.Errorf("got = %#v, want nil", got)
		}
		if readInputCalls != 0 {
			t.Errorf("readInputCalls = %d, want 0", readInputCalls)
		}
	})

	t.Run("readConsole returning zero after consuming record preserves next queued key", func(t *testing.T) {
		events := []inputRecord{
			keyRecord(1, 'z'),
			keyRecord(1, 'o'),
		}
		readCalls := 0
		readInputCalls := 0
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				if len(events) == 0 {
					return 0, nil
				}
				buf[0] = events[0]
				return 1, nil
			},
			readInput: func(windows.Handle, []inputRecord) (uint32, error) {
				readInputCalls++
				t.Fatal("readInput should not drop the next queued key after readConsole consumed the previous record")
				return 0, nil
			},
			readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
				readCalls++
				if readCalls == 1 {
					events = events[1:]
					return 0, nil
				}
				return uint32(copy(buf, []uint16{'o', 'k', '\r'})), nil
			},
		}

		got, err := readConsoleSecret(t.Context(), 0, ops)
		if err != nil {
			t.Fatalf("readConsoleSecret: %v", err)
		}
		if string(got) != "ok" {
			t.Errorf("got = %q, want %q", string(got), "ok")
		}
		if readInputCalls != 0 {
			t.Errorf("readInputCalls = %d, want 0", readInputCalls)
		}
	})

	t.Run("drainTrailingLF terminates on continuous non-char events and zero readInput", func(t *testing.T) {
		var rec [1]inputRecord
		readCalls := 0
		ops := consoleOps{
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				buf[0] = inputRecord{eventType: 0x0010}
				return 1, nil
			},
			readInput: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				readCalls++
				buf[0] = inputRecord{eventType: 0x0010}
				return 1, nil
			},
		}
		drainTrailingLF(t.Context(), 0, ops, &rec)
		if readCalls != 64 {
			t.Errorf("drainTrailingLF continuous non-char readInput calls = %d, want 64", readCalls)
		}

		zeroCalls := 0
		ops.readInput = func(windows.Handle, []inputRecord) (uint32, error) {
			zeroCalls++
			return 0, nil
		}
		drainTrailingLF(t.Context(), 0, ops, &rec)
		if zeroCalls != 1 {
			t.Errorf("drainTrailingLF zero-read readInput calls = %d, want 1", zeroCalls)
		}
	})

	t.Run("non-EOF Win32 error with partial input returns nil", func(t *testing.T) {
		wantErr := errors.New("win32 console error")
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				buf[0] = keyRecord(1, 'p')
				return 1, nil
			},
			readInput: func(windows.Handle, []inputRecord) (uint32, error) { return 0, nil },
			readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
				return uint32(copy(buf, []uint16{'p', 'w'})), wantErr
			},
		}

		got, err := readConsoleSecret(t.Context(), 0, ops)
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
		if got != nil {
			t.Errorf("got = %#v, want nil on non-EOF Win32 error", got)
		}
	})

	t.Run("readInput returning zero after partial input returns non-EOF error", func(t *testing.T) {
		readCalls := 0
		peekCalls := 0
		readInputCalls := 0
		stuck := keyRecord(1, 'z')
		ops := consoleOps{
			getMode: func(_ windows.Handle, m *uint32) error {
				*m = windows.ENABLE_PROCESSED_INPUT
				return nil
			},
			setMode: func(windows.Handle, uint32) error { return nil },
			wait:    func(windows.Handle, uint32) (uint32, error) { return windows.WAIT_OBJECT_0, nil },
			peek: func(_ windows.Handle, buf []inputRecord) (uint32, error) {
				peekCalls++
				if peekCalls == 1 {
					buf[0] = keyRecord(1, 'p')
					return 1, nil
				}
				buf[0] = stuck
				return 1, nil
			},
			readInput: func(windows.Handle, []inputRecord) (uint32, error) {
				readInputCalls++
				return 0, nil
			},
			readConsole: func(_ windows.Handle, buf []uint16) (uint32, error) {
				readCalls++
				if readCalls == 1 {
					return uint32(copy(buf, []uint16{'p', 'w'})), nil
				}
				return 0, nil
			},
		}

		got, err := readConsoleSecret(t.Context(), 0, ops)
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("err = %v, want non-EOF error", err)
		}
		if got != nil {
			t.Errorf("got = %#v, want nil when readInput returns zero", got)
		}
		if readInputCalls != 1 {
			t.Errorf("readInput calls = %d, want 1", readInputCalls)
		}
	})
}
