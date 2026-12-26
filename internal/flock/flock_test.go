package flock

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// askers are the two ways to ask whether a lock is held, by name: Held, and HeldUntrusted, for a
// lock where anchord's account writes. TestHeldAsksWithoutCreating, on every platform, and
// TestHeldRefusesWhatIsNotALockFile, on Unix, hold both to the same answers over it.
var askers = map[string]func(string) (bool, error){"Held": Held, "HeldUntrusted": HeldUntrusted}

// TestTryAcquireReportsAHeldLock: a lock somebody holds is reported held, with nothing
// taken, and is free again once they let go.
func TestTryAcquireReportsAHeldLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")

	unlock, err := Acquire(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok, err := TryAcquire(path); err != nil || ok {
		t.Fatalf("TryAcquire on a held lock = ok %v, err %v; want held", ok, err)
	}

	unlock()

	again, ok, err := TryAcquire(path)
	if err != nil || !ok {
		t.Fatalf("TryAcquire on a released lock = ok %v, err %v; want it taken", ok, err)
	}

	again()
}

// TestHeldAsksWithoutCreating: Held and HeldUntrusted alike say held while somebody holds the
// lock, free once they let go, and that a lock that is not there is nobody's -- and asking makes
// no file.
func TestHeldAsksWithoutCreating(t *testing.T) {
	for name, held := range askers {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x.lock")

			if held, err := held(path); err != nil || held {
				t.Fatalf("%s on a missing lock = %v, %v; want free", name, held, err)
			}

			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("%s, asking, made the lock file (%v)", name, err)
			}

			unlock, err := Acquire(path)
			if err != nil {
				t.Fatal(err)
			}

			if held, err := held(path); err != nil || !held {
				t.Errorf("%s on a held lock = %v, %v; want held", name, held, err)
			}

			unlock()

			if held, err := held(path); err != nil || held {
				t.Errorf("%s on a released lock = %v, %v; want free", name, held, err)
			}
		})
	}
}

// TestTryAcquireOutlastsAQuestion: a lock held for a moment -- Held asking whether anybody
// holds it, which takes it to find out -- is not mistaken for somebody running.
func TestTryAcquireOutlastsAQuestion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")

	unlock, err := Acquire(path)
	if err != nil {
		t.Fatal(err)
	}

	time.AfterFunc(15*time.Millisecond, unlock)

	release, ok, err := TryAcquire(path)
	if err != nil || !ok {
		t.Fatalf("TryAcquire beside a lock held a moment = ok %v, err %v; want it taken", ok, err)
	}

	release()
}

// TestHeldUntrustedRefusesOversizedLock: a regular single-link lock file larger than lockMax
// bytes is refused with an error naming the bound.
func TestHeldUntrustedRefusesOversizedLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.lock")
	if err := os.WriteFile(path, make([]byte, lockMax+1), 0o600); err != nil {
		t.Fatal(err)
	}

	wantBound := fmt.Sprintf("at most %d bytes", lockMax)
	held, err := HeldUntrusted(path)
	if err == nil {
		t.Fatalf("HeldUntrusted(%s) = %v, nil; want error mentioning %q", path, held, wantBound)
	}
	if !strings.Contains(err.Error(), wantBound) {
		t.Errorf("HeldUntrusted(%s) error = %q; want substring %q", path, err.Error(), wantBound)
	}
}
