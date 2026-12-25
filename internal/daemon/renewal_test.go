package daemon

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
)

var (
	issued  = time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC)
	expires = issued.Add(30 * 24 * time.Hour) // the alpha realm's window
)

func TestRenewAtIsTwoThirdsOfTheObservedWindow(t *testing.T) {
	at := renewAt(issued, expires)

	// Two thirds of thirty days is twenty.
	want := issued.Add(20 * 24 * time.Hour)
	if !at.Equal(want) {
		t.Errorf("renewAt = %v, want %v", at, want)
	}

	// And the point of computing it rather than hardcoding thirty days: a window of
	// another length divides the same way.
	short := issued.Add(3 * time.Hour)
	if got, want := renewAt(issued, short), issued.Add(2*time.Hour); !got.Equal(want) {
		t.Errorf("renewAt for a 3h window = %v, want %v", got, want)
	}
}

func TestDueAt(t *testing.T) {
	cases := []struct {
		when string
		now  time.Time
		want bool
	}{
		{"just issued", issued.Add(time.Minute), false},
		{"halfway", issued.Add(15 * 24 * time.Hour), false},
		{"a minute before two thirds", issued.Add(20*24*time.Hour - time.Minute), false},
		{"at two thirds", issued.Add(20 * 24 * time.Hour), true},
		{"past expiry", expires.Add(time.Hour), true},
		{"a month past expiry", expires.Add(30 * 24 * time.Hour), true},
	}

	for _, tc := range cases {
		if got := dueAt(issued, expires, tc.now); got != tc.want {
			t.Errorf("%s: dueAt = %v, want %v", tc.when, got, tc.want)
		}
	}
}

// TestDueAtWithoutIssuedAt: a document that does not say when it was signed still
// has to renew before it lapses, not after.
func TestDueAtWithoutIssuedAt(t *testing.T) {
	if dueAt(time.Time{}, expires, expires.Add(-72*time.Hour)) {
		t.Error("renewed three days out with a 48h fallback lead")
	}

	if !dueAt(time.Time{}, expires, expires.Add(-24*time.Hour)) {
		t.Error("did not renew one day out with a 48h fallback lead")
	}
}

// TestDueAtWithNoExpiry: an unreadable expiry means renew, never "forever".
func TestDueAtWithNoExpiry(t *testing.T) {
	if !dueAt(issued, time.Time{}, issued) {
		t.Error("a credential with no stated expiry should be renewed, not trusted")
	}
}

// TestSleepIsClamped is what saves a laptop that was suspended for months: the
// timer is recomputed against the wall clock at least every six hours.
func TestSleepIsClamped(t *testing.T) {
	cases := []struct {
		when string
		now  time.Time
		want time.Duration
	}{
		{"long before renewal", issued, maxSleep},
		{"well past expiry", expires.Add(365 * 24 * time.Hour), minSleep},
		{"just before renewal", renewAt(issued, expires).Add(-30 * time.Second), minSleep},
		{"an hour before renewal", renewAt(issued, expires).Add(-time.Hour), time.Hour},
	}

	for _, tc := range cases {
		got := sleepUntilRenewal(issued, expires, tc.now)
		if got != tc.want {
			t.Errorf("%s: sleep = %v, want %v", tc.when, got, tc.want)
		}

		if got < minSleep || got > maxSleep {
			t.Errorf("%s: sleep = %v, outside [%v, %v]", tc.when, got, minSleep, maxSleep)
		}
	}
}

// TestSleepIsNeverNegative guards the arithmetic against a clock that moved
// backwards, which would otherwise produce a time.After of a negative duration and
// a hot loop.
func TestSleepIsNeverNegative(t *testing.T) {
	for _, now := range []time.Time{
		expires.Add(time.Hour),
		issued.Add(-100 * 24 * time.Hour),
		time.Time{},
	} {
		if got := sleepUntilRenewal(issued, expires, now); got <= 0 {
			t.Errorf("sleep at %v = %v", now, got)
		}
	}
}

func TestUntilRenewalNonRenewingWithoutNotAfter(t *testing.T) {
	m, err := enrol.Decode(config.Envelope(base64.StdEncoding.EncodeToString([]byte(
		`{"formatVersion":1,"kind":"anchor","identity":"id","genesis":"gen","chain":"ch"}`))))
	if err != nil {
		t.Fatal(err)
	}

	if got := untilRenewal(m); got != maxSleep {
		t.Errorf("untilRenewal(fixed-term without notAfter) = %v, want %v", got, maxSleep)
	}
}

func TestRenewLoopStampsLastTryAfterCompletion(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "1")

	origMin := minSleep
	minSleep = 60 * time.Millisecond
	t.Cleanup(func() { minSleep = origMin })

	firstReturned := make(chan time.Time, 1)
	secondStarted := make(chan time.Time, 1)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
		if n == 1 {
			time.Sleep(minSleep + 40*time.Millisecond)
			http.Error(w, `{"message":"boom"}`, http.StatusInternalServerError)
			firstReturned <- time.Now()
			return
		}
		if n == 2 {
			secondStarted <- time.Now()
		}
		http.Error(w, `{"message":"boom"}`, http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	is := &issuer{srv: srv}
	// Already due so attempt 1 runs immediately on renewLoop start.
	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	wake := make(chan struct{}, 1)
	s := &Supervisor{Dirs: d, ctl: fakeCtl(t), Reporter: &warnings{}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.renewLoop(ctx, wake)
	}()

	var attempt1End time.Time
	select {
	case attempt1End = <-firstReturned:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first renewal attempt")
	}

	wake <- struct{}{}

	var attempt2Start time.Time
	select {
	case attempt2Start = <-secondStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for second renewal attempt")
	}

	cancel()
	<-done

	if gap := attempt2Start.Sub(attempt1End); gap < minSleep-5*time.Millisecond {
		t.Errorf("second renewal started %v after first returned, want >= %v", gap, minSleep)
	}
}
