package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/flock"
)

func TestDevicePath(t *testing.T) {
	for spec, want := range map[string]string{
		"/dev/ttyUSB0":        "/dev/ttyUSB0",
		"/dev/ttyUSB0:115200": "/dev/ttyUSB0",
		"/dev/ttyS1:57600":    "/dev/ttyS1",

		// fd:N adopts a descriptor and opens nothing, so there is no path to watch.
		"fd:3": "",

		// Not a spec at all. A watcher that cannot tell what it is looking at
		// watches nothing rather than guessing at a filename.
		"": "",
	} {
		if got := devicePath(spec); got != want {
			t.Errorf("devicePath(%q) = %q, want %q", spec, got, want)
		}
	}
}

// TestGraceIsLongerThanAnchorsOwnDialling is the arithmetic the link watcher rests
// on. anchor starts an uplink dial at most every five seconds plus up to one of jitter,
// each with a 45s timeout, and the slowest line conflux accepts needs ~25s for a realm
// handshake. A grace shorter than that would restart anchors that were about to come
// up on their own.
func TestGraceIsLongerThanAnchorsOwnDialling(t *testing.T) {
	const (
		anchorRedial      = 6 * time.Second
		anchorDialTimeout = 45 * time.Second
		slowestHandshake  = 25 * time.Second
	)

	if linkGrace <= anchorRedial+anchorDialTimeout+slowestHandshake {
		t.Errorf("linkGrace is %s, which does not outlast a %s wait, a %s dial and a %s handshake",
			linkGrace, anchorRedial, anchorDialTimeout, slowestHandshake)
	}

	if linkCheckInterval >= linkGrace {
		t.Errorf("linkCheckInterval %s is not shorter than linkGrace %s, so the grace could never be observed",
			linkCheckInterval, linkGrace)
	}
}

// TestLinkIsDeadWhenTheDeviceGoes: an unplugged adapter is unambiguous, and is not
// made to wait out the grace period that exists for the ambiguous case.
func TestLinkIsDeadWhenTheDeviceGoes(t *testing.T) {
	s := &Supervisor{}

	var zeroSince time.Time

	missing := filepath.Join(t.TempDir(), "ttyUSB0")

	dead, reason, _ := s.linkIsDead(t.Context(), missing, &zeroSince)
	if !dead {
		t.Fatal("a device that is not there should be a dead link")
	}

	if reason == "" {
		t.Error("a dead link should say why")
	}
}

// TestBusyInterfaceIsPermanent: an --interface naming one another interface already
// holds is refused on every start. Retrying it to the unit's 90-second timeout leaves the
// reason in the journal and nothing but "job failed" in front of the operator.
func TestBusyInterfaceIsPermanent(t *testing.T) {
	err := &anchorctl.Error{
		Args:   []string{"start", "-tun=true", "-tun-name", "veil0"},
		Stderr: `anchorctl: starting: anchor: opening veil0: tundev: creating "veil0": device or resource busy`,
	}

	if !Permanent(err) {
		t.Error("a TUN name another interface holds should not be retried to the unit timeout")
	}
}

// TestWhatIsPermanent: the refusals no retry changes stop the supervisor in three
// attempts, and the ones a moment fixes do not.
func TestWhatIsPermanent(t *testing.T) {
	anchorctlSaid := func(stderr string) error { return &anchorctl.Error{Stderr: stderr} }

	for name, err := range map[string]error{
		"a configuration conflux refuses": &permanentError{path: "conflux.json", err: errors.New("no taints")},
		"a manifest conflux cannot read":  &permanentError{path: "manifest.b64", err: errors.New("format version 2")},
		"another tree's credential":       anchorctlSaid("anchorctl: anchor: realm root is not the pinned genesis: have x, want y"),
		"no TUN for this daemon": anchorctlSaid("anchorctl: anchor: this host will not give this process a TUN device: " +
			"tundev: creating \"anchor6btpa3gn6\": operation not permitted\n" +
			"  a TUN needs CAP_NET_ADMIN on Linux, root on macOS and the BSDs, Administrator and wintun.dll on " +
			"Windows; give the daemon that, or start it in userspace mode, without -tun (-tun=false where a " +
			"manifest turns it on)"),
		// anchor's ErrTUNNeedsIPv4: a TUN on a host whose kernel has no IPv6, given no IPv4. Its
		// interface can hold only an IPv4, and conflux.json names none until somebody gives one.
		"a host without IPv6 given no IPv4": anchorctlSaid(noIPv6Refusal),
		"a host that will not forward": anchorctlSaid("anchorctl: starting: anchor: this host could not be set up to " +
			"forward for the realm: nft: command not found"),
		"taints the credential does not grant": anchorctlSaid("anchorctl: config: anchor: the realm credential does not " +
			"grant this anchor's taints: Taints names [\"dev\"]: realm: the credential does not grant these taints"),
		"protect capability the credential does not grant":  anchorctlSaid("anchorctl: anchor: this anchor's realm credential does not grant protect"),
		"datanode capability the credential does not grant": anchorctlSaid("anchorctl: anchor: this anchor's realm credential does not grant datanode"),
		"conflux's own taints refusal":                      &permanentError{path: "manifest.b64", err: &enrol.TaintsError{Alpha: true}},
		// anchor's buildOffers, for a subnets.json a Subnets order wrote that it cannot read: the
		// anchor will not start until the file goes, which no retry does.
		"a Subnets order's list anchor cannot read": anchorctlSaid("anchorctl: starting: anchor: the subnet list a " +
			"Subnets order wrote, /var/lib/.conflux/anchor/subnets.json: json: unknown field \"x\"; remove the file to " +
			"serve Config.ServeSubnets"),
		// What a live anchorctl said to `observe -start` against an anchord with no CAP_NET_RAW.
		"a host that will not let the daemon capture": anchorctlSaid("anchorctl: capture: not permitted: open a packet " +
			"socket: operation not permitted (it needs CAP_NET_RAW)\n  packet capture requires CAP_NET_RAW (Linux), " +
			"/dev/bpf* read access (macOS), or Administrators / Performance Log Users (Windows); grant access and re-run " +
			"\"anchorctl observe -start\""),
		"read-only file system":                 anchorctlSaid("anchorctl: data: open /home/alice/s3.ini: read-only file system"),
		"s3_credentials_file permission denied": anchorctlSaid("anchorctl: data: s3_credentials_file /root/s3.ini: permission denied"),
		"atomicfile permission denied":          anchorctlSaid("anchorctl: atomicfile: write /var/lib/x/s3.ini: permission denied"),
		"datanode permission denied":            anchorctlSaid("anchorctl: datanode: mkdir /var/lib/x/shards: permission denied"),
		"s3_credentials_file access is denied":  anchorctlSaid(`anchorctl: data: s3_credentials_file C:\secret\s3.ini: Access is denied.`),
		"atomicfile access is denied":           anchorctlSaid(`anchorctl: atomicfile: write C:\data\s3.ini: Access is denied.`),
		"datanode access is denied":             anchorctlSaid(`anchorctl: datanode: mkdir C:\data\shards: Access is denied.`),
		"a usage error": func() error {
			// The stand-in answers exit 2, anchorctl's usage error, to a status it was
			// not told how to give.
			t.Setenv(fakeAnchorctlStatusEnv, "")
			_, err := fakeCtl(t).Status(t.Context())

			return err
		}(),
	} {
		if !Permanent(err) {
			t.Errorf("%s was not treated as permanent: %v", name, err)
		}
	}

	for name, err := range map[string]error{
		"a subnet not attached yet":         anchorctlSaid("anchorctl: hostnet: not attached to that network: eth1 has no private network"),
		"the daemon went away":              anchorctlSaid("anchorctl: connection refused\n  is anchord running on that socket, and can it reach the peer?"),
		"a network failure":                 errors.New("renew: dial tcp: i/o timeout"),
		"a serial line another process has": anchorctlSaid("anchorctl: starting: uplink: opening /dev/ttyUSB0: device or resource busy"),
		"a call that failed once": func() error {
			t.Setenv(fakeAnchorctlFailEnv, "status")
			_, err := fakeCtl(t).Status(t.Context())

			return err
		}(),
	} {
		if Permanent(err) {
			t.Errorf("%s was treated as permanent; a retry can fix it", name)
		}
	}
}

// TestALostAnchorIsSeen: a daemon still answering with no anchor in it is rebuilt, and a
// daemon that does not answer is left to the restart loop. On a link the gauge is the
// poll, and status is asked only when the gauge cannot be read.
func TestALostAnchorIsSeen(t *testing.T) {
	for name, tc := range map[string]struct {
		status, failing string
		uplink          bool
		want            string
	}{
		"an anchor running":               {status: "running"},
		"no anchor":                       {status: "none", want: "anchord holds no anchor any more"},
		"a daemon that does not answer":   {},
		"a link carrying something":       {uplink: true, status: "none"},
		"a link with no anchor behind it": {uplink: true, status: "none", failing: "metrics", want: "anchord holds no anchor any more"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(fakeAnchorctlStatusEnv, tc.status)
			t.Setenv(fakeAnchorctlFailEnv, tc.failing)

			// A device that is there: a file stands in for one on every platform.
			var uplink string
			if tc.uplink {
				uplink = filepath.Join(t.TempDir(), "ttyUSB0")
				if err := os.WriteFile(uplink, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			s := &Supervisor{ctl: fakeCtl(t)}

			var zeroSince time.Time

			wantConfirmed := tc.want == "" && (tc.status == "running" || (tc.uplink && tc.failing == ""))
			if got, link, confirmed, _ := s.lost(t.Context(), uplink, devicePath(uplink), &zeroSince); got != tc.want || link || confirmed != wantConfirmed {
				t.Errorf("lost() = %q, link=%v, confirmed=%v; want %q, false, %v", got, link, confirmed, tc.want, wantConfirmed)
			}
		})
	}
}

// TestTheWatcherGivesUpOnARefusedConfiguration: an anchor lost under a configuration
// that will not build another is rebuilt rebuildRefusals times and then left, rather than
// retried every thirty seconds for ever; the watch says so, which ends the cycle's loops.
func TestTheWatcherGivesUpOnARefusedConfiguration(t *testing.T) {
	t.Setenv(fakeAnchorctlStatusEnv, "none")

	s, log := supervised(t, "1")

	// A configuration conflux refuses, written under the running service.
	if err := os.WriteFile(s.Dirs.ConfigFile(), []byte(`{"version":1,"mode":"neither"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	gaveUp := make(chan bool, 1)
	go func() {
		g, _ := s.watch(t.Context(), &config.Config{Mode: config.ModeProxy}, time.Millisecond, nil, nil, "")
		gaveUp <- g
	}()

	select {
	case got := <-gaveUp:
		if !got {
			t.Fatal("the watch ended without giving up")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the watcher went on rebuilding an anchor its configuration refuses")
	}

	b, _ := os.ReadFile(log)
	if stops := strings.Count(string(b), "stop\n"); stops != rebuildRefusals {
		t.Errorf("rebuilt %d times before giving up, want %d", stops, rebuildRefusals)
	}
}

// TestTheTailHoldsTheLastWords: the output of a daemon that dies straight after
// writing is still in the tail by the time its exit is reported. Draining the pipes
// beside Wait, rather than through it, lost exactly this line.
func TestTheTailHoldsTheLastWords(t *testing.T) {
	s, _ := supervised(t, "1")

	_, c, err := s.spawn(t.Context())
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}

	if <-c.exited; c.err == nil {
		t.Fatal("the stand-in anchord exited 0")
	}

	if tail := s.tail.String(); !strings.Contains(tail, fakeAnchordLastWords) || !strings.Contains(tail, "anchord starting") {
		t.Errorf("the tail lost anchord's output:\n%s", tail)
	}
}

// TestLineWriter: what is written is handed on a line at a time, its end taken off -- a newline,
// or a CRLF, its CR and its newline written apart among them -- a line written in pieces handed on
// as one, what is left of the last flushed, and a line that never ends handed on rather than held.
func TestLineWriter(t *testing.T) {
	var got []string

	w := &LineWriter{Emit: func(l string) { got = append(got, l) }}

	for _, chunk := range []string{"one\ntw", "o\r", "\nthr", "ee"} {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}

	w.Flush()

	if want := []string{"one", "two", "three"}; !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}

	got = nil
	_, _ = w.Write([]byte("trailing\r"))
	w.Flush()

	if want := []string{"trailing"}; !slices.Equal(got, want) {
		t.Errorf("flushed CR line = %q, want %q", got, want)
	}

	got = nil

	_, _ = w.Write([]byte(strings.Repeat("x", maxLine+1)))

	if len(got) != 1 || len(got[0]) != maxLine+1 {
		t.Errorf("a line with no end was held rather than read out: %d lines", len(got))
	}
}

// TestAReopenedLinkIsCounted: an uplink found dead and rebuilt is counted, in the state the
// bring-up writes, for status to show; a rebuild that is not one is not.
func TestAReopenedLinkIsCounted(t *testing.T) {
	d := benchSite(t)
	ctl := fakeCtl(t)

	for _, reopened := range []bool{false, true, true} {
		if _, err := bringUp(t.Context(), d, ctl, nopReporter{}, d.RootAnchorDir(), reopened, nil, nil); err != nil {
			t.Fatal(err)
		}
	}

	st, err := config.LoadState(d)
	if err != nil {
		t.Fatal(err)
	}

	if st.LinkReopens != 2 || st.LastLinkReopen.IsZero() {
		t.Errorf("after two reopens the state says %d, last %v", st.LinkReopens, st.LastLinkReopen)
	}
}

// TestAReopenedLinkIsCountedAfterDeviceReturns: when an uplink device disappears, the
// watcher's first rebuild fails with the device gone and leaves anchord holding no anchor.
// Once the device returns, the next tick sees "anchord holds no anchor any more" (link=false),
// yet the rebuild is still completing that link reopen and must increment LinkReopens exactly
// once, clearing pendingLinkReopen so a follow-up non-link rebuild leaves LinkReopens at 1.
func TestAReopenedLinkIsCountedAfterDeviceReturns(t *testing.T) {
	origMin, origMax := rebuildBackoffMin, rebuildBackoffMax
	rebuildBackoffMin, rebuildBackoffMax = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { rebuildBackoffMin, rebuildBackoffMax = origMin, origMax })

	dev := filepath.Join(t.TempDir(), "ttyUPLINK")
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlFailEnv, "metrics")
	t.Setenv(fakeAnchorctlStartSaysEnv, "uplink: opening "+dev+": no such file or directory")

	s, log := supervised(t, "1")
	s.priv.Dir = s.Dirs.RootAnchorDir()
	fetchingDriver(t, log, nil)
	credentialed(t, s.Dirs)
	cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, Uplink: dev + ":115200"}
	if err := config.Save(s.Dirs, cfg); err != nil {
		t.Fatal(err)
	}

	stop := inBackground(t, "watch-reopen-returned", func(ctx context.Context) {
		_, _ = s.watch(ctx, cfg, 5*time.Millisecond, nil, nil, "")
	})
	defer stop()

	countCmd := func(name string) int {
		n := 0
		for _, c := range ran(t, log) {
			if c == name {
				n++
			}
		}
		return n
	}

	eventually(t, "initial failed uplink rebuild attempted", func() bool {
		return countCmd("start") >= 1
	})

	// Restore the device while start still fails, and wait until the watcher takes the
	// metrics-failed/status-none path (link=false) with the device present.
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "metrics probed after device returned", func() bool {
		return countCmd("metrics") >= 1
	})

	t.Setenv(fakeAnchorctlStartSaysEnv, "")

	var startsAfterFirst int
	eventually(t, "rebuilt anchor state saved", func() bool {
		st, err := config.LoadState(s.Dirs)
		if err == nil && st.AnchorID != "" {
			startsAfterFirst = countCmd("start")
			return true
		}
		return false
	})

	// Let at least one full follow-up non-link rebuild (metrics fails, status=none) run and save
	// state, confirming pendingLinkReopen was cleared on kept.
	eventually(t, "follow-up non-link rebuild completed", func() bool {
		return countCmd("start") >= startsAfterFirst+2
	})
	stop()

	st, err := config.LoadState(s.Dirs)
	if err != nil {
		t.Fatal(err)
	}
	if st.LinkReopens != 1 || st.LastLinkReopen.IsZero() {
		t.Fatalf("after device returned and follow-up non-link rebuild, linkReopens = %d, lastLinkReopen = %v; want 1 and non-zero", st.LinkReopens, st.LastLinkReopen)
	}
}

// TestPendingLinkReopenClearedOnSelfRecovery: if a missing uplink device sets
// pendingLinkReopen and the anchor recovers on its own (metrics reports conns > 0), a later
// non-link rebuild must not count that earlier link drop as a LinkReopen.
func TestPendingLinkReopenClearedOnSelfRecovery(t *testing.T) {
	origMin, origMax := rebuildBackoffMin, rebuildBackoffMax
	rebuildBackoffMin, rebuildBackoffMax = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { rebuildBackoffMin, rebuildBackoffMax = origMin, origMax })

	dev := filepath.Join(t.TempDir(), "ttyUPLINK")
	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchorctlFailEnv, "")
	t.Setenv(fakeAnchorctlStartSaysEnv, "uplink: opening "+dev+": no such file or directory")

	s, log := supervised(t, "1")
	s.priv.Dir = s.Dirs.RootAnchorDir()
	fetchingDriver(t, log, nil)
	credentialed(t, s.Dirs)
	cfg := &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}, Uplink: dev + ":115200"}
	if err := config.Save(s.Dirs, cfg); err != nil {
		t.Fatal(err)
	}

	stop := inBackground(t, "watch-pending-clear", func(ctx context.Context) {
		_, _ = s.watch(ctx, cfg, 5*time.Millisecond, nil, nil, "")
	})
	defer stop()

	countCmd := func(name string) int {
		n := 0
		for _, c := range ran(t, log) {
			if c == name {
				n++
			}
		}
		return n
	}

	// Tick 1: device missing (link=true), start fails -> pendingLinkReopen=true.
	eventually(t, "initial failed uplink rebuild attempted", func() bool {
		return countCmd("start") >= 1
	})

	// Tick 2: device restored, fakeMetrics reports anchor_connections 1 -> self-recovery.
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "healthy metrics observed after device returned", func() bool {
		return countCmd("metrics") >= 1
	})

	// Tick 3: metrics fails and status reports no anchor running (link=false), start succeeds.
	startsBefore := countCmd("start")
	t.Setenv(fakeAnchorctlFailEnv, "metrics")
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlStartSaysEnv, "")

	eventually(t, "follow-up non-link rebuild completed", func() bool {
		st, err := config.LoadState(s.Dirs)
		return err == nil && st.AnchorID != "" && countCmd("start") > startsBefore
	})
	stop()

	st, err := config.LoadState(s.Dirs)
	if err != nil {
		t.Fatal(err)
	}
	if st.LinkReopens != 0 {
		t.Fatalf("after self-recovery and later non-link rebuild, linkReopens = %d (last=%v); want 0", st.LinkReopens, st.LastLinkReopen)
	}
}

// TestTheWatcherStartsAFailedObserverAgain: an observer whose capture ended is started
// again; one stopped by hand, or never started, is left as it is.
func TestTheWatcherStartsAFailedObserverAgain(t *testing.T) {
	t.Setenv(fakeAnchorctlStatusEnv, "none")

	cfg := &config.Config{Mode: config.ModeObserve, Observer: &config.Observer{}}

	for row, want := range map[string]bool{"failed": true, "stopped": false, "running": false} {
		t.Run(row, func(t *testing.T) {
			t.Setenv(fakeAnchorctlObserverEnv, row)

			s, log := supervised(t, "1")
			credentialed(t, s.Dirs)

			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()

			s.watch(ctx, cfg, time.Millisecond, nil, nil, "")

			if got := slices.Contains(ran(t, log), "observe"); got != want {
				t.Errorf("an observer that is %s: started again %v, want %v", row, got, want)
			}
		})
	}
}

// TestTheWatcherGivesUpOnAnObserverTheHostRefuses: observing alone, an observer the host
// will not let capture is started again rebuildRefusals times and then given up on, which
// ends the cycle's loops, rather than every thirty seconds for ever.
func TestTheWatcherGivesUpOnAnObserverTheHostRefuses(t *testing.T) {
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlObserverEnv, "failed")
	t.Setenv(fakeAnchorctlCaptureEnv, "1")

	s, log := supervised(t, "1")
	credentialed(t, s.Dirs)
	s.signalReady("observer")

	gaveUp := make(chan bool, 1)
	go func() {
		g, _ := s.watch(t.Context(), &config.Config{Mode: config.ModeObserve, Observer: &config.Observer{}}, time.Millisecond, nil, nil, "")
		gaveUp <- g
	}()

	select {
	case got := <-gaveUp:
		if !got {
			t.Fatal("the watch ended without giving up")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the watcher went on starting an observer the host refuses")
	}

	if IsReady(s.Dirs) {
		t.Error("observe-only ready marker was not cleared when observer failed and was given up on")
	}

	if _, why, ok := Refused(s.Dirs); !ok || !strings.Contains(why, "the observer cannot start:") {
		t.Errorf("Refused() = (why=%q, ok=%v), want ok=true containing %q", why, ok, "the observer cannot start:")
	}

	if n := strings.Count(strings.Join(ran(t, log), "\n"), "observe"); n != rebuildRefusals {
		t.Errorf("started %d times before giving up, want %d", n, rebuildRefusals)
	}
}

// TestARebuildsRenewalReachesTheObserver: a rebuild renews a due credential before it starts
// the anchor again, and the observer running beside it, which holds its credential apart from
// the anchor's, is given the renewal as well, rather than going on under the chain before
// until the renewed one is due, by when that one has lapsed.
func TestARebuildsRenewalReachesTheObserver(t *testing.T) {
	is := newIssuer(t)
	d := machine(t, is, time.Now().Add(-25*24*time.Hour), time.Now().Add(5*24*time.Hour))

	cfg := configOf(t, d)
	cfg.Observer = &config.Observer{}

	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	cred := filepath.Join(t.TempDir(), "cred")
	t.Setenv(fakeAnchorctlCredEnv, cred)

	s := &Supervisor{Dirs: d, ctl: fakeCtl(t), tail: newRing(tailLines), observing: true}
	s.priv.Dir = d.RootAnchorDir()

	if _, err := s.rebuild(t.Context(), cfg, false, false); err != nil {
		t.Fatalf("rebuild: %v", err)
	}

	if n := is.calls.Load(); n != 1 {
		t.Errorf("the rebuild asked the issuer %d times, want the one renewal", n)
	}

	if got, err := os.ReadFile(cred); err != nil || !bytes.Equal(got, is.chain) {
		t.Errorf("the observer was handed %q (%v), want the renewed chain %q", got, err, is.chain)
	}
}

// TestTheObserverOutlivesAnAnchorGivenUpOn: beside the observer, an anchor whose rebuilds are
// refused for good is given up on and the observer is not: the watch goes on, starting it
// again when its capture ends, and does not end the cycle's loops, so its renewals go on too.
func TestTheObserverOutlivesAnAnchorGivenUpOn(t *testing.T) {
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlObserverEnv, "failed")

	s, log := supervised(t, "1")
	credentialed(t, s.Dirs)

	// A configuration conflux refuses, written under the running service.
	if err := os.WriteFile(s.Dirs.ConfigFile(), []byte(`{"version":1,"mode":"neither"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}, Observer: &config.Observer{}}

	gaveUp := make(chan bool, 1)
	stop := inBackground(t, "the watch", func(ctx context.Context) {
		g, _ := s.watch(ctx, cfg, time.Millisecond, nil, nil, "")
		gaveUp <- g
	})

	// The last refusal, and then the observer started again after it.
	afterGivingUp := func() bool {
		cmds := ran(t, log)

		for i, stops := 0, 0; i < len(cmds); i++ {
			if cmds[i] == "stop" {
				if stops++; stops == rebuildRefusals {
					return slices.Contains(cmds[i:], "observe")
				}
			}
		}

		return false
	}

	for deadline := time.Now().Add(15 * time.Second); !afterGivingUp(); {
		select {
		case got := <-gaveUp:
			t.Fatalf("the watch ended (gave up: %v) with the observer still to keep, after %d rebuilds", got,
				strings.Count(strings.Join(ran(t, log), "\n"), "stop"))
		case <-time.After(10 * time.Millisecond):
		}

		if time.Now().After(deadline) {
			t.Fatalf("the observer was not watched past the anchor given up on; anchorctl ran %v", ran(t, log))
		}
	}

	stop()

	if got := <-gaveUp; got {
		t.Error("the watch reported giving up with the observer kept")
	}

	if stops := strings.Count(strings.Join(ran(t, log), "\n"), "stop"); stops != rebuildRefusals {
		t.Errorf("rebuilt %d times, want %d and then none", stops, rebuildRefusals)
	}
}

// TestTheWatcherCountsTheStartsRefusal: an anchor whose start beside the observer was refused
// for good is one refusal into the watcher's count already, so it is given up on once
// rebuildRefusals-1 rebuilds are refused as well, and the observer is not: the watch goes on.
func TestTheWatcherCountsTheStartsRefusal(t *testing.T) {
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlObserverEnv, "running")
	t.Setenv(fakeAnchorctlRefuseEnv, "start")

	s, log := supervised(t, "1")
	credentialed(t, s.Dirs)
	s.priv.Dir = s.Dirs.RootAnchorDir()

	cfg := &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}, Observer: &config.Observer{},
		Proxies: []string{"8080=127.0.0.1:1"}}
	if err := config.Save(s.Dirs, cfg); err != nil {
		t.Fatal(err)
	}

	_, start := bringUp(t.Context(), s.Dirs, s.ctl, s.report(), s.priv.Dir, false, nil, nil)
	if !Permanent(start) {
		t.Fatalf("the stand-in's start = %v, want a refusal for good", start)
	}

	said := &givingUp{gaveUp: make(chan struct{})}
	s.Reporter = said

	watched := make(chan bool, 1)
	stop := inBackground(t, "the watch", func(ctx context.Context) {
		g, _ := s.watch(ctx, cfg, time.Millisecond, start, nil, "")
		watched <- g
	})

	select {
	case <-said.gaveUp:
	case got := <-watched:
		t.Fatalf("the watch ended (gave up: %v) without giving the anchor up first", got)
	case <-time.After(15 * time.Second):
		t.Fatal("the watcher did not give the anchor up")
	}

	if stops := strings.Count(strings.Join(ran(t, log), "\n"), "stop"); stops != rebuildRefusals-1 {
		t.Errorf("gave the anchor up after %d rebuilds, want %d beside the start's refusal", stops, rebuildRefusals-1)
	}

	// Recorded for a `conflux up` waiting on the anchor, which the observer's start told the
	// service manager was up (TestARefusalForGoodIsRecorded).
	eventually(t, "the refusal recorded", func() bool { return strings.Contains(refusalOf(s.Dirs), "-refused") })

	select {
	case got := <-watched:
		t.Fatalf("the watch ended (gave up: %v) with the observer still to keep", got)
	case <-time.After(50 * time.Millisecond):
	}

	stop()

	if got := <-watched; got {
		t.Error("the watch reported giving up with the observer kept")
	}
}

// TestRestartObserverSerializesOnConfluxLock: restartObserver holds conflux.lock while reading
// manifest.b64 and starting the observer so it cannot race with a renewal or credential install.
func TestRestartObserverSerializesOnConfluxLock(t *testing.T) {
	s, log := supervised(t, "1")
	credentialed(t, s.Dirs)

	unlock, err := flock.Acquire(s.Dirs.LockFile())
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{Mode: config.ModeObserve, Observer: &config.Observer{}}
	done := make(chan bool, 1)

	go func() {
		done <- s.restartObserver(t.Context(), cfg, anchorctl.Observer{Note: "not observing: failed"}, newKeeper())
	}()

	select {
	case <-done:
		unlock()
		t.Fatal("restartObserver ran while conflux.lock was held")
	case <-time.After(100 * time.Millisecond):
	}

	if cmds := ran(t, log); len(cmds) != 0 {
		unlock()
		t.Fatalf("restartObserver ran anchorctl (%v) while conflux.lock was held", cmds)
	}

	unlock()

	select {
	case gaveUp := <-done:
		if gaveUp {
			t.Fatal("restartObserver gave up unexpectedly")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("restartObserver did not finish after conflux.lock was released")
	}

	if !slices.Contains(ran(t, log), "observe") {
		t.Fatalf("restartObserver did not start observer after lock release; ran %v", ran(t, log))
	}
}

// TestRestartObserverTreatsMissingManifestAsPermanent: a deleted manifest.b64 is a permanent
// failure so restartObserver counts it toward rebuildRefusals and gives up rather than looping.
func TestRestartObserverTreatsMissingManifestAsPermanent(t *testing.T) {
	s, _ := supervised(t, "1")
	cfg := &config.Config{Mode: config.ModeObserve, Observer: &config.Observer{}}
	k := newKeeper()

	var gaveUp bool
	for range rebuildRefusals {
		gaveUp = s.restartObserver(t.Context(), cfg, anchorctl.Observer{Note: "not observing: failed"}, k)
	}

	if !gaveUp {
		t.Fatalf("restartObserver did not give up after %d missing-manifest tries (refusals=%d)", rebuildRefusals, k.refusals)
	}
}

// givingUp is a reporter that closes gaveUp once the watcher says it gives the anchor up.
type givingUp struct {
	nopReporter

	once   sync.Once
	gaveUp chan struct{}
}

func (g *givingUp) Warn(format string, _ ...any) {
	if strings.HasPrefix(format, "this configuration will not build an anchor") {
		g.once.Do(func() { close(g.gaveUp) })
	}
}

// noIPv6Refusal is what anchorctl says to a start in TUN mode on a host without IPv6, given no
// IPv4: anchor's ErrTUNNeedsIPv4 (REASON_TUN_NEEDS_IPV4) and anchorctl's hint for it.
const noIPv6Refusal = "anchorctl: starting: anchor: this host has no IPv6, so its interface can hold only an IPv4, " +
	"and the anchor was given none: give it one, StaticIPv4 (anchorctl start -ipv4 ADDRESS), or run it in userspace " +
	"mode, without EnableTUN (anchorctl start -tun=false): assigning fd80:c4b9:99ae:c540:9d81:a45c:141a:1ce5/48: " +
	"tundev: opening a control socket: address family not supported by protocol\n" +
	"  the daemon's host has no IPv6, so its interface can hold only an IPv4: give it one (\"anchorctl start -ipv4 " +
	"ADDRESS\"), or start it in userspace mode, without -tun (-tun=false where a manifest turns it on)"

func TestWatchRestartsStoppedDataNode(t *testing.T) {
	d := dirs(t)
	log := filepath.Join(t.TempDir(), "calls")
	t.Setenv(fakeAnchorctlLogEnv, log)
	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchorctlDataEnv, "stopped")

	s := &Supervisor{Dirs: d, ctl: fakeCtl(t)}
	cfg := &config.Config{Mode: config.ModeDataNode}

	stop := inBackground(t, "watch-datanode", func(ctx context.Context) {
		s.watch(ctx, cfg, time.Millisecond, nil, nil, "")
	})

	eventually(t, "data restarted", func() bool {
		return slices.Contains(ran(t, log), "data") && s.isDataRunning()
	})
	stop()
}

func TestWatchModeDataNodeDefersReadyAndRecordsRefusal(t *testing.T) {
	t.Run("signals-ready-after-recovery", func(t *testing.T) {
		d := dirs(t)
		t.Setenv(fakeAnchorctlStatusEnv, "running")
		t.Setenv(fakeAnchorctlDataEnv, "stopped")

		s := &Supervisor{Dirs: d, ctl: fakeCtl(t), Ready: make(chan struct{})}
		cfg := &config.Config{Mode: config.ModeDataNode}

		stop := inBackground(t, "watch-datanode-ready", func(ctx context.Context) {
			s.watch(ctx, cfg, time.Millisecond, nil, errors.New("transient start failure"), "anchor-data-1")
		})
		defer stop()

		eventually(t, "deferred ready marker written", func() bool {
			return IsReady(d)
		})
	})

	t.Run("records-refusal-and-ends-watch", func(t *testing.T) {
		d := dirs(t)
		s := &Supervisor{Dirs: d, ctl: fakeCtl(t), started: time.Now()}
		cfg := &config.Config{Mode: config.ModeDataNode}
		k := newKeeper()
		keeping := true
		perm := &permanentError{err: errors.New("bad data dir")}

		var (
			end   bool
			fatal error
		)
		for i := range rebuildRefusals {
			end, fatal = s.handleDataStartErr(t.Context(), cfg, perm, k, &keeping, false)
			if i < rebuildRefusals-1 && end {
				t.Fatalf("handleDataStartErr gave up early on attempt %d/%d", i+1, rebuildRefusals)
			}
		}
		if !end {
			t.Errorf("handleDataStartErr returned false after %d permanent ModeDataNode errors without observer, want true", rebuildRefusals)
		}
		if !Permanent(fatal) {
			t.Errorf("handleDataStartErr fatal = %v (Permanent=%v), want permanent dataNodeRefusedError", fatal, Permanent(fatal))
		}
		if dataRefused := (*dataNodeRefusedError)(nil); !errors.As(fatal, &dataRefused) {
			t.Errorf("handleDataStartErr fatal = %T, want *dataNodeRefusedError", fatal)
		}
		if keeping {
			t.Error("keeping remained true after permanent failure")
		}
		if got := refusalOf(d); got != "" {
			t.Errorf("handleDataStartErr without observer wrote refusal early: %q (Supervisor.ended records it once)", got)
		}
	})

	t.Run("with-observer-keeps-watching-after-permanent-failure", func(t *testing.T) {
		d := dirs(t)
		s := &Supervisor{Dirs: d, ctl: fakeCtl(t), started: time.Now()}
		cfg := &config.Config{Mode: config.ModeDataNode, Observer: &config.Observer{}}
		k := newKeeper()
		keeping := true
		perm := &permanentError{err: errors.New("bad data dir")}

		var (
			end   bool
			fatal error
		)
		for range rebuildRefusals {
			end, fatal = s.handleDataStartErr(t.Context(), cfg, perm, k, &keeping, true)
		}
		var dataRefused *dataNodeRefusedError
		if end || !errors.As(fatal, &dataRefused) {
			t.Errorf("handleDataStartErr with observer = (%v, %v), want (false, *dataNodeRefusedError)", end, fatal)
		}
		if keeping {
			t.Error("keeping remained true after permanent failure")
		}
		if !strings.Contains(refusalOf(d), "bad data dir") {
			t.Errorf("refusalOf = %q, want substring %q", refusalOf(d), "bad data dir")
		}
	})
}

func TestWatchUplinkWithDataNodeSkipsRedundantStatus(t *testing.T) {
	d := dirs(t)
	log := filepath.Join(t.TempDir(), "calls")
	t.Setenv(fakeAnchorctlLogEnv, log)
	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchorctlDataEnv, "stopped")

	s := &Supervisor{Dirs: d, ctl: fakeCtl(t)}
	cfg := &config.Config{Mode: config.ModeDataNode, Uplink: "fd:3"}

	stop := inBackground(t, "watch-uplink-datanode", func(ctx context.Context) {
		_, _ = s.watch(ctx, cfg, time.Millisecond, nil, nil, "")
	})

	eventually(t, "metrics and data checked", func() bool {
		cmds := ran(t, log)
		return slices.Contains(cmds, "metrics") && slices.Contains(cmds, "data")
	})
	stop()

	if cmds := ran(t, log); slices.Contains(cmds, "status") {
		t.Errorf("watch called status on a healthy uplink tick with DataNode; calls=%v", cmds)
	}
}

func TestHasShardsIgnoresSymlinkedShardsDir(t *testing.T) {
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "secret.shard"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dir, "shards")); err != nil {
		t.Fatal(err)
	}

	if hasShards(dir) {
		t.Error("hasShards followed symlinked shards dir, want false")
	}
}

func TestHasShardsFindsNestedAndBeyond64Entries(t *testing.T) {
	t.Run("depth-2 subdirectory shard", func(t *testing.T) {
		dir := t.TempDir()
		nested := filepath.Join(dir, "shards", "a", "b")
		if err := os.MkdirAll(nested, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nested, "deep.shard"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !hasShards(dir) {
			t.Error("hasShards missed regular shard file at depth 2 under shards/")
		}
	})

	t.Run("regular shard after more than 64 empty subdirs", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "shards", "bucket")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range 70 {
			if err := os.Mkdir(filepath.Join(sub, fmt.Sprintf("d%02d", i)), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(sub, "d69", "late.shard"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !hasShards(dir) {
			t.Error("hasShards missed regular shard file past the first 64 directory entries")
		}
	})
}

func TestWatchModeDataNodeThenObserverBothGiveUp(t *testing.T) {
	origMin, origMax := rebuildBackoffMin, rebuildBackoffMax
	rebuildBackoffMin, rebuildBackoffMax = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { rebuildBackoffMin, rebuildBackoffMax = origMin, origMax })

	d := dirs(t)
	t.Setenv(fakeAnchorctlStatusEnv, "running")
	t.Setenv(fakeAnchorctlObserverEnv, "failed")
	t.Setenv(fakeAnchorctlDataEnv, "stopped")

	s := &Supervisor{Dirs: d, ctl: fakeCtl(t), started: time.Now()}
	cfg := &config.Config{
		Mode:     config.ModeDataNode,
		Observer: &config.Observer{},
		Data:     &config.DataNode{Enabled: true, Dir: filepath.Join(t.TempDir(), "missing")},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	// Both dataNode (missing Dir) and observer (missing manifest.b64) permanently fail
	// on every tick; dataNode runs first and hits rebuildRefusals before observer does.
	gaveUp, err := s.watch(ctx, cfg, time.Millisecond, nil, nil, "")
	if !gaveUp {
		t.Fatal("watch returned gaveUp=false when both dataNode and observer permanently failed")
	}
	var dataRefused *dataNodeRefusedError
	if !errors.As(err, &dataRefused) {
		t.Fatalf("watch err = %v (%T), want *dataNodeRefusedError when dataNode gave up before observer", err, err)
	}
	if !strings.Contains(err.Error(), "this configuration will not start the data node") {
		t.Errorf("watch err = %q, want data node refusal message", err)
	}
}

func TestWatchModeDataNodeDefersReadyAfterAnchorRecovery(t *testing.T) {
	origMin, origMax := rebuildBackoffMin, rebuildBackoffMax
	rebuildBackoffMin, rebuildBackoffMax = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { rebuildBackoffMin, rebuildBackoffMax = origMin, origMax })

	d := benchSite(t)
	cfg := &config.Config{
		Mode:     config.ModeDataNode,
		Taints:   []string{"bench"},
		Observer: &config.Observer{},
		Data:     &config.DataNode{Enabled: true},
	}
	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	log := filepath.Join(t.TempDir(), "calls")
	t.Setenv(fakeAnchorctlLogEnv, log)
	t.Setenv(fakeAnchorctlStatusEnv, "none")
	t.Setenv(fakeAnchorctlObserverEnv, "running")
	t.Setenv(fakeAnchorctlDataEnv, "fail")

	s := &Supervisor{
		Dirs:    d,
		ctl:     fakeCtl(t),
		Ready:   make(chan struct{}),
		started: time.Now(),
		priv:    Privilege{Dir: d.RootAnchorDir()},
	}

	stop := inBackground(t, "watch-datanode-defer-ready", func(ctx context.Context) {
		_, _ = s.watch(ctx, cfg, time.Millisecond, errors.New("initial anchor start failed"), nil, "")
	})

	eventually(t, "anchor rebuilt and data attempted", func() bool {
		cmds := ran(t, log)
		return slices.Contains(cmds, "start") && slices.Contains(cmds, "data")
	})
	stop()

	select {
	case <-s.Ready:
		t.Fatal("s.Ready was closed after anchor rebuilt while DataNode start failed; want deferred")
	default:
	}

	if IsReady(d) {
		t.Fatal("IsReady(d) = true after anchor rebuilt while DataNode start failed; want false")
	}
}
