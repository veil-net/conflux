package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// fakeManager records what it was asked and reports what the marker looked like at the
// moment Restart was called.
type fakeManager struct {
	noService

	d paths.Dirs

	restarts     int
	markedAtCall bool

	refusedAtCall bool  // whether a refusal was recorded when Restart was called
	fail          bool  // Restart fails, as systemctl's does when the unit ends before it is ready
	record        error // what the supervisor records as it gives up before then, or nil
}

func (m *fakeManager) Stop() error              { return nil }
func (m *fakeManager) Installed() (bool, error) { return true, nil }

func (m *fakeManager) Restart() error {
	m.restarts++
	m.markedAtCall = daemon.IsReady(m.d)
	_, _, m.refusedAtCall = daemon.Refused(m.d)

	if m.record != nil {
		if err := daemon.MarkRefused(m.d, time.Now(), m.record); err != nil {
			return err
		}
	}

	if m.fail {
		return errors.New("systemctl restart conflux: Job for conflux.service failed because the control " +
			"process exited with error code.")
	}

	return nil
}

func testDirs(t *testing.T) paths.Dirs {
	t.Helper()

	root := t.TempDir()
	d := paths.Dirs{Root: root}

	if err := d.EnsureAll(); err != nil {
		t.Fatalf("EnsureAll: %v", err)
	}

	return d
}

// The marker has to be gone before the restart and not after it.
//
// Reversed, waitFor could read the marker the outgoing supervisor left and return a
// status for an anchor that is seconds from being torn down -- `conflux up` reporting
// success for something on its way out. That is the one failure the ordering exists to
// prevent, and it is invisible in a diff, so it is pinned here.
func TestRestartWithClearsTheMarkerFirst(t *testing.T) {
	d := testDirs(t)

	if err := daemon.MarkReady(d, "anchorfromthepreviousrun"); err != nil {
		t.Fatalf("MarkReady: %v", err)
	}

	mgr := &fakeManager{d: d}

	if _, err := restartWith(d, mgr); err != nil {
		t.Fatalf("restartWith: %v", err)
	}

	if mgr.restarts != 1 {
		t.Errorf("Restart called %d times, want 1", mgr.restarts)
	}

	if mgr.markedAtCall {
		t.Error("the marker was still there when Restart was called, so waitFor could " +
			"return a status for the anchor this restart is replacing")
	}

	if daemon.IsReady(d) {
		t.Error("the marker survived restartWith")
	}
}

// Every shutdown path calls the clear, including those on a machine that has never had a
// marker, so restartWith must not fail on its absence.
func TestRestartWithWorksWithNoMarker(t *testing.T) {
	d := testDirs(t)
	mgr := &fakeManager{d: d}

	if _, err := restartWith(d, mgr); err != nil {
		t.Fatalf("restartWith with no marker: %v", err)
	}

	if mgr.restarts != 1 {
		t.Errorf("Restart called %d times, want 1", mgr.restarts)
	}
}

// TestBringWritesTheConfigurationUnderTheLock: the supervisor rewrites conflux.json in its
// own form as it starts, under the machine's lock, so a command's write takes the same lock
// and is never written back over by a start that read the file before it.
func TestBringWritesTheConfigurationUnderTheLock(t *testing.T) {
	d := testDirs(t)

	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		t.Fatal(err)
	}

	saved := make(chan error, 1)

	go func() { saved <- saveConfig(d, &config.Config{Mode: config.ModeProxy, Taints: []string{"t"}}) }()

	select {
	case err := <-saved:
		unlock()
		t.Fatalf("the configuration was written while another held the lock (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}

	unlock()

	if err := <-saved; err != nil {
		t.Fatal(err)
	}

	if _, err := config.Load(d); err != nil {
		t.Errorf("no configuration was written once the lock was free: %v", err)
	}
}

// A refusal the last supervisor recorded goes before the restart, as the marker does: left,
// waitFor would fail the new start with the old one's refusal, before the new supervisor had
// tried, and a machine given what it lacked would be told it still lacks it.
func TestRestartWithClearsARecordedRefusalFirst(t *testing.T) {
	d := testDirs(t)

	if err := daemon.MarkRefused(d, time.Now(), errors.New("anchord will not start with this configuration: the last one's")); err != nil {
		t.Fatal(err)
	}

	mgr := &fakeManager{d: d}

	if _, err := restartWith(d, mgr); err != nil {
		t.Fatalf("restartWith: %v", err)
	}

	if mgr.refusedAtCall {
		t.Error("the last supervisor's refusal was still recorded when Restart was called")
	}
}

// A start the service manager says failed, where the supervisor recorded why it gave up, fails
// with the supervisor's reason, anchor's words: systemd's Type=notify makes `systemctl restart`
// fail when the supervisor ends before the anchor is up, and what it says -- the job failed, see
// systemctl status -- is not why. A start that failed with no refusal recorded says what the
// service manager said, as before.
func TestARefusedStartSaysWhy(t *testing.T) {
	why := errors.New("anchord will not start with this configuration: anchorctl start: anchor: refused for good")

	for name, tc := range map[string]struct {
		record error
		want   string
	}{
		"refused for good":      {record: why, want: why.Error()},
		"refused, and not said": {want: "Job for conflux.service failed"},
	} {
		t.Run(name, func(t *testing.T) {
			d := testDirs(t)

			_, err := restartWith(d, &fakeManager{d: d, fail: true, record: tc.record})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("restartWith = %v, want it to say %q", err, tc.want)
			}
		})
	}
}

// waitFor stops waiting the moment the supervisor records that it gave the anchor up, and
// fails with its words, rather than waiting out its ninety seconds for an anchor nothing will
// start -- launchd, rc and the Windows SCM give no sign the service ended.
func TestWaitForEndsOnARecordedRefusal(t *testing.T) {
	d := testDirs(t)
	why := "anchord will not start with this configuration: anchorctl start -tun=true: anchorctl: starting: " +
		"anchor: this host has no IPv6, so its interface can hold only an IPv4, and the anchor was given none"

	since := time.Now()

	if err := daemon.MarkRefused(d, since, errors.New(why)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	_, err := waitFor(ctx, d, &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}}, since)
	if err == nil || !strings.HasPrefix(err.Error(), why) || !strings.Contains(err.Error(), againUp) {
		t.Errorf("waitFor = %v, want it to fail at once with %q and %q", err, why, againUp)
	}

	if entries, err := os.ReadDir(d.Libexec()); err == nil && len(entries) > 0 {
		t.Errorf("waitFor extracted %d entries into %s despite no socket", len(entries), d.Libexec())
	}
}

// TestWaitForEndsOnADownThatCameAfter: a down that comes while a start waits keeps the machine
// down, so no anchor is coming: waitFor says so at once rather than waiting out its ninety seconds.
func TestWaitForEndsOnADownThatCameAfter(t *testing.T) {
	d := testDirs(t)

	if err := daemon.MarkDown(d); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	_, err := waitFor(ctx, d, &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}}, time.Now())
	if !errors.Is(err, errKeptDown) {
		t.Errorf("waitFor = %v, want %v", err, errKeptDown)
	}

	if entries, err := os.ReadDir(d.Libexec()); err == nil && len(entries) > 0 {
		t.Errorf("waitFor extracted %d entries into %s despite no socket", len(entries), d.Libexec())
	}
}

// A start anchor refused because its host has no IPv6 and the machine no IPv4 says what to run:
// conflux's own command, with an IPv4, which is all the host lacks -- `conflux up --ipv4` where up,
// start or install waited, and for an ephemeral run, which prints the refusal itself, the run
// again with one. Every other refusal says only its own words.
func TestARefusalForWantOfAnIPv4SaysToGiveOne(t *testing.T) {
	noIPv6 := "anchord will not start with this configuration: anchorctl start -tun=true: anchorctl: starting: " +
		"anchor: this host has no IPv6, so its interface can hold only an IPv4, and the anchor was given none: ...\n" +
		"  the daemon's host has no IPv6, so its interface can hold only an IPv4: ..."
	other := "anchord will not start with this configuration: anchorctl start: anchor: this host will not give " +
		"this process a TUN device: ..."

	for name, tc := range map[string]struct {
		why, again, want string
	}{
		"up, no IPv6, no IPv4":           {why: noIPv6, again: againUp, want: "give this machine an IPv4:  conflux up --ipv4 ADDRESS"},
		"datanode tun, no IPv6, no IPv4": {why: noIPv6, again: againFor(&config.Config{Mode: config.ModeDataNode, Data: &config.DataNode{TUN: true}}), want: "give this machine an IPv4:  conflux datanode --tun --ipv4 ADDRESS"},
		"ephemeral, no IPv6, no IPv4":    {why: noIPv6, again: againEphemeral, want: "give the run an IPv4:  run it again with --ipv4 ADDRESS"},
		"another refusal":                {why: other, again: againUp},
	} {
		t.Run(name, func(t *testing.T) {
			got := refusal(tc.why, tc.again).Error()

			if !strings.HasPrefix(got, tc.why) {
				t.Errorf("the refusal says %q, which does not begin with the supervisor's words", got)
			}

			if tc.want == "" && got != tc.why {
				t.Errorf("the refusal says %q, adding to %q", got, tc.why)
			}

			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("the refusal says %q, which does not name %q", got, tc.want)
			}
		})
	}
}

// A refusal recorded by a supervisor that started before this restart is not this start's: on
// launchd, rc and the Windows SCM the restart returns before the new supervisor empties run/,
// and the old one, giving up in that moment, writes after restartWith cleared the record. Read,
// it would fail a start that `conflux up --ipv4` had just put right with the old reason. Only a
// supervisor started since counts.
func TestARefusalFromBeforeTheRestartIsNotThisStarts(t *testing.T) {
	d := testDirs(t)

	since, err := restartWith(d, &fakeManager{d: d})
	if err != nil {
		t.Fatal(err)
	}

	old := errors.New("anchord will not start with this configuration: the old one's")
	if err := daemon.MarkRefused(d, since.Add(-time.Second), old); err != nil {
		t.Fatal(err)
	}

	// waitFor looks for a refusal on its first pass, so a short wait asks the same.
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	if _, err := waitFor(ctx, d, &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}}, since); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waitFor = %v, want it still waiting for this start's supervisor", err)
	}

	if entries, err := os.ReadDir(d.Libexec()); err == nil && len(entries) > 0 {
		t.Errorf("waitFor extracted %d entries into %s despite no socket", len(entries), d.Libexec())
	}
}
