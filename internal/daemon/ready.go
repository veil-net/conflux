package daemon

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
)

// The readiness marker, and why a file.
//
// systemd asks for readiness and gets it: Type=notify means `systemctl restart conflux`
// returns when READY=1 arrives, so by the time the CLI looks, the anchor is up. launchd,
// rc and the Windows SCM have no equivalent, so without this `conflux up` would poll
// `anchorctl status` -- a fork -- once a second for news that had already happened.
//
// A file rather than a socket or a pipe: the two processes already share a directory and
// already agree about it, both are root, and a stat is the cheapest question either can
// ask. It is advisory throughout -- every reader falls back to the status call it replaced
// -- so a marker that is missing, stale or unreadable costs a second and never a start.

// MarkReady records that what the configuration runs is up: the anchor, by its AnchorID, or
// "observer" for a machine that only observes, and the pid of the process that says so. What
// goes in says to a human what the marker was about, lets a future reader tell two apart,
// and lets IsLiveReady tell a marker from one whose writer has gone.
func MarkReady(d paths.Dirs, anchorID string) error {
	line := time.Now().UTC().Format(time.RFC3339Nano) + " " + anchorID + " " + strconv.Itoa(os.Getpid()) + "\n"

	return config.WriteFileAtomic(d.ReadyFile(), []byte(line), 0o600)
}

// ClearReady withdraws it. A marker that is already gone is success, which is what every
// caller means: shutdown runs on paths that may never have written one.
func ClearReady(d paths.Dirs) error { return config.RemoveIfThere(d.ReadyFile()) }

// IsReady reports whether an anchor is up according to the marker: one that names a
// time and an anchor. Every caller treats "no marker" and "a marker it cannot read"
// alike -- fall back to asking anchorctl -- so there is no error to return.
func IsReady(d paths.Dirs) bool {
	b, err := os.ReadFile(d.ReadyFile())

	return err == nil && len(strings.Fields(string(b))) >= 2
}

// IsLiveReady is IsReady for a marker that counts only while the process that wrote it runs:
// an ephemeral run's, which gates whether another conflux may reach into the run's root at
// all. A run that is killed leaves its marker behind, and the next run, once it holds the
// root's lock, takes a moment to clear it; until then the old marker, read beside the new
// run's lock, would say that run is up while it is still emptying the root. A marker naming
// no writer, or one that has gone, is not ready.
func IsLiveReady(d paths.Dirs) bool {
	b, err := os.ReadFile(d.ReadyFile())
	if err != nil {
		return false
	}

	f := strings.Fields(string(b))
	if len(f) < 3 {
		return false
	}

	pid, err := strconv.Atoi(f[2])

	return err == nil && pid > 0 && alive(pid)
}

// MarkRefused records why the supervisor that started at started gave up on the anchor: a
// start refused for good, in the words the supervisor ends on. Whoever restarts the service and
// waits for the anchor -- `conflux up`, `start`, `install` -- reads it and fails with those
// words, where it would otherwise wait out its timeout for an anchor nothing will start, or say
// only that the service manager's start failed. When the supervisor started is the first line,
// so a waiter can tell this start's supervisor from the one it replaced: on launchd, rc and the
// Windows SCM a restart returns before the new one empties run/, and the old one, giving up in
// that moment, writes after the waiter cleared the record. The two times are wall-clock times
// from two processes, so a clock stepped back between the restart and the new supervisor's start
// costs the waiter the record, and it waits out its timeout as it did before there was one; the
// clear before the restart keeps a record written before the clear from being read either way.
func MarkRefused(d paths.Dirs, started time.Time, why error) error {
	line := started.UTC().Format(time.RFC3339Nano) + "\n" + why.Error() + "\n"

	return config.WriteFileAtomic(d.RefusedFile(), []byte(line), 0o600)
}

// Refused is why a supervisor gave up on the anchor, when that supervisor started, and whether
// one did. A record whose first line is not a time is no record.
func Refused(d paths.Dirs) (started time.Time, why string, ok bool) {
	b, err := os.ReadFile(d.RefusedFile())
	if err != nil {
		return time.Time{}, "", false
	}

	first, rest, _ := strings.Cut(string(b), "\n")

	started, err = time.Parse(time.RFC3339Nano, first)
	why = strings.TrimSpace(rest)

	return started, why, err == nil && why != ""
}

// ClearForRestart withdraws the readiness marker and the refusal before a restart, so that what
// a waiter reads afterwards is the new supervisor's: a marker left by the outgoing one would let
// it report an anchor seconds from being torn down, and a refusal fail the start with the last
// one's reason.
func ClearForRestart(d paths.Dirs) error {
	return errors.Join(ClearReady(d), config.RemoveIfThere(d.RefusedFile()))
}

// MarkDown records that the machine is kept down: a supervisor that serves the control channel
// starts no anchor while the record is there (Supervisor.Down), however it was started.
func MarkDown(d paths.Dirs) error {
	return config.WriteFileAtomic(d.DownFile(), []byte("down\n"), 0o600)
}

// ClearDown withdraws the record, before the anchor is started again. One that is already gone
// is success.
func ClearDown(d paths.Dirs) error { return config.RemoveIfThere(d.DownFile()) }

// IsDown reports whether the machine is kept down.
func IsDown(d paths.Dirs) bool {
	_, err := os.Stat(d.DownFile())

	return err == nil
}
