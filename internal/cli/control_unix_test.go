//go:build linux || darwin

package cli

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/control"
)

// The test serves the channel itself, as whatever account runs it: its member's conflux asks a
// socket its own uid serves, where the machine's is root's.
func init() { control.ServingUID = uint32(os.Geteuid()) }

// answering is a control channel's handler that answers each operation as root's supervisor
// would for a machine with nothing configured: the report root's status prints, and its exit.
type answering struct{}

const rootsReport = "conflux 1.0.0\n  service      running\n  config       none\n"

func (answering) Status(_ context.Context, report bool) control.Answer {
	a := control.Answer{OK: true, Status: &control.Status{Installed: true}}
	if report {
		a.Report, a.ReportExit = rootsReport, ExitNoConfig
	}

	return a
}

func (answering) Start(context.Context, bool) control.Answer {
	return control.Answer{Reason: control.ReasonFailed, Detail: "there is no configuration on this machine, so there is nothing to start"}
}

func (answering) Down(context.Context) control.Answer {
	return control.Answer{OK: true, Status: &control.Status{Installed: true}}
}

// servedAt serves the control channel with h, for this test's own group, at a socket of the test's
// own, which conflux's CLI then reaches as the machine's for the rest of the test.
func servedAt(t *testing.T, h control.Handler) string {
	t.Helper()

	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}

	// Short: macOS holds a socket's path to 104 bytes, which a test's own temporary directory
	// can pass.
	dir, err := os.MkdirTemp("", "cfx")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	path := filepath.Join(dir, "run", "control.sock")

	ln, err := control.Listen(path, g.Name)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() { control.Serve(ctx, ln, g.Name, h); close(done) }()

	t.Cleanup(func() { cancel(); <-done })

	was := controlPath
	controlPath = func() string { return path }

	t.Cleanup(func() { controlPath = was })

	return path
}

// TestAMembersStatusGoesThroughTheChannel: an account that is not root, which may not read the
// root, asks the supervisor over the control channel for status, start and down: status prints
// what root's prints, and exits as root's does; down says what root's says; a start the
// supervisor refuses is said, and fails. With no channel to reach, status reads the machine as it
// always did, and start and down say that conflux is not installed.
func TestAMembersStatusGoesThroughTheChannel(t *testing.T) {
	asRoot(t, false)
	withServices(t, noService{})

	servedAt(t, answering{})

	if out, errOut, code := capture(t, "status"); code != ExitNoConfig || out != rootsReport {
		t.Errorf("a member's status exited %d, printing\n%s%s\nwant %d, printing root's report\n%s", code, out, errOut, ExitNoConfig, rootsReport)
	}

	if out, errOut, code := capture(t, "down"); code != ExitOK || !strings.Contains(out, "Stopped, and kept stopped") {
		t.Errorf("a member's down exited %d:\n%s%s", code, out, errOut)
	}

	if _, errOut, code := capture(t, "start"); code != ExitError || !strings.Contains(errOut, "nothing to start") {
		t.Errorf("a member's start, refused, exited %d:\n%s", code, errOut)
	}

	controlPath = func() string { return filepath.Join(t.TempDir(), "control.sock") }

	for _, verb := range []string{"start", "down"} {
		if _, errOut, code := capture(t, verb); code != ExitUnavailable || !strings.Contains(errOut, "not installed") {
			t.Errorf("a member's %s with no channel exited %d:\n%s", verb, code, errOut)
		}
	}

	if out, _, code := capture(t, "status"); code == ExitNoConfig && out == rootsReport {
		t.Error("a member's status with no channel printed a report nobody answered")
	}
}
