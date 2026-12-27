//go:build linux || darwin

package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/account"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/privcheck"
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
	return control.Answer{Reason: control.ReasonNotConfigured, Detail: noConfiguration}
}

// starting is answering's, but for a machine configured: its start succeeds, with the report.
type starting struct{ answering }

func (starting) Start(context.Context, bool) control.Answer {
	return control.Answer{OK: true, Status: &control.Status{Installed: true, Running: true}, Report: rootsReport, ReportExit: ExitOK}
}

// refusing serves a socket at path that answers every request as the supervisor answers an account
// not in the control group, as the kernel lets it connect: refused-not-member.
func refusing(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "cfx")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	path := filepath.Join(dir, "control.sock")

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			// As the channel does, the request read before it is refused.
			_, _ = control.Decode(c)
			_, _ = io.WriteString(c, `{"ok":false,"reason":"refused-not-member"}`+"\n")
			_ = c.Close()
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	return path
}

func (answering) Down(context.Context) control.Answer {
	return control.Answer{OK: true, Status: &control.Status{Installed: true}}
}

func (answering) InstallCredential(context.Context, control.Request) control.Answer {
	return control.Failed("not asked of this stand-in")
}

func (answering) Exit(context.Context, bool) control.Answer {
	return control.Failed("not asked of this stand-in")
}

func (answering) PushRenewal(context.Context, control.Request) control.Answer {
	return control.Failed("not asked of this stand-in")
}

func (answering) Peers(context.Context) control.Answer {
	return control.Failed("not asked of this stand-in")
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

	// With nothing configured, start refuses as root's does: the same words, the same hint, 78.
	if out, errOut, code := capture(t, "start"); code != ExitNoConfig || !strings.Contains(errOut, noConfiguration) ||
		!strings.Contains(errOut, configureHint) || out != "" {
		t.Errorf("a member's start with nothing configured exited %d:\n%s%s", code, out, errOut)
	}

	servedAt(t, starting{})

	if out, errOut, code := capture(t, "start"); code != ExitOK || !strings.HasPrefix(out, "Starting from the configuration in ") ||
		!strings.HasSuffix(out, rootsReport) {
		t.Errorf("a member's start exited %d, printing\n%s%s\nwant the configuration it started from, then the report", code, out, errOut)
	}

	// An account the supervisor finds is not in the group: root's refusal, and the group named.
	refused := refusing(t)
	controlPath = func() string { return refused }

	for _, verb := range []string{"start", "down"} {
		if _, errOut, code := capture(t, verb); code != ExitDenied || !strings.Contains(errOut, "as a member of "+account.ControlGroup()) {
			t.Errorf("a member's %s, not in the group, exited %d:\n%s", verb, code, errOut)
		}
	}

	// A status the channel refused reads the machine as it always did, and prints what that
	// read does: what status prints with no channel to ask.
	refusedOut, refusedErr, refusedCode := capture(t, "status")

	controlPath = func() string { return "" }
	plainOut, plainErr, plainCode := capture(t, "status")
	controlPath = func() string { return refused }

	if refusedOut != plainOut || refusedErr != plainErr || refusedCode != plainCode || refusedOut == rootsReport {
		t.Errorf("a status the channel refused exited %d, printing\n%s%s\nwant what status prints with no channel, exit %d:\n%s%s",
			refusedCode, refusedOut, refusedErr, plainCode, plainOut, plainErr)
	}

	// Nothing serving the channel: conflux not installed, or, installed, root needed to start it.
	dir, err := os.MkdirTemp("", "cfx")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	controlPath = func() string { return filepath.Join(dir, "gone.sock") }

	for _, verb := range []string{"start", "down"} {
		if _, errOut, code := capture(t, verb); code != ExitUnavailable || !strings.Contains(errOut, "not installed") {
			t.Errorf("a member's %s with no channel exited %d:\n%s", verb, code, errOut)
		}
	}

	withServices(t, installedService{})

	for _, verb := range []string{"start", "down"} {
		if _, errOut, code := capture(t, verb); code != ExitDenied || !strings.Contains(errOut, privcheck.Retry("conflux "+verb)) {
			t.Errorf("a member's %s, installed and not serving, exited %d:\n%s", verb, code, errOut)
		}
	}

	withServices(t, noService{})

	if out, _, code := capture(t, "status"); code == ExitNoConfig && out == rootsReport {
		t.Error("a member's status with no channel printed a report nobody answered")
	}
}

// TestAMembersStatusReportsTheUsersEphemeralRun: root's status, asked over the control channel,
// sees root's ephemeral root rather than the invoking member's, so a member's status reports its
// own ephemeral run beside root's report and exits 0 when the installed service has no config
// while the user's ephemeral run is live.
func TestAMembersStatusReportsTheUsersEphemeralRun(t *testing.T) {
	asRoot(t, false)
	withServices(t, noService{})
	servedAt(t, answering{})

	d := startingEphemeral(t)

	out, errOut, code := capture(t, "status")
	if code != ExitOK {
		t.Fatalf("member status with live ephemeral run exited %d, want %d:\n%s%s", code, ExitOK, out, errOut)
	}

	if !strings.Contains(out, rootsReport) {
		t.Errorf("member status omitted root's report:\n%s", out)
	}

	if !strings.Contains(out, "ephemeral:") || !strings.Contains(out, d.Root) {
		t.Errorf("member status omitted the user's ephemeral run (%s):\n%s", d.Root, out)
	}
}

// TestResetRemovesControlEndpoint: on Linux and macOS, reset and uninstall remove any stale
// control socket and its parent directory so no trace of conflux remains.
func TestResetRemovesControlEndpoint(t *testing.T) {
	installedMachine(t, alphaDoc, "anchorabc")

	sockDir := filepath.Join(t.TempDir(), "conflux")
	sockPath := filepath.Join(sockDir, "control.sock")

	if err := os.MkdirAll(sockDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(sockPath, nil, 0o660); err != nil {
		t.Fatal(err)
	}

	wasPath := controlPath
	controlPath = func() string { return sockPath }

	t.Cleanup(func() { controlPath = wasPath })

	if _, errOut, code := capture(t, "reset", "--yes"); code != ExitOK {
		t.Fatalf("reset --yes exited %d:\n%s", code, errOut)
	}

	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("reset left control socket %s: %v", sockPath, err)
	}

	if _, err := os.Lstat(sockDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("reset left control socket directory %s: %v", sockDir, err)
	}
}
