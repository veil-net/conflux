package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/veil-net/conflux/internal/account"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
	"github.com/veil-net/conflux/internal/wintun"
)

// channel is how the machine's supervisor serves the control channel, or nil where the platform
// serves none (the BSDs): the control group put back if it has gone -- the channel's socket and
// pipe are its alone -- then the channel served for it until the supervisor ends.
func channel(d paths.Dirs) func(*daemon.Supervisor) (func(), error) {
	path := control.Path()
	if path == "" {
		return nil
	}

	return func(sup *daemon.Supervisor) (func(), error) {
		if err := installControlGroup(); err != nil {
			return nil, err
		}

		group := account.ControlGroup()

		ln, err := control.Listen(path, group)
		if err != nil {
			return nil, err
		}

		ui.Printf("serving the control channel at %s, for %s\n", path, group)

		ctx, cancel := context.WithCancel(context.Background())

		var wg sync.WaitGroup

		wg.Go(func() { control.Serve(ctx, ln, group, controlHandler{sup: sup, d: d}) })

		return func() { cancel(); wg.Wait() }, nil
	}
}

// reportTimeout bounds the run of root's conflux status for a member's report: it asks the
// daemon twice, each a fork, and on a machine that answers it takes a second.
const reportTimeout = 30 * time.Second

// statusReport is what root's conflux status prints, on stdout and stderr in the order it said
// it, and its exit: this conflux run again as root with status, so that a member's status
// prints what root's does. A variable, so a test stands in for the run.
var statusReport = func(ctx context.Context) (string, int) {
	exe, err := os.Executable()
	if err != nil {
		return err.Error() + "\n", ExitError
	}

	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()

	var out bytes.Buffer

	cmd := exec.CommandContext(ctx, exe, "status")
	cmd.Stdout, cmd.Stderr = &out, &out

	var exit *exec.ExitError

	switch err := cmd.Run(); {
	case err == nil:
		return out.String(), ExitOK
	case errors.As(err, &exit) && ctx.Err() == nil:
		return out.String(), exit.ExitCode()
	default:
		return out.String() + "conflux status: " + err.Error() + "\n", ExitError
	}
}

// controlHandler answers the control channel for the supervisor serving it.
type controlHandler struct {
	sup *daemon.Supervisor
	d   paths.Dirs
}

func (h controlHandler) Status(ctx context.Context, report bool) control.Answer {
	a := control.Answer{OK: true, Status: machineStatus(h.d)}

	if report {
		a.Report, a.ReportExit = statusReport(ctx)
	}

	return a
}

// machineStatus is what the channel's status says of d's machine: the service, the readiness
// marker, and the configuration, credential and state root's status reads, each field left out
// where there is nothing for it to say.
func machineStatus(d paths.Dirs) *control.Status {
	installed, _ := services().Installed()

	st := &control.Status{Installed: installed, Running: daemon.IsReady(d)}

	cfg, err := config.Load(d)
	if err != nil {
		return st
	}

	st.Mode, st.Exit, st.Taint = string(cfg.Mode), cfg.UseExit, strings.Join(cfg.Taints, ",")
	st.InstalledBy = control.InstalledByAdmin

	if runtime.GOOS == "windows" {
		st.Wintun = map[bool]string{true: control.WintunReady, false: control.WintunMissing}[wintun.Ready(d)]
	}

	state, _ := config.LoadState(d)
	if state != nil {
		st.AnchorID = state.AnchorID
	}

	held, _ := heldCredential(d)
	if held == nil {
		return st
	}

	st.CredentialExpiry = held.NotAfter()

	switch {
	case !held.Renews():
		st.Renewal = control.RenewalFixedTerm
	case state != nil && state.LastRenewalError != "":
		st.Renewal, st.RenewalFailingSince = control.RenewalFailing, state.LastRenewalTry
	default:
		st.Renewal = control.RenewalOK
	}

	return st
}

func (h controlHandler) Start(ctx context.Context, report bool) control.Answer {
	h.sup.Start()

	return h.Status(ctx, report)
}

func (h controlHandler) Down(context.Context) control.Answer {
	return control.Answer{Reason: control.ReasonFailed, Detail: "down is not served yet"}
}
