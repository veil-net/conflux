package cli

import (
	"context"
	"sync"

	"github.com/veil-net/conflux/internal/account"
	"github.com/veil-net/conflux/internal/control"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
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

// controlHandler answers the control channel for the supervisor serving it.
type controlHandler struct {
	sup *daemon.Supervisor
	d   paths.Dirs
}

func (h controlHandler) Status(context.Context, bool) control.Answer {
	installed, _ := services().Installed()

	return control.Answer{OK: true, Status: &control.Status{Installed: installed}}
}

func (h controlHandler) Start(ctx context.Context, report bool) control.Answer {
	h.sup.Start()

	return h.Status(ctx, report)
}

func (h controlHandler) Down(context.Context) control.Answer {
	return control.Answer{Reason: control.ReasonFailed, Detail: "down is not served yet"}
}
