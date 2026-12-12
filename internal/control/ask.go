package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// MaxAnswer is the most of an answer Ask reads: the status fields, and a report of a few
// kilobytes.
const MaxAnswer = 1 << 20

// askTimeout bounds a request whose context sets no deadline: a start waits for the anchor for
// up to ninety seconds.
const askTimeout = 2 * time.Minute

// ErrNotServing is Ask where nothing serves the channel: conflux is not installed, or its service
// is not running. ErrDenied is Ask refused by the system before the supervisor saw it: the
// caller is not root (or SYSTEM, or an Administrator) and not in the control group, which the
// socket's mode and the pipe's DACL keep to their own.
var (
	ErrNotServing = errors.New("nothing serves the control channel")
	ErrDenied     = errors.New("the control channel is the control group's")
)

// Ask sends req to the channel at path and returns its answer. On Windows the pipe is only
// talked to where the process serving it runs conflux from the root, which only SYSTEM and the
// Administrators can write or run: a member may make an instance of the pipe of its own, which
// is never answered.
func Ask(ctx context.Context, path string, req Request) (Answer, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, askTimeout)
		defer cancel()
	}

	c, err := dial(ctx, path)
	if err != nil {
		return Answer{}, err
	}
	defer c.Close()

	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)

	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()

	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Answer{}, err
	}

	var a Answer
	if err := json.NewDecoder(io.LimitReader(c, MaxAnswer)).Decode(&a); err != nil {
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}

		return Answer{}, err
	}

	return a, nil
}
