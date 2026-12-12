package control

import (
	"errors"
	"io"
	"runtime"
	"time"
)

// ErrNotServed is Listen and Ask on a platform that serves no channel: the BSDs, which have no
// app that would use one.
var ErrNotServed = errors.New("conflux serves no control channel on this platform")

// Path is where the channel is served on this platform: a socket where the platform keeps a
// running service's sockets, or on Windows a named pipe; never in .conflux, which stays root's
// alone. "" where no channel is served.
func Path() string { return PathFor(runtime.GOOS) }

// PathFor is Path on goos: the one place that says which platforms serve the channel, which
// the control group (account.ControlGroup) follows.
func PathFor(goos string) string {
	switch goos {
	case "linux":
		return "/run/conflux/control.sock"
	case "darwin":
		return "/var/run/conflux/control.sock"
	case "windows":
		return `\\.\pipe\conflux-control`
	}

	return ""
}

// Listener is the channel's end, as Listen makes it.
type Listener interface {
	// Accept waits for a client, and hands over its connection.
	Accept() (Conn, error)
	// Close stops the channel: Accept returns, and the socket goes.
	Close() error
}

// Conn is one client's connection.
type Conn interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
}
