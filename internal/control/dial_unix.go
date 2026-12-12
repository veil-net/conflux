//go:build linux || darwin

package control

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"syscall"
)

// dial connects to the socket at path: ErrNotServing where there is none, or nothing listens on
// it, and ErrDenied where its mode keeps the caller out.
func dial(ctx context.Context, path string) (Conn, error) {
	var d net.Dialer

	c, err := d.DialContext(ctx, "unix", path)

	switch {
	case err == nil:
		return c.(*net.UnixConn), nil
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return nil, ErrNotServing
	case errors.Is(err, fs.ErrPermission):
		return nil, ErrDenied
	}

	return nil, err
}
