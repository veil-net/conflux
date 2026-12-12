//go:build linux || darwin

package control

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"syscall"
)

// dial connects to the socket at path: ErrNotServing where there is none, or nothing listens on
// it, and ErrDenied where its mode keeps the caller out. Only a socket root serves is talked to:
// the supervisor runs as root, and a socket somebody else serves is not its.
func dial(ctx context.Context, path string) (Conn, error) {
	var d net.Dialer

	c, err := d.DialContext(ctx, "unix", path)

	switch {
	case err == nil:
		uc := unixConn{c.(*net.UnixConn)}

		if uid, err := peerUID(uc); err != nil || uid != ServingUID {
			_ = c.Close()

			return nil, fmt.Errorf("%s is not served by root (uid %d, %v), so it is not conflux's", path, uid, err)
		}

		return uc, nil
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return nil, ErrNotServing
	case errors.Is(err, fs.ErrPermission):
		return nil, ErrDenied
	}

	return nil, err
}
