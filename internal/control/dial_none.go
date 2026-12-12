//go:build !linux && !darwin && !windows

package control

import "context"

// dial is ErrNotServed: the BSDs serve no channel.
func dial(context.Context, string) (Conn, error) { return nil, ErrNotServed }
