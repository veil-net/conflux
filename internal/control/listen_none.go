//go:build !linux && !darwin && !windows

package control

// Listen is refused where no channel is served.
func Listen(string, string) (Listener, error) { return nil, ErrNotServed }
