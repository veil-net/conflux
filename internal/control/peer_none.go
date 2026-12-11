//go:build !linux && !darwin && !windows

package control

// allowed lets nobody in where no channel is served.
func allowed(Conn, string) (bool, error) { return false, ErrNotServed }
