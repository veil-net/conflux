//go:build !linux

package daemon

// prepareRouterRecord is a no-op off Linux, where /run/anchor-router is not used.
func prepareRouterRecord(Privilege, Reporter) {}

// RemoveRouterRecordDir is a no-op off Linux.
func RemoveRouterRecordDir() error { return nil }
