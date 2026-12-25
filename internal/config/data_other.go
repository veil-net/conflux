//go:build !linux

package config

func checkSystemdS3CredsPath(string) error { return nil }
