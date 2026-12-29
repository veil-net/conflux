//go:build !linux

package config

func checkSystemdS3CredsPath(string, string) error { return nil }
