//go:build !windows

package config

import "testing"

func assertOnlyAdmins(*testing.T, string) {}
