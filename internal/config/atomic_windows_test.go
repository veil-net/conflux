//go:build windows

package config

import (
	"testing"

	"github.com/veil-net/conflux/internal/paths"
)

func assertOnlyAdmins(t *testing.T, path string) {
	t.Helper()

	if !paths.OnlyAdmins(path) {
		t.Errorf("%s is not restricted to SYSTEM and Administrators alone", path)
	}
}
