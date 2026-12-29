//go:build windows

package config

import (
	"os"
	"runtime"

	"github.com/veil-net/conflux/internal/paths"
	"golang.org/x/sys/windows"
)

func restrictTempFile(f *os.File) error {
	err := paths.RestrictHandle(windows.Handle(f.Fd()), false)
	runtime.KeepAlive(f)

	return err
}
