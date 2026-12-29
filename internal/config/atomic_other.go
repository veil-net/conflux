//go:build !windows

package config

import "os"

func restrictTempFile(*os.File) error { return nil }
