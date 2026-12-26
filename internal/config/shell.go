package config

import (
	"runtime"
	"strings"
)

// ShellWord quotes a word for the shell a message will be pasted into, when it holds
// anything but the characters every shell reads literally.
func ShellWord(w string) string {
	if w != "" && strings.Trim(w, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_%+=:./-") == "" {
		return w
	}

	// PowerShell, where an Administrator retries, doubles a quote; a POSIX shell closes
	// the quoting around one.
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(w, "'", "''") + "'"
	}

	return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
}
