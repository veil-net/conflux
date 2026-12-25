//go:build linux

package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/veil-net/conflux/internal/paths"
)

func checkSystemdS3CredsPath(path string) error {
	for _, dir := range []string{"/tmp", "/var/tmp"} {
		if pathWithin(dir, path) {
			return fmt.Errorf("data.s3CredentialsFile %q must not be under %s: the systemd unit sets PrivateTmp=yes, "+
				"so the service writes to a private mount (choose a path such as /var/lib/conflux-s3/s3.ini, or use --ephemeral for temporary runs)", path, dir)
		}
	}

	for _, dir := range []string{"/home", "/root", "/run/user"} {
		if pathWithin(dir, path) {
			return fmt.Errorf("data.s3CredentialsFile %q must not be under %s: the systemd unit sets ProtectHome=read-only, "+
				"so the service cannot write there (choose a path outside home directories, such as /var/lib/conflux-s3/s3.ini)", path, dir)
		}
	}

	return nil
}

// pathWithin checks symlink-resolved containment via paths.Contains, falling back to
// lexical containment on the cleaned path when an unreadable parent (such as 0700 /root
// for a non-root caller) prevents paths.Contains from resolving the leaf, or when a
// path lexically enters a PrivateTmp=/ProtectHome= mount point.
func pathWithin(dir, path string) bool {
	if paths.Contains(dir, path) {
		return true
	}

	clean := filepath.Clean(path)

	return clean == dir || strings.HasPrefix(clean, dir+"/")
}
