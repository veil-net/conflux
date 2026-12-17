//go:build !linux && !windows

package account

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"time"
)

// Kill ends every process running as uid, and returns once none is left. See the Linux
// one for why; here the base system's pkill, which macOS, FreeBSD and OpenBSD all ship,
// does the finding.
func Kill(uid int) error {
	id := strconv.Itoa(uid)

	for round := 0; round < 50; round++ {
		// pkill exits 1 when nothing matched.
		if err := exec.Command("pkill", "-KILL", "-U", id).Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() == 1 {
				return nil
			}

			return fmt.Errorf("pkill -KILL -U %s: %w", id, err)
		}

		time.Sleep(20 * time.Millisecond)
	}

	return fmt.Errorf("processes of uid %d are still running", uid)
}
