package account

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Kill ends every process running as uid, and returns once none is left. Every process
// of the account is one anchord started, or one that anchord started: killing its group
// does not reach a child that left it, and such a child could otherwise hold the socket's
// lock, or the socket path itself, against the next anchord.
func Kill(uid int) error {
	for round := 0; round < 50; round++ {
		pids, err := processesOf(uid)
		if err != nil {
			return err
		}

		if len(pids) == 0 {
			return nil
		}

		for _, pid := range pids {
			_ = unix.Kill(pid, unix.SIGKILL)
		}

		time.Sleep(20 * time.Millisecond)
	}

	return fmt.Errorf("processes of uid %d are still running", uid)
}

// processesOf are the live processes whose real or effective uid is uid, as /proc says.
func processesOf(uid int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}

	want := strconv.Itoa(uid)

	var pids []int

	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}

		ruid, euid, dead, err := uidsOf(pid)
		if errors.Is(err, os.ErrNotExist) {
			continue // gone already
		}

		if err == nil && !dead && (ruid == want || euid == want) {
			pids = append(pids, pid)
		}
	}

	return pids, nil
}

// uidsOf reads real/effective UIDs and whether the process is already a zombie/dead
// (Z/X, waiting only for its parent to reap it) in a single pass over /proc/<pid>/status.
func uidsOf(pid int) (ruid, euid string, dead bool, err error) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return "", "", false, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if rest, ok := strings.CutPrefix(line, "State:"); ok {
			if rest = strings.TrimSpace(rest); len(rest) > 0 && (rest[0] == 'Z' || rest[0] == 'X') {
				dead = true
			}

			continue
		}

		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if fields := strings.Fields(rest); len(fields) >= 2 {
				return fields[0], fields[1], dead, nil
			}
		}
	}

	return "", "", false, errors.New("no Uid line")
}
