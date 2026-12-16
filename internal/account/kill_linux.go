package account

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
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
	dir, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer dir.Close()

	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}

	want := strconv.AppendInt(nil, int64(uid), 10)

	var (
		pids []int
		buf  [1024]byte
	)

	for _, name := range names {
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}

		pid, err := strconv.Atoi(name)
		if err != nil {
			continue
		}

		ruid, euid, dead, err := uidsOf(name, buf[:])
		if errors.Is(err, os.ErrNotExist) {
			continue // gone already
		}

		if err == nil && !dead && (bytes.Equal(ruid, want) || bytes.Equal(euid, want)) {
			pids = append(pids, pid)
		}
	}

	return pids, nil
}

var (
	statePrefix = []byte("State:")
	uidPrefix   = []byte("Uid:")
)

// uidsOf reads real/effective UIDs and whether the process is already a zombie/dead
// (Z/X, waiting only for its parent to reap it) in a single pass over /proc/<name>/status.
// The returned slices may alias buf and are valid until the next call.
func uidsOf(name string, buf []byte) (ruid, euid []byte, dead bool, err error) {
	path := "/proc/" + name + "/status"

	f, err := os.Open(path)
	if err != nil {
		return nil, nil, false, err
	}

	n, readErr := f.Read(buf)
	_ = f.Close()

	if n > 0 {
		if ruid, euid, dead, ok := parseStatus(buf[:n], readErr == nil); ok {
			return ruid, euid, dead, nil
		}
	}

	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, nil, false, readErr
	}

	if n == len(buf) || readErr == nil {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, false, err
		}

		if ruid, euid, dead, ok := parseStatus(data, false); ok {
			return ruid, euid, dead, nil
		}
	}

	return nil, nil, false, errors.New("no Uid line")
}

func parseStatus(data []byte, truncated bool) (ruid, euid []byte, dead, ok bool) {
	for len(data) > 0 {
		var line []byte

		if nl := bytes.IndexByte(data, '\n'); nl >= 0 {
			line = data[:nl]
			data = data[nl+1:]
		} else {
			if truncated {
				break
			}

			line = data
			data = nil
		}

		if rest, has := bytes.CutPrefix(line, statePrefix); has {
			if state, _ := nextField(rest); len(state) > 0 && (state[0] == 'Z' || state[0] == 'X') {
				dead = true
			}

			continue
		}

		if rest, has := bytes.CutPrefix(line, uidPrefix); has {
			r, tail := nextField(rest)
			e, _ := nextField(tail)

			if len(r) > 0 && len(e) > 0 {
				return r, e, dead, true
			}
		}
	}

	return nil, nil, false, false
}

func nextField(b []byte) (field, rest []byte) {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r') {
		i++
	}

	b = b[i:]
	if len(b) == 0 {
		return nil, nil
	}

	j := 0
	for j < len(b) && b[j] != ' ' && b[j] != '\t' && b[j] != '\r' {
		j++
	}

	return b[:j], b[j:]
}
