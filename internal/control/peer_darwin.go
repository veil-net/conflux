package control

import (
	"errors"
	"os/user"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"
)

// allowed reports whether the client of c is root, or in group, as the kernel recorded it when
// it connected: LOCAL_PEERCRED, whose groups are the process's effective group and the first of
// its supplementary groups, sixteen in all.
func allowed(c Conn, group string) (bool, error) {
	uc, ok := c.(unixConn)
	if !ok {
		return false, errors.New("not a socket")
	}

	raw, err := uc.SyscallConn()
	if err != nil {
		return false, err
	}

	var (
		cred    *unix.Xucred
		credErr error
	)

	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return false, err
	}

	if credErr != nil {
		return false, credErr
	}

	if cred.Uid == 0 {
		return true, nil
	}

	g, err := user.LookupGroup(group)
	if err != nil {
		return false, err
	}

	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return false, err
	}

	n := min(max(int(cred.Ngroups), 0), len(cred.Groups))

	return slices.Contains(cred.Groups[:n], uint32(gid)), nil
}
