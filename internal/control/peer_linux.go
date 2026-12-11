package control

import (
	"errors"
	"slices"
	"strconv"
	"unsafe"

	"os/user"

	"golang.org/x/sys/unix"
)

// allowed reports whether the client of c is root, or in group by its primary or a supplementary
// group, as the kernel recorded them when it connected: SO_PEERCRED and SO_PEERGROUPS.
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
		cred    *unix.Ucred
		groups  []uint32
		credErr error
	)

	if err := raw.Control(func(fd uintptr) {
		if cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); credErr == nil {
			groups, credErr = peerGroups(int(fd))
		}
	}); err != nil {
		return false, err
	}

	if credErr != nil {
		return false, credErr
	}

	if cred.Uid == 0 {
		return true, nil
	}

	gid, err := groupID(group)
	if err != nil {
		return false, err
	}

	return cred.Gid == gid || slices.Contains(groups, gid), nil
}

// peerGroups is SO_PEERGROUPS: the supplementary groups of the process that connected, as they
// were when it did. Asked again with room for as many as the kernel says there are.
func peerGroups(fd int) ([]uint32, error) {
	buf := make([]uint32, 64)

	for {
		n := uint32(len(buf) * 4)

		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_PEERGROUPS,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)

		switch {
		case e == 0:
			return buf[:n/4], nil
		case e == unix.ERANGE && int(n/4) > len(buf):
			buf = make([]uint32, n/4)
		default:
			return nil, e
		}
	}
}

// groupID is group's gid, looked up for each client, so a group made again is the new one.
func groupID(group string) (uint32, error) {
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, err
	}

	gid, err := strconv.ParseUint(g.Gid, 10, 32)

	return uint32(gid), err
}
