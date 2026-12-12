package control

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/unix"
)

// allowed reports whether the client of c is root, or in group by its primary or a supplementary
// group, as the kernel recorded them when it connected: SO_PEERCRED and SO_PEERGROUPS. Root is
// answered on SO_PEERCRED alone; on a kernel without SO_PEERGROUPS (before 4.13) a member is one
// by its primary group alone.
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
		cred               *unix.Ucred
		groups             []uint32
		credErr, groupsErr error
	)

	if err := raw.Control(func(fd uintptr) {
		if cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); credErr == nil && cred.Uid != 0 {
			groups, groupsErr = peerGroups(int(fd))
		}
	}); err != nil {
		return false, err
	}

	return decide(cred, credErr, groups, groupsErr, func() (uint32, error) { return groupID(group) })
}

// decide is allowed's answer from what the kernel said: the credentials first, and alone, since
// GetsockoptUcred hands back a zeroed Ucred beside its error, which would read as root's; then root
// on its uid; then the groups, the primary one alone where the kernel has no SO_PEERGROUPS.
func decide(cred *unix.Ucred, credErr error, groups []uint32, groupsErr error, want func() (uint32, error)) (bool, error) {
	switch {
	case credErr != nil:
		return false, credErr
	case cred.Uid == 0:
		return true, nil
	case groupsErr != nil && !errors.Is(groupsErr, unix.ENOPROTOOPT):
		return false, groupsErr
	}

	gid, err := want()
	if err != nil {
		return false, err
	}

	return admits(cred.Uid, cred.Gid, groups, gid), nil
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

// peerUID is the uid of the process at the other end of c, as the kernel recorded it.
func peerUID(c unixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}

	var (
		cred    *unix.Ucred
		credErr error
	)

	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}

	if credErr != nil {
		return 0, credErr
	}

	return cred.Uid, nil
}
