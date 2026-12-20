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
// its supplementary groups, sixteen in all; where those are full and the group is not among
// them, the account the kernel named is asked of the directory service (memberOf).
func allowed(c Conn, group string) (bool, error) {
	uc, ok := c.(unixConn)
	if !ok {
		return false, errors.New("not a socket")
	}

	cred, err := peerXucred(uc)
	if err != nil {
		return false, err
	}

	if cred.Uid == 0 {
		return true, nil
	}

	gid, err := groupID(group)
	if err != nil {
		return false, err
	}

	// The list's first is the effective group, as SO_PEERCRED's gid is on Linux.
	n := min(max(int(cred.Ngroups), 0), len(cred.Groups))
	if n > 0 && admits(cred.Uid, cred.Groups[0], cred.Groups[1:n], gid) {
		return true, nil
	}

	// The kernel's list is full, and the group past its end may be the account's still: the
	// socket's own 0660 asked the directory service, which knows them all, so this does too, for
	// the uid the kernel gave.
	if n < len(cred.Groups) {
		return false, nil
	}

	return memberOf(cred.Uid, gid)
}

// memberOf is whether the account uid is in gid by the directory service: getgrouplist, every
// group of the account however many.
func memberOf(uid, gid uint32) (bool, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false, err
	}

	ids, err := u.GroupIds()
	if err != nil {
		return false, err
	}

	return slices.Contains(ids, strconv.FormatUint(uint64(gid), 10)), nil
}

// peerXucred reads the kernel peer credentials recorded when c connected.
func peerXucred(c unixConn) (*unix.Xucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}

	var (
		cred    *unix.Xucred
		credErr error
	)

	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return nil, err
	}

	if credErr != nil {
		return nil, credErr
	}

	return cred, nil
}

// peerUID is the uid of the process at the other end of c, as the kernel recorded it.
func peerUID(c unixConn) (uint32, error) {
	cred, err := peerXucred(c)
	if err != nil {
		return 0, err
	}

	return cred.Uid, nil
}
