//go:build linux || darwin

package control

import (
	"os/user"
	"slices"
	"strconv"
)

// groupID is group's gid, looked up each time it is asked, so a group made again is the new one.
func groupID(group string) (uint32, error) {
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, err
	}

	gid, err := strconv.ParseUint(g.Gid, 10, 32)

	return uint32(gid), err
}

// admits is whether a client is let in: root by its uid alone, anybody else by its primary group
// or one of its supplementary groups being want.
func admits(uid, gid uint32, groups []uint32, want uint32) bool {
	return uid == 0 || gid == want || slices.Contains(groups, want)
}

// ServingUID is the uid the process serving a socket must have for a client to ask it anything:
// root, as the supervisor runs. A variable, so a test of another package can serve one itself.
var ServingUID uint32 = 0
