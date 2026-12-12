package account

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi32             = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupAdd = netapi32.NewProc("NetLocalGroupAdd")
	procNetLocalGroupDel = netapi32.NewProc("NetLocalGroupDel")
)

// What NetLocalGroupAdd and NetLocalGroupDel answer for a group that is there already, and for
// one that is not: the NERR_ codes, and the alias errors some versions answer with instead.
const (
	nerrGroupExists   = 2223
	nerrGroupNotFound = 2220
	errorAliasExists  = 1379
	errorNoSuchAlias  = 1376

	// The network-management errors are NERR_BASE to MAX_NERR (lmerr.h).
	nerrBase = 2100
	nerrMax  = 2999 + 1
)

// localGroupInfo1 is LOCALGROUP_INFO_1.
type localGroupInfo1 struct {
	name    *uint16
	comment *uint16
}

// EnsureControlGroup makes the local group the control pipe's DACL lets in where there is none,
// and adopts the one there is.
func EnsureControlGroup() error {
	name, err := windows.UTF16PtrFromString(ControlGroup())
	if err != nil {
		return err
	}

	comment, err := windows.UTF16PtrFromString(ControlComment)
	if err != nil {
		return err
	}

	info := localGroupInfo1{name: name, comment: comment}

	r, _, _ := procNetLocalGroupAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), 0)

	switch r {
	case 0, nerrGroupExists, errorAliasExists:
		return nil
	}

	return fmt.Errorf("could not create the local group %q, whose members may use conflux's control channel: %w\n"+
		"  this creates it, and then conflux install, run again, goes on, and a running service\n"+
		"  serves the channel at its next try:\n  net localgroup \"%s\" /add /comment:\"%s\"",
		ControlGroup(), netError("NetLocalGroupAdd", r), ControlGroup(), ControlComment)
}

// RemoveControlGroup removes the control group, members and all, where there is one. A local
// group is nobody's primary group, so none is ever left.
func RemoveControlGroup() (livedIn []string, err error) {
	name, err := windows.UTF16PtrFromString(ControlGroup())
	if err != nil {
		return nil, err
	}

	r, _, _ := procNetLocalGroupDel.Call(0, uintptr(unsafe.Pointer(name)))

	switch r {
	case 0, nerrGroupNotFound, errorNoSuchAlias:
		return nil, nil
	}

	return nil, fmt.Errorf("remove the local group %q: %w", ControlGroup(), netError("NetLocalGroupDel", r))
}

// netError is what a NetLocalGroup call's status says: a Windows error has its system message,
// and a network-management one (NERR_BASE, 2100, and up), which the system's messages do not
// hold, its call and number, as net helpmsg reads it.
func netError(call string, r uintptr) error {
	if r >= nerrBase && r < nerrMax {
		return fmt.Errorf("%s: network error %d (net helpmsg %d)", call, r, r)
	}

	return fmt.Errorf("%s: %w", call, syscall.Errno(r))
}
