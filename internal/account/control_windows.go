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
		"  create it, and run this again:\n  net localgroup \"%s\" /add /comment:\"%s\"",
		ControlGroup(), syscall.Errno(r), ControlGroup(), ControlComment)
}

// RemoveControlGroup removes the control group, members and all, where there is one.
func RemoveControlGroup() error {
	name, err := windows.UTF16PtrFromString(ControlGroup())
	if err != nil {
		return err
	}

	r, _, _ := procNetLocalGroupDel.Call(0, uintptr(unsafe.Pointer(name)))

	switch r {
	case 0, nerrGroupNotFound, errorNoSuchAlias:
		return nil
	}

	return fmt.Errorf("remove the local group %q: %w", ControlGroup(), syscall.Errno(r))
}

// ControlGroupSID is the control group's SID, which the pipe's DACL grants and the channel holds
// a client's token to.
func ControlGroupSID() (*windows.SID, error) {
	sid, _, _, err := windows.LookupSID("", ControlGroup())
	if err != nil {
		return nil, fmt.Errorf("look up the local group %q: %w", ControlGroup(), err)
	}

	return sid, nil
}
