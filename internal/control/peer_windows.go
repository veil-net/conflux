package control

import (
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/paths"
)

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// localGroup is the SID of the local group named group: a local group (an alias) alone, never an
// account of the same name a domain has.
func localGroup(group string) (*windows.SID, error) {
	sid, _, kind, err := windows.LookupSID("", group)
	if err != nil {
		return nil, err
	}

	if kind != windows.SidTypeAlias {
		return nil, fmt.Errorf("%s is not a local group (SID type %d)", group, kind)
	}

	return sid, nil
}

// allowed reports whether the client of c is SYSTEM, an elevated Administrator, or in the control
// group -- by the SID Listen resolved, so a domain's group of the same name lets nobody in, nor
// the group deleted lets in anybody whose session began after it went (a token keeps the groups
// it was signed in with) -- as its own token says: the pipe's client impersonated on a thread of its own for as
// long as it takes to ask the token, which only a client that has written something can be.
func allowed(c Conn, _ string) (bool, error) {
	pc, ok := c.(*pipeConn)
	if !ok || pc.group == nil {
		return false, errors.New("not a pipe the channel serves")
	}

	sid := pc.group

	runtime.LockOSThread()

	if r, _, e := procImpersonateNamedPipeClient.Call(uintptr(pc.h)); r == 0 {
		runtime.UnlockOSThread()

		return false, e
	}

	var tok windows.Token

	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)

	// A thread that cannot stop impersonating is never handed back to the scheduler: it ends
	// with this goroutine, still locked to it.
	if revertErr := windows.RevertToSelf(); revertErr != nil {
		if err == nil {
			_ = tok.Close()
		}

		return false, revertErr
	}

	runtime.UnlockOSThread()

	if err != nil {
		return false, err
	}
	defer tok.Close()

	for _, s := range []*windows.SID{paths.SystemSID(), paths.AdministratorsSID(), sid} {
		if member, err := tok.IsMember(s); err != nil {
			return false, err
		} else if member {
			return true, nil
		}
	}

	return false, nil
}
