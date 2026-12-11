package control

import (
	"errors"
	"runtime"

	"golang.org/x/sys/windows"
)

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

var (
	sidSystem = mustSID(windows.WinLocalSystemSid)
	sidAdmins = mustSID(windows.WinBuiltinAdministratorsSid)
)

func mustSID(t windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	sid, err := windows.CreateWellKnownSid(t)
	if err != nil {
		panic("control: " + err.Error())
	}

	return sid
}

// allowed reports whether the client of c is SYSTEM, an elevated Administrator, or in group, as
// its own token says: the pipe's client impersonated on a thread of its own for as long as it
// takes to ask the token, which only a client that has written something can be.
func allowed(c Conn, group string) (bool, error) {
	pc, ok := c.(*pipeConn)
	if !ok {
		return false, errors.New("not a pipe")
	}

	sid, _, _, err := windows.LookupSID("", group)
	if err != nil {
		return false, err
	}

	runtime.LockOSThread()

	if r, _, e := procImpersonateNamedPipeClient.Call(uintptr(pc.h)); r == 0 {
		runtime.UnlockOSThread()

		return false, e
	}

	var tok windows.Token

	err = windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)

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

	for _, s := range []*windows.SID{sidSystem, sidAdmins, sid} {
		if member, err := tok.IsMember(s); err != nil {
			return false, err
		} else if member {
			return true, nil
		}
	}

	return false, nil
}
