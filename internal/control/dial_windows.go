package control

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/service"
)

// dial opens the pipe at path, for overlapped I/O so that deadlines hold, asking the server to
// identify the caller and nothing more, and keeps it only where the process serving it is the
// conflux service's (servedByTheService): ErrNotServing where there is no pipe, ErrDenied where its
// DACL keeps the caller out.
// Every instance busy is waited out, within ctx.
func dial(ctx context.Context, path string) (Conn, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}

	for {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)

		switch {
		case err == nil:
			if err := servedByTheService(h); err != nil {
				_ = windows.CloseHandle(h)

				return nil, err
			}

			return &pipeConn{File: os.NewFile(uintptr(h), path), h: h}, nil
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
			return nil, ErrNotServing
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return nil, ErrDenied
		case !errors.Is(err, windows.ERROR_PIPE_BUSY):
			return nil, err
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// servedByTheService is nil where the pipe h is connected to is the conflux service's: owned by
// the Administrators, as Listen makes it and nobody but an administrator can, and served by the
// process the SCM says the service runs as: never a pipe somebody else made while the name was
// free, whatever process id it was served from, nor a member's own instance of the service's pipe
// (which the group's write access lets a member make) while the service runs. An instance a member
// made and held across a restart of the service carries the pipe's owner, and is told apart by
// the process id alone, should the new service be given its maker's. The SCM answers the interactive and
// service users and the administrators (service.ProcessID), so a member signed in otherwise -- over
// SSH, in a batch job -- is not answered.
func servedByTheService(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read who owns the control pipe: %w", err)
	}

	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read who owns the control pipe: %w", err)
	}

	if !owner.Equals(paths.AdministratorsSID()) && !owner.Equals(paths.SystemSID()) {
		return fmt.Errorf("the control pipe is owned by %s, not by the Administrators; it is not asked", owner)
	}

	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return err
	}

	running, err := serviceProcess()
	if err != nil {
		return fmt.Errorf("ask the service manager for the conflux service's process: %w", err)
	}

	if running == 0 || pid != running {
		return fmt.Errorf("the control pipe is served by process %d, not by the conflux service (%d); it is not asked", pid, running)
	}

	return nil
}

// serviceProcess is the conflux service's process: service.ProcessID, but in a test.
var serviceProcess = service.ProcessID
