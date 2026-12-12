package control

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"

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

// servedByTheService is nil where the process serving the pipe h is connected to is the conflux
// service's, as the SCM says -- which any account may ask -- and never a member's own instance of
// the pipe, which the group's write access lets a member make.
func servedByTheService(h windows.Handle) error {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return err
	}

	service, err := serviceProcess()
	if err != nil {
		return fmt.Errorf("the conflux service's process: %w", err)
	}

	if service == 0 || pid != service {
		return fmt.Errorf("the control pipe is served by process %d, not by the conflux service (%d); it is not asked", pid, service)
	}

	return nil
}

// serviceProcess is the conflux service's process: service.ProcessID, but in a test.
var serviceProcess = service.ProcessID
