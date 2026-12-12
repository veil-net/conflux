package control

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/veil-net/conflux/internal/paths"
)

// dial opens the pipe at path, for overlapped I/O so that deadlines hold, asking the server to
// identify the caller and nothing more, and keeps it only where the process serving it runs
// conflux from the root (servedFromRoot): ErrNotServing where there is no pipe, ErrDenied where its DACL keeps the caller out.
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
			if err := servedFromRoot(h); err != nil {
				_ = windows.CloseHandle(h)

				return nil, err
			}

			return &pipeConn{File: os.NewFile(uintptr(h), path), h: h}, nil
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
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

// servedFromRoot is nil where the process serving the pipe h is connected to runs a conflux from
// the root -- the service's copy, or the one an update moved aside while it ran -- which only
// SYSTEM and the Administrators can write or run: the supervisor, and never a member's own
// instance of the pipe.
func servedFromRoot(h windows.Handle) error {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return err
	}

	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("the process serving the control pipe: %w", err)
	}
	defer windows.CloseHandle(p)

	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))

	if err := windows.QueryFullProcessImageName(p, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("the process serving the control pipe: %w", err)
	}

	image := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(filepath.Dir(image), paths.Default().Root) {
		return fmt.Errorf("the control pipe is served by %s, not by conflux's service; it is not answered", image)
	}

	return nil
}
