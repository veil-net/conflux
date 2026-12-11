package control

import (
	"fmt"
	"net"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// pipeAccess is the pipe's DACL: SYSTEM and Administrators, and the control group, which may
// read and write -- a client's GENERIC_READ|GENERIC_WRITE open, as Node's and Go's make it, asks
// for no less -- and nobody else anything.
const pipeAccess = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;%s)"

// Listen serves the channel at path, a named pipe whose DACL grants SYSTEM, Administrators and
// group, local clients alone. Its first instance is made with FILE_FLAG_FIRST_PIPE_INSTANCE, so
// a pipe of that name somebody made first is refused rather than shared, and one instance is
// always waiting while the listener is open, the next made before a connected one is handed
// over, so the name is never free for somebody else's between two clients.
func Listen(path, group string) (Listener, error) {
	sid, _, _, err := windows.LookupSID("", group)
	if err != nil {
		return nil, fmt.Errorf("the control group %s: %w", group, err)
	}

	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf(pipeAccess, sid.String()))
	if err != nil {
		return nil, err
	}

	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}

	l := &pipeListener{
		path: path,
		sa:   &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd},
		stop: stop,
	}

	if l.next, err = l.instance(true); err != nil {
		_ = windows.CloseHandle(stop)

		return nil, fmt.Errorf("serve the control channel at %s: %w", path, err)
	}

	return l, nil
}

type pipeListener struct {
	path string
	sa   *windows.SecurityAttributes
	stop windows.Handle // set by Close, which Accept waits on beside a client; one Accept at a time

	mu        sync.Mutex
	next      windows.Handle // the instance waiting for the next client, 0 where none could be made
	accepting bool
	closed    bool
}

// instance makes one instance of the pipe, for overlapped I/O, so a connection's reads and writes
// go through the runtime's poller and its deadlines hold.
func (l *pipeListener) instance(first bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(l.path)
	if err != nil {
		return 0, err
	}

	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}

	return windows.CreateNamedPipe(name, flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, l.sa)
}

func (l *pipeListener) Accept() (Conn, error) {
	l.mu.Lock()

	if l.closed {
		l.mu.Unlock()

		return nil, net.ErrClosed
	}

	if l.next == 0 {
		next, err := l.instance(false)
		if err != nil {
			l.mu.Unlock()

			return nil, err
		}

		l.next = next
	}

	h := l.next
	l.accepting = true
	l.mu.Unlock()

	err := l.connect(h)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.accepting = false

	if err != nil || l.closed {
		_ = windows.CloseHandle(h)
		l.next = 0

		if l.closed {
			_ = windows.CloseHandle(l.stop)

			return nil, net.ErrClosed
		}

		return nil, err
	}

	// The next instance before this one is handed over; one that cannot be made now is made by
	// the next Accept.
	l.next, _ = l.instance(false)

	return &pipeConn{File: os.NewFile(uintptr(h), l.path), h: h}, nil
}

// connect waits for a client on h, or for Close.
func (l *pipeListener) connect(h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)

	ov := windows.Overlapped{HEvent: ev}

	switch err := windows.ConnectNamedPipe(h, &ov); err {
	case nil, windows.ERROR_PIPE_CONNECTED:
		return nil
	case windows.ERROR_IO_PENDING:
	default:
		return err
	}

	r, err := windows.WaitForMultipleObjects([]windows.Handle{ev, l.stop}, false, windows.INFINITE)
	if err != nil || r != windows.WAIT_OBJECT_0 {
		_ = windows.CancelIoEx(h, &ov)
	}

	var n uint32

	return windows.GetOverlappedResult(h, &ov, &n, true)
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}

	l.closed = true

	err := windows.SetEvent(l.stop)

	// An Accept waiting closes the instance it waits on, and the event once it has seen it;
	// otherwise both are this one's to close.
	if !l.accepting {
		if l.next != 0 {
			_ = windows.CloseHandle(l.next)
			l.next = 0
		}

		_ = windows.CloseHandle(l.stop)
	}

	return err
}

// pipeConn is a connected instance. Its handle stays open as long as the file does, for the
// impersonation that reads who the client is.
type pipeConn struct {
	*os.File
	h windows.Handle
}
