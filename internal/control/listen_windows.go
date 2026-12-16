package control

import (
	"errors"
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
const pipeAccess = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;%s)"

// Listen serves the channel at path, a named pipe whose DACL grants SYSTEM, Administrators and
// group, local clients alone. Its first instance is made with FILE_FLAG_FIRST_PIPE_INSTANCE, so
// a pipe of that name somebody made first is refused rather than shared, and an instance of its
// own is kept waiting while the listener is open: the next made before a connected one is handed
// over, a failed one reused rather than closed, and where none of its own is left -- none waiting,
// none connected -- the next made first again, so the name is never somebody else's to share.
func Listen(path, group string) (Listener, error) {
	sid, err := localGroup(group)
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

	connected, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(stop)

		return nil, err
	}

	l := &pipeListener{
		path:  path,
		group: sid,
		sa:    &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd},
		stop:  stop,
		ov:    &windows.Overlapped{HEvent: connected},
	}

	if l.next, err = l.instance(true); err != nil {
		_ = windows.CloseHandle(stop)
		_ = windows.CloseHandle(connected)

		return nil, fmt.Errorf("serve the control channel at %s: %w", path, err)
	}

	return l, nil
}

type pipeListener struct {
	path  string
	group *windows.SID
	sa    *windows.SecurityAttributes
	stop  windows.Handle // set by Close, which Accept waits on beside a client; one Accept at a time

	// ov is the one ConnectNamedPipe waits with, one Accept at a time: on the heap, with the
	// listener, since the kernel writes it once the wait is over, wherever the goroutine's stack
	// has moved to by then.
	ov *windows.Overlapped

	mu        sync.Mutex
	next      windows.Handle // the instance waiting for the next client, 0 where none could be made
	live      int            // connected instances handed over and not yet closed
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

	h, err := windows.CreateNamedPipe(name, flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, l.sa)
	if err != nil {
		return 0, err
	}

	return h, nil
}

func (l *pipeListener) Accept() (Conn, error) {
	l.mu.Lock()

	if l.closed {
		l.mu.Unlock()

		return nil, net.ErrClosed
	}

	// None of its own waiting, the name may have been free: made first, so a pipe somebody made in
	// the meantime is refused rather than joined, and joined as one more instance only where the
	// name is taken (access denied) while a connected instance of its own may still hold it.
	if l.next == 0 {
		next, err := l.instance(true)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) && l.live > 0 {
			next, err = l.instance(false)
		}

		if err != nil {
			l.mu.Unlock()

			return nil, fmt.Errorf("serve the control channel at %s: %w", l.path, err)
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

	if l.closed {
		_ = windows.CloseHandle(h)
		l.next = 0
		_ = windows.CloseHandle(l.stop)
		_ = windows.CloseHandle(l.ov.HEvent)

		return nil, net.ErrClosed
	}

	// A client that came and went before it was taken (ERROR_NO_DATA), or any other failure: the
	// instance is disconnected and kept for the next, so the name stays this listener's.
	if err != nil {
		if windows.DisconnectNamedPipe(h) != nil {
			_ = windows.CloseHandle(h)
			l.next = 0
		}

		return nil, err
	}

	// The next instance before this one is handed over; one that cannot be made now is made by
	// the next Accept.
	l.next, _ = l.instance(false)
	l.live++

	return &pipeConn{File: os.NewFile(uintptr(h), l.path), h: h, group: l.group, closed: l.closedOne}, nil
}

// closedOne closes a connected instance with closeFile, and counts it gone, under one lock: an
// Accept between the two would take the name for free while live still counted the instance, and
// join a pipe somebody made in the moment between.
func (l *pipeListener) closedOne(closeFile func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.live--

	return closeFile()
}

// connect waits for a client on h, or for Close.
func (l *pipeListener) connect(h windows.Handle) error {
	ov := l.ov

	if err := windows.ResetEvent(ov.HEvent); err != nil {
		return err
	}

	*ov = windows.Overlapped{HEvent: ov.HEvent}

	switch err := windows.ConnectNamedPipe(h, ov); err {
	case nil, windows.ERROR_PIPE_CONNECTED:
		return nil
	case windows.ERROR_IO_PENDING:
	default:
		return err
	}

	r, err := windows.WaitForMultipleObjects([]windows.Handle{ov.HEvent, l.stop}, false, windows.INFINITE)
	if err != nil || r != windows.WAIT_OBJECT_0 {
		_ = windows.CancelIoEx(h, ov)
	}

	var n uint32

	return windows.GetOverlappedResult(h, ov, &n, true)
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}

	l.closed = true

	err := windows.SetEvent(l.stop)

	// An Accept waiting closes the instance it waits on, and the events once it has seen it;
	// otherwise all are this one's to close.
	if !l.accepting {
		if l.next != 0 {
			_ = windows.CloseHandle(l.next)
			l.next = 0
		}

		_ = windows.CloseHandle(l.stop)
		_ = windows.CloseHandle(l.ov.HEvent)
	}

	return err
}

// RemoveEndpoint has nothing to remove for a named pipe, which the kernel removes once its last
// handle is closed.
func RemoveEndpoint(string) error { return nil }

// pipeConn is a connected instance. Its handle stays open as long as the file does, for the
// impersonation that reads who the client is; group is the control group's SID, where the
// listener handed it over, and closed how the listener closes it.
type pipeConn struct {
	*os.File
	h      windows.Handle
	group  *windows.SID
	closed func(closeFile func() error) error
	once   sync.Once
}

func (c *pipeConn) Close() error {
	if c.closed == nil {
		return c.File.Close()
	}

	var err error

	c.once.Do(func() { err = c.closed(c.File.Close) })

	return err
}
