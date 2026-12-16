package control

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// memListener hands Serve the server's end of in-memory connections.
type memListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *memListener) Accept() (Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}

	return nil
}

// answers is a Handler that answers everything OK.
type answers struct{}

func (answers) Status(context.Context, bool) Answer               { return Answer{OK: true} }
func (answers) Start(context.Context, bool) Answer                { return Answer{OK: true} }
func (answers) Down(context.Context) Answer                       { return Answer{OK: true} }
func (answers) InstallCredential(context.Context, Request) Answer { return Answer{OK: true} }
func (answers) Exit(context.Context, bool) Answer                 { return Answer{OK: true} }
func (answers) PushRenewal(context.Context, Request) Answer       { return Answer{OK: true} }

// TestAClientStillSendingHoldsUpNoStop: the supervisor stopping ends the read of a client that has
// not finished its request, so a member holding a connection open delays no stop, restart or
// update of the service by the read's ten seconds.
func TestAClientStillSendingHoldsUpNoStop(t *testing.T) {
	ln := &memListener{conns: make(chan net.Conn), closed: make(chan struct{})}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { Serve(ctx, ln, "conflux-control", answers{}); close(done) }()

	client, server := net.Pipe()
	defer client.Close()

	ln.conns <- server

	// What the client is answered it takes, as a socket's buffer would: an in-memory pipe has none.
	go func() { _, _ = io.Copy(io.Discard, client) }()

	if _, err := client.Write([]byte(`{"op":`)); err != nil {
		t.Fatal(err)
	}

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve waited for a client that had not finished sending")
	}
}

// recorded is a Handler that answers each operation with its name as the detail, and what
// push-renewal and install-credential were handed.
type recorded struct{ req *Request }

func (recorded) Status(context.Context, bool) Answer { return Answer{OK: true, Detail: OpStatus} }
func (recorded) Start(context.Context, bool) Answer  { return Answer{OK: true, Detail: OpStart} }
func (recorded) Down(context.Context) Answer         { return Answer{OK: true, Detail: OpDown} }
func (recorded) Exit(context.Context, bool) Answer   { return Answer{OK: true, Detail: OpExit} }

func (r recorded) InstallCredential(_ context.Context, req Request) Answer {
	*r.req = req

	return Answer{OK: true, Detail: OpInstallCredential}
}

func (r recorded) PushRenewal(_ context.Context, req Request) Answer {
	*r.req = req

	return Answer{OK: true, Detail: OpPushRenewal}
}

// TestEachOperationReachesItsHandler: every operation the channel serves is handed to the
// handler's method for it, push-renewal with its renewal.
func TestEachOperationReachesItsHandler(t *testing.T) {
	for _, op := range Ops() {
		var got Request

		req := Request{Op: op}
		if op == OpPushRenewal {
			req.Renewal = `{"chain":"Yw=="}`
		}

		if a := act(t.Context(), recorded{&got}, req); !a.OK || a.Detail != op {
			t.Errorf("%s answered %+v, want its handler's", op, a)
		}

		if op == OpPushRenewal && got != req {
			t.Errorf("push-renewal was handed %+v, want %+v", got, req)
		}
	}
}

// slowCloseListener models a listener whose Close takes non-zero time (like unlinking a socket),
// serialised by mu as real listeners are.
type slowCloseListener struct {
	mu     sync.Mutex
	closed bool
	delay  time.Duration
}

func (l *slowCloseListener) Accept() (Conn, error) { return nil, net.ErrClosed }

func (l *slowCloseListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}

	time.Sleep(l.delay)
	l.closed = true

	return nil
}

func (l *slowCloseListener) isClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.closed
}

// TestServeClosesListenerBeforeReturning: Serve closes ln synchronously before returning, even
// when ctx is cancelled outside Accept (so AfterFunc runs in its own goroutine).
func TestServeClosesListenerBeforeReturning(t *testing.T) {
	ln := &slowCloseListener{delay: 50 * time.Millisecond}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	Serve(ctx, ln, "conflux-control", answers{})

	if !ln.isClosed() {
		t.Fatal("Serve returned before ln.Close completed")
	}
}
