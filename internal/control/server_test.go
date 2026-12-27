package control

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memListener hands Serve the server's end of in-memory connections.
type memListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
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
	l.closeOnce.Do(func() { close(l.closed) })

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
func (answers) Peers(context.Context) Answer                      { return Answer{OK: true} }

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

func (recorded) Peers(context.Context) Answer { return Answer{OK: true, Detail: OpPeers} }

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

// onceCloseListener panics if Close is called more than once, and holds Close open briefly after
// unblocking Accept so a concurrent second Close races directly against the first.
type onceCloseListener struct {
	accepted chan struct{}
	closed   chan struct{}
	closes   atomic.Int32
	delay    time.Duration
}

func (l *onceCloseListener) Accept() (Conn, error) {
	select {
	case l.accepted <- struct{}{}:
	default:
	}

	<-l.closed

	return nil, net.ErrClosed
}

func (l *onceCloseListener) Close() error {
	if l.closes.Add(1) > 1 {
		panic("Listener.Close called more than once")
	}

	close(l.closed)
	time.Sleep(l.delay)

	return nil
}

// TestServeClosesListenerAtMostOnce: Serve serializes closing ln across AfterFunc and its
// post-loop cleanup so ln.Close is invoked at most once even under concurrent cancellation.
func TestServeClosesListenerAtMostOnce(t *testing.T) {
	ln := &onceCloseListener{
		accepted: make(chan struct{}, 1),
		closed:   make(chan struct{}),
		delay:    20 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		<-ln.accepted
		cancel()
	}()

	Serve(ctx, ln, "conflux-control", answers{})

	if got := ln.closes.Load(); got != 1 {
		t.Fatalf("Listener.Close called %d times, want 1", got)
	}
}

func TestStatusRenewalDueJSON(t *testing.T) {
	due, err := json.Marshal(Status{Renewal: RenewalAppPushed, RenewalDue: true})
	if err != nil {
		t.Fatal(err)
	}

	if s := string(due); !strings.Contains(s, `"renewal":"app-pushed"`) || !strings.Contains(s, `"renewalDue":true`) {
		t.Errorf("marshal due status = %s, want renewal app-pushed and renewalDue true", s)
	}

	notDue, err := json.Marshal(Status{Renewal: RenewalAppPushed})
	if err != nil {
		t.Fatal(err)
	}

	if s := string(notDue); strings.Contains(s, "renewalDue") {
		t.Errorf("marshal non-due status = %s, want renewalDue omitted", s)
	}
}
