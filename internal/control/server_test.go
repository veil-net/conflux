package control

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// pipeListener hands Serve the server's end of in-memory connections.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *pipeListener) Accept() (Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}

	return nil
}

// TestAClientStillSendingHoldsUpNoStop: the supervisor stopping ends the read of a client that has
// not finished its request, so a member holding a connection open delays no stop, restart or
// update of the service by the read's ten seconds.
func TestAClientStillSendingHoldsUpNoStop(t *testing.T) {
	ln := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { Serve(ctx, ln, "conflux-control", served{asked: make(chan string, 8)}); close(done) }()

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
