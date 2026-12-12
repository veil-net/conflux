package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
)

// readTimeout bounds how long a client has to send its request, and writeTimeout how long it has
// to take the answer; what the request asks for takes as long as it takes.
const (
	readTimeout  = 10 * time.Second
	writeTimeout = 10 * time.Second
)

// Handler does what the channel is asked, for a caller already found to be root, SYSTEM or a
// member of the control group.
type Handler interface {
	Status(ctx context.Context, report bool) Answer
	Start(ctx context.Context, report bool) Answer
	Down(ctx context.Context) Answer
}

// Answer is what the channel answers: OK, or the Reason it did not do what it was asked, and
// what the operation answers besides.
type Answer struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`

	// Detail is conflux's own sentence for a person at a terminal: an app shows its own words for
	// Reason, never this.
	Detail string `json:"detail,omitempty"`

	Status *Status `json:"status,omitempty"`

	// Report is what root's `conflux status` prints, and ReportExit what it exits with, where the
	// request asked for it.
	Report     string `json:"report,omitempty"`
	ReportExit int    `json:"reportExit,omitempty"`
}

// Status is what the machine's anchor is doing: the fields an app reads, docs/control.md's
// contract. Those that describe a configuration, a credential or a platform are left out where
// there is none.
type Status struct {
	// Installed is whether the boot service is registered, and Running whether what the
	// configuration runs is up: the anchor, or observing alone the observer.
	Installed bool `json:"installed"`
	Running   bool `json:"running"`

	// Mode is the configuration's: tun, proxy, seed or observe.
	Mode string `json:"mode,omitempty"`

	// Exit is whether this machine sends its internet traffic over the overlay (--use-exit).
	Exit bool `json:"exit"`

	// AnchorID is the anchor's, once one has started under the credential held, and Taint the
	// configuration's taints, comma-joined.
	AnchorID string `json:"anchorId,omitempty"`
	Taint    string `json:"taint,omitempty"`

	// CredentialExpiry is when the credential held expires. Renewal is how it is kept: ok,
	// failing (since RenewalFailingSince, the last try) or fixed-term.
	CredentialExpiry    time.Time `json:"credentialExpiry,omitzero"`
	Renewal             string    `json:"renewal,omitempty"`
	RenewalFailingSince time.Time `json:"renewalFailingSince,omitzero"`

	// InstalledBy is who installed the configuration: admin.
	InstalledBy string `json:"installedBy,omitempty"`

	// Wintun is, on Windows alone, whether the Wintun driver a TUN anchor needs is in place:
	// ready or missing.
	Wintun string `json:"wintun,omitempty"`
}

// The values Status's fields take.
const (
	RenewalOK        = "ok"
	RenewalFailing   = "failing"
	RenewalFixedTerm = "fixed-term"

	InstalledByAdmin = "admin"

	WintunReady   = "ready"
	WintunMissing = "missing"
)

// refused is the answer for a request refused for reason.
func refused(reason string) Answer { return Answer{Reason: reason} }

// Serve answers each client of ln until ctx ends, then closes ln and returns once every client
// it took has been answered. Each is read (Decode), held to who the kernel says it is -- root,
// SYSTEM, or a member of group -- and only then handed to h.
func Serve(ctx context.Context, ln Listener, group string, h Handler) {
	var wg sync.WaitGroup

	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}

			// A client that went before it was taken, or a moment out of descriptors: the next
			// is taken as soon as there is one.
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}

			continue
		}

		wg.Go(func() { answer(ctx, c, group, h) })
	}

	wg.Wait()
}

// answer reads one request from c, and answers it.
func answer(ctx context.Context, c Conn, group string, h Handler) {
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(readTimeout))

	req, reason := Decode(c)

	// Read first, since a pipe's client can be impersonated only once it has written; nothing it
	// sent is acted on until this says it may be.
	if ok, err := allowed(c, group); err != nil || !ok {
		reason = ReasonNotMember
	}

	var a Answer

	_ = c.SetDeadline(time.Time{})

	switch {
	case reason != "":
		a = refused(reason)
	case req.Op == OpStatus:
		a = h.Status(ctx, req.Report)
	case req.Op == OpStart:
		a = h.Start(ctx, req.Report)
	case req.Op == OpDown:
		a = h.Down(ctx)
	}

	_ = c.SetDeadline(time.Now().Add(writeTimeout))
	_ = json.NewEncoder(c).Encode(a)
}
