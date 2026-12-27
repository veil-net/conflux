package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// readTimeout bounds how long a client has to send its request, and writeTimeout how long it has
// to take the answer; what the request asks for takes as long as it takes. Once the supervisor is
// stopping, a read ends at once and an answer has stopGrace to be taken.
const (
	readTimeout  = 10 * time.Second
	writeTimeout = 10 * time.Second
	stopGrace    = time.Second
)

// maxClients bounds the connections the channel holds at once, and maxBusy the requests it acts
// on at once -- a report is a conflux status run as root, a start waits for the anchor: a member
// can ask for many, and the supervisor does a few at a time, the rest waiting their turn.
const (
	maxClients = 16
	maxBusy    = 4
)

// Handler does what the channel is asked, for a caller already found to be root, SYSTEM or a
// member of the control group.
type Handler interface {
	Status(ctx context.Context, report bool) Answer
	Start(ctx context.Context, report bool) Answer
	Down(ctx context.Context) Answer

	// InstallCredential is install-credential: req's Manifest, UseExit, IPv4 and AppRenewed.
	InstallCredential(ctx context.Context, req Request) Answer

	// Exit is exit: whether the machine is to use an exit.
	Exit(ctx context.Context, on bool) Answer

	// PushRenewal is push-renewal: req's Renewal.
	PushRenewal(ctx context.Context, req Request) Answer

	// Peers lists reachable peers eligible for data exchange.
	Peers(ctx context.Context) Answer
}

// Peer is one reachable peer eligible for data exchange, as the peers operation answers it:
// non-secret fields matching anchor's CanExchangeData filter.
type Peer struct {
	ID           string `json:"id"`
	OverlayIPv6  string `json:"overlayIpv6,omitempty"`
	OverlayIPv4  string `json:"overlayIpv4,omitempty"`
	Connected    bool   `json:"connected"`
	OffersRelay  bool   `json:"offersRelay,omitempty"`
	Carrier      string `json:"carrier,omitempty"`
	Reachability string `json:"reachability,omitempty"`
	RTT          string `json:"rtt,omitempty"`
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

	// Peers is what the peers operation answers: reachable data-exchange peers, or omitted when
	// none or no anchor is running.
	Peers []Peer `json:"peers,omitempty"`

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

	// Mode is the configuration's: tun, proxy, seed, datanode or observe.
	Mode string `json:"mode,omitempty"`

	// Exit is whether this machine sends its internet traffic over the overlay (--use-exit).
	Exit bool `json:"exit"`

	// AnchorID is the anchor's, once one has started under the credential held, and Taint the
	// configuration's taints, comma-joined.
	AnchorID string `json:"anchorId,omitempty"`
	Taint    string `json:"taint,omitempty"`

	// CredentialExpiry is when the credential held expires. Renewal is how it is kept: ok,
	// failing (since RenewalFailingSince, the last try), fixed-term, or app-pushed, renewed by
	// the app that installed it and never by conflux.
	// RenewalDue is true when an app-renewed credential has received anchor's
	// cred-renewal-due event and has not yet been replaced by push-renewal or
	// install-credential. Renewal stays "app-pushed".
	CredentialExpiry    time.Time `json:"credentialExpiry,omitzero"`
	Renewal             string    `json:"renewal,omitempty"`
	RenewalDue          bool      `json:"renewalDue,omitempty"`
	RenewalFailingSince time.Time `json:"renewalFailingSince,omitzero"`

	// InstalledBy is who installed the configuration: app, install-credential, or admin,
	// anybody else.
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
	RenewalAppPushed = "app-pushed"

	InstalledByApp   = "app"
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
	var (
		wg        sync.WaitGroup
		closeOnce sync.Once
	)

	closeLn := func() { closeOnce.Do(func() { _ = ln.Close() }) }

	stop := context.AfterFunc(ctx, closeLn)
	defer stop()

	clients, busy := make(chan struct{}, maxClients), make(chan struct{}, maxBusy)

	for {
		select {
		case clients <- struct{}{}:
		case <-ctx.Done():
		}

		if ctx.Err() != nil {
			break
		}

		c, err := ln.Accept()
		if err != nil {
			<-clients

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

		wg.Go(func() {
			defer func() { <-clients }()

			answer(ctx, c, group, h, busy)
		})
	}

	closeLn()

	wg.Wait()
}

// answer reads one request from c, and answers it, acting on it once one of busy's places is free.
// A plain status, which reads a few files, takes no place: it is not kept waiting behind starts.
func answer(ctx context.Context, c Conn, group string, h Handler, busy chan struct{}) {
	defer c.Close()

	k := &deadlines{c: c}

	// A client still sending, or slow to take its answer, holds up no stop.
	stop := context.AfterFunc(ctx, k.stop)
	defer stop()

	k.set(time.Now().Add(readTimeout), true)

	req, reason := Decode(c)

	// Read first, since a pipe's client can be impersonated only once it has written; nothing it
	// sent is acted on until this says it may be.
	if ok, err := allowed(c, group); err != nil || !ok {
		reason = ReasonNotMember
	}

	k.set(time.Time{}, false)

	a := refused(reason)

	switch {
	case reason != "":
	case req.Op == OpStatus && !req.Report:
		a = act(ctx, h, req)
	default:
		select {
		case busy <- struct{}{}:
			a = act(ctx, h, req)
			<-busy
		case <-ctx.Done():
			a = Failed("the supervisor is stopping")
		}
	}

	k.set(time.Now().Add(writeTimeout), false)
	_ = json.NewEncoder(c).Encode(a)
}

// deadlines sets a connection's deadline, and once the supervisor is stopping (stop) cuts it short:
// a read at once, a write to stopGrace. Under one lock, so a deadline set as the stop comes never
// outlives it.
type deadlines struct {
	mu      sync.Mutex
	c       Conn
	stopped bool
	reading bool
}

func (k *deadlines) set(t time.Time, reading bool) {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.reading = reading
	_ = k.c.SetDeadline(k.cut(t))
}

func (k *deadlines) stop() {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.stopped = true
	_ = k.c.SetDeadline(k.cut(time.Time{}))
}

// cut is t, or what the stop leaves of it.
func (k *deadlines) cut(t time.Time) time.Time {
	switch {
	case !k.stopped:
		return t
	case k.reading:
		return time.Now()
	}

	if limit := time.Now().Add(stopGrace); t.IsZero() || t.After(limit) {
		return limit
	}

	return t
}

// act does what req asks of h. A handler that panics answers failed rather than ending the
// supervisor, and the anchor with it.
func act(ctx context.Context, h Handler, req Request) (a Answer) {
	defer func() {
		if r := recover(); r != nil {
			a = Failed(fmt.Sprintf("the supervisor failed answering %s: %v", req.Op, r))
		}
	}()

	switch req.Op {
	case OpStatus:
		return h.Status(ctx, req.Report)
	case OpStart:
		return h.Start(ctx, req.Report)
	case OpDown:
		return h.Down(ctx)
	case OpInstallCredential:
		return h.InstallCredential(ctx, req)
	case OpExit:
		return h.Exit(ctx, req.On)
	case OpPushRenewal:
		return h.PushRenewal(ctx, req)
	case OpPeers:
		return h.Peers(ctx)
	}

	return refused(ReasonUnknown)
}

// Failed is the answer for a request the channel took that did not succeed, for detail.
func Failed(detail string) Answer { return Answer{Reason: ReasonFailed, Detail: detail} }
