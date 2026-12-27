package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestAnUnknownOperationOrFieldIsRefused: the channel answers its own operations and nothing
// else -- no other conflux verb, no anchorctl word -- and an operation is given only the fields
// it takes: anything else, spelled anyhow, is refused-unknown, and what is not one JSON object
// with a string op, of a size the channel reads, refused-malformed. Nothing refused is acted on.
func TestAnUnknownOperationOrFieldIsRefused(t *testing.T) {
	for _, c := range []struct{ in, reason string }{
		{`{"op":"reset"}`, ReasonUnknown},
		{`{"op":"uninstall"}`, ReasonUnknown},
		{`{"op":"block"}`, ReasonUnknown},
		{`{"op":"Status"}`, ReasonUnknown},
		{`{"op":""}`, ReasonUnknown},
		{`{"op":"status","x":1}`, ReasonUnknown},
		{`{"op":"status","Report":true}`, ReasonUnknown},
		{`{"op":"down","report":true}`, ReasonUnknown},
		{`{"op":"status","report":true,"report":false}`, ReasonMalformed},
		{`{"op":"status","op":"down"}`, ReasonMalformed},
		{`{"report":true}`, ReasonMalformed},
		{`{"op":7}`, ReasonMalformed},
		{`{"op":"status","report":"yes"}`, ReasonMalformed},
		{`{"op":"install-credential","manifest":7}`, ReasonMalformed},
		{`{"op":"install-credential","manifest":null}`, ReasonMalformed},
		{`{"op":"install-credential","ipv4":false}`, ReasonMalformed},
		{`{"op":"install-credential","useExit":"yes"}`, ReasonMalformed},
		{`{"op":"install-credential","report":true}`, ReasonUnknown},
		{`{"op":"install-credential","appRenewed":"yes"}`, ReasonMalformed},
		{`{"op":"install-credential","renewedBy":"app"}`, ReasonUnknown},
		{`{"op":"status","manifest":"bQ=="}`, ReasonUnknown},
		{`{"op":"exit"}`, ReasonMalformed},
		{`{"op":"exit","on":null}`, ReasonMalformed},
		{`{"op":"exit","on":"true"}`, ReasonMalformed},
		{`{"op":"exit","on":true,"useExit":true}`, ReasonUnknown},
		{`{"op":"status","on":true}`, ReasonUnknown},
		{`{"op":"push-renewal"}`, ReasonMalformed},
		{`{"op":"push-renewal","renewal":null}`, ReasonMalformed},
		{`{"op":"push-renewal","renewal":"Y2hhaW4="}`, ReasonMalformed},
		{`{"op":"push-renewal","renewal":["chain"]}`, ReasonMalformed},
		{`{"op":"push-renewal","renewal":{},"manifest":"bQ=="}`, ReasonUnknown},
		{`{"op":"status","renewal":{}}`, ReasonUnknown},
		{`{"op":"peers","report":true}`, ReasonUnknown},
		{`{"op":"peers","x":1}`, ReasonUnknown},
		{`["status"]`, ReasonMalformed},
		{`"status"`, ReasonMalformed},
		{`{"op":"status"`, ReasonMalformed},
		{``, ReasonMalformed},
		{`{"op":"status","report":true}` + strings.Repeat(" ", 1), ""},
		{`{"op":"status","pad":"` + strings.Repeat("a", 64<<10) + `"}`, ReasonMalformed},
		{`{"op":"status","pad":"` + strings.Repeat("a", 64<<10-24) + `"}`, ReasonUnknown},
	} {
		req, reason := Decode(strings.NewReader(c.in))
		if reason != c.reason {
			t.Errorf("%.60q: reason %q, want %q (request %+v)", c.in, reason, c.reason, req)
		}

		if reason != "" && req != (Request{}) {
			t.Errorf("%.60q is refused and still decoded to %+v", c.in, req)
		}
	}

	// A field the operation does not take beside one of the wrong type: refused-unknown, every
	// time, not as the map happens to give the two.
	for range 64 {
		if _, reason := Decode(strings.NewReader(`{"op":"status","x":1,"report":"yes","y":2}`)); reason != ReasonUnknown {
			t.Fatalf("an unknown field beside a malformed one was answered %q, want %q", reason, ReasonUnknown)
		}
	}

	for _, c := range []struct {
		in   string
		want Request
	}{
		{`{"op":"status"}`, Request{Op: OpStatus}},
		{` {"report":true, "op":"status"} `, Request{Op: OpStatus, Report: true}},
		{`{"op":"start","report":false}`, Request{Op: OpStart}},
		{`{"op":"down"}`, Request{Op: OpDown}},
		{`{"op":"install-credential","manifest":"bQ==","useExit":true,"ipv4":"10.0.0.9","appRenewed":true}`,
			Request{Op: OpInstallCredential, Manifest: "bQ==", UseExit: true, IPv4: "10.0.0.9", AppRenewed: true}},
		{`{"op":"install-credential"}`, Request{Op: OpInstallCredential}},
		{`{"op":"exit","on":true}`, Request{Op: OpExit, On: true}},
		{`{"op":"exit","on":false}`, Request{Op: OpExit}},
		{`{"op":"peers"}`, Request{Op: OpPeers}},
	} {
		if req, reason := Decode(strings.NewReader(c.in)); reason != "" || req != c.want {
			t.Errorf("%q: %+v, %q; want %+v", c.in, req, reason, c.want)
		}
	}
}

// FuzzControlRequest: whatever arrives, Decode returns -- it never panics, and never reads past
// the bound -- and answers a request or one of the channel's reasons, never both; a request it
// accepts is one of the operations it serves, and encodes to bytes it accepts again as the same.
func FuzzControlRequest(f *testing.F) {
	for _, seed := range []string{
		`{"op":"status"}`, `{"op":"status","report":true}`, `{"op":"start"}`, `{"op":"down"}`,
		`{"op":"reset"}`, `{"op":"status","x":1}`, `{"op":"status","op":"status"}`, `[]`, `{`, `null`,
		`{"op":"status"}`, `{"op":"status","report":null}`,
		`{"op":"install-credential","manifest":"bQ==","useExit":true,"ipv4":"10.0.0.9","appRenewed":true}`,
		`{"op":"exit","on":false}`,
		`{"op":"push-renewal","renewal":{"chain":"Yw==","notAfter":"2126-01-01T00:00:00Z","bootstrap":["a:1"]}}`,
		// A renewal is held as it encodes, HTML-escaped as encoding/json escapes it, or it would
		// not decode to the same request again.
		`{"op":"push-renewal","renewal":{"x":"<&>"}}`,
		"{\"op\":\"push-renewal\",\"renewal\":{\"x\":\"\u2028\u2029\"}}",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)

		req, reason := Decode(r)

		if read := len(in) - r.Len(); read > MaxRequest {
			t.Fatalf("read %d bytes, past the %d the channel reads", read, MaxRequest)
		}

		if reason != "" {
			if req != (Request{}) || !slices.Contains([]string{ReasonUnknown, ReasonMalformed}, reason) {
				t.Fatalf("refused with %q and decoded to %+v", reason, req)
			}

			return
		}

		if !slices.Contains(Ops(), req.Op) {
			t.Fatalf("accepted the operation %q, which the channel does not serve", req.Op)
		}

		again, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}

		// Escaped for HTML, as encoding/json writes them, characters in a string can grow it past
		// what the channel reads: no client sends one so, and Decode refuses it as too long.
		if len(again) > MaxRequest {
			return
		}

		if back, reason := Decode(bytes.NewReader(again)); reason != "" || back != req {
			t.Fatalf("%s decodes to %+v, %q; want %+v", again, back, reason, req)
		}
	})
}

// TestOnlySevenOperationsAreServed: the channel serves status, start, down, install-credential,
// exit, push-renewal and peers, and nothing else:
// every other conflux verb, and every anchorctl command conflux passes through, the realm's
// control commands among them, is refused as unknown, so nothing of either reaches the
// supervisor from a member.
func TestOnlySevenOperationsAreServed(t *testing.T) {
	if got := Ops(); !slices.Equal(got, []string{OpStatus, OpStart, OpDown, OpInstallCredential, OpExit, OpPushRenewal, OpPeers}) {
		t.Fatalf("the channel serves %q", got)
	}

	// What Decode serves is what Ops says: each is decoded, so an eighth served would be asked
	// after here.
	for _, op := range Ops() {
		in := `{"op":"` + op + `"}`
		switch op {
		case OpExit:
			in = `{"op":"exit","on":true}`
		case OpPushRenewal:
			in = `{"op":"push-renewal","renewal":{}}`
		}

		if req, reason := Decode(strings.NewReader(in)); reason != "" || req.Op != op {
			t.Errorf("%q is not served: %+v, %q", op, req, reason)
		}
	}

	for _, op := range []string{
		// conflux's own verbs
		"up", "proxy", "seed", "observe", "enrol", "renew", "install", "reset", "uninstall", "update",
		"cert", "serve", "inventory", "version", "help", "renewal",
		// anchorctl's, which conflux passes through
		"block", "unblock", "blocks", "taints", "subnets", "telemetry", "export", "stop",
		"restart", "anchorctl",
	} {
		if _, reason := Decode(strings.NewReader(`{"op":"` + op + `"}`)); reason != ReasonUnknown {
			t.Errorf("%q was answered %q, want %q", op, reason, ReasonUnknown)
		}
	}
}

// TestTheBSDsServeNoChannel: FreeBSD and OpenBSD have no channel to serve or to ask: no path, and
// Listen refuses there (listen_none.go). A control.
func TestTheBSDsServeNoChannel(t *testing.T) {
	for _, goos := range []string{"freebsd", "openbsd"} {
		if p := PathFor(goos); p != "" {
			t.Errorf("%s serves the channel at %q", goos, p)
		}
	}

	if runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" {
		if _, err := Listen("/var/run/conflux/control.sock", "wheel"); !errors.Is(err, ErrNotServed) {
			t.Errorf("Listen = %v, want ErrNotServed", err)
		}
	}
}

// TestRequestsRedactTheirCredential: a request carries a credential -- the manifest, with the
// identity's seed in it -- which a request never prints, whatever the verb: %v, %+v, %s and %#v,
// as a log line or a test's failure would print it, and a verb meant for another type.
func TestRequestsRedactTheirCredential(t *testing.T) {
	const secret = "c2VlZCBvZiB0aGUgaWRlbnRpdHk="

	req := Request{Op: OpInstallCredential, Manifest: secret, UseExit: true, IPv4: "10.0.0.9"}

	for _, format := range []string{"%v", "%+v", "%s", "%#v", "%d", "%t", "%q", "%x"} {
		out := fmt.Sprintf(format, req)
		if strings.Contains(out, secret) || !strings.Contains(out, "redacted") || !strings.Contains(out, OpInstallCredential) {
			t.Errorf("%s prints %s", format, out)
		}

		if out := fmt.Sprintf(format, &req); strings.Contains(out, secret) {
			t.Errorf("%s of a pointer prints %s", format, out)
		}
	}

	// A pushed renewal carries the chain the anchor's credential is renewed with.
	push := Request{Op: OpPushRenewal, Renewal: `{"chain":"` + secret + `"}`}

	for _, format := range []string{"%v", "%+v", "%s", "%#v", "%q"} {
		if out := fmt.Sprintf(format, push); strings.Contains(out, secret) || !strings.Contains(out, "redacted") {
			t.Errorf("%s prints a pushed renewal as %s", format, out)
		}
	}
}

// TestARequestIsWrittenWithItsOperationsFieldsAlone: a request is written with the fields its
// operation takes and no others -- what Decode would refuse -- and exit's "on" always, false
// included, which it requires.
func TestARequestIsWrittenWithItsOperationsFieldsAlone(t *testing.T) {
	for req, want := range map[Request]string{
		{Op: OpStatus, Report: true, Manifest: "bQ==", On: true}:           `{"op":"status","report":true}`,
		{Op: OpStart, Manifest: "bQ==", UseExit: true}:                     `{"op":"start"}`,
		{Op: OpExit, IPv4: "10.0.0.9"}:                                     `{"on":false,"op":"exit"}`,
		{Op: OpInstallCredential, Manifest: "bQ==", On: true}:              `{"manifest":"bQ==","op":"install-credential"}`,
		{Op: OpPushRenewal, Renewal: `{"chain":"Yw=="}`, Manifest: "bQ=="}: `{"op":"push-renewal","renewal":{"chain":"Yw=="}}`,
		{Op: OpStatus, Renewal: `{"chain":"Yw=="}`}:                        `{"op":"status"}`,
		{Op: OpPeers, Report: true}:                                        `{"op":"peers"}`,
	} {
		got, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}

		if string(got) != want {
			t.Errorf("%s written as %s, want %s", req.Op, got, want)
		}

		if _, reason := Decode(bytes.NewReader(got)); reason != "" {
			t.Errorf("%s written as %s, which is refused %q", req.Op, got, reason)
		}
	}
}
