package control

import (
	"bytes"
	"encoding/json"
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
		{`["status"]`, ReasonMalformed},
		{`"status"`, ReasonMalformed},
		{`{"op":"status"`, ReasonMalformed},
		{``, ReasonMalformed},
		{`{"op":"status","report":true}` + strings.Repeat(" ", 1), ""},
		{`{"op":"status","pad":"` + strings.Repeat("a", MaxRequest) + `"}`, ReasonMalformed},
	} {
		req, reason := Decode(strings.NewReader(c.in))
		if reason != c.reason {
			t.Errorf("%.60q: reason %q, want %q (request %+v)", c.in, reason, c.reason, req)
		}

		if reason != "" && req != (Request{}) {
			t.Errorf("%.60q is refused and still decoded to %+v", c.in, req)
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
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)

		req, reason := Decode(r)

		if read := len(in) - r.Len(); read > MaxRequest+1 {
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

		if back, reason := Decode(bytes.NewReader(again)); reason != "" || back != req {
			t.Fatalf("%s decodes to %+v, %q; want %+v", again, back, reason, req)
		}
	})
}
