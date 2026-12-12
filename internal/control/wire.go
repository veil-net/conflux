// Package control is the supervisor's control channel: the requests members of the control
// group may make of `conflux serve`, how they are read and answered, and where. One request per
// connection, one JSON object at most MaxRequest bytes long, read strictly -- an operation, the
// fields it takes and nothing else -- and one JSON answer, after which the connection is closed.
// docs/control.md is the contract.
package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
)

// MaxRequest is the most of a request the channel reads. A request is a handful of words and,
// with a credential, a few kilobytes; one that has not ended by here is refused.
const MaxRequest = 64 << 10

// The operations the channel serves.
const (
	OpStatus = "status" // what the machine's anchor is doing (Status)
	OpStart  = "start"  // start the configured anchor, and keep it started across restarts
	OpDown   = "down"   // stop the anchor, keep the supervisor serving, and keep it stopped
)

// operations are the operations the channel serves, each with the fields it takes, op aside: the
// one list Decode serves from and Ops reports.
var operations = []struct {
	op     string
	fields []string
}{
	{OpStatus, []string{"report"}},
	{OpStart, []string{"report"}},
	{OpDown, nil},
}

// Ops are the operations the channel serves.
func Ops() []string {
	ops := make([]string, len(operations))
	for i, o := range operations {
		ops[i] = o.op
	}

	return ops
}

// takes is the fields op takes, and whether the channel serves op.
func takes(op string) ([]string, bool) {
	for _, o := range operations {
		if o.op == op {
			return o.fields, true
		}
	}

	return nil, false
}

// The reasons a request is refused or fails: fixed codes, never sentences. An app turns them into
// its own words; Detail is for a person at a terminal.
const (
	ReasonNotMember = "refused-not-member" // the caller is not root, SYSTEM or in the control group
	ReasonUnknown   = "refused-unknown"    // an operation the channel does not serve, or a field it does not take
	ReasonMalformed = "refused-malformed"  // not one JSON object with a string op, of at most MaxRequest bytes
	ReasonFailed    = "failed"             // a request the channel took that did not succeed; Detail says why

	// ReasonNotConfigured is a start refused because the machine has no configuration to start:
	// conflux is installed, and nothing has configured it yet.
	ReasonNotConfigured = "not-configured"
)

// Request is one request, as Decode reads it.
type Request struct {
	Op string `json:"op"`

	// Report asks status and start for the report root's `conflux status` prints, besides the
	// fields: what a member's conflux status prints. An app has no use for it.
	Report bool `json:"report,omitempty"`
}

// Decode reads one request from r, no more than MaxRequest bytes of it, and returns it, or the
// reason it is refused (ReasonUnknown, ReasonMalformed) and no request. What follows the object
// is not read: the answer comes next, and the connection ends with it.
func Decode(r io.Reader) (Request, string) {
	dec := json.NewDecoder(io.LimitReader(r, MaxRequest))

	raw, err := object(dec)
	if err != nil {
		return Request{}, ReasonMalformed
	}

	var op string
	if v := raw["op"]; len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &op) != nil {
		return Request{}, ReasonMalformed
	}

	fields, ok := takes(op)
	if !ok {
		return Request{}, ReasonUnknown
	}

	// Every name before any value, so a request with both a field the operation does not take and
	// a value of the wrong type is refused for the same reason whichever the map gives first.
	for name := range raw {
		if name != "op" && !slices.Contains(fields, name) {
			return Request{}, ReasonUnknown
		}
	}

	req := Request{Op: op}

	if v, ok := raw["report"]; ok {
		b, ok := boolean(v)
		if !ok {
			return Request{}, ReasonMalformed
		}

		req.Report = b
	}

	return req, ""
}

// object reads one JSON object whose every key is a string named once, and returns its values,
// each as it was written.
func object(dec *json.Decoder) (map[string]json.RawMessage, error) {
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not an object")
	}

	raw := map[string]json.RawMessage{}

	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}

		key, ok := t.(string)
		if !ok {
			return nil, errors.New("a key that is not a string")
		}

		if _, dup := raw[key]; dup {
			return nil, errors.New("a key named twice")
		}

		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}

		raw[key] = v
	}

	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errors.New("an object that does not end")
	}

	return raw, nil
}

// boolean is v as a JSON true or false, and whether it is one: null is neither.
func boolean(v json.RawMessage) (b, ok bool) {
	switch {
	case bytes.Equal(v, []byte("true")):
		return true, true
	case bytes.Equal(v, []byte("false")):
		return false, true
	}

	return false, false
}
