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
	"fmt"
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

	// OpInstallCredential replaces the identity the machine runs with one the app was issued,
	// and starts it.
	OpInstallCredential = "install-credential"

	// OpExit sets whether the machine sends its internet traffic over the overlay (--use-exit),
	// and restarts the anchor on it.
	OpExit = "exit"

	// OpPushRenewal installs a renewal of the credential the app renews (install-credential's
	// appRenewed), which the app had from the credential's issuer, on the running anchor.
	OpPushRenewal = "push-renewal"

	// OpPeers lists reachable peers eligible for data exchange (anchor's CanExchangeData filter).
	OpPeers = "peers"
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
	{OpInstallCredential, []string{"manifest", "useExit", "ipv4", "appRenewed"}},
	{OpExit, []string{"on"}},
	{OpPushRenewal, []string{"renewal"}},
	{OpPeers, nil},
}

// required are the fields an operation is refused without, as refused-malformed.
var required = map[string][]string{OpExit: {"on"}, OpPushRenewal: {"renewal"}}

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
	ReasonMalformed = "refused-malformed"  // not one JSON object with a string op, of at most MaxRequest bytes, with the fields it needs
	ReasonFailed    = "failed"             // a request the channel took that did not succeed; Detail says why

	// ReasonNotConfigured is a start refused because the machine has no configuration to start:
	// conflux is installed, and nothing has configured it yet.
	ReasonNotConfigured = "not-configured"

	// The reasons install-credential refuses a manifest, each before anything is stopped or
	// written: ReasonManifest, one that is not an anchor manifest this conflux starts, or has
	// expired; ReasonTaints, taints conflux will not put the machine in; ReasonTree, one that
	// renews somewhere, or by a scheme, conflux cannot renew it.
	ReasonManifest = "refused-manifest"
	ReasonTaints   = "refused-taints"
	ReasonTree     = "refused-tree"

	// ReasonAdminOwned refuses to change a configuration an administrator installed -- the
	// machine is a conflux node already -- or a credential with no configuration beside it.
	ReasonAdminOwned = "refused-admin-owned"

	// The reasons push-renewal refuses a renewal, the machine's credential left as it was:
	// ReasonNotAppRenewed, a credential conflux renews itself, which nothing from outside
	// replaces; ReasonChain, a chain that is no renewal of the credential held -- unreadable,
	// expired, expiring before the chain anchor last took, or one the anchor refuses for another
	// AnchorID, other taints or another tree.
	ReasonNotAppRenewed = "refused-not-app-renewed"
	ReasonChain         = "refused-chain"

	// ReasonBusy is a push-renewal that met another still under way, its start included: nothing
	// was asked or written, and it is pushed again once the other is answered.
	ReasonBusy = "refused-busy"
)

// Request is one request, as Decode reads it.
type Request struct {
	Op string `json:"op"`

	// Report asks status and start for the report root's `conflux status` prints, besides the
	// fields: what a member's conflux status prints. An app has no use for it.
	Report bool `json:"report,omitempty"`

	// Manifest is install-credential's credential: the anchor manifest, base64, as its issuer
	// answered it. It is the request's secret -- the identity's seed is in it -- so String and
	// GoString never print it. UseExit (--use-exit) and IPv4 (--ipv4) are the two settings
	// install-credential takes beside it, and AppRenewed says the credential is the app's to
	// renew, never conflux's.
	Manifest   string `json:"manifest,omitempty"`
	UseExit    bool   `json:"useExit,omitempty"`
	IPv4       string `json:"ipv4,omitempty"`
	AppRenewed bool   `json:"appRenewed,omitempty"`

	// On is exit's: whether the machine is to use an exit.
	On bool `json:"on,omitempty"`

	// Renewal is push-renewal's: the renew route's answer, as the app had it from the issuer --
	// one JSON object, kept as its text, compact -- whose chain, notAfter, bootstrap and
	// fallbackPeers conflux reads, and whose other fields it passes over. It carries the chain the
	// credential is renewed with, so String and GoString never print it.
	Renewal string `json:"renewal,omitempty"`
}

// MarshalJSON writes r as a request of its operation: op, and the fields it takes, exit's on
// and push-renewal's renewal always, since both operations are refused without them, and any
// other where it is set.
func (r Request) MarshalJSON() ([]byte, error) {
	fields, _ := takes(r.Op)

	m := make(map[string]any, 1+len(fields))
	m["op"] = r.Op

	for _, f := range fields {
		var v any

		switch f {
		case "report":
			v = r.Report
		case "manifest":
			v = r.Manifest
		case "useExit":
			v = r.UseExit
		case "ipv4":
			v = r.IPv4
		case "appRenewed":
			v = r.AppRenewed
		case "on":
			v = r.On
		case "renewal":
			if r.Renewal != "" {
				v = json.RawMessage(r.Renewal)
			} else {
				v = ""
			}
		}

		if slices.Contains(required[r.Op], f) || (v != false && v != "") {
			m[f] = v
		}
	}

	return json.Marshal(m)
}

// String is the request with its credential redacted, as %v and %+v print it.
func (r Request) String() string {
	manifest, renewal := "", ""
	if r.Manifest != "" {
		manifest = "<redacted>"
	}

	if r.Renewal != "" {
		renewal = "<redacted>"
	}

	return fmt.Sprintf("{Op:%s Report:%t Manifest:%s UseExit:%t IPv4:%s AppRenewed:%t On:%t Renewal:%s}",
		r.Op, r.Report, manifest, r.UseExit, r.IPv4, r.AppRenewed, r.On, renewal)
}

// GoString is String, as %#v prints it.
func (r Request) GoString() string { return "control.Request" + r.String() }

// Format prints the request as String does whatever the verb -- GoString for %#v -- so that no
// verb, one meant for another type included, prints its fields, and the credential among them,
// one by one.
func (r Request) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, r.GoString())

		return
	}

	_, _ = io.WriteString(f, r.String())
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

	op, ok := str(raw["op"])
	if !ok {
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

	for name, v := range raw {
		var ok bool

		switch name {
		case "report":
			req.Report, ok = boolean(v)
		case "useExit":
			req.UseExit, ok = boolean(v)
		case "manifest":
			req.Manifest, ok = str(v)
		case "ipv4":
			req.IPv4, ok = str(v)
		case "appRenewed":
			req.AppRenewed, ok = boolean(v)
		case "on":
			req.On, ok = boolean(v)
		case "renewal":
			req.Renewal, ok = obj(v)
		default:
			ok = name == "op"
		}

		if !ok {
			return Request{}, ReasonMalformed
		}
	}

	for _, f := range required[op] {
		if _, ok := raw[f]; !ok {
			return Request{}, ReasonMalformed
		}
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

// str is v as a JSON string, and whether it is one: null is not.
func str(v json.RawMessage) (string, bool) {
	var s string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
		return "", false
	}

	return s, true
}

// obj is v as a JSON object, written as encoding/json writes one -- compact, and escaped for
// HTML, so that a request decoded and written again is read as the same -- and whether it is
// one: null is not.
func obj(v json.RawMessage) (string, bool) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, v); err != nil || compact.Len() == 0 || compact.Bytes()[0] != '{' {
		return "", false
	}

	// json.HTMLEscape only changes '<', '>', '&', and UTF-8 U+2028/U+2029 (both start with 0xe2).
	if !bytes.ContainsAny(compact.Bytes(), "<>&") && bytes.IndexByte(compact.Bytes(), 0xe2) < 0 {
		return compact.String(), true
	}

	var escaped bytes.Buffer
	json.HTMLEscape(&escaped, compact.Bytes())

	return escaped.String(), true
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
