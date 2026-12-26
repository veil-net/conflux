// Package enrol gets a credential and keeps it current.
//
// One call gets everything: POST /ghosts/alpha takes the taints to put the anchor in,
// needs no account, and answers with a base64 anchor manifest carrying an identity, a
// realm root, a credential chain committing to those taints, a bootstrap list and
// where to renew. Nothing is stored on the server -- the response is the only copy in
// existence -- so the single most important property of this package is that it enrols
// exactly once, when there is no manifest on disk, and never as a fallback for anything.
//
// The manifest format is anchor's (cmd/anchorctl/manifest.go, anchorManifest). An
// issuer adds where to renew -- renewalUrl, and for a guardian renewalAuth and
// renewalSecret -- which anchor carries and ignores. An issuer that does not renew,
// like traveller for its own ghost realm nodes, adds none of them; see Renews.
package enrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
)

// ManifestTime is the timestamp layout the envelope uses on both sides of the
// wire: RFC3339 in UTC with the milliseconds always present, which is how anchor and
// the API write one. anchor never reads them back; conflux does, and writes what it
// renews in the same form so the document stays one shape.
const ManifestTime = "2006-01-02T15:04:05.000Z"

// FormatVersion is the only envelope version this build understands. anchor
// compares it for equality rather than negotiating, and so does conflux: a shape
// change is a coordinated release, not something to sniff at.
const FormatVersion = 1

// Manifest is a parsed envelope that has not forgotten anything.
//
// Held as raw JSON rather than a struct, and that is the load-bearing decision. The
// document carries fields conflux has no opinion about -- genesis, relay, realm, and
// whatever an issuer adds next -- and anchor reads most of them even
// though conflux does not. Round-tripping through a struct with only the known
// fields would delete the rest on the first renewal, and the anchor would come back
// after the next reboot without them.
type Manifest struct {
	raw map[string]json.RawMessage
}

// Decode parses an envelope and checks it is a document anchor will start from: the
// encoding, the version, the kind and the three fields anchorctl requires, refused
// here with conflux's words rather than a child process's.
func Decode(env config.Envelope) (*Manifest, error) {
	b := make([]byte, base64.StdEncoding.DecodedLen(len(env)))
	n, err := base64.StdEncoding.Decode(b, env)
	if err != nil {
		return nil, fmt.Errorf("the stored credential is not base64: %w", err)
	}
	b = b[:n]

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("the stored credential is not a JSON document: %w", err)
	}

	if err := spelledOnce(raw); err != nil {
		return nil, err
	}

	m := &Manifest{raw: raw}

	version, err := m.int("formatVersion")
	if err != nil {
		return nil, err
	}

	if version != FormatVersion {
		return nil, fmt.Errorf(
			"the credential is format version %d and this conflux understands %d; upgrade conflux",
			version, FormatVersion)
	}

	kind, err := m.string("kind")
	if err != nil {
		return nil, err
	}

	if kind != "anchor" {
		return nil, fmt.Errorf(
			"the credential is a %q manifest, not an anchor one: a realm manifest mints anchors and does not start one",
			kind)
	}

	for _, field := range []string{"identity", "genesis", "chain"} {
		if v, _ := m.string(field); strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("the credential carries no %s, so an anchor cannot be built from it", field)
		}
	}

	if err := m.checkKnownFieldTypes(); err != nil {
		return nil, err
	}

	return m, nil
}

// anchorFields is every field anchorctl reads of an anchor manifest, spelled as it writes them
// (anchor's cmd/anchorctl/manifest.go, anchorManifest).
var anchorFields = []string{
	"bootstrap", "chain", "exit", "export", "fallbackAfter", "fallbackDomain", "fallbackListen",
	"fallbackPath", "fallbackPeers", "formatVersion", "gateway", "genesis", "identity", "issuedAt",
	"kind", "lanDiscovery", "listenPort", "notAfter", "outboundOnly", "realm", "relay", "release",
	"severedAt", "taints", "useExit",
}

var exactAnchorField = func() map[string]bool {
	m := make(map[string]bool, len(anchorFields))
	for _, f := range anchorFields {
		m[f] = true
	}

	return m
}()

// spelledOnce refuses a document that anchorctl would read otherwise than conflux does.
// encoding/json matches a struct's fields without regard to case, folding ſ to s and K to k, as
// anchorctl decodes a manifest, where conflux reads each field by its exact name: a key that
// folds to one of anchor's fields without being it would be read by anchorctl and passed over
// by every check conflux makes. Two keys that fold together are refused by this alone, since one
// of them is not anchor's spelling; anchor reads neither of two that are none of its fields, and
// conflux reads each by its exact name. Keys are taken in lexicographic order when any fails,
// so the one named is the same each time.
func spelledOnce(raw map[string]json.RawMessage) error {
	var badKey, badField string

	for k := range raw {
		if exactAnchorField[k] {
			continue
		}

		for _, f := range anchorFields {
			if strings.EqualFold(k, f) {
				if badKey == "" || k < badKey {
					badKey, badField = k, f
				}

				break
			}
		}
	}

	if badKey != "" {
		return fmt.Errorf("the credential carries %q, which anchor reads as %q: it is written %q or not at all", badKey, badField, badField)
	}

	return nil
}

// checkKnownFieldTypes verifies that any present, non-null anchor or conflux field in the
// manifest carries the JSON type anchorctl and conflux expect, rather than letting a wrong
// type pass Decode and silently read as zero/empty or fail later at anchord startup.
func (m *Manifest) checkKnownFieldTypes() error {
	for _, name := range []string{"taints", "bootstrap", "fallbackPeers"} {
		if v, ok := m.Raw(name); ok {
			var s []string
			if err := json.Unmarshal(v, &s); err != nil {
				return fmt.Errorf("the credential's %s field must be a list of strings: %w", name, err)
			}
		}
	}

	if v, ok := m.Raw("listenPort"); ok {
		var p uint16
		if err := json.Unmarshal(v, &p); err != nil {
			return fmt.Errorf("the credential's listenPort field must be an integer in 0..65535: %w", err)
		}
	}

	for _, name := range []string{"exit", "gateway", "outboundOnly", "useExit", "relay", "lanDiscovery", "dataNode"} {
		if v, ok := m.Raw(name); ok {
			var b bool
			if err := json.Unmarshal(v, &b); err != nil {
				return fmt.Errorf("the credential's %s field must be a boolean: %w", name, err)
			}
		}
	}

	for _, name := range []string{
		"realm", "notAfter", "severedAt", "issuedAt",
		"fallbackListen", "fallbackDomain", "fallbackPath", "fallbackAfter",
		"renewalUrl", "renewalAuth", "renewalSecret", "ipv4",
	} {
		if v, ok := m.Raw(name); ok {
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return fmt.Errorf("the credential's %s field must be a string: %w", name, err)
			}
		}
	}

	return nil
}

// Encode renders it back to an envelope. Key order is not preserved and does not
// matter: every reader on both sides looks fields up by name.
func (m *Manifest) Encode() (config.Envelope, error) {
	b, err := json.Marshal(m.raw)
	if err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}

	env := make(config.Envelope, base64.StdEncoding.EncodedLen(len(b)))
	base64.StdEncoding.Encode(env, b)

	return env, nil
}

// NotAfter is when the credential stops verifying. Zero if the document does not
// say, which callers treat as "renew now" rather than "never expires".
func (m *Manifest) NotAfter() time.Time { return m.time("notAfter") }

// IssuedAt is when the chain the document holds was issued, as far as conflux
// observed it, and the other end of the window the renewal timer divides.
func (m *Manifest) IssuedAt() time.Time { return m.time("issuedAt") }

// RenewalURL is where to ask for the next chain. Taken from the document rather
// than composed from a constant, so whatever issued a credential is what is asked
// to renew it.
func (m *Manifest) RenewalURL() string {
	s, _ := m.string("renewalUrl")

	return s
}

// Taints are the compartments the credential grants, as the issuer wrote them beside
// it. The chain commits only to a digest of the set, so this is the one place the names
// can be read; anchorctl starts the anchor under them (conflux types no -taints), and
// every renewal restates them.
func (m *Manifest) Taints() []string {
	var out []string

	if v, ok := m.raw["taints"]; ok {
		_ = json.Unmarshal(v, &out)
	}

	return out
}

// Alpha reports whether the document is a public alpha credential: one that renews,
// with no bearer to renew it -- renewalAuth absent or "anchor-id", the rule Auth reads.
// A guardian's carries "node-secret", and anchor's own format and a fixed-term node's
// carry no renewal fields at all.
func (m *Manifest) Alpha() bool {
	scheme := m.RenewalAuth()

	return m.Renews() && (scheme == "" || scheme == AuthAnchorID)
}

// CheckTaints refuses a machine whose configured taints are not the ones its
// credential grants, which anchor would refuse to start anyway, with less to say.
//
// want empty means nothing was asked for, and adopts the grant. Sets are compared as
// sets: anchor sorts and collapses the names before it derives anything from them.
//
// An alpha credential granting none is refused whatever is wanted. It is the realm's
// shared compartment, which conflux never puts a machine in -- in practice an identity
// enrolled before alpha granted taints, which no renewal can move.
func (m *Manifest) CheckTaints(want []string) error {
	granted := m.Taints()
	commons := len(granted) == 0 && m.Alpha()

	if !commons && (len(want) == 0 || sameSet(granted, want)) {
		return nil
	}

	return &TaintsError{Granted: granted, Wanted: want, Alpha: m.Alpha()}
}

// TaintsError is a machine configured for compartments its credential does not grant.
//
// Permanent: a credential's taints never change, renewal restates them, and anchor
// refuses a start under any others. The message says what does change them -- a new
// identity, in the compartments wanted.
type TaintsError struct {
	Granted, Wanted []string

	// Alpha is whether the credential came from the public alpha realm, which decides
	// how a new one is drawn.
	Alpha bool
}

func (e *TaintsError) Error() string {
	var b strings.Builder

	if len(e.Granted) == 0 {
		b.WriteString("this machine's credential grants no taints")
	} else {
		fmt.Fprintf(&b, "this machine's credential grants %s", quoteTaints(e.Granted))
	}

	if len(e.Wanted) > 0 && !sameSet(e.Granted, e.Wanted) {
		fmt.Fprintf(&b, ", and it is configured for %s", quoteTaints(e.Wanted))
	}

	b.WriteString(".\n")

	if e.Alpha && len(e.Granted) == 0 {
		b.WriteString("  It was enrolled before the alpha realm granted taints, so it sits in the realm's shared compartment.\n")
	}

	b.WriteString("  A credential's taints are its issuer's to grant and never change, so a different one is a new\n" +
		"  identity -- a new AnchorID and a new overlay address:\n\n" +
		"    conflux reset --yes\n")

	if !e.Alpha {
		b.WriteString("    conflux enrol --manifest FILE    (a credential its issuer granted in the taints you want)")

		return b.String()
	}

	taints := "TAINT"
	if len(e.Wanted) > 0 {
		quoted := make([]string, len(e.Wanted))
		for i, w := range e.Wanted {
			quoted[i] = config.ShellWord(w)
		}

		taints = strings.Join(quoted, " --taint ")
	}

	fmt.Fprintf(&b, "    conflux up --taint %s        (or conflux proxy ... --taint %s)", taints, taints)

	return b.String()
}

// quoteTaints renders a set for a message.
func quoteTaints(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strconv.Quote(n)
	}

	if len(q) == 1 {
		return "the taint " + q[0]
	}

	return "the taints " + strings.Join(q, ", ")
}

// sameSet reports whether two lists name the same set, repeats and order aside.
func sameSet(a, b []string) bool {
	if slices.Equal(a, b) {
		return true
	}

	in := func(set []string) map[string]bool {
		m := make(map[string]bool, len(set))
		for _, v := range set {
			m[v] = true
		}

		return m
	}

	return maps.Equal(in(a), in(b))
}

// IPv4 is an overlay address the issuer allocated, as a prefix.
//
// **Read once, by the import verb, and never on a start.** Guardian allocates
// addresses out of a range it keeps in a database, so the number has to travel
// somehow, and a field the operator can see in conflux.json afterwards beats a
// number retyped from a web page.
//
// The reason it is seeded rather than obeyed is the same one that makes conflux
// pass both exit flags explicitly instead of letting the manifest supply them: a
// document must not decide, on every start, what this machine does. The difference
// is what the two settings are. An exit flag makes a machine a route to the public
// internet for everybody else, so inheriting one silently is a change of role. An
// address grants nothing and reaches nobody -- and unlike an exit, an operator who
// disagrees with it can see it in the config file and change it, because conflux
// wrote it there once rather than re-reading it behind them.
//
// Empty when the issuer allocated none, which is every alpha document and is not an
// error: the v6 address is derived from the identity and needs no decision.
func (m *Manifest) IPv4() string {
	s, _ := m.string("ipv4")

	return s
}

// Holding is the anchor's identity with the realm and the tree it holds its credential in, as
// the document holds them: identity, realm and genesis. The identity is the secret itself, so
// this is to compare one credential's holding with another's, and never to print.
func (m *Manifest) Holding() [3]string {
	identity, _ := m.string("identity")
	realm, _ := m.string("realm")
	genesis, _ := m.string("genesis")

	return [3]string{identity, realm, genesis}
}

// Raw returns the raw JSON value of key when present and not JSON null.
func (m *Manifest) Raw(key string) (json.RawMessage, bool) {
	v, ok := m.raw[key]
	if !ok || len(v) == 0 || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		return nil, false
	}

	return v, true
}

// Export is the telemetry configuration the issuer suggested, as raw JSON, or nil when absent
// or JSON null.
//
// **Seeded at import and never obeyed at run time**, exactly like IPv4, and this
// is the field where that distinction was hardest to settle. The precedent cuts
// both ways and both halves of it are real.
//
// For carrying it: this document already decides how the machine runs -- its taints,
// whether it is an exit, the port it binds -- so a manifest configuring how it is
// observed is not a new kind of authority. And the alternative is worse in practice -- an operator who commissioned fifty
// nodes in a web UI would then have to type the same collector endpoint and a
// different per-node credential into fifty config files by hand, which is a
// procedure with a typo in it.
//
// Against: anchor's own proto calls Observability "the one interface here that
// tells the daemon to dial an arbitrary network address and ship it this realm's
// operational detail", and conflux refuses to inherit the exit flags for a reason
// that rhymes -- an anchor that became an internet exit because a document said so
// is the worst kind of surprise.
//
// What resolves it is *when* rather than *whether*. The exit flags are refused
// because they would be re-read on every start, so a document could keep deciding
// what this machine does for other people, indefinitely, behind an operator who
// never agreed. This is read once, by a person running a command, and written into
// conflux.json where that person can see it and change it -- and from then on the
// document is not consulted again. A suggestion at
// commissioning time is a different thing from a standing instruction, and the
// difference is the whole of why one is refused and this is not.
//
// Raw rather than parsed, because enrol knows nothing about the shape -- config
// owns it, and a second decoder here would be a second schema.
func (m *Manifest) Export() json.RawMessage {
	v, ok := m.Raw("export")
	if !ok {
		return nil
	}

	return v
}

// WithoutExport returns orig unchanged when the manifest carries no "export" field,
// otherwise a re-encoded envelope with "export" removed. anchorctl start and
// anchorctl observe -start apply any "export" block present in a stdin manifest via
// SetExport; conflux seeds "export" into conflux.json once at enrol and never obeys
// it at run time (or in ephemeral mode), so envelopes piped to anchorctl must omit
// it while manifest.b64 on disk stays intact.
func (m *Manifest) WithoutExport(orig config.Envelope) (config.Envelope, error) {
	if _, ok := m.raw["export"]; !ok {
		return orig, nil
	}

	next := &Manifest{raw: maps.Clone(m.raw)}
	delete(next.raw, "export")

	return next.Encode()
}

// Exit is whether the issuer commissioned this anchor as an internet exit.
//
// **Read to say so, and never obeyed.** conflux passes -serve-exit itself on every
// start, so no document can make this machine a route to the public internet for other
// people. `conflux enrol` reads it only to tell the person at the terminal that the
// `up` which follows needs --serve-exit to be what the issuer commissioned.
func (m *Manifest) Exit() bool {
	var exit bool

	if v, ok := m.raw["exit"]; ok {
		_ = json.Unmarshal(v, &exit)
	}

	return exit
}

// Gateway is whether the issuer commissioned this anchor in forward-only gateway mode.
//
// **Read to say so, and never obeyed**, like Exit: conflux passes -gateway itself on
// every start, and `conflux enrol` reads it only to print the matching `Next:` command.
func (m *Manifest) Gateway() bool {
	var gateway bool

	if v, ok := m.raw["gateway"]; ok {
		_ = json.Unmarshal(v, &gateway)
	}

	return gateway
}

// OutboundOnly is whether the issuer commissioned outbound-only endpoint lockdown.
//
// **Read to say so, and never obeyed**, like Exit and Gateway: conflux passes -outbound-only
// itself on every start, and `conflux enrol` reads it only to print a hint.
func (m *Manifest) OutboundOnly() bool {
	var out bool

	if v, ok := m.raw["outboundOnly"]; ok {
		_ = json.Unmarshal(v, &out)
	}

	return out
}

// DataNode is whether the issuer hinted that this machine should run a PQC RAID DataNode.
// Like OutboundOnly, it is read only to print a hint in `conflux enrol` and never auto-enabled.
func (m *Manifest) DataNode() bool {
	var out bool

	if v, ok := m.raw["dataNode"]; ok {
		_ = json.Unmarshal(v, &out)
	}

	return out
}

// FallbackPeers is the stream-fallback peer list the issuer supplied.
func (m *Manifest) FallbackPeers() []string {
	var out []string

	if v, ok := m.raw["fallbackPeers"]; ok {
		_ = json.Unmarshal(v, &out)
	}

	return out
}

// FallbackListen is the TCP address for the stream-fallback listener suggested by
// the issuer (seeded once at `conflux enrol`, never obeyed behind conflux.json).
func (m *Manifest) FallbackListen() string {
	s, _ := m.string("fallbackListen")

	return s
}

// FallbackDomain is the ACME domain for the stream-fallback listener suggested by
// the issuer (seeded once at `conflux enrol`).
func (m *Manifest) FallbackDomain() string {
	s, _ := m.string("fallbackDomain")

	return s
}

// FallbackPath is the Carrier B HTTP path suggested by the issuer (seeded once at
// `conflux enrol`).
func (m *Manifest) FallbackPath() string {
	s, _ := m.string("fallbackPath")

	return s
}

// FallbackAfter is the UDP fallback delay duration string suggested by the issuer
// (seeded once at `conflux enrol`).
func (m *Manifest) FallbackAfter() string {
	s, _ := m.string("fallbackAfter")

	return s
}

// ListenPort is the UDP port the issuer listed this anchor at, which anchor binds when
// conflux.json names none, or 0 when the document names none or there is no document (a nil
// m, before there is a credential).
//
// Read for two reasons: a port below 1024 is one only a privileged process may bind on most
// of the systems conflux runs on, and the supervisor gives anchord what its port needs before
// anchord starts; and a seed is found at its port, so it needs one that stays.
func (m *Manifest) ListenPort() int {
	if m == nil {
		return 0
	}

	n, err := m.int("listenPort")
	if err != nil || n < 0 || n > 65535 {
		return 0
	}

	return n
}

// Bootstrap is the peer list the issuer supplied.
func (m *Manifest) Bootstrap() []string {
	var out []string

	if v, ok := m.raw["bootstrap"]; ok {
		_ = json.Unmarshal(v, &out)
	}

	return out
}

// WithRenewal splices a renewal into the document: the chain, when it expires, when it
// was received, the issuer's bootstrap list when the answer carried one, and fallbackPeers
// when the answer carried one (or cleared it with an explicit empty list) -- and nothing
// else, but for `severedAt`, which goes. The taints stay: the renewal restated
// them. `severedAt` is anchorctl's note, made when it minted the document, of when the
// chain above the old credential lapsed; a renewal answers with no such date for the new
// one, and nothing reads it to start, so it is dropped rather than left describing a chain
// the machine no longer holds.
//
// This has to happen on every successful renewal, not just the hot install into the
// running anchor. `anchorctl renew` swaps the chain in memory; if the document on
// disk still holds the old one, the next reboot starts from a stale chain -- and if
// the machine was off for longer than the original window, from an expired one, at
// a moment when nobody is watching. The bootstrap list reaches the anchor only this
// way: renew carries a chain and nothing else, so the list is the next start's.
//
// issuedAt moves with the chain because the window is measured from it. Left at the
// enrolment, every renewal would widen the window the next start divides, and the
// credential would read as due ever earlier in its life.
//
// r.Chain is the raw credential bytes. The API sends base64 and this stores base64,
// while anchorctl renew -cred - (and observe -cred -) reads raw bytes on stdin, so
// exactly one of the two call sites decodes and it is not this one.
//
// The result is a copy, so a caller whose write of it fails still holds the
// document the running anchor was started from.
func (m *Manifest) WithRenewal(r Renewal, issuedAt time.Time) (*Manifest, error) {
	next := &Manifest{raw: maps.Clone(m.raw)}

	next.raw["chain"] = json.RawMessage(strconv.Quote(base64.StdEncoding.EncodeToString(r.Chain)))
	next.raw["notAfter"] = json.RawMessage(strconv.Quote(r.NotAfter.UTC().Format(ManifestTime)))
	next.raw["issuedAt"] = json.RawMessage(strconv.Quote(issuedAt.UTC().Format(ManifestTime)))

	if len(r.Bootstrap) > 0 {
		b, err := json.Marshal(r.Bootstrap)
		if err != nil {
			return nil, err
		}

		next.raw["bootstrap"] = b
	}

	if r.FallbackPeers != nil {
		if len(*r.FallbackPeers) > 0 {
			b, err := json.Marshal(*r.FallbackPeers)
			if err != nil {
				return nil, err
			}

			next.raw["fallbackPeers"] = b
		} else {
			delete(next.raw, "fallbackPeers")
		}
	}

	delete(next.raw, "severedAt")

	return next, nil
}

// WithNotAfter is m expiring at notAfter, and otherwise as it is: the expiry anchor reads in the
// chain, recorded over the word of the renewal that brought it.
func (m *Manifest) WithNotAfter(notAfter time.Time) *Manifest {
	next := &Manifest{raw: maps.Clone(m.raw)}
	next.raw["notAfter"] = json.RawMessage(strconv.Quote(notAfter.UTC().Format(ManifestTime)))

	return next
}

// Holds says whether chain is the one m carries, by its digest: a renewal pushed again.
func (m *Manifest) Holds(chain []byte) bool {
	held := m.ChainDigest()

	return held != "" && held == ChainDigest(chain)
}

// ChainDigest is the digest a chain is recorded by (config.State's ChainTaken): SHA-256, in
// hex.
func ChainDigest(chain []byte) string {
	sum := sha256.Sum256(chain)

	return hex.EncodeToString(sum[:])
}

// ChainDigest is the digest of the chain m carries, empty where it carries none that decodes.
func (m *Manifest) ChainDigest() string {
	s, err := m.string("chain")
	if err != nil {
		return ""
	}

	chain, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return ""
	}

	return ChainDigest(chain)
}

func (m *Manifest) string(key string) (string, error) {
	v, ok := m.raw[key]
	if !ok {
		return "", fmt.Errorf("the credential has no %q field", key)
	}

	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", fmt.Errorf("the credential's %q is not a string: %w", key, err)
	}

	return s, nil
}

func (m *Manifest) int(key string) (int, error) {
	v, ok := m.raw[key]
	if !ok {
		return 0, fmt.Errorf("the credential has no %q field", key)
	}

	var n int
	if err := json.Unmarshal(v, &n); err != nil {
		return 0, fmt.Errorf("the credential's %q is not a number: %w", key, err)
	}

	return n, nil
}

// time parses one of the document's timestamps: RFC3339, which covers the
// milliseconds anchor writes and an issuer that leaves them out. An unparseable or
// absent value is the zero time.
func (m *Manifest) time(key string) time.Time {
	s, err := m.string(key)
	if err != nil {
		return time.Time{}
	}

	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}

	return t.UTC()
}

// String keeps the identity out of fmt, the way Envelope's does. Value receiver so
// formatting *m by value redacts just as formatting m does.
func (Manifest) String() string { return "<anchor manifest, redacted>" }

// GoString covers %#v, which String does not and which would otherwise print the raw
// document, seed and bearer included.
func (Manifest) GoString() string { return "<anchor manifest, redacted>" }
