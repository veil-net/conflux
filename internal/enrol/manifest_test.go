package enrol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
)

// alphaTaint is the taint alphaDocument was enrolled in.
const alphaTaint = "brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"

// alphaDocument is the shape POST /ghosts/alpha returns for {"taints": [alphaTaint]},
// field for field and in the order the live API sends them. The key material is made up.
const alphaDocument = `{
  "formatVersion": 1,
  "kind": "anchor",
  "realm": "8f3a1c04be77d2e5aa",
  "genesis": "0011223344556677",
  "identity": "aabbccddeeff00112233445566778899",
  "chain": "Y2hhaW4tdmVyc2lvbi1vbmU=",
  "notAfter": "2026-10-06T04:12:00.000Z",
  "taints": ["brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"],
  "useExit": false,
  "bootstrap": ["anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@genesis.veilnet.com.au:4700"],
  "fallbackPeers": ["anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://genesis.veilnet.com.au:443"],
  "renewalUrl": "https://api.veilnet.com.au/ghosts/alpha/renew",
  "renewalAuth": "anchor-id",
  "issuedAt": "2026-09-06T04:12:00.000Z"
}`

func envelope(t *testing.T, doc string) config.Envelope {
	t.Helper()

	return config.Envelope(base64.StdEncoding.EncodeToString([]byte(doc)))
}

func TestDecodeAlpha(t *testing.T) {
	m, err := Decode(envelope(t, alphaDocument))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if got, want := m.NotAfter(), time.Date(2026, 10, 6, 4, 12, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("NotAfter() = %v, want %v", got, want)
	}

	if got, want := m.IssuedAt(), time.Date(2026, 9, 6, 4, 12, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("IssuedAt() = %v, want %v", got, want)
	}

	if got, want := m.RenewalURL(), "https://api.veilnet.com.au/ghosts/alpha/renew"; got != want {
		t.Errorf("RenewalURL() = %q, want %q", got, want)
	}

	if got := m.Taints(); len(got) != 1 || got[0] != alphaTaint {
		t.Errorf("Taints() = %v, want the one asked for, %q", got, alphaTaint)
	}

	if !m.Alpha() {
		t.Error("Alpha() = false for the alpha realm's document")
	}

	if got := m.Bootstrap(); len(got) != 1 {
		t.Errorf("Bootstrap() = %v, want the one entry", got)
	}
}

func TestDecodeRefusesWhitespaceRequiredFields(t *testing.T) {
	for _, field := range []string{"identity", "genesis", "chain"} {
		doc := strings.Replace(alphaDocument, `"`+field+`": "`, `"`+field+`": "   ", "_unused": "`, 1)
		if _, err := Decode(envelope(t, doc)); err == nil {
			t.Errorf("Decode accepted whitespace-only %s", field)
		}
	}
}

// TestWithRenewalIsLossless is the most important test here.
//
// A renewal rewrites the document on disk. If the rewrite went through a struct
// holding only the fields conflux models, it would silently drop genesis, realm,
// taints and renewalAuth -- and the anchor would come back after the next reboot
// unable to start, days later, with nothing pointing at the renewal that caused it.
func TestWithRenewalIsLossless(t *testing.T) {
	m, err := Decode(envelope(t, alphaDocument))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	r := Renewal{
		Chain:     []byte("a freshly signed credential chain"),
		NotAfter:  time.Date(2026, 10, 26, 4, 12, 0, 0, time.UTC),
		Bootstrap: []string{bootNode, bootAPI},
	}
	received := time.Date(2026, 9, 26, 4, 12, 0, 0, time.UTC)

	next, err := m.WithRenewal(r, received)
	if err != nil {
		t.Fatalf("WithRenewal: %v", err)
	}

	// The original is untouched: a caller whose write fails still holds it.
	if !m.NotAfter().Equal(time.Date(2026, 10, 6, 4, 12, 0, 0, time.UTC)) || len(m.Bootstrap()) != 1 {
		t.Errorf("WithRenewal changed the manifest it was called on: NotAfter() = %v", m.NotAfter())
	}

	env, err := next.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	before := decodeToMap(t, envelope(t, alphaDocument))
	after := decodeToMap(t, env)

	if len(before) != len(after) {
		t.Fatalf("the document has %d fields after a renewal and had %d before", len(after), len(before))
	}

	for k, want := range before {
		got, ok := after[k]
		if !ok {
			t.Errorf("field %q was dropped by the renewal", k)

			continue
		}

		switch k {
		case "chain", "notAfter", "issuedAt", "bootstrap":
			continue // the four that are meant to change
		}

		if string(got) != string(want) {
			t.Errorf("field %q changed from %s to %s and should not have", k, want, got)
		}
	}

	// And the four that were meant to change did. issuedAt moves with the chain, so
	// the window the next start divides is the renewed credential's own.
	again, err := Decode(env)
	if err != nil {
		t.Fatalf("Decode after renewal: %v", err)
	}

	if got := again.NotAfter(); !got.Equal(r.NotAfter) {
		t.Errorf("NotAfter() = %v after renewal, want %v", got, r.NotAfter)
	}

	if got := again.IssuedAt(); !got.Equal(received) {
		t.Errorf("IssuedAt() = %v after renewal, want %v", got, received)
	}

	if got := again.Bootstrap(); len(got) != 2 || got[0] != bootNode || got[1] != bootAPI {
		t.Errorf("Bootstrap() = %v after renewal, want the issuer's fresh list", got)
	}

	var chain string
	if err := json.Unmarshal(after["chain"], &chain); err != nil {
		t.Fatalf("chain is not a string: %v", err)
	}

	raw, err := base64.StdEncoding.DecodeString(chain)
	if err != nil {
		t.Fatalf("chain is not base64: %v", err)
	}

	if string(raw) != string(r.Chain) {
		t.Errorf("chain = %q, want %q", raw, r.Chain)
	}
}

// TestWithRenewalKeepsTheBootstrapWhenNoneCame: an answer with no list conflux can use
// leaves the one the document has, rather than a machine with nowhere to start from.
func TestWithRenewalKeepsTheBootstrapWhenNoneCame(t *testing.T) {
	next, err := manifest(t, alphaDocument).WithRenewal(Renewal{Chain: []byte("c"), NotAfter: time.Now()}, time.Now())
	if err != nil {
		t.Fatalf("WithRenewal: %v", err)
	}

	if got := next.Bootstrap(); len(got) != 1 || got[0] != bootNode {
		t.Errorf("Bootstrap() = %v, want the document's own list kept", got)
	}
}

// TestAlpha is read off the document: a credential that renews with no bearer.
func TestAlpha(t *testing.T) {
	for name, tc := range map[string]struct {
		doc   string
		alpha bool
	}{
		"the alpha realm":          {alphaDocument, true},
		"alpha, no renewalAuth":    {withoutRenewalAuth, true},
		"a guardian":               {guardianDocument, false},
		"a ghost realm node":       {ghostNodeDocument, false},
		"anchor's own, no renewal": {withoutRenewalFields(t, alphaDocument), false},
	} {
		if got := manifest(t, tc.doc).Alpha(); got != tc.alpha {
			t.Errorf("%s: Alpha() = %v, want %v", name, got, tc.alpha)
		}
	}
}

// TestCheckTaints is the rule every start and every `up` holds a machine to: the
// taints it is configured for are the ones its credential grants, or it is refused --
// with a way out that fits who issued the credential.
func TestCheckTaints(t *testing.T) {
	commons := strings.Replace(alphaDocument, `["`+alphaTaint+`"]`, "[]", 1)
	two := strings.Replace(alphaDocument, `["`+alphaTaint+`"]`, `["office","lab"]`, 1)

	for name, tc := range map[string]struct {
		doc  string
		want []string
		ok   bool
		says []string
	}{
		"the granted set":              {alphaDocument, []string{alphaTaint}, true, nil},
		"the granted set, repeated":    {alphaDocument, []string{alphaTaint, alphaTaint}, true, nil},
		"a set in another order":       {two, []string{"lab", "office"}, true, nil},
		"nothing asked: adopt":         {alphaDocument, nil, true, nil},
		"another taint":                {alphaDocument, []string{"other"}, false, []string{`"other"`, "conflux reset --yes", "conflux up --taint other"}},
		"one of two":                   {two, []string{"office"}, false, []string{"conflux reset --yes"}},
		"alpha granting none":          {commons, []string{"office"}, false, []string{"before the alpha realm granted", "conflux up --taint office"}},
		"alpha granting none, unasked": {commons, nil, false, []string{"shared compartment", "--taint TAINT"}},
		"issued granting none":         {guardianDocument, nil, true, nil},
		"issued, another taint":        {guardianDocument, []string{"office"}, false, []string{"conflux reset --yes", "enrol --manifest"}},
		"a ghost node's own":           {ghostNodeDocument, []string{"au"}, true, nil},
	} {
		err := manifest(t, tc.doc).CheckTaints(tc.want)

		if tc.ok {
			if err != nil {
				t.Errorf("%s: refused: %v", name, err)
			}

			continue
		}

		var te *TaintsError
		if !errors.As(err, &te) {
			t.Errorf("%s: got %v, want a *TaintsError", name, err)

			continue
		}

		for _, s := range tc.says {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("%s: the refusal should say %q:\n%v", name, s, err)
			}
		}

		if te.Alpha && strings.Contains(err.Error(), "enrol --manifest") {
			t.Errorf("%s: an alpha machine was told to import a manifest:\n%v", name, err)
		}
	}
}

func TestTaintsErrorQuotesShellArgs(t *testing.T) {
	te := &TaintsError{
		Granted: []string{"office"},
		Wanted:  []string{"prod;id", "team$1"},
		Alpha:   true,
	}

	got := te.Error()
	wantUp := "conflux up --taint 'prod;id' --taint 'team$1'"
	wantProxy := "conflux proxy ... --taint 'prod;id' --taint 'team$1'"

	if !strings.Contains(got, wantUp) || !strings.Contains(got, wantProxy) {
		t.Errorf("TaintsError.Error() did not quote shell metacharacters:\n%s\nwant substrings:\n  %s\n  %s", got, wantUp, wantProxy)
	}
}

// TestUnknownFieldsSurvive is the same guarantee stated against a field that does
// not exist yet, which is the case that will actually happen.
func TestUnknownFieldsSurvive(t *testing.T) {
	doc := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==",` +
		`"notAfter":"2026-09-13T04:12:00.000Z","issuedAt":"2026-09-06T04:12:00.000Z",` +
		`"somethingTheAPIAddsNextYear":{"nested":[1,2,3]}}`

	m, err := Decode(envelope(t, doc))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	next, err := m.WithRenewal(Renewal{Chain: []byte("new"), NotAfter: time.Now()}, time.Now())
	if err != nil {
		t.Fatalf("WithRenewal: %v", err)
	}

	env, err := next.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	after := decodeToMap(t, env)

	got, ok := after["somethingTheAPIAddsNextYear"]
	if !ok {
		t.Fatal("an unknown field was dropped by a renewal")
	}

	if string(got) != `{"nested":[1,2,3]}` {
		t.Errorf("the unknown field came back as %s", got)
	}
}

// TestDecodeRefusals is anchorctl's own gate (checkEnvelope and loadAnchorManifest):
// standard base64, format version 1, kind anchor, and an identity, genesis and chain.
func TestDecodeRefusals(t *testing.T) {
	b64 := func(doc string) string { return base64.StdEncoding.EncodeToString([]byte(doc)) }
	whole := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ=="}`

	if _, err := Decode(config.Envelope(b64(whole))); err != nil {
		t.Fatalf("Decode refused a whole document: %v", err)
	}

	cases := map[string]string{
		"not base64":        "!!!!not base64!!!!",
		"unpadded base64":   base64.RawStdEncoding.EncodeToString([]byte(whole + " ")), // a length that pads
		"not json":          b64("hello"),
		"a realm manifest":  b64(`{"formatVersion":1,"kind":"realm","key":"aa"}`),
		"a future version":  b64(`{"formatVersion":2,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ=="}`),
		"no identity":       b64(`{"formatVersion":1,"kind":"anchor","genesis":"bb","chain":"YQ=="}`),
		"an empty identity": b64(`{"formatVersion":1,"kind":"anchor","identity":"","genesis":"bb","chain":"YQ=="}`),
		"no genesis":        b64(`{"formatVersion":1,"kind":"anchor","identity":"aa","chain":"YQ=="}`),
		"no chain":          b64(`{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb"}`),
		"no formatVersion":  b64(`{"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ=="}`),
		// What anchorctl, decoding without regard to case, reads where conflux reads nothing.
		"a field by another case": b64(`{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==","LISTENPORT":53}`),
		"a field folded":          b64(`{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==","liſtenPort":53}`),
		"a field twice":           b64(`{"formatVersion":1,"kind":"anchor","identity":"aa","Identity":"cc","genesis":"bb","chain":"YQ=="}`),
	}

	for why, env := range cases {
		if _, err := Decode(config.Envelope(env)); err == nil {
			t.Errorf("Decode accepted %s", why)
		}
	}

	// A field spelled otherwise is named, as a start refusing a stored credential says it.
	for why, key := range map[string]string{
		"a field by another case": "LISTENPORT", "a field folded": "liſtenPort", "a field twice": "Identity",
	} {
		if _, err := Decode(config.Envelope(cases[why])); err == nil || !strings.Contains(err.Error(), strconv.Quote(key)) {
			t.Errorf("%s: Decode answered %v, which does not name %q", why, err, key)
		}
	}
}

// TestEnvelopeRedacts is a guard on the type, not the logger: as long as Envelope
// has these methods, no %v anywhere can put an identity seed in a log file.
func TestEnvelopeRedacts(t *testing.T) {
	env := envelope(t, alphaDocument)

	if got := env.String(); got != "<anchor manifest, redacted>" {
		t.Errorf("Envelope.String() = %q", got)
	}

	m, err := Decode(env)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if got := m.String(); got != "<anchor manifest, redacted>" {
		t.Errorf("Manifest.String() = %q", got)
	}
}

func TestChainDigestTrimsWhitespace(t *testing.T) {
	padded := strings.Replace(alphaDocument, `"chain": "Y2hhaW4tdmVyc2lvbi1vbmU="`, `"chain": " Y2hhaW4tdmVyc2lvbi1vbmU=\n"`, 1)
	m := manifest(t, padded)

	want := ChainDigest([]byte("chain-version-one"))
	if got := m.ChainDigest(); got != want {
		t.Errorf("ChainDigest() = %q, want %q", got, want)
	}
	if !m.Holds([]byte("chain-version-one")) {
		t.Error("Holds() = false for a chain with surrounding whitespace")
	}
}

func TestManifestGatewayAndFallbackFields(t *testing.T) {
	const peer1 = "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://seed1.example:443"
	const peer2 = "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@https://seed2.example/anchor"

	doc := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==",` +
		`"notAfter":"2126-09-13T04:12:00.000Z","issuedAt":"2026-09-06T04:12:00.000Z",` +
		`"exit":true,"gateway":true,"relay":true,` +
		`"fallbackPeers":["` + peer1 + `"],` +
		`"fallbackListen":":443","fallbackDomain":"gn1.veilnet.org","fallbackPath":"/fb","fallbackAfter":"15s"}`

	m := manifest(t, doc)
	if !m.Exit() || !m.Gateway() {
		t.Fatalf("flags = exit:%v gateway:%v", m.Exit(), m.Gateway())
	}
	if got := m.FallbackPeers(); len(got) != 1 || got[0] != peer1 {
		t.Errorf("FallbackPeers = %v, want [%s]", got, peer1)
	}
	if m.FallbackListen() != ":443" || m.FallbackDomain() != "gn1.veilnet.org" ||
		m.FallbackPath() != "/fb" || m.FallbackAfter() != "15s" {
		t.Errorf("fallback listener = %q %q %q %q", m.FallbackListen(), m.FallbackDomain(), m.FallbackPath(), m.FallbackAfter())
	}

	// Renewal with nil FallbackPeers preserves existing fallbackPeers.
	kept, err := m.WithRenewal(Renewal{Chain: []byte("new"), NotAfter: time.Now()}, time.Now())
	if err != nil {
		t.Fatalf("WithRenewal(nil): %v", err)
	}
	if got := kept.FallbackPeers(); len(got) != 1 || got[0] != peer1 {
		t.Errorf("nil FallbackPeers overwrote list: %v", got)
	}

	// Renewal with a fresh list replaces fallbackPeers.
	fresh := []string{peer2}
	updated, err := m.WithRenewal(Renewal{Chain: []byte("new"), NotAfter: time.Now(), FallbackPeers: &fresh}, time.Now())
	if err != nil {
		t.Fatalf("WithRenewal(fresh): %v", err)
	}
	if got := updated.FallbackPeers(); len(got) != 1 || got[0] != peer2 {
		t.Errorf("updated FallbackPeers = %v, want [%s]", got, peer2)
	}

	// Renewal with an explicit empty slice clears fallbackPeers.
	empty := []string{}
	cleared, err := m.WithRenewal(Renewal{Chain: []byte("new"), NotAfter: time.Now(), FallbackPeers: &empty}, time.Now())
	if err != nil {
		t.Fatalf("WithRenewal(empty): %v", err)
	}
	if got := cleared.FallbackPeers(); len(got) != 0 {
		t.Errorf("cleared FallbackPeers = %v, want empty", got)
	}
}

func TestManifestWithoutExport(t *testing.T) {
	plainEnv := config.Envelope(base64.StdEncoding.EncodeToString([]byte(
		`{"formatVersion":1,"kind":"anchor","identity":"id","genesis":"gen","chain":"ch"}`)))
	plain, err := Decode(plainEnv)
	if err != nil {
		t.Fatal(err)
	}

	got, err := plain.WithoutExport(plainEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plainEnv) {
		t.Fatalf("WithoutExport changed a manifest with no export field")
	}

	withExpEnv := config.Envelope(base64.StdEncoding.EncodeToString([]byte(
		`{"formatVersion":1,"kind":"anchor","identity":"id","genesis":"gen","chain":"ch","taints":["a"],"export":{"enabled":true,"endpoint":"c:4317","metrics":true}}`)))
	withExp, err := Decode(withExpEnv)
	if err != nil {
		t.Fatal(err)
	}

	stripped, err := withExp.WithoutExport(withExpEnv)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decode(stripped)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Export() != nil {
		t.Errorf("WithoutExport kept export: %s", dec.Export())
	}
	if got := dec.Taints(); len(got) != 1 || got[0] != "a" {
		t.Errorf("WithoutExport lost taints: %v", got)
	}
	if withExp.Export() == nil {
		t.Errorf("WithoutExport mutated the original Manifest")
	}

	nullExpEnv := config.Envelope(base64.StdEncoding.EncodeToString([]byte(
		`{"formatVersion":1,"kind":"anchor","identity":"id","genesis":"gen","chain":"ch","export": null }`)))
	nullExp, err := Decode(nullExpEnv)
	if err != nil {
		t.Fatal(err)
	}
	if got := nullExp.Export(); got != nil {
		t.Errorf("Export() for JSON null = %s, want nil", got)
	}

	strippedNull, err := nullExp.WithoutExport(nullExpEnv)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := decodeToMap(t, strippedNull)["export"]; ok {
		t.Errorf("WithoutExport kept \"export\": null in envelope")
	}
}

func TestManifestRaw(t *testing.T) {
	doc := `{"formatVersion":1,"kind":"anchor","identity":"id","genesis":"gen","chain":"ch",` +
		`"export": null ,"listenPort":1024,"fallbackListen":"","useExit":false}`
	m := manifest(t, doc)

	if raw, ok := m.Raw("missing"); ok || raw != nil {
		t.Errorf("Raw(missing) = (%s, %v), want (nil, false)", raw, ok)
	}
	if raw, ok := m.Raw("export"); ok || raw != nil {
		t.Errorf("Raw(export=null) = (%s, %v), want (nil, false)", raw, ok)
	}
	for key, want := range map[string]string{
		"listenPort":     "1024",
		"fallbackListen": `""`,
		"useExit":        "false",
	} {
		raw, ok := m.Raw(key)
		if !ok || string(raw) != want {
			t.Errorf("Raw(%q) = (%s, %v), want (%s, true)", key, raw, ok, want)
		}
	}
}

// decodeToMap returns each field's value in compacted form, so that comparing two
// documents compares what they say rather than how they were spaced -- the API
// pretty-prints and Encode does not, and that difference is not a lost field.
func decodeToMap(t *testing.T, env config.Envelope) map[string]json.RawMessage {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(string(env))
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}

	var out map[string]json.RawMessage
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("parse document: %v", err)
	}

	for k, v := range out {
		var buf bytes.Buffer
		if err := json.Compact(&buf, v); err != nil {
			t.Fatalf("compact %q: %v", k, err)
		}

		out[k] = json.RawMessage(buf.Bytes())
	}

	return out
}

// TestDecodeRejectsWrongFieldTypes: a manifest carrying the wrong JSON type for a known
// anchor or conflux field is refused by Decode rather than silently read as zero/empty.
func TestDecodeRejectsWrongFieldTypes(t *testing.T) {
	base := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ=="`

	for name, extra := range map[string]string{
		"taints string":         `,"taints":"prod"`,
		"fallbackPeers string":  `,"fallbackPeers":"x"`,
		"bootstrap string":      `,"bootstrap":"host:4700"`,
		"listenPort string":     `,"listenPort":"4700"`,
		"listenPort negative":   `,"listenPort":-1`,
		"listenPort 65536":      `,"listenPort":65536`,
		"listenPort max uint32": `,"listenPort":4294967295`,
		"exit string":           `,"exit":"true"`,
		"gateway int":           `,"gateway":1`,
		"fallbackAfter int":     `,"fallbackAfter":15`,
		"renewalUrl int":        `,"renewalUrl":123`,
		"renewalAuth bool":      `,"renewalAuth":true`,
		"renewalSecret array":   `,"renewalSecret":[]`,
		"ipv4 int":              `,"ipv4":10`,
		"outboundOnly string":   `,"outboundOnly":"true"`,
	} {
		t.Run(name, func(t *testing.T) {
			doc := base + extra + "}"
			env := config.Envelope(base64.StdEncoding.EncodeToString([]byte(doc)))
			if _, err := Decode(env); err == nil {
				t.Errorf("Decode accepted %s: %s", name, doc)
			}
		})
	}
}

func TestManifestOutboundOnly(t *testing.T) {
	doc := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==","outboundOnly":true}`
	if !manifest(t, doc).OutboundOnly() {
		t.Error("OutboundOnly() = false, want true")
	}

	plain := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ=="}`
	if manifest(t, plain).OutboundOnly() {
		t.Error("OutboundOnly() = true when absent, want false")
	}

	folded := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==","OutboundOnly":true}`
	if _, err := Decode(envelope(t, folded)); err == nil || !strings.Contains(err.Error(), `"OutboundOnly"`) {
		t.Errorf("Decode accepted/misreported case-folded OutboundOnly: %v", err)
	}
}

func TestManifestDataNode(t *testing.T) {
	doc := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==","dataNode":true}`
	if !manifest(t, doc).DataNode() {
		t.Error("DataNode() = false, want true")
	}

	bad := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==","dataNode":"yes"}`
	if _, err := Decode(envelope(t, bad)); err == nil {
		t.Error("Decode accepted non-bool dataNode")
	}
}
