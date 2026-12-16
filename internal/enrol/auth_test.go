package enrol

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
)

// guardianDocument is what a self-hosted guardian issues: the same envelope, with
// a renewal endpoint on the operator's own API and a bearer minted for this one
// node. Field for field from guardian's docs/contracts/guardian-node.md.
//
// Note ipv4 and export, which conflux reads once at import and never again, and
// the absence of anything naming the alpha realm. The two documents share a format
// version because they are the same format; what differs is the issuer.
const guardianDocument = `{
  "formatVersion": 1,
  "kind": "anchor",
  "realm": "5c2e9b71aa03d4f6e8",
  "genesis": "0011223344556677",
  "identity": "99887766554433221100ffeeddccbbaa",
  "chain": "Z3VhcmRpYW4tY2hhaW4=",
  "notAfter": "2026-10-13T04:12:00.000Z",
  "taints": [],
  "useExit": false,
  "bootstrap": ["genesis-1.example.gov:4700", "genesis-2.example.gov:4700"],
  "renewalUrl": "https://guardian.example.gov/nodes/e3b0c442-98fc-1c14-9afb-f4c8996fb924/credential",
  "renewalAuth": "node-secret",
  "renewalSecret": "e3b0c442-98fc-1c14-9afb-f4c8996fb924.Zm91cnRlZW4tYnl0ZXM",
  "ipv4": "10.20.0.7/24",
  "issuedAt": "2026-09-13T04:12:00.000Z"
}`

const theBearer = "e3b0c442-98fc-1c14-9afb-f4c8996fb924.Zm91cnRlZW4tYnl0ZXM"

// redacted is what every way of printing a manifest has to produce.
const redacted = "<anchor manifest, redacted>"

func manifest(t *testing.T, doc string) *Manifest {
	t.Helper()

	m, err := Decode(envelope(t, doc))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	return m
}

// TestAuthResolvesTheThreeStates is the whole of the scheme, read off a document.
func TestAuthResolvesTheThreeStates(t *testing.T) {
	for name, tc := range map[string]struct {
		doc    string
		scheme string
		secret string
	}{
		"the alpha realm says anchor-id":   {alphaDocument, "", ""},
		"anchor's own format says nothing": {withoutRenewalAuth, "", ""},
		"a guardian says node-secret":      {guardianDocument, AuthNodeSecret, theBearer},
	} {
		t.Run(name, func(t *testing.T) {
			auth, err := manifest(t, tc.doc).Auth()
			if err != nil {
				t.Fatalf("Auth: %v", err)
			}

			if auth.Scheme != tc.scheme {
				t.Errorf("Scheme = %q, want %q", auth.Scheme, tc.scheme)
			}

			if auth.Secret != tc.secret {
				t.Errorf("Secret = %q, want %q", auth.Secret, tc.secret)
			}
		})
	}
}

// TestNodeSecretSendsABearer checks the header that reaches the server, because
// that is the thing the contract is about.
func TestNodeSecretSendsABearer(t *testing.T) {
	expiry := time.Date(2126, 11, 13, 4, 12, 0, 0, time.UTC)
	c, s, got := record(t, fmt.Sprintf(`{"chain":%q,"notAfter":%q}`,
		base64.StdEncoding.EncodeToString([]byte("fresh")), expiry.Format(ManifestTime)))

	auth, err := manifest(t, guardianDocument).Auth()
	if err != nil {
		t.Fatalf("Auth: %v", err)
	}

	c.Auth = auth

	if _, err := c.Renew(t.Context(), s.URL+"/nodes/x/credential", "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq", manifest(t, guardianDocument).Taints()); err != nil {
		t.Fatalf("Renew: %v", err)
	}

	if want := "Bearer " + theBearer; got.authorization != want {
		t.Errorf("Authorization = %q, want %q", got.authorization, want)
	}

	// The body is the alpha exchange's. One request shape, two ways of proving who is
	// asking -- a second body would be a second protocol. A credential granting no taints
	// restates none as [], which the route defaults, and never as null, which it refuses.
	if want := `{"anchorId":"anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq","taints":[]}`; got.body != want {
		t.Errorf("body = %s, want %s", got.body, want)
	}
}

// TestUnknownRenewalAuthIsRefusedByName is the refusal, and it must name the value.
//
// firebase-id-token is in the list because traveller declares it for a device
// whose session is its credential. conflux has no session, so a conflux holding
// such a document has been handed the wrong one, and answering "unsupported" while
// sending an unauthenticated request would hide that.
func TestUnknownRenewalAuthIsRefusedByName(t *testing.T) {
	for _, scheme := range []string{"firebase-id-token", "mtls", "something-new"} {
		doc := strings.Replace(guardianDocument,
			`"renewalAuth": "node-secret"`, `"renewalAuth": "`+scheme+`"`, 1)

		_, err := manifest(t, doc).Auth()
		if err == nil {
			t.Errorf("Auth accepted renewalAuth %q", scheme)

			continue
		}

		if !strings.Contains(err.Error(), scheme) {
			t.Errorf("the refusal for %q does not name it: %v", scheme, err)
		}
	}
}

// TestNodeSecretWithoutASecretIsRefused covers the document that asks for a bearer
// and carries none. Sending nothing would look like the alpha path and be refused
// by the far end for a reason the message would not mention.
func TestNodeSecretWithoutASecretIsRefused(t *testing.T) {
	doc := strings.Replace(guardianDocument,
		`  "renewalSecret": "`+theBearer+`",`+"\n", "", 1)

	if _, err := manifest(t, doc).Auth(); err == nil {
		t.Fatal("Auth accepted node-secret with no renewalSecret")
	}
}

// TestDecodeAcceptsAnUnknownRenewalAuth pins where the refusal lives.
//
// Refusing at Decode would stop the anchor starting, so a machine handed a
// document naming a future scheme would go from "runs until its credential lapses"
// to "does not come up" -- worse for its operator and for every peer it carries.
func TestDecodeAcceptsAnUnknownRenewalAuth(t *testing.T) {
	doc := strings.Replace(guardianDocument,
		`"renewalAuth": "node-secret"`, `"renewalAuth": "invented-next-year"`, 1)

	if _, err := Decode(envelope(t, doc)); err != nil {
		t.Fatalf("Decode refused a document the anchor could still start from: %v", err)
	}
}

// TestTheSecretIsNotPrinted. The document already redacts itself, and the secret
// arriving inside it is exactly why that has to keep holding.
//
// Every spelling, and the Sprintf ones are not redundant with String() and
// GoString() even though fmt reaches them to satisfy the verbs today. What is being
// pinned is the spelling an operator or a future maintainer actually writes --
// `log.Printf("%s", m)` -- and that is a different assertion from calling String() by
// hand: a Format method, or a String promoted from a pointer receiver onto a value,
// would change what the verb produces while String() went on being safe.
//
// Each must be the redaction itself rather than merely lack the bearer: %#v of the raw
// document prints its bytes in hex, which no substring search for the secret finds.
func TestTheSecretIsNotPrinted(t *testing.T) {
	m := manifest(t, guardianDocument)

	for name, s := range map[string]string{
		"String":   m.String(),
		"GoString": m.GoString(),
		"%v":       fmt.Sprintf("%v", m),
		"%+v":      fmt.Sprintf("%+v", m),
		"%#v":      fmt.Sprintf("%#v", m),
		// staticcheck is right that String() would produce this value; it is wrong
		// that this call should be it. The verb is the thing under test.
		//lint:ignore S1025 the %s path is the assertion, not a way to reach String()
		"%s":      fmt.Sprintf("%s", m),
		"val %v":  fmt.Sprintf("%v", *m),
		"val %+v": fmt.Sprintf("%+v", *m),
		"val %#v": fmt.Sprintf("%#v", *m),
		//lint:ignore S1025 the %s path is the assertion, not a way to reach String()
		"val %s": fmt.Sprintf("%s", *m),
	} {
		if s != redacted {
			t.Errorf("%s printed %.60q, not the redaction", name, s)
		}
	}
}

// TestTheBearerIsNotPrinted: the resolved Auth carries the guardian's bearer, which keeps
// the node's credential current for whoever holds it, and is held to the manifest's rule.
func TestTheBearerIsNotPrinted(t *testing.T) {
	auth, err := manifest(t, guardianDocument).Auth()
	if err != nil {
		t.Fatal(err)
	}

	secret := auth.Secret
	if secret == "" {
		t.Fatal("the guardian document resolved to no bearer")
	}

	for verb, s := range map[string]string{
		"%v": fmt.Sprintf("%v", auth), "%+v": fmt.Sprintf("%+v", auth), "%#v": fmt.Sprintf("%#v", auth),
		"%s": fmt.Sprint(auth),
	} {
		if strings.Contains(s, secret) {
			t.Errorf("%s printed the bearer: %s", verb, s)
		}
	}
}

// TestRenewalSecretSurvivesARenewal. WithRenewal rewrites the chain and its dates;
// everything else in the document has to come back, and losing this one would cost the
// machine every renewal after the first.
func TestRenewalSecretSurvivesARenewal(t *testing.T) {
	next, err := manifest(t, guardianDocument).WithRenewal(Renewal{Chain: []byte("fresh"), NotAfter: time.Now()}, time.Now())
	if err != nil {
		t.Fatalf("WithRenewal: %v", err)
	}

	env, err := next.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	auth, err := manifest(t, decoded(t, env)).Auth()
	if err != nil {
		t.Fatalf("Auth after a renewal: %v", err)
	}

	if auth.Secret != theBearer {
		t.Errorf("Secret = %q after a renewal, want %q", auth.Secret, theBearer)
	}
}

// TestRenewalDropsSeveredAt. anchorctl notes in a document it mints when the chain above
// the credential lapses; a renewal names no such date for the chain it hands back, so
// the note goes rather than outlive the chain it described. Everything else stays.
func TestRenewalDropsSeveredAt(t *testing.T) {
	minted := strings.Replace(guardianDocument, `"notAfter"`, `"severedAt": "2026-10-01T00:00:00.000Z", "notAfter"`, 1)
	before := manifest(t, minted)

	next, err := before.WithRenewal(Renewal{Chain: []byte("fresh"), NotAfter: time.Now()}, time.Now())
	if err != nil {
		t.Fatalf("WithRenewal: %v", err)
	}

	env, err := next.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	after := decoded(t, env)
	if strings.Contains(after, "severedAt") {
		t.Errorf("the renewed document still notes when the old chain was severed: %s", after)
	}
	if !strings.Contains(minted, "severedAt") || !strings.Contains(after, `"renewalSecret"`) {
		t.Errorf("the renewal dropped more than the note, or the fixture carried none")
	}
}

func decoded(t *testing.T, env config.Envelope) string {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(string(env))
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}

	return string(b)
}

// ghostNodeDocument is what traveller issues for one of its own ghost realm nodes, here
// a beta exit: anchor's format and the run flags, and no renewal fields at all, because
// the credential is minted for a century and there is no node renewal route. Field for
// field from traveller's GhostRealmNodeService.credentials.
const ghostNodeDocument = `{
  "formatVersion": 1,
  "kind": "anchor",
  "realm": "34aa8de090970a18",
  "genesis": "0011223344556677",
  "identity": "b73928c5968473d0112233445566778899aabbccddeeff00112233445566778899",
  "chain": "bm9kZS1jaGFpbg==",
  "notAfter": "2126-10-03T11:25:49.000Z",
  "taints": ["au"],
  "listenPort": 4701,
  "exit": true,
  "bootstrap": ["genesis.veilnet.com.au:4700"],
  "issuedAt": "2026-10-02T11:25:57.587Z"
}`

// TestWhetherACredentialRenews is read off the document, and a renewalAuth with no URL
// is neither: it renews against nothing, and it is not what an issuer that does not
// renew writes either, so enrol can refuse it as a mistake.
func TestWhetherACredentialRenews(t *testing.T) {
	authWithoutURL := strings.Replace(guardianDocument,
		`  "renewalUrl": "https://guardian.example.gov/nodes/e3b0c442-98fc-1c14-9afb-f4c8996fb924/credential",`+"\n", "", 1)

	for name, tc := range map[string]struct {
		doc                   string
		renews, fixed, isExit bool
	}{
		"the alpha realm":              {alphaDocument, true, false, false},
		"a guardian":                   {guardianDocument, true, false, false},
		"a ghost realm node":           {ghostNodeDocument, false, true, true},
		"a renewalAuth with no URL":    {authWithoutURL, false, false, false},
		"anchor's own, with no fields": {withoutRenewalFields(t, alphaDocument), false, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			m := manifest(t, tc.doc)

			if m.Renews() != tc.renews || m.FixedTerm() != tc.fixed || m.Exit() != tc.isExit {
				t.Errorf("Renews, FixedTerm, Exit = %v, %v, %v, want %v, %v, %v",
					m.Renews(), m.FixedTerm(), m.Exit(), tc.renews, tc.fixed, tc.isExit)
			}
		})
	}
}

// withoutRenewalFields drops renewalUrl and renewalAuth from a document, leaving what
// anchorctl itself writes.
func withoutRenewalFields(t *testing.T, doc string) string {
	t.Helper()

	var out []string

	for line := range strings.SplitSeq(doc, "\n") {
		if !strings.Contains(line, `"renewal`) {
			out = append(out, line)
		}
	}

	return strings.Join(out, "\n")
}
