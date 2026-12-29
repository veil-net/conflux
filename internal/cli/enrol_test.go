package cli

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// guardianDoc is a manifest a self-hosted guardian issues: anchor's format, plus the
// renewal fields and an ipv4. Kept in step with enrol's own fixture; the fields this
// package cares about are renewalUrl, renewalAuth and ipv4.
const guardianDoc = `{
  "formatVersion": 1,
  "kind": "anchor",
  "realm": "5c2e9b71aa03d4f6e8",
  "genesis": "0011223344556677",
  "identity": "99887766554433221100ffeeddccbbaa",
  "chain": "Z3VhcmRpYW4tY2hhaW4=",
  "notAfter": "2126-10-13T04:12:00.000Z",
  "taints": [],
  "useExit": false,
  "bootstrap": ["genesis-1.example.gov:4700"],
  "renewalUrl": "https://guardian.example.gov/nodes/abc/credential",
  "renewalAuth": "node-secret",
  "renewalSecret": "abc.c2VjcmV0",
  "ipv4": "10.20.0.7/24",
  "issuedAt": "2026-09-13T04:12:00.000Z"
}`

const guardianAPI = "https://guardian.example.gov"

// site sets up an isolated conflux directory and writes a manifest file into it. What
// importCredential tells a person goes nowhere.
func site(t *testing.T, doc string) (paths.Dirs, string) {
	t.Helper()

	captureUI(t)

	d := pathstest.Root(t)

	path := filepath.Join(t.TempDir(), "manifest.b64")
	env := base64.StdEncoding.EncodeToString([]byte(doc))

	if err := os.WriteFile(path, []byte(env+"\n"), 0o600); err != nil {
		t.Fatalf("write the manifest: %v", err)
	}

	return d, path
}

func TestEnrolInstallsWhatItWasGiven(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := importCredential(d, path, guardianAPI, ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	// The identity landed, byte for byte. Re-decoding rather than comparing the
	// file is the point: a manifest conflux cannot read back is one the next boot
	// fails on.
	env, err := config.LoadManifest(d)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}

	got, err := base64.StdEncoding.DecodeString(string(strings.TrimSpace(string(env))))
	if err != nil {
		t.Fatalf("the installed manifest is not base64: %v", err)
	}

	if string(got) != guardianDoc {
		t.Error("the installed manifest is not the document that was handed over")
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.APIBaseURL != guardianAPI {
		t.Errorf("apiBaseUrl = %q, want %q", cfg.APIBaseURL, guardianAPI)
	}

	if cfg.OverlayIPv4() != "10.20.0.7/24" {
		t.Errorf("ipv4 = %q, want the address the issuer allocated", cfg.OverlayIPv4())
	}
}

// TestEnrolReplacesAStateItCannotRead: a state.json this build cannot read is refused by a
// start, but a credential installed here is a new identity, whose state starts empty
// whatever the old one said, so the install goes ahead and the state is written fresh.
func TestEnrolReplacesAStateItCannotRead(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := os.WriteFile(d.StateFile(), []byte(`{"version":1,"anchorId":"anchorold",}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := importCredential(d, path, guardianAPI, ""); err != nil {
		t.Fatalf("importCredential over a state.json it cannot read: %v", err)
	}

	if st, err := config.LoadState(d); err != nil || st.AnchorID != "" {
		t.Errorf("the state after the install is %+v, %v; want a fresh one", st, err)
	}
}

// TestEnrolWillNotReplaceAnIdentity is the rule this verb exists to not break.
//
// `up` enrols only when there is no manifest, because a second enrolment is a
// second AnchorID and a second overlay address. A verb that writes manifests would
// be the way around that rule if it did not refuse here.
func TestEnrolWillNotReplaceAnIdentity(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := importCredential(d, path, guardianAPI, ""); err != nil {
		t.Fatalf("the first import: %v", err)
	}

	before, err := config.LoadManifest(d)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}

	err = importCredential(d, path, guardianAPI, "")
	if err == nil {
		t.Fatal("importCredential replaced an existing identity")
	}

	// reset keeps conflux, so the way through is reset and enrol, and installs nothing again.
	if !strings.Contains(err.Error(), "conflux reset") || strings.Contains(err.Error(), "install conflux again") {
		t.Errorf("the refusal should name the way through: %v", err)
	}

	after, err := config.LoadManifest(d)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}

	if string(before) != string(after) {
		t.Error("the refused import changed the manifest anyway")
	}
}

// TestEnrolWillNotInstallOverAManifestItCannotRead: a manifest.b64 that is there and cannot
// be read may be the identity this machine runs, so nothing is installed over it. A directory
// at its path fails the read as root too.
func TestEnrolWillNotInstallOverAManifestItCannotRead(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := os.Mkdir(d.ManifestFile(), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := importCredential(d, path, guardianAPI, ""); err == nil || !strings.Contains(err.Error(), "already has a credential") {
		t.Errorf("importCredential over a manifest.b64 it cannot read = %v, want the refusal to replace an identity", err)
	}

	if fi, err := os.Stat(d.ManifestFile()); err != nil || !fi.IsDir() {
		t.Errorf("manifest.b64 after the refusal: %v, %v; want it left as it was", fi, err)
	}

	if _, err := config.Load(d); err == nil {
		t.Error("the refused import wrote the configuration anyway")
	}
}

// TestEnrolRefusesBeforeWriting covers every refusal at once, and checks the same
// thing about each: that nothing reached the disk. A verb that writes half of a
// provisioning is worse than one that writes none of it. An API every start would refuse
// (config.CheckAPIURL) is among them, refused while a person is here to fix it.
func TestEnrolRefusesBeforeWriting(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "")

	plainRenewal := strings.Replace(guardianDoc, `"renewalUrl": "https://`, `"renewalUrl": "http://`, 1)
	realmDoc := strings.Replace(guardianDoc, `"kind": "anchor"`, `"kind": "realm"`, 1)
	futureDoc := strings.Replace(guardianDoc, `"formatVersion": 1`, `"formatVersion": 2`, 1)
	unknownAuth := strings.Replace(guardianDoc, `"renewalAuth": "node-secret"`, `"renewalAuth": "mtls"`, 1)
	noRenewal := strings.Replace(guardianDoc,
		`  "renewalUrl": "https://guardian.example.gov/nodes/abc/credential",`+"\n", "", 1)
	orphanSecret := strings.Replace(noRenewal,
		`  "renewalAuth": "node-secret",`+"\n", "", 1)
	badAddress := strings.Replace(guardianDoc, `"ipv4": "10.20.0.7/24"`, `"ipv4": "127.0.0.7/8"`, 1)
	lapsedNode := strings.Replace(ghostNodeDoc, `"notAfter": "2126-10-03T11:25:49.000Z"`, `"notAfter": "2026-01-01T00:00:00.000Z"`, 1)
	lapsedGuardian := strings.Replace(guardianDoc, `"notAfter": "2126-10-13T04:12:00.000Z"`, `"notAfter": "2026-01-01T00:00:00.000Z"`, 1)

	for name, tc := range map[string]struct {
		doc  string
		api  string
		says string
	}{
		"a realm manifest":                  {realmDoc, guardianAPI, "realm"},
		"a format version from later":       {futureDoc, guardianAPI, "upgrade conflux"},
		"a renewalAuth we do not do":        {unknownAuth, guardianAPI, "mtls"},
		"a renewalAuth and no renewalUrl":   {noRenewal, guardianAPI, "renewalUrl"},
		"a renewalSecret and no renewalUrl": {orphanSecret, guardianAPI, "renewalSecret"},
		"a fixed term already over":         {lapsedNode, "", "expired"},
		"a renewing one already over":       {lapsedGuardian, guardianAPI, "expired"},
		"an address anchor refuses":         {badAddress, guardianAPI, "unicast"},
		"an api naming another host":        {guardianDoc, "https://somewhere.else", "somewhere.else"},
		"an api of another scheme":          {guardianDoc, "ftp://guardian.example.gov", "want https"},
		"a plain-http api":                  {guardianDoc, "http://guardian.example.gov", "plain http"},
		"a plain-http renewal URL":          {plainRenewal, "", "plain http"},
		"a plain-http renewal URL, --api":   {plainRenewal, guardianAPI, "plain http"},
		"a fixed term's plain-http api":     {ghostNodeDoc, "http://ghosts.example", "plain http"},
	} {
		t.Run(name, func(t *testing.T) {
			d, path := site(t, tc.doc)

			err := importCredential(d, path, tc.api, "")
			if err == nil {
				t.Fatalf("importCredential accepted %s", name)
			}

			if !strings.Contains(err.Error(), tc.says) {
				t.Errorf("the refusal does not mention %q: %v", tc.says, err)
			}

			if name == "a renewalSecret and no renewalUrl" && strings.Contains(err.Error(), `renewalAuth ""`) {
				t.Errorf("orphan renewalSecret refusal misleadingly named renewalAuth \"\": %v", err)
			}

			if config.HasManifest(d) {
				t.Error("a refused import wrote the manifest anyway")
			}

			if _, err := config.Load(d); err == nil {
				t.Error("a refused import wrote the configuration anyway")
			}
		})
	}
}

// TestEnrolDerivesTheAPIFromTheManifest. The document names an absolute renewal
// URL because a self-hosted API is wherever its operator put it, so the base is
// already there and making somebody retype it buys a typo rather than a check.
// The same document carries the identity seed and the renewal bearer, so anyone
// able to rewrite its renewalUrl already holds everything a redirect would steal.
func TestEnrolDerivesTheAPIFromTheManifest(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential with no --api: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	if got, want := cfg.APIBaseURL, guardianAPI; got != want {
		t.Errorf("APIBaseURL = %q, want %q read out of the manifest's renewalUrl", got, want)
	}
}

// TestEnrolStillChecksAnApiThatWasGiven. The flag is an override and an assertion
// at once: pass it and the document must agree, so an operator who wants the old
// belt-and-braces check can still have it by naming the host they expect.
func TestEnrolStillChecksAnApiThatWasGiven(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := importCredential(d, path, "https://elsewhere.example", ""); err == nil {
		t.Fatal("importCredential accepted an --api the manifest does not renew against")
	}

	if config.HasManifest(d) {
		t.Error("it wrote the manifest anyway")
	}
}

// TestEnrolLetsTheFlagWin. A person typing an address now is a later decision than
// a document written earlier, so --ipv4 overrides what the issuer allocated.
func TestEnrolLetsTheFlagWin(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := importCredential(d, path, guardianAPI, "10.99.0.3/24"); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.OverlayIPv4() != "10.99.0.3/24" {
		t.Errorf("ipv4 = %q, want the flag", cfg.OverlayIPv4())
	}
}

// TestEnrolTakesTheTaintsTheGuardianChose. The compartments are the guardian's to
// grant: the credential commits to them, and anchor starts the identity under no
// others. So they are written as the document names them, and every start checks
// conflux.json against it.
func TestEnrolTakesTheTaintsTheGuardianChose(t *testing.T) {
	doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": ["site-alpha", "tier-2"]`, 1)
	d, path := site(t, doc)

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got, want := strings.Join(cfg.Taints, ","), "site-alpha,tier-2"; got != want {
		t.Errorf("taints = %q, want %q", got, want)
	}
}

// TestEnrolHasNoTaintFlag: the taints are the credential's, so there is nothing for a
// flag to overrule, and one that looked like it could would be a machine refused at
// its first start.
func TestEnrolHasNoTaintFlag(t *testing.T) {
	_, path := site(t, guardianDoc)

	if _, errOut, code := capture(t, "enrol", "--manifest", path, "--taint", "site-beta"); code != ExitUsage {
		t.Errorf("exited %d, want %d for a flag enrol does not take:\n%s", code, ExitUsage, errOut)
	}
}

// TestEnrolRefusesATaintItCannotRepresent. Validated at import rather than copied
// through, because the alternative is a machine that enrols cleanly and then fails
// to come up, reporting the problem from anchor instead of from the document that
// caused it.
func TestEnrolRefusesATaintItCannotRepresent(t *testing.T) {
	for _, bad := range []string{`"has a space"`, `"a@b"`, `"a,b"`} {
		doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [`+bad+`]`, 1)
		d, path := site(t, doc)

		if err := importCredential(d, path, "", ""); err == nil {
			t.Errorf("importCredential accepted the taint %s", bad)
		}

		if config.HasManifest(d) {
			t.Errorf("it wrote the manifest anyway, for %s", bad)
		}
	}
}

// TestEnrolTakesTheIssuersEmptySet. A guardian that grants no taints puts the machine in
// its own realm's default compartment, and conflux.json says so -- whatever an earlier
// `up` asked for, which this credential does not grant.
func TestEnrolTakesTheIssuersEmptySet(t *testing.T) {
	d, path := site(t, guardianDoc)

	if err := config.Save(d, &config.Config{Mode: config.ModeTUN, Taints: []string{"stale"}}); err != nil {
		t.Fatal(err)
	}

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if len(cfg.Taints) != 0 {
		t.Errorf("taints = %v, want none, as the credential grants", cfg.Taints)
	}
}

// TestEnrolRefusesAnAlphaCredentialInTheCommons. An alpha credential granting no taints
// is the realm's shared compartment, which conflux never puts a machine in -- typically
// one enrolled before alpha granted taints. Nothing is written.
func TestEnrolRefusesAnAlphaCredentialInTheCommons(t *testing.T) {
	d, path := site(t, strings.Replace(alphaDoc, `["brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"]`, "[]", 1))

	err := importCredential(d, path, "https://api.veilnet.com.au", "")
	if err == nil || !strings.Contains(err.Error(), "shared compartment") {
		t.Fatalf("importCredential = %v, want a refusal naming the shared compartment", err)
	}

	if config.HasManifest(d) {
		t.Error("it wrote the manifest anyway")
	}
}

// TestEnrolAcceptsAnAlphaManifest. Nothing about this verb is guardian-only: a
// document from the public realm carries no renewalAuth and no ipv4, and installing
// one by hand -- restoring a machine from a saved manifest, say -- has to work.
func TestEnrolAcceptsAnAlphaManifest(t *testing.T) {
	d, path := site(t, alphaDoc)

	if err := importCredential(d, path, "https://api.veilnet.com.au", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Not even "none": nobody has been asked yet, and the up that follows asks.
	if cfg.IPv4 != nil {
		t.Errorf("ipv4 = %q, want it undecided: the alpha realm allocates no address", *cfg.IPv4)
	}

	if len(cfg.Taints) != 1 || cfg.Taints[0] != "brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf" {
		t.Errorf("taints = %v, want the one the credential grants", cfg.Taints)
	}
}

// alphaDoc is a manifest from the public alpha realm, enrolled in one taint: no
// renewalAuth bearer and no ipv4.
const alphaDoc = `{
  "formatVersion": 1,
  "kind": "anchor",
  "realm": "8f3a1c04be77d2e5aa",
  "genesis": "0011223344556677",
  "identity": "aabbccddeeff00112233445566778899",
  "chain": "Y2hhaW4=",
  "notAfter": "2126-09-13T04:12:00.000Z",
  "taints": ["brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"],
  "useExit": false,
  "bootstrap": ["genesis.veilnet.com.au:4700"],
  "renewalUrl": "https://api.veilnet.com.au/ghosts/alpha/renew",
  "renewalAuth": "anchor-id",
  "issuedAt": "2026-09-06T04:12:00.000Z"
}`

// exportDoc is a guardian manifest that also tells the node where to report.
const exportDoc = `{
  "formatVersion": 1,
  "kind": "anchor",
  "genesis": "0011223344556677",
  "identity": "99887766554433221100ffeeddccbbaa",
  "chain": "Z3VhcmRpYW4tY2hhaW4=",
  "notAfter": "2126-10-13T04:12:00.000Z",
  "renewalUrl": "https://guardian.example.gov/nodes/abc/credential",
  "renewalAuth": "node-secret",
  "renewalSecret": "abc.c2VjcmV0",
  "export": {
    "enabled": true,
    "endpoint": "guardian.example.gov:4317",
    "metrics": true,
    "headers": {"authorization": "Basic YWJjOnNlY3JldA=="}
  },
  "issuedAt": "2026-09-13T04:12:00.000Z"
}`

// TestEnrolSeedsTheExportBlock. An operator who commissioned fifty nodes in a web
// UI should not then type the same endpoint and fifty different credentials into
// fifty config files by hand.
func TestEnrolSeedsTheExportBlock(t *testing.T) {
	d, path := site(t, exportDoc)

	if err := importCredential(d, path, guardianAPI, ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Export == nil || !cfg.Export.Enabled {
		t.Fatal("the export block did not reach conflux.json")
	}

	if cfg.Export.Endpoint != "guardian.example.gov:4317" {
		t.Errorf("endpoint = %q", cfg.Export.Endpoint)
	}

	if cfg.Export.Headers["authorization"] == "" {
		t.Error("the collector credential did not survive; this node would be refused")
	}
}

// TestEnrolRefusesAnExportBlockThatWouldDoNothing. A block naming no endpoint is a
// machine that starts cleanly and exports nothing, and the symptom arrives weeks
// later as an absence on a dashboard.
func TestEnrolRefusesAnExportBlockThatWouldDoNothing(t *testing.T) {
	for name, broken := range map[string]string{
		"no endpoint": `"enabled": true, "metrics": true`,
		"no signal":   `"enabled": true, "endpoint": "collector:4317"`,
		"a URL":       `"enabled": true, "endpoint": "https://collector:4317", "metrics": true`,
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(exportDoc,
				`"enabled": true,
    "endpoint": "guardian.example.gov:4317",
    "metrics": true,
    "headers": {"authorization": "Basic YWJjOnNlY3JldA=="}`, broken, 1)

			d, path := site(t, doc)

			if err := importCredential(d, path, guardianAPI, ""); err == nil {
				t.Errorf("importCredential accepted an export block with %s", name)
			} else if !strings.Contains(err.Error(), "export") {
				t.Errorf("the refusal does not say it is about export: %v", err)
			}

			if config.HasManifest(d) {
				t.Error("a refused import wrote the manifest anyway")
			}
		})
	}
}

// TestEnrolDoesNotOverwriteAnExportBlockTheOperatorWrote. Re-import is refused
// anyway, so the only way to arrive here with one set is somebody having written
// it, and a document must not replace that.
func TestEnrolDoesNotOverwriteAnExportBlockTheOperatorWrote(t *testing.T) {
	d, path := site(t, exportDoc)

	mine := &config.Config{Mode: config.ModeTUN, Taints: []string{"site"},
		Export: &config.Export{Enabled: true, Endpoint: "mine:4317", Metrics: true}}
	if err := config.Save(d, mine); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if err := importCredential(d, path, guardianAPI, ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Export.Endpoint != "mine:4317" {
		t.Errorf("endpoint = %q, want the one the operator wrote", cfg.Export.Endpoint)
	}
}

// ghostNodeDoc is a node traveller commissions in its own beta ghost realm: an exit,
// minted for a century, with no renewal fields at all. Kept in step with enrol's own
// fixture.
const ghostNodeDoc = `{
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

// TestEnrolInstallsAGhostRealmNode. A credential that names nowhere to renew it is
// fixed-term rather than broken: traveller mints its own nodes for a century and serves
// no node renewal route. It installs with no --api, leaves the configured API alone, and
// takes the issuer's taint -- and not its exit, which conflux serves only when told to.
func TestEnrolInstallsAGhostRealmNode(t *testing.T) {
	d, path := site(t, ghostNodeDoc)

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	if !config.HasManifest(d) {
		t.Fatal("the credential was not installed")
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.APIBaseURL != "" {
		t.Errorf("apiBaseUrl = %q, want it left alone: nothing renews this credential", cfg.APIBaseURL)
	}

	if len(cfg.Taints) != 1 || cfg.Taints[0] != "au" {
		t.Errorf("taints = %q, want the issuer's [au]", cfg.Taints)
	}

	if cfg.ServeExit {
		t.Error("serveExit was inherited from the document; an exit is conflux's to decide")
	}
}

// TestEnrolRefusesAnOversizedManifest: one bound for a file and for stdin, and refused
// rather than cut short into a decode error that names everything but the size.
func TestEnrolRefusesAnOversizedManifest(t *testing.T) {
	d, _ := site(t, guardianDoc)

	path := filepath.Join(t.TempDir(), "big.b64")
	if err := os.WriteFile(path, []byte(strings.Repeat("A", maxManifest+1)), 0o600); err != nil {
		t.Fatal(err)
	}

	err := importCredential(d, path, guardianAPI, "")
	if err == nil || !strings.Contains(err.Error(), "KiB") {
		t.Fatalf("an oversized manifest gave %v, want a refusal naming its size", err)
	}

	if config.HasManifest(d) {
		t.Error("the refused manifest was installed")
	}
}

const fallbackNodeDoc = `{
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
  "gateway": true,
  "bootstrap": ["genesis.veilnet.com.au:4700"],
  "fallbackPeers": ["anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@https://genesis.veilnet.com.au/anchor"],
  "fallbackListen": ":443",
  "fallbackDomain": "au-1.veilnet.com.au",
  "fallbackPath": "/veil",
  "fallbackAfter": "5s",
  "issuedAt": "2026-10-02T11:25:57.587Z"
}`

func TestEnrolSeedsFallbackListenerAndAfter(t *testing.T) {
	d, path := site(t, fallbackNodeDoc)
	out, _ := captureUI(t)

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.FallbackListen != ":443" || cfg.FallbackDomain != "au-1.veilnet.com.au" ||
		cfg.FallbackPath != "/veil" || cfg.FallbackAfter != "5s" {
		t.Errorf("seeded fallback = %+v", cfg)
	}

	if len(cfg.FallbackPeers) != 0 {
		t.Errorf("FallbackPeers = %v, want empty so manifest stays the source across renewals", cfg.FallbackPeers)
	}

	if cfg.ServeExit || cfg.Gateway {
		t.Errorf("ServeExit=%v Gateway=%v, want both false until operator enables them", cfg.ServeExit, cfg.Gateway)
	}

	s := out.String()
	for _, want := range []string{
		"fallback peers",
		"fallback",
		":443 (ACME au-1.veilnet.com.au, path /veil)",
		"Next: sudo conflux up --serve-exit --gateway",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("enrol output missing %q:\n%s", want, s)
		}
	}
}

func TestEnrolRefusesBrokenFallbackBeforeWriting(t *testing.T) {
	for name, doc := range map[string]string{
		"bad fallbackPeers": strings.Replace(fallbackNodeDoc,
			`"anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@https://genesis.veilnet.com.au/anchor"`,
			`"https://genesis.veilnet.com.au/anchor"`, 1),
		"bad fallbackListen":     strings.Replace(fallbackNodeDoc, `"fallbackListen": ":443"`, `"fallbackListen": "notaport"`, 1),
		"domain without listen":  strings.Replace(fallbackNodeDoc, `  "fallbackListen": ":443",`+"\n", "", 1),
		"bad fallbackPath":       strings.Replace(fallbackNodeDoc, `"fallbackPath": "/veil"`, `"fallbackPath": "/"`, 1),
		"negative fallbackAfter": strings.Replace(fallbackNodeDoc, `"fallbackAfter": "5s"`, `"fallbackAfter": "-1s"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			d, path := site(t, doc)

			if err := importCredential(d, path, "", ""); err == nil {
				t.Fatalf("importCredential accepted %s", name)
			}

			if config.HasManifest(d) {
				t.Error("refused import wrote manifest anyway")
			}

			if _, err := config.Load(d); err == nil {
				t.Error("refused import wrote config anyway")
			}
		})
	}
}

func TestEnrolDoesNotOverwriteOperatorFallback(t *testing.T) {
	d, path := site(t, fallbackNodeDoc)

	mine := &config.Config{
		Mode:           config.ModeTUN,
		Taints:         []string{"au"},
		FallbackListen: ":8443",
		FallbackAfter:  "20s",
	}
	if err := config.Save(d, mine); err != nil {
		t.Fatal(err)
	}

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.FallbackListen != ":8443" || cfg.FallbackDomain != "" || cfg.FallbackAfter != "20s" {
		t.Errorf("operator fallback overwritten: %+v", cfg)
	}
}

func TestEnrolNextHintsForNodeShapes(t *testing.T) {
	genesisSeedDoc := `{
  "formatVersion": 1,
  "kind": "anchor",
  "realm": "34aa8de090970a18",
  "genesis": "0011223344556677",
  "identity": "b73928c5968473d0112233445566778899aabbccddeeff00112233445566778899",
  "chain": "bm9kZS1jaGFpbg==",
  "notAfter": "2126-10-03T11:25:49.000Z",
  "listenPort": 4700,
  "relay": true,
  "fallbackListen": ":443",
  "issuedAt": "2026-10-02T11:25:57.587Z"
}`
	subnetGatewayDoc := strings.Replace(fallbackNodeDoc, `  "exit": true,`+"\n", "", 1)

	for name, tc := range map[string]struct {
		doc  string
		want string
	}{
		"beta gateway exit": {fallbackNodeDoc, "Next: sudo conflux up --serve-exit --gateway"},
		"plain exit":        {ghostNodeDoc, "Next: sudo conflux up --serve-exit\n"},
		"subnet gateway":    {subnetGatewayDoc, "Next: sudo conflux up --gateway --subnet SUBNET"},
		"genesis seed":      {genesisSeedDoc, "Next: sudo conflux seed"},
		"guardian member":   {guardianDoc, "Next: sudo conflux up\n"},
	} {
		t.Run(name, func(t *testing.T) {
			d, path := site(t, tc.doc)
			out, _ := captureUI(t)

			if err := importCredential(d, path, "", ""); err != nil {
				t.Fatalf("importCredential: %v", err)
			}

			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("got output:\n%s\nwant %q", out.String(), tc.want)
			}
		})
	}

	// Fixed-term subnet-gateway with pre-existing cfg.Gateway == true must NOT suggest `conflux seed`.
	d, path := site(t, subnetGatewayDoc)
	if err := config.Save(d, &config.Config{Mode: config.ModeTUN, Subnets: []string{"10.0.0.0/24"}, Gateway: true}); err != nil {
		t.Fatal(err)
	}
	out, _ := captureUI(t)
	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential (pre-existing gateway): %v", err)
	}
	if strings.Contains(out.String(), "conflux seed") || !strings.Contains(out.String(), "Next: sudo conflux up\n") {
		t.Errorf("pre-existing gateway printed wrong Next hint:\n%s", out.String())
	}

	// Non-dataNode fixed-term seed manifest with saved OutboundOnly or Gateway must NOT suggest `conflux seed`.
	for name, cfg := range map[string]config.Config{
		"outboundOnly": {Mode: config.ModeTUN, OutboundOnly: true},
		"gateway":      {Mode: config.ModeTUN, Gateway: true},
	} {
		t.Run("seed-guard-"+name, func(t *testing.T) {
			d, path := site(t, genesisSeedDoc)
			if err := config.Save(d, &cfg); err != nil {
				t.Fatal(err)
			}
			out, _ := captureUI(t)
			if err := importCredential(d, path, "", ""); err != nil {
				t.Fatalf("importCredential (seed guard %s): %v", name, err)
			}
			if strings.Contains(out.String(), "conflux seed") || !strings.Contains(out.String(), "Next: sudo conflux up\n") {
				t.Errorf("seed guard (%s) printed wrong Next hint:\n%s", name, out.String())
			}
		})
	}

	// Gateway exit manifest when conflux.json already has an IPv4 includes --no-ipv4 in Next:.
	d, path = site(t, fallbackNodeDoc)
	ip := "10.128.0.7/24"
	if err := config.Save(d, &config.Config{Mode: config.ModeTUN, IPv4: &ip}); err != nil {
		t.Fatal(err)
	}
	out, _ = captureUI(t)
	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential (pre-existing ipv4): %v", err)
	}
	if !strings.Contains(out.String(), "Next: sudo conflux up --serve-exit --gateway --no-ipv4") {
		t.Errorf("gateway with pre-existing ipv4 missing --no-ipv4 hint:\n%s", out.String())
	}

	// Machine already on an uplink does not have fallback listener/after seeded by enrol.
	d, path = site(t, fallbackNodeDoc)
	if err := config.Save(d, &config.Config{Mode: config.ModeTUN, Uplink: "/dev/ttyUSB0"}); err != nil {
		t.Fatal(err)
	}
	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential (pre-existing uplink): %v", err)
	}
	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FallbackListen != "" || cfg.FallbackDomain != "" || cfg.FallbackAfter != "" {
		t.Errorf("enrol seeded fallback onto an uplink config: %+v", cfg)
	}

	// Machine already in gateway mode skips a manifest's ipv4 (without saving or printing it)
	// and refuses an explicit --ipv4.
	d, path = site(t, guardianDoc)
	if err := config.Save(d, &config.Config{Mode: config.ModeTUN, ServeExit: true, Gateway: true}); err != nil {
		t.Fatal(err)
	}
	if err := importCredential(d, path, "", "10.128.0.9/24"); err == nil || !strings.Contains(err.Error(), "--gateway") {
		t.Errorf("enrol --ipv4 on gateway config = %v, want --gateway refusal", err)
	}

	out, _ = captureUI(t)
	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential (pre-existing gateway): %v", err)
	}
	cfg, err = config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OverlayIPv4() != "" {
		t.Errorf("enrol seeded ipv4 %q onto a gateway config", cfg.OverlayIPv4())
	}
	if strings.Contains(out.String(), "  ipv4") {
		t.Errorf("enrol printed unsaved ipv4 for a gateway config:\n%s", out.String())
	}
}

// TestSeedExportIgnoresNull: an explicit JSON null for a manifest's export field means no
// export block, so seedExport must leave cfg.Export nil rather than allocating an empty struct.
func TestSeedExportIgnoresNull(t *testing.T) {
	doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [], "export": null`, 1)
	d, path := site(t, doc)

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential with null export: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Export != nil {
		t.Errorf("cfg.Export = %+v, want nil for manifest with \"export\": null", cfg.Export)
	}
}

func TestEnrolOutboundOnlyIsHintOnly(t *testing.T) {
	doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [], "outboundOnly": true`, 1)
	d, path := site(t, doc)
	out, _ := captureUI(t)

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.OutboundOnly {
		t.Errorf("cfg.OutboundOnly = true, want false (enrol must not auto-obey outboundOnly)")
	}

	if !strings.Contains(out.String(), "outboundOnly") || !strings.Contains(out.String(), "Next: sudo conflux up --outbound-only") {
		t.Errorf("enrol output missing outboundOnly hint:\n%s", out.String())
	}
}

func TestEnrolDataNodeIsHintOnly(t *testing.T) {
	doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [], "dataNode": true`, 1)
	d, path := site(t, doc)
	out, _ := captureUI(t)

	if err := importCredential(d, path, "", ""); err != nil {
		t.Fatalf("importCredential: %v", err)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.DataEnabled() {
		t.Errorf("cfg.DataEnabled() = true, want false (enrol must not auto-enable dataNode)")
	}

	if !strings.Contains(out.String(), "dataNode") || !strings.Contains(out.String(), "Next: sudo conflux datanode --s3-listen overlay:9000") {
		t.Errorf("enrol output missing dataNode hint:\n%s", out.String())
	}
}

func TestEnrolDataNodeHintCombinations(t *testing.T) {
	t.Run("dataNode-and-outboundOnly", func(t *testing.T) {
		doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [], "dataNode": true, "outboundOnly": true`, 1)
		d, path := site(t, doc)
		out, _ := captureUI(t)

		if err := importCredential(d, path, "", ""); err != nil {
			t.Fatalf("importCredential: %v", err)
		}

		got := out.String()
		if strings.Contains(got, "datanode --outbound-only") {
			t.Errorf("contradictory hint suggested datanode --outbound-only:\n%s", got)
		}
		if !strings.Contains(got, "Next: sudo conflux up --outbound-only --data\n") {
			t.Errorf("expected up --outbound-only --data hint (no overlay S3), got:\n%s", got)
		}
	})

	t.Run("dataNode-and-gateway", func(t *testing.T) {
		doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [], "dataNode": true, "gateway": true`, 1)
		d, path := site(t, doc)
		out, _ := captureUI(t)

		if err := importCredential(d, path, "", ""); err != nil {
			t.Fatalf("importCredential: %v", err)
		}

		got := out.String()
		if strings.Contains(got, "--s3-listen overlay:9000") {
			t.Errorf("gateway hint must not suggest --s3-listen overlay:9000:\n%s", got)
		}
		if !strings.Contains(got, "--data") {
			t.Errorf("gateway+dataNode hint missing --data:\n%s", got)
		}
	})

	t.Run("dataNode-fixedTerm-listenPort", func(t *testing.T) {
		doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [], "dataNode": true, "listenPort": 4700`, 1)
		doc = strings.Replace(doc, `"renewalUrl": "https://guardian.example.gov/nodes/abc/credential",`, "", 1)
		doc = strings.Replace(doc, `"renewalAuth": "node-secret",`, "", 1)
		doc = strings.Replace(doc, `"renewalSecret": "abc.c2VjcmV0",`, "", 1)
		d, path := site(t, doc)
		out, _ := captureUI(t)

		if err := importCredential(d, path, "", ""); err != nil {
			t.Fatalf("importCredential: %v", err)
		}

		if got := out.String(); !strings.Contains(got, "Next: sudo conflux datanode --s3-listen overlay:9000  (or: sudo conflux seed --data --s3-listen overlay:9000)") {
			t.Errorf("expected datanode/seed hint with --s3-listen overlay:9000, got:\n%s", got)
		}
	})

	for _, tc := range []struct {
		name      string
		cfg       config.Config
		extra     string
		fixedTerm bool
		wantSub   string
	}{
		{
			name:    "saved-gateway-manifest-dataNode-exit-gateway",
			cfg:     config.Config{Mode: config.ModeTUN, Gateway: true, ServeExit: false},
			extra:   `"dataNode": true, "exit": true, "gateway": true`,
			wantSub: "Next: sudo conflux up --serve-exit --gateway",
		},
		{
			name:    "saved-gateway-manifest-dataNode-exit",
			cfg:     config.Config{Mode: config.ModeTUN, Gateway: true, ServeExit: false},
			extra:   `"dataNode": true, "exit": true`,
			wantSub: "Next: sudo conflux up --serve-exit",
		},
		{
			name:    "saved-outboundOnly-manifest-dataNode-exit",
			cfg:     config.Config{Mode: config.ModeTUN, OutboundOnly: true},
			extra:   `"dataNode": true, "exit": true`,
			wantSub: "Next: sudo conflux up --serve-exit",
		},
		{
			name:      "saved-outboundOnly-manifest-dataNode-fixedTerm",
			cfg:       config.Config{Mode: config.ModeTUN, OutboundOnly: true},
			extra:     `"dataNode": true, "listenPort": 4700`,
			fixedTerm: true,
			wantSub:   "Next: sudo conflux up --data",
		},
		{
			name:    "saved-gateway-subnets-manifest-dataNode",
			cfg:     config.Config{Mode: config.ModeTUN, Gateway: true, Subnets: []string{"10.0.0.0/24"}},
			extra:   `"dataNode": true`,
			wantSub: "Next: sudo conflux up --data",
		},
		{
			name:    "saved-gateway-serveExit-manifest-dataNode-exit-gateway",
			cfg:     config.Config{Mode: config.ModeTUN, Gateway: true, ServeExit: true},
			extra:   `"dataNode": true, "exit": true, "gateway": true`,
			wantSub: "Next: sudo conflux up --data",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(guardianDoc, `"taints": []`, `"taints": [], `+tc.extra, 1)
			if tc.fixedTerm {
				doc = strings.Replace(doc, `"renewalUrl": "https://guardian.example.gov/nodes/abc/credential",`, "", 1)
				doc = strings.Replace(doc, `"renewalAuth": "node-secret",`, "", 1)
				doc = strings.Replace(doc, `"renewalSecret": "abc.c2VjcmV0",`, "", 1)
			}
			d, path := site(t, doc)
			if err := config.Save(d, &tc.cfg); err != nil {
				t.Fatal(err)
			}
			out, _ := captureUI(t)

			if err := importCredential(d, path, "", ""); err != nil {
				t.Fatalf("importCredential: %v", err)
			}

			got := out.String()
			if strings.Contains(got, "--s3-listen overlay:9000") {
				t.Errorf("%s: enrol hint must not suggest --s3-listen overlay:9000:\n%s", tc.name, got)
			}
			if !strings.Contains(got, "--data") || !strings.Contains(got, tc.wantSub) {
				t.Errorf("%s: enrol hint missing %q / --data:\n%s", tc.name, tc.wantSub, got)
			}
		})
	}
}
