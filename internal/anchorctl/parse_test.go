package anchorctl

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The fixtures below are the exact shapes anchorctl prints: printStarted and the
// status printer in anchor's cmd/anchorctl/lifecycle.go, as a live alpha node printed
// them -- the tabwriter padding every row to the widest key, the extra space Println
// leaves after "overlay ", the prefix length on the overlay address, the three-cell
// ipv4 row with a bare address, the short realm path, and proxy rows naming the IPv4
// listener beside the overlay one. Only the ID and the addresses are made up. If an
// anchor upgrade changes the shape, these fail, which is the entire point of pinning
// them.

const wantID = "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"

const startedOutput = `anchor ` + wantID + `
  underlay 203.0.113.9:41641
  overlay  fd80:c4b9:99ae:c540:9d81:a45c:141a:1ce5/48
  hardware 5a:f0:a9:da:4e:32
`

const statusOutput = `10:40:44  reachability=nat-cone  mtu=65510  peers=3  up=2h14m0s
  anchor          ` + wantID + `
  underlay        203.0.113.9:41641
  fallback        [::]:443
  overlay         fd80:c4b9:99ae:c540:9d81:a45c:141a:1ce5/48
  ipv4            10.128.0.7  egress and ingress, translated
  hardware        5a:f0:a9:da:4e:32
  fips140         on, Go Cryptographic Module v1.26.0
  realm           tglwuedqqa/snnfpxzuti
  cut depth 0     joined to full tree
  renew by        2026-10-04T10:40:39Z
  works until     2026-10-04T10:40:39Z
  proxy 53/udp    [fd80:c4b9:99ae:c540:9d81:a45c:141a:1ce5]:53, 10.128.0.7:53 → 127.0.0.1:53  (1 live, 4 opened)
  proxy 8080/tcp  [fd80:c4b9:99ae:c540:9d81:a45c:141a:1ce5]:8080, 10.128.0.7:8080 → 127.0.0.1:3000
  observer        not observing
`

const notRunningOutput = "no anchor is running\n  fips140   on, Go Cryptographic Module v1.26.0\n  observer  not observing\n"

// What status prints of the observer, which anchord always serves: the row comes last, padded
// with the rest of its block, beside an anchor and with none -- observing, under a credential
// whose expiry the row carries, stopped, and stopped by a capture that ended.
const (
	observingAloneOutput = `no anchor is running
  fips140   off, Go Cryptographic Module latest
  observer  af_packet, 2 flows held, 32 packets taken; credential valid until 2026-12-24T05:17:38Z
`
	observerFailedOutput = `no anchor is running
  fips140   off, Go Cryptographic Module latest
  observer  not observing: capture: reading the ring: network is down
`
	observingBesideOutput = `10:40:44  reachability=nat-cone  mtu=65510  peers=3  up=2h14m0s
  anchor          ` + wantID + `
  fips140         on, Go Cryptographic Module v1.26.0
  works until     2026-10-04T10:40:39Z
  observer        af_packet, 12 flows held, 3480 packets taken, 7 copies dropped; credential valid until 2026-10-04T10:40:39Z
`
)

// What anchor prints beside a TUN anchor: the observer's row carrying the overlay's figures
// after its own, and the credential's expiry after those, and the interface row a TUN anchor
// adds after the IPv4 one, named after the anchor, as the status printer in anchor's
// cmd/anchorctl/lifecycle.go places it.
const tunObservingOutput = `04:16:16  reachability=unknown  mtu=65510  peers=0  up=2s
  anchor       anchorqsgwfbu4sk2mkzxmmsydbzcj2cg7rstcjrmsekf2bpaxsdiinmyq
  underlay     192.0.2.2:49055
  overlay      fd71:ff98:76e8:d537:85a5:1bce:c340:f9bb/48
  ipv4         100.127.255.254  egress only, translated; not advertised
  interface    anchorqsgwfbu4s
  hardware     6a:a7:8f:8b:b1:09
  fips140      on, Go Cryptographic Module v1.26.0
  realm        eocs6meuty
  cut depth 0  joined to full tree
  renew by     2026-11-02T04:16:00Z
  works until  2026-11-02T04:16:00Z
  observer     af_packet, 5 flows held, 24 packets taken; overlay of qsgwfbu4sk, 0 flows held, 0 packets taken; credential valid until 2026-11-02T04:16:00Z
`

func TestParseStatusNotRunning(t *testing.T) {
	if st := ParseStatus(notRunningOutput); st.Running || st.ID != "" {
		t.Errorf("ParseStatus(%q) = %+v, want nothing running", notRunningOutput, st)
	}
}

// TestParseStatusReadsTheAnchor: what status says of a running anchor -- its ID, its overlay
// address, when its credential stops working, and the interface a TUN anchor holds, which a
// userspace one has none of -- read off the rows as anchor pads them.
func TestParseStatusReadsTheAnchor(t *testing.T) {
	st := ParseStatus(statusOutput)

	if !st.Running || st.ID != wantID {
		t.Errorf("ParseStatus(statusOutput) = running %v, ID %q; want running, %q", st.Running, st.ID, wantID)
	}

	if want := []string{"fd80:c4b9:99ae:c540:9d81:a45c:141a:1ce5/48"}; !slices.Equal(st.Overlay, want) {
		t.Errorf("ParseStatus(statusOutput).Overlay = %q, want %q", st.Overlay, want)
	}

	if want := time.Date(2026, 10, 4, 10, 40, 39, 0, time.UTC); !st.WorksUntil.Equal(want) {
		t.Errorf("ParseStatus(statusOutput).WorksUntil = %v, want %v", st.WorksUntil, want)
	}

	if st.Interface != "" {
		t.Errorf("ParseStatus(statusOutput).Interface = %q, want none in userspace", st.Interface)
	}

	if st.FallbackListen != "[::]:443" {
		t.Errorf("ParseStatus(statusOutput).FallbackListen = %q, want [::]:443", st.FallbackListen)
	}

	if got := ParseStatus(tunObservingOutput).Interface; got != "anchorqsgwfbu4s" {
		t.Errorf("ParseStatus(tunObservingOutput).Interface = %q, want anchorqsgwfbu4s", got)
	}

	spaced := strings.Replace(tunObservingOutput, "interface    anchorqsgwfbu4s", "interface    My VeilNet", 1)
	if got := ParseStatus(spaced).Interface; got != "My VeilNet" {
		t.Errorf("ParseStatus(spaced interface).Interface = %q, want %q", got, "My VeilNet")
	}

	if st.DNSListen != "" {
		t.Errorf("ParseStatus(statusOutput).DNSListen = %q, want empty", st.DNSListen)
	}

	withDNS := strings.Replace(statusOutput, "  fallback        [::]:443\n", "  fallback        [::]:443\n  dns             127.0.0.1:5353\n", 1)
	if got := ParseStatus(withDNS).DNSListen; got != "127.0.0.1:5353" {
		t.Errorf("ParseStatus(withDNS).DNSListen = %q, want 127.0.0.1:5353", got)
	}
}

func TestParseStatusReadsTheObserver(t *testing.T) {
	for name, tc := range map[string]struct {
		out          string
		anchor, runs bool
		failed       bool
		note         string
	}{
		"observing, no anchor":   {observingAloneOutput, false, true, false, "af_packet, 2 flows held, 32 packets taken; credential valid until 2026-12-24T05:17:38Z"},
		"stopped, no anchor":     {notRunningOutput, false, false, false, "not observing"},
		"failed, no anchor":      {observerFailedOutput, false, false, true, "not observing: capture: reading the ring: network is down"},
		"beside an anchor":       {observingBesideOutput, true, true, false, "af_packet, 12 flows held, 3480 packets taken, 7 copies dropped; credential valid until 2026-10-04T10:40:39Z"},
		"and its overlay":        {tunObservingOutput, true, true, false, "af_packet, 5 flows held, 24 packets taken; overlay of qsgwfbu4sk, 0 flows held, 0 packets taken; credential valid until 2026-11-02T04:16:00Z"},
		"stopped, beside anchor": {statusOutput, true, false, false, "not observing"},
	} {
		st := ParseStatus(tc.out)

		if st.Running != tc.anchor {
			t.Errorf("%s: Running = %v, want %v", name, st.Running, tc.anchor)
		}

		o := st.Observer
		if o.Running != tc.runs || o.Failed() != tc.failed || o.Note != tc.note {
			t.Errorf("%s: Observer = %+v (failed %v), want running %v, failed %v, note %q",
				name, o, o.Failed(), tc.runs, tc.failed, tc.note)
		}
	}
}

// TestParseStartedReadsTheID: the AnchorID comes from `anchorctl start`'s own first row.
func TestParseStartedReadsTheID(t *testing.T) {
	if got := ParseStarted(startedOutput).ID; got != wantID {
		t.Errorf("ParseStarted(%q).ID = %q, want %q", startedOutput, got, wantID)
	}
}

// TestParseStartedIsResilient: garbage must not panic, and must not invent an ID.
func TestParseStartedIsResilient(t *testing.T) {
	for _, in := range []string{"", "\n", "anchor", "some unrelated error text", "anchor \n", "anchor x y\n"} {
		if got := ParseStarted(in).ID; got != "" {
			t.Errorf("ParseStarted(%q).ID = %q, want empty", in, got)
		}

		if got := ParseStatus(in); got.Running {
			t.Errorf("ParseStatus(%q).Running = true", in)
		}
	}
}

// metricsOutput is the head of `anchorctl metrics` from a live node, labelled series
// and an observation summary included.
const metricsOutput = `anchor_connections                                    1
anchor_frames_flooded_total                           0
anchor_gate_dropped_total{reason=not_quic}            0
anchor_lan_peers_found_total{iface=eth0}              2
anchor_overlay_mtu_bytes                              65510
anchor_rtt_seconds                                    n=4 mean=0.00214123575 min=0.001294105 max=0.002989687
`

func TestParseMetric(t *testing.T) {
	for name, want := range map[string]float64{
		MetricConnections:                          1,
		"anchor_overlay_mtu_bytes":                 65510,
		"anchor_lan_peers_found_total{iface=eth0}": 2,
	} {
		v, ok := ParseMetric(metricsOutput, name)
		if !ok || v != want {
			t.Errorf("ParseMetric(%s) = %v, %v; want %v", name, v, ok, want)
		}
	}

	// A labelled series is not its bare name, and a summary has no single value.
	for _, name := range []string{"anchor_lan_peers_found_total", "anchor_rtt_seconds", "anchor_absent"} {
		if v, ok := ParseMetric(metricsOutput, name); ok {
			t.Errorf("ParseMetric(%s) = %v, want absent", name, v)
		}
	}
}

// TestParseMetricIsResilient: no metrics yet, and junk, read as absent rather than a
// panic. The supervisor reads this on a timer and must not die of it. (No anchor at all
// is not output: anchorctl metrics fails, and the watcher asks status instead.)
func TestParseMetricIsResilient(t *testing.T) {
	for _, in := range []string{"", "no metrics yet\n", "garbage\n", "anchor_connections\n"} {
		if v, ok := ParseMetric(in, MetricConnections); ok {
			t.Errorf("ParseMetric(%q) = %v, want absent", in, v)
		}
	}
}

// TestParseObservingReadsTheIdentity: the AnchorID the observer runs as, from its `as` row as a
// live anchord printed it, which is where a machine that only observes learns the ID its
// credential is renewed by; and nothing from output that names none.
func TestParseObservingReadsTheIdentity(t *testing.T) {
	const live = `observing with  af_packet
  since         0s
  flows         0 held
  packets       0 taken
  overlay       no anchor running
  records       0, in 0 inventory entries
  as            anchork3v7q7rzt2fwxm4hbe6ndl5tsgcaypuvy3iq7jkob2zr45hxwdmq
  realm         4fh2aq7xkd
  credential    valid until 2027-11-17T00:00:00Z
`

	if got := ParseObserving(live); got != "anchork3v7q7rzt2fwxm4hbe6ndl5tsgcaypuvy3iq7jkob2zr45hxwdmq" {
		t.Errorf("ParseObserving = %q", got)
	}

	if got := ParseObserving("not observing\n  packets  0 taken\n"); got != "" {
		t.Errorf("ParseObserving of an observer naming no identity = %q, want none", got)
	}
}

// TestParseRenewedReadsTheChainsOwnExpiry: what anchorctl renew prints, as anchor's
// cmd/anchorctl/lifecycle.go prints it, gives the chain's own expiry from its `works until` row,
// never the `renew by` date above it, which a cut in the tree brings earlier; and none where the
// row is not there.
func TestParseRenewedReadsTheChainsOwnExpiry(t *testing.T) {
	const out = `renewed in realm 7be1a0c4
  renew by     2027-01-05T00:00:00Z  (in 523h0m0s)
  works until  2027-01-12T00:00:00Z
  cut depth 0  joined to full tree
  pushed to connected peers; connections drop at old expiry if unrenewed
`

	if got, want := ParseRenewed(out), time.Date(2027, 1, 12, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("ParseRenewed = %s, want %s", got, want)
	}

	for _, out := range []string{
		"renewed in realm 7be1a0c4\n  renew by     2027-01-05T00:00:00Z  (in 523h0m0s)\n  cut depth 0\n",
		"  works until  soon\n",
		"",
	} {
		if got := ParseRenewed(out); !got.IsZero() {
			t.Errorf("ParseRenewed(%q) = %s, want none", out, got)
		}
	}
}

func TestParseEventLine(t *testing.T) {
	for _, tc := range []struct {
		line string
		kind string
		ok   bool
	}{
		{"10:40:44  cred-renewal-due      this anchor's own credential expires at 2026-10-04T10:40:39Z and is due for renewal", EventKindCredRenewalDue, true},
		{"10:40:45  canary-hit           abcd123456 rule-1", "canary-hit", true},
		{"10:40:46  peer-connected       abcd123456", "peer-connected", true},
		{"10:40:47  ... 4 events dropped (watcher behind)", "", false},
		{"", "", false},
		{"   ", "", false},
		{"not-a-time  cred-renewal-due  foo", "", false},
		{"10:40  cred-renewal-due  foo", "", false},
		{"10:40:4a  cred-renewal-due  foo", "", false},
		{"10:40:44", "", false},
		{"10:40:44   ", "", false},
	} {
		kind, _, ok := ParseEvent(tc.line)
		if kind != tc.kind || ok != tc.ok {
			t.Errorf("ParseEvent(%q) = (%q, _, %v), want (%q, %v)", tc.line, kind, ok, tc.kind, tc.ok)
		}
	}
}

func TestParseEventAndCredRenewalDueExpiry(t *testing.T) {
	kind, detail, ok := ParseEvent("10:40:44  cred-renewal-due      this anchor's own credential expires at 2026-10-04T10:40:39Z and is due for renewal")
	if !ok || kind != EventKindCredRenewalDue {
		t.Fatalf("ParseEvent = (%q, %q, %v), want kind %q and ok=true", kind, detail, ok, EventKindCredRenewalDue)
	}

	wantDetail := "this anchor's own credential expires at 2026-10-04T10:40:39Z and is due for renewal"
	if detail != wantDetail {
		t.Fatalf("ParseEvent detail = %q, want %q", detail, wantDetail)
	}

	wantExp := time.Date(2026, 10, 4, 10, 40, 39, 0, time.UTC)
	gotExp, gotOK := ParseCredRenewalDueExpiry(detail)
	if !gotOK || !gotExp.Equal(wantExp) {
		t.Errorf("ParseCredRenewalDueExpiry(%q) = (%s, %v), want (%s, true)", detail, gotExp, gotOK, wantExp)
	}

	// Trailing timestamp with no suffix text, and offset normalization to UTC.
	if exp, ok := ParseCredRenewalDueExpiry("expires at 2026-10-04T12:40:39+02:00"); !ok || !exp.Equal(wantExp) {
		t.Errorf("ParseCredRenewalDueExpiry offset = (%s, %v), want (%s, true)", exp, ok, wantExp)
	}

	for _, bad := range []string{"", "expires soon", "expires at not-a-time and is due"} {
		if exp, ok := ParseCredRenewalDueExpiry(bad); ok || !exp.IsZero() {
			t.Errorf("ParseCredRenewalDueExpiry(%q) = (%s, %v), want (zero, false)", bad, exp, ok)
		}
	}

	// Event line with kind only has empty detail.
	if k, d, ok := ParseEvent("10:40:46  peer-connected"); !ok || k != "peer-connected" || d != "" {
		t.Errorf("ParseEvent kind-only = (%q, %q, %v), want (\"peer-connected\", \"\", true)", k, d, ok)
	}
}

func TestParseDataStatus(t *testing.T) {
	const running = `running:         true
anchor_attached: true
dir:             /var/lib/conflux/data
zone:            zone-a
pqc_suite:       ML-KEM-1024+AES-256-GCM
s3_listen:       overlay:9000  region: veilnet  access_key_id: AKIAEXAMPLE
s3_endpoint:     http://[fd80::1]:9000
s3_endpoint:     http://10.128.0.7:9000
max_bytes:       10737418240  stored_bytes: 2147483648  available_bytes: 8589934592
max_object_bytes: 1073741824
disk_free_bytes: 53687091200  disk_total_bytes: 107374182400
buckets:         2  objects: 10  shards: 40  active_streams: 3
ops:             55  refused: 2  repairs: 1  bitrot: 4  canaries: 5
s3_credentials:  auto-generated via crypto/rand (shown once)
  AWS_ACCESS_KEY_ID=AKIAEXAMPLE
  AWS_SECRET_ACCESS_KEY=should-never-appear
`
	st := ParseDataStatus(running)
	if !st.Running || !st.AnchorAttached || st.Dir != "/var/lib/conflux/data" || st.Zone != "zone-a" || st.PQCSuite != "ML-KEM-1024+AES-256-GCM" {
		t.Fatalf("unexpected basic fields: %+v", st)
	}
	if st.S3Listen != "overlay:9000" || st.S3Region != "veilnet" || st.S3AccessKeyID != "AKIAEXAMPLE" {
		t.Fatalf("unexpected s3 fields: %+v", st)
	}
	if wantEP := []string{"http://[fd80::1]:9000", "http://10.128.0.7:9000"}; !slices.Equal(st.S3Endpoints, wantEP) {
		t.Fatalf("S3Endpoints = %v, want %v", st.S3Endpoints, wantEP)
	}
	if st.MaxBytes != 10<<30 || st.StoredBytes != 2<<30 || st.AvailableBytes != 8<<30 {
		t.Fatalf("unexpected quota fields: max=%d stored=%d avail=%d", st.MaxBytes, st.StoredBytes, st.AvailableBytes)
	}
	if st.MaxObjectBytes != 1<<30 {
		t.Fatalf("MaxObjectBytes = %d, want %d", st.MaxObjectBytes, uint64(1<<30))
	}
	if st.DiskFreeBytes != 50<<30 || st.DiskTotalBytes != 100<<30 {
		t.Fatalf("unexpected disk fields: free=%d total=%d", st.DiskFreeBytes, st.DiskTotalBytes)
	}
	if st.Buckets != 2 || st.Objects != 10 || st.Shards != 40 || st.ActiveStreams != 3 {
		t.Fatalf("unexpected storage counts: %+v", st)
	}
	if st.TotalOps != 55 || st.TotalRefused != 2 || st.TotalRepairs != 1 || st.TotalBitrot != 4 || st.TotalCanaries != 5 {
		t.Fatalf("unexpected op counts: %+v", st)
	}

	unlimited := ParseDataStatus("running: true\nzone: rack-b\nmax_object_bytes: unlimited\n")
	if unlimited.Zone != "rack-b" || unlimited.MaxObjectBytes != 0 {
		t.Errorf("unlimited parse = zone=%q maxObjectBytes=%d, want zone=rack-b maxObjectBytes=0", unlimited.Zone, unlimited.MaxObjectBytes)
	}

	stopped := ParseDataStatus("running:         false\nanchor_attached: false\nbuckets:         0  objects: 0  shards: 0  active_streams: 0\n")
	if stopped.Running || stopped.AnchorAttached {
		t.Errorf("stopped status = %+v", stopped)
	}

	emptyReg := ParseDataStatus("running: true\ns3_listen: 127.0.0.1:9000  region:   access_key_id: AKIA\n")
	if emptyReg.S3Listen != "127.0.0.1:9000" || emptyReg.S3Region != "" || emptyReg.S3AccessKeyID != "AKIA" {
		t.Errorf("empty region parse = %+v, want listen=127.0.0.1:9000 region=\"\" key=AKIA", emptyReg)
	}
}

// TestParsePeers pins ParsePeers against anchor/cmd/anchorctl/node.go's printPeerTable shape
// (including real contract.ReachabilityName values, multi-word "REALM PATH" header, CRLF,
// truncated rows, hyphenated carrier, and "-"/"?" placeholders).
func TestParsePeers(t *testing.T) {
	full := strings.Join([]string{
		"ANCHOR                                                      REALM PATH                                                  RELAY  STATE      CONN      CARRIER      OVERLAY                                  IPV4          HARDWARE           REACH       RTT",
		"anchordata1                                                 realmroot/realmsub                                          yes    connected  out*,in   fallback-h2  fdb5:6fb7:2472:a322::2                   10.128.99.2   aa:bb:cc:dd:ee:01  nat-cone    31ms",
		"anchorknown2                                                ?                                                           no     known      -         -            fdb5:6fb7:2472:a322::3                   -             aa:bb:cc:dd:ee:02  unreported  -",
		"   ",
		"-                                                           ?                                                           no     known      -         -            fd80::9                                  -             -                  unreported  -",
		"anchorshort3                                                ?                                                           yes    connected",
	}, "\r\n") + "\r\n"

	got := ParsePeers(full)
	want := []Peer{
		{
			ID:           "anchordata1",
			OverlayIPv6:  "fdb5:6fb7:2472:a322::2",
			OverlayIPv4:  "10.128.99.2",
			Connected:    true,
			OffersRelay:  true,
			Carrier:      "fallback-h2",
			Reachability: "nat-cone",
			RTT:          "31ms",
		},
		{
			ID:           "anchorknown2",
			OverlayIPv6:  "fdb5:6fb7:2472:a322::3",
			Reachability: "unreported",
		},
		{
			ID:          "anchorshort3",
			Connected:   true,
			OffersRelay: true,
		},
	}

	if !slices.Equal(got, want) {
		t.Fatalf("ParsePeers(full) =\n%+v\nwant\n%+v", got, want)
	}

	for _, empty := range []string{"", "   \n  ", "no peers\n", "\n  NO PEERS\r\n", "OTHER  COL\nfoo  bar\n"} {
		if peers := ParsePeers(empty); len(peers) != 0 {
			t.Errorf("ParsePeers(%q) = %+v, want empty", empty, peers)
		}
	}

	compact := "ANCHOR      RELAY  STATE      RTT\nanchorcmp1  No     Connected  12ms\n"
	wantCompact := []Peer{{ID: "anchorcmp1", Connected: true, RTT: "12ms"}}
	if got := ParsePeers(compact); !slices.Equal(got, wantCompact) {
		t.Errorf("ParsePeers(compact) = %+v, want %+v", got, wantCompact)
	}
}

func TestParseRotatedS3Credentials(t *testing.T) {
	const secret = "rotated-secret-must-never-leak-123"
	out := `s3_credentials:  rotated via crypto/rand (shown once)
  AWS_ACCESS_KEY_ID=VNROTATED123
  AWS_SECRET_ACCESS_KEY=` + secret + `
  AWS_DEFAULT_REGION=veilnet
  endpoint_url=http://[fd80::1]:9000
  endpoint_url=http://10.128.0.7:9000
`
	creds, err := ParseRotatedS3Credentials(out)
	if err != nil {
		t.Fatalf("ParseRotatedS3Credentials: %v", err)
	}
	if creds.AccessKeyID != "VNROTATED123" || creds.SecretAccessKey != secret || creds.Region != "veilnet" {
		t.Fatalf("unexpected creds fields: ak=%q reg=%q", creds.AccessKeyID, creds.Region)
	}
	if wantEP := []string{"http://[fd80::1]:9000", "http://10.128.0.7:9000"}; !slices.Equal(creds.Endpoints, wantEP) {
		t.Fatalf("Endpoints = %v, want %v", creds.Endpoints, wantEP)
	}

	if strings.Contains(creds.String(), secret) || strings.Contains(creds.GoString(), secret) {
		t.Errorf("RotatedS3Credentials leaked secret in String/GoString: %q / %q", creds.String(), creds.GoString())
	}

	if _, err := ParseRotatedS3Credentials("AWS_ACCESS_KEY_ID=VN1234\n"); err == nil {
		t.Error("expected error when secret key missing")
	}
	if _, err := ParseRotatedS3Credentials("AWS_SECRET_ACCESS_KEY=" + secret + "\n"); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("expected error without leaking secret, got: %v", err)
	}
}
