package anchorctl_test

import (
	"maps"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/anchortest"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
)

// flagLine matches the way Go's flag package prints a flag in a usage block:
// a tab, a dash, the name, then either a type or end of line.
var flagLine = regexp.MustCompile(`(?m)^\s+-([a-z0-9-]+)`)

// TestEveryFlagWeUseExists runs the embedded anchorctl and checks that every flag
// conflux's argv names is one it actually has.
//
// This is the test that catches an anchor upgrade renaming or dropping a flag. Go's
// flag package refuses an unknown flag rather than ignoring it, so the failure would
// otherwise be a daemon that will not start -- discovered after the binaries were
// dropped into anchor/bin and shipped, not before.
func TestEveryFlagWeUseExists(t *testing.T) {
	anchortest.Require(t)

	// Only anchorctl's usage is asked, so the one usage asks: nothing extracted.
	bin, done, _, err := libexec.ForUsage(paths.Dirs{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("ForUsage: %v", err)
	}
	t.Cleanup(done)

	yes := true

	cache := map[string]map[string]bool{}
	for _, sub := range []struct {
		name string
		argv []string
	}{
		{"start", anchorctl.StartMode{
			TUN: true, TUNName: "veil0", IPv4: "10.0.0.1/24",
			Subnets: []string{"10.0.0.0/24"}, Proxies: nil,
			Dir: "/tmp/x",
		}.Args()},
		{"start-proxy", anchorctl.StartMode{
			Proxies: []string{"8080=127.0.0.1:1"}, Dir: "/tmp/x",
		}.Args()},
		// A failure here means the embedded pair predates the generic uplink, not
		// that conflux is wrong: refresh anchor/bin from an anchor that has it.
		{"start-uplink", anchorctl.StartMode{
			TUN:    true,
			Uplink: "/dev/ttyUSB0:115200", Dir: "/tmp/x",
		}.Args()},
		// Named separately because -peers is the one flag conflux omits when the
		// operator names nothing, so the cases above never carry it.
		{"start-peers", anchorctl.StartMode{
			TUN: true, Dir: "/tmp/x",
			Peers: []string{"genesis.veilnet.com.au:4700"},
		}.Args()},
		// The flags conflux passes only when set, so the cases above never carry them.
		{"start-tuning", anchorctl.StartMode{
			Proxies: []string{"8080=127.0.0.1:1"}, Dir: "/tmp/x",
			IPv4: "10.0.0.1", Port: 4711, LowLatency: true, LANDiscovery: &yes,
		}.Args()},
		{"start-gateway-fallback", anchorctl.StartMode{
			TUN: true, Dir: "/tmp/x", ServeExit: true, Gateway: true,
			FallbackPeers:     []string{"anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://seed.example:443"},
			FallbackListen:    ":443",
			FallbackDomain:    "gn1.veilnet.org",
			FallbackPath:      "/anchor",
			FallbackAfter:     "10s",
			FallbackAdvertise: []string{"https://gn1.veilnet.org/anchor"},
		}.Args()},
		{"start-fallback-cert", anchorctl.StartMode{
			Dir:            "/tmp/x",
			Port:           4700,
			FallbackListen: ":443",
			FallbackCert:   "/etc/ssl/cert.pem",
			FallbackKey:    "/etc/ssl/key.pem",
		}.Args()},
		{"start-security", anchorctl.StartMode{
			TUN:             true,
			Dir:             "/tmp/x",
			OutboundOnly:    true,
			CredRenewalLead: "15m",
			RateLimit:       &config.RateLimit{PacketsPerSec: 1000, NewFlowsPerSec: 50, SYNsPerSec: 20},
			CryptoGate: &config.CryptoGate{
				Mode:          "enforce",
				DenyPlaintext: true,
				MinTLSVersion: "1.3",
				RequirePQC:    true,
				UnknownAction: "deny",
				ExemptDNS:     true,
				AllowPorts:    []uint32{22, 443},
				MatchTaints:   []string{"prod"},
			},
			DNSListen: "127.0.0.1:5353",
		}.Args()},
		{"renew", anchorctl.RenewArgs()},
		{"stop", anchorctl.StopArgs()},
		{"status", anchorctl.StatusArgs()},
		{"peers", anchorctl.PeersArgs()},
		{"metrics", anchorctl.MetricsArgs()},
		{"events", anchorctl.EventsArgs()},
		{"observe", anchorctl.ObserveStartArgs(config.Observer{Loopback: true, HideNames: true})},
		{"observe-renew", anchorctl.ObserveRenewArgs()},
		{"observe-stop", anchorctl.ObserveStopArgs()},
		{"export", anchorctl.ExportArgs("collector.example:4317", true, []string{"metrics", "flows"})},
		{"data-start", anchorctl.DataStartArgs("/tmp/data", &config.DataNode{
			Enabled:           true,
			Zone:              "zone-a",
			DataShards:        2,
			ParityShards:      1,
			MaxBytes:          10 << 30,
			MaxObjectBytes:    1 << 30,
			ScrubInterval:     "1h",
			S3Listen:          "127.0.0.1:9000",
			S3Region:          "veilnet",
			S3AccessKeyID:     "AKIAEXAMPLE",
			S3SecretAccessKey: "0123456789abcdef",
			S3CredentialsFile: "/tmp/s3.creds",
		})},
		{"data-stop", anchorctl.DataStopArgs()},
		{"data-status", anchorctl.DataStatusArgs()},
		{"data-rotate-s3-keys", anchorctl.DataRotateS3KeysArgs()},
	} {
		t.Run(sub.name, func(t *testing.T) {
			have, ok := cache[sub.argv[0]]
			if !ok {
				have = supportedFlags(t, bin, sub.argv[0])
				cache[sub.argv[0]] = have
			}

			for _, tok := range sub.argv[1:] {
				// A bare "-" is the stdin marker that -manifest takes as its
				// value, not a flag.
				if tok == "-" || !strings.HasPrefix(tok, "-") {
					continue
				}

				name := strings.TrimPrefix(tok, "-")
				if i := strings.IndexByte(name, '='); i >= 0 {
					name = name[:i]
				}

				if !have[name] {
					t.Errorf("anchorctl %s has no -%s flag; conflux's argv would be refused outright.\n"+
						"  it has: %s", sub.argv[0], name, strings.Join(sorted(have), " "))
				}
			}
		})
	}
}

// TestEmbeddedAnchorctlIsLockdown verifies the embedded anchorctl is the lockdown build:
// realm-root commands such as `root` must not be present.
func TestEmbeddedAnchorctlIsLockdown(t *testing.T) {
	anchortest.Require(t)

	bin, done, _, err := libexec.ForUsage(paths.Dirs{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("ForUsage: %v", err)
	}
	t.Cleanup(done)

	out, err := exec.Command(bin, "root").CombinedOutput()
	if err == nil {
		t.Fatalf("embedded anchorctl accepted `root`; want lockdown refusal:\n%s", out)
	}

	if !strings.Contains(string(out), `unknown command "root"`) {
		t.Errorf("embedded anchorctl `root` said:\n%s\nwant substring %q", out, `unknown command "root"`)
	}
}

// supportedFlags scrapes `anchorctl <sub> -h`. The usage goes to stderr, and the exit
// status is not read: anchorctl answers -h with zero, and a stray failure shows up as
// a flag the scrape did not find.
func supportedFlags(t *testing.T, bin, sub string) map[string]bool {
	t.Helper()

	out, _ := exec.Command(bin, sub, "-h").CombinedOutput()

	found := map[string]bool{}
	for _, m := range flagLine.FindAllStringSubmatch(string(out), -1) {
		found[m[1]] = true
	}

	if len(found) == 0 {
		t.Fatalf("scraped no flags from `anchorctl %s -h`; the output format changed:\n%s", sub, out)
	}

	return found
}

func sorted(m map[string]bool) []string {
	out := slices.Sorted(maps.Keys(m))
	for i := range out {
		out[i] = "-" + out[i]
	}

	return out
}
