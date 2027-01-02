package anchorctl

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
)

var update = flag.Bool("update", false, "rewrite the golden argv files")

// scenarios are the argv shapes conflux can produce. Each is written to a golden
// file, one argument per line, because that turns "the flag is -serve-subnets, not
// -serve-subnet" from a runtime failure on somebody's laptop into a reviewable text diff.
var scenarios = map[string]StartMode{
	"up-minimal": {
		TUN: true,
		Dir: "/var/lib/.conflux/anchor",
	},
	"up-ipv4": {
		TUN:  true,
		IPv4: "10.128.0.7/24", Dir: "/var/lib/.conflux/anchor",
	},
	"up-subnets": {
		TUN:  true,
		IPv4: "10.128.0.7/24", Subnets: []string{"192.168.1.0/24", "eth1"},
		Dir: "/var/lib/.conflux/anchor",
	},
	"up-custom-interface": {
		TUN: true, TUNName: "veil0",
		Dir: "/var/lib/.conflux/anchor",
	},
	// An ephemeral run gives the anchor no directory, so it writes nothing: no -dir at all.
	"up-ephemeral": {
		TUN: true,
	},
	"proxy-ephemeral": {
		Proxies: []string{"8080=127.0.0.1:3000"},
	},
	"proxy-tcp": {
		Proxies: []string{"8080=127.0.0.1:3000"},
		Dir:     "/var/lib/.conflux/anchor",
	},
	"proxy-multi": {
		Proxies: []string{"8080=127.0.0.1:3000", "53/udp=127.0.0.1:53", "5432=[::1]:5432"},
		Dir:     "/var/lib/.conflux/anchor",
	},
	"up-peers": {
		TUN:   true,
		Peers: []string{"genesis.veilnet.com.au:4700"},
		Dir:   "/var/lib/.conflux/anchor",
	},
	"up-peers-many": {
		TUN:   true,
		Peers: []string{"genesis.veilnet.com.au:4700", "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@203.0.113.9:4700"},
		Dir:   "/var/lib/.conflux/anchor",
	},
	"proxy-peers": {
		Proxies: []string{"8080=127.0.0.1:3000"},
		Peers:   []string{"genesis.veilnet.com.au:4700"},
		Dir:     "/var/lib/.conflux/anchor",
	},
	"up-uplink": {
		TUN:    true,
		Uplink: "/dev/ttyUSB0:115200", Dir: "/var/lib/.conflux/anchor",
	},
	"up-uplink-ipv4": {
		TUN:  true,
		IPv4: "10.128.0.7/24", Uplink: "/dev/ttyUSB0", Dir: "/var/lib/.conflux/anchor",
	},
	"proxy-uplink": {
		Proxies: []string{"8080=127.0.0.1:3000"},
		Uplink:  "/dev/ttyS1:57600",
		Dir:     "/var/lib/.conflux/anchor",
	},
	// A userspace router: anchor forwards the subnet and serves the exit from its own
	// process, with -tun=false and nothing on the host.
	"proxy-routes": {
		Subnets:   []string{"192.168.1.0/24", "eth1"},
		ServeExit: true,
		Dir:       "/var/lib/.conflux/anchor",
	},
	"proxy-ipv4": {
		Proxies: []string{"8080=127.0.0.1:3000"},
		IPv4:    "10.128.0.7/24",
		Dir:     "/var/lib/.conflux/anchor",
	},
	"proxy-windows": {
		Proxies: []string{"8080=127.0.0.1:3000"},
		Dir:     `C:\ProgramData\.conflux\anchor`,
	},
	"up-port": {
		TUN:  true,
		Port: 4711, Dir: "/var/lib/.conflux/anchor",
	},
	"up-low-latency": {
		TUN:        true,
		LowLatency: true, Dir: "/var/lib/.conflux/anchor",
	},
	// The three lan-discovery answers. "auto" is the absence of a golden of its own:
	// up-minimal above is it, and the assertion that matters is that no
	// -lan-discovery appears there -- an auto that emitted a flag would override the
	// manifest with anchorctl's default on every machine that never asked.
	"up-lan-discovery-yes": {
		TUN:          true,
		LANDiscovery: boolp(true), Dir: "/var/lib/.conflux/anchor",
	},
	"up-lan-discovery-no": {
		TUN:          true,
		LANDiscovery: boolp(false), Dir: "/var/lib/.conflux/anchor",
	},
	"proxy-lan-discovery-no": {
		Proxies:      []string{"8080=127.0.0.1:3000"},
		LANDiscovery: boolp(false),
		Dir:          "/var/lib/.conflux/anchor",
	},
	"up-serve-exit-only": {
		TUN:       true,
		ServeExit: true, Dir: "/var/lib/.conflux/anchor",
	},
	"up-use-exit-only": {
		TUN:     true,
		UseExit: true, Dir: "/var/lib/.conflux/anchor",
	},
	"proxy-low-latency": {
		Proxies:    []string{"8080=127.0.0.1:3000"},
		Port:       4711,
		LowLatency: true,
		Dir:        "/var/lib/.conflux/anchor",
	},
	// A seed: userspace, nothing served, on the port the machines bootstrapping from it name.
	"seed-port": {
		Port: 4700,
		Dir:  "/var/lib/.conflux/anchor",
	},
	"seed-uplink": {
		Uplink: "/dev/ttyUSB0:115200",
		Dir:    "/var/lib/.conflux/anchor",
	},
	"datanode-userspace": {
		Dir: "/var/lib/.conflux/anchor",
	},
	"datanode-ipv4": {
		IPv4: "10.128.0.7/24",
		Dir:  "/var/lib/.conflux/anchor",
	},
	"datanode-tun-ipv4": {
		TUN:  true,
		IPv4: "10.128.0.7/24",
		Dir:  "/var/lib/.conflux/anchor",
	},
	"up-gateway": {
		TUN:            true,
		ServeExit:      true,
		Gateway:        true,
		FallbackListen: ":443",
		FallbackPath:   "/anchor",
		Dir:            "/var/lib/.conflux/anchor",
	},
	"seed-fallback": {
		Port:              4700,
		FallbackListen:    ":443",
		FallbackPath:      "/anchor",
		FallbackAdvertise: []string{"https://seed.example.com/anchor", "tls://seed.example.com:443"},
		Dir:               "/var/lib/.conflux/anchor",
	},
	"seed-fallback-acme": {
		Port:           4700,
		FallbackListen: ":443",
		FallbackDomain: "gn1.veilnet.org",
		FallbackPath:   "/anchor",
		Dir:            "/var/lib/.conflux/anchor",
	},
	"seed-fallback-cert": {
		Port:           4700,
		FallbackListen: ":443",
		FallbackCert:   "/etc/ssl/cert.pem",
		FallbackKey:    "/etc/ssl/key.pem",
		Dir:            "/var/lib/.conflux/anchor",
	},
	"up-fallback-peers": {
		TUN:           true,
		FallbackPeers: []string{"anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://seed.example:443"},
		FallbackAfter: "15s",
		Dir:           "/var/lib/.conflux/anchor",
	},
}

// TestASeedStartsWithNothingServed: a seed's start is userspace with nothing of the
// machine's on it -- no interface, proxy, subnet, exit or IPv4 -- whatever conflux.json keeps
// for the next up or proxy, and with every setting of the medium it runs on.
func TestASeedStartsWithNothingServed(t *testing.T) {
	ip := "10.128.0.7/24"
	no := false

	c := &config.Config{
		Mode:           config.ModeSeed,
		Taints:         []string{"office"},
		IPv4:           &ip,
		Subnets:        []string{"10.0.0.0/24"},
		ServeExit:      true,
		Gateway:        true,
		TUNName:        "veil0",
		Peers:          []string{"genesis.veilnet.com.au:4700"},
		Port:           4700,
		LowLatency:     true,
		LANDiscovery:   &no,
		FallbackListen: ":443",
		FallbackPath:   "/anchor",
	}

	got := ModeFromConfig(c, "/var/lib/.conflux/anchor")

	want := StartMode{
		Dir:            "/var/lib/.conflux/anchor",
		Peers:          []string{"genesis.veilnet.com.au:4700"},
		Port:           4700,
		LowLatency:     true,
		LANDiscovery:   &no,
		FallbackListen: ":443",
		FallbackPath:   "/anchor",
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("a seed starts as\n  %+v\nwant\n  %+v", got, want)
	}

	// The other exit, which conflux.json cannot keep beside the first: kept, it would send the
	// seed's own internet traffic over the overlay.
	c.ServeExit, c.UseExit = false, true

	if got := ModeFromConfig(c, "/var/lib/.conflux/anchor"); !reflect.DeepEqual(got, want) {
		t.Errorf("a seed that kept --use-exit starts as\n  %+v\nwant\n  %+v", got, want)
	}

	if c.Mode != config.ModeSeed || !c.UseExit || len(c.Subnets) != 1 || c.OverlayIPv4() != ip {
		t.Errorf("reading a seed's start changed what conflux.json keeps: %+v", c)
	}
}

func TestADataNodePreservesIPv4AndServesNothingElse(t *testing.T) {
	ip := "10.128.0.7/24"
	no := false
	c := &config.Config{
		Mode:         config.ModeDataNode,
		IPv4:         &ip,
		Subnets:      []string{"192.168.1.0/24"},
		ServeExit:    true,
		Gateway:      true,
		OutboundOnly: true,
		CryptoGate:   &config.CryptoGate{Mode: "audit"},
		DNSListen:    "127.0.0.1:5353",
		Port:         4700,
		LANDiscovery: &no,
		Data:         &config.DataNode{Enabled: true},
	}

	got := ModeFromConfig(c, "/var/lib/.conflux/anchor")
	want := StartMode{
		Dir:          "/var/lib/.conflux/anchor",
		IPv4:         ip,
		Port:         4700,
		LANDiscovery: &no,
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("a datanode starts as\n  %+v\nwant\n  %+v", got, want)
	}
}

func TestArgvGoldens(t *testing.T) {
	for name, mode := range scenarios {
		t.Run(name, func(t *testing.T) {
			checkArgvGolden(t, name, mode.Args())
		})
	}
}

// observeScenarios are the observer's starts, kept apart from scenarios: those are anchors,
// and the properties below are an anchor's.
var observeScenarios = map[string]config.Observer{
	"observe-default":    {},
	"observe-loopback":   {Loopback: true},
	"observe-hide-names": {HideNames: true},
	"observe-both":       {Loopback: true, HideNames: true},
}

func TestObserveArgvGoldens(t *testing.T) {
	for name, o := range observeScenarios {
		t.Run(name, func(t *testing.T) {
			checkArgvGolden(t, name, ObserveStartArgs(o))
		})
	}
}

func checkArgvGolden(t *testing.T, name string, argv []string) {
	t.Helper()

	got := strings.Join(argv, "\n") + "\n"
	path := filepath.Join("testdata", "argv", name+".golden")

	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}

		return
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run `go test ./internal/anchorctl -update` to create it): %v", err)
	}

	if got != string(want) {
		t.Errorf("argv changed.\n--- want ---\n%s\n--- got ---\n%s", want, got)
	}
}

// TestTheObserverStartsUnderTheManifestOnStdin: anchor's observer runs only under a
// credential, and conflux hands it the machine's manifest the one way it hands the anchor's,
// on stdin: never a path in argv.
func TestTheObserverStartsUnderTheManifestOnStdin(t *testing.T) {
	for name, o := range observeScenarios {
		args := ObserveStartArgs(o)

		i := slices.Index(args, "-manifest")
		if i < 0 || i+1 == len(args) || args[i+1] != "-" {
			t.Errorf("%s: %v does not take the manifest from stdin", name, args)
		}
	}
}

// TestModeIsAlwaysExplicit is the property the goldens exist to protect, stated
// directly: anchorctl lets a manifest fill in any flag the caller did not type, so
// a mode flag conflux omits is a mode the issuer chooses.
func TestModeIsAlwaysExplicit(t *testing.T) {
	for name, mode := range scenarios {
		args := strings.Join(mode.Args(), " ")

		// The value is the operator's; being written at all is conflux's. An omitted
		// flag is a field anchorctl takes from the manifest, so each of these must
		// appear with an explicit =true or =false whichever way it was set.
		for _, must := range []string{
			"-tun=", "-serve-exit=", "-gateway=", "-use-exit=", "-outbound-only=",
			"-fallback-listen=", "-fallback-domain=", "-fallback-path=", "-fallback-after=",
		} {
			if !strings.Contains(args, must) {
				t.Errorf("%s: argv omits %s, which lets the manifest decide it", name, must)
			}
		}
	}
}

// TestArgsLeavesTaintsToTheManifest: the credential grants the taints and the manifest
// names them, so no argv conflux builds types any -- a typed -taints is the one thing
// that would keep anchorctl from taking the issuer's.
func TestArgsLeavesTaintsToTheManifest(t *testing.T) {
	for name, mode := range scenarios {
		for _, a := range mode.Args() {
			if a == "-taints" || a == "-taint" || strings.HasPrefix(a, "-taints=") {
				t.Errorf("%s: argv types %s, which overrides the taints the manifest names", name, a)
			}
		}
	}
}

func boolp(v bool) *bool { return &v }

// TestAutoEmitsNoLANDiscoveryFlag is the assertion the goldens cannot make.
//
// A golden says what an argv contains; this says what it must not. Nil means auto
// means "the manifest decides", and the only way that holds is if no flag is written
// at all -- anchorctl takes a manifest field only for a flag nobody typed. An auto
// that emitted -lan-discovery=yes would look identical in every test here and would
// quietly override the issuer on every machine that never asked.
//
// On the host's network, that is. Beside an uplink the manifest must not decide; see
// TestAnUplinkLeavesTheManifestNothingAnchorRefuses.
func TestAutoEmitsNoLANDiscoveryFlag(t *testing.T) {
	for name, mode := range scenarios {
		if mode.LANDiscovery != nil || mode.Uplink != "" {
			continue
		}

		for _, a := range mode.Args() {
			if strings.HasPrefix(a, "-lan-discovery") {
				t.Errorf("%s: LANDiscovery is nil but the argv carries %q", name, a)
			}
		}
	}
}

// TestAnUplinkLeavesTheManifestNothingAnchorRefuses: anchorctl fills every field no flag
// named from the manifest, and beside an uplink anchor refuses a port and a lan-discovery
// yes. A guardian may ship either, so on a link both are typed, whatever else is set.
func TestAnUplinkLeavesTheManifestNothingAnchorRefuses(t *testing.T) {
	for name, mode := range scenarios {
		if mode.Uplink == "" {
			continue
		}

		argv := strings.Join(mode.Args(), " ")

		if !strings.Contains(argv, "-port 0") {
			t.Errorf("%s: an uplink argv leaves the port to the manifest: %s", name, argv)
		}

		if mode.LANDiscovery == nil && !strings.Contains(argv, "-lan-discovery=no") {
			t.Errorf("%s: an uplink argv leaves lan-discovery to the manifest: %s", name, argv)
		}

		if len(mode.FallbackPeers) == 0 && !slices.Contains(mode.Args(), "-fallback-peers=") {
			t.Errorf("%s: an uplink argv leaves fallback-peers to the manifest: %s", name, argv)
		}
	}
}

// TestServedSubnetsAreOneArgument: anchorctl reads a -serve-subnets followed by an argument
// that starts with '-' as one given alone, every private network on the host
// (bareServeSubnets in anchor's cmd/anchorctl/lifecycle.go), so a list whose first entry is
// an interface named "-veth0" would be served as "*". Written -serve-subnets=LIST, the list
// is the flag's whatever it starts with.
func TestServedSubnetsAreOneArgument(t *testing.T) {
	args := StartMode{TUN: true, Subnets: []string{"-veth0", "eth1"}}.Args()

	i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "-serve-subnets") })
	if i < 0 {
		t.Fatalf("no -serve-subnets in %q", args)
	}

	if args[i] != "-serve-subnets=-veth0,eth1" {
		t.Errorf("the served subnets are %q, want -serve-subnets=-veth0,eth1 as one argument", args[i:])
	}

	if i+1 < len(args) && strings.HasPrefix(args[i+1], "-veth0") {
		t.Errorf("the list is an argument of its own after the flag, which anchorctl reads as none: %q", args)
	}
}

func TestDataStartArgsMaxSize(t *testing.T) {
	without := DataStartArgs("/tmp/data", &config.DataNode{Enabled: true})
	if slices.Contains(without, "-max-size") {
		t.Errorf("MaxBytes=0 emitted -max-size: %v", without)
	}

	with := DataStartArgs("/tmp/data", &config.DataNode{Enabled: true, MaxBytes: 10 << 30})
	i := slices.Index(with, "-max-size")
	if i < 0 || i+1 >= len(with) || with[i+1] != "10737418240" {
		t.Errorf("MaxBytes=10GiB args = %v, want -max-size 10737418240", with)
	}
}

func TestDataStartArgsMaxObjectSize(t *testing.T) {
	without := DataStartArgs("/tmp/data", &config.DataNode{Enabled: true})
	if slices.Contains(without, "-max-object-size") {
		t.Errorf("MaxObjectBytes=0 emitted -max-object-size: %v", without)
	}

	with := DataStartArgs("/tmp/data", &config.DataNode{Enabled: true, MaxObjectBytes: 1 << 30})
	i := slices.Index(with, "-max-object-size")
	if i < 0 || i+1 >= len(with) || with[i+1] != "1073741824" {
		t.Errorf("MaxObjectBytes=1GiB args = %v, want -max-object-size 1073741824", with)
	}
}
