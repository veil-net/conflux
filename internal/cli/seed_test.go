package cli

import (
	"encoding/base64"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

// seedRoot roots conflux in a directory of the test's own, as root, and returns it.
func seedRoot(t *testing.T) paths.Dirs {
	t.Helper()

	d := pathstest.Root(t)
	asRoot(t, true)

	return d
}

// TestASeedTakesNothingToServe: a seed serves nothing of the machine's, so what would be
// served -- a port spec, a subnet, an exit, an IPv4, an interface -- is a usage mistake,
// refused before anything is written, naming the verb that serves it.
func TestASeedTakesNothingToServe(t *testing.T) {
	d := seedRoot(t)

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"seed", "--port", "4700", "8080=127.0.0.1:3000"}, "a port spec is conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--", "8080=127.0.0.1:3000"}, "a port spec is conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--subnet", "10.0.0.0/24"}, "--subnet is conflux up's and conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--no-subnet"}, "--no-subnet is conflux up's and conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--serve-exit"}, "--serve-exit is conflux up's and conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--gateway"}, "--gateway is conflux up's and conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--no-gateway"}, "--no-gateway is conflux up's and conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--use-exit=true"}, "--use-exit is conflux up's and conflux proxy's"},
		{[]string{"seed", "--port", "4700", "--ipv4", "10.128.0.7/24"}, "--ipv4 is conflux up's, conflux proxy's and conflux datanode's"},
		{[]string{"seed", "--port", "4700", "--no-ipv4"}, "--no-ipv4 is conflux up's, conflux proxy's and conflux datanode's"},
		{[]string{"seed", "--port", "4700", "--interface", "veil0"}, "--interface is conflux up's"},
	} {
		_, errOut, code := capture(t, c.args...)
		if code != ExitUsage || !strings.Contains(errOut, c.want) || !strings.Contains(errOut, "Usage: conflux seed") {
			t.Errorf("%v exited %d, want %d naming %q above the usage:\n%s", c.args, code, ExitUsage, c.want, errOut)
		}

		if _, err := config.Load(d); err == nil {
			t.Fatalf("%v wrote a configuration", c.args)
		}
	}

	// A flag no verb has is the flag set's to refuse, and a help flag still asks for the usage.
	if _, errOut, code := capture(t, "seed", "--bogus"); code != ExitUsage || !strings.Contains(errOut, "flag provided but not defined") {
		t.Errorf("seed --bogus exited %d:\n%s", code, errOut)
	}

	if out, _, code := capture(t, "seed", "-h", "--subnet", "10.0.0.0/24"); code != ExitOK || !strings.Contains(out, "Usage: conflux seed") {
		t.Errorf("seed -h before a flag of up's exited %d:\n%s", code, out)
	}

	// After it, or as another flag's value, a help flag is no help flag the flag set reaches.
	for _, args := range [][]string{
		{"seed", "--subnet", "10.0.0.0/24", "-h"},
		{"seed", "--taint", "-h", "--subnet", "10.0.0.0/24"},
	} {
		if _, errOut, code := capture(t, args...); code != ExitUsage || !strings.Contains(errOut, "--subnet is conflux up's") {
			t.Errorf("%v exited %d, want %d naming the verb that serves --subnet:\n%s", args, code, ExitUsage, errOut)
		}
	}
}

// TestASeedNeedsAPortThatStays: a bootstrap entry whose port moves at every restart is one
// nobody can name, so the first seed needs --port, refused as a usage mistake that names the
// flag before anything is minted or written; one given is kept, and a later seed needs none.
// A seed on an uplink binds no socket, and needs none.
func TestASeedNeedsAPortThatStays(t *testing.T) {
	d := seedRoot(t)

	_, errOut, code := capture(t, "seed")
	if code != ExitUsage || !strings.Contains(errOut, "--port") {
		t.Errorf("a seed with no port exited %d, want %d naming --port:\n%s", code, ExitUsage, errOut)
	}

	if _, err := config.Load(d); err == nil {
		t.Fatal("a seed refused for its port wrote a configuration")
	}

	// The boot service is a test's stand-in that refuses to install, so the run fails after
	// the configuration is saved, which is what is read here.
	capture(t, "seed", "--port", "4700", "--taint", "office")

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("a seed with a port saved nothing: %v", err)
	}

	if cfg.Mode != config.ModeSeed || cfg.Port != 4700 {
		t.Errorf("saved mode %q port %d, want seed on 4700", cfg.Mode, cfg.Port)
	}

	if _, errOut, _ := capture(t, "seed"); strings.Contains(errOut, "--port") {
		t.Errorf("a second seed asked for the port it kept:\n%s", errOut)
	}

	if cfg, err = config.Load(d); err != nil || cfg.Port != 4700 {
		t.Errorf("a second seed did not keep port 4700: %+v, %v", cfg, err)
	}

	if _, errOut, code := capture(t, "seed", "--no-port"); code != ExitUsage || !strings.Contains(errOut, "--port") {
		t.Errorf("a seed told to forget its port exited %d:\n%s", code, errOut)
	}

	// An uplink is a device path, which Windows has none of.
	if runtime.GOOS == "windows" {
		return
	}

	if _, errOut, _ := capture(t, "seed", "--no-port", "--uplink", "/dev/ttyUSB0"); strings.Contains(errOut, "--port") {
		t.Errorf("a seed on an uplink asked for a port:\n%s", errOut)
	}

	if cfg, err = config.Load(d); err != nil || cfg.Port != 0 || cfg.Uplink != "/dev/ttyUSB0" {
		t.Errorf("a seed moved onto a link saved %+v, %v", cfg, err)
	}
}

// TestAnEphemeralSeedNeedsAPortToo: run ephemeral, without root, a seed is refused for its
// port as an installed one is, a usage mistake, and never for privilege.
func TestAnEphemeralSeedNeedsAPortToo(t *testing.T) {
	seedRoot(t)
	asRoot(t, false)

	_, errOut, code := capture(t, "seed", "--ephemeral")
	if code != ExitUsage || !strings.Contains(errOut, "--port") {
		t.Errorf("an ephemeral seed with no port exited %d, want %d naming --port:\n%s", code, ExitUsage, errOut)
	}
}

// TestASeedKeepsWhatItDoesNotServe: from proxy to seed, the proxied services go, as up drops
// them, and what a seed does not serve -- subnets, exits, the IPv4 -- is kept for the next up or
// proxy, with the identity and its taints; back to proxy, or on to up, they are served again,
// under the same identity.
func TestASeedKeepsWhatItDoesNotServe(t *testing.T) {
	d := seedRoot(t)

	holdCredential(t, d, alphaDoc)
	doc := base64.StdEncoding.EncodeToString([]byte(alphaDoc))

	if err := config.SaveState(d, &config.State{AnchorID: "anchorabc"}); err != nil {
		t.Fatal(err)
	}

	taint := "brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"
	ip := "10.128.0.7/24"

	if err := config.Save(d, &config.Config{
		Mode:      config.ModeProxy,
		Taints:    []string{taint},
		IPv4:      &ip,
		Proxies:   []string{"8080=127.0.0.1:3000"},
		Subnets:   []string{"10.0.0.0/24"},
		ServeExit: true,
	}); err != nil {
		t.Fatal(err)
	}

	sameIdentity := func(after string) {
		t.Helper()

		env, err := config.LoadManifest(d)
		st, _ := config.LoadState(d)

		if err != nil || string(env) != doc || st == nil || st.AnchorID != "anchorabc" {
			t.Errorf("after %s the identity is not the one held: manifest %v, state %+v", after, err, st)
		}
	}

	_, errOut, _ := capture(t, "seed", "--port", "4700")
	if !strings.Contains(errOut, "proxied services") {
		t.Errorf("a seed replacing a proxy did not say what it dropped:\n%s", errOut)
	}

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Mode != config.ModeSeed || len(cfg.Proxies) != 0 {
		t.Errorf("seed saved mode %q with proxies %v", cfg.Mode, cfg.Proxies)
	}

	if cfg.OverlayIPv4() != ip || len(cfg.Subnets) != 1 || !cfg.ServeExit || len(cfg.Taints) != 1 {
		t.Errorf("seed dropped what it keeps: %+v", cfg)
	}

	sameIdentity("seed")

	capture(t, "proxy", "8080=127.0.0.1:3000")

	if cfg, err = config.Load(d); err != nil {
		t.Fatal(err)
	}

	if cfg.Mode != config.ModeProxy || cfg.OverlayIPv4() != ip || len(cfg.Subnets) != 1 || !cfg.ServeExit {
		t.Errorf("proxy after a seed came back as %+v", cfg)
	}

	sameIdentity("proxy")

	// up on Windows fetches the Wintun driver from the network after saving, which a unit test does not reach for.
	if runtime.GOOS == "windows" {
		return
	}

	capture(t, "seed")
	capture(t, "up")

	if cfg, err = config.Load(d); err != nil {
		t.Fatal(err)
	}

	if cfg.Mode != config.ModeTUN || cfg.OverlayIPv4() != ip {
		t.Errorf("up after a seed came back as %+v, without the IPv4 it kept", cfg)
	}

	sameIdentity("up")

	// Gateway mode is also kept across seed -> up (and served again on up).
	d2 := seedRoot(t)
	if err := config.Save(d2, &config.Config{
		Mode:      config.ModeTUN,
		Taints:    []string{taint},
		ServeExit: true,
		Gateway:   true,
	}); err != nil {
		t.Fatal(err)
	}

	capture(t, "seed", "--port", "4700")
	if cfg, err = config.Load(d2); err != nil || cfg.Mode != config.ModeSeed || !cfg.Gateway {
		t.Fatalf("seed did not keep Gateway: %+v, %v", cfg, err)
	}

	capture(t, "up")
	if cfg, err = config.Load(d2); err != nil || cfg.Mode != config.ModeTUN || !cfg.Gateway || !cfg.ServeExit {
		t.Fatalf("up after seed did not restore Gateway+ServeExit: %+v, %v", cfg, err)
	}
}

// TestTheSeedIsListed: the hint for a machine with no configuration names it beside up, proxy
// and observe; help lists it as every verb (TestHelpListsEveryVisibleVerb).
func TestTheSeedIsListed(t *testing.T) {
	if !strings.Contains(configureHint, "conflux seed") {
		t.Errorf("the configure hint does not name seed:\n%s", configureHint)
	}
}

// TestAProxyServingNothingNamesTheSeed: proxy still refuses to serve nothing, and says that an
// anchor that serves nothing is a seed.
func TestAProxyServingNothingNamesTheSeed(t *testing.T) {
	seedRoot(t)

	_, errOut, code := capture(t, "proxy", "--taint", "office")
	if code != ExitUsage || !strings.Contains(errOut, "conflux seed") {
		t.Errorf("a proxy serving nothing exited %d, want %d naming conflux seed:\n%s", code, ExitUsage, errOut)
	}
}

// seedConfig is a seed on 4700 that keeps, unused, what up and proxy were given.
func seedConfig() *config.Config {
	ip := "10.128.0.7/24"

	return &config.Config{
		Mode:      config.ModeSeed,
		Taints:    []string{"office"},
		Port:      4700,
		IPv4:      &ip,
		Subnets:   []string{"10.0.0.0/24"},
		ServeExit: true,
	}
}

// orderSubnets puts the Subnets order a member sent in force in the anchor directory dir, as
// anchor keeps one, for any anchor with a directory, a seed's included.
func orderSubnets(t *testing.T, dir, order string) {
	t.Helper()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(paths.SubnetsOrderFile(dir), []byte(order), 0o600); err != nil {
		t.Fatal(err)
	}
}

// anOrder is a member's Subnets order for 10.9.0.0/16.
const anOrder = `{"subnets": ["10.9.0.0/16"], "by": "anchororderer", "at": "2026-10-06T09:00:00Z"}`

// holdCredential gives d the credential doc, as enrol installs it.
func holdCredential(t *testing.T, d paths.Dirs, doc string) {
	t.Helper()

	if err := config.SaveManifest(d, config.Envelope(base64.StdEncoding.EncodeToString([]byte(doc)))); err != nil {
		t.Fatal(err)
	}
}

// TestASeedSaysWhereToFindIt: once it is up, a seed says the --peers entry the machines that
// bootstrap from it name -- its AnchorID and its port -- and nothing of what it keeps unused for
// up and proxy: no IPv4, subnet or exit row. On a link it has no port to name.
func TestASeedSaysWhereToFindIt(t *testing.T) {
	d := seedRoot(t)
	out, _ := captureUI(t)

	report(d, seedConfig(), anchorctl.Status{ID: "anchorabc", Running: true}, "seed")

	if !strings.Contains(out.String(), "--peers anchorabc@HOST:4700") {
		t.Errorf("a seed's report does not name its --peers entry:\n%s", out)
	}

	for _, row := range []string{"10.128.0.7", "10.0.0.0/24", "exit", "Reachable from"} {
		if strings.Contains(out.String(), row) {
			t.Errorf("a seed's report shows %q, which it does not serve:\n%s", row, out)
		}
	}

	out.Reset()

	onLink := seedConfig()
	onLink.Port, onLink.Uplink = 0, "/dev/ttyUSB0"
	report(d, onLink, anchorctl.Status{ID: "anchorabc", Running: true}, "seed")

	if strings.Contains(out.String(), "--peers anchorabc@") {
		t.Errorf("a seed on a link names a port it does not have:\n%s", out)
	}
}

// TestStatusSaysItIsASeed: status names the mode and the --peers entry, with the AnchorID the
// state records, and, as for observe, none of the settings kept unused for up and proxy.
func TestStatusSaysItIsASeed(t *testing.T) {
	d := seedRoot(t)
	out, _ := captureUI(t)

	reportConfig(d, seedConfig(), &config.State{AnchorID: "anchorabc"})

	if !strings.Contains(out.String(), "seed") || !strings.Contains(out.String(), "--peers anchorabc@HOST:4700") {
		t.Errorf("status does not say it is a seed found at anchorabc on 4700:\n%s", out)
	}

	for _, row := range []string{"10.128.0.7", "10.0.0.0/24", "exit"} {
		if strings.Contains(out.String(), row) {
			t.Errorf("status shows %q, which a seed does not serve:\n%s", row, out)
		}
	}

	out.Reset()

	// Before the anchor has started, there is no AnchorID to say, and no state.
	reportConfig(d, seedConfig(), nil)

	if !strings.Contains(out.String(), "--peers ANCHORID@HOST:4700") {
		t.Errorf("status of a seed never started does not give the entry's form:\n%s", out)
	}
}

// TestASeedSaysWhatAnOrderMadeItForward: a member's Subnets order reaches a seed as any anchor,
// and is served from every start, so status and the report say it, and how a seed sets the
// list again; what conflux.json keeps for up and proxy still is not said.
func TestASeedSaysWhatAnOrderMadeItForward(t *testing.T) {
	d := seedRoot(t)
	orderSubnets(t, d.AnchorDir(), anOrder)

	out, _ := captureUI(t)

	reportConfig(d, seedConfig(), nil)
	report(d, seedConfig(), anchorctl.Status{ID: "anchorabc", Running: true}, "seed")

	if s := out.String(); strings.Count(s, "10.9.0.0/16") != 2 || !strings.Contains(s, "conflux seed") ||
		strings.Contains(s, "10.0.0.0/24") {
		t.Errorf("a seed forwarding by order does not say so twice, naming conflux seed:\n%s", s)
	}
}

// TestASeedDropsASubnetOrder: a seed sets the served list, to nothing, so an order in either
// anchor directory goes, as it does for an up or proxy that sets one.
func TestASeedDropsASubnetOrder(t *testing.T) {
	d := seedRoot(t)
	orderSubnets(t, d.AnchorDir(), anOrder)
	orderSubnets(t, d.RootAnchorDir(), anOrder)

	// The boot service is a test's stand-in that refuses to install, after the order is gone.
	capture(t, "seed", "--port", "4700", "--taint", "office")

	for _, dir := range []string{d.AnchorDir(), d.RootAnchorDir()} {
		if _, err := os.Stat(paths.SubnetsOrderFile(dir)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a seed left the order in %s: %v", dir, err)
		}
	}
}

// TestObservingStopsASeedAndSaysSo: switching a seed to observing alone stops its anchor, so it
// is asked as for any anchor, and the question names the seed rather than an interface it
// never had, and the seed among the ways back.
func TestObservingStopsASeedAndSaysSo(t *testing.T) {
	was := atTerminal
	atTerminal = func() bool { return false }
	t.Cleanup(func() { atTerminal = was })

	_, errOut := captureUI(t)

	if confirmObserving(seedConfig(), false) {
		t.Fatal("a seed was stopped for observing off a terminal without --yes")
	}

	if s := errOut.String(); !strings.Contains(s, "(a seed") || strings.Contains(s, "network interface") || !strings.Contains(s, "'conflux seed'") {
		t.Errorf("the question does not describe a seed:\n%s", s)
	}
}

// TestOnlyAnAnchorThatServesSaysHowToReachIt: the line that says how a machine reaches this one
// on the alpha realm is for an anchor that serves something there, installed or ephemeral; a
// seed serves nothing at its taint, so says none, run either way.
func TestOnlyAnAnchorThatServesSaysHowToReachIt(t *testing.T) {
	d := seedRoot(t)
	out, _ := captureUI(t)

	up := daemon.EphemeralUp{Status: anchorctl.Status{ID: "anchorabc", Running: true}}

	reportEphemeral(d, seedConfig(), up)

	if strings.Contains(out.String(), "Reachable from") {
		t.Errorf("an ephemeral seed says how to reach it:\n%s", out)
	}

	out.Reset()

	proxy := seedConfig()
	proxy.Mode, proxy.Proxies = config.ModeProxy, []string{"8080=127.0.0.1:3000"}
	reportEphemeral(d, proxy, up)

	if !strings.Contains(out.String(), "Reachable from any machine that runs:  conflux up --taint office") {
		t.Errorf("an ephemeral proxy does not say how to reach it:\n%s", out)
	}
}

// TestASeedSaysWhatItNoLongerServes: a machine that served something -- an interface, proxied
// services, subnets or exits -- is told, as it becomes a seed, that a seed serves none of it; a
// seed run again, or an observer becoming one, served none of it, and is told nothing.
func TestASeedSaysWhatItNoLongerServes(t *testing.T) {
	ip := "10.128.0.7/24"

	for _, c := range []struct {
		was  config.Mode
		want string
	}{
		{config.ModeTUN, "a network interface"},
		{config.ModeProxy, "subnets, an exit or gateway mode"},
		{config.ModeSeed, ""},
		{config.ModeObserve, ""},
	} {
		t.Run(string(c.was), func(t *testing.T) {
			d := seedRoot(t)

			if err := config.Save(d, &config.Config{
				Mode: c.was, Taints: []string{"office"}, Port: 4700, IPv4: &ip,
				Subnets: []string{"10.0.0.0/24"}, ServeExit: true,
			}); err != nil {
				t.Fatal(err)
			}

			_, errOut, _ := capture(t, "seed")

			if said := strings.Contains(errOut, "A seed serves none of it"); said != (c.want != "") ||
				!strings.Contains(errOut, c.want) {
				t.Errorf("a %s becoming a seed was told, wanting %q:\n%s", c.was, c.want, errOut)
			}
		})
	}
}

// TestASeedTakesItsCredentialsPort: a credential that lists the port its anchor is found at is
// what anchor binds where conflux.json names none, so a seed holding one needs no --port, and
// says that port in the --peers entry it gives.
func TestASeedTakesItsCredentialsPort(t *testing.T) {
	d := seedRoot(t)

	doc := strings.Replace(guardianDoc, `"ipv4": "10.20.0.7/24",`, `"ipv4": "10.20.0.7/24", "listenPort": 4711,`, 1)
	holdCredential(t, d, doc)

	// The boot service is a test's stand-in that refuses to install, after the save.
	if _, errOut, _ := capture(t, "seed"); strings.Contains(errOut, "--port") {
		t.Errorf("a seed whose credential lists its port was asked for one:\n%s", errOut)
	}

	cfg, err := config.Load(d)
	if err != nil || cfg.Mode != config.ModeSeed || cfg.Port != 0 {
		t.Fatalf("saved %+v, %v; want a seed that keeps no port of its own", cfg, err)
	}

	out, _ := captureUI(t)

	report(d, cfg, anchorctl.Status{ID: "anchorabc", Running: true}, "seed")
	reportConfig(d, cfg, &config.State{AnchorID: "anchorabc"})

	if strings.Count(out.String(), "--peers anchorabc@HOST:4711") != 2 {
		t.Errorf("a seed on its credential's port does not name it, in its report and status:\n%s", out)
	}
}

// TestAnInstalledSeedNeedsRoot: registering the boot service needs root, though the anchor in
// userspace needs none, so a seed that is not ephemeral is refused for privilege, as proxy is.
func TestAnInstalledSeedNeedsRoot(t *testing.T) {
	d := seedRoot(t)
	asRoot(t, false)

	if _, errOut, code := capture(t, "seed", "--port", "4700"); code != ExitDenied {
		t.Errorf("seed without root exited %d, want %d:\n%s", code, ExitDenied, errOut)
	}

	if _, err := config.Load(d); err == nil {
		t.Error("a seed refused for privilege wrote a configuration")
	}
}

// TestASeedTakesTheMediumsSettings: a seed takes what up and proxy take of the medium, the
// enrolment and the observer -- the taint to enrol in, its bootstrap entries, the API, the
// observer and where it exports -- and writes them as they do.
func TestASeedTakesTheMediumsSettings(t *testing.T) {
	d := seedRoot(t)
	taint := "brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"

	_, errOut, _ := capture(t, "seed", "--port", "4700", "--taint", taint, "--peers", "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@seed.example:4700",
		"--api", "https://api.example.com", "--observe", "--export", "collector.example:4317")

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("%v:\n%s", err, errOut)
	}

	if cfg.Mode != config.ModeSeed || len(cfg.Taints) != 1 || cfg.Taints[0] != taint ||
		len(cfg.Peers) != 1 || cfg.Peers[0] != "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@seed.example:4700" ||
		cfg.APIBaseURL != "https://api.example.com" || cfg.Observer == nil ||
		cfg.Export == nil || cfg.Export.Endpoint != "collector.example:4317" {
		t.Errorf("seed did not write what it was given: %+v", cfg)
	}
}

// TestASeedReplacingAnInterfaceAsksNothing: a seed is still an anchor, under the same identity,
// so a machine with an interface becomes one off a terminal without --yes, as proxy does.
func TestASeedReplacingAnInterfaceAsksNothing(t *testing.T) {
	d := seedRoot(t)
	ip := "10.128.0.7/24"

	if err := config.Save(d, &config.Config{Mode: config.ModeTUN, Taints: []string{"t"}, IPv4: &ip}); err != nil {
		t.Fatal(err)
	}

	_, errOut, _ := capture(t, "seed", "--port", "4700")
	if strings.Contains(errOut, "--yes") {
		t.Errorf("seed asked to replace an interface:\n%s", errOut)
	}

	if cfg, err := config.Load(d); err != nil || cfg.Mode != config.ModeSeed {
		t.Errorf("seed off a terminal did not replace an interface: %+v, %v", cfg, err)
	}
}

func TestASeedTakesFallbackSettings(t *testing.T) {
	d := seedRoot(t)
	fbPeer := "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@https://genesis.example.com/anchor"

	_, errOut, _ := capture(t, "seed", "--port", "4700", "--taint", "office",
		"--fallback-listen", ":443", "--fallback-domain", "seed.example.com",
		"--fallback-path", "/veil", "--fallback-advertise", "https://seed.example.com/veil",
		"--fallback-after", "5s", "--fallback-peers", fbPeer)

	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("%v:\n%s", err, errOut)
	}

	if cfg.FallbackListen != ":443" || cfg.FallbackDomain != "seed.example.com" ||
		cfg.FallbackPath != "/veil" || cfg.FallbackAfter != "5s" ||
		len(cfg.FallbackAdvertise) != 1 || cfg.FallbackAdvertise[0] != "https://seed.example.com/veil" ||
		len(cfg.FallbackPeers) != 1 || cfg.FallbackPeers[0] != fbPeer {
		t.Errorf("seed did not save fallback settings: %+v", cfg)
	}

	out, _ := captureUI(t)
	report(d, cfg, anchorctl.Status{ID: "anchorabc", Running: true}, "seed")
	reportConfig(d, cfg, &config.State{AnchorID: "anchorabc"})

	if s := out.String(); strings.Count(s, ":443 (ACME seed.example.com, path /veil, advertise https://seed.example.com/veil)") != 2 ||
		strings.Count(s, fbPeer) != 2 {
		t.Errorf("seed report/status missing fallback details:\n%s", s)
	}
}
