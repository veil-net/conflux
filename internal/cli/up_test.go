package cli

import (
	"bytes"
	"flag"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
)

// reportConfig is a test helper wrapping reportConfigWith with the held credential loaded for seed mode.
func reportConfig(d paths.Dirs, cfg *config.Config, st *config.State) {
	var held *enrol.Manifest
	if cfg.Mode == config.ModeSeed {
		held, _ = heldCredential(d)
	}

	reportConfigWith(d, cfg, st, held)
}

// TestABooleanWrittenFalseIsItsNegation: the toggles are read by whether they were written,
// so --x=false must count as --no-x, never as --x. A script templating --serve-exit=$X with
// X=false would otherwise make the host an exit, the one setting conflux works hardest never
// to turn on by accident.
func TestABooleanWrittenFalseIsItsNegation(t *testing.T) {
	on := &config.Config{ServeExit: true, Gateway: true, UseExit: true, LowLatency: true, Port: 4242}

	for name, tc := range map[string]struct {
		have    *config.Config
		args    []string
		want    config.Config
		refused bool
	}{
		"--serve-exit=false leaves it off":     {have: &config.Config{}, args: []string{"--serve-exit=false"}},
		"--serve-exit=false turns it off":      {have: on, args: []string{"--serve-exit=false"}, want: config.Config{Gateway: true, UseExit: true, LowLatency: true, Port: 4242}},
		"--gateway=false turns it off":         {have: on, args: []string{"--gateway=false"}, want: config.Config{ServeExit: true, UseExit: true, LowLatency: true, Port: 4242}},
		"--gateway=true turns it on":           {have: &config.Config{}, args: []string{"--gateway=true"}, want: config.Config{Gateway: true}},
		"--gateway and --no-gateway":           {have: &config.Config{}, args: []string{"--gateway", "--no-gateway"}, refused: true},
		"--use-exit=false turns it off":        {have: on, args: []string{"--use-exit=false"}, want: config.Config{ServeExit: true, Gateway: true, LowLatency: true, Port: 4242}},
		"--low-latency=false turns it off":     {have: on, args: []string{"--low-latency=false"}, want: config.Config{ServeExit: true, Gateway: true, UseExit: true, Port: 4242}},
		"--no-port=false keeps the port":       {have: on, args: []string{"--no-port=false"}, want: *on},
		"--no-serve-exit=false keeps it":       {have: on, args: []string{"--no-serve-exit=false"}, want: *on},
		"--no-serve-exit=false names nothing":  {have: &config.Config{}, args: []string{"--no-serve-exit=false"}},
		"--serve-exit=true turns it on":        {have: &config.Config{}, args: []string{"--serve-exit=true"}, want: config.Config{ServeExit: true}},
		"--serve-exit and --serve-exit=false":  {have: &config.Config{}, args: []string{"--serve-exit", "--serve-exit=false"}},
		"--serve-exit=false and --serve-exit":  {have: &config.Config{}, args: []string{"--serve-exit=false", "--serve-exit"}, want: config.Config{ServeExit: true}},
		"--serve-exit and --no-serve-exit":     {have: &config.Config{}, args: []string{"--serve-exit", "--no-serve-exit"}, refused: true},
		"--use-exit=false and --no-use-exit":   {have: on, args: []string{"--use-exit=false", "--no-use-exit"}, want: config.Config{ServeExit: true, Gateway: true, LowLatency: true, Port: 4242}},
		"--low-latency=true and --no-low-...":  {have: &config.Config{}, args: []string{"--low-latency=true", "--no-low-latency"}, refused: true},
		"nothing written keeps every setting":  {have: on, want: *on},
		"--no-low-latency=false and --low-...": {have: &config.Config{}, args: []string{"--no-low-latency=false", "--low-latency"}, want: config.Config{LowLatency: true}},
	} {
		t.Run(name, func(t *testing.T) {
			fs := flag.NewFlagSet("up", flag.ContinueOnError)
			fs.SetOutput(&bytes.Buffer{})

			port := fs.Uint("port", 0, "")
			lan := fs.String("lan-discovery", "auto", "")

			fs.Bool("no-port", false, "")
			fs.Bool("low-latency", false, "")
			fs.Bool("no-low-latency", false, "")
			registerExits(fs)

			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("parse %v: %v", tc.args, err)
			}

			cfg := *tc.have

			err := chooseTuning(&cfg, typedFlags(fs), *port, *lan)

			switch {
			case tc.refused:
				if err == nil {
					t.Fatal("accepted")
				}
			case err != nil:
				t.Fatalf("refused: %v", err)
			case cfg.ServeExit != tc.want.ServeExit || cfg.Gateway != tc.want.Gateway ||
				cfg.UseExit != tc.want.UseExit || cfg.LowLatency != tc.want.LowLatency || cfg.Port != tc.want.Port:
				t.Errorf("serve-exit %v gateway %v use-exit %v low-latency %v port %d; want %v %v %v %v %d",
					cfg.ServeExit, cfg.Gateway, cfg.UseExit, cfg.LowLatency, cfg.Port,
					tc.want.ServeExit, tc.want.Gateway, tc.want.UseExit, tc.want.LowLatency, tc.want.Port)
			}
		})
	}
}

func TestChooseFallbackFlags(t *testing.T) {
	peerA := "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@tls://fb.example.com:443"
	peerB := "anchoraaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq@https://fb.example.com/veil"

	preset := config.Config{
		FallbackPeers:     []string{peerA},
		FallbackListen:    ":443",
		FallbackDomain:    "fb.example.com",
		FallbackCert:      "/etc/cert.pem",
		FallbackKey:       "/etc/key.pem",
		FallbackPath:      "/veil",
		FallbackAdvertise: []string{"https://fb.example.com/veil"},
		FallbackAfter:     "5s",
	}

	for name, tc := range map[string]struct {
		have    config.Config
		args    []string
		want    config.Config
		refused bool
	}{
		"omitted keeps persisted": {
			have: preset,
			want: preset,
		},
		"set listener, acme, path, advertise, after, peers": {
			args: []string{
				"--fallback-peers", peerA,
				"--fallback-peers", peerB,
				"--fallback-peers", peerA,
				"--fallback-listen", ":443",
				"--fallback-domain", "fb.example.com",
				"--fallback-path", "/veil",
				"--fallback-advertise", "https://fb.example.com/veil",
				"--fallback-advertise", "tls://fb.example.com:443",
				"--fallback-advertise", "https://fb.example.com/veil",
				"--fallback-after", "15s",
			},
			want: config.Config{
				FallbackPeers:     []string{peerA, peerB},
				FallbackListen:    ":443",
				FallbackDomain:    "fb.example.com",
				FallbackPath:      "/veil",
				FallbackAdvertise: []string{"https://fb.example.com/veil", "tls://fb.example.com:443"},
				FallbackAfter:     "15s",
			},
		},
		"--no-fallback-listen clears listener and dependent fields": {
			have: preset,
			args: []string{"--no-fallback-listen"},
			want: config.Config{
				FallbackPeers: []string{peerA},
				FallbackAfter: "5s",
			},
		},
		"--no-fallback-peers clears peers only": {
			have: preset,
			args: []string{"--no-fallback-peers"},
			want: config.Config{
				FallbackListen:    ":443",
				FallbackDomain:    "fb.example.com",
				FallbackCert:      "/etc/cert.pem",
				FallbackKey:       "/etc/key.pem",
				FallbackPath:      "/veil",
				FallbackAdvertise: []string{"https://fb.example.com/veil"},
				FallbackAfter:     "5s",
			},
		},
		"--no-fallback-domain, cert, path, advertise, after": {
			have: preset,
			args: []string{"--no-fallback-domain", "--no-fallback-cert", "--no-fallback-path", "--no-fallback-advertise", "--no-fallback-after"},
			want: config.Config{
				FallbackPeers:  []string{peerA},
				FallbackListen: ":443",
			},
		},
		"--no-fallback-listen=false keeps listener": {
			have: preset,
			args: []string{"--no-fallback-listen=false"},
			want: preset,
		},
		"contradicting listen": {
			args:    []string{"--fallback-listen", ":443", "--no-fallback-listen"},
			refused: true,
		},
		"contradicting no-fallback-listen with domain": {
			args:    []string{"--no-fallback-listen", "--fallback-domain", "fb.example.com"},
			refused: true,
		},
		"contradicting no-fallback-listen with cert": {
			args:    []string{"--no-fallback-listen", "--fallback-cert", "/a.pem"},
			refused: true,
		},
		"contradicting no-fallback-listen with path": {
			args:    []string{"--no-fallback-listen", "--fallback-path", "/veil"},
			refused: true,
		},
		"contradicting no-fallback-listen with advertise": {
			args:    []string{"--no-fallback-listen", "--fallback-advertise", "none"},
			refused: true,
		},
		"contradicting advertise": {
			args:    []string{"--fallback-advertise", "none", "--no-fallback-advertise"},
			refused: true,
		},
		"bad --fallback-advertise refused": {
			args:    []string{"--fallback-advertise", "tls://localhost:443"},
			refused: true,
		},
		"contradicting peers": {
			args:    []string{"--fallback-peers", peerA, "--no-fallback-peers"},
			refused: true,
		},
		"contradicting domain": {
			args:    []string{"--fallback-domain", "fb.example.com", "--no-fallback-domain"},
			refused: true,
		},
		"contradicting cert": {
			args:    []string{"--fallback-cert", "/a.pem", "--no-fallback-cert"},
			refused: true,
		},
		"contradicting key": {
			args:    []string{"--fallback-key", "/k.pem", "--no-fallback-cert"},
			refused: true,
		},
		"contradicting path": {
			args:    []string{"--fallback-path", "/veil", "--no-fallback-path"},
			refused: true,
		},
		"contradicting after": {
			args:    []string{"--fallback-after", "5s", "--no-fallback-after"},
			refused: true,
		},
		"empty --fallback-listen refused": {
			args:    []string{"--fallback-listen="},
			refused: true,
		},
		"bad --fallback-after refused": {
			args:    []string{"--fallback-after", "-5s"},
			refused: true,
		},
		"bad --fallback-path refused": {
			args:    []string{"--fallback-path", "/"},
			refused: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fs := flag.NewFlagSet("up", flag.ContinueOnError)
			fs.SetOutput(&bytes.Buffer{})
			m := registerMedium(fs, "", "")

			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("parse %v: %v", tc.args, err)
			}

			cfg := tc.have
			err := chooseFallback(&cfg, typedFlags(fs), m)

			if tc.refused {
				if err == nil {
					t.Fatal("expected refusal, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if !slices.Equal(cfg.FallbackPeers, tc.want.FallbackPeers) ||
				cfg.FallbackListen != tc.want.FallbackListen ||
				cfg.FallbackDomain != tc.want.FallbackDomain ||
				cfg.FallbackCert != tc.want.FallbackCert ||
				cfg.FallbackKey != tc.want.FallbackKey ||
				cfg.FallbackPath != tc.want.FallbackPath ||
				!slices.Equal(cfg.FallbackAdvertise, tc.want.FallbackAdvertise) ||
				cfg.FallbackAfter != tc.want.FallbackAfter {
				t.Errorf("got %+v, want %+v", cfg, tc.want)
			}
		})
	}
}

func TestChooseIPv4InGatewayMode(t *testing.T) {
	// Non-interactive gateway node with no IPv4 skips the terminal prompt.
	cfg := &config.Config{Mode: config.ModeTUN, ServeExit: true, Gateway: true}
	if err := chooseIPv4(cfg, "", false); err != nil {
		t.Fatalf("chooseIPv4 in gateway mode: %v", err)
	}

	if cfg.IPv4 != nil {
		t.Errorf("IPv4 = %v, want nil (undecided)", cfg.IPv4)
	}

	// Explicit --ipv4 with --gateway is refused immediately.
	if err := chooseIPv4(cfg, "10.128.0.7/24", false); err == nil || !strings.Contains(err.Error(), "--gateway") {
		t.Fatalf("expected --gateway refusal for --ipv4, got %v", err)
	}

	// Switching a machine with a persisted IPv4 into gateway mode with --no-ipv4 clears it.
	old := "10.128.0.7/24"
	cfg.IPv4 = &old
	if err := chooseIPv4(cfg, "", true); err != nil {
		t.Fatalf("chooseIPv4 --no-ipv4 in gateway mode: %v", err)
	}

	if cfg.OverlayIPv4() != "" {
		t.Errorf("OverlayIPv4 = %q, want empty", cfg.OverlayIPv4())
	}

	// Without --no-ipv4, the persisted IPv4 stays for cfg.Validate to refuse.
	cfg.IPv4 = &old
	if err := chooseIPv4(cfg, "", false); err != nil {
		t.Fatalf("chooseIPv4 with persisted IPv4: %v", err)
	}

	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "--no-ipv4") {
		t.Fatalf("Validate with persisted IPv4 in gateway mode = %v, want --no-ipv4 hint", err)
	}
}

func TestFallbackCertKeyResolvedToAbsolutePaths(t *testing.T) {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(&bytes.Buffer{})
	m := registerMedium(fs, "", "")

	if err := fs.Parse([]string{"--fallback-listen", ":443", "--fallback-cert", "rel/cert.pem", "--fallback-key", "rel/key.pem"}); err != nil {
		t.Fatal(err)
	}

	var cfg config.Config
	if err := chooseFallback(&cfg, typedFlags(fs), m); err != nil {
		t.Fatalf("chooseFallback: %v", err)
	}

	if !filepath.IsAbs(cfg.FallbackCert) || !filepath.IsAbs(cfg.FallbackKey) {
		t.Errorf("relative cert/key not resolved to absolute: cert=%q key=%q", cfg.FallbackCert, cfg.FallbackKey)
	}
}

func TestGatewayCLIOrderingAndProxyAndReporting(t *testing.T) {
	// 1. Pre-existing IPv4 with no taints: `--serve-exit --gateway --no-ipv4` clears IPv4
	// before chooseTaints calls cfg.Validate(), so it does not falsely fail with --no-ipv4.
	d := seedRoot(t)
	old := "10.128.0.7/24"
	if err := config.Save(d, &config.Config{Mode: config.ModeProxy, IPv4: &old}); err != nil {
		t.Fatal(err)
	}

	_, errOut, _ := capture(t, "proxy", "--serve-exit", "--gateway", "--no-ipv4")
	if strings.Contains(errOut, "--gateway cannot be used with --ipv4") {
		t.Errorf("proxy --serve-exit --gateway --no-ipv4 falsely refused persisted IPv4:\n%s", errOut)
	}
	cfg, err := config.Load(d)
	if err != nil {
		t.Fatalf("proxy --serve-exit --gateway --no-ipv4 did not save config: %v", err)
	}
	if !cfg.ServeExit || !cfg.Gateway || cfg.OverlayIPv4() != "" || len(cfg.Taints) != 1 {
		t.Errorf("proxy saved %+v, want serveExit+gateway, empty IPv4, 1 minted taint", cfg)
	}

	// Same path for `up` (skipped on Windows where bring() fetches Wintun).
	if runtime.GOOS != "windows" {
		dUp := seedRoot(t)
		if err := config.Save(dUp, &config.Config{Mode: config.ModeTUN, IPv4: &old}); err != nil {
			t.Fatal(err)
		}

		_, errOut, _ = capture(t, "up", "--serve-exit", "--gateway", "--no-ipv4")
		if strings.Contains(errOut, "--gateway cannot be used with --ipv4") {
			t.Errorf("up --serve-exit --gateway --no-ipv4 falsely refused persisted IPv4:\n%s", errOut)
		}
		cfgUp, err := config.Load(dUp)
		if err != nil {
			t.Fatalf("up --serve-exit --gateway --no-ipv4 did not save config: %v", err)
		}
		if !cfgUp.ServeExit || !cfgUp.Gateway || cfgUp.OverlayIPv4() != "" || len(cfgUp.Taints) != 1 {
			t.Errorf("up saved %+v, want serveExit+gateway, empty IPv4, 1 minted taint", cfgUp)
		}
	}

	// 2. Fresh machine: `up --serve-exit --gateway --ipv4 10.128.0.7/24` refuses BEFORE minting a taint.
	seedRoot(t)
	out, errOut, code := capture(t, "up", "--serve-exit", "--gateway", "--ipv4", "10.128.0.7/24")
	if code == ExitOK || !strings.Contains(errOut, "--gateway") {
		t.Errorf("up --gateway --ipv4 exited %d, stderr:\n%s", code, errOut)
	}
	if strings.Contains(out, "Minted a taint") {
		t.Errorf("refused gateway+ipv4 printed a minted taint:\n%s", out)
	}

	// 3. `proxy --gateway` alone refuses with a gateway-specific message (never suggesting a proxy spec).
	seedRoot(t)
	_, errOut, code = capture(t, "proxy", "--gateway")
	if code != ExitUsage || !strings.Contains(errOut, "gateway mode requires --serve-exit or --subnet") || strings.Contains(errOut, "8080=127.0.0.1:3000") {
		t.Errorf("proxy --gateway exited %d, stderr:\n%s", code, errOut)
	}

	// 4. `proxy --serve-exit --gateway` (no port specs) saves cleanly.
	d = seedRoot(t)
	capture(t, "proxy", "--serve-exit", "--gateway", "--taint", "office")
	cfg, err = config.Load(d)
	if err != nil {
		t.Fatalf("proxy --serve-exit --gateway did not save config: %v", err)
	}
	if cfg.Mode != config.ModeProxy || !cfg.ServeExit || !cfg.Gateway {
		t.Errorf("saved %+v, want proxy serveExit+gateway", cfg)
	}

	// 5. Reporting: subnet-only gateway uses "gateway" field (not "exit"), and :0 shows bound addr.
	outBuf, _ := captureUI(t)
	gwCfg := &config.Config{
		Mode:           config.ModeTUN,
		Taints:         []string{"office"},
		Subnets:        []string{"10.0.0.0/24"},
		Gateway:        true,
		FallbackListen: ":0",
	}
	report(d, gwCfg, anchorctl.Status{ID: "anchorabc", Running: true, FallbackListen: "[::]:41234"}, "up")
	reportConfig(d, gwCfg, &config.State{AnchorID: "anchorabc"})
	s := outBuf.String()
	if !strings.Contains(s, "gateway") || strings.Contains(s, "exit") {
		t.Errorf("subnet-only gateway report/status should use gateway label, not exit:\n%s", s)
	}
	if !strings.Contains(s, "[::]:41234 (self-signed)") {
		t.Errorf("report should show bound fallback address from status for :0:\n%s", s)
	}
}

// TestNonInteractiveWithoutIPv4RefusesBeforeMintingTaint: off a terminal on a fresh machine,
// omitting --ipv4 and --no-ipv4 must fail before chooseTaints mints and prints a taint.
func TestNonInteractiveWithoutIPv4RefusesBeforeMintingTaint(t *testing.T) {
	asRoot(t, true)

	was := atTerminal
	atTerminal = func() bool { return false }
	t.Cleanup(func() { atTerminal = was })

	for _, args := range [][]string{
		{"up"},
		{"proxy", "8080=127.0.0.1:3000"},
	} {
		t.Run(args[0], func(t *testing.T) {
			seedRoot(t)

			out, errOut, code := capture(t, args...)
			if code == ExitOK || !strings.Contains(errOut, "--ipv4") {
				t.Fatalf("%v exited %d, want non-zero refusing missing --ipv4:\n%s", args, code, errOut)
			}

			if strings.Contains(out, "Minted a taint") {
				t.Errorf("%v printed a minted taint before refusing missing --ipv4:\n%s", args, out)
			}
		})
	}
}

// TestModeSwitchWarningSuppressedOnFlagError: switching modes must validate all flags
// before announcing that the previous mode or proxies are being replaced.
func TestModeSwitchWarningSuppressedOnFlagError(t *testing.T) {
	asRoot(t, true)

	t.Run("up", func(t *testing.T) {
		d := seedRoot(t)
		if err := config.Save(d, &config.Config{
			Mode:    config.ModeProxy,
			Proxies: []string{"8080=127.0.0.1:3000"},
			Taints:  []string{"prod"},
		}); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := capture(t, "up", "--no-ipv4", "--uplink", "fd:3")
		if code != ExitError || (!strings.Contains(errOut, "fd:3") && !strings.Contains(errOut, "Windows")) {
			t.Fatalf("unexpected result for up --uplink fd:3: code=%d err=%q", code, errOut)
		}

		if strings.Contains(errOut, "was serving") {
			t.Errorf("up printed proxy-replacement warning before rejecting --uplink fd:3:\n%s", errOut)
		}
	})

	t.Run("proxy", func(t *testing.T) {
		d := seedRoot(t)
		if err := config.Save(d, &config.Config{
			Mode:   config.ModeTUN,
			Taints: []string{"prod"},
		}); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := capture(t, "proxy", "8080=127.0.0.1:3000", "--uplink", "fd:3")
		if code != ExitError || (!strings.Contains(errOut, "fd:3") && !strings.Contains(errOut, "Windows")) {
			t.Fatalf("unexpected result for proxy --uplink fd:3: code=%d err=%q", code, errOut)
		}

		if strings.Contains(errOut, "was running in TUN mode") {
			t.Errorf("proxy printed TUN-replacement warning before rejecting --uplink fd:3:\n%s", errOut)
		}
	})

	t.Run("seed", func(t *testing.T) {
		d := seedRoot(t)
		if err := config.Save(d, &config.Config{
			Mode:    config.ModeProxy,
			Proxies: []string{"8080=127.0.0.1:3000"},
			Taints:  []string{"prod"},
		}); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := capture(t, "seed", "--uplink", "fd:3")
		if code != ExitError || (!strings.Contains(errOut, "fd:3") && !strings.Contains(errOut, "Windows")) {
			t.Fatalf("unexpected result for seed --uplink fd:3: code=%d err=%q", code, errOut)
		}

		if strings.Contains(errOut, "proxied services") || strings.Contains(errOut, "A seed serves none") {
			t.Errorf("seed printed proxy-replacement warning before rejecting --uplink fd:3:\n%s", errOut)
		}
	})
}
