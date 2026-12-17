package cli

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
)

// handedRun is an ephemeral run prepared from doc, as `--ephemeral --manifest FILE` reads one.
func handedRun(t *testing.T, doc string) *ephemeralRun {
	t.Helper()

	path := filepath.Join(t.TempDir(), "manifest.b64")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString([]byte(doc))), 0o600); err != nil {
		t.Fatal(err)
	}

	on := true
	run, err := ephemeralFlags{on: &on, manifest: &path}.prepare()
	if err != nil {
		t.Fatal(err)
	}

	return run
}

// TestManifestIsForAnEphemeralRun: a credential named without --ephemeral is one to keep,
// which is conflux enrol's, and the refusal says so before anything of the machine's is read.
func TestManifestIsForAnEphemeralRun(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))

	for _, verb := range [][]string{{"up"}, {"proxy", "8080=127.0.0.1:3000"}} {
		_, errOut, code := capture(t, append(verb, "--manifest", "-")...)
		if code == ExitOK || !strings.Contains(errOut, "conflux enrol --manifest") {
			t.Errorf("%s --manifest without --ephemeral: exit %d, %q; want a refusal naming conflux enrol", verb[0], code, errOut)
		}
	}

	if _, err := os.Stat(paths.Default().ConfigFile()); err == nil {
		t.Error("a refused run wrote a configuration")
	}
}

// TestAnEphemeralRunTakesTheHandedCredentialsAPIAndTaints: as enrol takes them, but into a
// configuration nothing saves -- the API the credential renews against, and the taints it
// grants -- and an --api naming another host is refused, as enrol refuses it.
func TestAnEphemeralRunTakesTheHandedCredentialsAPIAndTaints(t *testing.T) {
	run := handedRun(t, alphaDoc)

	cfg, err := run.fresh("", "")
	if err != nil {
		t.Fatal(err)
	}

	if cfg.APIBaseURL != "https://api.veilnet.com.au" {
		t.Errorf("APIBaseURL = %q, want the credential's own", cfg.APIBaseURL)
	}

	if want := []string{"brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"}; !slices.Equal(cfg.Taints, want) {
		t.Errorf("Taints = %v, want the credential's %v", cfg.Taints, want)
	}

	if _, err := run.fresh("https://elsewhere.example", ""); err == nil {
		t.Error("an --api naming another host than the credential renews against was taken")
	}
}

// TestAnEphemeralRunAsksNothing: the IPv4 is decided by the flags, then the credential, then
// nothing -- never by a question, since an ephemeral run is as often started by a script.
func TestAnEphemeralRunAsksNothing(t *testing.T) {
	alpha := handedRun(t, alphaDoc)
	enrolling := &ephemeralRun{}

	for _, c := range []struct {
		name  string
		run   *ephemeralRun
		flag  string
		none  bool
		want  string
		error bool
	}{
		{"the flag", enrolling, "10.128.0.9/24", false, "10.128.0.9/24", false},
		{"none", enrolling, "", true, "", false},
		{"nothing given", enrolling, "", false, "", false},
		{"a credential with none", alpha, "", false, "", false},
		{"both", enrolling, "10.128.0.9", true, "", true},
		{"a bad one", enrolling, "not an address", false, "", true},
	} {
		cfg := &config.Config{}

		err := c.run.ipv4(cfg, c.flag, c.none)
		if (err != nil) != c.error {
			t.Errorf("%s: err = %v, want error %v", c.name, err, c.error)

			continue
		}

		if c.error {
			continue
		}

		if cfg.IPv4 == nil || *cfg.IPv4 != c.want {
			t.Errorf("%s: IPv4 = %v, want %q, decided", c.name, cfg.IPv4, c.want)
		}
	}
}

// TestAnEphemeralProxyNeedsNoRoot: userspace needs no privilege, and an ephemeral run registers
// nothing that would, so proxy runs as anybody; a TUN, and observing, still need root, and on
// Windows every root conflux keeps is Administrators'.
func TestAnEphemeralProxyNeedsNoRoot(t *testing.T) {
	asRoot(t, false)

	run := &ephemeralRun{}

	if err := run.root("proxy", &config.Config{}, nil); (err == nil) != (runtime.GOOS != "windows") {
		t.Errorf("an unprivileged ephemeral proxy on %s: %v", runtime.GOOS, err)
	}

	if err := run.root("proxy", &config.Config{Observer: &config.Observer{}}, nil); err == nil {
		t.Error("an unprivileged ephemeral proxy that observes was let through")
	}

	if err := run.root("seed", &config.Config{}, nil); (err == nil) != (runtime.GOOS != "windows") {
		t.Errorf("an unprivileged ephemeral seed on %s: %v", runtime.GOOS, err)
	}

	if _, _, code := capture(t, "up", "--ephemeral"); code != ExitDenied {
		t.Errorf("an unprivileged up --ephemeral exited %d, want ExitDenied (%d)", code, ExitDenied)
	}
}

func TestAnEphemeralRunSeedsManifestFallbackAndRefusesACME(t *testing.T) {
	run := handedRun(t, fallbackNodeDoc)

	cfg, err := run.fresh("", "")
	if err != nil {
		t.Fatalf("fresh: %v", err)
	}

	if cfg.FallbackListen != ":443" || cfg.FallbackDomain != "au-1.veilnet.com.au" ||
		cfg.FallbackPath != "/veil" || cfg.FallbackAfter != "5s" {
		t.Fatalf("fresh did not seed fallback fields: %+v", cfg)
	}

	if cfg.ServeExit || cfg.Gateway || len(cfg.FallbackPeers) != 0 {
		t.Fatalf("fresh inherited forbidden fields: serveExit=%v gateway=%v fallbackPeers=%v",
			cfg.ServeExit, cfg.Gateway, cfg.FallbackPeers)
	}

	// Gateway mode in ephemeral run refuses explicit --ipv4 and does not inherit manifest IPv4.
	gwCfg := &config.Config{Mode: config.ModeTUN, ServeExit: true, Gateway: true}
	if err := run.ipv4(gwCfg, "10.128.0.7/24", false); err == nil || !strings.Contains(err.Error(), "--gateway") {
		t.Fatalf("ephemeral ipv4 accepted --ipv4 in gateway mode: %v", err)
	}

	gRun := handedRun(t, guardianDoc)
	if err := gRun.ipv4(gwCfg, "", false); err != nil {
		t.Fatalf("ephemeral ipv4 in gateway mode: %v", err)
	}

	if gwCfg.OverlayIPv4() != "" {
		t.Errorf("gateway ephemeral run inherited manifest IPv4 %q", gwCfg.OverlayIPv4())
	}

	// ACME (--fallback-domain) is refused in ephemeral mode, and before minting a taint.
	cfg.Mode = config.ModeSeed
	cfg.Port = 4700
	_, errOut := captureUI(t)
	if code := runEphemeral(t.Context(), cfg, run); code == ExitOK || !strings.Contains(errOut.String(), "--no-fallback-domain") {
		t.Errorf("runEphemeral with ACME exited %d, stderr:\n%s", code, errOut.String())
	}

	seedRoot(t)
	asRoot(t, runtime.GOOS == "windows")
	outStr, errStr, code := capture(t, "seed", "--ephemeral", "--port", "4700", "--fallback-listen", ":443", "--fallback-domain", "fb.example.com")
	if code == ExitOK || !strings.Contains(errStr, "--no-fallback-domain") {
		t.Errorf("ephemeral seed with ACME exited %d, stderr:\n%s", code, errStr)
	}
	if strings.Contains(outStr, "Minted a taint") {
		t.Errorf("ephemeral seed refused for ACME printed a minted taint:\n%s", outStr)
	}

	// Clearing manifest ACME with --no-fallback-domain passes validation and checkEphemeral.
	cfg.FallbackDomain = ""
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate after clearing FallbackDomain: %v", err)
	}
	if err := checkEphemeral(cfg); err != nil {
		t.Errorf("checkEphemeral after clearing FallbackDomain: %v", err)
	}
}

// TestEphemeralManifestWithFallbackAndUplink: --ephemeral --manifest FILE --uplink DEV
// must not seed stream-fallback listener fields from the manifest onto an uplink config,
// matching enrol.
func TestEphemeralManifestWithFallbackAndUplink(t *testing.T) {
	fallbackDoc := `{"formatVersion":1,"kind":"anchor","identity":"aa","genesis":"bb","chain":"YQ==",` +
		`"notAfter":"2126-09-13T04:12:00.000Z","taints":["prod"],` +
		`"fallbackListen":":443","fallbackDomain":"fb.example.com","fallbackPath":"/veil","fallbackAfter":"5s"}`

	mf := filepath.Join(t.TempDir(), "manifest.b64")
	if err := os.WriteFile(mf, []byte(base64.StdEncoding.EncodeToString([]byte(fallbackDoc))), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify directly on all platforms (including Windows where --uplink is rejected by chooseUplink)
	// that fresh(..., uplink) leaves every stream-fallback field unset.
	run := handedRun(t, fallbackDoc)

	cfg, err := run.fresh("", "/dev/ttyUSB0")
	if err != nil {
		t.Fatalf("run.fresh with uplink: %v", err)
	}
	if cfg.FallbackListen != "" || cfg.FallbackDomain != "" || cfg.FallbackPath != "" || cfg.FallbackAfter != "" {
		t.Errorf("fresh with uplink seeded fallback fields: listen=%q domain=%q path=%q after=%q",
			cfg.FallbackListen, cfg.FallbackDomain, cfg.FallbackPath, cfg.FallbackAfter)
	}

	if err := checkEphemeral(cfg); err != nil {
		t.Errorf("checkEphemeral on uplink config failed: %v", err)
	}

	// On Unix, also exercise the full CLI path through seed --ephemeral --manifest --uplink
	// with a mismatching --taint, verifying refusal comes from the taint mismatch rather than fallback.
	if runtime.GOOS != "windows" {
		seedRoot(t)
		asRoot(t, false)

		_, errStr, code := capture(t, "seed", "--ephemeral", "--manifest", mf, "--uplink", "/dev/ttyUSB0", "--taint", "other")
		if code == ExitOK {
			t.Fatal("expected refusal on mismatching --taint")
		}

		if strings.Contains(errStr, "fallback") || strings.Contains(errStr, "ACME") {
			t.Errorf("ephemeral --manifest --uplink failed on manifest fallback fields:\n%s", errStr)
		}

		if !strings.Contains(errStr, "prod") {
			t.Errorf("expected taint-mismatch refusal naming manifest taint \"prod\", got:\n%s", errStr)
		}
	}
}

// TestRemoveEphemeralRootRefusesHeldLock: removeEphemeralRoot must return errEphemeralHeld
// rather than silently returning nil when another process holds the ephemeral serve lock.
func TestRemoveEphemeralRootRefusesHeldLock(t *testing.T) {
	e := paths.Dirs{Root: filepath.Join(t.TempDir(), "eph")}
	if err := os.MkdirAll(e.RunDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	unlock, ok, err := flock.TryAcquire(e.ServeLockFile())
	if err != nil || !ok {
		t.Fatalf("acquire serve lock: ok=%v err=%v", ok, err)
	}
	defer unlock()

	err = removeEphemeralRoot(e)
	if !errors.Is(err, errEphemeralHeld) {
		t.Fatalf("removeEphemeralRoot with held lock = %v, want %v", err, errEphemeralHeld)
	}
}
