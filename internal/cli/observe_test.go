package cli

import (
	"bytes"
	"flag"
	"slices"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
)

// TestObserveRefusesAnchorctlFlags: conflux observe and anchorctl's share a name, and what
// belongs to anchorctl's is answered with where it is, never guessed at -- -stop above all,
// which a person means for the observer running now and not for every boot. A flag's value is
// read as the flag set reads it: --taint takes the "--" after it for its value, which ends no
// flags.
func TestObserveRefusesAnchorctlFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		says []string
	}{
		{[]string{"observe", "-start"}, []string{`unknown flag "-start"`, "conflux up --observe"}},
		{[]string{"observe", "-stop"}, []string{`unknown flag "-stop"`, "conflux down", "--no-observe"}},
		{[]string{"observe", "-socket", "/run/x.sock"}, []string{"unknown flag", "conflux observe -h"}},
		{[]string{"observe", "--loopback", "-start=true"}, []string{`unknown flag "-start=true"`}},
		{[]string{"observe", "--taint", "--", "-start"}, []string{`unknown flag "-start"`, "conflux up --observe"}},
	} {
		_, errOut, code := capture(t, tc.args...)

		if code != ExitUsage {
			t.Errorf("%v exited %d, want %d", tc.args, code, ExitUsage)
		}

		if strings.Contains(errOut, "anchorctl") {
			t.Errorf("%v must not mention anchorctl; it said:\n%s", tc.args, errOut)
		}

		for _, want := range tc.says {
			if !strings.Contains(errOut, want) {
				t.Errorf("%v should say %q; it said:\n%s", tc.args, want, errOut)
			}
		}
	}
}

// TestObservingTakesATaintAndAnAPI: the observer runs under this machine's credential, which
// conflux observe enrols as up does where there is none -- in the taint --taint names, or a
// minted one, at the API --api names -- so it takes both of up's flags for it, and they are
// its own, not anchorctl's.
func TestObservingTakesATaintAndAnAPI(t *testing.T) {
	f := newObserveFlags()

	args := []string{"--taint", "t1", "--taint", "t2", "--api", "https://api.example.com"}

	if hint := f.anchorctls(args); hint != "" {
		t.Fatalf("conflux observe answered its own flags with: %s", hint)
	}

	if err := f.fs.Parse(args); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(f.taints, []string{"t1", "t2"}) || *f.api != "https://api.example.com" {
		t.Errorf("parsed --taint %v and --api %q", f.taints, *f.api)
	}
}

// TestObserveIsRefusedWhereThereIsNoCapture: on the BSDs, where anchor has nothing to
// capture with, conflux observe and --observe say so before anything is asked or written; and
// where there is a capture, neither is refused for it.
func TestObserveIsRefusedWhereThereIsNoCapture(t *testing.T) {
	for goos, refused := range map[string]bool{"freebsd": true, "openbsd": true, "linux": false, "darwin": false, "windows": false} {
		t.Run(goos, func(t *testing.T) {
			was := hostOS
			hostOS = goos

			t.Cleanup(func() { hostOS = was })

			// Refused for privilege where there is a capture, whoever runs this: the check under
			// test is the one before it, and nothing past it may touch this host.
			asRoot(t, false)

			_, errOut, code := capture(t, "observe")

			switch {
			case refused && (code != ExitUsage || !strings.Contains(errOut, "no capture")):
				t.Errorf("conflux observe on %s exited %d, saying: %s; want exit %d for no capture", goos, code, errOut, ExitUsage)
			case !refused && code != ExitDenied:
				t.Errorf("conflux observe on %s exited %d, saying: %s; want the privilege check reached, exit %d", goos, code, errOut, ExitDenied)
			}

			err := applyObserver(t, &config.Config{}, "--observe")
			if got := err != nil && strings.Contains(err.Error(), "no capture"); got != refused {
				t.Errorf("--observe on %s: refused for no capture %v, want %v (%v)", goos, got, refused, err)
			}
		})
	}
}

// applyObserver parses args as up's and proxy's observer flags and applies them to cfg.
func applyObserver(t *testing.T, cfg *config.Config, args ...string) error {
	t.Helper()

	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(&bytes.Buffer{})
	registerObserver(fs)

	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse %v: %v", args, err)
	}

	return chooseObserver(cfg, fs, typedFlags(fs))
}

// TestTheObserverIsKeptOrReplaced: up and proxy keep the observer they are not told
// about; naming it says what it is now, an option left out being off, as anchorctl's
// -start does; and --no-observe is the way back.
func TestTheObserverIsKeptOrReplaced(t *testing.T) {
	// A platform with a capture, whichever this is: the BSDs' refusal has a test of its own.
	was := hostOS
	hostOS = "linux"

	t.Cleanup(func() { hostOS = was })

	both := &config.Observer{Loopback: true, HideNames: true}

	for name, tc := range map[string]struct {
		have    *config.Observer
		args    []string
		want    *config.Observer
		refused bool
	}{
		"nothing named keeps it":        {have: both, want: both},
		"nothing named keeps it off":    {},
		"--observe turns it on":         {args: []string{"--observe"}, want: &config.Observer{}},
		"--observe replaces options":    {have: both, args: []string{"--observe"}, want: &config.Observer{}},
		"an option implies --observe":   {args: []string{"--observe-loopback"}, want: &config.Observer{Loopback: true}},
		"an option written false":       {args: []string{"--observe-hide-names=false"}, want: &config.Observer{}},
		"--no-observe turns it off":     {have: both, args: []string{"--no-observe"}},
		"--observe=false turns it off":  {have: both, args: []string{"--observe=false"}},
		"--observe=false leaves it off": {args: []string{"--observe=false"}},
		"--no-observe=false keeps it":   {have: both, args: []string{"--no-observe=false"}, want: both},
		"--observe and --no-observe":    {args: []string{"--observe", "--no-observe"}, refused: true},
		"an option and --no-observe":    {args: []string{"--observe-loopback", "--no-observe"}, refused: true},
		"both options":                  {args: []string{"--observe-loopback", "--observe-hide-names"}, want: both},
		"--observe and an option, kept": {have: &config.Observer{HideNames: true}, args: []string{"--observe", "--observe-hide-names"}, want: &config.Observer{HideNames: true}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{Observer: tc.have}

			err := applyObserver(t, cfg, tc.args...)

			switch {
			case tc.refused:
				if err == nil {
					t.Fatal("accepted")
				}
			case err != nil:
				t.Fatalf("refused: %v", err)
			case (cfg.Observer == nil) != (tc.want == nil) || (cfg.Observer != nil && *cfg.Observer != *tc.want):
				t.Errorf("observer %+v, want %+v", cfg.Observer, tc.want)
			}
		})
	}
}

// TestExportPointsTheCollectorAndKeepsTheRest: --export names where the records and the
// telemetry go and turns flows and metrics on, and keeps what conflux.json says besides --
// headers and TLS above all, which are credentials no command line takes.
func TestExportPointsTheCollectorAndKeepsTheRest(t *testing.T) {
	have := &config.Export{
		Headers: map[string]string{"authorization": "Basic x"},
		CACert:  &config.Secret{Path: "/etc/ssl/collector.pem"},
		Logs:    true,
	}

	cfg := &config.Config{Export: have}
	if err := applyObserver(t, cfg, "--export", "collector.example:4317"); err != nil {
		t.Fatal(err)
	}

	e := cfg.Export
	if !e.Enabled || e.Endpoint != "collector.example:4317" || !e.Flows || !e.Metrics || !e.Logs || e.Insecure {
		t.Errorf("export %+v", e)
	}

	if e.Headers["authorization"] != "Basic x" || e.CACert == nil || e.CACert.Path != "/etc/ssl/collector.pem" {
		t.Errorf("the headers or TLS were lost: %+v", e)
	}

	if have.Endpoint != "" {
		t.Error("the configuration's own block was changed in place")
	}

	cfg = &config.Config{}
	if err := applyObserver(t, cfg, "--export", "127.0.0.1:4317", "--export-insecure"); err != nil {
		t.Fatal(err)
	}

	if !cfg.Export.Insecure || !cfg.Exports() {
		t.Errorf("--export-insecure: %+v", cfg.Export)
	}

	if err := applyObserver(t, &config.Config{}, "--export-insecure"); err == nil {
		t.Error("--export-insecure with no --export was accepted")
	}

	cfg = &config.Config{}
	if err := applyObserver(t, cfg); err != nil || cfg.Export != nil {
		t.Errorf("no --export, and the export became %+v (%v)", cfg.Export, err)
	}
}

// TestRecordsSayWhereTheyGo: a machine that observes is told where each record goes, and,
// with no collector, that they stay in the daemon and how to send them.
func TestRecordsSayWhereTheyGo(t *testing.T) {
	local := recordsNote(&config.Config{Observer: &config.Observer{}})
	if !strings.Contains(local, "inventory") || !strings.Contains(local, "--export HOST:PORT") {
		t.Errorf("with no export: %q", local)
	}

	sent := recordsNote(&config.Config{Observer: &config.Observer{},
		Export: &config.Export{Enabled: true, Endpoint: "c:4317", Flows: true}})
	if !strings.Contains(sent, "c:4317") || !strings.Contains(sent, "as it is made") {
		t.Errorf("with an export: %q", sent)
	}

	// An export without flows sends no records.
	if n := recordsNote(&config.Config{Observer: &config.Observer{},
		Export: &config.Export{Enabled: true, Endpoint: "c:4317", Metrics: true}}); n != local {
		t.Errorf("an export without flows: %q", n)
	}
}

// TestSwitchingAnAnchorToObservingIsConfirmed: off a terminal, only --yes stops an anchor,
// so a script that meant anchorctl's report does not.
func TestSwitchingAnAnchorToObservingIsConfirmed(t *testing.T) {
	was := atTerminal
	atTerminal = func() bool { return false }
	t.Cleanup(func() { atTerminal = was })

	_, errBuf := captureUI(t)

	cfg := &config.Config{Mode: config.ModeTUN}

	if confirmObserving(cfg, false) {
		t.Fatal("an anchor was stopped with nobody asked")
	}

	for _, want := range []string{"--yes", "conflux up --observe", "identity"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Errorf("the refusal should say %q; it said:\n%s", want, errBuf.String())
		}
	}

	if strings.Contains(errBuf.String(), "anchorctl") {
		t.Errorf("confirmObserving must not mention anchorctl:\n%s", errBuf.String())
	}

	if !confirmObserving(cfg, true) {
		t.Error("--yes did not say so")
	}
}

// TestObserveStatusOmitsKeptAnchorUplink: switching from an anchor with --uplink to observe
// keeps cfg.Uplink for the next up, proxy or seed, so status must not report that uplink as
// active in observe mode.
func TestObserveStatusOmitsKeptAnchorUplink(t *testing.T) {
	out, _ := captureUI(t)

	cfg := &config.Config{
		Mode:   config.ModeObserve,
		Uplink: "serial:/dev/ttyUSB0?baud=115200",
		Taints: []string{"t1"},
	}

	reportConfigWith(paths.Dirs{}, cfg, nil, nil)

	got := out.String()
	if !strings.Contains(got, "observe — this host's traffic inventoried; no anchor, no realm") {
		t.Fatalf("status omitted observe mode line:\n%s", got)
	}

	if strings.Contains(got, "uplink") || strings.Contains(got, "serial:/dev/ttyUSB0") {
		t.Errorf("observe status printed kept anchor uplink:\n%s", got)
	}
}

// TestObservePreValidatesAPIAndTaintsBeforeConfirmingOrDroppingProxies: bad --api or
// --taint flags (syntax or mismatch against a held credential) must be refused before
// confirmObserving prompts/refuses and before announcing dropped proxies.
func TestObservePreValidatesAPIAndTaintsBeforeConfirmingOrDroppingProxies(t *testing.T) {
	asRoot(t, true)

	wasOS, wasTTY := hostOS, atTerminal
	hostOS = "linux"
	atTerminal = func() bool { return false }
	t.Cleanup(func() { hostOS, atTerminal = wasOS, wasTTY })

	for name, tc := range map[string]struct {
		hold      bool
		subnets   []string
		taints    []string
		serveExit bool
		useExit   bool
		args      []string
		want      string
	}{
		"bad api without --yes": {
			args: []string{"observe", "--api", "http://insecure.example"},
			want: "plain http",
		},
		"bad api with --yes": {
			args: []string{"observe", "--yes", "--api", "http://insecure.example"},
			want: "plain http",
		},
		"bad taint syntax with --yes": {
			args: []string{"observe", "--yes", "--taint", "bad taint"},
			want: "taint",
		},
		"mismatched taint against held credential without --yes": {
			hold: true,
			args: []string{"observe", "--taint", "wrong-taint"},
			want: "wrong-taint",
		},
		"mismatched taint against held credential with --yes": {
			hold: true,
			args: []string{"observe", "--yes", "--taint", "wrong-taint"},
			want: "wrong-taint",
		},
		"subnet bound to removed taint without --yes": {
			taints:  []string{"team-a"},
			subnets: []string{"10.0.0.0/24@team-a"},
			args:    []string{"observe", "--taint", "team-b"},
			want:    "team-a",
		},
		"subnet bound to removed taint with --yes": {
			taints:  []string{"team-a"},
			subnets: []string{"10.0.0.0/24@team-a"},
			args:    []string{"observe", "--yes", "--taint", "team-b"},
			want:    "team-a",
		},
		"serveExit and useExit conflict without --yes": {
			serveExit: true,
			useExit:   true,
			args:      []string{"observe"},
			want:      "serveExit and useExit",
		},
		"serveExit and useExit conflict with --yes": {
			serveExit: true,
			useExit:   true,
			args:      []string{"observe", "--yes"},
			want:      "serveExit and useExit",
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := seedRoot(t)
			taints := tc.taints
			if len(taints) == 0 {
				taints = []string{"brhk-2mq9-tzva-6pjs-k4xe-nw7d-qf"}
			}
			orig := &config.Config{
				Mode:      config.ModeProxy,
				Proxies:   []string{"8080=127.0.0.1:3000"},
				Taints:    taints,
				Subnets:   tc.subnets,
				ServeExit: tc.serveExit,
				UseExit:   tc.useExit,
			}
			if err := config.Save(d, orig); err != nil {
				t.Fatal(err)
			}

			if tc.hold {
				holdCredential(t, d, alphaDoc)
			}

			_, errOut, code := capture(t, tc.args...)
			if code == ExitOK {
				t.Fatalf("%v exited 0, want failure", tc.args)
			}

			if strings.Contains(errOut, "Pass --yes") {
				t.Errorf("%v hit confirmObserving before validating flags:\n%s", tc.args, errOut)
			}

			if strings.Contains(errOut, "proxied service(s) this machine served are dropped") {
				t.Errorf("%v printed dropped-proxies message before validating flags:\n%s", tc.args, errOut)
			}

			if !strings.Contains(errOut, tc.want) {
				t.Errorf("%v stderr should mention %q:\n%s", tc.args, tc.want, errOut)
			}

			got, err := config.Load(d)
			if err != nil {
				t.Fatalf("reload config: %v", err)
			}
			if got.Mode != config.ModeProxy || len(got.Proxies) != 1 {
				t.Errorf("%v modified saved config on failure: mode=%s proxies=%v", tc.args, got.Mode, got.Proxies)
			}
		})
	}
}
