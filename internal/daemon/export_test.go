package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
)

// TestAnchordIsStartedWithAConfig is the one-line regression this whole file is
// about. Without -config an export configured anywhere but over the live socket is
// never applied, and one configured over the socket dies with the daemon.
func TestAnchordIsStartedWithAConfig(t *testing.T) {
	d := dirs(t)

	args := anchordArgs(d)

	i := slices.Index(args, "-config")
	if i < 0 {
		t.Fatalf("anchord is started with %v and no -config", args)
	}

	if got := args[i+1]; got != d.DaemonConfigFile() {
		t.Errorf("-config %s, want %s", got, d.DaemonConfigFile())
	}
}

// TestAnchordIsStartedWithFlagsItHas: every argument vector conflux starts anchord with,
// installed or ephemeral, debug included, is one anchord's own flag set accepts. anchord
// refuses a flag it does not define with exit 2, which the supervisor would retry for ever;
// anchor serves the observer unasked, so observing adds no flag.
func TestAnchordIsStartedWithFlagsItHas(t *testing.T) {
	d := dirs(t)

	t.Setenv("CONFLUX_DEBUG", "1")

	for kind, args := range map[string][]string{
		"installed": anchordArgs(d),
		"ephemeral": ephemeralArgs(d),
	} {
		if err := anchordFlags().Parse(args); err != nil {
			t.Errorf("%s: anchord %v: %v", kind, args, err)
		}
	}
}

// TestTheConfigIsWrittenWithNothingToExport: the file is rendered on every start, and
// with no export block when conflux.json names none, which anchord reads as export
// nothing -- so a restart lands on conflux.json rather than on an export somebody set
// over the socket.
func TestTheConfigIsWrittenWithNothingToExport(t *testing.T) {
	d := dirs(t)

	if err := writeDaemonConfig(d, &config.Config{}, Privilege{}); err != nil {
		t.Fatalf("writeDaemonConfig: %v", err)
	}

	var got daemonConfig
	if err := json.Unmarshal(read(t, d), &got); err != nil {
		t.Fatalf("the rendered config is not JSON: %v", err)
	}

	if got.Export != nil {
		t.Errorf("an export block was rendered for a machine configured to export nothing: %+v", got.Export)
	}
}

// TestTheConfigCarriesWhatWasConfigured, including the headers, which are the
// credentials the collector authenticates on.
func TestTheConfigCarriesWhatWasConfigured(t *testing.T) {
	d := dirs(t)

	cfg := &config.Config{Export: &config.Export{
		Enabled:  true,
		Endpoint: "otlp.example.gov:4317",
		Metrics:  true,
		Headers:  map[string]string{"authorization": "Basic bm9kZTpzZWNyZXQ="},
		CACert:   &config.Secret{Path: "/etc/ssl/certs/site.pem"},
	}}

	if err := writeDaemonConfig(d, cfg, Privilege{}); err != nil {
		t.Fatalf("writeDaemonConfig: %v", err)
	}

	var got daemonConfig
	if err := json.Unmarshal(read(t, d), &got); err != nil {
		t.Fatalf("the rendered config is not JSON: %v", err)
	}

	if got.Export.Endpoint != cfg.Export.Endpoint {
		t.Errorf("endpoint = %q", got.Export.Endpoint)
	}

	if got.Export.Headers["authorization"] != cfg.Export.Headers["authorization"] {
		t.Error("the headers did not survive the render, so the collector would refuse this node")
	}

	if got.Export.CACert == nil || got.Export.CACert.Path != "/etc/ssl/certs/site.pem" {
		t.Error("the CA path did not survive the render")
	}
}

// TestTheConfigSurvivesARestart. A restart is another spawn, which is another
// render from the same file, so the second daemon comes back exporting exactly
// what the first one was.
func TestTheConfigSurvivesARestart(t *testing.T) {
	d := dirs(t)

	cfg := &config.Config{Export: &config.Export{
		Enabled: true, Endpoint: "otlp.example.gov:4317", Metrics: true, Logs: true,
	}}

	if err := writeDaemonConfig(d, cfg, Privilege{}); err != nil {
		t.Fatalf("first spawn: %v", err)
	}

	first := string(read(t, d))

	if err := writeDaemonConfig(d, cfg, Privilege{}); err != nil {
		t.Fatalf("second spawn: %v", err)
	}

	if second := string(read(t, d)); second != first {
		t.Errorf("a restart rendered a different config:\n%s\nwant\n%s", second, first)
	}
}

// TestTheConfigIsNotReadableByAnyoneElse. It carries the export headers, which
// authenticate this machine to a collector. anchord warns about exactly this.
//
// The protection is real on both platforms and only one of them can be asserted
// this way. writeDaemonConfig goes through config.WriteFileAtomic, which chmods
// the descriptor before the content and -- for any perm with no group or other
// bits -- replaces the DACL with SYSTEM and Administrators on Windows, because a
// Chmod(0600) there moves the read-only bit and nothing else. So the file is
// restricted on Windows too; `Mode().Perm()` just reports 0666 for it, which is
// what this used to fail on.
//
// Skipped rather than rewritten into something that passes everywhere: the same
// split is already made for the same reason at config/atomic_test.go, and one
// weaker assertion running on two platforms would be worse than one real
// assertion running on the platform that can carry it.
func TestTheConfigIsNotReadableByAnyoneElse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not meaningful on windows; the DACL is")
	}

	d := dirs(t)

	if err := writeDaemonConfig(d, &config.Config{}, Privilege{}); err != nil {
		t.Fatalf("writeDaemonConfig: %v", err)
	}

	info, err := os.Stat(d.DaemonConfigFile())
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("mode is %04o; the export headers are credentials", perm)
	}
}

func read(t *testing.T, d paths.Dirs) []byte {
	t.Helper()

	b, err := os.ReadFile(d.DaemonConfigFile())
	if err != nil {
		t.Fatalf("read the rendered config: %v", err)
	}

	return b
}

// TestManifestExportIsStrippedBeforeAnchorctl: anchorctl start and observe -start apply
// any "export" block present in a stdin manifest via SetExport; conflux seeds "export"
// into conflux.json once at enrol and must never let the manifest override export at run
// time while keeping manifest.b64 on disk intact.
func TestManifestExportIsStrippedBeforeAnchorctl(t *testing.T) {
	d := dirs(t)

	rawDoc := `{"formatVersion":1,"kind":"anchor","identity":"id","genesis":"gen","chain":"ch",` +
		`"taints":["office"],"notAfter":"` + time.Now().Add(24*time.Hour).UTC().Format(enrol.ManifestTime) + `",` +
		`"export":{"enabled":true,"endpoint":"stale.example:4317","metrics":true}}`
	env := config.Envelope(base64.StdEncoding.EncodeToString([]byte(rawDoc)))

	if err := config.SaveManifest(d, env); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{Mode: config.ModeProxy, Proxies: []string{"8080=127.0.0.1:3000"}, Taints: []string{"office"}, Observer: &config.Observer{}}
	if err := config.Save(d, cfg); err != nil {
		t.Fatal(err)
	}

	startedFile := filepath.Join(t.TempDir(), "started.b64")
	observedFile := filepath.Join(t.TempDir(), "observed.b64")

	t.Setenv(fakeAnchorctlEnv, "1")
	t.Setenv(fakeAnchorctlStartedEnv, startedFile)
	t.Setenv(fakeAnchorctlObservedEnv, observedFile)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	ctl := &anchorctl.Ctl{Bin: exe, Socket: d.Socket(), Token: "tok", SetID: "test"}
	s := &Supervisor{Dirs: d, ctl: ctl}

	_, err = bringUp(context.Background(), d, ctl, nil, d.AnchorDir(), false, nil, func(e config.Envelope) (string, error) {
		return s.startObserver(context.Background(), cfg, e)
	})
	if err != nil {
		t.Fatalf("bringUp: %v", err)
	}

	for name, path := range map[string]string{"start": startedFile, "observe": observedFile} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s stdin: %v", name, err)
		}

		m, err := enrol.Decode(config.Envelope(b))
		if err != nil {
			t.Fatalf("decode %s stdin: %v", name, err)
		}

		if m.Export() != nil {
			t.Errorf("%s received manifest with export block %s; want stripped", name, m.Export())
		}
	}

	// Disk manifest.b64 must remain untouched.
	onDisk, err := config.LoadManifest(d)
	if err != nil {
		t.Fatal(err)
	}

	mDisk, err := enrol.Decode(onDisk)
	if err != nil {
		t.Fatal(err)
	}

	if mDisk.Export() == nil {
		t.Errorf("manifest.b64 on disk lost its export block")
	}
}
