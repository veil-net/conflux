package cli

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

func TestChooseDataFlags(t *testing.T) {
	captureUI(t)

	parse := func(dedicated bool, args ...string) (map[string]bool, *dataFlags) {
		t.Helper()
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		var df *dataFlags
		if dedicated {
			df = registerData(fs)
		} else {
			df = registerCoLocatedData(fs)
		}
		if fs.Lookup("s3-secret-key") != nil {
			t.Fatal("registerData must never expose --s3-secret-key on the CLI")
		}
		if err := fs.Parse(args); err != nil {
			t.Fatalf("parse %v: %v", args, err)
		}
		return typedFlags(fs), df
	}

	// Implicit enable via sub-flag on co-located mode.
	cfg := &config.Config{Mode: config.ModeProxy}
	typed, df := parse(false, "--data-zone", "rack-1", "--data-shards", "4", "--data-parity-shards", "2", "--s3-listen", "127.0.0.1:9000", "--s3-region", "veilnet", "--s3-credentials-file", "/etc/conflux/s3.ini")
	if err := chooseData(cfg, typed, df, false, false); err != nil {
		t.Fatalf("chooseData: %v", err)
	}
	if !cfg.DataEnabled() || cfg.Data.Zone != "rack-1" || cfg.Data.DataShards != 4 || cfg.Data.ParityShards != 2 || cfg.Data.S3Listen != "127.0.0.1:9000" {
		t.Fatalf("unexpected DataNode config: %+v", cfg.Data)
	}

	// --no-s3 clears all S3 fields.
	typed, df = parse(false, "--no-s3")
	if err := chooseData(cfg, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-s3: %v", err)
	}
	if cfg.Data.S3Listen != "" || cfg.Data.S3Region != "" || cfg.Data.S3CredentialsFile != "" {
		t.Fatalf("expected S3 fields cleared: %+v", cfg.Data)
	}

	// --no-data clears cfg.Data.
	typed, df = parse(false, "--no-data")
	if err := chooseData(cfg, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data: %v", err)
	}
	if cfg.Data != nil {
		t.Fatalf("expected cfg.Data nil after --no-data, got %+v", cfg.Data)
	}

	// Refusals.
	for name, tc := range map[string]struct {
		args      []string
		ephemeral bool
		want      string
	}{
		"data-dir ephemeral":  {args: []string{"--data-dir", "/tmp/data"}, ephemeral: true, want: "--ephemeral"},
		"no-data with data":   {args: []string{"--no-data", "--data"}, want: "contradicts"},
		"no-data with zone":   {args: []string{"--no-data", "--data-zone", "z1"}, want: "contradicts"},
		"s3-listen and no-s3": {args: []string{"--s3-listen", "127.0.0.1:9000", "--no-s3"}, want: "contradict"},
		"shards overflow":     {args: []string{"--data-shards", "17", "--data-parity-shards", "1"}, want: "16"},
	} {
		t.Run(name, func(t *testing.T) {
			typed, df := parse(false, tc.args...)
			err := chooseData(&config.Config{Mode: config.ModeProxy}, typed, df, false, tc.ephemeral)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: err = %v, want substring %q", name, err, tc.want)
			}
		})
	}
}

func TestLocalDataSummaryAndConfirmRemoval(t *testing.T) {
	d := pathstest.Root(t)
	_, errOut := captureUI(t)

	// Put shards in both data/ and data.root/ with NO manifest.b64 present.
	for _, base := range []string{d.DataDir(), d.RootDataDir()} {
		dir := filepath.Join(base, "shards", "aa")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "s1.shard"), []byte("12345"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sum := localDataSummary(d)
	if sum.shards != 2 || sum.bytes != 10 {
		t.Fatalf("localDataSummary = %+v, want 2 shards / 10 bytes", sum)
	}

	// Non-interactive reset without --yes MUST refuse when local shards exist, even without manifest.b64.
	was := atTerminal
	atTerminal = func() bool { return false }
	t.Cleanup(func() { atTerminal = was })

	if confirmRemoval(d, heldOnMachine{held: false}, "reset", false, "gone") {
		t.Fatal("confirmRemoval allowed non-interactive removal with local shards and no --yes")
	}

	if got := errOut.String(); !strings.Contains(got, "2 local DataNode shard file(s) (10 bytes)") {
		t.Errorf("expected shard warning in stderr, got:\n%s", got)
	}

	if !confirmRemoval(d, heldOnMachine{held: false}, "reset", true, "gone") {
		t.Error("confirmRemoval refused with --yes")
	}
}

func TestReportDataNodeOmitsSecrets(t *testing.T) {
	out, _ := captureUI(t)
	cfg := &config.Config{
		Mode: config.ModeDataNode,
		Data: &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "AKIAEXAMPLE",
			S3SecretAccessKey: "must-never-appear-in-status",
		},
	}
	a := &daemonAnswers{
		asked: true,
		data: `running:         true
anchor_attached: true
dir:             /var/lib/conflux/data
zone:            zone-a
pqc_suite:       ML-KEM-1024+AES-256-GCM
s3_listen:       127.0.0.1:9000  region: veilnet  access_key_id: AKIAEXAMPLE
buckets:         2  objects: 7  shards: 14  active_streams: 1
ops:             20  refused: 1  repairs: 0  bitrot: 0  canaries: 0
`,
	}

	reportDataNode(cfg, a)
	s := out.String()
	if !strings.Contains(s, "running (attached)") || !strings.Contains(s, "127.0.0.1:9000") || !strings.Contains(s, "buckets 2, objects 7, shards 14") {
		t.Errorf("unexpected reportDataNode output:\n%s", s)
	}
	if strings.Contains(s, "must-never-appear-in-status") {
		t.Errorf("S3 secret leaked in status output:\n%s", s)
	}
}
