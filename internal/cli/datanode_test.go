package cli

import (
	"flag"
	"os"
	"path/filepath"
	"runtime"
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
	root := t.TempDir()
	cfg := &config.Config{Mode: config.ModeProxy}
	credsFile := "/var/lib/conflux-test/s3.ini"
	if runtime.GOOS == "windows" {
		credsFile = filepath.Join(t.TempDir(), "s3.ini")
	}
	typed, df := parse(false, "--data-zone", "rack-1", "--data-shards", "4", "--data-parity-shards", "2", "--data-max-size", "10GiB", "--s3-listen", "127.0.0.1:9000", "--s3-region", "veilnet", "--s3-credentials-file", credsFile)
	if err := chooseData(cfg, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData: %v", err)
	}
	if !cfg.DataEnabled() || cfg.Data.Zone != "rack-1" || cfg.Data.DataShards != 4 || cfg.Data.ParityShards != 2 || cfg.Data.MaxBytes != 10<<30 || cfg.Data.S3Listen != "127.0.0.1:9000" {
		t.Fatalf("unexpected DataNode config: %+v", cfg.Data)
	}

	// --no-data-max-size clears MaxBytes without turning off S3 or DataNode.
	typed, df = parse(false, "--no-data-max-size")
	if err := chooseData(cfg, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data-max-size: %v", err)
	}
	if cfg.Data.MaxBytes != 0 || cfg.Data.S3Listen != "127.0.0.1:9000" {
		t.Fatalf("expected MaxBytes cleared and S3 kept: %+v", cfg.Data)
	}

	// --no-data-max-size alone must NOT enable DataNode when cfg.Data is nil.
	emptyMax := &config.Config{Mode: config.ModeProxy}
	typed, df = parse(false, "--no-data-max-size")
	if err := chooseData(emptyMax, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data-max-size on nil Data: %v", err)
	}
	if emptyMax.Data != nil {
		t.Fatalf("--no-data-max-size alone enabled DataNode: %+v", emptyMax.Data)
	}

	// --no-data-max-size alone must NOT flip a disabled cfg.Data to Enabled=true.
	disabledMax := &config.Config{Mode: config.ModeProxy, Data: &config.DataNode{Enabled: false, MaxBytes: 1 << 30}}
	typed, df = parse(false, "--no-data-max-size")
	if err := chooseData(disabledMax, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data-max-size on disabled Data: %v", err)
	}
	if disabledMax.Data.Enabled || disabledMax.Data.MaxBytes != 0 {
		t.Fatalf("--no-data-max-size on disabled Data: got %+v, want Enabled=false MaxBytes=0", disabledMax.Data)
	}

	// --data-max-object-size sets MaxObjectBytes.
	typed, df = parse(false, "--data-max-object-size", "1GiB")
	if err := chooseData(cfg, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --data-max-object-size: %v", err)
	}
	if cfg.Data.MaxObjectBytes != 1<<30 || cfg.Data.S3Listen != "127.0.0.1:9000" {
		t.Fatalf("expected MaxObjectBytes=1GiB and S3 kept: %+v", cfg.Data)
	}

	// --no-data-max-object-size clears MaxObjectBytes without turning off S3 or DataNode.
	typed, df = parse(false, "--no-data-max-object-size")
	if err := chooseData(cfg, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data-max-object-size: %v", err)
	}
	if cfg.Data.MaxObjectBytes != 0 || cfg.Data.S3Listen != "127.0.0.1:9000" {
		t.Fatalf("expected MaxObjectBytes cleared and S3 kept: %+v", cfg.Data)
	}

	// --no-data-max-object-size alone must NOT enable DataNode when cfg.Data is nil.
	emptyMaxObj := &config.Config{Mode: config.ModeProxy}
	typed, df = parse(false, "--no-data-max-object-size")
	if err := chooseData(emptyMaxObj, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data-max-object-size on nil Data: %v", err)
	}
	if emptyMaxObj.Data != nil {
		t.Fatalf("--no-data-max-object-size alone enabled DataNode: %+v", emptyMaxObj.Data)
	}

	// --no-data-max-object-size alone must NOT flip a disabled cfg.Data to Enabled=true.
	disabledMaxObj := &config.Config{Mode: config.ModeProxy, Data: &config.DataNode{Enabled: false, MaxObjectBytes: 1 << 30}}
	typed, df = parse(false, "--no-data-max-object-size")
	if err := chooseData(disabledMaxObj, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data-max-object-size on disabled Data: %v", err)
	}
	if disabledMaxObj.Data.Enabled || disabledMaxObj.Data.MaxObjectBytes != 0 {
		t.Fatalf("--no-data-max-object-size on disabled Data: got %+v, want Enabled=false MaxObjectBytes=0", disabledMaxObj.Data)
	}

	// --no-s3 clears all S3 fields.
	typed, df = parse(false, "--no-s3")
	if err := chooseData(cfg, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-s3: %v", err)
	}
	if cfg.Data.S3Listen != "" || cfg.Data.S3Region != "" || cfg.Data.S3CredentialsFile != "" {
		t.Fatalf("expected S3 fields cleared: %+v", cfg.Data)
	}

	// --no-s3 alone must NOT enable DataNode when cfg.Data is nil.
	empty := &config.Config{Mode: config.ModeProxy}
	typed, df = parse(false, "--no-s3")
	if err := chooseData(empty, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-s3 on nil Data: %v", err)
	}
	if empty.Data != nil {
		t.Fatalf("--no-s3 alone enabled DataNode: %+v", empty.Data)
	}

	// --no-s3 alone must NOT flip a disabled cfg.Data to Enabled=true.
	disabled := &config.Config{Mode: config.ModeProxy, Data: &config.DataNode{Enabled: false, S3Listen: "127.0.0.1:9000"}}
	typed, df = parse(false, "--no-s3")
	if err := chooseData(disabled, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-s3 on disabled Data: %v", err)
	}
	if disabled.Data.Enabled || disabled.Data.S3Listen != "" {
		t.Fatalf("--no-s3 on disabled Data: got %+v, want Enabled=false S3Listen=\"\"", disabled.Data)
	}

	// Partial shard update preserves the untyped half of the pair.
	sharded := &config.Config{Mode: config.ModeProxy, Data: &config.DataNode{Enabled: true, DataShards: 4, ParityShards: 2}}
	typed, df = parse(false, "--data-shards", "6")
	if err := chooseData(sharded, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData partial --data-shards: %v", err)
	}
	if sharded.Data.DataShards != 6 || sharded.Data.ParityShards != 2 {
		t.Fatalf("partial shard merge clobbered parity: %+v", sharded.Data)
	}

	// --no-s3=false, --no-rate-limit=false, --no-crypto-gate=false are ignored by typedFlags.
	fs := flag.NewFlagSet("neg", flag.ContinueOnError)
	registerSecurity(fs)
	registerCoLocatedData(fs)
	if err := fs.Parse([]string{"--no-s3=false", "--no-rate-limit=false", "--no-crypto-gate=false"}); err != nil {
		t.Fatalf("parse no-*=false: %v", err)
	}
	negTyped := typedFlags(fs)
	for _, k := range []string{"no-s3", "no-rate-limit", "no-crypto-gate"} {
		if negTyped[k] {
			t.Errorf("typedFlags[%q] = true for --%s=false, want false", k, k)
		}
	}

	// --no-data clears cfg.Data.
	typed, df = parse(false, "--no-data")
	if err := chooseData(cfg, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData --no-data: %v", err)
	}
	if cfg.Data != nil {
		t.Fatalf("expected cfg.Data nil after --no-data, got %+v", cfg.Data)
	}

	// Refusals.
	dangling := filepath.Join(t.TempDir(), "dangling")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), dangling); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	svcRoot := "/var/lib/conflux-test-root"
	if runtime.GOOS == "windows" {
		svcRoot = root
	}

	// --data-zone trims leading and trailing whitespace on the CLI flag.
	trimmedCfg := &config.Config{Mode: config.ModeProxy}
	typed, df = parse(false, "--data-zone", "  rack-1  ")
	if err := chooseData(trimmedCfg, root, typed, df, false, false); err != nil {
		t.Fatalf("chooseData trimmed --data-zone: %v", err)
	}
	if trimmedCfg.Data == nil || trimmedCfg.Data.Zone != "rack-1" {
		t.Fatalf("trimmed --data-zone = %+v, want Zone=\"rack-1\"", trimmedCfg.Data)
	}

	// --s3-listen accepts port 0 on loopback addresses.
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		ephemCfg := &config.Config{Mode: config.ModeProxy}
		typed, df = parse(false, "--s3-listen", addr)
		if err := chooseData(ephemCfg, root, typed, df, false, false); err != nil {
			t.Fatalf("chooseData --s3-listen %q: %v", addr, err)
		}
		if ephemCfg.Data == nil || ephemCfg.Data.S3Listen != addr {
			t.Fatalf("--s3-listen %q = %+v, want S3Listen=%q", addr, ephemCfg.Data, addr)
		}
	}

	for name, tc := range map[string]struct {
		root      string
		args      []string
		ephemeral bool
		want      string
	}{
		"data-dir ephemeral":                       {root: root, args: []string{"--data-dir", "/tmp/data"}, ephemeral: true, want: "--ephemeral"},
		"data-dir inside root":                     {root: root, args: []string{"--data-dir", filepath.Join(root, "custom")}, want: "must be outside"},
		"data-dir dangling":                        {root: root, args: []string{"--data-dir", dangling}, want: "cannot be safely checked"},
		"data-zone interior space":                 {root: root, args: []string{"--data-zone", "rack 1"}, want: "invalid rune"},
		"data-zone control rune":                   {root: root, args: []string{"--data-zone", "rack\x071"}, want: "invalid rune"},
		"data-zone over 64 bytes":                  {root: root, args: []string{"--data-zone", strings.Repeat("a", 65)}, want: "exceeds 64"},
		"s3-listen non-loopback port 0":            {root: root, args: []string{"--s3-listen", "10.0.0.1:0"}, want: "loopback"},
		"s3-listen empty":                          {root: root, args: []string{"--s3-listen", ""}, want: "--no-s3"},
		"s3-listen blank":                          {root: root, args: []string{"--s3-listen", "   "}, want: "--no-s3"},
		"creds inside root":                        {root: svcRoot, args: []string{"--s3-listen", "127.0.0.1:9000", "--s3-credentials-file", filepath.Join(svcRoot, "s3.ini")}, want: "must be outside"},
		"no-data with data":                        {root: root, args: []string{"--no-data", "--data"}, want: "contradicts"},
		"no-data with zone":                        {root: root, args: []string{"--no-data", "--data-zone", "z1"}, want: "contradicts"},
		"no-data with no-data-max-size":            {root: root, args: []string{"--no-data", "--no-data-max-size"}, want: "contradicts"},
		"no-data with data-max-object-size":        {root: root, args: []string{"--no-data", "--data-max-object-size", "1GiB"}, want: "contradicts"},
		"no-data with no-data-max-object-size":     {root: root, args: []string{"--no-data", "--no-data-max-object-size"}, want: "contradicts"},
		"data-max-size and no-max-size":            {root: root, args: []string{"--data-max-size", "1GiB", "--no-data-max-size"}, want: "contradict"},
		"data-max-object-size and no-max-obj-size": {root: root, args: []string{"--data-max-object-size", "1GiB", "--no-data-max-object-size"}, want: "contradict"},
		"bad data-max-size":                        {root: root, args: []string{"--data-max-size", "10XB"}, want: "unknown unit"},
		"bad data-max-object-size":                 {root: root, args: []string{"--data-max-object-size", "10XB"}, want: "unknown unit"},
		"s3-listen and no-s3":                      {root: root, args: []string{"--s3-listen", "127.0.0.1:9000", "--no-s3"}, want: "contradict"},
		"no-s3 and s3-region":                      {root: root, args: []string{"--no-s3", "--s3-region", "us-east-1"}, want: "contradict"},
		"no-s3 and s3-credentials-file":            {root: root, args: []string{"--no-s3", "--s3-credentials-file", "/tmp/s3.ini"}, want: "contradict"},
		"no-s3 and empty s3-region":                {root: root, args: []string{"--no-s3", "--s3-region", ""}, want: "contradict"},
		"shards overflow":                          {root: root, args: []string{"--data-shards", "17", "--data-parity-shards", "1"}, want: "16"},
	} {
		t.Run(name, func(t *testing.T) {
			typed, df := parse(false, tc.args...)
			err := chooseData(&config.Config{Mode: config.ModeProxy}, tc.root, typed, df, false, tc.ephemeral)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: err = %v, want substring %q", name, err, tc.want)
			}
		})
	}

	if runtime.GOOS == "linux" {
		for name, tc := range map[string]struct {
			path string
			want string
		}{
			"tmp":      {path: "/tmp/s3.ini", want: "PrivateTmp"},
			"var-tmp":  {path: "/var/tmp/s3.ini", want: "PrivateTmp"},
			"home":     {path: "/home/alice/s3.ini", want: "ProtectHome"},
			"root-dir": {path: "/root/s3.ini", want: "ProtectHome"},
			"run-user": {path: "/run/user/1000/s3.ini", want: "ProtectHome"},
		} {
			t.Run("creds-linux-"+name, func(t *testing.T) {
				typed, df := parse(false, "--s3-listen", "127.0.0.1:9000", "--s3-credentials-file", tc.path)
				err := chooseData(&config.Config{Mode: config.ModeProxy}, root, typed, df, false, false)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("non-ephemeral --s3-credentials-file %q: err = %v, want substring %q", tc.path, err, tc.want)
				}
			})
		}

		// Ephemeral runs still allow /tmp.
		t.Run("creds-ephemeral-tmp-allowed", func(t *testing.T) {
			typed, df := parse(false, "--s3-listen", "127.0.0.1:9000", "--s3-credentials-file", filepath.Join(t.TempDir(), "s3.ini"))
			if err := chooseData(&config.Config{Mode: config.ModeProxy}, root, typed, df, false, true); err != nil {
				t.Errorf("ephemeral --s3-credentials-file under /tmp refused: %v", err)
			}
		})
	}

	// Empty or blank --s3-listen over an existing S3-enabled config (with no region/keys/credsFile)
	// must be refused mentioning --no-s3 and leave S3Listen unchanged.
	for name, val := range map[string]string{"empty": "", "blank": "   "} {
		t.Run("s3-listen-"+name+"-existing", func(t *testing.T) {
			existing := &config.Config{
				Mode: config.ModeDataNode,
				Data: &config.DataNode{Enabled: true, S3Listen: "127.0.0.1:9000"},
			}
			typed, df := parse(true, "--s3-listen", val)
			err := chooseData(existing, root, typed, df, true, false)
			if err == nil || !strings.Contains(err.Error(), "--no-s3") {
				t.Errorf("chooseData --s3-listen %q over existing config: err=%v, want substring \"--no-s3\"", val, err)
			}
			if existing.Data.S3Listen != "127.0.0.1:9000" {
				t.Errorf("existing S3Listen mutated to %q, want 127.0.0.1:9000", existing.Data.S3Listen)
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

	sum, _ := localDataSummary(d, "")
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

func TestLocalDataSummaryIgnoresSymlinkedShardsDir(t *testing.T) {
	d := pathstest.Root(t)

	target := filepath.Join(t.TempDir(), "real-shards")
	if err := os.MkdirAll(filepath.Join(target, "aa"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "aa", "s1.shard"), []byte("1234567890"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(d.DataDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(d.DataDir(), "shards")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	sum, _ := localDataSummary(d, "")
	if sum.shards != 0 || sum.bytes != 0 {
		t.Fatalf("localDataSummary followed symlinked shards dir: got %+v, want 0 shards / 0 bytes", sum)
	}
}

func TestConfirmRemovalCustomDataDirInsideRoot(t *testing.T) {
	d := pathstest.Root(t)
	_, errOut := captureUI(t)

	customDir := filepath.Join(d.Root, "custom-data")
	shardDir := filepath.Join(customDir, "shards", "aa")
	if err := os.MkdirAll(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shardDir, "s1.shard"), []byte("1234567"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := config.Save(d, &config.Config{
		Mode: config.ModeDataNode,
		Data: &config.DataNode{Enabled: true, Dir: customDir},
	}); err != nil {
		t.Fatal(err)
	}

	was := atTerminal
	atTerminal = func() bool { return false }
	t.Cleanup(func() { atTerminal = was })

	// No manifest.b64, non-interactive without --yes: MUST refuse and count the shard.
	if confirmRemoval(d, heldOnMachine{held: false}, "reset", false, "gone") {
		t.Fatal("confirmRemoval allowed non-interactive removal with custom --data-dir shards inside d.Root and no --yes")
	}

	got := errOut.String()
	if !strings.Contains(got, "1 local DataNode shard file(s) (7 bytes)") {
		t.Errorf("expected shard count in stderr, got:\n%s", got)
	}
	if strings.Contains(got, "external") || strings.Contains(got, "left untouched") {
		t.Errorf("must not claim internal custom --data-dir is external/left untouched, got:\n%s", got)
	}

	// With --yes: allowed, and still must not claim external/left untouched.
	errOut.Reset()
	if !confirmRemoval(d, heldOnMachine{held: false}, "reset", true, "gone") {
		t.Error("confirmRemoval refused with --yes")
	}
	if got := errOut.String(); strings.Contains(got, "external") || strings.Contains(got, "left untouched") {
		t.Errorf("with --yes, must not claim internal custom --data-dir is external/left untouched, got:\n%s", got)
	}

	// Dedup case: custom --data-dir equal to d.DataDir() must not double-count or warn external.
	t.Run("dedup default DataDir", func(t *testing.T) {
		d2 := pathstest.Root(t)
		_, errOut2 := captureUI(t)
		sDir := filepath.Join(d2.DataDir(), "shards", "bb")
		if err := os.MkdirAll(sDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sDir, "s2.shard"), []byte("1234"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := config.Save(d2, &config.Config{
			Mode: config.ModeDataNode,
			Data: &config.DataNode{Enabled: true, Dir: d2.DataDir()},
		}); err != nil {
			t.Fatal(err)
		}
		if confirmRemoval(d2, heldOnMachine{held: false}, "reset", false, "gone") {
			t.Fatal("confirmRemoval allowed removal with shards")
		}
		got := errOut2.String()
		if !strings.Contains(got, "1 local DataNode shard file(s) (4 bytes)") {
			t.Errorf("expected deduped count 1 shard (4 bytes), got:\n%s", got)
		}
		if strings.Contains(got, "external") || strings.Contains(got, "left untouched") {
			t.Errorf("must not claim DataDir() is external/left untouched, got:\n%s", got)
		}
	})

	// External custom --data-dir outside d.Root: still left untouched and noted.
	t.Run("external custom dir", func(t *testing.T) {
		d3 := pathstest.Root(t)
		_, errOut3 := captureUI(t)
		extDir := t.TempDir()
		sDir := filepath.Join(extDir, "shards", "cc")
		if err := os.MkdirAll(sDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sDir, "s3.shard"), []byte("123456"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := config.Save(d3, &config.Config{
			Mode: config.ModeDataNode,
			Data: &config.DataNode{Enabled: true, Dir: extDir},
		}); err != nil {
			t.Fatal(err)
		}
		if !confirmRemoval(d3, heldOnMachine{held: false}, "reset", false, "gone") {
			t.Fatal("confirmRemoval refused when only external shards exist and no manifest")
		}
		if got := errOut3.String(); !strings.Contains(got, "custom external --data-dir") || !strings.Contains(got, "left untouched") {
			t.Errorf("expected external note, got:\n%s", got)
		}
	})
}

func TestReportDataNodeOmitsSecrets(t *testing.T) {
	out, _ := captureUI(t)
	cfg := &config.Config{
		Mode: config.ModeDataNode,
		Data: &config.DataNode{
			Enabled:           true,
			DataShards:        4,
			ParityShards:      2,
			S3Listen:          "overlay:9000",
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
s3_listen:       overlay:9000  region: veilnet  access_key_id: AKIAEXAMPLE
s3_endpoint:     http://[fd80::1]:9000
s3_endpoint:     http://10.128.0.7:9000
max_bytes:       10737418240  stored_bytes: 2147483648  available_bytes: 8589934592
disk_free_bytes: 53687091200  disk_total_bytes: 107374182400
buckets:         2  objects: 7  shards: 14  active_streams: 1
ops:             20  refused: 1  repairs: 0  bitrot: 0  canaries: 0
`,
	}

	reportDataNode(cfg, a)
	s := out.String()
	for _, want := range []string{
		"running (attached)",
		"erasure", "4+2",
		"overlay:9000",
		"http://[fd80::1]:9000",
		"http://10.128.0.7:9000",
		"2 GiB / 10 GiB (8 GiB available)",
		"50 GiB free of 100 GiB",
		"buckets 2, objects 7, shards 14",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("reportDataNode missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "must-never-appear-in-status") {
		t.Errorf("S3 secret leaked in status output:\n%s", s)
	}

	// Unlimited quota + auto erasure.
	out.Reset()
	cfgAuto := &config.Config{Mode: config.ModeDataNode, Data: &config.DataNode{Enabled: true}}
	aUnlim := &daemonAnswers{
		asked: true,
		data: `running: true
anchor_attached: true
max_bytes: 0  stored_bytes: 512  available_bytes: 0
buckets: 1  objects: 1  shards: 2  active_streams: 0
ops: 1  refused: 0  repairs: 0  bitrot: 0  canaries: 0
`,
	}
	reportDataNode(cfgAuto, aUnlim)
	s = out.String()
	if !strings.Contains(s, "auto") || !strings.Contains(s, "512 B used (unlimited)") {
		t.Errorf("unlimited/auto reportDataNode output unexpected:\n%s", s)
	}
}

func TestRunDataNodeS3NoteOrderingAndDroppedProxiesNotice(t *testing.T) {
	t.Run("S3 note suppressed when confirmDataNodeSwitch refuses", func(t *testing.T) {
		d := pathstest.Root(t)
		asRoot(t, true)
		was := atTerminal
		atTerminal = func() bool { return false }
		t.Cleanup(func() { atTerminal = was })

		if err := config.Save(d, &config.Config{
			Mode:    config.ModeProxy,
			Taints:  []string{"edge"},
			Proxies: []string{"8080=127.0.0.1:3000"},
		}); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := capture(t, "datanode", "--s3-listen", "127.0.0.1:9000")
		if code != ExitUsage {
			t.Fatalf("datanode exited %d, want %d:\n%s", code, ExitUsage, errOut)
		}
		if strings.Contains(errOut, "note: --s3-listen is set without") {
			t.Errorf("S3 note was emitted before confirmDataNodeSwitch refused:\n%s", errOut)
		}
	})

	t.Run("confirmDataNodeSwitch with --yes defers dropped proxies notice", func(t *testing.T) {
		_, errOut := captureUI(t)
		prev := &config.Config{
			Mode:    config.ModeProxy,
			Proxies: []string{"8080=127.0.0.1:3000"},
		}
		if !confirmDataNodeSwitch(prev, true) {
			t.Fatal("confirmDataNodeSwitch returned false with --yes")
		}
		if got := errOut.String(); got != "" {
			t.Errorf("confirmDataNodeSwitch with --yes printed early notice:\n%s", got)
		}
		sayDroppedProxies(prev, true)
		if got := errOut.String(); !strings.Contains(got, "1 proxied service(s)") || !strings.Contains(got, "dropped") {
			t.Errorf("expected dropped-proxies notice from sayDroppedProxies, got:\n%s", got)
		}
	})

	t.Run("dropped proxies notice suppressed when validation fails after confirm", func(t *testing.T) {
		d := pathstest.Root(t)
		asRoot(t, true)
		was := atTerminal
		atTerminal = func() bool { return false }
		t.Cleanup(func() { atTerminal = was })

		if err := config.Save(d, &config.Config{
			Mode:    config.ModeProxy,
			Taints:  []string{"edge"},
			Proxies: []string{"8080=127.0.0.1:3000"},
		}); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := capture(t, "datanode", "--yes", "--peers", "not-a-peer")
		if code == ExitOK {
			t.Fatalf("datanode --yes --peers not-a-peer exited 0, want error")
		}
		if strings.Contains(errOut, "dropped") {
			t.Errorf("dropped-proxies notice was printed before choosePeers/Validate succeeded:\n%s", errOut)
		}
	})

	t.Run("invalid peers refused before confirmDataNodeSwitch", func(t *testing.T) {
		for _, mode := range []config.Mode{config.ModeTUN, config.ModeProxy} {
			t.Run(string(mode), func(t *testing.T) {
				d := pathstest.Root(t)
				asRoot(t, true)
				was := atTerminal
				atTerminal = func() bool { return false }
				t.Cleanup(func() { atTerminal = was })

				prev := &config.Config{Mode: mode, Taints: []string{"edge"}}
				if mode == config.ModeProxy {
					prev.Proxies = []string{"8080=127.0.0.1:3000"}
				}
				if err := config.Save(d, prev); err != nil {
					t.Fatal(err)
				}

				_, errOut, code := capture(t, "datanode", "--peers", "not-a-peer")
				if code != ExitError {
					t.Fatalf("datanode --peers not-a-peer on %s exited %d, want %d:\n%s", mode, code, ExitError, errOut)
				}
				if strings.Contains(errOut, "Pass --yes to confirm") || strings.Contains(errOut, "switching") {
					t.Errorf("confirmDataNodeSwitch ran before validating --peers:\n%s", errOut)
				}
			})
		}
	})

	t.Run("mismatched taint against bound subnet refused before confirm and notices", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "without yes", args: []string{"datanode", "--taint", "team-b"}},
			{name: "with yes and s3", args: []string{"datanode", "--yes", "--taint", "team-b", "--s3-listen", "127.0.0.1:9000"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d := pathstest.Root(t)
				asRoot(t, true)
				was := atTerminal
				atTerminal = func() bool { return false }
				t.Cleanup(func() { atTerminal = was })

				orig := &config.Config{
					Mode:    config.ModeProxy,
					Taints:  []string{"team-a"},
					Subnets: []string{"10.0.0.0/24@team-a"},
					Proxies: []string{"8080=127.0.0.1:3000"},
				}
				if err := config.Save(d, orig); err != nil {
					t.Fatal(err)
				}

				_, errOut, code := capture(t, tc.args...)
				if code == ExitOK {
					t.Fatalf("%v exited 0, want failure", tc.args)
				}
				if !strings.Contains(errOut, "team-a") {
					t.Errorf("%v stderr = %q, want mention of bound taint team-a", tc.args, errOut)
				}
				for _, forbid := range []string{"Pass --yes", "dropped", "note: --s3-listen"} {
					if strings.Contains(errOut, forbid) {
						t.Errorf("%v stderr unexpectedly contained %q:\n%s", tc.args, forbid, errOut)
					}
				}

				after, err := config.Load(d)
				if err != nil {
					t.Fatalf("config.Load: %v", err)
				}
				if after.Mode != config.ModeProxy || len(after.Proxies) != 1 || len(after.Taints) != 1 || after.Taints[0] != "team-a" {
					t.Errorf("saved config mutated on refusal: %+v", after)
				}
			})
		}
	})
}

func TestRunDataNode(t *testing.T) {
	t.Run("tun and no-tun contradict", func(t *testing.T) {
		pathstest.Root(t)
		asRoot(t, true)
		_, errOut, code := capture(t, "datanode", "--tun", "--no-tun")
		if code == ExitOK || !strings.Contains(errOut, "--tun and --no-tun contradict") {
			t.Errorf("datanode --tun --no-tun exited %d:\n%s", code, errOut)
		}
	})

	t.Run("ipv4 and no-ipv4 contradict", func(t *testing.T) {
		pathstest.Root(t)
		asRoot(t, true)
		_, errOut, code := capture(t, "datanode", "--ipv4", "10.128.0.7/24", "--no-ipv4")
		if code == ExitOK || !strings.Contains(errOut, "--ipv4 and --no-ipv4 contradict") {
			t.Errorf("datanode --ipv4 --no-ipv4 exited %d:\n%s", code, errOut)
		}
	})

	t.Run("ipv4 saved, preserved without prompt, cleared with no-ipv4, allowed with dormant gateway", func(t *testing.T) {
		d := pathstest.Root(t)
		asRoot(t, true)
		was := atTerminal
		atTerminal = func() bool { return false }
		t.Cleanup(func() { atTerminal = was })

		// Dormant gateway from an earlier up --gateway.
		if err := config.Save(d, &config.Config{
			Mode:      config.ModeTUN,
			Taints:    []string{"edge"},
			Gateway:   true,
			ServeExit: true,
		}); err != nil {
			t.Fatal(err)
		}

		// Set --ipv4 on switch to datanode.
		capture(t, "datanode", "--yes", "--ipv4", "10.128.0.7/24", "--s3-listen", "overlay:9000")
		cfg, err := config.Load(d)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if cfg.OverlayIPv4() != "10.128.0.7/24" {
			t.Fatalf("after --ipv4: IPv4 = %q, want 10.128.0.7/24", cfg.OverlayIPv4())
		}

		// Re-run without --ipv4 preserves it without prompting.
		capture(t, "datanode", "--yes", "--data-zone", "z2")
		cfg, err = config.Load(d)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if cfg.OverlayIPv4() != "10.128.0.7/24" {
			t.Fatalf("after re-run without --ipv4: IPv4 = %q, want preserved 10.128.0.7/24", cfg.OverlayIPv4())
		}

		// --no-ipv4 clears it to empty string (explicitly declined).
		capture(t, "datanode", "--yes", "--no-ipv4")
		cfg, err = config.Load(d)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if cfg.IPv4 == nil || *cfg.IPv4 != "" {
			t.Fatalf("after --no-ipv4: IPv4 = %v, want pointer to \"\"", cfg.IPv4)
		}
	})

	t.Run("ephemeral gating", func(t *testing.T) {
		pathstest.Root(t)
		asRoot(t, false)

		_, errOut, code := capture(t, "datanode", "--ephemeral", "--tun")
		if code != ExitDenied || !strings.Contains(errOut, "bringing up a network interface") {
			t.Errorf("unprivileged datanode --ephemeral --tun exited %d, want %d:\n%s", code, ExitDenied, errOut)
		}

		_, errOut, code = capture(t, "datanode", "--ephemeral", "--data-dir", t.TempDir())
		if code == ExitOK || !strings.Contains(errOut, "--ephemeral") {
			t.Errorf("datanode --ephemeral --data-dir exited %d:\n%s", code, errOut)
		}

		// On Windows, run.root requires Administrator for every ephemeral run before
		// checkEphemeral is reached (see internal/cli/ephemeral_test.go).
		asRoot(t, runtime.GOOS == "windows")
		_, errOut, code = capture(t, "datanode", "--ephemeral", "--fallback-domain", "example.com")
		if code == ExitOK || !strings.Contains(errOut, "--no-fallback-domain") {
			t.Errorf("datanode --ephemeral --fallback-domain exited %d:\n%s", code, errOut)
		}
	})

	t.Run("ModeTUN switch refused without yes and succeeds with yes", func(t *testing.T) {
		d := pathstest.Root(t)
		asRoot(t, true)
		was := atTerminal
		atTerminal = func() bool { return false }
		t.Cleanup(func() { atTerminal = was })

		if err := config.Save(d, &config.Config{
			Mode:    config.ModeTUN,
			Taints:  []string{"edge"},
			Subnets: []string{"10.10.0.0/24"},
		}); err != nil {
			t.Fatal(err)
		}

		_, errOut, code := capture(t, "datanode")
		if code != ExitUsage || !strings.Contains(errOut, "Pass --yes to confirm") {
			t.Fatalf("datanode from ModeTUN without --yes exited %d, want %d:\n%s", code, ExitUsage, errOut)
		}

		// Stand-in boot service fails install after conflux.json is saved.
		capture(t, "datanode", "--yes", "--data-zone", "z1")
		cfg, err := config.Load(d)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if cfg.Mode != config.ModeDataNode || !cfg.DataEnabled() || cfg.Data.Zone != "z1" {
			t.Errorf("unexpected config after ModeTUN -> ModeDataNode: %+v (data=%+v)", cfg, cfg.Data)
		}
		if len(cfg.Subnets) != 1 || cfg.Subnets[0] != "10.10.0.0/24" {
			t.Errorf("expected subnets kept unused across switch, got %v", cfg.Subnets)
		}
	})

	t.Run("ModeProxy switch drops proxies and notifies under yes", func(t *testing.T) {
		d := pathstest.Root(t)
		asRoot(t, true)
		was := atTerminal
		atTerminal = func() bool { return false }
		t.Cleanup(func() { atTerminal = was })

		if err := config.Save(d, &config.Config{
			Mode:    config.ModeProxy,
			Taints:  []string{"edge"},
			Proxies: []string{"8080=127.0.0.1:3000"},
		}); err != nil {
			t.Fatal(err)
		}

		_, errOut, _ := capture(t, "datanode", "--yes")
		if !strings.Contains(errOut, "1 proxied service(s)") || !strings.Contains(errOut, "dropped") {
			t.Errorf("expected dropped-proxies notice on stderr, got:\n%s", errOut)
		}

		cfg, err := config.Load(d)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if cfg.Mode != config.ModeDataNode || !cfg.DataEnabled() || len(cfg.Proxies) != 0 {
			t.Errorf("unexpected config after ModeProxy -> ModeDataNode: %+v (data=%+v)", cfg, cfg.Data)
		}
	})

	t.Run("custom data-dir inside root refused", func(t *testing.T) {
		d := pathstest.Root(t)
		asRoot(t, true)
		was := atTerminal
		atTerminal = func() bool { return false }
		t.Cleanup(func() { atTerminal = was })

		inside := filepath.Join(d.Root, "custom")
		if err := os.MkdirAll(inside, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "into-root")
		if err := os.Symlink(inside, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		for name, dir := range map[string]string{
			"nested":  inside,
			"root":    d.Root,
			"managed": d.DataDir(),
			"symlink": link,
		} {
			t.Run(name, func(t *testing.T) {
				_, errOut, code := capture(t, "datanode", "--yes", "--data-dir", dir)
				if code == ExitOK {
					t.Fatalf("datanode --data-dir %q exited 0, want refusal", dir)
				}
				if !strings.Contains(errOut, "must be outside") || !strings.Contains(errOut, d.Root) {
					t.Errorf("datanode --data-dir %q stderr = %q, want 'must be outside %s'", dir, errOut, d.Root)
				}
				if _, err := os.Stat(d.ConfigFile()); !os.IsNotExist(err) {
					t.Errorf("conflux.json was written on refused --data-dir %q (stat err=%v)", dir, err)
				}
			})
		}
	})
}
