package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

func TestS3UsageAndRootGating(t *testing.T) {
	pathstest.Root(t)
	asRoot(t, false)

	for _, args := range [][]string{
		{"s3"},
		{"s3", "help"},
		{"s3", "-h"},
	} {
		out, errOut, code := capture(t, args...)
		wantCode := ExitUsage
		stream := errOut
		if len(args) > 1 {
			wantCode = ExitOK
			stream = out
		}
		if code != wantCode || !strings.Contains(stream, "export") || !strings.Contains(stream, "rotate") {
			t.Errorf("conflux %v exited %d (want %d)\nstdout:\n%s\nstderr:\n%s", args, code, wantCode, out, errOut)
		}
	}

	// Non-root on installed node must be refused with ExitDenied.
	outPath := filepath.Join(t.TempDir(), "s3.ini")
	if _, errOut, code := capture(t, "s3", "export", outPath); code != ExitDenied || !strings.Contains(errOut, "conflux s3 export") {
		t.Errorf("non-root s3 export exited %d, want %d:\n%s", code, ExitDenied, errOut)
	}
	if _, errOut, code := capture(t, "s3", "rotate"); code != ExitDenied || !strings.Contains(errOut, "conflux s3 rotate") {
		t.Errorf("non-root s3 rotate exited %d, want %d:\n%s", code, ExitDenied, errOut)
	}
}

func TestS3ExportWrites0600INIAndNeverLeaksSecret(t *testing.T) {
	d := pathstest.Root(t)
	asRoot(t, true)

	const secret = "export-secret-never-printed-12345"
	metaDir := filepath.Join(d.DataDir(), "meta")
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credsContent := "[default]\naws_access_key_id = VNEXPORT01\naws_secret_access_key = " + secret + "\nregion = veilnet\n"
	if err := os.WriteFile(filepath.Join(metaDir, "s3.creds"), []byte(credsContent), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := config.Save(d, &config.Config{
		Mode:   config.ModeDataNode,
		Taints: []string{"t"},
		Data:   &config.DataNode{Enabled: true, S3Listen: "127.0.0.1:9000", S3Region: "veilnet"},
	}); err != nil {
		t.Fatal(err)
	}

	// Use a safe non-/tmp path on Linux for non-ephemeral service tests.
	outDir := t.TempDir()
	if runtime.GOOS == "linux" {
		// On Linux, pathstest.Root lives under /tmp so PrivateTmp=yes triggers first.
		_, errOut, code := capture(t, "s3", "export", filepath.Join(d.Root, "s3.ini"))
		if code == ExitOK || !strings.Contains(errOut, "PrivateTmp") {
			t.Errorf("export under /tmp (inside root) exited %d:\n%s", code, errOut)
		}

		// /tmp must be rejected on non-ephemeral service runs on Linux.
		_, errOut, code = capture(t, "s3", "export", filepath.Join(outDir, "s3.ini"))
		if code == ExitOK || !strings.Contains(errOut, "PrivateTmp") {
			t.Errorf("export under /tmp exited %d:\n%s", code, errOut)
		}
		return
	}

	outFile := filepath.Join(outDir, "s3.ini")
	out, errOut, code := capture(t, "s3", "export", "--out", outFile)
	if code != ExitOK {
		t.Fatalf("s3 export exited %d:\n%s", code, errOut)
	}
	if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
		t.Errorf("s3 export leaked secret to stdout/stderr:\nstdout=%s\nstderr=%s", out, errOut)
	}
	if !strings.Contains(out, "VNEXPORT01") {
		t.Errorf("s3 export missing access key id:\n%s", out)
	}

	fi, err := os.Stat(outFile)
	if err != nil {
		t.Fatalf("stat %s: %v", outFile, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("exported mode = %o, want 0600", fi.Mode().Perm())
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	ak, sk, reg, err := config.ParseS3CredentialsINI(raw)
	if err != nil || ak != "VNEXPORT01" || sk != secret || reg != "veilnet" {
		t.Errorf("exported INI invalid: ak=%q reg=%q err=%v", ak, reg, err)
	}
}

func TestS3RotateValidatesOutBeforeRPCAndClearsStaticKeys(t *testing.T) {
	d := pathstest.Root(t)
	asRoot(t, true)

	if err := config.Save(d, &config.Config{
		Mode:   config.ModeDataNode,
		Taints: []string{"t"},
		Data: &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3Region:          "veilnet",
			S3AccessKeyID:     "VNSTATIC01",
			S3SecretAccessKey: "static-secret-must-be-cleared",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Invalid --out (relative path or inside root) must fail BEFORE attempting any RPC/socket check
	// and report --out (not data.s3CredentialsFile).
	_, errOut, code := capture(t, "s3", "rotate", "--out", "relative.ini")
	if code == ExitOK || !strings.Contains(errOut, "--out") || strings.Contains(errOut, "data.s3CredentialsFile") || !strings.Contains(errOut, "absolute") {
		t.Errorf("s3 rotate relative --out exited %d (want --out absolute error):\n%s", code, errOut)
	}

	_, errOut, code = capture(t, "s3", "rotate", "--out", filepath.Join(d.Root, "s3.ini"))
	wantInside := "must be outside"
	if runtime.GOOS == "linux" {
		wantInside = "PrivateTmp"
	}
	if code == ExitOK || !strings.Contains(errOut, wantInside) || !strings.Contains(errOut, "--out") || strings.Contains(errOut, "data.s3CredentialsFile") {
		t.Errorf("s3 rotate inside-root --out exited %d (want --out and %q):\n%s", code, wantInside, errOut)
	}

	// Non-existent parent directory must fail before RPC.
	missingParent := filepath.Join(t.TempDir(), "does-not-exist", "s3.ini")
	if runtime.GOOS != "linux" {
		_, errOut, code = capture(t, "s3", "rotate", "--out", missingParent)
		if code == ExitOK || !strings.Contains(errOut, "does not exist") {
			t.Errorf("s3 rotate missing parent exited %d:\n%s", code, errOut)
		}
	}

	// Without a running daemon socket, rotate returns ExitUnavailable.
	_, errOut, code = capture(t, "s3", "rotate")
	if code != ExitUnavailable || !strings.Contains(errOut, "nothing is running") {
		t.Errorf("s3 rotate without daemon exited %d, want %d:\n%s", code, ExitUnavailable, errOut)
	}
}

func TestS3ExportReadsMetaCredsAndWritesINIHelper(t *testing.T) {
	d := pathstest.Root(t)
	out, errOut := captureUI(t)

	const secret = "helper-export-secret-123456"
	metaDir := filepath.Join(d.DataDir(), "meta")
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(metaDir, "s3.creds"),
		[]byte("[default]\naws_access_key_id = VNHELP01\naws_secret_access_key = "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Mode: config.ModeDataNode,
		Data: &config.DataNode{
			Enabled:  true,
			S3Listen: "overlay:9000",
			S3Region: "eu-west-1",
		},
	}

	outFile := filepath.Join(t.TempDir(), "exported.ini")
	code := exportS3To(d, cfg, outFile, filepath.Dir(outFile), filepath.Base(outFile), true, nil)
	if code != ExitOK {
		t.Fatalf("exportS3To exited %d:\n%s", code, errOut.String())
	}
	if strings.Contains(out.String(), secret) || strings.Contains(errOut.String(), secret) {
		t.Fatalf("exportS3To leaked secret:\nstdout=%s\nstderr=%s", out.String(), errOut.String())
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	ak, sk, reg, err := config.ParseS3CredentialsINI(raw)
	if err != nil || ak != "VNHELP01" || sk != secret || reg != "eu-west-1" {
		t.Errorf("parsed exported INI = (%q, %q, %q, %v)", ak, sk, reg, err)
	}

	// Refuse mismatched static keys when live status reports a different access key ID.
	cfgStatic := &config.Config{
		Mode: config.ModeDataNode,
		Data: &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "VNSTATIC",
			S3SecretAccessKey: "static-secret-value-12345",
		},
	}
	out.Reset()
	errOut.Reset()
	// Verify clearStaticS3Keys removes both fields from conflux.json.
	if err := config.Save(d, cfgStatic); err != nil {
		t.Fatal(err)
	}
	_, cleared, warn := clearStaticS3Keys(d)
	if warn != "" || !cleared {
		t.Fatalf("clearStaticS3Keys = (%v, %q), want (true, \"\")", cleared, warn)
	}
	reloaded, err := config.Load(d)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Data.S3AccessKeyID != "" || reloaded.Data.S3SecretAccessKey != "" {
		t.Errorf("static S3 keys were not cleared: %+v", reloaded.Data)
	}
}

func TestS3OutEdgeCases(t *testing.T) {
	d := pathstest.Root(t)
	asRoot(t, true)

	if _, errOut, code := capture(t, "s3", "export", "   "); code != ExitUsage {
		t.Errorf("s3 export whitespace positional exited %d, want %d:\n%s", code, ExitUsage, errOut)
	}

	for _, bad := range []string{"", "   "} {
		if _, errOut, code := capture(t, "s3", "rotate", "--out", bad); code != ExitUsage {
			t.Errorf("s3 rotate --out %q exited %d, want %d:\n%s", bad, code, ExitUsage, errOut)
		}
	}

	existingDir := t.TempDir()
	if _, _, err := validateS3OutPath(d, true, existingDir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("validateS3OutPath(existing dir) = %v, want directory error", err)
	}
}

func TestS3ExportLiveAndPrecedence(t *testing.T) {
	d := pathstest.Root(t)
	const (
		fileSecret   = "file-secret-value-111111"
		staticSecret = "static-secret-value-222222"
	)

	writeCreds := func(dir, ak, sk string) {
		t.Helper()
		metaDir := filepath.Join(dir, "meta")
		if err := os.MkdirAll(metaDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(metaDir, "s3.creds"),
			[]byte("[default]\naws_access_key_id = "+ak+"\naws_secret_access_key = "+sk+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeCreds(d.RootDataDir(), "VNSAME01", fileSecret)

	// 1. Running DataNode with S3 disabled must refuse even when meta/s3.creds exists.
	out, errOut := captureUI(t)
	outFile := filepath.Join(t.TempDir(), "disabled.ini")
	liveDisabled := &anchorctl.DataStatus{Running: true, Dir: d.RootDataDir(), S3AccessKeyID: ""}
	if code := exportS3To(d, nil, outFile, filepath.Dir(outFile), filepath.Base(outFile), false, liveDisabled); code == ExitOK {
		t.Errorf("exportS3To with running S3-disabled DataNode succeeded:\nstdout=%s\nstderr=%s", out.String(), errOut.String())
	}

	// 2. Live static key with same access key ID but differing secret beats stale meta/s3.creds.
	out.Reset()
	errOut.Reset()
	cfgStatic := &config.Config{
		Mode: config.ModeDataNode,
		Data: &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "VNSAME01",
			S3SecretAccessKey: staticSecret,
		},
	}
	liveSameAK := &anchorctl.DataStatus{Running: true, Dir: d.RootDataDir(), S3AccessKeyID: "VNSAME01", S3Listen: "127.0.0.1:9000"}
	precFile := filepath.Join(t.TempDir(), "prec.ini")
	if code := exportS3To(d, cfgStatic, precFile, filepath.Dir(precFile), filepath.Base(precFile), false, liveSameAK); code != ExitOK {
		t.Fatalf("exportS3To(live static precedence) exited %d:\n%s", code, errOut.String())
	}
	raw, err := os.ReadFile(precFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, sk, _, err := config.ParseS3CredentialsINI(raw); err != nil || sk != staticSecret {
		t.Errorf("live static precedence exported secret = %q (err %v), want static secret", sk, err)
	}

	// 3. Stopped node with same access key ID but differing static secret must refuse.
	out.Reset()
	errOut.Reset()
	stoppedFile := filepath.Join(t.TempDir(), "stopped.ini")
	if code := exportS3To(d, cfgStatic, stoppedFile, filepath.Dir(stoppedFile), filepath.Base(stoppedFile), false, nil); code == ExitOK {
		t.Errorf("exportS3To(stopped differing static secret) succeeded, want refusal")
	}

	// 4. Ephemeral with Privilege{Account: false} and no live Dir reads d.DataDir() (not d.RootDataDir()).
	dEph := pathstest.Root(t)
	if err := os.WriteFile(dEph.PrivilegeFile(), []byte(`{"account":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	writeCreds(dEph.RootDataDir(), "VNWRONG1", "wrong-root-secret-333333")
	writeCreds(dEph.DataDir(), "VNEPH001", "eph-data-secret-444444")
	out.Reset()
	errOut.Reset()
	ephFile := filepath.Join(t.TempDir(), "eph.ini")
	if code := exportS3To(dEph, nil, ephFile, filepath.Dir(ephFile), filepath.Base(ephFile), true, nil); code != ExitOK {
		t.Fatalf("exportS3To(ephemeral) exited %d:\n%s", code, errOut.String())
	}
	raw, err = os.ReadFile(ephFile)
	if err != nil {
		t.Fatal(err)
	}
	if ak, _, _, err := config.ParseS3CredentialsINI(raw); err != nil || ak != "VNEPH001" {
		t.Errorf("ephemeral export read ak=%q (err %v), want VNEPH001 from d.DataDir()", ak, err)
	}
}
