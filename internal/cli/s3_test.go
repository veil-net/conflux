package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/paths/pathstest"
)

func setupLiveEphemeral(t *testing.T) paths.Dirs {
	t.Helper()

	pathstest.Root(t)
	eph := paths.Ephemeral()
	if err := eph.EnsureAll(); err != nil {
		t.Fatal(err)
	}

	unlock, ok, err := flock.TryAcquire(eph.ServeLockFile())
	if err != nil || !ok {
		t.Fatalf("acquire ephemeral lock: ok=%v err=%v", ok, err)
	}
	t.Cleanup(unlock)

	readyLine := fmt.Sprintf("2026-01-01T00:00:00Z ok %d\n", os.Getpid())
	if err := os.WriteFile(eph.ReadyFile(), []byte(readyLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(eph.TokenFile(), []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(ephemeralEnv, "1")

	return eph
}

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

	// On Linux service runs, /tmp (and paths inside root) must be rejected for PrivateTmp=yes.
	outDir := t.TempDir()
	if runtime.GOOS == "linux" {
		_, errOut, code := capture(t, "s3", "export", filepath.Join(d.Root, "s3.ini"))
		if code == ExitOK || !strings.Contains(errOut, "PrivateTmp") {
			t.Errorf("export under /tmp (inside root) exited %d:\n%s", code, errOut)
		}

		_, errOut, code = capture(t, "s3", "export", filepath.Join(outDir, "s3.ini"))
		if code == ExitOK || !strings.Contains(errOut, "PrivateTmp") {
			t.Errorf("export under /tmp exited %d:\n%s", code, errOut)
		}
	}

	// Run the full runS3Export happy path on all platforms (including Linux) via a live ephemeral root.
	eph := setupLiveEphemeral(t)
	asRoot(t, runtime.GOOS == "windows")
	ephMeta := filepath.Join(eph.DataDir(), "meta")
	if err := os.MkdirAll(ephMeta, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ephMeta, "s3.creds"), []byte(credsContent), 0o600); err != nil {
		t.Fatal(err)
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

func exportVia(t *testing.T, d paths.Dirs, cfg *config.Config, target string, ephemeral bool, live *anchorctl.DataStatus) int {
	t.Helper()

	r, err := os.OpenRoot(filepath.Dir(target))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()

	return exportS3To(d, cfg, target, r, filepath.Base(target), ephemeral, live)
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
	code := exportVia(t, d, cfg, outFile, true, nil)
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

	posFile := filepath.Join(t.TempDir(), "pos.ini")
	for _, emptyOut := range []string{"", "   "} {
		if _, errOut, code := capture(t, "s3", "export", "--out", emptyOut, posFile); code != ExitUsage || !strings.Contains(errOut, "--out") {
			t.Errorf("s3 export --out %q %s: code=%d stderr=%s", emptyOut, posFile, code, errOut)
		}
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

	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "outside.ini")
		if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(d.Root, "out-link")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
		if r, _, err := validateS3OutPath(d, true, link); err == nil || !strings.Contains(err.Error(), "must be outside") {
			if r != nil {
				_ = r.Close()
			}
			t.Errorf("validateS3OutPath(leaf symlink inside root) = %v, want error containing \"must be outside\"", err)
		}
	}
}

func TestS3RotateBackslashAndSymlinkSwap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX backslash-in-basename and parent symlink swap test")
	}

	eph := setupLiveEphemeral(t)
	asRoot(t, false)
	if err := os.MkdirAll(filepath.Dir(eph.Socket()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(eph.Socket(), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Backslash in basename must fail pre-RPC on Unix.
	called := false
	wasRotate := rotateS3Keys
	rotateS3Keys = func(context.Context, paths.Dirs) (anchorctl.RotatedS3Credentials, error) {
		called = true
		return anchorctl.RotatedS3Credentials{
			AccessKeyID:     "VNBSLASH",
			SecretAccessKey: "backslash-secret-123456",
			Region:          "veilnet",
		}, nil
	}
	t.Cleanup(func() { rotateS3Keys = wasRotate })

	backslashOut := filepath.Join(t.TempDir(), `a\b.ini`)
	_, errOut, code := capture(t, "s3", "rotate", "--out", backslashOut)
	if code == ExitOK || called || !strings.Contains(errOut, "invalid") {
		t.Errorf("s3 rotate backslash basename: code=%d called=%v\n%s", code, called, errOut)
	}

	// 2. Swapping the resolved parent directory to a symlink pointing elsewhere during RotateS3Keys
	// must still write into the originally pinned directory inode, never the swap target.
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	movedDir := filepath.Join(base, "real-moved")
	otherDir := filepath.Join(base, "other")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}

	called = false
	rotateS3Keys = func(context.Context, paths.Dirs) (anchorctl.RotatedS3Credentials, error) {
		called = true
		if err := os.Rename(realDir, movedDir); err != nil {
			return anchorctl.RotatedS3Credentials{}, err
		}
		if err := os.Symlink(otherDir, realDir); err != nil {
			return anchorctl.RotatedS3Credentials{}, err
		}
		return anchorctl.RotatedS3Credentials{
			AccessKeyID:     "VNSWAP01",
			SecretAccessKey: "swap-secret-value-123456",
			Region:          "veilnet",
		}, nil
	}

	swapOut := filepath.Join(realDir, "s3.ini")
	_, errOut, code = capture(t, "s3", "rotate", "--out", swapOut)
	if code != ExitOK || !called {
		t.Fatalf("s3 rotate symlink swap: code=%d called=%v\n%s", code, called, errOut)
	}
	if _, err := os.Stat(filepath.Join(movedDir, "s3.ini")); err != nil {
		t.Errorf("expected s3.ini in pinned realDir inode (moved to %s): %v", movedDir, err)
	}
	if _, err := os.Stat(filepath.Join(otherDir, "s3.ini")); err == nil {
		t.Errorf("s3.ini was written to swapped symlink target otherDir")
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
	if code := exportVia(t, d, nil, outFile, false, liveDisabled); code == ExitOK || !strings.Contains(errOut.String(), "S3 disabled") {
		t.Errorf("exportS3To with running S3-disabled DataNode: code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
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
	if code := exportVia(t, d, cfgStatic, precFile, false, liveSameAK); code != ExitOK {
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
	if code := exportVia(t, d, cfgStatic, stoppedFile, false, nil); code == ExitOK || !strings.Contains(errOut.String(), "disagrees with static S3 credentials") {
		t.Errorf("exportS3To(stopped differing static secret): code=%d stderr=%s", code, errOut.String())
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
	if code := exportVia(t, dEph, nil, ephFile, true, nil); code != ExitOK {
		t.Fatalf("exportS3To(ephemeral) exited %d:\n%s", code, errOut.String())
	}
	raw, err = os.ReadFile(ephFile)
	if err != nil {
		t.Fatal(err)
	}
	if ak, _, _, err := config.ParseS3CredentialsINI(raw); err != nil || ak != "VNEPH001" {
		t.Errorf("ephemeral export read ak=%q (err %v), want VNEPH001 from d.DataDir()", ak, err)
	}

	// 5. Live access key mismatch (matches neither meta/s3.creds nor static keys) must refuse.
	out.Reset()
	errOut.Reset()
	liveMismatch := &anchorctl.DataStatus{Running: true, Dir: d.RootDataDir(), S3AccessKeyID: "VNMISMATCH"}
	mismatchFile := filepath.Join(t.TempDir(), "mismatch.ini")
	if code := exportVia(t, d, cfgStatic, mismatchFile, false, liveMismatch); code == ExitOK || !strings.Contains(errOut.String(), "does not match") {
		t.Errorf("exportS3To(live mismatch): code=%d stderr=%s", code, errOut.String())
	}

	// 6. Live match via file, S3Endpoints, and S3Region override.
	out.Reset()
	errOut.Reset()
	liveFileEP := &anchorctl.DataStatus{
		Running:       true,
		Dir:           d.RootDataDir(),
		S3AccessKeyID: "VNSAME01",
		S3Region:      "ap-south-1",
		S3Endpoints:   []string{"http://[fd80::1]:9000", "http://10.128.0.7:9000"},
	}
	epFile := filepath.Join(t.TempDir(), "ep.ini")
	if code := exportVia(t, d, nil, epFile, false, liveFileEP); code != ExitOK {
		t.Fatalf("exportS3To(live file + endpoints) exited %d:\n%s", code, errOut.String())
	}
	raw, err = os.ReadFile(epFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "# endpoint_url = http://[fd80::1]:9000\n") ||
		!strings.Contains(string(raw), "# endpoint_url = http://10.128.0.7:9000\n") ||
		!strings.Contains(string(raw), "region = ap-south-1\n") {
		t.Errorf("live file+endpoints INI unexpected:\n%s", raw)
	}

	// 7. Live S3Listen fallback (non-overlay) when S3Endpoints is empty.
	out.Reset()
	errOut.Reset()
	liveListen := &anchorctl.DataStatus{
		Running:       true,
		Dir:           d.RootDataDir(),
		S3AccessKeyID: "VNSAME01",
		S3Listen:      "127.0.0.1:9001",
	}
	listenFile := filepath.Join(t.TempDir(), "listen.ini")
	if code := exportVia(t, d, nil, listenFile, false, liveListen); code != ExitOK {
		t.Fatalf("exportS3To(live listen fallback) exited %d:\n%s", code, errOut.String())
	}
	raw, err = os.ReadFile(listenFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "# endpoint_url = http://127.0.0.1:9001\n") {
		t.Errorf("live listen fallback missing endpoint comment:\n%s", raw)
	}

	// 8. Stopped node with differing static access key ID must refuse.
	out.Reset()
	errOut.Reset()
	cfgDiffAK := &config.Config{
		Mode: config.ModeDataNode,
		Data: &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "VNDIFF01",
			S3SecretAccessKey: staticSecret,
		},
	}
	diffAKFile := filepath.Join(t.TempDir(), "diffak.ini")
	if code := exportVia(t, d, cfgDiffAK, diffAKFile, false, nil); code == ExitOK || !strings.Contains(errOut.String(), "disagrees with static S3 credentials") {
		t.Errorf("exportS3To(stopped differing static access key): code=%d stderr=%s", code, errOut.String())
	}

	// 9. Symlink and hardlink meta/s3.creds must be refused through exportS3To.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "outside.creds")
		if err := os.WriteFile(outside, []byte("[default]\naws_access_key_id=VNSYM01\naws_secret_access_key="+staticSecret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for name, linkFn := range map[string]func(string) error{
			"symlink":  func(dst string) error { return os.Symlink(outside, dst) },
			"hardlink": func(dst string) error { return os.Link(outside, dst) },
		} {
			dLink := pathstest.Root(t)
			meta := filepath.Join(dLink.RootDataDir(), "meta")
			if err := os.MkdirAll(meta, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := linkFn(filepath.Join(meta, "s3.creds")); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			errOut.Reset()
			lf := filepath.Join(t.TempDir(), name+".ini")
			if code := exportVia(t, dLink, nil, lf, false, nil); code == ExitOK || !strings.Contains(errOut.String(), "reading ") {
				t.Errorf("exportS3To(%s meta/s3.creds): code=%d stderr=%s", name, code, errOut.String())
			}
		}
	}

	// 10. Live static key match must skip reading meta/s3.creds even when it is corrupt or a symlink.
	dSkip := pathstest.Root(t)
	skipMeta := filepath.Join(dSkip.RootDataDir(), "meta")
	if err := os.MkdirAll(skipMeta, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skipMeta, "s3.creds"), []byte("not-valid-ini{{{"), 0o600); err != nil {
		t.Fatal(err)
	}
	liveSkip := &anchorctl.DataStatus{Running: true, Dir: dSkip.RootDataDir(), S3AccessKeyID: "VNSAME01", S3Listen: "127.0.0.1:9000"}
	out.Reset()
	errOut.Reset()
	skipFile := filepath.Join(t.TempDir(), "skip-corrupt.ini")
	if code := exportVia(t, dSkip, cfgStatic, skipFile, false, liveSkip); code != ExitOK {
		t.Errorf("exportS3To(live static with corrupt meta/s3.creds): code=%d stderr=%s", code, errOut.String())
	}
	if runtime.GOOS != "windows" {
		_ = os.Remove(filepath.Join(skipMeta, "s3.creds"))
		if err := os.Symlink("/nonexistent/secret", filepath.Join(skipMeta, "s3.creds")); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		skipSymFile := filepath.Join(t.TempDir(), "skip-sym.ini")
		if code := exportVia(t, dSkip, cfgStatic, skipSymFile, false, liveSkip); code != ExitOK {
			t.Errorf("exportS3To(live static with symlinked meta/s3.creds): code=%d stderr=%s", code, errOut.String())
		}
	}
}

func TestIsStaleSocketErr(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"bare ErrNotExist", fs.ErrNotExist, false},
		{"anchorctl exec ENOENT", &anchorctl.Error{Args: []string{"data", "status"}, Err: &os.PathError{Op: "fork/exec", Path: "/missing/anchorctl", Err: fs.ErrNotExist}}, false},
		{"anchorctl Err with no stderr", &anchorctl.Error{Args: []string{"data", "status"}, Err: errors.New("connection refused")}, false},
		{"unix connection refused stderr", &anchorctl.Error{Args: []string{"data", "status"}, Stderr: "dial unix /run/conflux/anchor.sock: connect: connection refused"}, true},
		{"unix no such file stderr", &anchorctl.Error{Args: []string{"data", "status"}, Stderr: "dial unix /run/conflux/anchor.sock: connect: no such file or directory"}, true},
		{"windows actively refused stderr", &anchorctl.Error{Args: []string{"data", "status"}, Stderr: "No connection could be made because the target machine actively refused it."}, true},
		{"windows socket missing stderr", &anchorctl.Error{Args: []string{"data", "status"}, Stderr: `dial unix C:\ProgramData\.conflux\run\anchord\sock: connect: The system cannot find the file specified.`}, true},
		{"other stderr", &anchorctl.Error{Args: []string{"data", "status"}, Stderr: "permission denied"}, false},
	}
	for _, tc := range cases {
		if got := isStaleSocketErr(tc.err); got != tc.want {
			t.Errorf("%s: isStaleSocketErr(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestFailPostRotateWriteAndServiceFileDisplay(t *testing.T) {
	const specialOut = "/var/lib/my dir/s3's.ini"
	wantCmd := typed("conflux", "s3", "export", "--out", specialOut)
	wantEphPrefix := "CONFLUX_EPHEMERAL=1 "
	if runtime.GOOS == "windows" {
		wantEphPrefix = "$env:CONFLUX_EPHEMERAL='1'; "
	}
	wantEphCmd := wantEphPrefix + wantCmd

	// Ephemeral mode omits conflux.json static-keys clause and prefixes CONFLUX_EPHEMERAL=1.
	_, errOut := captureUI(t)
	if code := failPostRotateWrite("VNROT01", specialOut, true, false, errors.New("disk full")); code != ExitError {
		t.Fatalf("failPostRotateWrite(ephemeral) exited %d, want %d", code, ExitError)
	}
	got := errOut.String()
	if strings.Contains(got, "conflux.json") {
		t.Errorf("ephemeral failPostRotateWrite mentioned conflux.json:\n%s", got)
	}
	if !strings.Contains(got, "recover with: "+wantEphCmd) {
		t.Errorf("failPostRotateWrite(ephemeral) recovery command missing env prefix (want %q):\n%s", wantEphCmd, got)
	}

	// Non-ephemeral cleared vs unchanged wording, without ephemeral env prefix.
	errOut.Reset()
	failPostRotateWrite("VNROT02", specialOut, false, true, errors.New("boom"))
	if !strings.Contains(errOut.String(), "static keys in conflux.json were cleared") || !strings.Contains(errOut.String(), "recover with: "+wantCmd) || strings.Contains(errOut.String(), wantEphPrefix) {
		t.Errorf("failPostRotateWrite(cleared) unexpected:\n%s", errOut.String())
	}

	errOut.Reset()
	failPostRotateWrite("VNROT03", specialOut, false, false, errors.New("boom"))
	if !strings.Contains(errOut.String(), "static keys in conflux.json were left unchanged") || !strings.Contains(errOut.String(), "recover with: "+wantCmd) || strings.Contains(errOut.String(), wantEphPrefix) {
		t.Errorf("failPostRotateWrite(unchanged) unexpected:\n%s", errOut.String())
	}

	// Installed node displays "service file" when S3CredentialsFile differs from --out (or --out is omitted),
	// and suppresses it when --out equals S3CredentialsFile (tested on platforms allowing temp dir --out).
	d := pathstest.Root(t)
	asRoot(t, true)
	svcPath := filepath.Join(t.TempDir(), "svc-s3.ini")
	if err := config.Save(d, &config.Config{
		Mode:   config.ModeDataNode,
		Taints: []string{"t"},
		Data:   &config.DataNode{Enabled: true, S3Listen: "127.0.0.1:9000", S3CredentialsFile: svcPath},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(d.Socket()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.Socket(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.TokenFile(), []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wasRotate := rotateS3Keys
	rotateS3Keys = func(context.Context, paths.Dirs) (anchorctl.RotatedS3Credentials, error) {
		return anchorctl.RotatedS3Credentials{
			AccessKeyID:     "VNSVC01",
			SecretAccessKey: "svc-secret-never-shown-01",
			Region:          "veilnet",
		}, nil
	}
	t.Cleanup(func() { rotateS3Keys = wasRotate })

	stdout, stderr, code := capture(t, "s3", "rotate")
	if code != ExitOK {
		t.Fatalf("s3 rotate (service file display): code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "service file") || !strings.Contains(stdout, svcPath) {
		t.Errorf("s3 rotate missing service file field for %s:\n%s", svcPath, stdout)
	}

	if runtime.GOOS != "linux" {
		stdout, stderr, code = capture(t, "s3", "rotate", "--out", svcPath)
		if code != ExitOK {
			t.Fatalf("s3 rotate --out svcPath: code=%d stderr=%s", code, stderr)
		}
		if strings.Contains(stdout, "service file") {
			t.Errorf("s3 rotate should suppress duplicate service file when --out matches:\n%s", stdout)
		}
	}
}

func TestS3RotateSuccessAndReadOnlyAndAppInstalled(t *testing.T) {
	// clearStaticS3Keys must leave AppInstalled() configs untouched.
	dApp := pathstest.Root(t)
	if err := config.Save(dApp, &config.Config{
		Mode:        config.ModeDataNode,
		InstalledBy: config.InstalledByApp,
		Data: &config.DataNode{
			Enabled:           true,
			S3Listen:          "127.0.0.1:9000",
			S3AccessKeyID:     "VNAPP01",
			S3SecretAccessKey: "app-static-secret-123456",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, cleared, warn := clearStaticS3Keys(dApp); warn != "" || cleared {
		t.Fatalf("clearStaticS3Keys(AppInstalled) = (%v, %q), want (false, \"\")", cleared, warn)
	}
	reloadedApp, err := config.Load(dApp)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedApp.Data.S3AccessKeyID != "VNAPP01" || reloadedApp.Data.S3SecretAccessKey != "app-static-secret-123456" {
		t.Errorf("clearStaticS3Keys modified AppInstalled config: %+v", reloadedApp.Data)
	}

	// Read-only --out parent directory must fail BEFORE calling RotateS3Keys.
	eph := setupLiveEphemeral(t)
	asRoot(t, runtime.GOOS == "windows")
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roDir := filepath.Join(t.TempDir(), "ro")
		if err := os.MkdirAll(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

		called := false
		wasRotate := rotateS3Keys
		rotateS3Keys = func(context.Context, paths.Dirs) (anchorctl.RotatedS3Credentials, error) {
			called = true
			return anchorctl.RotatedS3Credentials{}, nil
		}
		t.Cleanup(func() { rotateS3Keys = wasRotate })

		if _, errOut, code := capture(t, "s3", "rotate", "--out", filepath.Join(roDir, "s3.ini")); code == ExitOK || called || !strings.Contains(errOut, "not writable") {
			t.Errorf("s3 rotate with read-only parent: code=%d called=%v\n%s", code, called, errOut)
		}
	}

	// Successful runS3Rotate writes 0600 INI, never leaks secret, and refuses existing directory before RPC.
	if err := os.MkdirAll(filepath.Dir(eph.Socket()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(eph.Socket(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	wasRotate := rotateS3Keys
	rotateS3Keys = func(context.Context, paths.Dirs) (anchorctl.RotatedS3Credentials, error) {
		called = true
		return anchorctl.RotatedS3Credentials{
			AccessKeyID:     "VNROT99",
			SecretAccessKey: "rotated-secret-never-shown-99",
			Region:          "veilnet",
			Endpoints:       []string{"http://127.0.0.1:9000"},
		}, nil
	}
	t.Cleanup(func() { rotateS3Keys = wasRotate })

	// Existing dir fails before RPC.
	if _, errOut, code := capture(t, "s3", "rotate", "--out", t.TempDir()); code == ExitOK || called || !strings.Contains(errOut, "directory") {
		t.Errorf("s3 rotate --out <dir>: code=%d called=%v\n%s", code, called, errOut)
	}

	rotFile := filepath.Join(t.TempDir(), "rotated.ini")
	out, errOut, code := capture(t, "s3", "rotate", "--out", rotFile)
	if code != ExitOK || !called {
		t.Fatalf("s3 rotate success: code=%d called=%v\n%s", code, called, errOut)
	}
	if strings.Contains(out, "rotated-secret-never-shown-99") || strings.Contains(errOut, "rotated-secret-never-shown-99") {
		t.Errorf("s3 rotate leaked secret:\nstdout=%s\nstderr=%s", out, errOut)
	}
	if !strings.Contains(out, "VNROT99") {
		t.Errorf("s3 rotate missing access key:\n%s", out)
	}
	fi, err := os.Stat(rotFile)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("rotated INI mode = %o, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(rotFile)
	if err != nil {
		t.Fatal(err)
	}
	if ak, sk, reg, err := config.ParseS3CredentialsINI(raw); err != nil || ak != "VNROT99" || sk != "rotated-secret-never-shown-99" || reg != "veilnet" {
		t.Errorf("rotated INI invalid: ak=%q reg=%q err=%v", ak, reg, err)
	}
}

func TestS3ExportTrailingFlags(t *testing.T) {
	pathstest.Root(t)
	asRoot(t, true)

	// Trailing -h after positional path prints usage on stdout and exits 0.
	out, errOut, code := capture(t, "s3", "export", "/var/lib/s3/creds.ini", "-h")
	if code != ExitOK || !strings.Contains(out, "Usage: conflux s3 export") {
		t.Errorf("s3 export FILE -h: code=%d stdout=%q stderr=%q, want ExitOK with usage on stdout", code, out, errOut)
	}

	// Trailing --out after positional path reports conflict ("not both").
	_, errOut, code = capture(t, "s3", "export", "/var/lib/s3/creds.ini", "--out", "/var/lib/s3/other.ini")
	if code != ExitUsage || !strings.Contains(errOut, "not both") {
		t.Errorf("s3 export FILE --out OTHER: code=%d stderr=%q, want ExitUsage containing \"not both\"", code, errOut)
	}

	// Trailing unknown flag reports unknown-flag error.
	_, errOut, code = capture(t, "s3", "export", "/var/lib/s3/creds.ini", "--bogus")
	if code != ExitUsage || !strings.Contains(errOut, "flag provided but not defined: -bogus") {
		t.Errorf("s3 export FILE --bogus: code=%d stderr=%q, want ExitUsage unknown flag error", code, errOut)
	}

	// -- stops flag parsing so -weird is treated as the positional path (failing path validation, not flag parsing).
	_, errOut, code = capture(t, "s3", "export", "--", "-weird")
	if code == ExitOK || strings.Contains(errOut, "flag provided but not defined") || !strings.Contains(errOut, "absolute") {
		t.Errorf("s3 export -- -weird: code=%d stderr=%q, want absolute-path error (not flag error)", code, errOut)
	}
}
