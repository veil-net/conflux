package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/flock"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/privcheck"
	"github.com/veil-net/conflux/internal/ui"
)

const s3CredsMaxBytes = 64 << 10

var rotateS3Keys = func(ctx context.Context, d paths.Dirs) (anchorctl.RotatedS3Credentials, error) {
	ctl, err := runCtl(d)
	if err != nil {
		return anchorctl.RotatedS3Credentials{}, err
	}

	return ctl.RotateS3Keys(ctx)
}

func printS3Usage(w io.Writer) {
	_, _ = io.WriteString(w, "Usage: conflux s3 <command> [flags]\n\n"+
		"Export or rotate managed DataNode S3 gateway SigV4 credentials.\n\n"+
		"Commands:\n"+
		"  export   Write the active S3 credentials to a 0600 AWS INI file\n"+
		"  rotate   Rotate S3 credentials live without restarting the listener\n")
}

func runS3(ctx context.Context, args []string) int {
	if code, listed := commandList(args, printS3Usage); listed {
		return code
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "export":
		return runS3Export(ctx, rest)
	case "rotate":
		return runS3Rotate(ctx, rest)
	default:
		ui.Errf("unknown s3 command %q\n", sub)
		printS3Usage(usageOut(true))

		return ExitUsage
	}
}

func s3Target(sub string, args []string) (d paths.Dirs, ephemeral bool, code int) {
	d = activeDirs()
	ephemeral = d.Root == paths.EphemeralRoot()

	if !ephemeral {
		if err := needsRoot("managing S3 gateway credentials", "s3", append([]string{sub}, args...)); err != nil {
			return d, false, fail(err)
		}

		return d, false, ExitOK
	}

	if runtime.GOOS == "windows" {
		if err := needsRoot("managing ephemeral S3 gateway credentials", "s3", append([]string{sub}, args...)); err != nil {
			return d, true, fail(err)
		}
	}

	if !daemon.IsLiveReady(d) {
		return d, true, fail(errEphemeralStarting)
	}

	if _, err := readToken(d); errors.Is(err, fs.ErrPermission) {
		ui.Errf("%s is not readable.\n  try:  %s",
			d.TokenFile(), privcheck.Retry(typed("conflux", append([]string{"s3", sub}, args...)...)))

		return d, true, ExitDenied
	}

	return d, true, ExitOK
}

func validateS3OutPath(d paths.Dirs, ephemeral bool, out string) (outRoot *os.Root, base string, err error) {
	if err := config.ValidateS3CredentialsFilePath("--out", out); err != nil {
		return nil, "", err
	}

	base = filepath.Base(out)
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, '/') || strings.ContainsRune(base, '\\') {
		return nil, "", fmt.Errorf("--out %q has invalid file name %q", out, base)
	}

	checkContainment := func(p string) error {
		if ephemeral {
			return paths.CheckOutsideRootNamed(d.Root, p, "--out", "")
		}

		return config.CheckServiceS3CredentialsFile(d.Root, p, "--out")
	}

	if err := checkContainment(out); err != nil {
		return nil, "", err
	}

	parent := filepath.Dir(out)
	fiBefore, err := os.Stat(parent)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", fmt.Errorf("output parent directory %s does not exist", parent)
		}

		return nil, "", fmt.Errorf("cannot stat output parent directory %s: %w", parent, err)
	}

	if !fiBefore.IsDir() {
		return nil, "", fmt.Errorf("output parent %s is not a directory", parent)
	}

	evalParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, "", fmt.Errorf("cannot resolve output parent directory %s: %w", parent, err)
	}

	if err := paths.CheckOutsideRootNamed(d.Root, evalParent, "--out parent directory", ""); err != nil {
		return nil, "", err
	}

	if err := checkContainment(filepath.Join(evalParent, base)); err != nil {
		return nil, "", err
	}

	outRoot, err = os.OpenRoot(evalParent)
	if err != nil {
		return nil, "", fmt.Errorf("cannot open output parent directory %s: %w", evalParent, err)
	}

	rootFI, err := outRoot.Stat(".")
	if err != nil || !os.SameFile(fiBefore, rootFI) {
		_ = outRoot.Close()
		if err != nil {
			return nil, "", fmt.Errorf("cannot stat opened output parent directory %s: %w", evalParent, err)
		}

		return nil, "", fmt.Errorf("output parent directory %s changed during validation", parent)
	}

	if lfi, err := outRoot.Lstat(base); err == nil {
		if lfi.IsDir() {
			_ = outRoot.Close()
			return nil, "", fmt.Errorf("output path %s is a directory", out)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		_ = outRoot.Close()
		return nil, "", fmt.Errorf("cannot stat output path %s: %w", out, err)
	}

	return outRoot, base, nil
}

func runS3Export(ctx context.Context, args []string) int {
	fs := verbFlags("s3 export", "Usage: conflux s3 export [--out] FILE\n\n"+
		"Export the active DataNode S3 gateway SigV4 credentials to a 0600 AWS INI file.\n"+
		"The secret access key is never printed to stdout or stderr.\n\n")
	outFlag := fs.String("out", "", "absolute destination path for the 0600 AWS INI credentials file")

	flags, rest, _ := splitFlags(fs, args)
	if err := fs.Parse(flags); err != nil {
		return usageExit(err)
	}

	out := strings.TrimSpace(*outFlag)
	if typedFlags(fs)["out"] && out == "" {
		ui.Errf("conflux s3 export: --out requires a non-empty absolute path\n")
		usageMistake(fs)

		return ExitUsage
	}

	var pos string
	if len(rest) == 1 {
		pos = strings.TrimSpace(rest[0])
	}

	switch {
	case out != "" && len(rest) > 0:
		ui.Errf("conflux s3 export takes either --out FILE or a positional FILE, not both\n")
		usageMistake(fs)

		return ExitUsage
	case out == "" && len(rest) == 1 && pos != "":
		out = pos
	case out == "" && len(rest) == 1 && pos == "":
		ui.Errf("conflux s3 export requires a non-empty output file path\n")
		usageMistake(fs)

		return ExitUsage
	case out == "" && len(rest) == 0:
		ui.Errf("conflux s3 export requires an output file path\n")
		usageMistake(fs)

		return ExitUsage
	case len(rest) > 1:
		ui.Errf("conflux s3 export takes a single output file path, and got %d\n", len(rest))
		usageMistake(fs)

		return ExitUsage
	}

	d, ephemeral, code := s3Target("export", args)
	if code != ExitOK {
		return code
	}

	outRoot, base, err := validateS3OutPath(d, ephemeral, out)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = outRoot.Close() }()

	var cfg *config.Config
	if !ephemeral {
		loaded, err := config.Load(d)
		if err != nil {
			return fail(err)
		}

		cfg = loaded
	}

	var live *anchorctl.DataStatus
	if _, err := os.Stat(d.Socket()); err == nil {
		ctl, err := runCtl(d)
		if err != nil {
			return fail(err)
		}

		st, err := ctl.DataStatus(ctx)
		if err != nil {
			if ephemeral || !isStaleSocketErr(err) {
				return fail(err)
			}
		} else {
			live = &st
		}
	}

	return exportS3To(d, cfg, out, outRoot, base, ephemeral, live)
}

func isStaleSocketErr(err error) bool {
	var e *anchorctl.Error
	if !errors.As(err, &e) || e.Stderr == "" {
		return false
	}

	msg := strings.ToLower(e.Stderr)

	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "actively refused") ||
		strings.Contains(msg, "cannot find the file specified")
}

func exportS3To(d paths.Dirs, cfg *config.Config, out string, outRoot *os.Root, outBase string, ephemeral bool, live *anchorctl.DataStatus) int {
	if live != nil && live.Running && live.S3AccessKeyID == "" {
		return fail(errors.New("running DataNode has S3 disabled"))
	}

	var dataDir string
	switch {
	case live != nil && live.Running && live.Dir != "":
		dataDir = live.Dir
	case ephemeral:
		dataDir = d.DataDir()
	default:
		dataDir = daemon.ActiveDataDir(d, cfg)
	}

	if !ephemeral && cfg != nil && cfg.Data != nil && cfg.Data.Dir != "" && dataDir == cfg.Data.Dir {
		if err := paths.CheckOutsideRoot(d.Root, dataDir); err != nil {
			return fail(err)
		}
	}

	staticAK, staticSK := "", ""
	if cfg != nil && cfg.Data != nil {
		staticAK = cfg.Data.S3AccessKeyID
		staticSK = cfg.Data.S3SecretAccessKey
	}

	// Anchor serves static keys ahead of meta/s3.creds (s3/gateway.go:249-275), so when
	// the running listener reports the static access key ID, skip reading meta/s3.creds.
	liveStaticMatch := live != nil && live.Running && live.S3AccessKeyID != "" &&
		staticAK != "" && staticSK != "" && staticAK == live.S3AccessKeyID

	var (
		fileAK, fileSK, fileReg string
		haveFile                bool
	)

	if !liveStaticMatch {
		raw, err := config.ReadUntrustedIn(dataDir, filepath.Join("meta", "s3.creds"), s3CredsMaxBytes)
		if err == nil {
			ak, sk, reg, perr := config.ParseS3CredentialsINI(raw)
			if perr != nil {
				return fail(perr)
			}

			fileAK, fileSK, fileReg, haveFile = ak, sk, reg, true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fail(fmt.Errorf("reading %s: %w", filepath.Join(dataDir, "meta", "s3.creds"), err))
		}
	}

	var ak, sk, reg string

	switch {
	case live != nil && live.Running && live.S3AccessKeyID != "":
		switch {
		case liveStaticMatch:
			ak, sk = staticAK, staticSK
		case haveFile && fileAK == live.S3AccessKeyID:
			ak, sk, reg = fileAK, fileSK, fileReg
		default:
			return fail(fmt.Errorf("active S3 access key %s does not match persisted meta/s3.creds or static keys in conflux.json", live.S3AccessKeyID))
		}
	case haveFile:
		if staticAK != "" && (staticAK != fileAK || staticSK != fileSK) {
			return fail(errors.New("persisted meta/s3.creds disagrees with static S3 credentials in conflux.json; start the daemon or run 'conflux s3 rotate'"))
		}

		ak, sk, reg = fileAK, fileSK, fileReg
	case staticAK != "" && staticSK != "":
		ak, sk = staticAK, staticSK
	default:
		return fail(fmt.Errorf("no S3 credentials found in %s", filepath.Join(dataDir, "meta", "s3.creds")))
	}

	if live != nil && live.Running && live.S3Region != "" {
		reg = live.S3Region
	} else if reg == "" && cfg != nil && cfg.Data != nil && cfg.Data.S3Region != "" {
		reg = cfg.Data.S3Region
	}

	if reg == "" {
		reg = "veilnet"
	}

	var endpoints []string
	if live != nil && live.Running {
		endpoints = live.S3Endpoints
		if len(endpoints) == 0 && live.S3Listen != "" && !strings.HasPrefix(strings.ToLower(live.S3Listen), "overlay:") {
			endpoints = []string{"http://" + live.S3Listen}
		}
	}

	ini, err := config.FormatS3CredentialsINI(ak, sk, reg, endpoints...)
	if err != nil {
		return fail(err)
	}

	if err := config.WriteFileAtomicIn(outRoot, outBase, ini, 0o600); err != nil {
		return fail(err)
	}

	ui.Field("file", out)
	ui.Field("access key", ak)
	ui.Field("region", reg)
	for _, ep := range endpoints {
		ui.Field("s3 url", ep)
	}

	return ExitOK
}

func runS3Rotate(ctx context.Context, args []string) int {
	flags := verbFlags("s3 rotate", "Usage: conflux s3 rotate [--out FILE]\n\n"+
		"Rotate the running DataNode S3 gateway SigV4 credentials live without restarting.\n"+
		"The new secret access key is never printed to stdout or stderr.\n\n")
	outFlag := flags.String("out", "", "optional absolute path to write the rotated 0600 AWS INI credentials file")

	if exit, ok := flagsAlone(flags, args); !ok {
		return exit
	}

	out := strings.TrimSpace(*outFlag)
	if typedFlags(flags)["out"] && out == "" {
		ui.Errf("conflux s3 rotate: --out requires a non-empty absolute path\n")
		usageMistake(flags)

		return ExitUsage
	}

	d, ephemeral, code := s3Target("rotate", args)
	if code != ExitOK {
		return code
	}

	var (
		outRoot *os.Root
		outBase string
	)
	if out != "" {
		// Validate --out and probe parent writability BEFORE calling RotateS3Keys so a bad
		// or unwritable path never rotates live credentials without being able to save them.
		var err error
		outRoot, outBase, err = validateS3OutPath(d, ephemeral, out)
		if err != nil {
			return fail(err)
		}
		defer func() { _ = outRoot.Close() }()

		if err := config.ProbeWritableIn(outRoot); err != nil {
			return fail(fmt.Errorf("--out parent directory %s is not writable: %w", outRoot.Name(), err))
		}
	}

	if _, code := connectionDetails(d, append([]string{"s3", "rotate"}, args...)); code != ExitOK {
		return code
	}

	creds, err := rotateS3Keys(ctx, d)
	if err != nil {
		return fail(err)
	}

	region := creds.Region
	if region == "" {
		region = "veilnet"
	}

	var (
		serviceFile string
		cleared     bool
	)
	if !ephemeral {
		var warn string
		serviceFile, cleared, warn = clearStaticS3Keys(d)
		if warn != "" {
			ui.Errf("warning: %s", warn)
		} else if cleared {
			ui.Errf("note: cleared static s3AccessKeyId/s3SecretAccessKey in conflux.json so future restarts use the rotated credentials.")
		}
	}

	if out != "" {
		ini, err := config.FormatS3CredentialsINI(creds.AccessKeyID, creds.SecretAccessKey, region, creds.Endpoints...)
		if err != nil {
			return failPostRotateWrite(creds.AccessKeyID, out, ephemeral, cleared, err)
		}

		if err := config.WriteFileAtomicIn(outRoot, outBase, ini, 0o600); err != nil {
			return failPostRotateWrite(creds.AccessKeyID, out, ephemeral, cleared, err)
		}
	}

	ui.Field("access key", creds.AccessKeyID)
	ui.Field("region", region)
	for _, ep := range creds.Endpoints {
		ui.Field("s3 url", ep)
	}

	if out != "" {
		ui.Field("file", out)
	}

	if serviceFile != "" && serviceFile != out {
		ui.Field("service file", serviceFile)
	}

	return ExitOK
}

func failPostRotateWrite(accessKeyID, out string, ephemeral, cleared bool, err error) int {
	state := ""
	cmd := typed("conflux", "s3", "export", "--out", out)
	if ephemeral {
		prefix := "CONFLUX_EPHEMERAL=1 "
		if runtime.GOOS == "windows" {
			prefix = "$env:CONFLUX_EPHEMERAL='1'; "
		}
		cmd = prefix + cmd
	} else if cleared {
		state = " (static keys in conflux.json were cleared)"
	} else {
		state = " (static keys in conflux.json were left unchanged)"
	}

	ui.Errf("rotation succeeded for access key %s%s, but writing %s failed: %v\n"+
		"  recover with: %s\n", accessKeyID, state, out, err, cmd)

	return ExitError
}

// clearStaticS3Keys loads conflux.json once under the root lock, returns any configured
// service credentials file path, and removes any static S3AccessKeyID/S3SecretAccessKey so
// subsequent restarts load the persisted rotated credentials instead.
func clearStaticS3Keys(d paths.Dirs) (serviceFile string, cleared bool, warning string) {
	unlock, err := flock.Acquire(d.LockFile())
	if err != nil {
		return "", false, fmt.Sprintf("could not lock %s to clear static S3 keys: %v", d.ConfigFile(), err)
	}
	defer unlock()

	cfg, err := config.Load(d)
	if err != nil {
		return "", false, fmt.Sprintf("could not reload %s to clear static S3 keys: %v", d.ConfigFile(), err)
	}

	if cfg.Data != nil {
		serviceFile = cfg.Data.S3CredentialsFile
	}

	if cfg.AppInstalled() || cfg.Data == nil {
		return serviceFile, false, ""
	}

	if cfg.Data.S3AccessKeyID == "" && cfg.Data.S3SecretAccessKey == "" {
		return serviceFile, false, ""
	}

	cfg.Data.S3AccessKeyID = ""
	cfg.Data.S3SecretAccessKey = ""

	if err := config.Save(d, cfg); err != nil {
		return serviceFile, false, fmt.Sprintf("could not save %s after clearing static S3 keys: %v — remove s3AccessKeyId/s3SecretAccessKey manually before restarting", d.ConfigFile(), err)
	}

	return serviceFile, true, ""
}
