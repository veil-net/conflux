package cli

import (
	"context"
	"errors"
	"io/fs"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/pair"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/privcheck"
	"github.com/veil-net/conflux/internal/qr"
	"github.com/veil-net/conflux/internal/ui"
)

// pairConfig and pairHeld are how pair reads configuration and the held credential:
// variables so tests run as root can exercise the permission-denied paths.
var (
	pairConfig = config.Load
	pairHeld   = heldCredential
)

type pairOpts struct {
	url   string
	raw   bool
	ascii bool
}

// runPair renders a pairing QR code (or raw URI) for a mobile device to join this
// machine's realm without exposing any secret material from the credential manifest.
func runPair(_ context.Context, args []string) int {
	fs := verbFlags("pair", "Usage: conflux pair [flags]\n\n"+
		"Display a QR code for a mobile device to pair with this machine's realm.\n"+
		"Alpha credentials direct the phone to enrol with the same taints;\n"+
		"guardian credentials direct the user to the guardian login.\n\n")

	var opts pairOpts
	fs.StringVar(&opts.url, "url", "", "guardian login URL override (required for fixed-term credentials; refused for alpha)")
	fs.BoolVar(&opts.raw, "raw", false, "print only the pairing URI")
	fs.BoolVar(&opts.ascii, "ascii", false, "render the QR code with plain ASCII instead of Unicode half-blocks")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if opts.raw && opts.ascii {
		ui.Errf("--raw and --ascii cannot be used together.\n")
		usageMistake(fs)

		return ExitUsage
	}

	if err := needsRoot("reading this machine's pairing details", "pair", args); err != nil {
		return fail(err)
	}

	return pairNow(paths.Default(), opts, args)
}

// pairNow is the body of conflux pair, split out so tests can run it against a
// temporary root without going through privcheck.
func pairNow(d paths.Dirs, opts pairOpts, args []string) int {
	cfg, err := pairConfig(d)
	if errors.Is(err, fs.ErrPermission) {
		return pairPermissionDenied(d.ConfigFile(), args)
	}
	if errors.Is(err, fs.ErrNotExist) {
		ui.Errf("this machine has never been configured, so there is no pairing information yet.\n\n" + configureHint)

		return ExitNoConfig
	}
	if err != nil {
		return fail(err)
	}

	held, err := pairHeld(d)
	if errors.Is(err, fs.ErrPermission) {
		return pairPermissionDenied(d.ManifestFile(), args)
	}
	if errors.Is(err, config.ErrEmptyManifest) {
		return notEnrolledForPairing()
	}
	if err != nil {
		return fail(err)
	}
	if held == nil {
		return notEnrolledForPairing()
	}

	res, err := pair.Build(cfg, held, pair.Options{URL: opts.url})
	if err != nil {
		ui.Errf("%v", err)

		if errors.Is(err, pair.ErrAlphaURLOverride) || errors.Is(err, pair.ErrInvalidURL) {
			return ExitUsage
		}

		// Permanent credential/config refusals (including ErrNoGuardianURL, untainted
		// alpha, taint mismatch, or unknown renewalAuth): nothing went unexpectedly wrong,
		// matching renew's ExitUnavailable convention.
		return ExitUnavailable
	}

	if opts.raw {
		ui.Println(res.URI)

		return ExitOK
	}

	code, err := qr.Encode(res.URI)
	if err != nil {
		rawArgs := []string{"pair"}
		if opts.url != "" {
			rawArgs = append(rawArgs, "--url", opts.url)
		}
		rawArgs = append(rawArgs, "--raw")
		ui.Errf("%v\n  use '%s' to print the URI without rendering a QR code", err, typed("conflux", rawArgs...))

		return ExitError
	}

	if opts.ascii {
		ui.Printf("%s\n", code.RenderASCII())
	} else {
		ui.Printf("%s\n", code.RenderHalfBlock())
	}

	switch res.Mode {
	case pair.ModeAlpha:
		ui.Field("realm", "alpha")
		ui.Field("api", res.API)
		ui.Field("taint", joinTaints(res.Taints))
		ui.Field("uri", res.URI)
	case pair.ModeGuardian:
		ui.Field("realm", "guardian")
		ui.Field("guardian", res.URL)
		ui.Field("uri", res.URI)
	}

	return ExitOK
}

func pairPermissionDenied(path string, args []string) int {
	ui.Errf("%s is not readable, and conflux pair reads it.\n  try:  %s",
		path, privcheck.Retry(typed("conflux", append([]string{"pair"}, args...)...)))

	return ExitDenied
}

func notEnrolledForPairing() int {
	ui.Errf("this machine has no enrolled credential yet, so there is no pairing information.\n\n" +
		"  conflux up        join and enrol this machine\n" +
		"  conflux enrol     install a pre-issued credential manifest")

	return ExitUnavailable
}
