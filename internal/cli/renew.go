package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
)

// runRenew fetches a fresh credential now and installs it on the running anchor and observer.
//
// Renewal is otherwise automatic in two places -- once on every start, and on a
// timer at two thirds of the credential's life -- and neither is reachable by hand.
// That is fine until it is not: a machine whose renewals have been failing shows
// "renewal: failing since ..." in conflux status and offers nothing to do about it
// but restart the service, which costs every session the anchor is holding for a
// swap that needs none of them. This is that swap, on demand.
//
// It does not enrol. A machine with no manifest has nothing to renew, and inventing
// an identity for it here would silently replace the one a reboot expects.
func runRenew(ctx context.Context, args []string) int {
	fs := verbFlags("renew", "conflux renew — install a fresh credential on the running anchor and observer\n\n"+
		"  conflux renew\n\n"+
		"Renewal is automatic: once at every start, and again on a timer at two thirds\n"+
		"of the credential's life. This forces one now, which is what a machine whose\n"+
		"renewals have been failing needs. The observer runs under the same credential,\n"+
		"so a machine that only observes is renewed as one running an anchor is.\n\n"+
		"The swap is hot. The identity does not change and no session is dropped, so\n"+
		"this is not a restart and does not need to be treated as one.\n\n")

	// anchorctl has a renew of its own, and it is the one that takes -cred: it
	// installs a credential the caller already holds. conflux's fetches one first,
	// which is the whole difference and the reason it takes no arguments. Resolve
	// by shape, the way proxy does, rather than shadowing anchorctl's outright.
	if hint := anchorctlFlag(fs, args); hint != "" {
		ui.Errf("%q is anchorctl's renew, not conflux's.\n\n"+
			"  conflux renew fetches a fresh credential from the enrolment API and installs it:\n\n"+
			"    conflux renew\n\n"+
			"  To install a credential you already hold, that is anchorctl's, one word away:\n\n"+
			"    conflux anchorctl renew %s", hint, strings.Join(args, " "))

		return ExitUsage
	}

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	if err := needsRoot("renewing this machine's credential", "renew", args); err != nil {
		return fail(err)
	}

	// An ephemeral run renews itself, in memory, and nothing outside it holds its credential
	// to renew it with.
	if e, live := liveEphemeral(); live && !config.HasManifest(paths.Default()) {
		ui.Errf("the anchor running is ephemeral, from %s, and renews itself in memory: nothing\n"+
			"  outside it holds its credential, so there is nothing here to renew", e.Root)

		return ExitUnavailable
	}

	return renewNow(ctx, paths.Default())
}

// renewNow is the body, split out so the test can drive it against a temporary root
// without going through privcheck.
func renewNow(ctx context.Context, d paths.Dirs) int {
	cfg, err := config.Load(d)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			ui.Errf("this machine has never been configured, so there is no credential to renew.\n\n" + configureHint)

			return ExitUnavailable
		}

		return fail(err)
	}

	if !config.HasManifest(d) {
		return neverEnrolled()
	}

	// The app's to renew, whatever is running: nothing conflux does here would renew it.
	if cfg.AppRenewed() {
		ui.Errf("%v", daemon.ErrRenewedByApp)

		return ExitUnavailable
	}

	// Renewal is a hot swap into a running anchor or observer -- observing alone runs under
	// the credential as an anchor does -- so "nothing is running" is the likely failure and
	// deserves conflux's own answer rather than a dial error.
	if _, err := os.Stat(d.Socket()); errors.Is(err, fs.ErrNotExist) {
		ui.Errf("nothing is running here, and a credential is installed into a running anchor or observer.\n\n"+
			"  conflux start     start from the configuration this machine already has\n\n"+
			"  The next start renews on its own, so a machine that is meant to be down needs\n"+
			"  nothing done here.\n\n"+
			"  (the control socket would be %s)", d.Socket())

		return ExitUnavailable
	}

	ctl, err := runCtl(d)
	if err != nil {
		return fail(err)
	}

	if ctl.Token == "" {
		return fail(fmt.Errorf("could not read %s, which anchorctl authenticates with", d.TokenFile()))
	}

	// For the line it prints, and to say plainly what RenewNow would refuse: it reads the
	// state again, under the lock.
	before, err := config.LoadState(d)
	if err != nil {
		return fail(err)
	}

	// A renewal names the anchor, and an anchor that has never started has reported no name.
	if before.AnchorID == "" {
		return neverEnrolled()
	}

	// Unavailable rather than an error, like a machine that never enrolled: nothing went
	// wrong, there is just nothing here this verb can do.
	if err := daemon.RenewNow(ctx, d, ctl, reporter{}); errors.Is(err, enrol.ErrDoesNotRenew) || errors.Is(err, daemon.ErrRenewedByApp) {
		ui.Errf("%v", err)

		return ExitUnavailable
	} else if err != nil {
		return fail(err)
	}

	if !before.NotAfter.IsZero() {
		ui.Field("was", fmt.Sprintf("valid until %s (%s)",
			before.NotAfter.Format(time.RFC3339), ui.Until(before.NotAfter)))
	}

	return ExitOK
}

// neverEnrolled is renew's answer for a machine with nothing to renew: unavailable, like
// one that was never configured, since nothing went wrong.
func neverEnrolled() int {
	ui.Errf("there is nothing to renew yet: a renewal names the anchor, and none has started here.\n\n" +
		"  conflux start     start from the configuration this machine already has")

	return ExitUnavailable
}

// anchorctlFlag reports the first flag that must belong to anchorctl's version of a
// shadowed verb rather than conflux's, which takes none.
//
// Shared by renew and start, which resolve their collisions the same way and for the
// same reason: conflux's takes no arguments at all, so a flag is the signal, and a help
// flag (helpFlag) is the one that means the caller wants conflux's own usage. fs is the
// verb's flag set, which defines no flag, so every other flag splitFlags reads, ahead of
// the "--" that ends the flags, is anchorctl's: what is no flag's spelling (flagName), and
// every word after "--", is the flag set's, an argument flagsAlone names or bad syntax.
func anchorctlFlag(fs *flag.FlagSet, args []string) string {
	if helpFirst(fs, args) {
		return ""
	}

	_, _, foreign := splitFlags(fs, args)
	name, _, _ := strings.Cut(foreign, "=")

	return name
}
