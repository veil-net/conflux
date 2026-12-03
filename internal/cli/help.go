package cli

import (
	"context"
	"os"
	"slices"
	"strings"

	"github.com/veil-net/conflux/internal/libexec"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
	"github.com/veil-net/conflux/internal/version"
)

const overview = `conflux — put this machine on a VeilNet overlay

  conflux up                          join, with a network interface
  conflux proxy 8080=127.0.0.1:3000   publish a service, without one
  conflux seed --port 4700            be a bootstrap entry and relay, serving nothing
  conflux up --uplink /dev/ttyUSB0    join over a cable, with no host network at all
  conflux observe                     inventory the cryptography of this host's traffic
  conflux reset                       remove it all, identity included; keep conflux

The first command enrols this machine, starts it, and registers a boot service, so a
reboot brings it back with nothing typed. The second does the same without asking
the kernel for anything, which is what to use where you cannot get CAP_NET_ADMIN.
The third does too, and serves nothing of this machine's: other machines bootstrap
from it, naming it in their --peers, and it relays for them as its credential says,
or, where that says nothing, unless it is behind a symmetric NAT. The fourth is any
of those over a link instead of the host's IP network: --uplink decides the medium,
and the command it is written on decides what this machine gets. The fifth joins
nothing: it records whether each flow the host's traffic carries has a post-quantum
key exchange, from every boot, and --observe on up, proxy or seed does the same
beside an anchor. The last leaves the machine as the install script left it.
`

const collisions = `Five of conflux's names are also anchorctl's, and each is resolved rather than guessed:

  conflux status              conflux's, plus anchorctl's beneath it
  conflux status -watch 5s    anchorctl's, because it was given arguments
  conflux proxy PORT=BACKEND  conflux's: start in userspace mode, serving this
  conflux anchorctl proxy -add PORT=BACKEND
                              anchorctl's: add one to an anchor already running
  conflux renew               conflux's: fetch a fresh credential and install it
  conflux anchorctl renew -cred FILE
                              anchorctl's: install a credential you already hold

  conflux start               conflux's: start from the saved configuration
  conflux anchorctl start -identity FILE ...
                              anchorctl's: build one from arguments
  conflux observe             conflux's: observe, with no anchor, from every boot
  conflux anchorctl observe   anchorctl's: report on, -start or -stop the observer running now

stop and restart are anchorctl's and conflux refuses to pass them through while it
owns the configuration; use down and start, or the escape hatch above.
`

// runHelp prints conflux's own usage and then anchorctl's, so one page covers both
// surfaces and nobody has to know which binary a command belongs to.
//
// `conflux help COMMAND` is that command's own usage instead, whichever side it is
// on. Two of conflux's have no usage of their own to print, and get the whole page:
// help itself, and status, whose -h is anchorctl's. So does a help flag, which names
// no command: it asks for help's own usage. A leading "--" names none either, and is
// passed over (afterDashes): `help --` is the whole page, and `help -- up` up's usage.
func runHelp(ctx context.Context, args []string) int {
	args = afterDashes(args)

	if len(args) > 0 && !helpFlag(args[0]) {
		v, ours := verbs()[args[0]]

		switch {
		case !ours:
			return passthrough(ctx, []string{args[0], "-h"})
		case args[0] != "help" && args[0] != "status":
			v.run(ctx, []string{"-h"})

			return ExitOK
		}
	}

	ui.Printf("%s\n", overview)
	ui.Println("Commands")

	all := verbs()

	names := make([]string, 0, len(all))
	for name, v := range all {
		if !v.hidden {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	for _, name := range names {
		ui.Printf("  %-10s %s\n", name, all[name].summary)
	}

	ui.Printf("\n%s", collisions)
	ui.Printf("\nAnything conflux does not recognise is passed to anchorctl unchanged:\n" +
		"peers, routes, events, metrics, send, inspect, keygen and the rest -- and the realm's\n" +
		"control over its members: block, unblock, blocks, taints, subnets and telemetry,\n" +
		"which act on another member and need a credential granting that power. An alpha\n" +
		"credential grants none; a guardian may.\n")

	printAnchorctlUsage(ctx)

	return ExitOK
}

// printAnchorctlUsage appends the embedded anchorctl's own help, under a rule. Best
// effort: a machine where no anchorctl can be run still gets conflux's half.
func printAnchorctlUsage(ctx context.Context) {
	bin, done, _, err := libexec.ForUsage(paths.Default())
	if err != nil {
		return
	}
	defer done()

	out, err := runQuiet(ctx, bin, os.Environ(), []string{"help"})
	if err != nil && out == "" {
		return
	}

	ui.Printf("\n%s\n\n%s\n", strings.Repeat("─", 72), strings.TrimSpace(out))
}

// devBuild starts the line `conflux version` gives a dev build, which `conflux update` reads off
// the installed conflux, to ask before it puts the release in its place.
const devBuild = "dev build:"

// runVersion reports conflux and the anchor pair it carries. The digests are here
// so a bug report names the exact binaries, and so a user can check what they got
// against a release note without running it.
func runVersion(_ context.Context, args []string) int {
	fs := verbFlags("version", "conflux version — conflux's version, and the anchor build it carries\n\n"+
		"  conflux version\n\n"+
		"Its version and commit, whether it runs in FIPS 140-3 mode and against which Go\n"+
		"Cryptographic Module, and the SHA-256 of both anchor binaries it carries: what a\n"+
		"bug report names.\n")

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	ui.Println(version.String())

	if version.Dev() {
		ui.Println(devBuild + " anchor's dev-latest, pinned to the dev tree")
	}

	ui.Println("fips140 " + version.FIPS())
	ui.Println(version.Anchor())

	return ExitOK
}
