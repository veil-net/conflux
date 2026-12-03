package cli

import (
	"context"
	"flag"
	"slices"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
)

// runSeed runs an anchor that serves nothing of this machine's: no interface, proxy, subnet,
// exit or IPv4. What it is for is the realm -- a bootstrap entry other machines name in their
// --peers, and a relay -- so it takes the settings of the medium it runs on and nothing else,
// and needs a port that outlives a restart. anchorctl has no seed, so nothing collides.
func runSeed(ctx context.Context, args []string) int {
	fs := verbFlags("seed", "conflux seed — be a bootstrap entry and relay for the realm, serving nothing\n\n"+
		"  conflux seed --port PORT [--taint T] [--peers HOST:PORT | --no-peers]\n"+
		"               [--uplink DEV | --no-uplink] [--observe | --no-observe] [--export HOST:PORT]\n"+
		"               [--ephemeral [--manifest FILE|-]]\n\n"+
		"Runs an anchor in userspace that serves nothing of this machine's: no interface,\n"+
		"no proxied service, no subnet, no exit, no IPv4. Other machines bootstrap from it,\n"+
		"naming it in their --peers as ANCHORID@HOST:PORT, and it relays for them. It needs\n"+
		"no TUN device and no CAP_NET_ADMIN.\n\n"+
		"It needs a fixed --port, kept for every run after, since a port the kernel picks\n"+
		"moves at every restart. With --uplink it rides a link instead, which binds none.\n\n"+
		"What conflux up and conflux proxy were given -- an IPv4, subnets, exits -- is kept\n"+
		"for the next of them, and not served here. Proxied services are dropped, as they\n"+
		"are by conflux up.\n\n"+
		"With --observe the daemon observes beside the anchor: an inventory of the\n"+
		"cryptography of this host's traffic, which conflux observe -h describes.\n\n"+
		"With --ephemeral nothing is kept: it runs in the foreground from a credential held\n"+
		"in memory alone, enrolled or piped in with --manifest, registers nothing, and needs\n"+
		"no root. When anchord stops, or on Ctrl-C, everything is gone; docs/ephemeral.md\n"+
		"describes it.\n\n")

	var (
		taints   repeated
		peers    repeated
		uplink   = fs.String("uplink", "", "carry the mesh over a link rather than the host network, e.g. /dev/ttyUSB0:115200")
		noUplink = fs.Bool("no-uplink", false, "go back to the host's network on a machine configured for a link")
		noPeers  = fs.Bool("no-peers", false, "forget the bootstrap list and go back to the one enrolment supplies")
		apiBase  = fs.String("api", "", "enrolment API base URL")
		port     = fs.Uint("port", 0, "UDP port to bind on every interface, which the machines bootstrapping from it name; kept once given")
		lanDisco = fs.String("lan-discovery", "auto",
			"find peers on the networks this host is attached to: yes, no, or auto to let enrolment decide")
	)

	// Read through typedFlags rather than by value; see the same block in up.go.
	fs.Bool("no-port", false, "forget the kept port; a seed then refuses to start until it is given one")
	fs.Bool("low-latency", false, "carry frames on datagrams: no head-of-line blocking, and a lost frame stays lost")
	fs.Bool("no-low-latency", false, "go back to carrying frames on streams")
	registerObserver(fs)

	eph := registerEphemeral(fs)

	fs.Var(&taints, "taint", taintUsage)
	fs.Var(&peers, "peers", "bootstrap entry as host:port; repeat for more. Enrolment supplies these, so this is an override")

	if !refuseServing(fs, args) {
		return ExitUsage
	}

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	// An ephemeral run reads its credential first, and touches nothing of the machine's.
	run, err := eph.prepare()
	if err != nil {
		return fail(err)
	}

	var (
		d   paths.Dirs
		cfg *config.Config
	)

	if run != nil {
		if cfg, err = run.fresh(*apiBase); err != nil {
			return fail(err)
		}
	} else {
		// Registering the boot service needs root, as proxy's does, though the anchor needs none.
		if err := needsRoot("registering the boot service", "seed", args); err != nil {
			return fail(err)
		}

		d = paths.Default()
		if err := d.EnsureAll(); err != nil {
			return fail(err)
		}

		if cfg, err = loadOrNew(d); err != nil {
			return fail(err)
		}
	}

	if err := chooseTuning(cfg, typedFlags(fs), *port, *lanDisco); err != nil {
		return fail(err)
	}

	if err := chooseUplink(cfg, *uplink, *noUplink); err != nil {
		return fail(err)
	}

	// Before anything is announced or minted: a seed with nothing to be found at is the
	// command line missing a flag.
	if err := cfg.SeedPort(); err != nil {
		ui.Errf("%v", err)

		return ExitUsage
	}

	if err := chooseObserver(cfg, fs); err != nil {
		return fail(err)
	}

	if run != nil {
		if err := run.root("seed", cfg, args); err != nil {
			return fail(err)
		}
	}

	sayLeavingObserveMode(cfg)
	sayServingNothing(cfg)

	cfg.Mode = config.ModeSeed
	cfg.Proxies = nil

	if err := choosePeers(cfg, peers, *noPeers); err != nil {
		return fail(err)
	}

	if *apiBase != "" {
		cfg.APIBaseURL = *apiBase
	}

	held, err := runCredential(run, d)
	if err != nil {
		return fail(err)
	}

	if err := chooseTaints(cfg, taints, held); err != nil {
		return fail(err)
	}

	if run != nil {
		return runEphemeral(ctx, cfg, run)
	}

	// The served list is set, to nothing: a Subnets order an earlier anchor was given goes,
	// as it does for an up or proxy that sets one, since the last set is what is served.
	return bring(ctx, d, cfg, "seed", true)
}

// servedBy is each flag of what a seed does not serve, with the verbs that serve it.
var servedBy = map[string]string{
	"interface":     "conflux up's",
	"ipv4":          upAndProxy,
	"no-ipv4":       upAndProxy,
	"subnet":        upAndProxy,
	"no-subnet":     upAndProxy,
	"serve-exit":    upAndProxy,
	"no-serve-exit": upAndProxy,
	"use-exit":      upAndProxy,
	"no-use-exit":   upAndProxy,
}

const upAndProxy = "conflux up's and conflux proxy's"

// refuseServing refuses what args ask a seed to serve, as a usage mistake that names the verb
// that serves it, above the usage: the first flag fs does not define, where it is up's or
// proxy's, or else an argument, which proxy would take for a port spec. ok is false where it
// refused; a help flag, or a flag no verb has, is left to the flag set.
func refuseServing(fs *flag.FlagSet, args []string) (ok bool) {
	flags, positional, foreign := splitFlags(fs, args)
	if slices.ContainsFunc(flags, helpFlag) {
		return true
	}

	name, _ := flagName(foreign)
	verbs, served := servedBy[name]

	switch {
	case served:
		ui.Errf("--%s is %s: a seed serves nothing of this machine's.\n", name, verbs)
	case foreign == "" && len(positional) > 0:
		ui.Errf("conflux seed takes no arguments, and got %q: a port spec is conflux proxy's,\n"+
			"  and a seed serves nothing of this machine's.\n", positional[0])
	default:
		return true
	}

	usageMistake(fs)

	return false
}

// sayServingNothing tells a machine that served something that a seed does not: its
// interface, its proxied services, which go, and its subnets and exits, which are kept for
// the next up or proxy.
func sayServingNothing(cfg *config.Config) {
	var was []string

	if cfg.Mode == config.ModeTUN {
		was = append(was, "a network interface")
	}

	if len(cfg.Proxies) > 0 {
		was = append(was, "proxied services, which are dropped")
	}

	if len(cfg.Subnets) > 0 || cfg.ServeExit || cfg.UseExit {
		was = append(was, "subnets or an exit, which are kept for the next up or proxy")
	}

	if len(was) == 0 {
		return
	}

	ui.Errf("this machine had %s.\n"+
		"  A seed serves none of it: it is a bootstrap entry and relay for the realm, and nothing else.",
		joinAnd(was))
}

// joinAnd is the list as a sentence says it.
func joinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}

	out := items[0]
	for _, s := range items[1 : len(items)-1] {
		out += ", " + s
	}

	return out + " and " + items[len(items)-1]
}
