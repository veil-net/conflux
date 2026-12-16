package cli

import (
	"context"
	"flag"
	"strings"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/ui"
)

// runSeed runs an anchor that serves nothing of this machine's: no interface, proxy, subnet,
// exit, gateway or IPv4. What it is for is the realm -- a bootstrap entry other machines name in their
// --peers, and a relay -- so it takes the settings of the medium it runs on and nothing else,
// and needs a port that outlives a restart. anchorctl has no seed, so nothing collides.
func runSeed(ctx context.Context, args []string) int {
	fs := verbFlags("seed", "conflux seed — be a bootstrap entry and relay for the realm, serving nothing\n\n"+
		"  conflux seed [--port PORT | --no-port] [--uplink DEV | --no-uplink] [--taint T]\n"+
		"               [--peers [ANCHORID@]HOST:PORT | --no-peers] [--fallback-peers SPEC | --no-fallback-peers]\n"+
		"               [--fallback-listen ADDR | --no-fallback-listen] [--lan-discovery yes|no|auto]\n"+
		"               [--low-latency | --no-low-latency] [--api URL]\n"+
		"               [--observe | --no-observe] [--export HOST:PORT]\n"+
		"               [--ephemeral [--manifest FILE|-]]\n\n"+
		"Runs an anchor in userspace that serves nothing of this machine's: no interface,\n"+
		"no proxied service, no subnet, no exit, no gateway, no IPv4. Other machines bootstrap from it,\n"+
		"naming it in their --peers as ANCHORID@HOST:PORT, and it relays for them as its\n"+
		"credential says, or, where that says nothing, unless it is behind a symmetric NAT.\n"+
		"It needs no TUN device and no CAP_NET_ADMIN.\n\n"+
		"It needs a fixed --port, kept for every run after, since a port the kernel picks\n"+
		"moves at every restart; a credential that lists its port gives it one instead.\n"+
		"With --uplink it rides a link, which binds none: a seed that kept a port moves\n"+
		"onto one with --uplink DEV --no-port.\n\n"+
		"What conflux up and conflux proxy were given -- an IPv4, subnets, exits and gateway mode --\n"+
		"is kept for the next of them, and not served here. Proxied services are dropped, as they\n"+
		"are by conflux up.\n\n"+
		"With --observe the daemon observes beside the anchor: an inventory of the\n"+
		"cryptography of this host's traffic, which conflux observe -h describes.\n\n"+
		"With --ephemeral nothing is kept: it runs in the foreground from a credential held\n"+
		"in memory alone, enrolled or piped in with --manifest, registers nothing, and needs\n"+
		"no root. When anchord stops, or on Ctrl-C, everything is gone; docs/ephemeral.md\n"+
		"describes it.\n\n")

	var taints repeated

	m := registerMedium(fs,
		"UDP port to bind on every interface, which the machines bootstrapping from it name; kept once given, unless --ephemeral",
		"forget the kept port, as a move onto an --uplink, which binds none, needs; off a link, a seed whose "+
			"credential lists no port is then refused until it is given one")
	registerObserver(fs)

	eph := registerEphemeral(fs)

	fs.Var(&taints, "taint", taintUsage)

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

	// Registering the boot service needs root even though the anchor in userspace needs
	// none: an anchor that vanishes at the next reboot is not what anyone asked for. An
	// ephemeral run registers nothing; see run.root below.
	if run == nil {
		if err := needsRoot("registering the boot service", "seed", args); err != nil {
			return fail(err)
		}
	}

	d, cfg, err := machineConfig(run, *m.apiBase)
	if err != nil {
		return fail(err)
	}

	typed := typedFlags(fs)
	if err := chooseTuning(cfg, typed, *m.port, *m.lanDisco); err != nil {
		return fail(err)
	}

	if err := chooseFallback(cfg, typed, m); err != nil {
		return fail(err)
	}

	if err := chooseUplink(cfg, *m.uplink, *m.noUplink); err != nil {
		return fail(err)
	}

	// The credential held, or handed: read alone, which may list the port the seed is found at.
	held, err := runCredential(run, d)
	if err != nil {
		return fail(err)
	}

	// Before anything is announced or minted: a seed with nothing to be found at is the
	// command line missing a flag.
	if err := cfg.SeedPort(held.ListenPort()); err != nil {
		ui.Errf("%v", err)

		return ExitUsage
	}

	if err := chooseObserver(cfg, fs, typed); err != nil {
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

	if err := choosePeers(cfg, m.peers, *m.noPeers); err != nil {
		return fail(err)
	}

	if *m.apiBase != "" {
		cfg.APIBaseURL = *m.apiBase
	}

	if run != nil {
		if err := checkEphemeral(cfg); err != nil {
			return fail(err)
		}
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
	"gateway":       upAndProxy,
	"no-gateway":    upAndProxy,
	"use-exit":      upAndProxy,
	"no-use-exit":   upAndProxy,
}

const upAndProxy = "conflux up's and conflux proxy's"

// refuseServing refuses what args ask a seed to serve, as a usage mistake that names the verb
// that serves it, above the usage: the first flag fs does not define, where it is up's or
// proxy's, or else an argument, which proxy would take for a port spec. ok is false where it
// refused; a help flag the flag set reaches first, or a flag no verb has, is the flag set's.
func refuseServing(fs *flag.FlagSet, args []string) (ok bool) {
	if helpFirst(fs, args) {
		return true
	}

	_, positional, foreign := splitFlags(fs, args)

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

// helpFirst reports whether fs, parsing args, reaches a help flag before anything it stops at:
// a flag it does not define, an argument, or the "--" that ends its flags. A flag's value is
// read as fs reads it, so a help flag given as one is no help flag.
func helpFirst(fs *flag.FlagSet, args []string) bool {
	value := false

	for _, a := range args {
		switch {
		case value:
			value = false
		case a == "--" || a == "-" || !strings.HasPrefix(a, "-"):
			return false
		case helpFlag(a):
			return true
		default:
			name, ok := flagName(a)
			if !ok {
				return false
			}

			fl := fs.Lookup(name)
			if fl == nil {
				return false
			}

			value = !strings.Contains(a, "=") && !isBoolFlag(fl)
		}
	}

	return false
}

// sayServingNothing tells a machine that served something -- an interface, proxied services,
// subnets, exits or gateway mode -- that a seed does not: the proxied services go, and the
// subnets, exits and gateway mode are kept for the next up or proxy. A seed run again, or an
// observer, served none of it.
func sayServingNothing(cfg *config.Config) {
	if cfg.Mode != config.ModeTUN && cfg.Mode != config.ModeProxy {
		return
	}

	var was []string

	if cfg.Mode == config.ModeTUN {
		was = append(was, "a network interface")
	}

	if len(cfg.Proxies) > 0 {
		was = append(was, "proxied services, which are dropped")
	}

	if len(cfg.Subnets) > 0 || cfg.ServeExit || cfg.UseExit || cfg.Gateway {
		was = append(was, "subnets, an exit or gateway mode, which are kept for the next up or proxy")
	}

	if len(was) == 0 {
		return
	}

	said := was[0]
	if n := len(was); n > 1 {
		said = strings.Join(was[:n-1], ", ") + " and " + was[n-1]
	}

	ui.Errf("this machine had %s.\n"+
		"  A seed serves none of it: it is a bootstrap entry and relay for the realm, and nothing else.", said)
}
