package cli

import (
	"context"
	"flag"
	"strings"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/ui"
)

// runProxy is conflux's proxy, and anchorctl has one too.
//
// The collision is resolved by shape, and the ambiguous case is refused rather than
// guessed. conflux's takes positional PORT=BACKEND specs and its own flags; any other
// flag (splitFlags) gets an explanation and a non-zero exit. A "leading dash means
// anchorctl" heuristic was considered and rejected: --taint leads with a dash too,
// and Go's flag package treats -x and --x identically, so the double dash carries no
// signal. A rule that is sometimes right is worse here than one that always explains
// itself.
func runProxy(ctx context.Context, args []string) int {
	f := newProxyFlags()

	// Specs and flags in any order -- `conflux proxy --taint x 8080=…` and the reverse -- and a
	// flag's value its own: --lan-discovery is a tristate written as a value, so
	// `conflux proxy --lan-discovery no 8080=127.0.0.1:3000` has one spec and not two.
	flags, specs, foreign := splitFlags(f.fs, args)

	if foreign != "" {
		ui.Errf("%q is not one of conflux proxy's flags.\n\n"+
			"  conflux proxy takes port specs and the flags in conflux proxy -h:\n\n"+
			"    conflux proxy 8080=127.0.0.1:3000 --taint mynet\n\n"+
			"  anchorctl's proxy, which adds and removes proxies on a running anchor, is here:\n\n"+
			"    conflux anchorctl proxy %s", foreign, strings.Join(args, " "))

		return ExitUsage
	}

	if err := f.fs.Parse(flags); err != nil {
		return usageExit(err)
	}

	// Bare, decided once the flags are parsed: no spec and no flag, so `conflux proxy --` too.
	if len(specs) == 0 && f.fs.NFlag() == 0 {
		ui.Errf("conflux proxy publishes a local service on the overlay, and needs at least one spec:\n\n" +
			"    conflux proxy 8080=127.0.0.1:3000\n" +
			"    conflux proxy 8080=127.0.0.1:3000 53/udp=127.0.0.1:53\n\n" +
			"  To list or change the proxies on an anchor that is already running, that is\n" +
			"  anchorctl's proxy, and it is one word away:\n\n" +
			"    conflux anchorctl proxy\n" +
			"    conflux anchorctl proxy -add 8080=127.0.0.1:3000")

		return ExitUsage
	}

	specsParsed, err := config.ValidateProxies(specs)
	if err != nil {
		return fail(err)
	}

	parsed := make([]string, len(specsParsed))
	for i, spec := range specsParsed {
		parsed[i] = spec.String()
	}

	// An ephemeral run reads its credential first, and touches nothing of the machine's.
	run, err := f.eph.prepare()
	if err != nil {
		return fail(err)
	}

	// Registering the boot service needs root even though the anchor in userspace needs
	// none: an anchor that vanishes at the next reboot is not what anyone asked for. An
	// ephemeral run registers nothing; see run.root below.
	if run == nil {
		if err := needsRoot("registering the boot service", "proxy", args); err != nil {
			return fail(err)
		}
	}

	d, cfg, err := machineConfig(run, *f.medium.apiBase)
	if err != nil {
		return fail(err)
	}

	// Before the warning below; see the same move in up.go.
	typed := typedFlags(f.fs)
	if err := chooseTuning(cfg, typed, *f.medium.port, *f.medium.lanDisco); err != nil {
		return fail(err)
	}

	if err := chooseFallback(cfg, typed, f.medium); err != nil {
		return fail(err)
	}

	if err := chooseObserver(cfg, f.fs); err != nil {
		return fail(err)
	}

	if run != nil {
		if err := run.root("proxy", cfg, args); err != nil {
			return fail(err)
		}
	}

	sayLeavingObserveMode(cfg)

	if cfg.Mode == config.ModeTUN {
		ui.Errf("this machine was running in TUN mode.\n" +
			"  Userspace mode replaces that: one daemon holds one anchor, and an anchor with\n" +
			"  a host interface cannot also serve a reverse proxy -- with a TUN the kernel owns\n" +
			"  the overlay address, so a service binds it directly and needs no proxy.")

		// What it routes stays, and so does the IPv4: in userspace the anchor forwards
		// subnets and serves an exit from its own process.
	}

	cfg.Mode = config.ModeProxy
	cfg.Proxies = parsed

	if err := chooseSubnets(cfg, f.subnets, *f.noSubnet); err != nil {
		return fail(err)
	}

	// Something to serve: a port, or a network or an exit to route for the realm. A
	// machine offering none of them is an anchor with nothing to offer the realm.
	if len(cfg.Proxies) == 0 && len(cfg.Subnets) == 0 && !cfg.ServeExit {
		if cfg.Gateway {
			ui.Errf("gateway mode requires --serve-exit or --subnet: a gateway only forwards traffic\n" +
				"  for peers and refuses reverse proxies.")

			return ExitUsage
		}

		ui.Errf("no port specs given, and nothing else to serve: conflux proxy needs at least one,\n" +
			"  like 8080=127.0.0.1:3000, or a --subnet or --serve-exit to route for the realm.\n" +
			"  An anchor that serves nothing, a bootstrap entry and relay for the realm, is\n" +
			"  conflux seed --port PORT")

		return ExitUsage
	}

	if *f.medium.apiBase != "" {
		cfg.APIBaseURL = *f.medium.apiBase
	}

	if err := chooseUplink(cfg, *f.medium.uplink, *f.medium.noUplink); err != nil {
		return fail(err)
	}

	if err := choosePeers(cfg, f.medium.peers, *f.medium.noPeers); err != nil {
		return fail(err)
	}

	held, err := runCredential(run, d)
	if err != nil {
		return fail(err)
	}

	if run != nil {
		if err := run.ipv4(cfg, *f.ipv4, *f.noIPv4); err != nil {
			return fail(err)
		}

		if err := checkEphemeral(cfg); err != nil {
			return fail(err)
		}
	} else if *f.ipv4 != "" || *f.noIPv4 || cfg.Gateway {
		if err := chooseIPv4(cfg, *f.ipv4, *f.noIPv4); err != nil {
			return fail(err)
		}
	}

	if err := chooseTaints(cfg, f.taints, held); err != nil {
		return fail(err)
	}

	// Last, as in up: the one step that may ask a question.
	if err := config.ValidateSubnets(cfg.Subnets, cfg.Taints); err != nil {
		return fail(err)
	}

	if run != nil {
		return runEphemeral(ctx, cfg, run)
	}

	if *f.ipv4 == "" && !*f.noIPv4 && !cfg.Gateway {
		if err := chooseIPv4(cfg, *f.ipv4, *f.noIPv4); err != nil {
			return fail(err)
		}
	}

	return bring(ctx, d, cfg, "proxy", len(f.subnets) > 0 || *f.noSubnet)
}

// proxyFlags is conflux proxy's flag set, and the one list of what it takes, which
// splitFlags reads both to hand anchorctl's flags back and to let specs and flags come
// in any order, rather than keeping a copy to drift from it.
type proxyFlags struct {
	fs *flag.FlagSet

	taints, subnets  repeated
	ipv4             *string
	noIPv4, noSubnet *bool
	medium           *mediumFlags
	eph              ephemeralFlags
}

func newProxyFlags() *proxyFlags {
	fs := verbFlags("proxy", "conflux proxy — publish a local service on the overlay, without an interface\n\n"+
		"  conflux proxy PORT[/NETWORK]=BACKEND ... [--taint T] [--ipv4 ADDRESS | --no-ipv4]\n"+
		"                [--subnet CIDR... | --no-subnet] [--serve-exit | --use-exit] [--gateway]\n"+
		"                [--uplink DEV | --no-uplink] [--peers HOST:PORT | --no-peers]\n"+
		"                [--fallback-peers SPEC | --no-fallback-peers] [--fallback-listen ADDR | --no-fallback-listen]\n"+
		"                [--observe | --no-observe] [--export HOST:PORT]\n"+
		"                [--ephemeral [--manifest FILE|-]]\n\n"+
		"Runs the anchor entirely in userspace, so it needs no TUN device and no\n"+
		"CAP_NET_ADMIN. Nothing on this host can see the overlay: the way in is a\n"+
		"service named here, and the way out a --subnet or --serve-exit, which the\n"+
		"anchor forwards from its own process. With one of those, the port specs may\n"+
		"be left out.\n\n"+
		"With --uplink the realm is reached over a link rather than the host's network,\n"+
		"which is the pair a machine with neither privilege nor an IP network needs.\n\n"+
		"With --observe the daemon observes beside the anchor: an inventory of the\n"+
		"cryptography of this host's traffic, which conflux observe -h describes.\n\n"+
		"With --ephemeral nothing is kept: it runs in the foreground from a credential held\n"+
		"in memory alone, enrolled or piped in with --manifest, registers nothing, and needs\n"+
		"no root. When anchord stops, or on Ctrl-C, everything is gone; docs/ephemeral.md\n"+
		"describes it.\n\n")

	f := &proxyFlags{fs: fs}

	f.ipv4 = fs.String("ipv4", "", ipv4Usage)

	f.noIPv4 = fs.Bool("no-ipv4", false, noIPv4Usage)
	f.noSubnet = fs.Bool("no-subnet", false, subnetOffUsage)
	f.medium = registerMedium(fs, portUsage, noPortUsage)

	registerExits(fs)
	registerObserver(fs)

	f.eph = registerEphemeral(fs)

	fs.Var(&f.taints, "taint", taintUsage)
	fs.Var(&f.subnets, "subnet", subnetUsage)

	return f
}
