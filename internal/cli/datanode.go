package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/ui"
)

type dataFlags struct {
	dir           string
	zone          string
	dataShards    uint
	parityShards  uint
	maxSize       string
	maxObjectSize string
	scrubInterval string
	s3Listen      string
	s3Region      string
	s3CredsFile   string
}

// registerData registers DataNode storage and S3 gateway flags (intentionally omitting
// --s3-secret-key so secrets never appear on the command line).
func registerData(fs *flag.FlagSet) *dataFlags {
	d := &dataFlags{}

	fs.StringVar(&d.dir, "data-dir", "", "custom absolute storage directory outside the conflux root for DataNode shards (refused with --ephemeral)")
	fs.StringVar(&d.zone, "data-zone", "", "failure-domain zone label for erasure-coded shard placement")
	fs.UintVar(&d.dataShards, "data-shards", 0, "Reed-Solomon data shard count k (0 = auto; pair with --data-parity-shards)")
	fs.UintVar(&d.parityShards, "data-parity-shards", 0, "Reed-Solomon parity shard count m (0 = auto; pair with --data-shards)")
	fs.StringVar(&d.maxSize, "data-max-size", "", "storage quota for stored shards, e.g. 10GiB or 500MB (0 for unlimited)")
	fs.Bool("no-data-max-size", false, "clear the DataNode storage quota (unlimited)")
	fs.StringVar(&d.maxObjectSize, "data-max-object-size", "", "single object size cap, e.g. 1GiB or 500MB (0 for unlimited)")
	fs.Bool("no-data-max-object-size", false, "clear the DataNode single object size cap (unlimited)")
	fs.StringVar(&d.scrubInterval, "data-scrub-interval", "", "periodic local shard scrub interval (Go duration, e.g. 1h)")
	fs.StringVar(&d.s3Listen, "s3-listen", "", "S3 HTTP gateway listen address: overlay:<port> or <ip>:<port>")
	fs.Bool("no-s3", false, "disable the S3 HTTP gateway")
	fs.StringVar(&d.s3Region, "s3-region", "", "S3 SigV4 region name (default: veilnet)")
	fs.StringVar(&d.s3CredsFile, "s3-credentials-file", "", "absolute path to write a 0600 AWS INI credentials file")

	return d
}

// registerCoLocatedData registers --data / --no-data plus all DataNode storage/S3 flags
// for co-located up, proxy, and seed modes.
func registerCoLocatedData(fs *flag.FlagSet) *dataFlags {
	fs.Bool("data", false, "run the managed PQC RAID DataNode alongside this anchor")
	fs.Bool("no-data", false, "disable the managed PQC RAID DataNode")

	return registerData(fs)
}

func chooseData(cfg *config.Config, root string, typed map[string]bool, df *dataFlags, dedicated, ephemeral bool) error {
	subSet := typed["data-dir"] || typed["data-zone"] || typed["data-shards"] ||
		typed["data-parity-shards"] || typed["data-max-size"] || typed["data-max-object-size"] ||
		typed["data-scrub-interval"] ||
		typed["s3-listen"] || typed["s3-region"] || typed["s3-credentials-file"]

	if ephemeral && typed["data-dir"] {
		return errors.New("--data-dir cannot be used with --ephemeral")
	}

	if !dedicated {
		if typed["no-data"] && (typed["data"] || subSet || typed["no-s3"] || typed["no-data-max-size"] || typed["no-data-max-object-size"]) {
			return errors.New("--no-data contradicts --data and --data-*/--s3-* flags")
		}

		if typed["no-data"] {
			cfg.Data = nil

			return nil
		}

		if !typed["data"] && !subSet && !((typed["no-s3"] || typed["no-data-max-size"] || typed["no-data-max-object-size"]) && cfg.Data != nil) {
			return nil
		}
	}

	if typed["data-max-size"] && typed["no-data-max-size"] {
		return errors.New("--data-max-size and --no-data-max-size contradict each other")
	}

	if typed["data-max-object-size"] && typed["no-data-max-object-size"] {
		return errors.New("--data-max-object-size and --no-data-max-object-size contradict each other")
	}

	if typed["no-s3"] && (typed["s3-listen"] || typed["s3-region"] || typed["s3-credentials-file"]) {
		return errors.New("--no-s3 contradicts --s3-listen, --s3-region and --s3-credentials-file")
	}

	if df.dataShards > config.MaxDataShards || df.parityShards > config.MaxDataShards {
		return fmt.Errorf("--data-shards (%d) and --data-parity-shards (%d) must be <= %d",
			df.dataShards, df.parityShards, config.MaxDataShards)
	}

	dn := &config.DataNode{}
	if cfg.Data != nil {
		*dn = *cfg.Data
	}

	if dedicated || typed["data"] || subSet {
		dn.Enabled = true
	}

	if typed["data-dir"] {
		dn.Dir = strings.TrimSpace(df.dir)
	}

	if typed["data-zone"] {
		dn.Zone = strings.TrimSpace(df.zone)
	}

	if typed["data-shards"] {
		dn.DataShards = uint32(df.dataShards)
	}

	if typed["data-parity-shards"] {
		dn.ParityShards = uint32(df.parityShards)
	}

	switch {
	case typed["no-data-max-size"]:
		dn.MaxBytes = 0
	case typed["data-max-size"]:
		n, err := config.ParseByteSize(df.maxSize)
		if err != nil {
			return fmt.Errorf("--data-max-size: %w", err)
		}

		dn.MaxBytes = n
	}

	switch {
	case typed["no-data-max-object-size"]:
		dn.MaxObjectBytes = 0
	case typed["data-max-object-size"]:
		n, err := config.ParseByteSize(df.maxObjectSize)
		if err != nil {
			return fmt.Errorf("--data-max-object-size: %w", err)
		}

		dn.MaxObjectBytes = n
	}

	if typed["data-scrub-interval"] {
		dn.ScrubInterval = strings.TrimSpace(df.scrubInterval)
	}

	switch {
	case typed["no-s3"]:
		dn.S3Listen = ""
		dn.S3Region = ""
		dn.S3AccessKeyID = ""
		dn.S3SecretAccessKey = ""
		dn.S3CredentialsFile = ""
	case typed["s3-listen"]:
		v := strings.TrimSpace(df.s3Listen)
		if v == "" {
			return errors.New("--s3-listen cannot be empty; pass --no-s3 to disable the S3 gateway")
		}

		dn.S3Listen = v
	}

	if typed["s3-region"] {
		dn.S3Region = strings.TrimSpace(df.s3Region)
	}

	if typed["s3-credentials-file"] {
		dn.S3CredentialsFile = strings.TrimSpace(df.s3CredsFile)
	}

	if err := dn.Validate(); err != nil {
		return err
	}

	if dn.Dir != "" {
		if err := paths.CheckOutsideRoot(root, dn.Dir); err != nil {
			return err
		}
	}

	if !ephemeral && dn.S3CredentialsFile != "" {
		if err := config.CheckServiceS3CredentialsFile(root, dn.S3CredentialsFile, "data.s3CredentialsFile"); err != nil {
			return err
		}
	}

	cfg.Data = dn

	return nil
}

// sayS3WithoutCredentials warns when S3 is enabled without a credentials file or static keys.
// Called after validation and confirmations succeed so refused runs never print stale notes.
func sayS3WithoutCredentials(cfg *config.Config) {
	if cfg.DataEnabled() && cfg.Data.S3Listen != "" && cfg.Data.S3CredentialsFile == "" && cfg.Data.S3AccessKeyID == "" {
		ui.Errf("note: --s3-listen is set without --s3-credentials-file or static keys in conflux.json;\n" +
			"  auto-generated S3 credentials persist across restarts and can be exported with 'conflux s3 export FILE'.")
	}
}

// runDataNode runs a dedicated decentralized PQC RAID DataNode attached to an anchor
// (userspace by default, or TUN with --tun). Named `datanode` so `conflux data ...`
// continues to pass through transparently to `anchorctl data ...`.
func runDataNode(ctx context.Context, args []string) int {
	fs := verbFlags("datanode", "Usage: conflux datanode [flags]\n\n"+
		"Run a dedicated decentralized PQC RAID data node (anchor/data/1) attached to an\n"+
		"anchor (userspace by default, or with a TUN interface via --tun). Unlike 'conflux data',\n"+
		"which passes through unchanged to manage buckets and objects, this configures the\n"+
		"managed service.\n\n")

	var taints repeated

	fs.Bool("tun", false, "create a host TUN interface for this data node (requires root)")
	fs.Bool("no-tun", false, "run the data node in userspace without a TUN interface")
	ipv4 := fs.String("ipv4", "", ipv4Usage)
	noIPv4 := fs.Bool("no-ipv4", false, noIPv4Usage)
	yes := fs.Bool("yes", false, "do not ask before switching off a running overlay node")

	m := registerMedium(fs, portUsage, noPortUsage)
	registerObserver(fs)
	sec := registerSeedSecurity(fs)
	df := registerData(fs)
	eph := registerEphemeral(fs)

	fs.Var(&taints, "taint", taintUsage)

	if exit, ok := flagsAlone(fs, args); !ok {
		return exit
	}

	run, err := eph.prepare()
	if err != nil {
		return fail(err)
	}

	typed := typedFlags(fs)
	if typed["tun"] && typed["no-tun"] {
		return fail(errors.New("--tun and --no-tun contradict each other"))
	}

	if *ipv4 != "" && *noIPv4 {
		return fail(errors.New("--ipv4 and --no-ipv4 contradict each other"))
	}

	wantTUN := typed["tun"]
	if run == nil {
		if err := needsRoot("registering the boot service", "datanode", args); err != nil {
			return fail(err)
		}
	} else if wantTUN {
		if err := needsRoot("bringing up a network interface", "datanode", args); err != nil {
			return fail(err)
		}
	}

	d, cfg, err := machineConfig(run, *m.apiBase, *m.uplink)
	if err != nil {
		return fail(err)
	}

	prev := *cfg

	if err := chooseTuning(cfg, typed, *m.port, *m.lanDisco); err != nil {
		return fail(err)
	}

	if err := chooseFallback(cfg, typed, m); err != nil {
		return fail(err)
	}

	if err := chooseUplink(cfg, *m.uplink, *m.noUplink); err != nil {
		return fail(err)
	}

	if err := chooseObserver(cfg, fs, typed); err != nil {
		return fail(err)
	}

	if err := chooseSeedSecurity(cfg, typed, sec); err != nil {
		return fail(err)
	}

	if err := chooseData(cfg, d.Root, typed, df, true, run != nil); err != nil {
		return fail(err)
	}

	tun, err := chooseToggle("tun", typed, cfg.Data.TUN)
	if err != nil {
		return fail(err)
	}
	cfg.Data.TUN = tun

	if run != nil {
		if err := run.root("datanode", cfg, args); err != nil {
			return fail(err)
		}
	}

	held, err := runCredential(run, d)
	if err != nil {
		return fail(err)
	}

	given, err := checkTaints(cfg, taints, held)
	if err != nil {
		return fail(err)
	}

	cfg.Mode = config.ModeDataNode
	cfg.Proxies = nil

	if run != nil {
		if err := run.ipv4(cfg, *ipv4, *noIPv4); err != nil {
			return fail(err)
		}
	} else {
		switch {
		case *noIPv4:
			empty := ""
			cfg.IPv4 = &empty
		case *ipv4 != "":
			if _, err := config.ParseOverlayIPv4(*ipv4); err != nil {
				return fail(err)
			}

			val := *ipv4
			cfg.IPv4 = &val
		}
	}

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

	switch {
	case held != nil:
		cfg.Taints = unique(held.Taints())
	case len(given) > 0:
		cfg.Taints = given
	}

	if err := cfg.Validate(); err != nil {
		return fail(err)
	}

	if run == nil && (prev.Mode == config.ModeTUN || prev.Mode == config.ModeProxy) && !confirmDataNodeSwitch(&prev, *yes) {
		return ExitUsage
	}

	if err := chooseTaints(cfg, taints, held); err != nil {
		return fail(err)
	}

	sayDroppedProxies(&prev, *yes)
	sayLeavingObserveMode(prev.Mode, cfg.Observer != nil)
	sayS3WithoutCredentials(cfg)

	if run != nil {
		return runEphemeral(ctx, cfg, run)
	}

	return bring(ctx, d, cfg, "datanode", true)
}

func sayDroppedProxies(prev *config.Config, yes bool) {
	if yes && prev.Mode == config.ModeProxy && len(prev.Proxies) > 0 {
		ui.Errf("the %d proxied service(s) this machine served are dropped: switching to 'conflux datanode'\n"+
			"  drops reverse proxies. Use 'conflux proxy --data' to co-locate a DataNode instead.", len(prev.Proxies))
	}
}

func confirmDataNodeSwitch(prev *config.Config, yes bool) bool {
	if yes {
		return true
	}

	shape := "a network interface"
	if prev.Mode == config.ModeProxy {
		shape = "userspace"
	}

	what := fmt.Sprintf("this machine runs an overlay node (%s). Switching to 'conflux datanode' stops serving\n"+
		"  its interface, proxies, subnets, exits, and local DNS stub (proxies are dropped; other settings\n"+
		"  are kept for the next 'conflux up' or 'conflux proxy').\n"+
		"  Use 'conflux up --data' or 'conflux proxy --data' to co-locate a DataNode instead.", shape)

	if !atTerminal() {
		ui.Errf("%s\n  Pass --yes to confirm; a scripted datanode will not switch off a serving node by default.", what)

		return false
	}

	ui.Printf("\n%s\n\n", strings.Replace(what, "this machine", "This machine", 1))

	return ui.Confirm("Switch to dedicated datanode mode?")
}
