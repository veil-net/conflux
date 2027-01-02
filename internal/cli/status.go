package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/veil-net/conflux/anchor"
	"github.com/veil-net/conflux/internal/anchorctl"
	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/daemon"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/privcheck"
	"github.com/veil-net/conflux/internal/ui"
	"github.com/veil-net/conflux/internal/version"
)

// statusConfig is how status reads the configuration: a variable, so a test run as root can
// meet the refusal an account that cannot read it meets.
var statusConfig = config.Load

// runStatus resolves the collision with anchorctl's status by arity, and is
// additive rather than replacing.
//
// Bare `conflux status` is conflux's, and it prints anchorctl's underneath, so
// nothing is lost by conflux owning that spelling. Given any argument it forwards
// verbatim, so `conflux status -watch 5s` and `conflux status -h` do what an anchor
// user expects. A shadow that loses information is the problem; one that adds is not.
func runStatus(ctx context.Context, args []string) int {
	if len(args) > 0 {
		return passthrough(append([]string{"status"}, args...))
	}

	// What root's prints, asked of the supervisor, for an account that may not read the root.
	// Root's status sees root's ephemeral root, not the invoking user's, so report ours too.
	if asMember() {
		if code, ok := memberStatus(ctx); ok {
			if reportEphemeralRun(ctx) && code == ExitNoConfig {
				return ExitOK
			}

			return code
		}
	}

	d := paths.Default()

	ui.Println(version.String())
	// conflux's own mode: anchord's is the fips140 row of the anchor's status below.
	ui.Field("fips140", version.FIPS())
	ui.Println()

	ephemeral := reportEphemeralRun(ctx)

	cfg, err := statusConfig(d)

	// The root lets no account but root's in, and status reads it: asked for again with
	// privilege, as pass-through asks for the token.
	if errors.Is(err, fs.ErrPermission) {
		ui.Errf("%s is not readable, and conflux status reads it.\n  try:  %s",
			d.ConfigFile(), privcheck.Retry(typed("conflux", "status")))

		return ExitDenied
	}

	if err != nil {
		if !os.IsNotExist(err) {
			return fail(err)
		}

		reportService()
		ui.Field("config", "none — this machine has never been configured")
		ui.Println()
		ui.Printf("%s\n", configureHint)

		// What runs is the ephemeral anchor, which needs no configuration to be running.
		if ephemeral {
			return ExitOK
		}

		return ExitNoConfig
	}

	// The daemon's answers are forks, so they are asked for first and read last,
	// and the wait for them overlaps everything conflux prints of its own.
	daemon := askDaemon(ctx, d, true, cfg.DataEnabled())

	st, _ := config.LoadState(d)
	held, heldErr := heldCredential(d)

	reportService()
	reportConfigWith(d, cfg, st, held)
	reportCredentialWith(cfg, st, held, heldErr)

	reportBinaries(st)

	ui.Field("api", cfg.APIBase())

	daemon.wg.Wait()

	reportExport(cfg, daemon)

	if cfg.Observer != nil {
		o := anchorctl.ParseStatus(daemon.status).Observer
		if !daemon.asked || daemon.statErr != nil {
			o.Note = "not running"
		}

		reportObserver(cfg, o)
	}

	if cfg.DataEnabled() {
		reportDataNode(cfg, daemon)
	}

	reportPrivilege(d, daemon.asked && daemon.statErr == nil)
	ui.Println()
	reportAnchor(daemon)

	return ExitOK
}

// daemonAnswers is what the running daemon said, asked for in parallel.
type daemonAnswers struct {
	wg      sync.WaitGroup
	asked   bool
	status  string
	statErr error
	export  string
	expErr  error
	data    string
	dataErr error
}

// askDaemon starts `anchorctl status`, and optionally `anchorctl export` and `anchorctl data`,
// or asks nothing when there is no daemon to ask.
func askDaemon(ctx context.Context, d paths.Dirs, export, data bool) *daemonAnswers {
	a := &daemonAnswers{}

	// No socket, no daemon. The token outlives one, since nothing clears the run directory
	// on stop but the next supervisor, and asking would cost two forks for anchorctl's
	// "is anchord running on that socket", which reads as a fault rather than a stop.
	if _, err := os.Stat(d.Socket()); err != nil {
		return a
	}

	ctl, err := runCtl(d)
	if err != nil || ctl.Token == "" {
		return a
	}

	a.asked = true
	env := ctl.Env()

	a.wg.Go(func() { a.status, a.statErr = runQuiet(ctx, ctl.Bin, env, []string{"status"}) })

	if export {
		a.wg.Go(func() { a.export, a.expErr = runQuiet(ctx, ctl.Bin, env, []string{"export"}) })
	}

	if data {
		a.wg.Go(func() { a.data, a.dataErr = runQuiet(ctx, ctl.Bin, env, anchorctl.DataStatusArgs()) })
	}

	return a
}

func reportService() { ui.Field("service", services().Describe()) }

// reportEphemeralRun says what an ephemeral run is doing, before the machine's own anchor,
// and whether one is running: or what a killed one left behind.
func reportEphemeralRun(ctx context.Context) bool {
	d, run := ephemeralAt(paths.EphemeralRoot())

	switch run {
	case noRun:
		return false
	case staleRun:
		ui.Field("ephemeral", "none running; "+d.Root+" was left by one that was killed, and the next "+
			"ephemeral run clears it and stops any anchord it left")
		ui.Println()

		return false
	}

	ui.Println("ephemeral:")

	if !daemon.IsLiveReady(d) {
		ui.Field("running", "starting, from "+d.Root+" — in memory alone; nothing of it outlives the run")
		ui.Println()

		return true
	}

	daemon := askDaemon(ctx, d, false, true)
	daemon.wg.Wait()

	ui.Field("running", "from "+d.Root+" — in memory alone; nothing of it outlives the run")
	reportPrivilege(d, daemon.asked && daemon.statErr == nil)
	if daemon.asked && daemon.dataErr == nil {
		if st := anchorctl.ParseDataStatus(daemon.data); st.Running {
			reportParsedDataNode(nil, st)
		}
	}
	reportAnchor(daemon)
	ui.Println()

	return true
}

// reportPrivilege says who the running anchord runs as, with what, and why it keeps what
// it keeps: nothing for a daemon that is not running, whose record describes the last one.
func reportPrivilege(d paths.Dirs, running bool) {
	if !running {
		return
	}

	if p, ok := daemon.RecordedPrivilege(d); ok {
		ui.Field("anchord", p.String())
	}
}

func reportConfigWith(d paths.Dirs, cfg *config.Config, st *config.State, held *enrol.Manifest) {
	if cfg.Mode == config.ModeObserve {
		ui.Field("mode", "observe — this host's traffic inventoried; no anchor, no realm")

		// The anchor's settings are kept for the next up, proxy, seed or datanode, and describe nothing
		// that runs now.
		return
	}

	// Before the mode, because it is the medium the mode runs over.
	if cfg.Uplink != "" {
		ui.Field("uplink", cfg.Uplink+" — no host network under it")
	}

	switch cfg.Mode {
	case config.ModeTUN:
		// What was asked for: the anchor's own answer, the name it holds, is its status's
		// `interface` row below.
		ui.Field("mode", "tun — interface "+interfaceLine(runtime.GOOS, cfg.TUNName, ""))
	case config.ModeProxy:
		ui.Field("mode", "proxy — userspace, no host interface")
	case config.ModeSeed:
		id := ""
		if st != nil {
			id = st.AnchorID
		}

		ui.Field("mode", "seed — userspace, no host interface, "+seedLine(cfg, id, held))
	case config.ModeDataNode:
		if cfg.NeedsTUN() {
			ui.Field("mode", "datanode — tun interface "+interfaceLine(runtime.GOOS, cfg.TUNName, ""))
		} else {
			ui.Field("mode", "datanode — userspace, no host interface")
		}
	}

	// What it serves: a seed keeps IPv4, subnets and exits unused; a datanode preserves IPv4
	// (so overlay:<port> S3 can bind dual-stack) and keeps subnets and exits for up and proxy.
	served := cfg.Served()

	reportExit(served)
	reportMediumRows(cfg, "")

	if ip := served.OverlayIPv4(); ip != "" {
		ui.Field("ipv4", ip)
	}

	reportSubnets(d, served)

	for _, p := range cfg.Proxies {
		ui.Field("serving", p)
	}

	if served.OutboundOnly {
		ui.Field("outbound", "only (unsolicited inbound overlay traffic refused)")
	}

	if cfg.CredRenewalLead != "" {
		ui.Field("renew lead", cfg.CredRenewalLead)
	}

	if rl := cfg.RateLimit; rl != nil {
		ui.Field("rate limit", "configured")
	}

	if g := served.CryptoGate; g != nil {
		ui.Field("crypto gate", g.Mode)
	}

	if served.DNSListen != "" {
		ui.Field("dns stub", served.DNSListen)
	}
}

func reportCredentialWith(cfg *config.Config, st *config.State, held *enrol.Manifest, err error) {
	switch {
	case err != nil:
		ui.Field("credential", "unreadable: "+err.Error())

		return
	case held == nil:
		ui.Field("credential", "none — nothing enrolled yet")

		return
	}

	// What stops a machine starting before anything else about the credential: one
	// configured for taints it does not grant, such as one enrolled before alpha granted
	// any. The supervisor refuses it for good, and this says why, and what to do.
	if err := held.CheckTaints(cfg.Taints); err != nil {
		ui.Field("refused", err.Error())
	}

	if cfg.AppRenewed() {
		ui.Field("renewal", "pushed by the app that installed it; conflux never renews it")
	}

	if st == nil || st.NotAfter.IsZero() {
		ui.Field("credential", "held, expiry unknown")

		return
	}

	if st.AnchorID != "" {
		ui.Field("anchor", st.AnchorID)
	}

	left := time.Until(st.NotAfter)

	switch {
	case left <= 0:
		ui.Field("credential", "EXPIRED "+st.NotAfter.Format(time.RFC3339))
	default:
		ui.Field("credential", "valid until "+st.NotAfter.Format(time.RFC3339)+" ("+ui.Until(st.NotAfter)+")")
	}

	// The state's window is the chain anchor last took; a renewal the app pushed while nothing
	// ran waits in the manifest for the start that takes it: told by the chain where the state
	// records which it took, otherwise by an expiry after its window.
	next := held.NotAfter()

	waiting := next.After(st.NotAfter)
	if st.ChainTaken != "" {
		// Never one expiring before the chain anchor took: a push of one is refused, so it is
		// one a failed write left behind.
		waiting = held.ChainDigest() != st.ChainTaken && !next.Before(st.NotAfter)
	}

	if cfg.AppRenewed() && waiting {
		ui.Field("renewed", "pushed for the next start, valid until "+next.Format(time.RFC3339))
	}

	// A bad clock and a failing renewal are reported rather than hidden. An anchor can
	// be running perfectly while every handshake it attempts is refused, and status
	// that says "running" and nothing else would be describing the wrong thing. The
	// skew is as of the last call to the API, which every renewal makes.
	if st.ClockSkew > time.Second {
		note := ""
		if st.ClockSkew > daemon.MaxSkew {
			limit := daemon.MaxSkew.String()
			if daemon.MaxSkew%time.Minute == 0 {
				limit = strconv.Itoa(int(daemon.MaxSkew/time.Minute)) + "m"
			}

			note = " — past the " + limit + " anchor allows; fix the clock" + clockHint()
		}

		ui.Field("clock", "off by "+st.ClockSkew.Round(time.Second).String()+note)
	}

	if st.LastRenewalError != "" {
		ui.Field("renewal", "failing since "+st.LastRenewalTry.Format(time.RFC3339)+": "+st.LastRenewalError)
	}

	// A link that keeps ending is a failing cable, and the anchor's own uptime
	// cannot say so: it resets on every reopen, so a machine losing its link hourly
	// looks like one that has been up for fifty minutes.
	if st.LinkReopens > 0 {
		ui.Field("uplink", plural(st.LinkReopens, "reopen")+", last "+st.LastLinkReopen.Format(time.RFC3339))
	}
}

// plural renders a count with its noun, so "1 reopen" does not read as a typo.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}

	return strconv.Itoa(n) + " " + noun + "s"
}

func reportBinaries(st *config.State) {
	if st == nil || st.BinSetID == "" || !anchor.Supported {
		return
	}

	if st.BinSetID != anchor.SetID() {
		ui.Field("binaries", "stale — conflux was upgraded; run \"conflux start\" to restart onto the new anchor")
	}
}

// reportExport says where telemetry goes, and -- when the two disagree -- which
// surface the running daemon is actually obeying.
//
// The disagreement is real and is the reason this reads the daemon at all rather
// than printing the config file. Three surfaces can set export: conflux.json,
// rendered to anchord's -config on every spawn; a SetExport call, which
// `conflux anchorctl export -endpoint ...` makes; and a SIGHUP, which re-reads the
// file and discards the call. So a machine can be exporting somewhere its own
// configuration does not name, until the next restart puts it back. anchor reports
// which surface set it -- ExportSource -- for exactly this, and where it exports, or that it
// exports nothing (anchorctl export's "exporting to" and "not exporting"), which is said where
// it is not what conflux.json names.
func reportExport(cfg *config.Config, a *daemonAnswers) {
	configured := cfg.Export != nil && cfg.Export.Enabled

	want := "none — nothing is exported until an endpoint is set"
	if configured {
		want = cfg.Export.Endpoint + " — " + strings.Join(cfg.Export.Signals(), ", ")
	}

	ui.Field("telemetry", want)

	// What the daemon believes, and only when it could be asked. A machine that is
	// not running has nothing to disagree with.
	if !a.asked || a.expErr != nil {
		return
	}

	for line := range strings.SplitSeq(strings.TrimSpace(a.export), "\n") {
		line = strings.TrimSpace(line)

		if line == "not exporting" {
			if configured {
				ui.Field("", "not exporting, the daemon says")
			}

			continue
		}

		if endpoint, ok := strings.CutPrefix(line, "exporting to"); ok {
			if endpoint = strings.TrimSpace(endpoint); !configured || endpoint != cfg.Export.Endpoint {
				ui.Field("", "the daemon exports to "+endpoint)
			}

			continue
		}

		if value, ok := strings.CutPrefix(line, "set by"); ok {
			source := strings.TrimSpace(value)

			// Named rather than merely printed. The config file, read at start or
			// re-read on a SIGHUP, is conflux.json having been applied and needs no
			// explanation; a call to anchorctl export is a live override with an end
			// date.
			if source == "anchorctl export" {
				source = "runtime override (discarded on restart)"
			}

			ui.Field("", "set by "+source)
		}
	}
}

// reportAnchor prints anchorctl's own answer beneath conflux's, indented.
func reportAnchor(a *daemonAnswers) {
	ui.Println("anchor:")

	text := strings.TrimSpace(a.status)

	switch {
	case !a.asked:
		text = "not running"
	case text == "" && a.statErr != nil:
		text = a.statErr.Error()
	case text == "":
		text = "not running"
	}

	for line := range strings.SplitSeq(text, "\n") {
		ui.Printf("  %s\n", line)
	}
}

func reportDataNode(cfg *config.Config, a *daemonAnswers) {
	if !a.asked || a.dataErr != nil {
		state := "not running"
		if a.asked && a.dataErr != nil {
			state = "unavailable: " + a.dataErr.Error()
		}

		ui.Field("datanode", state)

		if cfg != nil && cfg.Data != nil && cfg.Data.Dir != "" {
			ui.Field("data dir", cfg.Data.Dir)
		}

		return
	}

	reportParsedDataNode(cfg, anchorctl.ParseDataStatus(a.data))
}

func reportParsedDataNode(cfg *config.Config, st anchorctl.DataStatus) {
	if !st.Running {
		ui.Field("datanode", "not running")

		if cfg != nil && cfg.Data != nil && cfg.Data.Dir != "" {
			ui.Field("data dir", cfg.Data.Dir)
		}

		return
	}

	attached := "detached"
	if st.AnchorAttached {
		attached = "attached"
	}

	ui.Field("datanode", "running ("+attached+")")

	if st.Dir != "" {
		ui.Field("data dir", st.Dir)
	}

	if st.Zone != "" {
		ui.Field("zone", st.Zone)
	}

	if cfg != nil && cfg.Data != nil {
		if cfg.Data.DataShards > 0 && cfg.Data.ParityShards > 0 {
			ui.Field("erasure", strconv.FormatUint(uint64(cfg.Data.DataShards), 10)+"+"+strconv.FormatUint(uint64(cfg.Data.ParityShards), 10))
		} else {
			ui.Field("erasure", "auto")
		}
	}

	if st.PQCSuite != "" {
		ui.Field("pqc suite", st.PQCSuite)
	}

	if st.S3Listen != "" {
		s3 := st.S3Listen
		if st.S3Region != "" {
			s3 += " (region " + st.S3Region + ")"
		}
		if st.S3AccessKeyID != "" {
			s3 += ", access key " + st.S3AccessKeyID
		}
		ui.Field("s3", s3)

		for _, ep := range st.S3Endpoints {
			ui.Field("s3 url", ep)
		}
	}

	if st.MaxBytes > 0 {
		ui.Field("quota", config.FormatByteSize(st.StoredBytes)+" / "+config.FormatByteSize(st.MaxBytes)+" ("+config.FormatByteSize(st.AvailableBytes)+" available)")
	} else {
		ui.Field("quota", config.FormatByteSize(st.StoredBytes)+" used (unlimited)")
	}

	if st.MaxObjectBytes > 0 {
		ui.Field("max object", config.FormatByteSize(st.MaxObjectBytes))
	}

	if st.DiskTotalBytes > 0 {
		ui.Field("disk", config.FormatByteSize(st.DiskFreeBytes)+" free of "+config.FormatByteSize(st.DiskTotalBytes))
	}

	ui.Field("storage", "buckets "+strconv.FormatUint(st.Buckets, 10)+
		", objects "+strconv.FormatUint(st.Objects, 10)+
		", shards "+strconv.FormatUint(st.Shards, 10)+
		", active streams "+strconv.FormatUint(st.ActiveStreams, 10))
	ui.Field("ops", strconv.FormatUint(st.TotalOps, 10)+
		" total, "+strconv.FormatUint(st.TotalRefused, 10)+" refused"+
		", "+strconv.FormatUint(st.TotalRepairs, 10)+" repairs"+
		", "+strconv.FormatUint(st.TotalBitrot, 10)+" bitrot"+
		", "+strconv.FormatUint(st.TotalCanaries, 10)+" canaries")
}

// clockHint is how to put this machine's clock right, where there is one command for it.
func clockHint() string {
	if runtime.GOOS == "linux" {
		return " (timedatectl set-ntp true)"
	}

	return ""
}
