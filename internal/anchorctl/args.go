// Package anchorctl drives the embedded anchorctl binary.
//
// Everything conflux asks of an anchor goes through here, and the argv these
// functions build is the whole of conflux's contribution to how an anchor runs.
// That makes this the place a wrapper's bugs live -- a "-serve-subnet" for a
// "-serve-subnets", a boolean passed bare when it needed a value -- and none of them
// are visible in a diff. Hence the golden files beside the tests.
package anchorctl

import (
	"strconv"
	"strings"

	"github.com/veil-net/conflux/internal/config"
)

// StartMode is everything conflux decides about an anchor. What it does not decide
// -- the identity, the realm root, the credential, the bootstrap list, and the taints
// the credential grants -- arrives separately, in a manifest on stdin.
//
// No taints here, deliberately. The credential commits to its set and anchor starts
// the anchor under no other, and the issuer writes the names beside it; anchorctl takes
// them from the manifest for exactly that reason when no -taints is typed. A second copy
// typed from conflux.json would add nothing but a way to disagree.
type StartMode struct {
	TUN     bool
	TUNName string
	IPv4    string
	Subnets []string
	Proxies []string
	Dir     string

	// Peers is the bootstrap list, or empty to let the manifest supply it.
	//
	// Empty means the flag is not passed at all, which is the whole point: anchorctl
	// takes bootstrap from the manifest only for fields no flag named, so omitting
	// -peers is what keeps the issuer's own list in play. Passing an empty -peers
	// would override it with nothing.
	Peers []string

	// Uplink is the link layer 1 runs over instead of a UDP socket, or empty for
	// the host's IP network. Orthogonal to every other field here: it decides the
	// medium, and the rest decide what this machine does with the realm on it.
	Uplink string

	// Port is the UDP port to bind on every interface, or zero for the kernel's
	// choice. Zero is not passed at all, for the reason -peers is not: the manifest
	// carries a listenPort and anchorctl takes it for any field no flag named. Beside
	// an uplink it is typed as zero instead, because there the manifest's port would
	// reach anchor, and anchor refuses a port on a link.
	Port uint16

	// LowLatency carries layer-2 frames on QUIC datagrams. Passed only when true --
	// no manifest field describes it, so an omitted flag and an explicit false are
	// the same instruction, and omitting keeps the argv shorter.
	LowLatency bool

	// LANDiscovery probes the host's own networks for anchors of this realm tree.
	// Nil passes no flag, which is what leaves the manifest's lanDiscovery in play --
	// the rule Peers and Port follow, and unlike LowLatency, which no manifest field
	// describes. Non-nil is passed in whichever direction, because an explicit flag
	// is the only thing that beats a document here. Beside an uplink nil is passed as
	// no, for Port's reason: a manifest's yes would reach anchor, which refuses it there.
	LANDiscovery *bool

	// ServeExit, UseExit and Gateway route the public internet out of and into the
	// overlay and lock down forward-only gateway mode. Always passed, in both
	// directions: the manifest carries these, and an anchor that silently became an
	// exit or gateway because a document said so is a surprise conflux will not allow.
	ServeExit bool
	UseExit   bool
	Gateway   bool

	// FallbackPeers is the stream-fallback peer override list, or empty to let the
	// manifest supply it (same rule as Peers). Beside an uplink it is passed empty so
	// a manifest's fallbackPeers cannot reach anchor, which refuses fallback on a link.
	FallbackPeers []string

	// Stream-fallback listener settings. Always passed explicitly (empty / 0s when
	// unset) so conflux.json -- never the manifest -- controls whether a TCP fallback
	// listener is opened at runtime. Cert and key are passed with -inline=true so
	// anchorctl (running as the supervisor) reads root-owned PEM files inline.
	FallbackListen    string
	FallbackDomain    string
	FallbackCert      string
	FallbackKey       string
	FallbackPath      string
	FallbackAfter     string
	FallbackAdvertise []string

	// OutboundOnly is always passed explicitly in both directions so a manifest's
	// outboundOnly field cannot take effect silently.
	OutboundOnly    bool
	CredRenewalLead string
	RateLimit       *config.RateLimit
	CryptoGate      *config.CryptoGate
	DNSListen       string
}

// ModeFromConfig reads the operator's intent into the shape Args needs.
func ModeFromConfig(c *config.Config, anchorDir string) StartMode {
	// What it serves, which for a seed is nothing of this machine's.
	c = c.Served()

	m := StartMode{
		TUN:     c.NeedsTUN(),
		Dir:     anchorDir,
		Subnets: c.Subnets,
		Proxies: c.Proxies,
		IPv4:    c.OverlayIPv4(),
		Uplink:  c.Uplink,
		Peers:   c.Peers,

		Port:              c.Port,
		LowLatency:        c.LowLatency,
		LANDiscovery:      c.LANDiscovery,
		ServeExit:         c.ServeExit,
		UseExit:           c.UseExit,
		Gateway:           c.Gateway,
		FallbackPeers:     c.FallbackPeers,
		FallbackListen:    c.FallbackListen,
		FallbackDomain:    c.FallbackDomain,
		FallbackCert:      c.FallbackCert,
		FallbackKey:       c.FallbackKey,
		FallbackPath:      c.FallbackPath,
		FallbackAfter:     c.FallbackAfter,
		FallbackAdvertise: c.FallbackAdvertise,
		OutboundOnly:      c.OutboundOnly,
		CredRenewalLead:   c.CredRenewalLead,
		RateLimit:         c.RateLimit,
		CryptoGate:        c.CryptoGate,
		DNSListen:         c.DNSListen,
	}

	if m.TUN {
		m.TUNName = c.TUNName
	}

	return m
}

// Args builds the `start` invocation, without the connection flags.
//
// Two rules, both deliberate and both load-bearing:
//
// Every mode-defining flag is passed, including the ones whose value is the
// default. anchorctl records which flags were typed with fs.Visit and lets a
// manifest supply the rest, so a flag conflux omits is a field the issuer decides.
// Passing -tun explicitly in both directions keeps the mode conflux's, whatever a
// future API build puts in the document.
//
// Booleans are written -flag=value and never bare. A bare -tun followed by a
// positional would be unambiguous to Go's flag package but not to anyone reading
// the argv in a log, and the =form costs nothing.
func (m StartMode) Args() []string {
	args := make([]string, 3, 24)
	args[0], args[1], args[2] = "start", "-manifest", "-"

	if m.Dir != "" {
		args = append(args, "-dir", m.Dir)
	}

	// Only when set, unlike the mode flags above. This is the one field conflux
	// deliberately leaves to the manifest when the operator named nothing: the
	// issuer knows where its own realm answers, and a machine that hardcoded that
	// list would stop bootstrapping the day the API moved a node.
	if len(m.Peers) > 0 {
		args = append(args, "-peers", strings.Join(m.Peers, ","))
	}

	// Before -tun, because it is the medium the rest of this runs over. anchorctl
	// leaves -punch and -map-port off beside it as long as conflux does not type
	// them, and conflux never has: both mean nothing on a cable, and anchor refuses
	// the pair rather than ignoring it.
	if m.Uplink != "" {
		args = append(args, "-uplink", m.Uplink)
	}

	// Only when set, like -peers and for the same reason: the manifest carries a
	// listenPort, and a zero here means "no opinion" rather than "port zero". Except
	// beside an uplink, where no socket is bound and anchor refuses any port it is
	// given -- the manifest's included, which only a typed zero keeps out.
	switch {
	case m.Port != 0:
		args = append(args, "-port", strconv.FormatUint(uint64(m.Port), 10))
	case m.Uplink != "":
		args = append(args, "-port", "0")
	}

	// Only when true. No manifest field describes low latency, so anchorctl's own
	// default applies to an omitted flag and an explicit false says the same thing.
	if m.LowLatency {
		args = append(args, "-low-latency=true")
	}

	// Only when the operator said so, and then in whichever direction. Unlike
	// -low-latency above, the manifest does carry lanDiscovery, so an omitted flag
	// is the issuer's answer rather than anchorctl's default -- and an explicit
	// false has to be passed to mean anything at all.
	//
	// Beside an uplink an unset one is typed as no, for the port's reason: anchor
	// refuses a yes on a link, and a manifest's yes reaches it unless a flag says
	// otherwise. conflux refuses an explicit yes there before it gets this far.
	switch {
	case m.LANDiscovery != nil:
		args = append(args, "-lan-discovery="+yesNo(*m.LANDiscovery))
	case m.Uplink != "":
		args = append(args, "-lan-discovery=no")
	}

	args = append(args, "-tun="+boolText(m.TUN))

	if m.TUN && m.TUNName != "" {
		args = append(args, "-tun-name", m.TUNName)
	}

	// Always all three, in whichever direction, rather than leaving any to the
	// manifest: an anchor that silently became an internet exit or gateway because a
	// document said so would be a surprise of the worst kind. Off unless conflux was asked.
	args = append(args,
		"-serve-exit="+boolText(m.ServeExit),
		"-gateway="+boolText(m.Gateway),
		"-use-exit="+boolText(m.UseExit),
		"-outbound-only="+boolText(m.OutboundOnly),
	)

	if m.CredRenewalLead != "" {
		args = append(args, "-cred-renewal-lead", m.CredRenewalLead)
	}

	if m.RateLimit != nil {
		if m.RateLimit.PacketsPerSec > 0 {
			args = append(args, "-rate-limit-pps", strconv.FormatUint(uint64(m.RateLimit.PacketsPerSec), 10))
		}

		if m.RateLimit.NewFlowsPerSec > 0 {
			args = append(args, "-rate-limit-flows", strconv.FormatUint(uint64(m.RateLimit.NewFlowsPerSec), 10))
		}

		if m.RateLimit.SYNsPerSec > 0 {
			args = append(args, "-rate-limit-syns", strconv.FormatUint(uint64(m.RateLimit.SYNsPerSec), 10))
		}
	}

	if m.CryptoGate != nil {
		args = append(args, "-crypto-gate-mode", m.CryptoGate.Mode)

		if m.CryptoGate.DenyPlaintext {
			args = append(args, "-crypto-gate-deny-plaintext=true")
		}

		if m.CryptoGate.MinTLSVersion != "" {
			args = append(args, "-crypto-gate-min-tls", m.CryptoGate.MinTLSVersion)
		}

		if m.CryptoGate.RequirePQC {
			args = append(args, "-crypto-gate-require-pqc=true")
		}

		if m.CryptoGate.UnknownAction != "" {
			args = append(args, "-crypto-gate-unknown", m.CryptoGate.UnknownAction)
		}

		if m.CryptoGate.ExemptDNS {
			args = append(args, "-crypto-gate-exempt-dns=true")
		}

		if len(m.CryptoGate.AllowPorts) > 0 {
			ports := make([]string, len(m.CryptoGate.AllowPorts))
			for i, p := range m.CryptoGate.AllowPorts {
				ports[i] = strconv.FormatUint(uint64(p), 10)
			}

			args = append(args, "-crypto-gate-allow-ports", strings.Join(ports, ","))
		}

		if len(m.CryptoGate.MatchTaints) > 0 {
			args = append(args, "-crypto-gate-match-taints", strings.Join(m.CryptoGate.MatchTaints, ","))
		}
	}

	if m.DNSListen != "" {
		args = append(args, "-dns-listen", m.DNSListen)
	}

	// FallbackPeers follows -peers: omitted when unset so the manifest's own
	// fallbackPeers stays in play across renewals, except beside an uplink where an
	// explicit empty value suppresses any manifest fallbackPeers.
	switch {
	case len(m.FallbackPeers) > 0:
		args = append(args, "-fallback-peers="+strings.Join(m.FallbackPeers, ","))
	case m.Uplink != "":
		args = append(args, "-fallback-peers=")
	}

	// Fallback listener settings are seeded once at `conflux enrol` and always passed
	// explicitly so conflux.json -- never the manifest -- controls whether a TCP
	// fallback listener is opened (and so `--no-fallback-listen` or `--uplink` cleanly
	// suppresses any listener fields carried in the manifest).
	fallbackAfter := m.FallbackAfter
	if fallbackAfter == "" {
		fallbackAfter = "0s"
	}

	args = append(args,
		"-fallback-listen="+m.FallbackListen,
		"-fallback-domain="+m.FallbackDomain,
		"-fallback-path="+m.FallbackPath,
		"-fallback-after="+fallbackAfter,
	)

	if m.FallbackCert != "" || m.FallbackKey != "" {
		args = append(args,
			"-fallback-cert", m.FallbackCert,
			"-fallback-key", m.FallbackKey,
			"-inline=true",
		)
	}

	if len(m.FallbackAdvertise) > 0 {
		args = append(args, "-fallback-advertise="+strings.Join(m.FallbackAdvertise, ","))
	}

	if m.IPv4 != "" {
		args = append(args, "-ipv4", m.IPv4)
	}

	// One argument, the list after an '=': anchorctl reads a -serve-subnets whose next
	// argument starts with '-' as one given alone, which serves every private network on the
	// host (its bareServeSubnets), so an interface named "-veth0" first in the list would be
	// served as "*".
	if len(m.Subnets) > 0 {
		args = append(args, "-serve-subnets="+strings.Join(m.Subnets, ","))
	}

	// -serve-proxy is repeatable rather than a list, so one flag per spec.
	for _, p := range m.Proxies {
		args = append(args, "-serve-proxy", p)
	}

	return args
}

// RenewArgs installs a renewed chain on the running anchor, without a restart.
//
// The chain arrives on stdin, as the manifest does for start, and anchorctl sends it
// inline: it is never a file, so the daemon never opens a path a caller named and a
// renewal leaves nothing behind, which an ephemeral run, holding its credential in memory
// alone, depends on.
func RenewArgs() []string {
	return []string{"renew", "-cred", "-"}
}

// ObserveRenewArgs installs a renewed credential on the running observer, hot: anchor's
// SetObserverCred, which holds the observer's credential apart from the anchor's. The chain
// arrives on stdin and is sent inline, as RenewArgs's does.
func ObserveRenewArgs() []string {
	return []string{"observe", "-cred", "-"}
}

// StopArgs closes the anchor. The daemon stays up.
func StopArgs() []string { return []string{"stop"} }

// ObserveStartArgs starts the daemon's observer with o, or starts it again with o if it
// is running, which is what anchorctl's -start does.
//
// Under the machine's credential: the observer runs as an identity its realm admits, which
// anchor checks as it checks an anchor's start. The manifest goes on stdin, as it does for
// start, so the identity is never named by a path or written anywhere a crash could leave
// it; the observer takes the identity, the pinned root and the chain from it, and none of
// its run settings.
//
// Both options are always written, in the direction conflux.json says, for the reason the
// mode flags are: the observer that runs is the one asked for, whatever the last start
// asked for.
func ObserveStartArgs(o config.Observer) []string {
	return []string{"observe", "-start", "-manifest", "-",
		"-loopback=" + boolText(o.Loopback), "-hide-names=" + boolText(o.HideNames)}
}

// ObserveStopArgs stops the observer. What it recorded stays in the inventory for as long
// as the daemon runs.
func ObserveStopArgs() []string { return []string{"observe", "-stop"} }

// ExportArgs points the running daemon's export at endpoint, sending signals: the
// Observability service's own call, which anchord holds in memory and nothing writes down,
// so it lasts as long as the daemon -- what an ephemeral run, which writes no anchord.json,
// configures its export with. No headers and no TLS material: on a command line they would
// be in every process listing.
func ExportArgs(endpoint string, insecure bool, signals []string) []string {
	return []string{"export", "-endpoint", endpoint, "-insecure=" + boolText(insecure), "-signals", strings.Join(signals, ",")}
}

// StatusArgs asks what is running.
func StatusArgs() []string { return []string{"status"} }

// MetricsArgs asks for the counters and gauges.
//
// conflux reads exactly one of them, anchor_connections, to tell a link that has
// ended from one that is merely quiet. status cannot answer that: an anchor on an
// uplink binds no socket, so it reports no underlay address and nothing else about
// the link either.
func MetricsArgs() []string { return []string{"metrics"} }

// PeersArgs asks for peers eligible for data exchange with every column and full IDs.
func PeersArgs() []string { return []string{"peers", "-wide", "-ids"} }

// EventsArgs streams node events until the context is canceled or the daemon closes the stream.
func EventsArgs() []string { return []string{"events"} }

// DataStartArgs starts the managed decentralized PQC RAID data node rooted at dir.
// When S3 static credentials are configured, only -s3-access-key is placed on argv;
// Ctl.DataStart passes the secret access key via ANCHOR_S3_SECRET_KEY in the child env.
func DataStartArgs(dir string, d *config.DataNode) []string {
	args := []string{"data", "-start", "-dir", dir}
	if d == nil {
		return args
	}

	if d.Zone != "" {
		args = append(args, "-zone", d.Zone)
	}

	if d.DataShards > 0 && d.ParityShards > 0 {
		args = append(args,
			"-data-shards", strconv.FormatUint(uint64(d.DataShards), 10),
			"-parity-shards", strconv.FormatUint(uint64(d.ParityShards), 10),
		)
	}

	if d.MaxBytes > 0 {
		args = append(args, "-max-size", strconv.FormatUint(d.MaxBytes, 10))
	}

	if d.MaxObjectBytes > 0 {
		args = append(args, "-max-object-size", strconv.FormatUint(d.MaxObjectBytes, 10))
	}

	if d.ScrubInterval != "" {
		args = append(args, "-scrub-interval", d.ScrubInterval)
	}

	if d.S3Listen != "" {
		args = append(args, "-s3-listen", d.S3Listen)

		if d.S3Region != "" {
			args = append(args, "-s3-region", d.S3Region)
		}

		if d.S3AccessKeyID != "" && d.S3SecretAccessKey != "" {
			args = append(args, "-s3-access-key", d.S3AccessKeyID)
		}

		if d.S3CredentialsFile != "" {
			args = append(args, "-s3-credentials-file", d.S3CredentialsFile)
		}
	}

	return args
}

// DataStopArgs stops the managed data node.
func DataStopArgs() []string { return []string{"data", "-stop"} }

// DataStatusArgs queries the managed data node state.
func DataStatusArgs() []string { return []string{"data"} }

// DataRotateS3KeysArgs rotates S3 gateway SigV4 credentials live without restarting the listener.
// Zero extra flags are passed because Anchor rejects stray flags on -rotate-s3-keys.
func DataRotateS3KeysArgs() []string { return []string{"data", "-rotate-s3-keys"} }

func boolText(v bool) string {
	if v {
		return "true"
	}

	return "false"
}

// yesNo renders a tristate's two decided values the way anchorctl spells them.
//
// Not boolText: -lan-discovery is a string flag over yes/no/auto, not a bool, so
// "true" would be accepted today only because anchorctl's parser happens to take it
// as a synonym. The canonical spelling is the one its own help text uses, and a
// golden file that reads -lan-discovery=no says what it does without a lookup.
func yesNo(v bool) string {
	if v {
		return "yes"
	}

	return "no"
}
