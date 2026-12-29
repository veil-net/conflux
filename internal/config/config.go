// Package config is what conflux keeps on disk.
//
// Three files, three lifetimes, deliberately not one:
//
//   - conflux.json  what the operator asked for. Written by up, proxy, seed, datanode, observe and
//     enrol, and put back in conflux's form by every start.
//   - state.json    what conflux derived. Written by the supervisor.
//   - manifest.b64  the identity. Written once, at enrolment, and never replaced
//     except to splice in a renewed chain, via `conflux enrol` import, or via the
//     control channel's install-credential.
//
// Splitting Config from State is not tidiness. The renewer rewrites NotAfter at
// every renewal from the supervisor, and a CLI rewrites Subnets from a terminal; one file
// would make those a lost update. Splitting the manifest out again is because it is
// the only file with no second copy anywhere in the world.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/veil-net/conflux/internal/paths"
)

// Mode is what this machine runs: one of anchor's two shapes, a seed, a data node, or no anchor at all.
// The two shapes are mutually exclusive in anchor itself, not merely in conflux: a
// config carrying both a host interface and a reverse proxy is refused by
// anchor.Config.validate before anything starts. A seed is the userspace shape with
// nothing served; a data node serves storage with nothing else served, in userspace or
// with a TUN when data.tun is set. The observer is no shape of an anchor's, and runs
// beside any of them or alone; see Observer.
type Mode string

const (
	// ModeTUN gives the host a network interface. The kernel owns the overlay
	// address, so ordinary programs bind it and ordinary tools see it. Needs
	// CAP_NET_ADMIN.
	ModeTUN Mode = "tun"

	// ModeProxy keeps the overlay entirely in userspace. Nothing on the host can
	// see it: the way in is a reverse proxy conflux publishes, and the way out a
	// subnet or an exit the anchor serves from its own process. Needs no privileges
	// at all, which is the whole reason it exists.
	ModeProxy Mode = "proxy"

	// ModeSeed runs an anchor in userspace that serves nothing of its own: no interface,
	// no proxy, no subnet, no exit and no IPv4. What it is for is the realm -- a bootstrap
	// entry other machines name in their peers, and a relay -- so it binds a port that
	// outlives a restart, unless it rides an uplink, which binds none. The settings it
	// does not use stay as they were for the next up, proxy or datanode, as observe keeps them.
	ModeSeed Mode = "seed"

	// ModeObserve runs the daemon's observer and no anchor, and what it does is inventory
	// the cryptography of its own traffic. The observer runs under this machine's
	// credential, as an identity its realm admits -- enrolled and renewed as an anchor's
	// is -- and the anchor's settings stay as they were, unused, for the next up, proxy,
	// seed or datanode to come back to with the same identity.
	ModeObserve Mode = "observe"

	// ModeDataNode runs a dedicated decentralized PQC RAID data node (anchor/data/1)
	// attached to an anchor (userspace by default, or TUN when Data.TUN is true).
	// It preserves IPv4 for dual-stack overlay S3 and host reachability. Like ModeSeed,
	// it serves no proxies (dropped/refused), subnets, exits, gateway, outbound-only,
	// crypto-gate, or DNS stub; subnets, exits, gateway, outbound-only, crypto-gate, and
	// dnsListen stay in conflux.json unused.
	ModeDataNode Mode = "datanode"
)

// Observer is what the daemon's observer is told when it starts: anchor.v1.ObserverConfig,
// field for field.
//
// It reads a copy of what the host's interfaces carry, the start of every flow, and
// records each flow's cryptography: to the collector Export names, as each record is
// made, with the flows signal on, and into the inventory the daemon keeps, either way.
// It carries nothing, so it can slow, break or reroute nothing; seeing the host's traffic
// is the privilege, which is why it is off unless asked for.
type Observer struct {
	// Loopback observes the loopback interfaces too. Windows' capture never sees them.
	Loopback bool `json:"loopback,omitempty"`

	// HideNames leaves every name a flow was reached by -- a handshake's server name, a
	// DNS answer's -- out of the records and the inventory, the server's address in its
	// place.
	HideNames bool `json:"hideNames,omitempty"`
}

// ConfigVersion is bumped when a field's meaning changes, never merely when one is
// added -- an added field is absent in an old file and takes its zero value, which
// is what encoding/json already does correctly.
const ConfigVersion = 1

// DefaultAPIBaseURL is where enrolment happens.
const DefaultAPIBaseURL = "https://api.veilnet.com.au"

// InsecureAPIEnv, set to 1, lets CheckAPIURL take a plain-http URL. Only tests set it, which
// point conflux at an httptest server.
const InsecureAPIEnv = "CONFLUX_ALLOW_INSECURE_API"

// CheckAPIURL refuses a URL conflux will not send a request to: one that is not absolute, has
// no host name (a port alone is none), or is not https, unless InsecureAPIEnv allows plain
// http. The one check for every
// API conflux reaches -- the enrolment API a configuration names, a renewal URL a manifest
// names, the release APIs update and anchor-fetch read, and every redirect any of them
// follows -- since two answers to one question make the more permissive the way in.
func CheckAPIURL(raw string) error {
	_, err := ParseAPIURL(raw)

	return err
}

// ParseAPIURL is CheckAPIURL for a caller that reads the URL as well: the URL it parsed to
// check, or what CheckAPIURL refuses it with.
func ParseAPIURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%q is not a URL: %w", raw, err)
	}

	if err := checkParsedAPIURL(u, raw); err != nil {
		return nil, err
	}

	return u, nil
}

func checkParsedAPIURL(u *url.URL, raw string) error {
	label := func() string {
		if raw != "" {
			return raw
		}

		return u.String()
	}

	if u.Scheme == "" || u.Hostname() == "" {
		return fmt.Errorf("%q is not an absolute URL with a host, such as %s", label(), DefaultAPIBaseURL)
	}

	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if os.Getenv(InsecureAPIEnv) == "1" {
			return nil
		}

		return fmt.Errorf("%s is plain http (set %s=1 to override, for tests)", label(), InsecureAPIEnv)
	default:
		return fmt.Errorf("%s has scheme %q, want https", label(), u.Scheme)
	}
}

// CheckRedirect returns an http.Client CheckRedirect policy that holds every redirect
// target to CheckAPIURL, caps the chain at max redirects, and -- when sameHost is true --
// refuses redirects that leave the initial request's host or scheme. When cross-host
// redirects are allowed, Authorization is stripped whenever the host or scheme changes
// so credentials never leak across hosts, ports, or schemes.
func CheckRedirect(sameHost bool, max int) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		differentHost := len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host)
		differentScheme := len(via) > 0 && !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme)
		if sameHost && differentHost {
			return fmt.Errorf("refusing a redirect from %s to %s", via[0].URL.Host, req.URL.Host)
		}

		if err := checkParsedAPIURL(req.URL, ""); err != nil {
			return fmt.Errorf("redirect to %s: %w", req.URL, err)
		}

		if sameHost && differentScheme {
			return fmt.Errorf("refusing a redirect from %s://%s to %s://%s",
				via[0].URL.Scheme, via[0].URL.Host, req.URL.Scheme, req.URL.Host)
		}

		if len(via) >= max {
			return errors.New("too many redirects")
		}

		if !sameHost && (differentHost || differentScheme) {
			req.Header.Del("Authorization")
		}

		return nil
	}
}

// Config is the operator's intent, and the only thing a reboot needs in order to
// reconstruct the running state without asking anybody anything.
type Config struct {
	Version int  `json:"version"`
	Mode    Mode `json:"mode"`

	// Taints are the compartments this machine is in, which its credential grants.
	//
	// Before enrolment they are the request: the alpha enrolment asks for exactly
	// these, and conflux never asks for none, which is the realm's shared compartment.
	// After it they mirror the grant, and every start checks them against the
	// manifest's, refusing a machine whose two disagree: a credential's taints never
	// change; a list emptied by hand gets the grant back at the next start. Empty only
	// for an issued credential that grants none, which is its own realm's default
	// compartment. Never written from the running anchor, which a
	// member's Taints order may have moved.
	Taints []string `json:"taints"`

	// IPv4 is this machine's IPv4 -- an address, or an address and the length of the
	// range routed into the tunnel -- as the operator gave it. Either mode: with an
	// interface the host holds it, in userspace the anchor's own stack does.
	//
	// A pointer because the question is asked once in a machine's life and the
	// answer has to be remembered, including the answer "none". Nil is never asked;
	// an empty string is declined, and anchor then sends from its shared default and
	// cannot be reached by IPv4. See OverlayIPv4.
	IPv4 *string `json:"ipv4,omitempty"`

	// Subnets are interface names, prefixes or * this anchor forwards for its realm,
	// each optionally bound to some of its compartments as SPEC@a+b. Either mode: with
	// an interface the host forwards, and in userspace the anchor ends each connection
	// and dials its destination from a socket of its own.
	//
	// The list it starts with. A member's Subnets order replaces it until the next
	// `up` or `proxy` that sets one, or the next `seed` or `datanode`, which sets it to nothing: the last
	// set is what is served. A seed or datanode serves none of this list, which it keeps for the next
	// `up` or `proxy`, but an order still reaches it.
	Subnets []string `json:"subnets,omitempty"`

	// Proxies are OVERLAYPORT[/NETWORK]=BACKEND specs. Userspace only -- with a
	// TUN the kernel owns the overlay address, so a service binds it directly.
	Proxies []string `json:"proxies,omitempty"`

	// Uplink carries layer 1 over a link instead of the host's IP network:
	// "/dev/ttyUSB0" opens a device, "/dev/ttyUSB0:115200" opens it and sets the line
	// speed (anchor also accepts "fd:N", which Config.Validate refuses in conflux). With one
	// set no UDP socket is bound, no host interface is enumerated, and the anchor
	// advertises no address, because a cable has none.
	//
	// Orthogonal to Mode, which is the other question: the uplink is what the
	// anchor talks to the realm over, and the mode is what this machine gets out
	// of it. Every anchor -- tun, proxy, seed or datanode -- runs on either medium; observe, which runs
	// no anchor, keeps it unused.
	Uplink string `json:"uplink,omitempty"`

	// Peers is where to start looking for the realm: "host:port", or
	// "anchorxxx@host:port" when the anchor expected to answer is known.
	//
	// Empty is the normal case and not a missing setting. The manifest carries its
	// issuer's own bootstrap list, refreshed at every renewal, and anchorctl uses it
	// for exactly the fields no flag named -- so passing nothing here is what lets the
	// API move its bootstrap nodes without every machine needing reconfiguring. This
	// is the override for pointing a machine at an entry the manifest does not list: a
	// seed, named as the "anchorxxx@host:port" it prints, or a test node.
	Peers []string `json:"peers,omitempty"`

	// Port is the UDP port to bind on every interface, or zero to let the kernel
	// pick one. An anchor listens on every interface and only the port is
	// configurable, so this is a port and not an address: the host's addresses
	// change underneath it, and pinning one is a promise the host cannot keep.
	//
	// Zero is not passed to anchorctl at all, which is what leaves the manifest's
	// own listenPort in play -- the same rule Peers follows, for the same reason.
	// Meaningless beside an Uplink, where no socket is bound, and refused there.
	Port uint16 `json:"port,omitempty"`

	// LowLatency carries layer-2 frames on QUIC datagrams: no head-of-line
	// blocking between flows to one peer, and a lost frame stays lost rather than
	// holding up the ones behind it. A real trade rather than a better setting, so
	// it is off unless asked for.
	LowLatency bool `json:"lowLatency,omitempty"`

	// LANDiscovery probes the networks this host is attached to for anchors of the
	// same realm tree -- a third bootstrap source, tried with the configured and
	// remembered ones rather than as a fallback for when they are empty.
	//
	// A pointer because there are three answers and not two. Nil is "auto", which
	// passes no flag and so leaves the manifest's own lanDiscovery in play, the same
	// rule Port and Peers follow; anchor's default under that is on. True and false
	// are the operator saying so, and an explicit flag beats the manifest.
	//
	// Worth the operator's hand rather than the issuer's alone: a probe tells every
	// host on the link that an anchor is here and which tree it belongs to, and a
	// laptop repeats that on every network it attaches to. Nothing identifies the
	// anchor in it, but the disclosure is real and is not the issuer's to make
	// quietly -- the argument the two exit settings above make for themselves.
	//
	// Refused as an explicit yes beside an Uplink, where there is no host network to
	// probe. Nil and false are accepted there, and nil is passed to anchor as no: anchor
	// refuses only a yes on a link, and a manifest's yes would otherwise reach it.
	// Refusing a default nobody chose would fail every uplink anchor for a setting its
	// operator never made.
	LANDiscovery *bool `json:"lanDiscovery,omitempty"`

	// ServeExit offers this anchor as a way out to the public internet, and
	// UseExit sends this machine's own internet traffic over the overlay. Either
	// mode, as Subnets: in userspace an exit is served from the anchor's own process,
	// and UseExit covers only the anchor's own traffic. They are alternatives, and
	// anchor refuses the pair.
	//
	// Off by default and always passed explicitly, because an anchor that became
	// an internet exit on its own -- because a manifest said so -- is the worst
	// kind of surprise.
	ServeExit bool `json:"serveExit,omitempty"`
	UseExit   bool `json:"useExit,omitempty"`

	// Gateway runs this anchor in forward-only gateway mode: it still forwards
	// traffic for ServeExit or Subnets, but refuses all overlay, host-IP,
	// reverse-proxy and application data addressed to this anchor itself.
	//
	// Off by default and always passed explicitly, like ServeExit and UseExit.
	Gateway bool `json:"gateway,omitempty"`

	// FallbackPeers are stream-fallback endpoints ("anchorID@tls://host:port" or
	// "anchorID@https://host[:port][/path]") dialled when UDP cannot reach any
	// peer. Empty leaves the manifest's own fallbackPeers in play, refreshed at
	// every renewal, exactly like Peers.
	FallbackPeers []string `json:"fallbackPeers,omitempty"`

	// Stream-fallback listener settings. Seeded once from the manifest at
	// `conflux enrol` (like Export and IPv4) and always passed explicitly to
	// anchorctl so conflux.json -- never the manifest -- controls whether a TCP
	// fallback listener is opened at runtime.
	FallbackListen    string   `json:"fallbackListen,omitempty"`
	FallbackDomain    string   `json:"fallbackDomain,omitempty"`
	FallbackCert      string   `json:"fallbackCert,omitempty"`
	FallbackKey       string   `json:"fallbackKey,omitempty"`
	FallbackPath      string   `json:"fallbackPath,omitempty"`
	FallbackAfter     string   `json:"fallbackAfter,omitempty"`
	FallbackAdvertise []string `json:"fallbackAdvertise,omitempty"`

	// TUNName is the interface name to ask for, and empty for none: anchor then names
	// the interface after itself, `anchor` and the start of its AnchorID, on the platforms
	// that honour a name asked for (Linux, Windows), and the others number their own.
	TUNName    string `json:"tunName,omitempty"`
	APIBaseURL string `json:"apiBaseUrl,omitempty"`

	// Export is where this machine's telemetry goes, and nil is the normal case:
	// an anchor exports nothing until its operator says where.
	//
	// It lives here rather than being set over the socket because an RPC-set
	// export dies with the daemon. `anchorctl export -endpoint ...` configures a
	// running process and nothing else, so the next restart -- a reboot, a crash,
	// a credential renewal that needed one -- comes back silent, and the only
	// symptom is a machine missing from a dashboard. A field in this file is
	// rendered to the daemon's own config on every start, which is the mechanism
	// anchor documents for exactly this.
	//
	// See export.go for why it mirrors anchor.v1.ExportConfig name for name.
	Export *Export `json:"export,omitempty"`

	// Observer runs the daemon's observer, and nil is off. Beside an anchor in either
	// shape, and alone in ModeObserve, which needs it: the observer is no part of the
	// anchor, and runs under the same credential. Refused where anchor has no capture,
	// which is FreeBSD and OpenBSD.
	Observer *Observer `json:"observer,omitempty"`

	// InstalledBy is "app" where the control channel's install-credential wrote the
	// configuration, for an app: the one writer of it. Absent, an administrator's, which the
	// channel will not change. Root's own configuring refuses one marked so, until conflux reset.
	InstalledBy string `json:"installedBy,omitempty"`

	// RenewedBy is "app" where install-credential was told the credential is the app's to
	// renew: one renewed by something conflux never holds, a Kyber Veil account's sign-in.
	// conflux never calls its renewal URL, and an expired one waits for a renewal the app
	// pushes. Absent, conflux renews the credential itself.
	RenewedBy string `json:"renewedBy,omitempty"`

	// Local security, rate-limit, crypto-gate, DNS stub, and renewal-lead settings forwarded
	// explicitly to anchorctl start (outboundOnly is always passed in both directions so a
	// manifest cannot turn it on silently).
	OutboundOnly    bool        `json:"outboundOnly,omitempty"`
	CredRenewalLead string      `json:"credRenewalLead,omitempty"`
	RateLimit       *RateLimit  `json:"rateLimit,omitempty"`
	CryptoGate      *CryptoGate `json:"cryptoGate,omitempty"`
	DNSListen       string      `json:"dnsListen,omitempty"`
	Data            *DataNode   `json:"data,omitempty"`

	// When conflux first saved the file and when it last did. Absent in one written by hand,
	// and left absent by the canonical form until a command saves it.
	CreatedAt time.Time `json:"createdAt,omitzero"`
	UpdatedAt time.Time `json:"updatedAt,omitzero"`
}

// InstalledByApp is InstalledBy's one value: install-credential's.
const InstalledByApp = "app"

// RenewedByApp is RenewedBy's one value: a credential the app renews.
const RenewedByApp = "app"

// AppRenewed is whether c's credential is the app's to renew, and never conflux's.
func (c *Config) AppRenewed() bool { return c.RenewedBy == RenewedByApp }

// AppInstalled is whether install-credential wrote c, for an app.
func (c *Config) AppInstalled() bool { return c.InstalledBy == InstalledByApp }

// ObserverSupported says whether anchor can observe on goos: it captures on Linux, macOS
// and Windows, and the BSDs give it nothing to capture with.
func ObserverSupported(goos string) error {
	switch goos {
	case "freebsd", "openbsd":
		return fmt.Errorf("%s has no capture for anchord to observe with: the observer runs on Linux, macOS and Windows", goos)
	}

	return nil
}

// SeedPort refuses a seed with no port that outlives a restart: one the kernel picks moves
// at every start, and a bootstrap entry whose port moves is one nobody can name. Its port is
// conflux.json's, else listenPort, the one its credential lists, which anchor binds where
// conflux.json names none. An uplink binds no socket, so a seed on one needs none.
func (c *Config) SeedPort(listenPort int) error {
	if c.Port == 0 && c.Uplink == "" && listenPort == 0 {
		return errors.New(
			"a seed needs a fixed port, which the machines that bootstrap from it name in their --peers: " +
				"give one with --port, such as --port 4700; one the kernel picks moves at every restart")
	}

	return nil
}

// Anchor says whether this machine runs an anchor: in any of its shapes, a seed included,
// and not when it only observes.
func (c *Config) Anchor() bool { return c.Mode != ModeObserve }

// DataEnabled says whether the managed PQC RAID DataNode should run on this machine:
// either dedicated ModeDataNode or co-located with Data.Enabled.
func (c *Config) DataEnabled() bool {
	return c.Mode == ModeDataNode || (c.Anchor() && c.Data != nil && c.Data.Enabled)
}

// NeedsTUN says whether this machine's anchor creates a host TUN interface.
func (c *Config) NeedsTUN() bool {
	return c.Mode == ModeTUN || (c.Mode == ModeDataNode && c.Data != nil && c.Data.TUN)
}

// Exports says whether the observer's records go to a collector as they are made: an
// export that is on and carries the flows signal. Otherwise they stay in the daemon's
// inventory, which `anchorctl inventory` reads.
func (c *Config) Exports() bool {
	return c.Export != nil && c.Export.Enabled && c.Export.Flows
}

// Served is c as its anchor serves it: c itself, except for a seed or dedicated data node,
// which serve none of the machine's subnets, proxies, exits, gateway, outbound-only,
// crypto-gate or DNS stub (kept in conflux.json for the next up or proxy). A seed also clears
// IPv4; a dedicated data node preserves IPv4 so overlay:<port> S3 listeners bind dual-stack.
// Their medium -- peers, port, uplink, fallback, tuning -- is kept as for any anchor.
func (c *Config) Served() *Config {
	if c.Mode != ModeSeed && c.Mode != ModeDataNode {
		return c
	}

	s := *c
	if c.Mode == ModeSeed {
		s.IPv4 = nil
	}

	s.Subnets, s.Proxies, s.ServeExit, s.UseExit, s.Gateway = nil, nil, false, false, false
	s.OutboundOnly, s.CryptoGate, s.DNSListen = false, nil, ""

	return &s
}

// OverlayIPv4 is the configured IPv4, or "" when there is none.
func (c *Config) OverlayIPv4() string {
	if c.IPv4 == nil {
		return ""
	}

	return *c.IPv4
}

// APIBase is the enrolment endpoint, defaulted.
func (c *Config) APIBase() string {
	if c.APIBaseURL == "" {
		return DefaultAPIBaseURL
	}

	return c.APIBaseURL
}

// Validate applies anchor's rules here, where the error can name the flag the user
// typed, rather than letting them surface as an InvalidArgument from a child
// process three layers down. It accepts and refuses what anchor does, and adds rules
// of conflux's own, each where it is checked: no list entry holds the comma anchorctl
// splits its flags on, an uplink names a device rather than a descriptor the
// supervisor never hands over, and the API is one CheckAPIURL lets conflux reach. An
// empty taint set is not refused here: it is an issued credential's grant, and asking
// alpha for it is refused where enrolment happens.
func (c *Config) Validate() error {
	switch c.Mode {
	case ModeTUN:
		if len(c.Proxies) > 0 {
			return fmt.Errorf(
				"mode is %q and %d proxy spec(s) are set: a reverse proxy needs userspace mode, "+
					"because with a host interface the kernel owns the overlay address and a service binds it directly",
				c.Mode, len(c.Proxies))
		}

	case ModeProxy:

	case ModeSeed:
		if len(c.Proxies) > 0 {
			return fmt.Errorf(
				"mode is %q and %d proxy spec(s) are set: a seed serves none; conflux proxy publishes them",
				c.Mode, len(c.Proxies))
		}

	case ModeDataNode:
		if len(c.Proxies) > 0 {
			return fmt.Errorf(
				"mode is %q and %d proxy spec(s) are set: a dedicated data node serves none; conflux proxy publishes them",
				c.Mode, len(c.Proxies))
		}

	case ModeObserve:
		if c.Observer == nil {
			return fmt.Errorf("mode is %q and no observer is set: observing with no anchor needs the observer", c.Mode)
		}

		if len(c.Proxies) > 0 {
			return fmt.Errorf(
				"mode is %q and %d proxy spec(s) are set: a reverse proxy is an anchor's, and this mode runs none",
				c.Mode, len(c.Proxies))
		}

	default:
		return fmt.Errorf("mode is %q, want %q, %q, %q, %q or %q", c.Mode, ModeTUN, ModeProxy, ModeSeed, ModeObserve, ModeDataNode)
	}

	if c.InstalledBy != "" && c.InstalledBy != InstalledByApp {
		return fmt.Errorf("installedBy is %q, want %q or empty", c.InstalledBy, InstalledByApp)
	}

	if c.RenewedBy != "" && c.RenewedBy != RenewedByApp {
		return fmt.Errorf("renewedBy is %q, want %q or empty", c.RenewedBy, RenewedByApp)
	}

	if c.Observer != nil {
		if err := ObserverSupported(runtime.GOOS); err != nil {
			return err
		}
	}

	// anchor's rule: an exit sends the internet out of this host, and UseExit sends this
	// host's internet to an exit, so the forwarding table and the host's default route
	// would each disagree with themselves.
	if c.ServeExit && c.UseExit {
		return errors.New(
			"serveExit and useExit are both set, and anchor refuses the pair: an exit sends the internet out of this host, " +
				"and useExit sends this host's internet to an exit. Keep one, with --no-use-exit or --no-serve-exit")
	}

	if c.Gateway {
		if !c.ServeExit && len(c.Subnets) == 0 {
			return errors.New(
				"gateway mode requires --serve-exit or --subnet: a gateway only forwards traffic for peers")
		}

		if len(c.Proxies) > 0 {
			return errors.New(
				"--gateway cannot be used with reverse proxies: gateway mode refuses all traffic addressed to this anchor; " +
					"pass --no-gateway to leave gateway mode")
		}

		if c.UseExit {
			return errors.New("--gateway cannot be used with --use-exit")
		}

		if c.Anchor() && c.Served().Gateway && c.OverlayIPv4() != "" {
			return errors.New(
				"--gateway cannot be used with --ipv4: gateway mode does not answer on its own overlay address; " +
					"pass --no-ipv4")
		}
	}

	if err := ValidateTaints(c.Taints); err != nil {
		return err
	}

	if c.NeedsTUN() && c.TUNName != "" {
		if err := ValidateTUNName(c.TUNName, runtime.GOOS); err != nil {
			return err
		}
	}

	if err := c.Export.Validate(); err != nil {
		return err
	}

	if _, err := ParseCredRenewalLead(c.CredRenewalLead); err != nil {
		return err
	}

	if err := c.RateLimit.Validate(); err != nil {
		return err
	}

	if err := c.CryptoGate.Validate(); err != nil {
		return err
	}

	if c.DNSListen != "" {
		if _, err := ValidateDNSListen(c.DNSListen); err != nil {
			return err
		}
	}

	if err := c.Data.Validate(); err != nil {
		return err
	}

	if c.Anchor() && c.Served().Gateway && c.DataEnabled() && c.Data != nil && c.Data.S3Listen != "" {
		if overlayPort, _, err := ValidateS3Listen(c.Data.S3Listen); err == nil && overlayPort > 0 {
			return errors.New(
				"--gateway cannot be used with --s3-listen overlay:<port>: gateway mode refuses overlay traffic addressed to this anchor; " +
					"bind a host/loopback IP or pass --no-gateway")
		}
	}

	if ip := c.OverlayIPv4(); ip != "" {
		if _, err := ParseOverlayIPv4(ip); err != nil {
			return err
		}
	}

	if _, err := ValidateProxies(c.Proxies); err != nil {
		return err
	}

	fallbackAfter, err := c.validateFallback()
	if err != nil {
		return err
	}

	if c.Uplink != "" {
		spec, err := ParseUplinkSpec(c.Uplink)
		if err != nil {
			return err
		}

		// conflux's rule rather than anchor's: a descriptor is adopted from whatever
		// started the daemon, and what starts anchord here is conflux's supervisor, which
		// hands it none.
		if spec.FD >= 0 {
			return fmt.Errorf(
				"uplink %q adopts a descriptor, and conflux's supervisor starts anchord with none to adopt; "+
					"name the device instead, such as /dev/ttyUSB0:115200", c.Uplink)
		}

		// anchor refuses the pair rather than ignoring the port, and it is right to:
		// a link binds no socket, so a port names nothing. Caught here so the message
		// can name both conflux flags instead of arriving from a child process.
		if c.Port != 0 {
			return fmt.Errorf(
				"a port and an uplink are set together: an uplink carries layer 1 over %s and binds no socket, "+
					"so there is no port to choose; --no-port forgets the one kept",
				c.Uplink)
		}

		// Only an explicit yes, which is anchor's own rule and its reason: a machine
		// configured once and later moved onto a cable would otherwise stop starting
		// for a default nobody chose. --lan-discovery no and the unset auto are both
		// accepted here, and anchor turns the probe off beside an uplink either way.
		if c.LANDiscovery != nil && *c.LANDiscovery {
			return fmt.Errorf(
				"--lan-discovery yes and an uplink are set together: an uplink carries layer 1 over %s, "+
					"so there is no host network to probe and nothing on a cable to answer",
				c.Uplink)
		}

		// validateFallback already requires FallbackListen whenever Domain, Cert, Key,
		// Path or Advertise is set, so checking Listen, Peers and After covers all of them.
		if c.FallbackListen != "" || len(c.FallbackPeers) > 0 || fallbackAfter > 0 {
			return fmt.Errorf(
				"stream fallback and an uplink are set together: an uplink carries layer 1 over %s "+
					"and binds no host network socket; clear fallback settings (--no-fallback-listen, --no-fallback-peers, --no-fallback-after) before moving onto a link",
				c.Uplink)
		}
	}

	if err := ValidatePeers(c.Peers); err != nil {
		return err
	}

	// Empty is the default, which is https. Anything else every enrolment and renewal is sent
	// to, so one that could reach nothing is refused here, for good, rather than retried.
	if c.APIBaseURL != "" {
		if err := CheckAPIURL(c.APIBaseURL); err != nil {
			return fmt.Errorf("apiBaseUrl (--api): %w", err)
		}
	}

	return ValidateSubnets(c.Subnets, c.Taints)
}

func (c *Config) validateFallback() (time.Duration, error) {
	if err := ValidateFallbackPeers(c.FallbackPeers); err != nil {
		return 0, err
	}

	if c.FallbackListen != "" {
		if err := ValidateFallbackListen(c.FallbackListen); err != nil {
			return 0, err
		}
	}

	hasCert := c.FallbackCert != ""
	hasKey := c.FallbackKey != ""
	if (hasCert || hasKey) && c.FallbackListen == "" {
		return 0, errors.New("--fallback-cert and --fallback-key require --fallback-listen")
	}

	if hasCert != hasKey {
		return 0, errors.New("--fallback-cert and --fallback-key must be set together")
	}

	if c.FallbackDomain != "" {
		if c.FallbackListen == "" {
			return 0, errors.New("--fallback-domain requires --fallback-listen")
		}

		if hasCert || hasKey {
			return 0, errors.New("--fallback-domain and --fallback-cert/--fallback-key are alternatives; keep one with --no-fallback-domain or --no-fallback-cert")
		}

		if err := ValidateFallbackDomain(c.FallbackDomain); err != nil {
			return 0, err
		}
	}

	if c.FallbackPath != "" {
		if c.FallbackListen == "" {
			return 0, errors.New("--fallback-path requires --fallback-listen")
		}

		if err := ValidateFallbackPath(c.FallbackPath); err != nil {
			return 0, err
		}
	}

	if len(c.FallbackAdvertise) > 0 {
		if c.FallbackListen == "" {
			return 0, errors.New("--fallback-advertise requires --fallback-listen")
		}

		if err := ValidateFallbackAdvertise(c.FallbackAdvertise); err != nil {
			return 0, err
		}
	}

	return parseFallbackAfter(c.FallbackAfter)
}

// Load reads the operator's intent. A missing file is fs.ErrNotExist and means
// "this machine has never been configured", which several callers treat as a state
// rather than a failure.
func Load(d paths.Dirs) (*Config, error) {
	c, _, err := LoadBytes(d)

	return c, err
}

// LoadBytes is Load, and the bytes it read: what the supervisor's start hands Canonical, so
// the file is read once.
func LoadBytes(d paths.Dirs) (*Config, []byte, error) {
	b, err := os.ReadFile(d.ConfigFile())
	if err != nil {
		return nil, nil, err
	}

	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", d.ConfigFile(), err)
	}

	if c.Version > ConfigVersion {
		return nil, nil, fmt.Errorf(
			"%s was written by a newer conflux (config version %d, this build understands %d)",
			d.ConfigFile(), c.Version, ConfigVersion)
	}

	return &c, b, nil
}

// Save writes it, atomically and 0600. Every caller holds d's lock: the supervisor
// rewrites the file in its own form as it starts (Canonical), and must not write back what
// a command has just replaced.
func Save(d paths.Dirs, c *Config) error {
	c.UpdatedAt = time.Now().UTC().Truncate(time.Second)

	if c.CreatedAt.IsZero() {
		c.CreatedAt = c.UpdatedAt
	}

	b, err := encodeConfig(c)
	if err != nil {
		return err
	}

	return WriteFileAtomic(d.ConfigFile(), b, 0o600)
}

// encodeConfig is c in the form conflux writes it.
func encodeConfig(c *Config) ([]byte, error) {
	c.Version = ConfigVersion

	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}

	return append(b, '\n'), nil
}
