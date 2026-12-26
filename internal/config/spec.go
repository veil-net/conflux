package config

import (
	"encoding/base32"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxTaints and MaxTaintName mirror anchor's own limits (internal/realm/taint.go).
const (
	MaxTaints    = 32
	MaxTaintName = 64
)

// ValidateTaint applies anchor's rule and one of conflux's own.
//
// Anchor's: 1..64 bytes of UTF-8 in which every character prints and none is a space,
// in any script -- a no-break or zero-width space hides as well as an ASCII one -- and
// neither '@' nor '+', which bind a served network to compartments (SPEC@a+b). The API
// refuses the same names. Conflux's addition is the comma: `--taint a,b` reads as two
// compartments and would be asked for as one named "a,b", and a subnet binding naming
// it could not be written inside the comma-separated -serve-subnets.
func ValidateTaint(name string) error {
	if name == "" {
		return fmt.Errorf("taint is empty")
	}

	if len(name) > MaxTaintName {
		return fmt.Errorf("taint %q is %d bytes and the limit is %d", name, len(name), MaxTaintName)
	}

	if !utf8.ValidString(name) {
		return fmt.Errorf("taint %q is not UTF-8", name)
	}

	for _, r := range name {
		switch {
		case r == ',':
			return fmt.Errorf(
				"taint %q contains a comma; for two compartments, use --taint twice", name)
		case r == '@' || r == '+':
			return fmt.Errorf("taint %q has %q, which binds a served network to compartments (SUBNET@a+b)", name, r)
		case unicode.IsSpace(r) || !unicode.IsGraphic(r):
			return fmt.Errorf("taint %q has a space or a character that does not print, %U", name, r)
		}
	}

	return nil
}

// ValidateTaints checks a whole set against anchor's ceiling as well as each name.
//
// A repeated name is not refused: anchor derives one tag per name and collapses
// duplicates, so a set that names one compartment twice names it once.
func ValidateTaints(names []string) error {
	if len(names) > MaxTaints {
		return fmt.Errorf("%d taints, and anchor allows %d", len(names), MaxTaints)
	}

	for _, t := range names {
		if err := ValidateTaint(t); err != nil {
			return err
		}
	}

	return nil
}

// Bounds on per-proxy ACL selectors (anchor/internal/proxyspec).
const (
	MaxProxyAllowPeers  = 256
	MaxProxyAllowRealms = 64
	MaxProxyAllowTaints = MaxTaints
)

// ProxySpec is one published service: an overlay port, a network, the host
// address conflux's anchor dials when a connection arrives on it, and optional
// ACL allowlists and HAProxy PROXY protocol v2 TLV forwarding.
type ProxySpec struct {
	Port        int
	Network     string // "tcp" or "udp"
	Backend     string // host:port, dialled fresh per connection
	AllowPeers  []string
	AllowRealms []string
	AllowTaints []string
	ProxyV2     bool
}

// String renders the spec in the form anchorctl's -serve-proxy takes.
func (s ProxySpec) String() string {
	var b strings.Builder
	if s.Network == "tcp" {
		fmt.Fprintf(&b, "%d=%s", s.Port, s.Backend)
	} else {
		fmt.Fprintf(&b, "%d/%s=%s", s.Port, s.Network, s.Backend)
	}

	if len(s.AllowPeers) > 0 {
		b.WriteString(";allow-peer=")
		b.WriteString(strings.Join(s.AllowPeers, ","))
	}

	if len(s.AllowRealms) > 0 {
		b.WriteString(";allow-realm=")
		b.WriteString(strings.Join(s.AllowRealms, ","))
	}

	if len(s.AllowTaints) > 0 {
		b.WriteString(";allow-taint=")
		b.WriteString(strings.Join(s.AllowTaints, ","))
	}

	if s.ProxyV2 {
		b.WriteString(";proxy-v2")
	}

	return b.String()
}

// ParseProxySpec reads
// OVERLAYPORT[/NETWORK]=BACKEND[;allow-peer=ID,...][;allow-realm=REALMID,...][;allow-taint=NAME,...][;proxy-v2[=bool]].
//
// Parsed here as well as in anchorctl deliberately: the same grammar checked twice
// is the difference between "conflux: 8080/tpc is not tcp or udp, at your shell"
// and a refusal from a daemon about a field the operator did not know they wrote.
// Cut on the first "=" so an IPv6 backend needs no escaping.
func ParseProxySpec(spec string) (ProxySpec, error) {
	key, value, ok := strings.Cut(spec, "=")
	if !ok {
		return ProxySpec{}, fmt.Errorf(
			"%q is not PORT[/NETWORK]=BACKEND, for example 8080=127.0.0.1:3000 or 53/udp=127.0.0.1:53", spec)
	}

	network := "tcp"

	if portText, netText, split := strings.Cut(strings.TrimSpace(key), "/"); split {
		key = strings.TrimSpace(portText)
		network = strings.ToLower(strings.TrimSpace(netText))

		if network != "tcp" && network != "udp" {
			return ProxySpec{}, fmt.Errorf("%q: %q is not tcp or udp", spec, network)
		}
	}

	port, err := strconv.Atoi(strings.TrimSpace(key))
	if err != nil || port < 1 || port > 65535 {
		return ProxySpec{}, fmt.Errorf("%q: %q is not an overlay port (1-65535)", spec, strings.TrimSpace(key))
	}

	value = strings.TrimSpace(value)
	backendPart, optsPart, hasOpts := strings.Cut(value, ";")

	backend := strings.TrimSpace(backendPart)
	if backend == "" {
		return ProxySpec{}, fmt.Errorf("%q: no backend after the %q", spec, "=")
	}

	// SplitHostPort rather than a colon count, so "[::1]:5432" is one address and
	// not a parse accident, and nothing further: anchor dials the backend fresh per
	// connection, so a name that does not resolve yet, or a named port, is legitimate.
	if _, _, err := net.SplitHostPort(backend); err != nil {
		return ProxySpec{}, fmt.Errorf("%q: backend %q is not host:port: %w", spec, backend, err)
	}

	out := ProxySpec{Port: port, Network: network, Backend: backend}
	if !hasOpts {
		return out, nil
	}

	for rawOpt := range strings.SplitSeq(optsPart, ";") {
		opt := strings.TrimSpace(rawOpt)
		if opt == "" {
			return ProxySpec{}, fmt.Errorf("%q: empty option segment", spec)
		}

		optKey, optVal, hasVal := strings.Cut(opt, "=")
		optKey = strings.ToLower(strings.TrimSpace(optKey))
		optVal = strings.TrimSpace(optVal)

		switch optKey {
		case "proxy-v2":
			if !hasVal {
				out.ProxyV2 = true
			} else {
				switch strings.ToLower(optVal) {
				case "true", "1", "yes":
					out.ProxyV2 = true
				case "false", "0", "no":
					out.ProxyV2 = false
				default:
					return ProxySpec{}, fmt.Errorf("%q: invalid proxy-v2 value %q", spec, optVal)
				}
			}
		case "allow-peer":
			list, err := parseProxyAllowList(spec, "allow-peer", optVal, hasVal, MaxProxyAllowPeers, out.AllowPeers, func(item string) (string, error) {
				decoded, err := validatePrefixedID(item, anchorIDPrefix, "AnchorID")
				if err != nil {
					return "", err
				}

				if decoded == ([32]byte{}) {
					return "", fmt.Errorf("%q must not be zero", item)
				}

				return strings.ToLower(item), nil
			})
			if err != nil {
				return ProxySpec{}, err
			}

			out.AllowPeers = list
		case "allow-realm":
			list, err := parseProxyAllowList(spec, "allow-realm", optVal, hasVal, MaxProxyAllowRealms, out.AllowRealms, func(item string) (string, error) {
				decoded, err := validatePrefixedID(item, realmIDPrefix, "RealmID")
				if err != nil {
					return "", err
				}

				if decoded == ([32]byte{}) {
					return "", fmt.Errorf("%q must not be zero", item)
				}

				return strings.ToLower(item), nil
			})
			if err != nil {
				return ProxySpec{}, err
			}

			out.AllowRealms = list
		case "allow-taint":
			list, err := parseProxyAllowList(spec, "allow-taint", optVal, hasVal, MaxProxyAllowTaints, out.AllowTaints, func(item string) (string, error) {
				if err := ValidateTaint(item); err != nil {
					return "", err
				}

				return item, nil
			})
			if err != nil {
				return ProxySpec{}, err
			}

			out.AllowTaints = list
		default:
			return ProxySpec{}, fmt.Errorf("%q: unknown option %q", spec, optKey)
		}
	}

	if out.ProxyV2 && out.Network != "tcp" {
		return ProxySpec{}, fmt.Errorf("%q: proxy-v2 is only supported for tcp proxies", spec)
	}

	return out, nil
}

func parseProxyAllowList(spec, name, optVal string, hasVal bool, limit int, dst []string, check func(string) (string, error)) ([]string, error) {
	if !hasVal || optVal == "" {
		return nil, fmt.Errorf("%q: %s requires at least one entry", spec, name)
	}

	for part := range strings.SplitSeq(optVal, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			return nil, fmt.Errorf("%q: empty entry in %s", spec, name)
		}

		canon, err := check(item)
		if err != nil {
			return nil, fmt.Errorf("%q: %s %q: %w", spec, name, item, err)
		}

		if !slices.Contains(dst, canon) {
			dst = append(dst, canon)
		}

		if len(dst) > limit {
			return nil, fmt.Errorf("%q: %s exceeds limit %d", spec, name, limit)
		}
	}

	return dst, nil
}

// ValidateProxies parses every spec and refuses a repeated overlay port and network,
// which anchor refuses at start when the second listener finds the port taken.
func ValidateProxies(specs []string) ([]ProxySpec, error) {
	type proxyKey struct {
		port    int
		network string
	}

	out := make([]ProxySpec, 0, len(specs))
	seen := make(map[proxyKey]struct{}, len(specs))

	for _, s := range specs {
		spec, err := ParseProxySpec(s)
		if err != nil {
			return nil, err
		}

		key := proxyKey{port: spec.Port, network: spec.Network}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("overlay port %d/%s is given twice", spec.Port, spec.Network)
		}

		seen[key] = struct{}{}

		out = append(out, spec)
	}

	return out, nil
}

// ParseOverlayIPv4 reads this machine's IPv4 the way anchord does: an address, which
// is a /32, or an address and the length of the range routed into the tunnel.
//
// Any global unicast address a host could send from works: anchor encapsulates IPv4
// packets inside IPv6 across the overlay (anchor's docs/ipv4.md). Refused are the ones
// anchor refuses -- not IPv4, not global unicast, or a /0 that would route the whole
// IPv4 internet into the tunnel.
func ParseOverlayIPv4(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		addr, aerr := netip.ParseAddr(s)
		if aerr != nil || !addr.Is4() {
			return netip.Prefix{}, fmt.Errorf(
				"%q is not an IPv4 address or prefix, for example 10.128.0.7 or 10.128.0.7/24", s)
		}

		p = netip.PrefixFrom(addr, 32)
	}

	switch {
	case !p.Addr().Is4():
		return netip.Prefix{}, fmt.Errorf("%s is IPv6: the overlay derives this machine's IPv6 from its identity, and this is for IPv4", s)
	case !p.Addr().IsGlobalUnicast():
		return netip.Prefix{}, fmt.Errorf(
			"%s is not a unicast address a host sends from: loopback, link-local, multicast and broadcast are refused", s)
	case p.Bits() == 0:
		return netip.Prefix{}, fmt.Errorf("%s would route the whole IPv4 internet into the tunnel, which is what --use-exit is for", s)
	}

	return p, nil
}

// UplinkSpec names the link layer 1 runs over instead of a UDP socket.
//
// Two forms, and the split is exactly "is the device already open": a descriptor
// this machine's supervisor was handed, or a device conflux's anchor opens itself.
type UplinkSpec struct {
	// FD is the descriptor to adopt, or -1 when Path names the device instead.
	FD int

	// Path is the device to open. Empty when FD is set.
	Path string

	// Baud is the line speed to set, or zero to leave the line as it is.
	Baud int
}

// String renders the spec in the form anchorctl's -uplink takes, so a round trip
// through conflux.json gives back the same link.
func (s UplinkSpec) String() string {
	switch {
	case s.FD >= 0:
		return "fd:" + strconv.Itoa(s.FD)
	case s.Baud > 0:
		return s.Path + ":" + strconv.Itoa(s.Baud)
	default:
		return s.Path
	}
}

// ParseUplinkSpec reads fd:N, a device path, or a device path and a line speed.
//
// The grammar is anchor's (internal/uplink/spec.go) and is checked here as well for
// the same reason the proxy grammar is: a speed written where a device belongs
// should be refused at the shell that typed it, not by a daemon three layers down
// reporting on a field the operator never saw.
func ParseUplinkSpec(spec string) (UplinkSpec, error) {
	out := UplinkSpec{FD: -1}

	spec = strings.TrimSpace(spec)
	if spec == "" {
		return out, fmt.Errorf("an uplink needs a descriptor or a device, for example /dev/ttyUSB0:115200 or fd:3")
	}

	if rest, ok := strings.CutPrefix(spec, "fd:"); ok {
		fd, err := strconv.Atoi(rest)
		if err != nil || fd < 0 {
			return out, fmt.Errorf("%q: %q is not a descriptor", spec, rest)
		}

		out.FD = fd

		return out, nil
	}

	// A trailing ":digits" is a line speed. Split from the right, so a device whose
	// own path holds a colon still parses.
	if at := strings.LastIndex(spec, ":"); at >= 0 {
		if baud, err := strconv.Atoi(spec[at+1:]); err == nil {
			if baud <= 0 {
				return out, fmt.Errorf("%q: %d is not a line speed", spec, baud)
			}

			out.Path, out.Baud = spec[:at], baud

			if out.Path == "" {
				return out, fmt.Errorf("%q names a speed and no device", spec)
			}

			return out, nil
		}
	}

	out.Path = spec

	return out, nil
}

// SlowUplinkBaud is the line speed below which a realm handshake stops fitting
// inside anchor's sixty-second idle timeout.
//
// A full TLS 1.3 exchange with ML-DSA certificates in both directions, plus the
// post-handshake proof and the credential chain, is twenty to thirty kilobytes --
// about twenty-five seconds at 9600 baud, and longer than the timeout below it.
// Refusing would be wrong, since the number is a rate and not a limit, so this only
// decides whether conflux says something first.
const SlowUplinkBaud = 19200

// ValidatePeer applies anchor's bootstrap grammar, minus the resolving.
//
// Anchor's is discovery.ParseEntry: "host:port", or "anchorxxx@host:port" when the
// anchor expected to answer is known. Naming it is optional -- the handshake
// establishes who answered regardless -- and what it buys is that some other anchor
// listening at that address says nothing.
//
// Anchor skips an entry it cannot parse, with a warning nobody at the terminal sees;
// refusing it here is conflux's choice, because a bootstrap list that silently lost an
// entry is a machine that silently fails to join.
//
// What this deliberately does not do is resolve the name. Anchor resolves it again at
// the start of every bootstrap round; doing it here as well would make `conflux up`
// fail on a machine whose resolver is not up yet, for a peer the anchor would resolve
// perfectly well a round later. The shape is conflux's to check, the address is
// anchor's.
//
// The comma is refused because -peers is a comma-separated flag, so a comma inside
// one entry silently becomes two.
func ValidatePeer(entry string) error {
	if entry == "" {
		return fmt.Errorf("peer is empty")
	}

	if strings.Contains(entry, ",") {
		return fmt.Errorf(
			"peer %q contains a comma, which would split it into two entries; use --peers twice instead", entry)
	}

	rest := entry

	if at := strings.LastIndex(rest, "@"); at >= 0 {
		if err := ValidateAnchorID(rest[:at]); err != nil {
			return fmt.Errorf("peer %q: %w", entry, err)
		}

		rest = rest[at+1:]
	}

	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		return fmt.Errorf("peer %q is not host:port, for example genesis.veilnet.com.au:4700", entry)
	}

	if host == "" {
		return fmt.Errorf("peer %q names a port and no host", entry)
	}

	// The way netip reads a port once anchor has resolved the host: decimal, 16 bits.
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("peer %q: %q is not a port", entry, port)
	}

	return nil
}

// ValidatePeers checks a whole bootstrap list. A repeated entry is not refused:
// anchor dials each address once however many times it is named.
func ValidatePeers(peers []string) error {
	for _, p := range peers {
		if err := ValidatePeer(p); err != nil {
			return err
		}
	}

	return nil
}

// anchorIDPrefix, realmIDPrefix, and anchorIDEncoding are how anchor spells an AnchorID
// and RealmID (internal/id): the prefix, then 32 bytes in unpadded lower-case base32.
const (
	anchorIDPrefix     = "anchor"
	realmIDPrefix      = "realm"
	anchorIDPayloadLen = 52 // base32.NoPadding encoded length of 32 bytes
)

var anchorIDEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// ValidateAnchorID accepts exactly what anchor's id.Parse does, case included: one
// spelling per identifier, so a last character setting bits past the 256 the payload
// holds -- which the decoder alone ignores -- is refused.
func ValidateAnchorID(s string) error {
	_, err := validatePrefixedID(s, anchorIDPrefix, "AnchorID")

	return err
}

// ValidateRealmID accepts exactly what anchor's id.ParseRealm does.
func ValidateRealmID(s string) error {
	_, err := validatePrefixedID(s, realmIDPrefix, "RealmID")

	return err
}

func validatePrefixedID(s, prefix, kind string) ([32]byte, error) {
	if len(s) != len(prefix)+anchorIDPayloadLen ||
		!strings.EqualFold(s[:len(prefix)], prefix) {
		return [32]byte{}, fmt.Errorf("%q is not a %s, which is %q and 52 base32 characters", s, kind, prefix)
	}

	var payload [anchorIDPayloadLen]byte
	for i := range anchorIDPayloadLen {
		c := s[len(prefix)+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}

		payload[i] = c
	}

	var decoded [32]byte
	n, err := anchorIDEncoding.Decode(decoded[:], payload[:])
	if err != nil || n != 32 {
		return [32]byte{}, fmt.Errorf("%q is not a %s, which is %q and 52 base32 characters", s, kind, prefix)
	}

	var reencoded [anchorIDPayloadLen]byte
	anchorIDEncoding.Encode(reencoded[:], decoded[:])

	if reencoded != payload {
		return [32]byte{}, fmt.Errorf("%q is not a %s, which is %q and 52 base32 characters", s, kind, prefix)
	}

	return decoded, nil
}

// privateNetworks is anchor's list of what a subnet router may offer
// (internal/hostnet): RFC 1918, carrier-grade NAT, and unique local IPv6.
var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// Anchor's bounds on a served list (internal/proto): as many entries as one route
// advertisement holds networks, an entry no longer than any name, and no more
// compartments bound across the list than one advertisement names.
const (
	MaxSubnetEntries = 64
	MaxSubnetEntry   = 255
	MaxBoundTaints   = 16
)

// AllSubnets is the entry that serves every private network the host is attached to,
// on every interface (anchor's hostnet.AllNetworks).
const AllSubnets = "*"

// splitBinding reads an entry as what it serves and the compartments it is bound to:
// SPEC, or SPEC@a+b. names is nil for an entry bound to none. The last '@' is the one,
// as in anchor, since a taint holds neither '@' nor '+'.
func splitBinding(entry string) (spec string, names []string) {
	i := strings.LastIndexByte(entry, '@')
	if i < 0 {
		return entry, nil
	}

	return entry[:i], strings.Split(entry[i+1:], "+")
}

// ValidateSubnet refuses the entries anchor refuses without looking at the host.
//
// An entry is an interface name, which anchor expands to every private network on
// it; a prefix, which must match an attached private network exactly; or *, every
// private network on every interface. Any of them may be bound to some of this
// machine's compartments as SPEC@a+b, so that only peers in those compartments reach
// it. Whether a network is attached is the host's to answer and anchor's to check at
// start; what can be answered here is a prefix with host bits set, which anchor
// refuses as the off-by-one it is, and one that can never be attached as written:
// outside every private range, or an IPv4 network spelled as IPv6, since anchor finds
// the host's IPv4 networks as IPv4 and compares the entry as it is.
//
// A comma is refused, since -serve-subnets is a comma-separated flag, and so is a
// slash outside a prefix, since no interface name holds one. Whether a binding names
// this machine's own compartments is ValidateSubnets', which knows them.
func ValidateSubnet(entry string) error {
	_, err := validateSubnet(entry)

	return err
}

// validateSubnet is ValidateSubnet, returning the compartments the entry binds to as well,
// so a list is split once.
func validateSubnet(entry string) ([]string, error) {
	if strings.Contains(entry, ",") {
		return nil, fmt.Errorf(
			"subnet %q contains a comma, which would split it into two entries; use --subnet twice instead", entry)
	}

	if len(entry) > MaxSubnetEntry {
		return nil, fmt.Errorf("subnet %q is %d bytes and anchor allows %d", entry, len(entry), MaxSubnetEntry)
	}

	spec, names := splitBinding(entry)
	spec = strings.TrimSpace(spec)

	if names != nil {
		if spec == "" {
			return nil, fmt.Errorf("subnet %q binds nothing: write the network or interface before the @", entry)
		}
		// Counted as written, repeats included, as anchor counts a binding before it
		// derives the set (realm.TaintSetFor).
		if len(names) > MaxTaints {
			return nil, fmt.Errorf("subnet %q names %d taints, and anchor allows %d", entry, len(names), MaxTaints)
		}

		for _, n := range names {
			if err := ValidateTaint(n); err != nil {
				return nil, fmt.Errorf("subnet %q: %w", entry, err)
			}
		}
	}

	if spec == "" {
		return nil, fmt.Errorf("subnet %q is empty", entry)
	}

	if spec == AllSubnets {
		return names, nil
	}

	p, err := netip.ParsePrefix(spec)
	if err != nil {
		if strings.Contains(spec, "/") {
			return nil, fmt.Errorf("subnet %q is neither a prefix nor an interface name: %v", entry, err)
		}

		return names, nil // an interface name
	}

	if masked := p.Masked(); masked != p {
		return nil, fmt.Errorf("subnet %s has host bits set; did you mean %s", entry, masked)
	}

	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return nil, fmt.Errorf("subnet %s is not a private network", entry)
		}

		return nil, fmt.Errorf("subnet %s is an IPv4 network written as IPv6, which anchor never finds attached; write %s",
			entry, netip.PrefixFrom(a.Unmap(), p.Bits()-96))
	}

	for _, r := range privateNetworks {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return names, nil
		}
	}

	return nil, fmt.Errorf(
		"subnet %s is not a private network: anchor forwards private networks only, and reaching the public internet through an anchor is what an exit is for",
		entry)
}

// ValidateSubnets checks a whole served list: each entry, anchor's bounds on the
// list, and that every binding names compartments this machine is in -- anchor
// refuses a network bound to a compartment the anchor is not configured in
// (ErrSubnetTaints) before anything is built. A machine in its realm's default
// compartment has no name to bind to, so it binds nothing.
func ValidateSubnets(entries, taints []string) error {
	if len(entries) > MaxSubnetEntries {
		return fmt.Errorf("%d subnets, and anchor serves at most %d", len(entries), MaxSubnetEntries)
	}

	bound := map[string]bool{}

	for _, e := range entries {
		names, err := validateSubnet(e)
		if err != nil {
			return err
		}

		for _, n := range names {
			if !slices.Contains(taints, n) {
				return fmt.Errorf(
					"subnet %q is bound to %q, which this machine is not in; its taints are %s",
					e, n, describeTaints(taints))
			}

			bound[n] = true
		}
	}

	if len(bound) > MaxBoundTaints {
		return fmt.Errorf("subnets are bound to %d compartments, and anchor allows %d", len(bound), MaxBoundTaints)
	}

	return nil
}

func describeTaints(taints []string) string {
	if len(taints) == 0 {
		return "none (the realm's default compartment)"
	}

	return strings.Join(taints, ", ")
}

// linuxTUNName is anchor's ifaceName (internal/hostsetup/router.go, `^[A-Za-z0-9_.+@-]{1,15}$`):
// what Linux names an interface, less anything a rule would have to quote. A loop rather
// than the expression, which would link regexp into every build for this one check.
func linuxTUNName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, c := range []byte(name) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '_', c == '.', c == '+', c == '@', c == '-':
		default:
			return false
		}
	}

	return true
}

// ValidateTUNName refuses an interface name the platform will not give anchor, which it
// would otherwise find only when the TUN is made, once a second.
//
// A name is a request: macOS numbers its own utun and the BSDs their own tun, and anchor
// takes what it is given rather than refusing a name it cannot have. What it does refuse
// on Linux is a name a firewall rule cannot match unquoted -- anchor's hostsetup ifaceName:
// 1 to 15 of letters, digits and `_.+@-`, inside what the kernel itself takes -- once the
// TUN routes, for subnets or an exit. Refused here for every TUN, since a member's Subnets
// order can make any of them route while it runs. On macOS, a utun whose number is not one.
func ValidateTUNName(name, goos string) error {
	switch goos {
	case "linux":
		if !linuxTUNName(name) || name == "." || name == ".." {
			return fmt.Errorf("%q cannot name this anchor's interface: on Linux it must be 1 to 15 of "+
				"letters, digits and _ . + @ -, other than . or .. alone", name)
		}
	case "darwin":
		if rest, ok := strings.CutPrefix(name, "utun"); ok && rest != "" {
			if n, err := strconv.Atoi(rest); err != nil || n < 0 {
				return fmt.Errorf("%q is not a utun interface name: macOS names its own, utun with a number", name)
			}
		}
	}

	return nil
}

// ValidateFallbackPeer applies anchor's stream-fallback endpoint grammar
// (internal/fallback/endpoint.go): "anchorID@tls://host:port" or
// "anchorID@https://host[:port][/path]". Every entry names its target anchor so
// knocks stay target-bound behind proxies, and commas are refused because
// anchorctl's -fallback-peers is comma-separated.
func ValidateFallbackPeer(entry string) error {
	if entry == "" {
		return fmt.Errorf("fallback peer is empty")
	}

	if strings.Contains(entry, ",") {
		return fmt.Errorf(
			"fallback peer %q contains a comma, which would split it into two entries; use --fallback-peers twice instead", entry)
	}

	if strings.ContainsAny(entry, " \t\r\n") {
		return fmt.Errorf("fallback peer %q contains whitespace", entry)
	}

	at := strings.IndexByte(entry, '@')
	if at <= 0 {
		return fmt.Errorf("fallback peer %q must name its target anchor as anchorID@tls://host:port or anchorID@https://host[:port][/path]", entry)
	}

	if err := ValidateAnchorID(entry[:at]); err != nil {
		return fmt.Errorf("fallback peer %q: %w", entry, err)
	}

	if _, _, _, _, err := parseFallbackEndpointURL("fallback peer", entry, entry[at+1:]); err != nil {
		return err
	}

	return nil
}

func parseFallbackEndpointURL(kind, raw, rest string) (scheme, host, port, path string, err error) {
	u, err := url.Parse(rest)
	if err != nil {
		return "", "", "", "", fmt.Errorf("%s %q: %w", kind, raw, err)
	}

	if u.User != nil {
		return "", "", "", "", fmt.Errorf("%s %q must not carry userinfo", kind, raw)
	}

	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", "", "", fmt.Errorf("%s %q must not carry a query or fragment", kind, raw)
	}

	host = u.Hostname()
	if host == "" {
		return "", "", "", "", fmt.Errorf("%s %q has no host", kind, raw)
	}

	port = u.Port()
	scheme = strings.ToLower(u.Scheme)

	switch scheme {
	case "tls":
		if u.Path != "" {
			return "", "", "", "", fmt.Errorf("%s %q: tls endpoints take no path", kind, raw)
		}

		if port == "" {
			return "", "", "", "", fmt.Errorf("%s %q: tls endpoints require a port", kind, raw)
		}

		if err := validateFallbackPort(port); err != nil {
			return "", "", "", "", fmt.Errorf("%s %q: %w", kind, raw, err)
		}

		return scheme, host, port, "", nil

	case "https":
		if port == "" {
			port = "443"
		} else if err := validateFallbackPort(port); err != nil {
			return "", "", "", "", fmt.Errorf("%s %q: %w", kind, raw, err)
		}

		path = u.Path
		if path == "" || path == "/" {
			path = "/anchor"
		} else if err := ValidateFallbackPath(path); err != nil {
			return "", "", "", "", fmt.Errorf("%s %q: %w", kind, raw, err)
		}

		return scheme, host, port, path, nil

	default:
		return "", "", "", "", fmt.Errorf("%s %q: scheme must be tls or https", kind, raw)
	}
}

// ValidateFallbackPeers checks a whole stream-fallback peer list.
func ValidateFallbackPeers(peers []string) error {
	for _, p := range peers {
		if err := ValidateFallbackPeer(p); err != nil {
			return err
		}
	}

	return nil
}

func validateFallbackPort(port string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return fmt.Errorf("port %q must be 1-65535", port)
	}

	return nil
}

// ValidateFallbackListen checks a TCP listen address for the stream-fallback
// listener, matching anchor's fallback.ValidateListenAddr (host:port or :port, no
// whitespace, numeric port 0-65535).
func ValidateFallbackListen(addr string) error {
	if strings.ContainsAny(addr, " \t\r\n") {
		return fmt.Errorf("fallbackListen %q must not contain whitespace", addr)
	}

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("fallbackListen %q is not [host]:port (for example :443): %w", addr, err)
	}

	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("fallbackListen %q: port %q must be 0-65535", addr, port)
	}

	return nil
}

// FallbackListenPort parses the TCP port from a fallback listen address, or 0
// when empty, invalid, or port 0 (kernel-picked).
func FallbackListenPort(addr string) int {
	if addr == "" {
		return 0
	}

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}

	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}

	return n
}

// ValidateFallbackDomain checks an ACME domain name, matching anchor's
// fallback.ValidateDomain.
func ValidateFallbackDomain(domain string) error {
	if domain == "" || len(domain) > 253 {
		return fmt.Errorf("invalid fallback ACME domain %q", domain)
	}

	if strings.ContainsAny(domain, " \t\r\n/:*@?") {
		return fmt.Errorf("invalid fallback ACME domain %q", domain)
	}

	if _, err := netip.ParseAddr(domain); err == nil {
		return fmt.Errorf("fallback ACME domain %q must be a DNS name, not an IP address", domain)
	}

	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("fallback ACME domain %q must be a fully qualified DNS name", domain)
	}

	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("invalid label in fallback ACME domain %q", domain)
		}

		for i := range len(lbl) {
			c := lbl[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("invalid character %q in fallback ACME domain %q", c, domain)
			}
		}
	}

	return nil
}

// ValidateFallbackPath checks a Carrier B HTTP path, matching anchor's
// fallback.ValidatePath. Empty is valid and selects anchor's default (/anchor).
func ValidateFallbackPath(p string) error {
	if p == "" {
		return nil
	}

	if p == "/" {
		return fmt.Errorf("fallback path %q is reserved; omit for default /anchor or choose a subpath", p)
	}

	if p[0] != '/' {
		return fmt.Errorf("fallback path %q must start with /", p)
	}

	for i := range len(p) {
		c := p[i]
		if c <= 0x20 || c >= 0x7f || c == '%' || c == '?' || c == '#' {
			return fmt.Errorf("fallback path %q contains invalid character %q", p, c)
		}
	}

	return nil
}

// ValidateFallbackAfter checks a stream-fallback delay duration (non-negative
// Go duration such as "10s"). Empty is valid and selects anchor's default.
func ValidateFallbackAfter(s string) error {
	_, err := parseFallbackAfter(s)

	return err
}

func parseFallbackAfter(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}

	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("fallbackAfter %q is not a duration (for example 10s): %w", s, err)
	}

	if d < 0 {
		return 0, fmt.Errorf("fallbackAfter %q must not be negative", s)
	}

	return d, nil
}

const (
	// Anchor's proto.MaxFallbackEndpoints and proto.MaxFallbackEndpointBytes.
	maxFallbackEndpoints     = 4
	maxFallbackEndpointBytes = 256
)

var (
	// Non-global IPv4 and IPv4-embedding/discard IPv6 ranges refused in gossiped
	// fallback advertisements, matching anchor's internal/fallback/endpoint.go.
	prefixFallbackDiscard = netip.MustParsePrefix("100::/64")        // RFC 6666 discard / fallback placeholder
	prefixIPv4ThisNet     = netip.MustParsePrefix("0.0.0.0/8")       // RFC 1122 "this network"
	prefixIPv4Reserved    = netip.MustParsePrefix("240.0.0.0/4")     // RFC 1112 reserved
	prefixIPv4Translated  = netip.MustParsePrefix("::ffff:0:0:0/96") // RFC 2765 IPv4-translated
	prefixNAT64WellKnown  = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052 well-known NAT64
	prefixNAT64Local      = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215 local-use NAT64
)

// ValidateFallbackAdvertise checks a stream-fallback advertisement list, matching
// anchor's Config.validateFallback and fallback.ValidateGossipURL: either a single
// "none" entry to opt out of gossiping fallback endpoints, or up to 4 unique
// tls://host:port / https://host[:port][/path] URLs (<= 256 bytes canonical) whose
// hosts pass isSpecialGossipHost/isReservedGossipAddr (refusing local, invalid,
// non-unicast, and reserved/special hosts while still allowing private unicast
// addresses such as RFC 1918, CGNAT, and ULA). Commas are refused because anchorctl's
// -fallback-advertise is comma-separated.
func ValidateFallbackAdvertise(entries []string) error {
	if len(entries) == 0 {
		return nil
	}

	var hasNone bool
	for _, raw := range entries {
		if raw == "" {
			return fmt.Errorf("fallback advertise entry is empty")
		}

		if strings.Contains(raw, ",") {
			return fmt.Errorf(
				"fallback advertise %q contains a comma, which would split it into two entries; use --fallback-advertise twice instead", raw)
		}

		if strings.EqualFold(strings.TrimSpace(raw), "none") {
			hasNone = true
		}
	}

	if hasNone {
		if len(entries) != 1 {
			return fmt.Errorf(`fallback advertise: "none" cannot be combined with advertised URLs`)
		}

		return nil
	}

	seen := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		if strings.ContainsAny(raw, " \t\r\n") {
			return fmt.Errorf("fallback advertise %q contains whitespace", raw)
		}

		if strings.Contains(raw, "%") {
			return fmt.Errorf("fallback advertise %q must not contain percent-encoding", raw)
		}

		scheme, host, port, path, err := parseFallbackEndpointURL("fallback advertise", raw, raw)
		if err != nil {
			return err
		}

		if strings.HasSuffix(host, ".") || isSpecialGossipHost(host) {
			return fmt.Errorf("fallback advertise %q targets a local, invalid, or non-unicast host", raw)
		}

		if addr, err := netip.ParseAddr(host); err == nil {
			host = addr.String()
		} else {
			host = strings.ToLower(host)
		}

		var canon string
		if scheme == "tls" {
			canon = "tls://" + net.JoinHostPort(host, port)
		} else {
			h := host
			if strings.Contains(h, ":") {
				h = "[" + h + "]"
			}
			if port != "" && port != "443" {
				h = net.JoinHostPort(host, port)
			}
			canon = "https://" + h + path
		}

		if len(canon) > maxFallbackEndpointBytes {
			return fmt.Errorf("fallback advertise %q exceeds %d bytes", canon, maxFallbackEndpointBytes)
		}

		seen[canon] = struct{}{}
	}

	if len(seen) > maxFallbackEndpoints {
		return fmt.Errorf("fallback advertise: %d unique endpoints, limit is %d", len(seen), maxFallbackEndpoints)
	}

	return nil
}

func isSpecialGossipHost(host string) bool {
	if host == "" || strings.Contains(host, "%") {
		return true
	}

	h := strings.TrimRight(strings.ToLower(host), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}

	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() || isReservedGossipAddr(addr) {
			return true
		}

		return false
	}

	return !isValidGossipDNSName(h)
}

func isReservedGossipAddr(addr netip.Addr) bool {
	if addr.Is4() {
		return prefixIPv4ThisNet.Contains(addr) || prefixIPv4Reserved.Contains(addr)
	}

	if prefixFallbackDiscard.Contains(addr) ||
		prefixIPv4Translated.Contains(addr) ||
		prefixNAT64WellKnown.Contains(addr) ||
		prefixNAT64Local.Contains(addr) {
		return true
	}

	// Deprecated IPv4-compatible IPv6 range ::/96 (e.g. ::127.0.0.1).
	b := addr.As16()
	for i := range 12 {
		if b[i] != 0 {
			return false
		}
	}

	return true
}

func isValidGossipDNSName(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}

	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}

	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}

	tld := labels[len(labels)-1]
	hasAlpha := false
	for i := range len(tld) {
		if tld[i] >= 'a' && tld[i] <= 'z' {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		return false
	}

	if len(labels) <= 4 {
		allInt := true
		for _, lbl := range labels {
			if !isNumericOrHexLabel(lbl) {
				allInt = false
				break
			}
		}
		if allInt {
			return false
		}
	}

	return true
}

func isNumericOrHexLabel(s string) bool {
	if len(s) == 0 {
		return false
	}

	if strings.HasPrefix(s, "0x") && len(s) > 2 {
		for i := 2; i < len(s); i++ {
			c := s[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}

		return true
	}

	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}
