package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Anchor's bounds for local rate limits and inline crypto gates (internal/proto).
const (
	MaxRateLimitValue       = 10_000_000
	MaxCryptoGateAllowPorts = 32
	MaxCryptoGateTaints     = 16
)

var (
	broadcastV4 = netip.MustParseAddr("255.255.255.255")
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

// RateLimit holds local per-identity L3 rate limits passed to `anchorctl start`.
// Zero disables a dimension; at least one dimension must be positive.
type RateLimit struct {
	PacketsPerSec  uint32 `json:"packetsPerSec,omitempty"`
	NewFlowsPerSec uint32 `json:"newFlowsPerSec,omitempty"`
	SYNsPerSec     uint32 `json:"synsPerSec,omitempty"`
}

var rateLimitNames = map[string]string{
	"packetsPerSec":  "packetsPerSec",
	"newFlowsPerSec": "newFlowsPerSec",
	"synsPerSec":     "synsPerSec",
}

// UnmarshalJSON decodes RateLimit strictly, refusing unknown or duplicate fields.
func (r *RateLimit) UnmarshalJSON(b []byte) error {
	fields, err := protoFields(b, rateLimitNames, "")
	if err != nil {
		return fmt.Errorf("rateLimit: %w", err)
	}

	*r = RateLimit{}

	for name, raw := range fields {
		var err error

		switch name {
		case "packetsPerSec":
			err = json.Unmarshal(raw, &r.PacketsPerSec)
		case "newFlowsPerSec":
			err = json.Unmarshal(raw, &r.NewFlowsPerSec)
		case "synsPerSec":
			err = json.Unmarshal(raw, &r.SYNsPerSec)
		}

		if err != nil {
			return fmt.Errorf("rateLimit.%s: %w", name, err)
		}
	}

	return nil
}

// Validate checks RateLimit against anchor's internal/proto bounds.
func (r *RateLimit) Validate() error {
	if r == nil {
		return nil
	}

	if r.PacketsPerSec == 0 && r.NewFlowsPerSec == 0 && r.SYNsPerSec == 0 {
		return errors.New("rateLimit requires at least one of packetsPerSec, newFlowsPerSec, or synsPerSec > 0")
	}

	for _, f := range [3]struct {
		name string
		v    uint32
	}{
		{"packetsPerSec", r.PacketsPerSec},
		{"newFlowsPerSec", r.NewFlowsPerSec},
		{"synsPerSec", r.SYNsPerSec},
	} {
		if f.v > MaxRateLimitValue {
			return fmt.Errorf("rateLimit.%s %d exceeds limit %d", f.name, f.v, MaxRateLimitValue)
		}
	}

	return nil
}

// CryptoGate holds a local inline cryptographic policy gate passed to `anchorctl start`.
type CryptoGate struct {
	Mode          string   `json:"mode"`
	DenyPlaintext bool     `json:"denyPlaintext,omitempty"`
	MinTLSVersion string   `json:"minTlsVersion,omitempty"`
	RequirePQC    bool     `json:"requirePqc,omitempty"`
	UnknownAction string   `json:"unknownAction,omitempty"`
	ExemptDNS     bool     `json:"exemptDns,omitempty"`
	AllowPorts    []uint32 `json:"allowPorts,omitempty"`
	MatchTaints   []string `json:"matchTaints,omitempty"`
}

var cryptoGateNames = map[string]string{
	"mode":          "mode",
	"denyPlaintext": "denyPlaintext",
	"minTlsVersion": "minTlsVersion",
	"requirePqc":    "requirePqc",
	"unknownAction": "unknownAction",
	"exemptDns":     "exemptDns",
	"allowPorts":    "allowPorts",
	"matchTaints":   "matchTaints",
}

// UnmarshalJSON decodes CryptoGate strictly, refusing unknown or duplicate fields.
func (g *CryptoGate) UnmarshalJSON(b []byte) error {
	fields, err := protoFields(b, cryptoGateNames, "")
	if err != nil {
		return fmt.Errorf("cryptoGate: %w", err)
	}

	*g = CryptoGate{}

	for name, raw := range fields {
		var err error

		switch name {
		case "mode":
			err = json.Unmarshal(raw, &g.Mode)
		case "denyPlaintext":
			err = json.Unmarshal(raw, &g.DenyPlaintext)
		case "minTlsVersion":
			err = json.Unmarshal(raw, &g.MinTLSVersion)
		case "requirePqc":
			err = json.Unmarshal(raw, &g.RequirePQC)
		case "unknownAction":
			err = json.Unmarshal(raw, &g.UnknownAction)
		case "exemptDns":
			err = json.Unmarshal(raw, &g.ExemptDNS)
		case "allowPorts":
			err = json.Unmarshal(raw, &g.AllowPorts)
		case "matchTaints":
			err = json.Unmarshal(raw, &g.MatchTaints)
		}

		if err != nil {
			return fmt.Errorf("cryptoGate.%s: %w", name, err)
		}
	}

	return nil
}

// Validate checks CryptoGate against anchor's cmd/anchorctl/cryptogate.go and internal/proto rules.
func (g *CryptoGate) Validate() error {
	if g == nil {
		return nil
	}

	mode := strings.ToLower(strings.TrimSpace(g.Mode))
	switch mode {
	case "audit", "enforce":
	default:
		return fmt.Errorf("cryptoGate.mode %q must be audit or enforce", g.Mode)
	}

	minTLS := strings.ToLower(strings.TrimSpace(g.MinTLSVersion))
	switch minTLS {
	case "", "none", "0", "1.2", "tls1.2", "tls12", "0x0303", "1.3", "tls1.3", "tls13", "0x0304":
	default:
		return fmt.Errorf("cryptoGate.minTlsVersion %q must be none, 1.2, or 1.3", g.MinTLSVersion)
	}

	unknown := strings.ToLower(strings.TrimSpace(g.UnknownAction))
	switch unknown {
	case "", "allow", "deny":
	default:
		return fmt.Errorf("cryptoGate.unknownAction %q must be allow or deny", g.UnknownAction)
	}

	minTLSActive := minTLS != "" && minTLS != "none" && minTLS != "0"
	if !g.DenyPlaintext && !minTLSActive && !g.RequirePQC && unknown != "deny" {
		return errors.New("cryptoGate requires at least one constraint (denyPlaintext, minTlsVersion, requirePqc, or unknownAction=deny)")
	}

	if len(g.AllowPorts) > MaxCryptoGateAllowPorts {
		return fmt.Errorf("cryptoGate.allowPorts has %d entries, exceeding limit %d", len(g.AllowPorts), MaxCryptoGateAllowPorts)
	}

	seen := make(map[uint32]bool, len(g.AllowPorts))
	for _, p := range g.AllowPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("cryptoGate.allowPorts entry %d must be 1..65535", p)
		}

		if seen[p] {
			return fmt.Errorf("cryptoGate.allowPorts lists port %d twice", p)
		}

		seen[p] = true
	}

	if len(g.MatchTaints) > MaxCryptoGateTaints {
		return fmt.Errorf("cryptoGate.matchTaints has %d entries, exceeding limit %d", len(g.MatchTaints), MaxCryptoGateTaints)
	}

	for i, t := range g.MatchTaints {
		if err := ValidateTaint(t); err != nil {
			return fmt.Errorf("cryptoGate.matchTaints[%d]: %w", i, err)
		}

		if slices.Contains(g.MatchTaints[:i], t) {
			return fmt.Errorf("cryptoGate.matchTaints lists %q twice", t)
		}
	}

	return nil
}

// ValidateDNSListen validates a local DNS stub listener address ("ip:port"), matching
// anchor/internal/dnsspec.ValidateListen (loopback, RFC 1918, ULA, or CGNAT unicast
// only) plus conflux's extra rule rejecting port 0 (requiring 1..65535).
func ValidateDNSListen(raw string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("dnsListen %q must be ip:port: %w", raw, err)
	}

	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("dnsListen %q port must be 1..65535", raw)
	}

	addr := ap.Addr()
	if addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr == broadcastV4 {
		return netip.AddrPort{}, fmt.Errorf("dnsListen %q address not permitted", raw)
	}

	if !addr.IsLoopback() && !addr.IsPrivate() && !cgnatPrefix.Contains(addr) {
		return netip.AddrPort{}, fmt.Errorf("dnsListen %q must bind a loopback or private unicast address", raw)
	}

	return ap, nil
}

// DNSListenPort returns the UDP port of a valid dnsListen address, or 0 if empty/invalid.
func DNSListenPort(raw string) int {
	if raw == "" {
		return 0
	}

	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return 0
	}

	return int(ap.Port())
}

// ParseCredRenewalLead validates an optional credRenewalLead duration (>= 0).
func ParseCredRenewalLead(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}

	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("credRenewalLead %q is not a duration: %w", raw, err)
	}

	if d < 0 {
		return 0, fmt.Errorf("credRenewalLead %q must not be negative", raw)
	}

	return d, nil
}
