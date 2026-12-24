package cli

import (
	"flag"
	"fmt"
	"strconv"
	"strings"

	"github.com/veil-net/conflux/internal/config"
)

type securityFlags struct {
	credRenewalLead string
	rateLimitPPS    uint
	rateLimitFlows  uint
	rateLimitSYNs   uint
	cryptoMode      string
	cryptoMinTLS    string
	cryptoUnknown   string
	cryptoPorts     string
	cryptoTaints    string
	dnsListen       string
}

// registerSeedSecurity registers security flags that apply to every anchor mode including seed:
// cred-renewal-lead and local per-peer rate limits.
func registerSeedSecurity(fs *flag.FlagSet) *securityFlags {
	s := &securityFlags{}

	fs.StringVar(&s.credRenewalLead, "cred-renewal-lead", "", "renew credential this long before expiry (e.g. 15m)")
	fs.Bool("no-cred-renewal-lead", false, "use the default 2/3-window renewal trigger")

	fs.UintVar(&s.rateLimitPPS, "rate-limit-pps", 0, "local per-peer packets/sec cap (0 = off)")
	fs.UintVar(&s.rateLimitFlows, "rate-limit-flows", 0, "local per-peer new flows/sec cap (0 = off)")
	fs.UintVar(&s.rateLimitSYNs, "rate-limit-syns", 0, "local per-peer TCP SYNs/sec cap (0 = off)")
	fs.Bool("no-rate-limit", false, "clear local per-peer rate limits")

	return s
}

// registerSecurity registers local security, rate-limit, crypto-gate, DNS stub, and
// cred-renewal-lead flags shared by `up` and `proxy`.
func registerSecurity(fs *flag.FlagSet) *securityFlags {
	s := registerSeedSecurity(fs)

	fs.Bool("outbound-only", false, "refuse unsolicited inbound overlay traffic (stateful outbound-only lockdown)")
	fs.Bool("no-outbound-only", false, "disable outbound-only lockdown")

	fs.StringVar(&s.cryptoMode, "crypto-gate-mode", "", "inline crypto gate mode: audit or enforce")
	fs.Bool("crypto-gate-deny-plaintext", false, "deny non-TLS plaintext traffic (crypto gate)")
	fs.StringVar(&s.cryptoMinTLS, "crypto-gate-min-tls", "", "minimum TLS version: none, 1.2, or 1.3 (crypto gate)")
	fs.Bool("crypto-gate-require-pqc", false, "require post-quantum TLS key exchange (crypto gate)")
	fs.StringVar(&s.cryptoUnknown, "crypto-gate-unknown", "", "action for unclassified traffic: allow or deny (crypto gate)")
	fs.Bool("crypto-gate-exempt-dns", false, "exempt DNS from the crypto gate")
	fs.StringVar(&s.cryptoPorts, "crypto-gate-allow-ports", "", "comma-separated TCP/UDP ports exempted by the crypto gate")
	fs.StringVar(&s.cryptoTaints, "crypto-gate-match-taints", "", "comma-separated taints targeted by the crypto gate")
	fs.Bool("no-crypto-gate", false, "disable the local inline crypto gate")

	fs.StringVar(&s.dnsListen, "dns-listen", "", "local DNS stub UDP address (loopback or private unicast ip:port)")
	fs.Bool("no-dns-listen", false, "disable the local DNS stub listener")

	return s
}

func chooseSeedSecurity(cfg *config.Config, typed map[string]bool, s *securityFlags) error {
	switch {
	case typed["cred-renewal-lead"] && typed["no-cred-renewal-lead"]:
		return fmt.Errorf("--cred-renewal-lead and --no-cred-renewal-lead contradict each other")
	case typed["no-cred-renewal-lead"]:
		cfg.CredRenewalLead = ""
	case typed["cred-renewal-lead"]:
		if _, err := config.ParseCredRenewalLead(s.credRenewalLead); err != nil {
			return err
		}

		cfg.CredRenewalLead = s.credRenewalLead
	}

	rlSet := typed["rate-limit-pps"] || typed["rate-limit-flows"] || typed["rate-limit-syns"]
	switch {
	case rlSet && typed["no-rate-limit"]:
		return fmt.Errorf("--rate-limit-* and --no-rate-limit contradict each other")
	case typed["no-rate-limit"]:
		cfg.RateLimit = nil
	case rlSet:
		for _, f := range []struct {
			name string
			val  uint
		}{
			{"--rate-limit-pps", s.rateLimitPPS},
			{"--rate-limit-flows", s.rateLimitFlows},
			{"--rate-limit-syns", s.rateLimitSYNs},
		} {
			if f.val > config.MaxRateLimitValue {
				return fmt.Errorf("%s %d exceeds limit %d", f.name, f.val, config.MaxRateLimitValue)
			}
		}

		rl := &config.RateLimit{
			PacketsPerSec:  uint32(s.rateLimitPPS),
			NewFlowsPerSec: uint32(s.rateLimitFlows),
			SYNsPerSec:     uint32(s.rateLimitSYNs),
		}
		if err := rl.Validate(); err != nil {
			return err
		}

		cfg.RateLimit = rl
	}

	return nil
}

func chooseSecurity(cfg *config.Config, fs *flag.FlagSet, typed map[string]bool, s *securityFlags) error {
	on := func(name string) bool { return typed[name] && fs.Lookup(name).Value.String() == "true" }

	out, err := chooseToggle("outbound-only", typed, cfg.OutboundOnly)
	if err != nil {
		return err
	}

	cfg.OutboundOnly = out

	if err := chooseSeedSecurity(cfg, typed, s); err != nil {
		return err
	}

	cgSet := typed["crypto-gate-mode"] || typed["crypto-gate-deny-plaintext"] ||
		typed["crypto-gate-min-tls"] || typed["crypto-gate-require-pqc"] ||
		typed["crypto-gate-unknown"] || typed["crypto-gate-exempt-dns"] ||
		typed["crypto-gate-allow-ports"] || typed["crypto-gate-match-taints"]
	switch {
	case cgSet && typed["no-crypto-gate"]:
		return fmt.Errorf("--crypto-gate-* and --no-crypto-gate contradict each other")
	case typed["no-crypto-gate"]:
		cfg.CryptoGate = nil
	case cgSet:
		ports, err := parsePortCSV(s.cryptoPorts)
		if err != nil {
			return fmt.Errorf("--crypto-gate-allow-ports: %w", err)
		}

		taints, err := splitCSV(s.cryptoTaints)
		if err != nil {
			return fmt.Errorf("--crypto-gate-match-taints: %w", err)
		}

		g := &config.CryptoGate{
			Mode:          strings.ToLower(strings.TrimSpace(s.cryptoMode)),
			DenyPlaintext: on("crypto-gate-deny-plaintext"),
			MinTLSVersion: strings.ToLower(strings.TrimSpace(s.cryptoMinTLS)),
			RequirePQC:    on("crypto-gate-require-pqc"),
			UnknownAction: strings.ToLower(strings.TrimSpace(s.cryptoUnknown)),
			ExemptDNS:     on("crypto-gate-exempt-dns"),
			AllowPorts:    ports,
			MatchTaints:   taints,
		}
		if err := g.Validate(); err != nil {
			return err
		}

		cfg.CryptoGate = g
	}

	switch {
	case typed["dns-listen"] && typed["no-dns-listen"]:
		return fmt.Errorf("--dns-listen and --no-dns-listen contradict each other")
	case typed["no-dns-listen"]:
		cfg.DNSListen = ""
	case typed["dns-listen"]:
		if _, err := config.ValidateDNSListen(s.dnsListen); err != nil {
			return err
		}

		cfg.DNSListen = s.dnsListen
	}

	return nil
}

func parsePortCSV(raw string) ([]uint32, error) {
	items, err := splitCSV(raw)
	if err != nil {
		return nil, err
	}

	if len(items) == 0 {
		return nil, nil
	}

	out := make([]uint32, 0, len(items))
	for _, s := range items {
		p, err := strconv.ParseUint(s, 10, 32)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%q is not a port (1-65535)", s)
		}

		out = append(out, uint32(p))
	}

	return out, nil
}

func splitCSV(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}

	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			return nil, fmt.Errorf("empty element in comma-separated list %q", raw)
		}

		out = append(out, s)
	}

	return out, nil
}
