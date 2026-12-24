package cli

import (
	"flag"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
)

func TestChooseSecurityFlags(t *testing.T) {
	parse := func(args ...string) (*flag.FlagSet, map[string]bool, *securityFlags) {
		t.Helper()
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		s := registerSecurity(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("parse %v: %v", args, err)
		}
		return fs, typedFlags(fs), s
	}

	// Set everything.
	cfg := &config.Config{Mode: config.ModeTUN}
	fs, typed, s := parse(
		"--outbound-only",
		"--cred-renewal-lead", "15m",
		"--rate-limit-pps", "1000",
		"--rate-limit-flows", "50",
		"--rate-limit-syns", "20",
		"--crypto-gate-mode", "enforce",
		"--crypto-gate-deny-plaintext",
		"--crypto-gate-min-tls", "1.3",
		"--crypto-gate-require-pqc",
		"--crypto-gate-unknown", "deny",
		"--crypto-gate-exempt-dns",
		"--crypto-gate-allow-ports", "22,443",
		"--crypto-gate-match-taints", "prod,ops",
		"--dns-listen", "127.0.0.1:5353",
	)
	if err := chooseSecurity(cfg, fs, typed, s); err != nil {
		t.Fatalf("chooseSecurity: %v", err)
	}
	if !cfg.OutboundOnly || cfg.CredRenewalLead != "15m" || cfg.DNSListen != "127.0.0.1:5353" {
		t.Errorf("unexpected basic fields: %+v", cfg)
	}
	if cfg.RateLimit == nil || cfg.RateLimit.PacketsPerSec != 1000 || cfg.RateLimit.NewFlowsPerSec != 50 || cfg.RateLimit.SYNsPerSec != 20 {
		t.Errorf("unexpected RateLimit: %+v", cfg.RateLimit)
	}
	if cfg.CryptoGate == nil || cfg.CryptoGate.Mode != "enforce" || !cfg.CryptoGate.RequirePQC || len(cfg.CryptoGate.AllowPorts) != 2 || len(cfg.CryptoGate.MatchTaints) != 2 {
		t.Errorf("unexpected CryptoGate: %+v", cfg.CryptoGate)
	}

	// Clear everything with --no-* flags.
	fs, typed, s = parse(
		"--no-outbound-only",
		"--no-cred-renewal-lead",
		"--no-rate-limit",
		"--no-crypto-gate",
		"--no-dns-listen",
	)
	if err := chooseSecurity(cfg, fs, typed, s); err != nil {
		t.Fatalf("chooseSecurity --no-*: %v", err)
	}
	if cfg.OutboundOnly || cfg.CredRenewalLead != "" || cfg.RateLimit != nil || cfg.CryptoGate != nil || cfg.DNSListen != "" {
		t.Errorf("expected all security fields cleared, got %+v", cfg)
	}

	// Contradictions and overflow.
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"outbound contradiction": {args: []string{"--outbound-only", "--no-outbound-only"}},
		"lead contradiction":     {args: []string{"--cred-renewal-lead", "5m", "--no-cred-renewal-lead"}},
		"rate contradiction":     {args: []string{"--rate-limit-pps", "10", "--no-rate-limit"}},
		"crypto contradiction":   {args: []string{"--crypto-gate-mode", "audit", "--no-crypto-gate"}},
		"dns contradiction":      {args: []string{"--dns-listen", "127.0.0.1:53", "--no-dns-listen"}},
		"rate pps overflow":      {args: []string{"--rate-limit-pps", "4294967297"}}, // > 2^32, would truncate to 1 without uint check
		"rate flows overflow":    {args: []string{"--rate-limit-flows", "10000001"}},
		"rate syns overflow":     {args: []string{"--rate-limit-syns", "10000001"}},
		"empty port element":     {args: []string{"--crypto-gate-mode", "enforce", "--crypto-gate-deny-plaintext", "--crypto-gate-allow-ports", "22,,443"}, want: "empty element"},
		"leading empty port":     {args: []string{"--crypto-gate-mode", "enforce", "--crypto-gate-deny-plaintext", "--crypto-gate-allow-ports", ",22"}, want: "empty element"},
		"trailing empty port":    {args: []string{"--crypto-gate-mode", "enforce", "--crypto-gate-deny-plaintext", "--crypto-gate-allow-ports", "22,"}, want: "empty element"},
		"empty taint element":    {args: []string{"--crypto-gate-mode", "enforce", "--crypto-gate-deny-plaintext", "--crypto-gate-match-taints", "prod,,ops"}, want: "empty element"},
		"leading empty taint":    {args: []string{"--crypto-gate-mode", "enforce", "--crypto-gate-deny-plaintext", "--crypto-gate-match-taints", ",prod"}, want: "empty element"},
		"trailing empty taint":   {args: []string{"--crypto-gate-mode", "enforce", "--crypto-gate-deny-plaintext", "--crypto-gate-match-taints", "prod,"}, want: "empty element"},
	} {
		t.Run(name, func(t *testing.T) {
			fs, typed, s := parse(tc.args...)
			err := chooseSecurity(&config.Config{Mode: config.ModeTUN}, fs, typed, s)
			if err == nil {
				t.Fatalf("expected error for %v", tc.args)
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestChooseSeedSecurity(t *testing.T) {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	s := registerSeedSecurity(fs)
	if fs.Lookup("outbound-only") != nil || fs.Lookup("crypto-gate-mode") != nil || fs.Lookup("dns-listen") != nil {
		t.Fatal("registerSeedSecurity must not register serving-only flags")
	}
	if err := fs.Parse([]string{"--cred-renewal-lead", "10m", "--rate-limit-pps", "500"}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Mode: config.ModeSeed}
	if err := chooseSeedSecurity(cfg, typedFlags(fs), s); err != nil {
		t.Fatalf("chooseSeedSecurity: %v", err)
	}
	if cfg.CredRenewalLead != "10m" || cfg.RateLimit == nil || cfg.RateLimit.PacketsPerSec != 500 {
		t.Errorf("unexpected seed config: %+v", cfg)
	}
}
