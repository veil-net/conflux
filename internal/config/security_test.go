package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRateLimitUnmarshalAndValidate(t *testing.T) {
	var rl RateLimit
	if err := json.Unmarshal([]byte(`{"packetsPerSec":1000,"newFlowsPerSec":50}`), &rl); err != nil {
		t.Fatalf("unmarshal valid: %v", err)
	}

	if err := rl.Validate(); err != nil {
		t.Fatalf("validate valid: %v", err)
	}

	if err := json.Unmarshal([]byte(`{"packetsPerSec":10,"bogus":1}`), &rl); err == nil {
		t.Error("unmarshal unknown field succeeded, want error")
	} else if !strings.Contains(err.Error(), "is not a known field") || strings.Contains(err.Error(), "anchord") {
		t.Errorf("unexpected unknown-field error: %v", err)
	}

	if err := (&RateLimit{}).Validate(); err == nil {
		t.Error("empty RateLimit validated, want error")
	}

	if err := (&RateLimit{PacketsPerSec: MaxRateLimitValue + 1}).Validate(); err == nil {
		t.Error("oversized packetsPerSec validated, want error")
	}

	both := &RateLimit{
		PacketsPerSec:  MaxRateLimitValue + 1,
		NewFlowsPerSec: MaxRateLimitValue + 1,
		SYNsPerSec:     MaxRateLimitValue + 1,
	}
	for range 20 {
		err := both.Validate()
		if err == nil || !strings.Contains(err.Error(), "packetsPerSec") {
			t.Fatalf("deterministic Validate() = %v, want error naming packetsPerSec", err)
		}
	}

	if allocs := testing.AllocsPerRun(100, func() {
		if err := rl.Validate(); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Errorf("valid RateLimit.Validate() allocated %v times, want 0", allocs)
	}
}

func TestCryptoGateUnmarshalAndValidate(t *testing.T) {
	var g CryptoGate
	if err := json.Unmarshal([]byte(`{"mode":"enforce","minTlsVersion":"1.3","requirePqc":true,"allowPorts":[22,443],"matchTaints":["prod"]}`), &g); err != nil {
		t.Fatalf("unmarshal valid: %v", err)
	}

	if err := g.Validate(); err != nil {
		t.Fatalf("validate valid: %v", err)
	}

	norm := &CryptoGate{Mode: " Enforce ", MinTLSVersion: " 1.3 ", UnknownAction: " DENY ", DenyPlaintext: true}
	if err := norm.Validate(); err != nil {
		t.Fatalf("validate normalized CryptoGate: %v", err)
	}

	if err := json.Unmarshal([]byte(`{"mode":"enforce","unknownField":true}`), &g); err == nil {
		t.Error("unmarshal unknown field succeeded, want error")
	} else if !strings.Contains(err.Error(), "is not a known field") || strings.Contains(err.Error(), "anchord") {
		t.Errorf("unexpected unknown-field error: %v", err)
	}

	for name, bad := range map[string]*CryptoGate{
		"bad mode":        {Mode: "off", DenyPlaintext: true},
		"no constraint":   {Mode: "audit"},
		"bad minTls":      {Mode: "audit", MinTLSVersion: "1.1"},
		"bad unknown":     {Mode: "audit", DenyPlaintext: true, UnknownAction: "drop"},
		"port 0":          {Mode: "audit", DenyPlaintext: true, AllowPorts: []uint32{0}},
		"dup port":        {Mode: "audit", DenyPlaintext: true, AllowPorts: []uint32{443, 443}},
		"invalid taint":   {Mode: "audit", DenyPlaintext: true, MatchTaints: []string{"a+b"}},
		"duplicate taint": {Mode: "audit", DenyPlaintext: true, MatchTaints: []string{"p", "p"}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded, want error", name)
		}
	}
}

func TestValidateDNSListen(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:5353", "[::1]:53", "10.0.0.1:53", "100.64.0.1:53", "192.168.1.1:5353", "[fd00::1]:53"} {
		if _, err := ValidateDNSListen(ok); err != nil {
			t.Errorf("ValidateDNSListen(%q): %v", ok, err)
		}
	}

	for _, bad := range []string{"", "0.0.0.0:53", "[::]:53", "8.8.8.8:53", "224.0.0.1:53", "255.255.255.255:53", "127.0.0.1:0", "localhost:53", "[::ffff:127.0.0.1]:53"} {
		if _, err := ValidateDNSListen(bad); err == nil {
			t.Errorf("ValidateDNSListen(%q) succeeded, want error", bad)
		}
	}
}

func TestParseCredRenewalLead(t *testing.T) {
	if d, err := ParseCredRenewalLead("15m"); err != nil || d == 0 {
		t.Errorf("ParseCredRenewalLead(15m) = %v, %v", d, err)
	}

	if _, err := ParseCredRenewalLead("-5s"); err == nil {
		t.Error("negative credRenewalLead succeeded, want error")
	}

	if _, err := ParseCredRenewalLead("nope"); err == nil {
		t.Error("invalid credRenewalLead succeeded, want error")
	}
}
