package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDataNodeValidation(t *testing.T) {
	valid := &DataNode{
		Enabled:           true,
		Zone:              "rack-a",
		DataShards:        4,
		ParityShards:      2,
		ScrubInterval:     "1h",
		S3Listen:          "127.0.0.1:9000",
		S3Region:          "us-west-1",
		S3AccessKeyID:     "AKIA_EXAMPLE-1",
		S3SecretAccessKey: "supersecretkey123456",
		S3CredentialsFile: filepath.Join(t.TempDir(), "s3.ini"),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid DataNode failed: %v", err)
	}

	overlay := &DataNode{Enabled: true, S3Listen: "overlay:9000"}
	if err := overlay.Validate(); err != nil {
		t.Fatalf("overlay s3Listen failed: %v", err)
	}

	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "[::ffff:127.0.0.1]:0"} {
		dn := &DataNode{Enabled: true, S3Listen: addr}
		if err := dn.Validate(); err != nil {
			t.Fatalf("loopback ephemeral s3Listen %q failed: %v", addr, err)
		}
	}

	for name, mut := range map[string]func(*DataNode){
		"relative dir":           func(d *DataNode) { d.Dir = "rel/data" },
		"NUL dir":                func(d *DataNode) { d.Dir = "/tmp/a\x00b" },
		"zone too long":          func(d *DataNode) { d.Zone = strings.Repeat("a", 65) },
		"zone invalid utf8":      func(d *DataNode) { d.Zone = "bad\x80zone" },
		"zone leading space":     func(d *DataNode) { d.Zone = " rack-a" },
		"zone trailing space":    func(d *DataNode) { d.Zone = "rack-a " },
		"zone interior space":    func(d *DataNode) { d.Zone = "rack a" },
		"zone tab":               func(d *DataNode) { d.Zone = "rack\ta" },
		"zone newline":           func(d *DataNode) { d.Zone = "rack\na" },
		"zone spaces only":       func(d *DataNode) { d.Zone = "   " },
		"zone bell control":      func(d *DataNode) { d.Zone = "rack\x07a" },
		"zone NUL control":       func(d *DataNode) { d.Zone = "rack\x00a" },
		"zone DEL control":       func(d *DataNode) { d.Zone = "rack\x7fa" },
		"unpaired dataShards":    func(d *DataNode) { d.DataShards, d.ParityShards = 4, 0 },
		"unpaired parityShards":  func(d *DataNode) { d.DataShards, d.ParityShards = 0, 2 },
		"too many dataShards":    func(d *DataNode) { d.DataShards, d.ParityShards = 17, 2 },
		"too many parityShards":  func(d *DataNode) { d.DataShards, d.ParityShards = 4, 17 },
		"negative scrub":         func(d *DataNode) { d.ScrubInterval = "-1m" },
		"bad scrub":              func(d *DataNode) { d.ScrubInterval = "often" },
		"blank s3Listen":         func(d *DataNode) { d.S3Listen = "   " },
		"wildcard v4 s3Listen":   func(d *DataNode) { d.S3Listen = "0.0.0.0:9000" },
		"wildcard v6 s3Listen":   func(d *DataNode) { d.S3Listen = "[::]:9000" },
		"multicast s3Listen":     func(d *DataNode) { d.S3Listen = "224.0.0.1:9000" },
		"port zero non-loopback": func(d *DataNode) { d.S3Listen = "10.0.0.1:0" },
		"port zero v6 unicast":   func(d *DataNode) { d.S3Listen = "[2001:db8::1]:0" },
		"port zero wildcard v4":  func(d *DataNode) { d.S3Listen = "0.0.0.0:0" },
		"port zero wildcard v6":  func(d *DataNode) { d.S3Listen = "[::]:0" },
		"port zero multicast":    func(d *DataNode) { d.S3Listen = "224.0.0.1:0" },
		"link-local multicast":   func(d *DataNode) { d.S3Listen = "[ff02::1]:9000" },
		"iface-local multicast":  func(d *DataNode) { d.S3Listen = "[ff01::1]:9000" },
		"overlay port zero":      func(d *DataNode) { d.S3Listen = "overlay:0" },
		"s3Region no listen":     func(d *DataNode) { d.S3Listen, d.S3Region = "", "veilnet" },
		"s3Keys no listen":       func(d *DataNode) { d.S3Listen = "" },
		"s3CredsFile no listen":  func(d *DataNode) { d.S3Listen, d.S3Region, d.S3AccessKeyID, d.S3SecretAccessKey = "", "", "", "" },
		"bad s3Region":           func(d *DataNode) { d.S3Region = "US_EAST" },
		"only access key":        func(d *DataNode) { d.S3SecretAccessKey = "" },
		"only secret key":        func(d *DataNode) { d.S3AccessKeyID = "" },
		"short access key":       func(d *DataNode) { d.S3AccessKeyID = "abc" },
		"bad access key char":    func(d *DataNode) { d.S3AccessKeyID = "bad key!" },
		"short secret key":       func(d *DataNode) { d.S3SecretAccessKey = "tooshort" },
		"space in secret key":    func(d *DataNode) { d.S3SecretAccessKey = "has space inside key" },
		"relative creds file":    func(d *DataNode) { d.S3CredentialsFile = "s3.ini" },
		"NUL creds file":         func(d *DataNode) { d.S3CredentialsFile = "/tmp/a\x00b" },
	} {
		t.Run(name, func(t *testing.T) {
			d := *valid
			mut(&d)
			if err := d.Validate(); err == nil {
				t.Errorf("%s: expected error, got nil (%s)", name, d)
			}
		})
	}
}

func TestValidateZone(t *testing.T) {
	for name, zone := range map[string]string{
		"empty":           "",
		"ascii":           "eu-west-1a",
		"max 64 ascii":    strings.Repeat("a", 64),
		"valid multibyte": strings.Repeat("é", 32), // 64 bytes of valid UTF-8
	} {
		t.Run("ok-"+name, func(t *testing.T) {
			if err := ValidateZone(zone); err != nil {
				t.Errorf("ValidateZone(%q) unexpected error: %v", zone, err)
			}
		})
	}

	for name, zone := range map[string]string{
		"65 ascii":       strings.Repeat("a", 65),
		"66 multibyte":   strings.Repeat("é", 33),
		"raw 0xff":       "\xff",
		"bad utf8":       "bad\x80zone",
		"leading space":  " rack-a",
		"trailing space": "rack-a ",
		"interior space": "rack a",
		"tab":            "rack\ta",
		"newline":        "rack\na",
		"spaces only":    "   ",
		"bell control":   "rack\x07a",
		"NUL control":    "rack\x00a",
		"DEL control":    "rack\x7fa",
	} {
		t.Run("bad-"+name, func(t *testing.T) {
			if err := ValidateZone(zone); err == nil {
				t.Errorf("ValidateZone(%q) = nil, want error", zone)
			}
		})
	}
}

func TestDataNodeStrictJSONAndRedaction(t *testing.T) {
	var d DataNode
	if err := json.Unmarshal([]byte(`{"enabled":true,"unknownField":1}`), &d); err == nil {
		t.Error("expected error for unknown field")
	} else if !strings.Contains(err.Error(), "is not a known field") || strings.Contains(strings.ToLower(err.Error()), "anchord") {
		t.Errorf("unexpected unknown-field error %q", err)
	}
	if err := json.Unmarshal([]byte(`{"enabled":true,"Enabled":false}`), &d); err == nil {
		t.Error("expected error for duplicate/case-folded field")
	}

	if err := json.Unmarshal([]byte(`{"enabled":true,"gatewayOnly":true}`), &d); err == nil {
		t.Error("expected error for unknown field gatewayOnly")
	} else if !strings.Contains(err.Error(), "is not a known field") {
		t.Errorf("unexpected gatewayOnly error %q", err)
	}

	const secret = "very-secret-s3-value-123456"
	raw := fmt.Sprintf(`{"enabled":true,"maxBytes":10737418240,"maxObjectBytes":1073741824,"s3Listen":"127.0.0.1:9000","s3AccessKeyId":"AKIA1234","s3SecretAccessKey":%q}`, secret)
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("unmarshal valid: %v", err)
	}
	if d.MaxBytes != 10<<30 {
		t.Errorf("MaxBytes = %d, want %d", d.MaxBytes, uint64(10<<30))
	}
	if d.MaxObjectBytes != 1<<30 {
		t.Errorf("MaxObjectBytes = %d, want %d", d.MaxObjectBytes, uint64(1<<30))
	}

	for _, formatted := range []string{d.String(), d.GoString(), fmt.Sprintf("%v", d), fmt.Sprintf("%+v", &d), fmt.Sprintf("%#v", d)} {
		if strings.Contains(formatted, secret) {
			t.Errorf("secret leaked in formatted output: %s", formatted)
		}
		if !strings.Contains(formatted, "<redacted>") {
			t.Errorf("expected <redacted> in formatted output: %s", formatted)
		}
		if !strings.Contains(formatted, "maxBytes:10737418240") {
			t.Errorf("expected maxBytes in formatted output: %s", formatted)
		}
		if !strings.Contains(formatted, "maxObjectBytes:1073741824") {
			t.Errorf("expected maxObjectBytes in formatted output: %s", formatted)
		}
	}
}

func TestModeDataNodeConfigBehavior(t *testing.T) {
	ip := "10.0.0.5/24"
	cfg := &Config{
		Mode:         ModeDataNode,
		IPv4:         &ip,
		Subnets:      []string{"10.1.0.0/24"},
		ServeExit:    true,
		OutboundOnly: true,
		CryptoGate:   &CryptoGate{Mode: "audit", DenyPlaintext: true},
		DNSListen:    "127.0.0.1:5353",
	}

	if !cfg.Anchor() {
		t.Error("ModeDataNode.Anchor() = false, want true")
	}
	if !cfg.DataEnabled() {
		t.Error("ModeDataNode.DataEnabled() = false, want true")
	}
	if cfg.NeedsTUN() {
		t.Error("ModeDataNode without Data.TUN: NeedsTUN() = true, want false")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("ModeDataNode.Validate(): %v", err)
	}

	served := cfg.Served()
	if served.OverlayIPv4() != ip || len(served.Subnets) != 0 || served.ServeExit || served.OutboundOnly || served.CryptoGate != nil || served.DNSListen != "" {
		t.Errorf("ModeDataNode.Served() = %+v (ipv4=%q), want ipv4 preserved and other served fields cleared", served, served.OverlayIPv4())
	}

	// Dormant Gateway kept from an earlier `up --gateway` must NOT block `datanode --ipv4`.
	dormantGW := &Config{
		Mode:      ModeDataNode,
		Gateway:   true,
		ServeExit: true,
		IPv4:      &ip,
		Data:      &DataNode{Enabled: true, S3Listen: "overlay:9000"},
	}
	if err := dormantGW.Validate(); err != nil {
		t.Errorf("dormant Gateway on ModeDataNode with IPv4 and overlay S3 failed Validate(): %v", err)
	}

	// Active Gateway + overlay:<port> S3 listener MUST be refused.
	activeGW := &Config{
		Mode:      ModeTUN,
		Gateway:   true,
		ServeExit: true,
		Data:      &DataNode{Enabled: true, S3Listen: "overlay:9000"},
	}
	if err := activeGW.Validate(); err == nil || !strings.Contains(err.Error(), "overlay:") {
		t.Errorf("active Gateway + overlay:9000 Validate() = %v, want error naming overlay:", err)
	}

	// Active Gateway + host-bound S3 listener is allowed.
	activeGWHost := &Config{
		Mode:      ModeTUN,
		Gateway:   true,
		ServeExit: true,
		Data:      &DataNode{Enabled: true, S3Listen: "127.0.0.1:9000"},
	}
	if err := activeGWHost.Validate(); err != nil {
		t.Errorf("active Gateway + host S3 failed Validate(): %v", err)
	}

	// Active Gateway + disabled DataNode + overlay:9000 is allowed (S3 is not running).
	activeGWDisabled := &Config{
		Mode:      ModeTUN,
		Gateway:   true,
		ServeExit: true,
		Data:      &DataNode{Enabled: false, S3Listen: "overlay:9000"},
	}
	if err := activeGWDisabled.Validate(); err != nil {
		t.Errorf("active Gateway + disabled DataNode + overlay:9000 failed Validate(): %v", err)
	}

	// ModeProxy + active Gateway + overlay:9000 must be refused.
	proxyActiveGW := &Config{
		Mode:      ModeProxy,
		Gateway:   true,
		ServeExit: true,
		Data:      &DataNode{Enabled: true, S3Listen: "overlay:9000"},
	}
	if err := proxyActiveGW.Validate(); err == nil || !strings.Contains(err.Error(), "overlay:") {
		t.Errorf("ModeProxy active Gateway + overlay:9000 Validate() = %v, want error naming overlay:", err)
	}

	// ModeSeed keeps dormant Gateway and IPv4 unused, so both together remain valid.
	seedDormantGW := &Config{
		Mode:      ModeSeed,
		Port:      4700,
		Gateway:   true,
		ServeExit: true,
		IPv4:      &ip,
	}
	if err := seedDormantGW.Validate(); err != nil {
		t.Errorf("ModeSeed with dormant Gateway and IPv4 failed Validate(): %v", err)
	}

	cfg.Data = &DataNode{TUN: true}
	if !cfg.NeedsTUN() {
		t.Error("ModeDataNode with Data.TUN=true: NeedsTUN() = false, want true")
	}

	cfg.Proxies = []string{"8080=127.0.0.1:80"}
	if err := cfg.Validate(); err == nil {
		t.Error("ModeDataNode with proxies should fail Validate()")
	}

	coLocated := &Config{Mode: ModeProxy, Data: &DataNode{Enabled: true}}
	if !coLocated.DataEnabled() {
		t.Error("co-located proxy with Data.Enabled=true: DataEnabled() = false")
	}

	obs := &Config{Mode: ModeObserve, Observer: &Observer{}, Data: &DataNode{Enabled: true}}
	if obs.DataEnabled() {
		t.Error("ModeObserve.DataEnabled() = true, want false")
	}
}

func TestS3CredentialsFileRejections(t *testing.T) {
	base := t.TempDir()
	for _, bad := range []string{
		base + string(filepath.Separator),
		filepath.Join(base, "s3.ini."),
		filepath.Join(base, "s3.ini "),
		base + string(filepath.Separator) + "..",
		base + string(filepath.Separator) + ".",
	} {
		dn := &DataNode{Enabled: true, S3Listen: "127.0.0.1:9000", S3CredentialsFile: bad}
		if err := dn.Validate(); err == nil {
			t.Errorf("S3CredentialsFile %q validated, want error", bad)
		}
	}
}

func TestCheckServiceS3CredentialsFile(t *testing.T) {
	root := "/var/lib/conflux-test-root"
	if runtime.GOOS == "windows" {
		root = t.TempDir()
	}

	const label = "--out"
	for name, p := range map[string]string{
		"equal root":  root,
		"inside root": filepath.Join(root, "s3.ini"),
		"nested root": filepath.Join(root, "sub", "s3.ini"),
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckServiceS3CredentialsFile(root, p, label)
			if err == nil || !strings.Contains(err.Error(), "must be outside") || !strings.Contains(err.Error(), label) {
				t.Errorf("CheckServiceS3CredentialsFile(%q, %q, %q) = %v, want %q and 'must be outside'", root, p, label, err, label)
			}
			if err != nil && strings.Contains(err.Error(), "--data-dir") {
				t.Errorf("CheckServiceS3CredentialsFile error leaked --data-dir wording: %v", err)
			}
		})
	}

	safe := "/var/lib/conflux-test/s3.ini"
	if runtime.GOOS == "windows" {
		safe = filepath.Join(t.TempDir(), "s3.ini")
	}
	if err := CheckServiceS3CredentialsFile(root, safe, label); err != nil {
		t.Errorf("CheckServiceS3CredentialsFile(%q, %q, %q) = %v, want nil", root, safe, label, err)
	}

	if runtime.GOOS == "linux" {
		for name, tc := range map[string]struct {
			path string
			want string
		}{
			"tmp":      {path: "/tmp/s3.ini", want: "PrivateTmp=yes"},
			"var-tmp":  {path: "/var/tmp/s3.ini", want: "PrivateTmp=yes"},
			"home":     {path: "/home/alice/s3.ini", want: "ProtectHome=read-only"},
			"root-dir": {path: "/root/s3.ini", want: "ProtectHome=read-only"},
			"run-user": {path: "/run/user/1000/s3.ini", want: "ProtectHome=read-only"},
		} {
			t.Run("linux-"+name, func(t *testing.T) {
				err := CheckServiceS3CredentialsFile(root, tc.path, label)
				if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), label) {
					t.Errorf("CheckServiceS3CredentialsFile(%q, %q, %q) = %v, want %q and %q", root, tc.path, label, err, label, tc.want)
				}
			})
		}

		// Symlink inside /tmp pointing to a safe directory outside /tmp is still refused
		// under PrivateTmp=yes because the symlink itself lives inside the private mount.
		tmpDir, err := os.MkdirTemp("/tmp", "conflux-s3-tmp-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
		link := filepath.Join(tmpDir, "to-safe")
		if err := os.Symlink("/var/lib/conflux-test", link); err != nil {
			t.Fatal(err)
		}
		if err := CheckServiceS3CredentialsFile(root, filepath.Join(link, "s3.ini"), label); err == nil || !strings.Contains(err.Error(), "PrivateTmp=yes") || !strings.Contains(err.Error(), label) {
			t.Errorf("symlink under /tmp: err = %v, want %q and PrivateTmp=yes", err, label)
		}
	}
}

func TestParseByteSize(t *testing.T) {
	for raw, want := range map[string]uint64{
		"0":         0,
		"0B":        0,
		"0GiB":      0,
		"42":        42,
		"100 b":     100,
		"1KB":       1_000,
		"2 mb":      2_000_000,
		"3GB":       3_000_000_000,
		"4TB":       4_000_000_000_000,
		"5PB":       5_000_000_000_000_000,
		"1KiB":      1 << 10,
		"2 mib":     2 << 20,
		"10GiB":     10 << 30,
		"1TiB":      1 << 40,
		"1PiB":      1 << 50,
		"  500MB  ": 500_000_000,
	} {
		got, err := ParseByteSize(raw)
		if err != nil {
			t.Errorf("ParseByteSize(%q) unexpected error: %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("ParseByteSize(%q) = %d, want %d", raw, got, want)
		}
	}

	for _, bad := range []string{
		"", "   ", "-1GiB", "1.5GiB", "GiB", "10XB", "16384PiB", "18446744073709551616",
	} {
		if got, err := ParseByteSize(bad); err == nil {
			t.Errorf("ParseByteSize(%q) = %d, want error", bad, got)
		}
	}
}

func TestFormatByteSize(t *testing.T) {
	const (
		KiB = uint64(1) << 10
		MiB = uint64(1) << 20
		GiB = uint64(1) << 30
		TiB = uint64(1) << 40
		PiB = uint64(1) << 50
	)

	for _, tc := range []struct {
		in   uint64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1023, "1023 B"},
		{KiB, "1 KiB"},
		{1536, "1.5 KiB"},
		{1024*KiB - 1, "1 MiB"}, // 1023.999... rolls cleanly to next unit
		{MiB, "1 MiB"},
		{5*GiB + 512*MiB, "5.5 GiB"},
		{10 * GiB, "10 GiB"},
		{1024*GiB - 1, "1 TiB"},
		{TiB, "1 TiB"},
		{1024*TiB - 1, "1 PiB"},
		{PiB, "1 PiB"},
		{1024 * PiB, "1024 PiB"},
		{^uint64(0), "16384 PiB"}, // no uint64 overflow at max
	} {
		if got := FormatByteSize(tc.in); got != tc.want {
			t.Errorf("FormatByteSize(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestS3CredentialsINI(t *testing.T) {
	if err := ValidateS3CredentialsFilePath("--out", "relative.ini"); err == nil || !strings.Contains(err.Error(), "--out") {
		t.Errorf("expected relative path error naming --out, got %v", err)
	}

	ini, err := FormatS3CredentialsINI("VN123456", "supersecretkey123456", "", "http://[fd80::1]:9000\r\ninjected", "http://10.128.0.7:9000")
	if err != nil {
		t.Fatalf("FormatS3CredentialsINI: %v", err)
	}

	s := string(ini)
	if !strings.Contains(s, "# endpoint_url = http://[fd80::1]:9000injected\n") {
		t.Errorf("CRLF not stripped from endpoint comment:\n%s", s)
	}
	if !strings.Contains(s, "# endpoint_url = http://10.128.0.7:9000\n") {
		t.Errorf("missing second endpoint comment:\n%s", s)
	}
	if !strings.Contains(s, "region = veilnet\n") {
		t.Errorf("missing default region:\n%s", s)
	}

	ak, sk, reg, err := ParseS3CredentialsINI(ini)
	if err != nil {
		t.Fatalf("ParseS3CredentialsINI: %v", err)
	}
	if ak != "VN123456" || sk != "supersecretkey123456" || reg != "veilnet" {
		t.Errorf("parsed (%q, %q, %q), want (VN123456, supersecretkey123456, veilnet)", ak, sk, reg)
	}

	// Comments with ';' and '#' and non-default sections are ignored.
	withOther := `; comment
# comment
[other]
aws_access_key_id = WRONGKEY
aws_secret_access_key = wrongsecretvalue123456
region = us-east-1
[default]
aws_access_key_id = RIGHTKEY
aws_secret_access_key = rightsecretvalue123456
region = eu-west-1
`
	ak, sk, reg, err = ParseS3CredentialsINI([]byte(withOther))
	if err != nil || ak != "RIGHTKEY" || sk != "rightsecretvalue123456" || reg != "eu-west-1" {
		t.Errorf("multi-section parse = (%q, %q, %q, %v)", ak, sk, reg, err)
	}

	// Missing/empty creds or bad region fail without leaking secrets.
	const badSecret = "secret-must-not-leak-in-err"
	if _, err := FormatS3CredentialsINI("", badSecret, "veilnet"); err == nil || strings.Contains(err.Error(), badSecret) {
		t.Errorf("FormatS3CredentialsINI empty ak err = %v", err)
	}
	if _, _, _, err := ParseS3CredentialsINI([]byte("[other]\naws_access_key_id=VN1234\naws_secret_access_key=" + badSecret + "\n")); err == nil || strings.Contains(err.Error(), badSecret) {
		t.Errorf("ParseS3CredentialsINI missing [default] err = %v", err)
	}
	if _, _, _, err := ParseS3CredentialsINI([]byte("[default]\naws_access_key_id=VN1234\naws_secret_access_key=validsecret123456\nregion=BAD_REGION\n")); err == nil {
		t.Error("expected bad region error")
	}

	// Invalid secret in [default] must fail without leaking the secret value.
	const badSpaceSecret = "bad secret with spaces"
	if _, _, _, err := ParseS3CredentialsINI([]byte("[default]\naws_access_key_id=VN1234\naws_secret_access_key=" + badSpaceSecret + "\n")); err == nil || strings.Contains(err.Error(), badSpaceSecret) {
		t.Errorf("ParseS3CredentialsINI invalid secret err = %v", err)
	}

	// Malformed line without '=' inside [default] fails.
	if _, _, _, err := ParseS3CredentialsINI([]byte("[default]\nnot-a-key-value-pair\n")); err == nil {
		t.Error("expected malformed line error")
	}

	// Alias keys, case-insensitive [DEFAULT], and CRLF line endings parse cleanly.
	aliasCRLF := "[DEFAULT]\r\naccess_key_id = VNALIAS1\r\nsecret_access_key = aliassecretvalue12345\r\nregion = ap-southeast-2\r\n"
	ak, sk, reg, err = ParseS3CredentialsINI([]byte(aliasCRLF))
	if err != nil || ak != "VNALIAS1" || sk != "aliassecretvalue12345" || reg != "ap-southeast-2" {
		t.Errorf("alias/CRLF parse = (%q, %q, %q, %v)", ak, sk, reg, err)
	}

	// FormatS3CredentialsINI rejects invalid secret and invalid region without leaking the secret.
	if _, err := FormatS3CredentialsINI("VN1234", badSpaceSecret, "veilnet"); err == nil || strings.Contains(err.Error(), badSpaceSecret) {
		t.Errorf("FormatS3CredentialsINI invalid secret err = %v", err)
	}
	if _, err := FormatS3CredentialsINI("VN1234", "validsecret123456", "BAD_REGION"); err == nil {
		t.Error("FormatS3CredentialsINI invalid region succeeded")
	}
}

func TestFormatS3CredentialsINIAllocs(t *testing.T) {
	allocs := testing.AllocsPerRun(100, func() {
		if _, err := FormatS3CredentialsINI("VN123456", "supersecretkey123456", "veilnet", "http://127.0.0.1:9000"); err != nil {
			t.Fatal(err)
		}
	})
	// Hoisting s3EndpointSanitizer drops allocs from 13 to 9 (16 to 12 under -race).
	if allocs > 12 {
		t.Errorf("FormatS3CredentialsINI allocs/run = %.1f, want <= 12", allocs)
	}
}
