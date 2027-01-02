package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/veil-net/conflux/internal/paths"
)

// Anchor's bounds for local DataNode and S3 gateway configuration
// (internal/dataspec and cmd/anchorctl/data.go).
const (
	MaxZoneLen    = 64
	MaxDataShards = 16
	MaxS3Region   = 64
)

// DataNode holds the configuration for the managed decentralized PQC RAID data node
// (anchor/data/1) and its optional SigV4 S3 HTTP gateway.
type DataNode struct {
	Enabled           bool   `json:"enabled,omitempty"`
	TUN               bool   `json:"tun,omitempty"`
	Dir               string `json:"dir,omitempty"`
	Zone              string `json:"zone,omitempty"`
	DataShards        uint32 `json:"dataShards,omitempty"`
	ParityShards      uint32 `json:"parityShards,omitempty"`
	MaxBytes          uint64 `json:"maxBytes,omitempty"`
	MaxObjectBytes    uint64 `json:"maxObjectBytes,omitempty"`
	ScrubInterval     string `json:"scrubInterval,omitempty"`
	S3Listen          string `json:"s3Listen,omitempty"`
	S3Region          string `json:"s3Region,omitempty"`
	S3AccessKeyID     string `json:"s3AccessKeyId,omitempty"`
	S3SecretAccessKey string `json:"s3SecretAccessKey,omitempty"`
	S3CredentialsFile string `json:"s3CredentialsFile,omitempty"`
}

var dataNodeNames = map[string]string{
	"enabled":           "enabled",
	"tun":               "tun",
	"dir":               "dir",
	"zone":              "zone",
	"dataShards":        "dataShards",
	"parityShards":      "parityShards",
	"maxBytes":          "maxBytes",
	"maxObjectBytes":    "maxObjectBytes",
	"scrubInterval":     "scrubInterval",
	"s3Listen":          "s3Listen",
	"s3Region":          "s3Region",
	"s3AccessKeyId":     "s3AccessKeyId",
	"s3SecretAccessKey": "s3SecretAccessKey",
	"s3CredentialsFile": "s3CredentialsFile",
}

// String redacts S3SecretAccessKey so formatting a DataNode or Config never leaks it.
func (d DataNode) String() string {
	secret := ""
	if d.S3SecretAccessKey != "" {
		secret = "<redacted>"
	}

	return fmt.Sprintf("DataNode{enabled:%t tun:%t dir:%q zone:%q shards:%d/%d maxBytes:%d maxObjectBytes:%d scrub:%q s3Listen:%q s3Region:%q s3AccessKeyId:%q s3SecretAccessKey:%q s3CredentialsFile:%q}",
		d.Enabled, d.TUN, d.Dir, d.Zone, d.DataShards, d.ParityShards, d.MaxBytes, d.MaxObjectBytes, d.ScrubInterval,
		d.S3Listen, d.S3Region, d.S3AccessKeyID, secret, d.S3CredentialsFile)
}

// GoString redacts S3SecretAccessKey for %#v formatting.
func (d DataNode) GoString() string { return d.String() }

// UnmarshalJSON decodes DataNode strictly, refusing unknown or duplicate fields.
func (d *DataNode) UnmarshalJSON(b []byte) error {
	fields, err := protoFields(b, dataNodeNames, "")
	if err != nil {
		return fmt.Errorf("data: %w", err)
	}

	*d = DataNode{}

	for name, raw := range fields {
		var err error

		switch name {
		case "enabled":
			err = json.Unmarshal(raw, &d.Enabled)
		case "tun":
			err = json.Unmarshal(raw, &d.TUN)
		case "dir":
			err = json.Unmarshal(raw, &d.Dir)
		case "zone":
			err = json.Unmarshal(raw, &d.Zone)
		case "dataShards":
			err = json.Unmarshal(raw, &d.DataShards)
		case "parityShards":
			err = json.Unmarshal(raw, &d.ParityShards)
		case "maxBytes":
			err = json.Unmarshal(raw, &d.MaxBytes)
		case "maxObjectBytes":
			err = json.Unmarshal(raw, &d.MaxObjectBytes)
		case "scrubInterval":
			err = json.Unmarshal(raw, &d.ScrubInterval)
		case "s3Listen":
			err = json.Unmarshal(raw, &d.S3Listen)
		case "s3Region":
			err = json.Unmarshal(raw, &d.S3Region)
		case "s3AccessKeyId":
			err = json.Unmarshal(raw, &d.S3AccessKeyID)
		case "s3SecretAccessKey":
			err = json.Unmarshal(raw, &d.S3SecretAccessKey)
		case "s3CredentialsFile":
			err = json.Unmarshal(raw, &d.S3CredentialsFile)
		}

		if err != nil {
			return fmt.Errorf("data.%s: %w", name, err)
		}
	}

	return nil
}

// Validate checks DataNode against anchor's internal/dataspec and cmd/anchorctl/data.go rules.
func (d *DataNode) Validate() error {
	if d == nil {
		return nil
	}

	if d.Dir != "" {
		if strings.ContainsRune(d.Dir, 0) {
			return errors.New("data.dir must not contain NUL bytes")
		}

		if !filepath.IsAbs(d.Dir) {
			return fmt.Errorf("data.dir %q must be an absolute path", d.Dir)
		}
	}

	if err := ValidateZone(d.Zone); err != nil {
		return err
	}

	if (d.DataShards == 0) != (d.ParityShards == 0) {
		return errors.New("data.dataShards and data.parityShards must both be 0 or both be non-zero")
	}

	if d.DataShards > MaxDataShards || d.ParityShards > MaxDataShards {
		return fmt.Errorf("data.dataShards (%d) and data.parityShards (%d) must be <= %d", d.DataShards, d.ParityShards, MaxDataShards)
	}

	if d.ScrubInterval != "" {
		dur, err := time.ParseDuration(d.ScrubInterval)
		if err != nil {
			return fmt.Errorf("data.scrubInterval %q is not a duration: %w", d.ScrubInterval, err)
		}

		if dur < 0 {
			return fmt.Errorf("data.scrubInterval %q must not be negative", d.ScrubInterval)
		}
	}

	if d.S3CredentialsFile != "" {
		if err := ValidateS3CredentialsFilePath("data.s3CredentialsFile", d.S3CredentialsFile); err != nil {
			return err
		}
	}

	s3Listen := strings.TrimSpace(d.S3Listen)
	if s3Listen == "" {
		if d.S3Listen != "" {
			return errors.New("data.s3Listen must not be blank")
		}

		if d.S3Region != "" {
			return errors.New("data.s3Region requires data.s3Listen")
		}

		if d.S3AccessKeyID != "" || d.S3SecretAccessKey != "" {
			return errors.New("data.s3AccessKeyId and data.s3SecretAccessKey require data.s3Listen")
		}

		if d.S3CredentialsFile != "" {
			return errors.New("data.s3CredentialsFile requires data.s3Listen")
		}

		return nil
	}

	if _, _, err := ValidateS3Listen(s3Listen); err != nil {
		return err
	}

	if err := ValidateS3Region(d.S3Region); err != nil {
		return err
	}

	if err := ValidateS3Credentials(d.S3AccessKeyID, d.S3SecretAccessKey); err != nil {
		return err
	}

	return nil
}

// ValidateZone checks an optional failure-domain zone label (e.g. "eu-west-1a"),
// matching anchor/internal/dataspec.ValidateZone. Empty means unset; non-empty
// must be at most MaxZoneLen bytes of valid UTF-8 containing only printable
// graphic runes with no whitespace or control bytes.
func ValidateZone(zone string) error {
	if zone == "" {
		return nil
	}

	if len(zone) > MaxZoneLen {
		return fmt.Errorf("zone length %d exceeds %d", len(zone), MaxZoneLen)
	}

	if !utf8.ValidString(zone) {
		return errors.New("zone is not valid UTF-8")
	}

	for _, r := range zone {
		if unicode.IsSpace(r) || !unicode.IsGraphic(r) {
			return fmt.Errorf("zone %q contains invalid rune %q", zone, r)
		}
	}

	return nil
}

// ValidateS3CredentialsFilePath checks that p is an absolute path naming a file
// (no NUL bytes or trailing slash, backslash, dot, or space), reporting label in errors.
func ValidateS3CredentialsFilePath(label, p string) error {
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("%s must not contain NUL bytes", label)
	}

	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s %q must be an absolute path", label, p)
	}

	if strings.HasSuffix(p, "/") || strings.HasSuffix(p, `\`) || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
		return fmt.Errorf("%s %q must name a file, not a directory or trailing dot", label, p)
	}

	return nil
}

var s3EndpointSanitizer = strings.NewReplacer("\r", "", "\n", "")

// FormatS3CredentialsINI formats an AWS-compatible INI credentials file matching
// anchor/cmd/anchord/internal/datanode/s3/creds.go.
func FormatS3CredentialsINI(accessKeyID, secretAccessKey, region string, endpoints ...string) ([]byte, error) {
	if accessKeyID == "" || secretAccessKey == "" {
		return nil, errors.New("s3 credentials must be non-empty")
	}

	if err := ValidateS3Credentials(accessKeyID, secretAccessKey); err != nil {
		return nil, err
	}

	if region == "" {
		region = "veilnet"
	}

	if err := ValidateS3Region(region); err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString("# VeilNet Anchor S3 gateway credentials (auto-generated or configured).\n")
	for _, ep := range endpoints {
		if ep != "" {
			b.WriteString("# endpoint_url = ")
			_, _ = s3EndpointSanitizer.WriteString(&b, ep)
			b.WriteByte('\n')
		}
	}

	b.WriteString("[default]\n")
	fmt.Fprintf(&b, "aws_access_key_id = %s\n", accessKeyID)
	fmt.Fprintf(&b, "aws_secret_access_key = %s\n", secretAccessKey)
	fmt.Fprintf(&b, "region = %s\n", region)

	return []byte(b.String()), nil
}

// ParseS3CredentialsINI parses aws_access_key_id/access_key_id,
// aws_secret_access_key/secret_access_key, and region from the [default] section of an
// AWS-style INI credentials file. Comments starting with '#' or ';' and other sections are
// ignored (unlike Anchor's LoadS3Credentials, which ignores only '#' comments and reads
// non-[default] sections). Returned errors never include secret values.
func ParseS3CredentialsINI(raw []byte) (accessKeyID, secretAccessKey, region string, err error) {
	inDefault := false

	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}

		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			sec := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			inDefault = strings.EqualFold(sec, "default")

			continue
		}

		if !inDefault {
			continue
		}

		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			return "", "", "", errors.New("malformed line in S3 credentials [default] section")
		}

		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)

		switch k {
		case "aws_access_key_id", "access_key_id":
			accessKeyID = v
		case "aws_secret_access_key", "secret_access_key":
			secretAccessKey = v
		case "region":
			region = v
		}
	}

	if accessKeyID == "" || secretAccessKey == "" {
		return "", "", "", errors.New("incomplete S3 credentials in [default] section")
	}

	if err := ValidateS3Credentials(accessKeyID, secretAccessKey); err != nil {
		return "", "", "", errors.New("invalid S3 credentials in [default] section")
	}

	if err := ValidateS3Region(region); err != nil {
		return "", "", "", err
	}

	return accessKeyID, secretAccessKey, region, nil
}

// CheckServiceS3CredentialsFile checks whether path is safe for a persistent boot-service
// DataNode's --s3-credentials-file (or an exported credentials file named by label): it must
// resolve cleanly outside conflux's managed root, and on Linux outside directories isolated or
// made read-only by systemd's unit hardening (PrivateTmp=yes and ProtectHome=read-only).
func CheckServiceS3CredentialsFile(root, path, label string) error {
	if err := checkSystemdS3CredsPath(path, label); err != nil {
		return err
	}

	return paths.CheckOutsideRootNamed(root, path, label, "")
}

// ValidateS3Listen validates an S3 HTTP gateway listen address, matching
// anchor/internal/dataspec.ValidateS3Listen:
//   - "overlay:<1..65535>" binds on the attached Anchor's overlay IPv6 address and
//     configured overlay IPv4 (if any), dual-stack across both userspace and TUN modes;
//   - "<ip>:<port>" explicit unicast or loopback IP (port 1..65535, or port 0 on
//     loopback addresses only; never 0.0.0.0, ::, or multicast).
func ValidateS3Listen(raw string) (overlayPort uint16, addrPort netip.AddrPort, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, netip.AddrPort{}, errors.New("data.s3Listen must not be empty")
	}

	if portStr, ok := strings.CutPrefix(strings.ToLower(raw), "overlay:"); ok {
		p, perr := strconv.ParseUint(portStr, 10, 16)
		if perr != nil || p == 0 {
			return 0, netip.AddrPort{}, fmt.Errorf("data.s3Listen overlay port %q must be 1..65535", portStr)
		}

		return uint16(p), netip.AddrPort{}, nil
	}

	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return 0, netip.AddrPort{}, fmt.Errorf("data.s3Listen %q must be overlay:<port> or <ip>:<port>: %w", raw, err)
	}

	addr := ap.Addr().Unmap()
	if ap.Port() == 0 && !addr.IsLoopback() {
		return 0, netip.AddrPort{}, fmt.Errorf("data.s3Listen %q must specify a non-zero port (port 0 is only allowed on loopback)", raw)
	}

	if addr.IsUnspecified() {
		return 0, netip.AddrPort{}, fmt.Errorf("data.s3Listen %q must not bind an unspecified wildcard address", raw)
	}

	if addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return 0, netip.AddrPort{}, fmt.Errorf("data.s3Listen %q must not be multicast", raw)
	}

	return 0, netip.AddrPortFrom(addr, ap.Port()), nil
}

// ValidateS3Region validates an optional SigV4 region name (empty defaults to veilnet).
func ValidateS3Region(region string) error {
	if region == "" {
		return nil
	}

	if len(region) > MaxS3Region {
		return fmt.Errorf("data.s3Region length %d exceeds %d", len(region), MaxS3Region)
	}

	for i := range len(region) {
		c := region[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return fmt.Errorf("data.s3Region %q contains invalid byte %q (want [a-z0-9-])", region, c)
		}
	}

	return nil
}

// ValidateS3Credentials validates an optional SigV4 (accessKey, secretKey) pair.
// Both empty triggers automatic crypto/rand generation at startup.
func ValidateS3Credentials(accessKey, secretKey string) error {
	if accessKey == "" && secretKey == "" {
		return nil
	}

	if accessKey == "" || secretKey == "" {
		return errors.New("data.s3AccessKeyId and data.s3SecretAccessKey must both be set or both be omitted")
	}

	if len(accessKey) < 4 || len(accessKey) > 128 {
		return fmt.Errorf("data.s3AccessKeyId length %d out of range [4, 128]", len(accessKey))
	}

	for i := range len(accessKey) {
		c := accessKey[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("data.s3AccessKeyId contains invalid character %q", c)
		}
	}

	if len(secretKey) < 16 || len(secretKey) > 256 {
		return fmt.Errorf("data.s3SecretAccessKey length %d out of range [16, 256]", len(secretKey))
	}

	for i := range len(secretKey) {
		if secretKey[i] <= 0x20 || secretKey[i] >= 0x7f {
			return fmt.Errorf("data.s3SecretAccessKey contains invalid byte 0x%02x", secretKey[i])
		}
	}

	return nil
}

// ParseByteSize parses a non-negative integer byte count with an optional decimal SI
// (B, KB, MB, GB, TB, PB) or binary IEC (KiB, MiB, GiB, TiB, PiB) suffix, case-insensitive,
// allowing optional whitespace between digits and unit. Matches anchor/internal/dataspec.ParseByteSize.
func ParseByteSize(raw string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("byte size must not be empty")
	}

	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}

	if end == 0 {
		return 0, fmt.Errorf("invalid byte size %q: expected non-negative integer", raw)
	}

	val, err := strconv.ParseUint(s[:end], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", raw, err)
	}

	unit := strings.ToLower(strings.TrimSpace(s[end:]))

	var mult uint64

	switch unit {
	case "", "b":
		mult = 1
	case "kb":
		mult = 1_000
	case "mb":
		mult = 1_000_000
	case "gb":
		mult = 1_000_000_000
	case "tb":
		mult = 1_000_000_000_000
	case "pb":
		mult = 1_000_000_000_000_000
	case "kib":
		mult = 1 << 10
	case "mib":
		mult = 1 << 20
	case "gib":
		mult = 1 << 30
	case "tib":
		mult = 1 << 40
	case "pib":
		mult = 1 << 50
	default:
		return 0, fmt.Errorf("invalid byte size %q: unknown unit %q (want B, KB, MB, GB, TB, PB, KiB, MiB, GiB, TiB, or PiB)", raw, strings.TrimSpace(s[end:]))
	}

	hi, lo := bits.Mul64(val, mult)
	if hi != 0 {
		return 0, fmt.Errorf("byte size %q overflows uint64", raw)
	}

	return lo, nil
}

// FormatByteSize formats a byte count using IEC binary units (B, KiB, MiB, GiB, TiB, PiB)
// with no decimal for exact multiples and one decimal place otherwise.
func FormatByteSize(b uint64) string {
	const unit = uint64(1024)
	if b < unit {
		return strconv.FormatUint(b, 10) + " B"
	}

	names := [...]string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	sizes := [...]uint64{1 << 10, 1 << 20, 1 << 30, 1 << 40, 1 << 50}

	idx := 0
	for i := 1; i < len(sizes); i++ {
		if b >= sizes[i] {
			idx = i
		}
	}

	div := sizes[idx]
	whole := b / div
	rem := b % div
	if rem == 0 {
		return strconv.FormatUint(whole, 10) + " " + names[idx]
	}

	// div <= 1<<50 so rem*10 + div/2 cannot overflow uint64.
	tenths := (rem*10 + div/2) / div
	if tenths == 10 {
		whole++
		tenths = 0
	}

	if whole >= unit && idx+1 < len(names) {
		return "1 " + names[idx+1]
	}

	if tenths == 0 {
		return strconv.FormatUint(whole, 10) + " " + names[idx]
	}

	return strconv.FormatUint(whole, 10) + "." + strconv.FormatUint(tenths, 10) + " " + names[idx]
}
