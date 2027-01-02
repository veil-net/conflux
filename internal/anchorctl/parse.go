package anchorctl

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Parsing anchorctl's human output is not lovely, and it is still the right trade.
//
// The alternative for the one fact conflux genuinely needs -- the AnchorID, which
// the renewal route requires -- is `anchorctl id -identity FILE -root FILE`, and
// that wants the identity as a file on disk. Writing the private key out to learn a
// public name is a worse bargain than reading a line.
//
// What makes it safe is that these parsers are pinned by tests against output in the
// shape the shipped binary prints it. An anchor upgrade that changes the format fails
// a test here rather than a deployment somewhere else.
//
// Every line that matters is a key and a value, the key first: `anchor ID` from
// start, and the tabwriter rows of status, `  overlay  ADDR`, `  interface  NAME`,
// `  fallback  ADDR`, `  works until  TIME` and `  observer  NOTE`. So each is read by its leading fields, and
// a line of any other shape is skipped.

// Started is what a successful `start` reported.
type Started struct {
	ID string
}

// ParseStarted reads the output of `anchorctl start`.
//
// The ID comes free with the call conflux was making anyway, which is why this is
// the preferred way to learn it.
func ParseStarted(stdout string) Started {
	var s Started

	for line := range strings.Lines(stdout) {
		if id, ok := cutRow(line, "anchor"); ok && singleToken(id) && strings.HasPrefix(id, "anchor") {
			s.ID = id

			break
		}
	}

	return s
}

// Status is what `anchorctl status` reported, as far as conflux reads it.
type Status struct {
	Running    bool
	ID         string
	Overlay    []string
	WorksUntil time.Time

	// Interface is the network interface a TUN anchor holds, as the platform named it:
	// the name anchor asked for where it is honoured (its own, `anchor` and the start of
	// its AnchorID, unless one was configured), and the unit macOS or a BSD gave it.
	// Empty in userspace, where there is none.
	Interface string

	// FallbackListen is the TCP address the stream-fallback listener bound, as
	// `anchorctl status` reports it on its `fallback` row, or empty when disabled.
	FallbackListen string

	// DNSListen is the UDP address the local DNS stub bound, as `anchorctl status`
	// reports it on its `dns` row, or empty when disabled.
	DNSListen string

	// Observer is the observer's row, which status prints whether or not an anchor
	// runs: anchord always serves the observer.
	Observer Observer
}

// Observer is what status said of the daemon's observer.
type Observer struct {
	// Running says it is observing now.
	Running bool

	// Note is the row as anchorctl wrote it: "af_packet, 12 flows held, 3480 packets
	// taken; credential valid until …", "not observing", or "not observing: " and why a
	// capture that was running stopped.
	Note string
}

// notObserving is how the row of an observer that is not running begins.
const notObserving = "not observing"

// NotObservingPrefix begins the row of an observer whose capture ended with a reason.
const NotObservingPrefix = notObserving + ": "

// Failed says the observer stopped of itself, its capture having ended, rather than being
// stopped or never started: anchor records why only then.
func (o Observer) Failed() bool {
	return strings.HasPrefix(o.Note, NotObservingPrefix)
}

// ParseStatus reads the output of `anchorctl status`.
func ParseStatus(stdout string) Status {
	var st Status

	for line := range strings.Lines(stdout) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if id, ok := cutTrimmed(trimmed, "anchor"); ok && singleToken(id) && strings.HasPrefix(id, "anchor") {
			st.Running, st.ID = true, id

			continue
		}

		if v, ok := cutTrimmed(trimmed, "overlay"); ok {
			if singleToken(v) {
				st.Overlay = append(st.Overlay, v)
			}
		} else if v, ok := cutTrimmed(trimmed, "interface"); ok {
			st.Interface = v
		} else if v, ok := cutTrimmed(trimmed, "fallback"); ok {
			if singleToken(v) {
				st.FallbackListen = v
			}
		} else if v, ok := cutTrimmed(trimmed, "dns"); ok {
			if singleToken(v) {
				st.DNSListen = v
			}
		} else if v, ok := cutTrimmed(trimmed, "works until"); ok {
			if singleToken(v) {
				st.WorksUntil, _ = time.Parse(time.RFC3339, v)
			}
		} else if note, ok := cutTrimmed(trimmed, "observer"); ok {
			st.Observer = Observer{Running: !strings.HasPrefix(note, notObserving), Note: note}
		}
	}

	return st
}

// ParseRenewed reads, from what `anchorctl renew` prints, when the credential the anchor took
// expires by anchor's reading of it -- its `works until` row, the chain's own expiry, which the
// `renew by` row above it is not where a cut above comes first -- or the zero time where it
// printed none.
func ParseRenewed(stdout string) time.Time {
	for line := range strings.Lines(stdout) {
		if v, ok := cutRow(line, "works until"); ok && singleToken(v) {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				return t
			}
		}
	}

	return time.Time{}
}

// Peer is one row of `anchorctl peers -wide -ids`: a peer eligible for data exchange.
type Peer struct {
	ID           string
	OverlayIPv6  string
	OverlayIPv4  string
	Connected    bool
	OffersRelay  bool
	Carrier      string
	Reachability string
	RTT          string
}

// ParsePeers reads the table `anchorctl peers -wide -ids` prints. `anchorctl` filters to
// CanExchangeData peers and pads columns with at least two spaces, so single spaces inside
// headers such as "REALM PATH" stay intact. Empty cells ("-" or "?"), empty output, and
// "no peers" yield nil.
func ParsePeers(stdout string) []Peer {
	var (
		sawHeader bool
		cells     []string
		out       []Peer
	)

	var (
		idIdx    = -1
		relayIdx = -1
		stateIdx = -1
		carrIdx  = -1
		overIdx  = -1
		ipv4Idx  = -1
		reachIdx = -1
		rttIdx   = -1
	)

	for line := range strings.Lines(stdout) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if !sawHeader {
			if strings.EqualFold(trimmed, "no peers") {
				return nil
			}

			sawHeader = true
			cells = splitTabwriterRow(cells[:0], line)
			for i, h := range cells {
				switch {
				case strings.EqualFold(h, "ANCHOR"):
					idIdx = i
				case strings.EqualFold(h, "RELAY"):
					relayIdx = i
				case strings.EqualFold(h, "STATE"):
					stateIdx = i
				case strings.EqualFold(h, "CARRIER"):
					carrIdx = i
				case strings.EqualFold(h, "OVERLAY"):
					overIdx = i
				case strings.EqualFold(h, "IPV4"):
					ipv4Idx = i
				case strings.EqualFold(h, "REACH"):
					reachIdx = i
				case strings.EqualFold(h, "RTT"):
					rttIdx = i
				}
			}

			if idIdx < 0 {
				return nil
			}

			continue
		}

		cells = splitTabwriterRow(cells[:0], line)
		id := optCell(cells, idIdx)
		if id == "" {
			continue
		}

		out = append(out, Peer{
			ID:           id,
			OverlayIPv6:  optCell(cells, overIdx),
			OverlayIPv4:  optCell(cells, ipv4Idx),
			Connected:    strings.EqualFold(optCell(cells, stateIdx), "connected"),
			OffersRelay:  strings.EqualFold(optCell(cells, relayIdx), "yes"),
			Carrier:      optCell(cells, carrIdx),
			Reachability: optCell(cells, reachIdx),
			RTT:          optCell(cells, rttIdx),
		})
	}

	return out
}

func splitTabwriterRow(dst []string, line string) []string {
	line = strings.TrimRight(line, "\r\n")
	cells := dst

	i := 0
	for i < len(line) && line[i] == ' ' {
		i++
	}

	start := i
	for i < len(line) {
		if line[i] == ' ' {
			j := i
			for j < len(line) && line[j] == ' ' {
				j++
			}

			if j-i >= 2 {
				if cell := strings.TrimSpace(line[start:i]); cell != "" {
					cells = append(cells, cell)
				}

				start, i = j, j

				continue
			}

			i = j

			continue
		}

		i++
	}

	if start < len(line) {
		if cell := strings.TrimSpace(line[start:]); cell != "" {
			cells = append(cells, cell)
		}
	}

	return cells
}

func optCell(row []string, idx int) string {
	if idx < 0 || idx >= len(row) {
		return ""
	}

	v := row[idx]
	if v == "-" || v == "?" {
		return ""
	}

	return v
}

// ParseObserving reads the AnchorID `anchorctl observe` names the observer as, in full on
// its `as` row, or "" where it names none.
func ParseObserving(stdout string) string {
	for line := range strings.Lines(stdout) {
		if id, ok := cutRow(line, "as"); ok && singleToken(id) && strings.HasPrefix(id, "anchor") {
			return id
		}
	}

	return ""
}

// cutRow trims surrounding whitespace and splits key from its value.
func cutRow(line, key string) (string, bool) {
	return cutTrimmed(strings.TrimSpace(line), key)
}

// cutTrimmed returns the trimmed remainder after key when s starts with key
// followed by ASCII space or tab.
func cutTrimmed(s, key string) (string, bool) {
	rest, ok := strings.CutPrefix(s, key)
	if !ok || len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}

	return strings.TrimLeft(rest, " \t"), true
}

// singleToken reports whether s is non-empty and contains no ASCII whitespace.
func singleToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t")
}

// MetricConnections is the gauge conflux watches: how many QUIC connections the
// anchor is holding right now.
//
// On an uplink it is the whole story. A link is point-to-point and carries exactly
// one peer, so a sustained zero is a link that has ended rather than a realm that is
// quiet -- and anchor does not reopen a link that ends.
const MetricConnections = "anchor_connections"

// ParseMetric reads one sample from the output of `anchorctl metrics`.
//
// One sample per line, name then value, padded by a tabwriter. A labelled sample
// carries its labels in the name, so asking for a bare name finds only the unlabelled
// series. An observation summary -- "n=3 mean=..." -- has no single value and reads
// as absent rather than half-read.
func ParseMetric(stdout, name string) (float64, bool) {
	for line := range strings.Lines(stdout) {
		if val, ok := cutRow(line, name); ok && singleToken(val) {
			v, err := strconv.ParseFloat(val, 64)

			return v, err == nil
		}
	}

	return 0, false
}

// EventKindCredRenewalDue is the name `anchorctl events` prints for EventCredRenewalDue.
const EventKindCredRenewalDue = "cred-renewal-due"

// ParseEvent reads one line from `anchorctl events`:
// `<HH:MM:SS>  <kind> [<detail>]`. Dropped-event notices (`... N events dropped (watcher behind)`)
// and malformed/blank lines return ok=false.
func ParseEvent(line string) (kind, detail string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", false
	}

	// TimeOnly timestamp followed by whitespace and the event kind (or "...").
	i := strings.IndexAny(trimmed, " \t")
	if i < 0 || !isTimeOnly(trimmed[:i]) {
		return "", "", false
	}

	rest := strings.TrimLeft(trimmed[i:], " \t")
	if rest == "" || strings.HasPrefix(rest, "...") {
		return "", "", false
	}

	if j := strings.IndexAny(rest, " \t"); j >= 0 {
		return rest[:j], strings.TrimSpace(rest[j:]), true
	}

	return rest, "", true
}

// ParseCredRenewalDueExpiry extracts the credential expiry timestamp from anchor's
// cred-renewal-due event detail ("... expires at <RFC3339> ..."). Returns ok=false
// when the detail carries no parseable RFC3339 timestamp.
func ParseCredRenewalDueExpiry(detail string) (time.Time, bool) {
	_, after, found := strings.Cut(detail, "expires at ")
	if !found {
		return time.Time{}, false
	}

	tok := after
	if i := strings.IndexAny(tok, " \t"); i >= 0 {
		tok = tok[:i]
	}

	t, err := time.Parse(time.RFC3339, tok)
	if err != nil {
		return time.Time{}, false
	}

	return t.UTC().Truncate(time.Second), true
}

// isTimeOnly reports whether s has the exact shape HH:MM:SS (time.TimeOnly).
func isTimeOnly(s string) bool {
	if len(s) != 8 || s[2] != ':' || s[5] != ':' {
		return false
	}

	for _, i := range []int{0, 1, 3, 4, 6, 7} {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

// DataStatus is what bare `anchorctl data` (or `data -start`) prints, with secrets omitted.
type DataStatus struct {
	Running        bool
	AnchorAttached bool
	Dir            string
	Zone           string
	PQCSuite       string
	S3Listen       string
	S3Region       string
	S3AccessKeyID  string
	S3Endpoints    []string
	MaxBytes       uint64
	MaxObjectBytes uint64
	StoredBytes    uint64
	AvailableBytes uint64
	DiskFreeBytes  uint64
	DiskTotalBytes uint64
	Buckets        uint64
	Objects        uint64
	Shards         uint64
	ActiveStreams  uint64
	TotalOps       uint64
	TotalRefused   uint64
	TotalRepairs   uint64
	TotalBitrot    uint64
	TotalCanaries  uint64
}

// ParseDataStatus reads the output of `anchorctl data` or `anchorctl data -start`.
// Any one-time AWS_SECRET_ACCESS_KEY line emitted by `-start` is ignored and never stored.
func ParseDataStatus(stdout string) DataStatus {
	var st DataStatus

	for line := range strings.Lines(stdout) {
		if v, ok := cutRow(line, "running:"); ok {
			st.Running = v == "true"
		} else if v, ok := cutRow(line, "anchor_attached:"); ok {
			st.AnchorAttached = v == "true"
		} else if v, ok := cutRow(line, "dir:"); ok {
			st.Dir = v
		} else if v, ok := cutRow(line, "zone:"); ok {
			st.Zone = v
		} else if v, ok := cutRow(line, "pqc_suite:"); ok {
			st.PQCSuite = v
		} else if v, ok := cutRow(line, "s3_listen:"); ok {
			if rest, key, hasKey := strings.Cut(v, "access_key_id:"); hasKey {
				st.S3AccessKeyID = strings.TrimSpace(key)
				v = strings.TrimSpace(rest)
			}
			if listen, region, hasReg := strings.Cut(v, "region:"); hasReg {
				st.S3Listen = strings.TrimSpace(listen)
				st.S3Region = strings.TrimSpace(region)
			} else {
				st.S3Listen = strings.TrimSpace(v)
			}
		} else if v, ok := cutRow(line, "s3_endpoint:"); ok {
			if ep := strings.TrimSpace(v); ep != "" {
				st.S3Endpoints = append(st.S3Endpoints, ep)
			}
		} else if v, ok := cutRow(line, "max_bytes:"); ok {
			parseRowCounts(v, &st.MaxBytes, func(key string, n uint64) {
				switch key {
				case "stored_bytes:":
					st.StoredBytes = n
				case "available_bytes:":
					st.AvailableBytes = n
				}
			})
		} else if v, ok := cutRow(line, "max_object_bytes:"); ok {
			if strings.EqualFold(v, "unlimited") {
				st.MaxObjectBytes = 0
			} else if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				st.MaxObjectBytes = n
			}
		} else if v, ok := cutRow(line, "disk_free_bytes:"); ok {
			parseRowCounts(v, &st.DiskFreeBytes, func(key string, n uint64) {
				if key == "disk_total_bytes:" {
					st.DiskTotalBytes = n
				}
			})
		} else if v, ok := cutRow(line, "buckets:"); ok {
			parseRowCounts(v, &st.Buckets, func(key string, n uint64) {
				switch key {
				case "objects:":
					st.Objects = n
				case "shards:":
					st.Shards = n
				case "active_streams:":
					st.ActiveStreams = n
				}
			})
		} else if v, ok := cutRow(line, "ops:"); ok {
			parseRowCounts(v, &st.TotalOps, func(key string, n uint64) {
				switch key {
				case "refused:":
					st.TotalRefused = n
				case "repairs:":
					st.TotalRepairs = n
				case "bitrot:":
					st.TotalBitrot = n
				case "canaries:":
					st.TotalCanaries = n
				}
			})
		}
	}

	return st
}

// RotatedS3Credentials holds the credentials returned by `anchorctl data -rotate-s3-keys`.
// String and GoString redact SecretAccessKey.
type RotatedS3Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	Region          string
	Endpoints       []string
}

func (r RotatedS3Credentials) String() string {
	secret := ""
	if r.SecretAccessKey != "" {
		secret = "<redacted>"
	}

	return fmt.Sprintf("RotatedS3Credentials{accessKeyId:%q secretAccessKey:%q region:%q endpoints:%v}",
		r.AccessKeyID, secret, r.Region, r.Endpoints)
}

func (r RotatedS3Credentials) GoString() string { return r.String() }

// ParseRotatedS3Credentials parses the output of `anchorctl data -rotate-s3-keys`.
// Returned errors never include raw secret lines or values.
func ParseRotatedS3Credentials(stdout string) (RotatedS3Credentials, error) {
	var r RotatedS3Credentials

	for line := range strings.Lines(stdout) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "AWS_ACCESS_KEY_ID="):
			r.AccessKeyID = strings.TrimSpace(strings.TrimPrefix(trimmed, "AWS_ACCESS_KEY_ID="))
		case strings.HasPrefix(trimmed, "AWS_SECRET_ACCESS_KEY="):
			r.SecretAccessKey = strings.TrimSpace(strings.TrimPrefix(trimmed, "AWS_SECRET_ACCESS_KEY="))
		case strings.HasPrefix(trimmed, "AWS_DEFAULT_REGION="):
			r.Region = strings.TrimSpace(strings.TrimPrefix(trimmed, "AWS_DEFAULT_REGION="))
		case strings.HasPrefix(trimmed, "endpoint_url="):
			if ep := strings.TrimSpace(strings.TrimPrefix(trimmed, "endpoint_url=")); ep != "" {
				r.Endpoints = append(r.Endpoints, ep)
			}
		}
	}

	if r.AccessKeyID == "" || r.SecretAccessKey == "" {
		return RotatedS3Credentials{}, errors.New("anchorctl data -rotate-s3-keys returned incomplete S3 credentials")
	}

	return r, nil
}

// parseRowCounts parses a status row of the form "<num>  <key> <num> ..." without
// allocating a slice.
func parseRowCounts(rest string, first *uint64, set func(string, uint64)) {
	nextToken := func() (string, bool) {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			return "", false
		}

		if i := strings.IndexAny(rest, " \t"); i >= 0 {
			tok := rest[:i]
			rest = rest[i:]

			return tok, true
		}

		tok := rest
		rest = ""

		return tok, true
	}

	if tok, ok := nextToken(); ok {
		if n, err := strconv.ParseUint(tok, 10, 64); err == nil {
			*first = n
		}
	}

	for {
		key, ok := nextToken()
		if !ok {
			return
		}

		val, ok := nextToken()
		if !ok {
			return
		}

		if n, err := strconv.ParseUint(val, 10, 64); err == nil {
			set(key, n)
		}
	}
}
