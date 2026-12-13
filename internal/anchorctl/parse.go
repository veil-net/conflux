package anchorctl

import (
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

// Failed says the observer stopped of itself, its capture having ended, rather than being
// stopped or never started: anchor records why only then.
func (o Observer) Failed() bool {
	return strings.HasPrefix(o.Note, notObserving+": ")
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

		switch {
		case strings.HasPrefix(trimmed, "overlay"):
			if v, ok := cutTrimmed(trimmed, "overlay"); ok && singleToken(v) {
				st.Overlay = append(st.Overlay, v)
			}
		case strings.HasPrefix(trimmed, "interface"):
			if v, ok := cutTrimmed(trimmed, "interface"); ok && v != "" {
				st.Interface = v
			}
		case strings.HasPrefix(trimmed, "fallback"):
			if v, ok := cutTrimmed(trimmed, "fallback"); ok && singleToken(v) {
				st.FallbackListen = v
			}
		case strings.HasPrefix(trimmed, "works until"):
			if v, ok := cutTrimmed(trimmed, "works until"); ok && singleToken(v) {
				st.WorksUntil, _ = time.Parse(time.RFC3339, v)
			}
		case strings.HasPrefix(trimmed, "observer"):
			if note, ok := cutTrimmed(trimmed, "observer"); ok && note != "" {
				st.Observer = Observer{Running: !strings.HasPrefix(note, notObserving), Note: note}
			}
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
