// Package pair classifies an enrolled credential's realm and builds canonical
// veilnet://pair URIs for mobile device pairing.
//
// It carries no secret material from the manifest -- only the public realm mode,
// API or guardian URL, and (for alpha) the granted taints.
package pair

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
)

const (
	// Scheme is the custom URI scheme for pairing links.
	Scheme = "veilnet"
	// Host is the authority host for pairing links.
	Host = "pair"
	// Version is the canonical pairing URI format version.
	Version = "1"
)

// Mode identifies the realm class encoded in a pairing URI.
type Mode string

const (
	ModeAlpha    Mode = "alpha"
	ModeGuardian Mode = "guardian"
)

var (
	ErrAlphaURLOverride = errors.New("--url cannot be used with an alpha realm credential")
	ErrNoGuardianURL    = errors.New("fixed-term credential has no guardian login URL; pass --url https://<guardian>")
	ErrInvalidURL       = errors.New("invalid guardian URL")
)

// Options configures pairing URI generation.
type Options struct {
	// URL overrides the guardian login URL (required for fixed-term credentials; refused for alpha).
	URL string
}

// Result holds the classified realm parameters and the canonical pairing URI.
type Result struct {
	Mode   Mode
	API    string   // set for ModeAlpha (canonical, no trailing slash)
	Taints []string // set for ModeAlpha (deduplicated, sorted lexicographically)
	URL    string   // set for ModeGuardian (canonical, no trailing slash)
	URI    string   // canonical veilnet://pair?... URI
}

// Build classifies m against cfg and opts and returns a canonical veilnet://pair URI.
func Build(cfg *config.Config, m *enrol.Manifest, opts Options) (*Result, error) {
	if cfg == nil {
		return nil, errors.New("config is nil")
	}

	if m == nil {
		return nil, errors.New("manifest is nil")
	}

	switch {
	case m.Alpha():
		return buildAlpha(cfg, m, opts)
	case m.Renews() && m.RenewalAuth() == enrol.AuthNodeSecret:
		return buildGuardian(cfg, m, opts)
	case m.FixedTerm():
		if opts.URL == "" {
			return nil, ErrNoGuardianURL
		}

		base, err := parseCanonicalURL(opts.URL, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
		}

		return guardianResult(base), nil
	default:
		return nil, unsupportedRenewalError(m)
	}
}

func buildAlpha(cfg *config.Config, m *enrol.Manifest, opts Options) (*Result, error) {
	if opts.URL != "" {
		return nil, ErrAlphaURLOverride
	}

	if err := m.CheckTaints(cfg.Taints); err != nil {
		return nil, err
	}

	taints := slices.Clone(m.Taints())
	slices.Sort(taints)
	taints = slices.Compact(taints)

	if err := config.ValidateTaints(taints); err != nil {
		return nil, err
	}

	api, err := resolveAPIBase(cfg, m)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString(Scheme)
	b.WriteString("://")
	b.WriteString(Host)
	b.WriteString("?v=")
	b.WriteString(Version)
	b.WriteString("&mode=")
	b.WriteString(string(ModeAlpha))
	b.WriteString("&api=")
	b.WriteString(url.QueryEscape(api))
	for _, t := range taints {
		b.WriteString("&taint=")
		b.WriteString(url.QueryEscape(t))
	}

	return &Result{
		Mode:   ModeAlpha,
		API:    api,
		Taints: taints,
		URI:    b.String(),
	}, nil
}

func buildGuardian(cfg *config.Config, m *enrol.Manifest, opts Options) (*Result, error) {
	var base string
	var err error
	if opts.URL != "" {
		base, err = parseCanonicalURL(opts.URL, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
		}
	} else {
		base, err = resolveAPIBase(cfg, m)
		if err != nil {
			return nil, err
		}
	}

	return guardianResult(base), nil
}

func resolveAPIBase(cfg *config.Config, m *enrol.Manifest) (string, error) {
	if cfg.APIBaseURL != "" {
		return parseCanonicalURL(cfg.APIBaseURL, true)
	}

	base, err := parseCanonicalURL(m.RenewalURL(), false)
	if err != nil {
		return "", fmt.Errorf("renewalUrl: %w", err)
	}

	return base, nil
}

// hasSpaceOrControl reports whether s contains any Unicode whitespace or control rune.
func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}

	return false
}

// safeURLLabel returns a redacted scheme://host label for error messages,
// dropping userinfo, path, query, and fragment so embedded secrets never leak.
func safeURLLabel(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || hasSpaceOrControl(u.Host) {
		return "<invalid URL>"
	}

	return u.Scheme + "://" + strings.ToLower(u.Host)
}

func parseCanonicalURL(raw string, keepPath bool) (string, error) {
	u, err := config.ParseAPIURL(raw)
	if err != nil {
		label := safeURLLabel(raw)
		parsed, pErr := url.Parse(raw)
		if pErr != nil {
			return "", fmt.Errorf("%s is not a valid URL", label)
		}
		if parsed.Scheme == "" || parsed.Hostname() == "" {
			return "", fmt.Errorf("%s is not an absolute URL with a host, such as %s", label, config.DefaultAPIBaseURL)
		}
		if parsed.Scheme == "http" {
			return "", fmt.Errorf("%s is plain http (set %s=1 to override, for tests)", label, config.InsecureAPIEnv)
		}

		return "", fmt.Errorf("%s has scheme %q, want https", label, parsed.Scheme)
	}

	label := safeURLLabel(raw)
	if u.User != nil {
		return "", fmt.Errorf("%s: URL must not include userinfo", label)
	}
	if u.ForceQuery || u.RawQuery != "" {
		return "", fmt.Errorf("%s: URL must not include a query string", label)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return "", fmt.Errorf("%s: URL must not include a fragment", label)
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("%s: URL must not have an empty port", label)
	}
	if hasSpaceOrControl(u.Hostname()) {
		return "", fmt.Errorf("%s: URL host must not contain whitespace or control characters", label)
	}

	origin := u.Scheme + "://" + strings.ToLower(u.Host)
	if keepPath {
		return origin + strings.TrimRight(u.EscapedPath(), "/"), nil
	}

	return origin, nil
}

func guardianResult(base string) *Result {
	uri := Scheme + "://" + Host + "?v=" + Version + "&mode=" + string(ModeGuardian) + "&url=" + url.QueryEscape(base)

	return &Result{
		Mode: ModeGuardian,
		URL:  base,
		URI:  uri,
	}
}

func unsupportedRenewalError(m *enrol.Manifest) error {
	scheme := m.RenewalAuth()
	if !m.Renews() {
		if scheme == enrol.AuthAnchorID || scheme == enrol.AuthNodeSecret {
			return fmt.Errorf(
				"the credential says renewalAuth %q and carries no renewalUrl",
				scheme)
		}

		if scheme == "" {
			return errors.New("the credential carries renewalSecret and no renewalUrl")
		}
	}

	return fmt.Errorf(
		"the credential asks for renewalAuth %q and this conflux implements "+
			"%q and %q; upgrade conflux rather than pairing without it",
		scheme, enrol.AuthAnchorID, enrol.AuthNodeSecret)
}
