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

		base, err := validateGuardianURL(opts.URL)
		if err != nil {
			return nil, err
		}

		return guardianResult(base), nil
	default:
		return nil, unsupportedRenewalError(m)
	}
}

func buildAlpha(cfg *config.Config, m *enrol.Manifest, opts Options) (*Result, error) {
	if opts.URL != "" {
		return nil, fmt.Errorf("%w", ErrAlphaURLOverride)
	}

	if err := m.CheckTaints(cfg.Taints); err != nil {
		return nil, err
	}

	taints := slices.Clone(m.Taints())
	slices.Sort(taints)
	taints = slices.Compact(taints)

	if len(taints) == 0 {
		return nil, errors.New("alpha credential grants no taints")
	}

	if err := config.ValidateTaints(taints); err != nil {
		return nil, err
	}

	var api string
	var err error
	switch {
	case cfg.APIBaseURL != "":
		if err = config.CheckAPIURL(cfg.APIBaseURL); err != nil {
			return nil, err
		}
		api = strings.TrimRight(cfg.APIBaseURL, "/")
	case m.RenewalURL() != "":
		api, err = renewalOrigin(m.RenewalURL())
		if err != nil {
			return nil, err
		}
	default:
		api = cfg.APIBase()
		if err = config.CheckAPIURL(api); err != nil {
			return nil, err
		}
		api = strings.TrimRight(api, "/")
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
	switch {
	case opts.URL != "":
		base, err = validateGuardianURL(opts.URL)
		if err != nil {
			return nil, err
		}
	case cfg.APIBaseURL != "":
		if err = config.CheckAPIURL(cfg.APIBaseURL); err != nil {
			return nil, err
		}
		base = strings.TrimRight(cfg.APIBaseURL, "/")
	default:
		base, err = renewalOrigin(m.RenewalURL())
		if err != nil {
			return nil, err
		}
	}

	return guardianResult(base), nil
}

func validateGuardianURL(raw string) (string, error) {
	if err := config.CheckAPIURL(raw); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}

	return strings.TrimRight(raw, "/"), nil
}

func renewalOrigin(raw string) (string, error) {
	u, err := config.ParseAPIURL(raw)
	if err != nil {
		return "", fmt.Errorf("renewalUrl: %w", err)
	}

	return strings.TrimRight(u.Scheme+"://"+u.Host, "/"), nil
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
