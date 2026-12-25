package pair

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
)

func decodeManifest(t *testing.T, fields map[string]any) (*enrol.Manifest, config.Envelope) {
	t.Helper()

	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	env := config.Envelope(base64.StdEncoding.EncodeToString(raw))

	m, err := enrol.Decode(env)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	return m, env
}

func alphaFields(overrides map[string]any) map[string]any {
	doc := map[string]any{
		"formatVersion": 1,
		"kind":          "anchor",
		"realm":         "8f3a1c04be77d2e5aa",
		"genesis":       "0011223344556677",
		"identity":      "alpha-identity-sentinel-9f8e7d6c",
		"chain":         base64.StdEncoding.EncodeToString([]byte("alpha-chain-sentinel-11223344")),
		"notAfter":      "2030-10-06T04:12:00.000Z",
		"issuedAt":      "2026-09-06T04:12:00.000Z",
		"taints":        []string{"team-alpha"},
		"renewalUrl":    "https://api.veilnet.com.au/ghosts/alpha/renew",
		"renewalAuth":   "anchor-id",
	}
	for k, v := range overrides {
		if v == nil {
			delete(doc, k)
		} else {
			doc[k] = v
		}
	}

	return doc
}

func guardianFields(overrides map[string]any) map[string]any {
	doc := map[string]any{
		"formatVersion": 1,
		"kind":          "anchor",
		"realm":         "1a2b3c4d5e6f7788",
		"genesis":       "9988776655443322",
		"identity":      "guardian-identity-sentinel-5a4b3c2d",
		"chain":         base64.StdEncoding.EncodeToString([]byte("guardian-chain-sentinel-55667788")),
		"notAfter":      "2030-10-06T04:12:00.000Z",
		"issuedAt":      "2026-09-06T04:12:00.000Z",
		"taints":        []string{"corp"},
		"renewalUrl":    "https://guardian.example.com:8443/api/nodes/n1/renew",
		"renewalAuth":   "node-secret",
		"renewalSecret": "node-123.guardian-secret-sentinel-deadbeef",
	}
	for k, v := range overrides {
		if v == nil {
			delete(doc, k)
		} else {
			doc[k] = v
		}
	}

	return doc
}

func fixedTermFields(overrides map[string]any) map[string]any {
	doc := map[string]any{
		"formatVersion": 1,
		"kind":          "anchor",
		"realm":         "deadbeef01020304",
		"genesis":       "0102030405060708",
		"identity":      "fixed-identity-sentinel-cafebabe",
		"chain":         base64.StdEncoding.EncodeToString([]byte("fixed-chain-sentinel-9900aabb")),
		"notAfter":      "2126-10-06T04:12:00.000Z",
		"issuedAt":      "2026-09-06T04:12:00.000Z",
		"taints":        []string{"exit"},
	}
	for k, v := range overrides {
		if v == nil {
			delete(doc, k)
		} else {
			doc[k] = v
		}
	}

	return doc
}

func TestBuildNilGuards(t *testing.T) {
	m, _ := decodeManifest(t, alphaFields(nil))
	cfg := &config.Config{Mode: config.ModeTUN}

	if _, err := Build(nil, m, Options{}); err == nil {
		t.Fatal("Build(nil, m) succeeded, want error")
	}

	if _, err := Build(cfg, nil, Options{}); err == nil {
		t.Fatal("Build(cfg, nil) succeeded, want error")
	}
}

func TestBuildAlpha(t *testing.T) {
	t.Run("single taint from renewalUrl origin", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(nil))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		if got.Mode != ModeAlpha {
			t.Errorf("Mode = %q, want %q", got.Mode, ModeAlpha)
		}
		if got.API != "https://api.veilnet.com.au" {
			t.Errorf("API = %q, want %q", got.API, "https://api.veilnet.com.au")
		}
		if got.URL != "" {
			t.Errorf("URL = %q, want empty", got.URL)
		}
		if !slices.Equal(got.Taints, []string{"team-alpha"}) {
			t.Errorf("Taints = %v, want [team-alpha]", got.Taints)
		}

		wantURI := "veilnet://pair?v=1&mode=alpha&api=" + url.QueryEscape("https://api.veilnet.com.au") + "&taint=team-alpha"
		if got.URI != wantURI {
			t.Errorf("URI = %q, want %q", got.URI, wantURI)
		}
	})

	t.Run("multiple unsorted duplicate taints canonical order and no mutation", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"taints":     []string{"zeta", "alpha/one", "beta", "zeta", "alpha/one"},
			"renewalUrl": "https://custom-alpha.example.net:9443/ghosts/alpha/renew",
		}))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"beta", "zeta", "alpha/one"}}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		wantTaints := []string{"alpha/one", "beta", "zeta"}
		if !slices.Equal(got.Taints, wantTaints) {
			t.Errorf("Taints = %v, want %v", got.Taints, wantTaints)
		}
		// Original manifest slice must remain untouched.
		if !slices.Equal(m.Taints(), []string{"zeta", "alpha/one", "beta", "zeta", "alpha/one"}) {
			t.Errorf("manifest taints mutated to %v", m.Taints())
		}

		wantURI := "veilnet://pair?v=1&mode=alpha" +
			"&api=" + url.QueryEscape("https://custom-alpha.example.net:9443") +
			"&taint=" + url.QueryEscape("alpha/one") +
			"&taint=beta" +
			"&taint=zeta"
		if got.URI != wantURI {
			t.Errorf("URI = %q, want %q", got.URI, wantURI)
		}
	})

	t.Run("custom cfg.APIBaseURL with trailing slash trimmed", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(nil))
		cfg := &config.Config{
			Mode:       config.ModeTUN,
			APIBaseURL: "https://override.example.org///",
			Taints:     []string{"team-alpha"},
		}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		if got.API != "https://override.example.org" {
			t.Errorf("API = %q, want %q", got.API, "https://override.example.org")
		}

		wantURI := "veilnet://pair?v=1&mode=alpha&api=" + url.QueryEscape("https://override.example.org") + "&taint=team-alpha"
		if got.URI != wantURI {
			t.Errorf("URI = %q, want %q", got.URI, wantURI)
		}
	})

	t.Run("absent renewalAuth with renewalUrl classified as alpha", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"renewalAuth": nil,
		}))
		cfg := &config.Config{Mode: config.ModeTUN}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.Mode != ModeAlpha {
			t.Errorf("Mode = %q, want %q", got.Mode, ModeAlpha)
		}
	})

	t.Run("insecure http allowed when CONFLUX_ALLOW_INSECURE_API=1", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "1")

		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"renewalUrl": "http://127.0.0.1:8080/ghosts/alpha/renew",
		}))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.API != "http://127.0.0.1:8080" {
			t.Errorf("API = %q, want http://127.0.0.1:8080", got.API)
		}
	})

	t.Run("uppercase scheme and host normalized", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"renewalUrl": "HTTPS://API.VeilNet.COM.AU/ghosts/alpha/renew",
		}))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.API != "https://api.veilnet.com.au" {
			t.Errorf("API = %q, want https://api.veilnet.com.au", got.API)
		}

		cfg.APIBaseURL = "HTTPS://Guardian.Example.COM/"
		got, err = Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.API != "https://guardian.example.com" {
			t.Errorf("API = %q, want https://guardian.example.com", got.API)
		}
	})

	t.Run("subpath preserved for cfg.APIBaseURL and stripped for renewalUrl", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"renewalUrl": "https://guardian.example.com/subpath/renew",
		}))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.API != "https://guardian.example.com" {
			t.Errorf("API from renewalUrl = %q, want origin-only https://guardian.example.com", got.API)
		}

		cfg.APIBaseURL = "https://guardian.example.com/subpath/"
		got, err = Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.API != "https://guardian.example.com/subpath" {
			t.Errorf("API from cfg.APIBaseURL = %q, want https://guardian.example.com/subpath", got.API)
		}
	})
}

func TestBuildAlphaRefusals(t *testing.T) {
	t.Run("untainted alpha shared compartment", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"taints": []string{},
		}))
		cfg := &config.Config{Mode: config.ModeTUN}

		if _, err := Build(cfg, m, Options{}); err == nil {
			t.Fatal("Build succeeded for untainted alpha credential, want error")
		}
	})

	t.Run("taint mismatch", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"taints": []string{"team-a"},
		}))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-b"}}

		if _, err := Build(cfg, m, Options{}); err == nil {
			t.Fatal("Build succeeded for mismatched taints, want error")
		}
	})

	t.Run("url override refused", func(t *testing.T) {
		m, _ := decodeManifest(t, alphaFields(nil))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		_, err := Build(cfg, m, Options{URL: "https://guardian.example.com"})
		if !errors.Is(err, ErrAlphaURLOverride) {
			t.Fatalf("err = %v, want ErrAlphaURLOverride", err)
		}
	})

	t.Run("invalid cfg.APIBaseURL", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "")

		m, _ := decodeManifest(t, alphaFields(nil))
		cfg := &config.Config{
			Mode:       config.ModeTUN,
			APIBaseURL: "http://api.example.com",
			Taints:     []string{"team-alpha"},
		}

		if _, err := Build(cfg, m, Options{}); err == nil {
			t.Fatal("Build succeeded with plain http cfg.APIBaseURL, want error")
		}
	})

	t.Run("invalid renewalUrl when cfg.APIBaseURL empty", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "")

		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"renewalUrl": "http://api.example.com/renew",
		}))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		if _, err := Build(cfg, m, Options{}); err == nil {
			t.Fatal("Build succeeded with plain http renewalUrl, want error")
		}
	})

	t.Run("invalid taint name", func(t *testing.T) {
		for _, bad := range []string{"a,b", "a b", "a@b", "a+b"} {
			m, _ := decodeManifest(t, alphaFields(map[string]any{
				"taints": []string{bad},
			}))
			cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{bad}}

			if _, err := Build(cfg, m, Options{}); err == nil {
				t.Errorf("Build accepted invalid taint %q", bad)
			}
		}
	})

	t.Run("rejected url components in cfg.APIBaseURL and renewalUrl", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "")
		badURLs := []string{
			"https://user:s3cr3t@guardian.example.com",
			"https://guardian.example.com/login?token=abc",
			"https://guardian.example.com/#frag",
			"https://guardian.example.com/?a=1/",
			"https://example.com:/",
			"https://[::1]:/",
			"https://example.com ",
			"https://ex ample.com",
			"https://ex%20ample.com",
			"https://ex\u00a0ample.com",
			"https://guardian.example.com?",
			"https://guardian.example.com#",
			"https://guardian.example.com/#",
		}
		m, _ := decodeManifest(t, alphaFields(nil))
		for _, bad := range badURLs {
			cfg := &config.Config{
				Mode:       config.ModeTUN,
				APIBaseURL: bad,
				Taints:     []string{"team-alpha"},
			}
			if _, err := Build(cfg, m, Options{}); err == nil {
				t.Errorf("alpha Build accepted cfg.APIBaseURL=%q", bad)
			}

			badManifest, _ := decodeManifest(t, alphaFields(map[string]any{"renewalUrl": bad}))
			plainCfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}
			if _, err := Build(plainCfg, badManifest, Options{}); err == nil {
				t.Errorf("alpha Build accepted renewalUrl=%q", bad)
			}
		}
	})

	t.Run("redacted error when renewalUrl fails ParseAPIURL", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "")
		m, _ := decodeManifest(t, alphaFields(map[string]any{
			"renewalUrl": "http://u:SENTINEL@guardian.example.com/renew?tok=QSECRET",
		}))
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		_, err := Build(cfg, m, Options{})
		if err == nil {
			t.Fatal("Build succeeded with plain http renewalUrl containing secrets")
		}
		if strings.Contains(err.Error(), "SENTINEL") || strings.Contains(err.Error(), "QSECRET") {
			t.Errorf("error leaked secret material: %v", err)
		}
		if !strings.Contains(err.Error(), config.InsecureAPIEnv) {
			t.Errorf("error missing %s hint: %v", config.InsecureAPIEnv, err)
		}
	})
}

func TestBuildGuardian(t *testing.T) {
	t.Run("from renewalUrl origin including non-default port", func(t *testing.T) {
		m, _ := decodeManifest(t, guardianFields(nil))
		cfg := &config.Config{Mode: config.ModeTUN}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		if got.Mode != ModeGuardian {
			t.Errorf("Mode = %q, want %q", got.Mode, ModeGuardian)
		}
		if got.URL != "https://guardian.example.com:8443" {
			t.Errorf("URL = %q, want %q", got.URL, "https://guardian.example.com:8443")
		}
		if got.API != "" {
			t.Errorf("API = %q, want empty", got.API)
		}
		if len(got.Taints) != 0 {
			t.Errorf("Taints = %v, want empty", got.Taints)
		}
		if strings.Contains(got.URI, url.QueryEscape(config.DefaultAPIBaseURL)) {
			t.Errorf("URI unexpectedly fell back to DefaultAPIBaseURL: %s", got.URI)
		}

		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://guardian.example.com:8443")
		if got.URI != wantURI {
			t.Errorf("URI = %q, want %q", got.URI, wantURI)
		}
	})

	t.Run("from cfg.APIBaseURL with trailing slash trimmed", func(t *testing.T) {
		m, _ := decodeManifest(t, guardianFields(nil))
		cfg := &config.Config{
			Mode:       config.ModeTUN,
			APIBaseURL: "https://portal.example.org/",
		}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.URL != "https://portal.example.org" {
			t.Errorf("URL = %q, want %q", got.URL, "https://portal.example.org")
		}
		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://portal.example.org")
		if got.URI != wantURI {
			t.Errorf("URI = %q, want %q", got.URI, wantURI)
		}
	})

	t.Run("url override takes precedence over cfg and manifest", func(t *testing.T) {
		m, _ := decodeManifest(t, guardianFields(nil))
		cfg := &config.Config{
			Mode:       config.ModeTUN,
			APIBaseURL: "https://portal.example.org",
		}

		got, err := Build(cfg, m, Options{URL: "https://login.example.net:9443//"})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.URL != "https://login.example.net:9443" {
			t.Errorf("URL = %q, want %q", got.URL, "https://login.example.net:9443")
		}
		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://login.example.net:9443")
		if got.URI != wantURI {
			t.Errorf("URI = %q, want %q", got.URI, wantURI)
		}
	})

	t.Run("empty taints allowed for guardian", func(t *testing.T) {
		m, _ := decodeManifest(t, guardianFields(map[string]any{
			"taints": []string{},
		}))
		cfg := &config.Config{Mode: config.ModeTUN}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.Mode != ModeGuardian {
			t.Errorf("Mode = %q, want %q", got.Mode, ModeGuardian)
		}
	})

	t.Run("uppercase scheme and host normalized", func(t *testing.T) {
		m, _ := decodeManifest(t, guardianFields(map[string]any{
			"renewalUrl": "HTTPS://Guardian.Example.COM/api/nodes/n1/renew",
		}))
		cfg := &config.Config{Mode: config.ModeTUN}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.URL != "https://guardian.example.com" {
			t.Errorf("URL = %q, want https://guardian.example.com", got.URL)
		}

		got, err = Build(cfg, m, Options{URL: "HTTPS://Guardian.Example.COM/"})
		if err != nil {
			t.Fatalf("Build(opts.URL): %v", err)
		}
		if got.URL != "https://guardian.example.com" {
			t.Errorf("URL from opts.URL = %q, want https://guardian.example.com", got.URL)
		}
	})

	t.Run("subpath preserved for opts.URL and cfg.APIBaseURL, origin-only for renewalUrl", func(t *testing.T) {
		m, _ := decodeManifest(t, guardianFields(map[string]any{
			"renewalUrl": "https://guardian.example.com/api/nodes/n1/renew",
		}))
		cfg := &config.Config{Mode: config.ModeTUN}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build(renewalUrl): %v", err)
		}
		if got.URL != "https://guardian.example.com" {
			t.Errorf("URL from renewalUrl = %q, want origin-only https://guardian.example.com", got.URL)
		}

		cfg.APIBaseURL = "https://guardian.example.com/subpath/"
		got, err = Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build(cfg.APIBaseURL): %v", err)
		}
		if got.URL != "https://guardian.example.com/subpath" {
			t.Errorf("URL from cfg.APIBaseURL = %q, want https://guardian.example.com/subpath", got.URL)
		}

		got, err = Build(cfg, m, Options{URL: "https://guardian.example.com/subpath/"})
		if err != nil {
			t.Fatalf("Build(opts.URL): %v", err)
		}
		if got.URL != "https://guardian.example.com/subpath" {
			t.Errorf("URL from opts.URL = %q, want https://guardian.example.com/subpath", got.URL)
		}
	})
}

func TestBuildGuardianRefusals(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "")

	m, _ := decodeManifest(t, guardianFields(nil))
	cfg := &config.Config{Mode: config.ModeTUN}

	t.Run("invalid url override", func(t *testing.T) {
		for _, bad := range []string{
			"http://guardian.example.com",
			"guardian.example.com",
			"https://",
			"ftp://guardian.example.com",
			"https://user:s3cr3t@guardian.example.com",
			"https://guardian.example.com/login?token=abc",
			"https://guardian.example.com/#frag",
			"https://guardian.example.com/?a=1/",
			"https://example.com:/",
			"https://[::1]:/",
			"https://example.com ",
			"https://ex ample.com",
			"https://ex%20ample.com",
			"https://ex\u00a0ample.com",
			"https://guardian.example.com?",
			"https://guardian.example.com#",
			"https://guardian.example.com/#",
		} {
			_, err := Build(cfg, m, Options{URL: bad})
			if !errors.Is(err, ErrInvalidURL) {
				t.Errorf("Build(URL=%q) err = %v, want ErrInvalidURL", bad, err)
				continue
			}
			if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "token=abc") || strings.Contains(err.Error(), "#frag") {
				t.Errorf("Build(URL=%q) leaked secret/query/fragment in error: %v", bad, err)
			}
		}
	})

	t.Run("invalid cfg.APIBaseURL", func(t *testing.T) {
		for _, bad := range []string{
			"http://portal.example.org",
			"https://user:s3cr3t@guardian.example.com",
			"https://guardian.example.com/login?token=abc",
			"https://guardian.example.com/#frag",
			"https://guardian.example.com/?a=1/",
			"https://example.com:/",
			"https://[::1]:/",
			"https://example.com ",
			"https://ex ample.com",
			"https://ex%20ample.com",
			"https://ex\u00a0ample.com",
			"https://guardian.example.com?",
			"https://guardian.example.com#",
			"https://guardian.example.com/#",
		} {
			badCfg := &config.Config{
				Mode:       config.ModeTUN,
				APIBaseURL: bad,
			}
			if _, err := Build(badCfg, m, Options{}); err == nil {
				t.Errorf("Build succeeded with invalid cfg.APIBaseURL=%q, want error", bad)
			}
		}
	})

	t.Run("invalid m.RenewalURL", func(t *testing.T) {
		for _, bad := range []string{
			"http://guardian.example.com/renew",
			"https://user:s3cr3t@guardian.example.com",
			"https://guardian.example.com/login?token=abc",
			"https://guardian.example.com/#frag",
			"https://guardian.example.com/?a=1/",
			"https://example.com:/",
			"https://[::1]:/",
			"https://example.com ",
			"https://ex ample.com",
			"https://ex%20ample.com",
			"https://ex\u00a0ample.com",
			"https://guardian.example.com?",
			"https://guardian.example.com#",
			"https://guardian.example.com/#",
		} {
			badManifest, _ := decodeManifest(t, guardianFields(map[string]any{
				"renewalUrl": bad,
			}))
			if _, err := Build(cfg, badManifest, Options{}); err == nil {
				t.Errorf("Build succeeded with invalid renewalUrl=%q, want error", bad)
			}
		}
	})

	t.Run("redacted error when renewalUrl fails ParseAPIURL", func(t *testing.T) {
		t.Setenv(config.InsecureAPIEnv, "")
		badManifest, _ := decodeManifest(t, guardianFields(map[string]any{
			"renewalUrl": "http://u:SENTINEL@guardian.example.com/renew?tok=QSECRET",
		}))
		_, err := Build(cfg, badManifest, Options{})
		if err == nil {
			t.Fatal("Build succeeded with plain http renewalUrl containing secrets")
		}
		if strings.Contains(err.Error(), "SENTINEL") || strings.Contains(err.Error(), "QSECRET") {
			t.Errorf("error leaked secret material: %v", err)
		}
		if !strings.Contains(err.Error(), config.InsecureAPIEnv) {
			t.Errorf("error missing %s hint: %v", config.InsecureAPIEnv, err)
		}
	})
}

func TestBuildFixedTerm(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "")

	m, _ := decodeManifest(t, fixedTermFields(nil))
	cfg := &config.Config{Mode: config.ModeTUN}

	t.Run("refused without url", func(t *testing.T) {
		_, err := Build(cfg, m, Options{})
		if !errors.Is(err, ErrNoGuardianURL) {
			t.Fatalf("err = %v, want ErrNoGuardianURL", err)
		}
	})

	t.Run("refused without url even when cfg.APIBaseURL set", func(t *testing.T) {
		withAPI := &config.Config{Mode: config.ModeTUN, APIBaseURL: "https://api.example.com"}
		_, err := Build(withAPI, m, Options{})
		if !errors.Is(err, ErrNoGuardianURL) {
			t.Fatalf("err = %v, want ErrNoGuardianURL", err)
		}
	})

	t.Run("succeeds with valid url", func(t *testing.T) {
		got, err := Build(cfg, m, Options{URL: "https://guardian.local:8443/"})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.Mode != ModeGuardian {
			t.Errorf("Mode = %q, want %q", got.Mode, ModeGuardian)
		}
		if got.URL != "https://guardian.local:8443" {
			t.Errorf("URL = %q, want %q", got.URL, "https://guardian.local:8443")
		}
		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://guardian.local:8443")
		if got.URI != wantURI {
			t.Errorf("URI = %q, want %q", got.URI, wantURI)
		}
	})

	t.Run("refuses invalid url", func(t *testing.T) {
		for _, bad := range []string{
			"http://guardian.local",
			"https://user:s3cr3t@guardian.local",
			"https://guardian.local/login?token=abc",
			"https://guardian.local/#frag",
			"https://guardian.local/?a=1/",
			"https://example.com:/",
			"https://[::1]:/",
			"https://example.com ",
			"https://ex ample.com",
			"https://ex%20ample.com",
			"https://ex\u00a0ample.com",
			"https://guardian.example.com?",
			"https://guardian.example.com#",
			"https://guardian.example.com/#",
		} {
			_, err := Build(cfg, m, Options{URL: bad})
			if !errors.Is(err, ErrInvalidURL) {
				t.Errorf("Build(URL=%q) err = %v, want ErrInvalidURL", bad, err)
			}
		}
	})

	t.Run("normalizes case and preserves subpath", func(t *testing.T) {
		got, err := Build(cfg, m, Options{URL: "HTTPS://Guardian.Example.COM/subpath/"})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if got.URL != "https://guardian.example.com/subpath" {
			t.Errorf("URL = %q, want https://guardian.example.com/subpath", got.URL)
		}
	})
}

func TestBuildUnknownAndMalformedRenewalAuth(t *testing.T) {
	cfg := &config.Config{Mode: config.ModeTUN}

	cases := []struct {
		name       string
		fields     map[string]any
		wantSubstr string
	}{
		{
			name: "unknown renewalAuth with renewalUrl",
			fields: guardianFields(map[string]any{
				"renewalAuth": "mtls",
			}),
			wantSubstr: "mtls",
		},
		{
			name: "node-secret with no renewalUrl",
			fields: guardianFields(map[string]any{
				"renewalUrl": nil,
			}),
			wantSubstr: "node-secret",
		},
		{
			name: "anchor-id with no renewalUrl",
			fields: alphaFields(map[string]any{
				"renewalUrl": nil,
			}),
			wantSubstr: "anchor-id",
		},
		{
			name: "unknown renewalAuth with no renewalUrl",
			fields: fixedTermFields(map[string]any{
				"renewalAuth": "mtls",
			}),
			wantSubstr: "mtls",
		},
		{
			name: "renewalSecret with no renewalUrl and no renewalAuth",
			fields: fixedTermFields(map[string]any{
				"renewalSecret": "orphan.secret",
			}),
			wantSubstr: "renewalSecret",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := decodeManifest(t, tc.fields)
			_, err := Build(cfg, m, Options{URL: "https://guardian.example.com"})
			if err == nil {
				t.Fatalf("Build succeeded for %s, want error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("err = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}

// TestBuildNeverLeaksSecretMaterial verifies that identity, chain, renewalSecret, and
// the raw base64 manifest envelope never appear in any field of Result.
func TestBuildNeverLeaksSecretMaterial(t *testing.T) {
	t.Run("alpha", func(t *testing.T) {
		fields := alphaFields(map[string]any{
			"identity":      "ALPHA_IDENTITY_TOP_SECRET_12345",
			"chain":         base64.StdEncoding.EncodeToString([]byte("ALPHA_CHAIN_TOP_SECRET_67890")),
			"renewalSecret": "ALPHA_RENEWAL_SECRET_XYZ",
		})
		m, env := decodeManifest(t, fields)
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		assertNoLeak(t, got,
			"ALPHA_IDENTITY_TOP_SECRET_12345",
			"ALPHA_CHAIN_TOP_SECRET_67890",
			fields["chain"].(string),
			"ALPHA_RENEWAL_SECRET_XYZ",
			string(env),
		)
	})

	t.Run("guardian", func(t *testing.T) {
		fields := guardianFields(map[string]any{
			"identity":      "GUARDIAN_IDENTITY_TOP_SECRET_12345",
			"chain":         base64.StdEncoding.EncodeToString([]byte("GUARDIAN_CHAIN_TOP_SECRET_67890")),
			"renewalSecret": "n99.GUARDIAN_RENEWAL_SECRET_ABCDEF",
		})
		m, env := decodeManifest(t, fields)
		cfg := &config.Config{Mode: config.ModeTUN}

		got, err := Build(cfg, m, Options{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		assertNoLeak(t, got,
			"GUARDIAN_IDENTITY_TOP_SECRET_12345",
			"GUARDIAN_CHAIN_TOP_SECRET_67890",
			fields["chain"].(string),
			"n99.GUARDIAN_RENEWAL_SECRET_ABCDEF",
			"GUARDIAN_RENEWAL_SECRET_ABCDEF",
			string(env),
		)
	})

	t.Run("fixed-term", func(t *testing.T) {
		fields := fixedTermFields(map[string]any{
			"identity": "FIXED_IDENTITY_TOP_SECRET_12345",
			"chain":    base64.StdEncoding.EncodeToString([]byte("FIXED_CHAIN_TOP_SECRET_67890")),
		})
		m, env := decodeManifest(t, fields)
		cfg := &config.Config{Mode: config.ModeTUN}

		got, err := Build(cfg, m, Options{URL: "https://guardian.example.com"})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		assertNoLeak(t, got,
			"FIXED_IDENTITY_TOP_SECRET_12345",
			"FIXED_CHAIN_TOP_SECRET_67890",
			fields["chain"].(string),
			string(env),
		)
	})
}

func assertNoLeak(t *testing.T, r *Result, sentinels ...string) {
	t.Helper()

	haystacks := map[string]string{
		"URI": r.URI,
		"API": r.API,
		"URL": r.URL,
	}
	for i, taint := range r.Taints {
		haystacks["Taints["+strconv.Itoa(i)+"]"] = taint
	}

	for name, val := range haystacks {
		for _, s := range sentinels {
			if s != "" && (strings.Contains(val, s) || strings.Contains(val, url.QueryEscape(s))) {
				t.Errorf("%s leaked sentinel %q: %s", name, s, val)
			}
		}
	}
}
