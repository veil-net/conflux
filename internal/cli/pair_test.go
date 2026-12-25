package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/veil-net/conflux/internal/config"
	"github.com/veil-net/conflux/internal/enrol"
	"github.com/veil-net/conflux/internal/paths"
	"github.com/veil-net/conflux/internal/privcheck"
)

func pairTestDirs(t *testing.T) paths.Dirs {
	t.Helper()

	return paths.Dirs{Root: t.TempDir()}
}

func pairTestEnvelope(t *testing.T, fields map[string]any) config.Envelope {
	t.Helper()

	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	return config.Envelope(base64.StdEncoding.EncodeToString(raw))
}

func writePairFixture(t *testing.T, d paths.Dirs, cfg *config.Config, fields map[string]any) config.Envelope {
	t.Helper()

	if err := config.Save(d, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	if fields == nil {
		return nil
	}

	env := pairTestEnvelope(t, fields)
	if err := config.SaveManifest(d, env); err != nil {
		t.Fatalf("config.SaveManifest: %v", err)
	}

	return env
}

func pairAlphaFields(overrides map[string]any) map[string]any {
	doc := map[string]any{
		"formatVersion": 1,
		"kind":          "anchor",
		"realm":         "8f3a1c04be77d2e5aa",
		"genesis":       "0011223344556677",
		"identity":      "ALPHA_IDENTITY_SENTINEL_9f8e7d6c",
		"chain":         base64.StdEncoding.EncodeToString([]byte("ALPHA_CHAIN_SENTINEL_11223344")),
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

func pairGuardianFields(overrides map[string]any) map[string]any {
	doc := map[string]any{
		"formatVersion": 1,
		"kind":          "anchor",
		"realm":         "1a2b3c4d5e6f7788",
		"genesis":       "9988776655443322",
		"identity":      "GUARDIAN_IDENTITY_SENTINEL_5a4b3c2d",
		"chain":         base64.StdEncoding.EncodeToString([]byte("GUARDIAN_CHAIN_SENTINEL_55667788")),
		"notAfter":      "2030-10-06T04:12:00.000Z",
		"issuedAt":      "2026-09-06T04:12:00.000Z",
		"taints":        []string{"corp"},
		"renewalUrl":    "https://guardian.example.com:8443/api/nodes/n1/renew",
		"renewalAuth":   "node-secret",
		"renewalSecret": "node-123.GUARDIAN_SECRET_SENTINEL_deadbeef",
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

func pairFixedTermFields(overrides map[string]any) map[string]any {
	doc := map[string]any{
		"formatVersion": 1,
		"kind":          "anchor",
		"realm":         "deadbeef01020304",
		"genesis":       "0102030405060708",
		"identity":      "FIXED_IDENTITY_SENTINEL_cafebabe",
		"chain":         base64.StdEncoding.EncodeToString([]byte("FIXED_CHAIN_SENTINEL_9900aabb")),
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

func runPairNow(t *testing.T, d paths.Dirs, opts pairOpts, args ...string) (stdout, stderr string, code int) {
	t.Helper()

	out, errBuf := captureUI(t)
	code = pairNow(d, opts, args)

	return out.String(), errBuf.String(), code
}

type dirEntrySnap struct {
	rel     string
	isDir   bool
	size    int64
	mode    fs.FileMode
	modTime time.Time
	sha256  string
}

func snapshotDir(t *testing.T, root string) []dirEntrySnap {
	t.Helper()

	var snaps []dirEntrySnap
	err := filepath.WalkDir(root, func(path string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		info, err := de.Info()
		if err != nil {
			return err
		}

		s := dirEntrySnap{
			rel:     rel,
			isDir:   de.IsDir(),
			size:    info.Size(),
			mode:    info.Mode(),
			modTime: info.ModTime(),
		}
		if !de.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			s.sha256 = hex.EncodeToString(sum[:])
		}

		snaps = append(snaps, s)

		return nil
	})
	if err != nil {
		t.Fatalf("snapshotDir(%s): %v", root, err)
	}

	return snaps
}

func assertDirUnchanged(t *testing.T, before, after []dirEntrySnap) {
	t.Helper()

	if !slices.Equal(before, after) {
		t.Errorf("directory changed during pairNow:\nbefore: %+v\nafter:  %+v", before, after)
	}
}

func TestPairAlphaModes(t *testing.T) {
	d := pairTestDirs(t)
	cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha", "ops"}}
	writePairFixture(t, d, cfg, pairAlphaFields(map[string]any{
		"taints": []string{"team-alpha", "ops"},
	}))

	wantURI := "veilnet://pair?v=1&mode=alpha&api=" + url.QueryEscape("https://api.veilnet.com.au") + "&taint=ops&taint=team-alpha"

	t.Run("default half-block QR and summary", func(t *testing.T) {
		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitOK || errOut != "" {
			t.Fatalf("pairNow exited %d, stderr:\n%s", code, errOut)
		}

		if strings.ContainsRune(out, '\x1b') {
			t.Errorf("output must not contain ANSI escapes")
		}
		if !strings.ContainsAny(out, "▀▄█") {
			t.Errorf("default output should contain Unicode half-block runes, got:\n%s", out)
		}
		for _, want := range []string{
			"realm        alpha",
			"api          https://api.veilnet.com.au",
			"taint        ops,team-alpha",
			"uri          " + wantURI,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output missing %q:\n%s", want, out)
			}
		}
		if !strings.Contains(out, "\n\n  realm") {
			t.Errorf("expected blank line between QR and summary fields:\n%s", out)
		}
	})

	t.Run("ascii QR and summary", func(t *testing.T) {
		out, errOut, code := runPairNow(t, d, pairOpts{ascii: true})
		if code != ExitOK || errOut != "" {
			t.Fatalf("pairNow(--ascii) exited %d, stderr:\n%s", code, errOut)
		}

		if strings.ContainsRune(out, '\x1b') {
			t.Errorf("ascii output must not contain ANSI escapes")
		}
		if !strings.Contains(out, "##") {
			t.Errorf("ascii output should contain ## modules, got:\n%s", out)
		}
		if strings.ContainsAny(out, "▀▄█") {
			t.Errorf("ascii output must not contain Unicode half-block runes")
		}
		if !strings.Contains(out, wantURI) {
			t.Errorf("ascii output missing URI %q:\n%s", wantURI, out)
		}
		if !strings.Contains(out, "\n\n  realm") {
			t.Errorf("expected blank line between ASCII QR and summary fields:\n%s", out)
		}
	})

	t.Run("raw prints only URI on a single line", func(t *testing.T) {
		out, errOut, code := runPairNow(t, d, pairOpts{raw: true})
		if code != ExitOK || errOut != "" {
			t.Fatalf("pairNow(--raw) exited %d, stderr:\n%s", code, errOut)
		}

		if out != wantURI+"\n" {
			t.Errorf("raw output = %q, want %q", out, wantURI+"\n")
		}
	})
}

func TestPairGuardianSources(t *testing.T) {
	t.Run("from cfg.APIBaseURL", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN, APIBaseURL: "https://portal.example.org/"}
		writePairFixture(t, d, cfg, pairGuardianFields(nil))

		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://portal.example.org")
		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitOK || errOut != "" {
			t.Fatalf("pairNow exited %d, stderr:\n%s", code, errOut)
		}
		for _, want := range []string{
			"realm        guardian",
			"guardian     https://portal.example.org",
			"uri          " + wantURI,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("fallback to renewalUrl origin when cfg.APIBaseURL empty", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN}
		writePairFixture(t, d, cfg, pairGuardianFields(nil))

		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://guardian.example.com:8443")
		out, errOut, code := runPairNow(t, d, pairOpts{raw: true})
		if code != ExitOK || errOut != "" {
			t.Fatalf("pairNow exited %d, stderr:\n%s", code, errOut)
		}
		if out != wantURI+"\n" {
			t.Errorf("raw output = %q, want %q", out, wantURI+"\n")
		}
	})

	t.Run("url override takes precedence", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN, APIBaseURL: "https://portal.example.org"}
		writePairFixture(t, d, cfg, pairGuardianFields(nil))

		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://login.example.net:9443")
		out, errOut, code := runPairNow(t, d, pairOpts{url: "https://login.example.net:9443/", raw: true})
		if code != ExitOK || errOut != "" {
			t.Fatalf("pairNow exited %d, stderr:\n%s", code, errOut)
		}
		if out != wantURI+"\n" {
			t.Errorf("raw output = %q, want %q", out, wantURI+"\n")
		}
	})
}

func TestPairFixedTerm(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "")

	d := pairTestDirs(t)
	cfg := &config.Config{Mode: config.ModeTUN}
	writePairFixture(t, d, cfg, pairFixedTermFields(nil))

	t.Run("refused without url", func(t *testing.T) {
		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitUnavailable || out != "" {
			t.Fatalf("exited %d, stdout=%q, stderr:\n%s", code, out, errOut)
		}
		if !strings.Contains(errOut, "--url") {
			t.Errorf("stderr should mention --url:\n%s", errOut)
		}
	})

	t.Run("succeeds with url", func(t *testing.T) {
		wantURI := "veilnet://pair?v=1&mode=guardian&url=" + url.QueryEscape("https://guardian.local:8443")
		out, errOut, code := runPairNow(t, d, pairOpts{url: "https://guardian.local:8443"})
		if code != ExitOK || errOut != "" {
			t.Fatalf("exited %d, stderr:\n%s", code, errOut)
		}
		for _, want := range []string{
			"realm        guardian",
			"guardian     https://guardian.local:8443",
			"uri          " + wantURI,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output missing %q:\n%s", want, out)
			}
		}
	})
}

func TestPairUnconfiguredAndUnenrolled(t *testing.T) {
	t.Run("unconfigured exits 78", func(t *testing.T) {
		d := pairTestDirs(t)
		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitNoConfig || out != "" {
			t.Fatalf("exited %d, want %d; stdout=%q, stderr:\n%s", code, ExitNoConfig, out, errOut)
		}
		if !strings.Contains(errOut, "conflux up") {
			t.Errorf("stderr should include configureHint naming conflux up:\n%s", errOut)
		}
	})

	t.Run("unenrolled exits 69 and names conflux up and conflux enrol", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN}
		writePairFixture(t, d, cfg, nil)

		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitUnavailable || out != "" {
			t.Fatalf("exited %d, want %d; stdout=%q, stderr:\n%s", code, ExitUnavailable, out, errOut)
		}
		if !strings.Contains(errOut, "conflux up") || !strings.Contains(errOut, "conflux enrol") {
			t.Errorf("stderr should name conflux up and conflux enrol:\n%s", errOut)
		}
	})
}

func TestPairAlphaRefusals(t *testing.T) {
	t.Setenv(config.InsecureAPIEnv, "")

	t.Run("untainted alpha", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN}
		writePairFixture(t, d, cfg, pairAlphaFields(map[string]any{"taints": []string{}}))

		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitUnavailable || out != "" {
			t.Fatalf("exited %d, want %d; stdout=%q, stderr:\n%s", code, ExitUnavailable, out, errOut)
		}
		if !strings.Contains(errOut, "no taints") {
			t.Errorf("stderr should explain untainted alpha refusal:\n%s", errOut)
		}
	})

	t.Run("taint mismatch", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-b"}}
		writePairFixture(t, d, cfg, pairAlphaFields(map[string]any{"taints": []string{"team-a"}}))

		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitUnavailable || out != "" {
			t.Fatalf("exited %d, want %d; stdout=%q, stderr:\n%s", code, ExitUnavailable, out, errOut)
		}
		if errOut == "" {
			t.Errorf("expected stderr message for taint mismatch")
		}
	})

	t.Run("url override refused with ExitUsage", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}
		writePairFixture(t, d, cfg, pairAlphaFields(nil))

		out, errOut, code := runPairNow(t, d, pairOpts{url: "https://guardian.example.com"})
		if code != ExitUsage || out != "" {
			t.Fatalf("exited %d, want %d; stdout=%q, stderr:\n%s", code, ExitUsage, out, errOut)
		}
		if !strings.Contains(errOut, "--url") {
			t.Errorf("stderr should mention --url:\n%s", errOut)
		}
	})

	t.Run("invalid guardian url exits with ExitUsage", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN}
		writePairFixture(t, d, cfg, pairGuardianFields(nil))

		for _, bad := range []string{"http://guardian.example.com", "guardian.example.com", "https://"} {
			out, errOut, code := runPairNow(t, d, pairOpts{url: bad})
			if code != ExitUsage || out != "" {
				t.Errorf("url=%q exited %d, want %d; stdout=%q, stderr:\n%s", bad, code, ExitUsage, out, errOut)
			}
			if !strings.Contains(errOut, "invalid guardian URL") {
				t.Errorf("url=%q stderr missing invalid guardian URL:\n%s", bad, errOut)
			}
		}
	})
}

func TestPairFlagsAndPrivilege(t *testing.T) {
	asRoot(t, false)

	t.Run("unknown flag exits ExitUsage", func(t *testing.T) {
		out, errOut, code := capture(t, "pair", "--bogus")
		if code != ExitUsage || out != "" || !strings.Contains(errOut, "flag provided but not defined: -bogus") {
			t.Errorf("exited %d, stdout=%q, stderr:\n%s", code, out, errOut)
		}
	})

	t.Run("stray positional arg exits ExitUsage and named above usage", func(t *testing.T) {
		out, errOut, code := capture(t, "pair", "extra")
		if code != ExitUsage || out != "" ||
			!strings.Contains(errOut, `conflux pair takes no arguments, and got "extra"`) ||
			!strings.Contains(errOut, "Usage: conflux pair") {
			t.Errorf("exited %d, stdout=%q, stderr:\n%s", code, out, errOut)
		}
	})

	t.Run("raw and ascii together exits ExitUsage", func(t *testing.T) {
		out, errOut, code := capture(t, "pair", "--raw", "--ascii")
		if code != ExitUsage || out != "" ||
			!strings.Contains(errOut, "--raw") || !strings.Contains(errOut, "--ascii") ||
			!strings.Contains(errOut, "Usage: conflux pair") {
			t.Errorf("exited %d, stdout=%q, stderr:\n%s", code, out, errOut)
		}
	})

	t.Run("unprivileged invocation refused with ExitDenied", func(t *testing.T) {
		out, errOut, code := capture(t, "pair")
		if code != ExitDenied || out != "" {
			t.Fatalf("exited %d, want %d; stdout=%q, stderr:\n%s", code, ExitDenied, out, errOut)
		}
		if want := privcheck.Retry("conflux pair"); !strings.Contains(errOut, want) {
			t.Errorf("stderr should contain %q:\n%s", want, errOut)
		}
	})
}

func TestPairHelpAndNotShadowed(t *testing.T) {
	t.Cleanup(paths.UseRoot(t.TempDir()))

	t.Run("help lists pair", func(t *testing.T) {
		out, _, code := capture(t, "help")
		if code != ExitOK {
			t.Fatalf("help exited %d", code)
		}
		if !strings.Contains(out, "\n  pair ") {
			t.Errorf("help listing missing pair:\n%s", out)
		}
	})

	t.Run("help pair and pair -h print usage and exit 0", func(t *testing.T) {
		for _, args := range [][]string{{"help", "pair"}, {"pair", "-h"}} {
			out, errOut, code := capture(t, args...)
			if code != ExitOK || errOut != "" || !strings.Contains(out, "Usage: conflux pair") {
				t.Errorf("conflux %s exited %d, stderr=%q, stdout:\n%s",
					strings.Join(args, " "), code, errOut, out)
			}
		}
	})

	t.Run("pair is not in anchorLifecycleVerbs", func(t *testing.T) {
		if _, exists := anchorLifecycleVerbs["pair"]; exists {
			t.Errorf("pair must not be in anchorLifecycleVerbs")
		}
	})
}

func TestPairNeverLeaksSecrets(t *testing.T) {
	cases := []struct {
		name      string
		cfg       *config.Config
		fields    map[string]any
		opts      pairOpts
		sentinels []string
	}{
		{
			name:   "alpha",
			cfg:    &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}},
			fields: pairAlphaFields(map[string]any{"renewalSecret": "ALPHA_RENEWAL_SECRET_XYZ"}),
			sentinels: []string{
				"ALPHA_IDENTITY_SENTINEL_9f8e7d6c",
				"ALPHA_CHAIN_SENTINEL_11223344",
				base64.StdEncoding.EncodeToString([]byte("ALPHA_CHAIN_SENTINEL_11223344")),
				"ALPHA_RENEWAL_SECRET_XYZ",
			},
		},
		{
			name:   "guardian",
			cfg:    &config.Config{Mode: config.ModeTUN},
			fields: pairGuardianFields(nil),
			sentinels: []string{
				"GUARDIAN_IDENTITY_SENTINEL_5a4b3c2d",
				"GUARDIAN_CHAIN_SENTINEL_55667788",
				base64.StdEncoding.EncodeToString([]byte("GUARDIAN_CHAIN_SENTINEL_55667788")),
				"node-123.GUARDIAN_SECRET_SENTINEL_deadbeef",
				"GUARDIAN_SECRET_SENTINEL_deadbeef",
			},
		},
		{
			name:   "fixed-term",
			cfg:    &config.Config{Mode: config.ModeTUN},
			fields: pairFixedTermFields(nil),
			opts:   pairOpts{url: "https://guardian.local:8443"},
			sentinels: []string{
				"FIXED_IDENTITY_SENTINEL_cafebabe",
				"FIXED_CHAIN_SENTINEL_9900aabb",
				base64.StdEncoding.EncodeToString([]byte("FIXED_CHAIN_SENTINEL_9900aabb")),
			},
		},
	}

	for _, tc := range cases {
		d := pairTestDirs(t)
		env := writePairFixture(t, d, tc.cfg, tc.fields)
		allSentinels := append(slices.Clone(tc.sentinels), string(env))

		for _, mode := range []struct {
			name string
			opts pairOpts
		}{
			{"default", tc.opts},
			{"ascii", pairOpts{url: tc.opts.url, ascii: true}},
			{"raw", pairOpts{url: tc.opts.url, raw: true}},
		} {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				out, errOut, code := runPairNow(t, d, mode.opts)
				if code != ExitOK {
					t.Fatalf("pairNow exited %d, stderr:\n%s", code, errOut)
				}
				combined := out + "\n" + errOut
				for _, s := range allSentinels {
					if s != "" && (strings.Contains(combined, s) || strings.Contains(combined, url.QueryEscape(s))) {
						t.Errorf("output leaked sentinel %q", s)
					}
				}
			})
		}
	}
}

func TestPairReadOnlyOnDisk(t *testing.T) {
	cases := []struct {
		name     string
		cfg      *config.Config
		fields   map[string]any
		opts     pairOpts
		wantCode int
	}{
		{
			name:     "alpha success",
			cfg:      &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}},
			fields:   pairAlphaFields(nil),
			wantCode: ExitOK,
		},
		{
			name:     "guardian success",
			cfg:      &config.Config{Mode: config.ModeTUN},
			fields:   pairGuardianFields(nil),
			wantCode: ExitOK,
		},
		{
			name:     "fixed-term refusal",
			cfg:      &config.Config{Mode: config.ModeTUN},
			fields:   pairFixedTermFields(nil),
			wantCode: ExitUnavailable,
		},
		{
			name:     "alpha url refusal",
			cfg:      &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}},
			fields:   pairAlphaFields(nil),
			opts:     pairOpts{url: "https://guardian.example.com"},
			wantCode: ExitUsage,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := pairTestDirs(t)
			writePairFixture(t, d, tc.cfg, tc.fields)

			before := snapshotDir(t, d.Root)
			_, _, code := runPairNow(t, d, tc.opts)
			if code != tc.wantCode {
				t.Fatalf("exited %d, want %d", code, tc.wantCode)
			}
			after := snapshotDir(t, d.Root)
			assertDirUnchanged(t, before, after)
		})
	}
}

func TestPairOversizedURIRefused(t *testing.T) {
	t.Run("alpha", func(t *testing.T) {
		taints := make([]string, 0, 10)
		for i := range 10 {
			taints = append(taints, fmt.Sprintf("compartment-%02d-%s", i, strings.Repeat("a", 25)))
		}

		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN, Taints: taints}
		writePairFixture(t, d, cfg, pairAlphaFields(map[string]any{"taints": taints}))

		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code == ExitOK || out != "" {
			t.Fatalf("oversized URI exited %d, want non-zero; stdout=%q", code, out)
		}
		if !strings.Contains(errOut, "exceeds") || !strings.Contains(errOut, "362") {
			t.Errorf("stderr should explain QR capacity exceeded:\n%s", errOut)
		}
		wantHint := "use conflux pair --raw to print the URI without rendering a QR code"
		if !strings.Contains(errOut, wantHint) {
			t.Errorf("stderr should contain %q:\n%s", wantHint, errOut)
		}

		rawOut, rawErr, rawCode := runPairNow(t, d, pairOpts{raw: true})
		if rawCode != ExitOK || rawErr != "" || !strings.HasPrefix(rawOut, "veilnet://pair?") {
			t.Errorf("oversized URI with --raw exited %d, stdout=%q, stderr:\n%s", rawCode, rawOut, rawErr)
		}
	})

	t.Run("fixed-term with --url", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN}
		writePairFixture(t, d, cfg, pairFixedTermFields(nil))

		longURL := "https://guardian.example.com/" + strings.Repeat("a", 340)
		out, errOut, code := runPairNow(t, d, pairOpts{url: longURL})
		if code == ExitOK || out != "" {
			t.Fatalf("oversized URI exited %d, want non-zero; stdout=%q", code, out)
		}
		if !strings.Contains(errOut, "exceeds") || !strings.Contains(errOut, "362") {
			t.Errorf("stderr should explain QR capacity exceeded:\n%s", errOut)
		}
		wantHint := "use conflux pair --url " + longURL + " --raw to print the URI without rendering a QR code"
		if !strings.Contains(errOut, wantHint) {
			t.Errorf("stderr should contain %q:\n%s", wantHint, errOut)
		}

		rawOut, rawErr, rawCode := runPairNow(t, d, pairOpts{url: longURL, raw: true})
		if rawCode != ExitOK || rawErr != "" || !strings.HasPrefix(rawOut, "veilnet://pair?") {
			t.Errorf("oversized URI with --raw exited %d, stdout=%q, stderr:\n%s", rawCode, rawOut, rawErr)
		}
	})

	t.Run("fixed-term with quoted --url", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN}
		writePairFixture(t, d, cfg, pairFixedTermFields(nil))

		longURL := "https://guardian.example.com/a(1)/" + strings.Repeat("a", 340)
		out, errOut, code := runPairNow(t, d, pairOpts{url: longURL, ascii: true})
		if code != ExitError || out != "" {
			t.Fatalf("oversized URI exited %d, want %d; stdout=%q", code, ExitError, out)
		}
		if !strings.Contains(errOut, "exceeds") || !strings.Contains(errOut, "362") {
			t.Errorf("stderr should explain QR capacity exceeded:\n%s", errOut)
		}
		wantHint := "use conflux pair --url '" + longURL + "' --raw to print the URI without rendering a QR code"
		if !strings.Contains(errOut, wantHint) {
			t.Errorf("stderr should contain %q:\n%s", wantHint, errOut)
		}

		rawOut, rawErr, rawCode := runPairNow(t, d, pairOpts{url: longURL, raw: true})
		if rawCode != ExitOK || rawErr != "" || !strings.HasPrefix(rawOut, "veilnet://pair?") {
			t.Errorf("oversized URI with --raw exited %d, stdout=%q, stderr:\n%s", rawCode, rawOut, rawErr)
		}
	})
}

func TestPairPermissionDenied(t *testing.T) {
	t.Run("config unreadable", func(t *testing.T) {
		d := pairTestDirs(t)

		was := pairConfig
		t.Cleanup(func() { pairConfig = was })
		pairConfig = func(d paths.Dirs) (*config.Config, error) {
			return nil, &fs.PathError{Op: "open", Path: d.ConfigFile(), Err: fs.ErrPermission}
		}

		out, errOut, code := runPairNow(t, d, pairOpts{})
		wantRetry := privcheck.Retry("conflux pair")
		if code != ExitDenied || out != "" || !strings.Contains(errOut, d.ConfigFile()) || !strings.Contains(errOut, wantRetry) {
			t.Errorf("exited %d, want %d; stdout=%q, stderr:\n%s\nwant path %q and %q",
				code, ExitDenied, out, errOut, d.ConfigFile(), wantRetry)
		}
	})

	t.Run("manifest unreadable", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}
		writePairFixture(t, d, cfg, pairAlphaFields(nil))

		was := pairHeld
		t.Cleanup(func() { pairHeld = was })
		pairHeld = func(d paths.Dirs) (*enrol.Manifest, error) {
			return nil, &fs.PathError{Op: "open", Path: d.ManifestFile(), Err: fs.ErrPermission}
		}

		out, errOut, code := runPairNow(t, d, pairOpts{})
		wantRetry := privcheck.Retry("conflux pair")
		if code != ExitDenied || out != "" || !strings.Contains(errOut, d.ManifestFile()) || !strings.Contains(errOut, wantRetry) {
			t.Errorf("exited %d, want %d; stdout=%q, stderr:\n%s\nwant path %q and %q",
				code, ExitDenied, out, errOut, d.ManifestFile(), wantRetry)
		}
	})

	t.Run("empty manifest returned by pairHeld with no file on disk", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN}
		writePairFixture(t, d, cfg, nil)

		was := pairHeld
		t.Cleanup(func() { pairHeld = was })
		pairHeld = func(d paths.Dirs) (*enrol.Manifest, error) {
			return nil, fmt.Errorf("%s: %w", d.ManifestFile(), config.ErrEmptyManifest)
		}

		out, errOut, code := runPairNow(t, d, pairOpts{})
		if code != ExitUnavailable || out != "" {
			t.Errorf("exited %d, want %d; stdout=%q, stderr:\n%s", code, ExitUnavailable, out, errOut)
		}
		if !strings.Contains(errOut, "conflux up") || !strings.Contains(errOut, "conflux enrol") {
			t.Errorf("stderr should name conflux up and conflux enrol:\n%s", errOut)
		}
	})

	t.Run("manifest unreadable with no manifest file on disk", func(t *testing.T) {
		d := pairTestDirs(t)
		cfg := &config.Config{Mode: config.ModeTUN, Taints: []string{"team-alpha"}}
		writePairFixture(t, d, cfg, nil)

		was := pairHeld
		t.Cleanup(func() { pairHeld = was })
		pairHeld = func(d paths.Dirs) (*enrol.Manifest, error) {
			return nil, &fs.PathError{Op: "open", Path: d.ManifestFile(), Err: fs.ErrPermission}
		}

		out, errOut, code := runPairNow(t, d, pairOpts{}, "--url", "https://guardian.local:8443", "--raw")
		wantRetry := privcheck.Retry("conflux pair --url https://guardian.local:8443 --raw")
		if code != ExitDenied || out != "" || !strings.Contains(errOut, d.ManifestFile()) || !strings.Contains(errOut, wantRetry) {
			t.Errorf("exited %d, want %d; stdout=%q, stderr:\n%s\nwant path %q and %q",
				code, ExitDenied, out, errOut, d.ManifestFile(), wantRetry)
		}
	})
}
