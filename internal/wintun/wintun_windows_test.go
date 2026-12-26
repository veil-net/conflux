package wintun

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/veil-net/conflux/internal/paths"
)

// TestTheDriverIsRemovedThroughAnySetsLibrary: uninstall may be run by a conflux whose pair is
// not the one the supervisor extracted -- an upgrade not yet restarted onto, or a placeholder
// build -- and the library in the supervisor's set removes the driver as well as one in its
// own would.
func TestTheDriverIsRemovedThroughAnySetsLibrary(t *testing.T) {
	d := paths.Dirs{Root: t.TempDir()}

	if got := driverLibrary(d); got != "" {
		t.Errorf("driverLibrary found %s in a root with no bin directory", got)
	}

	set := filepath.Join(d.Libexec(), "0123456789abcdef")
	if err := os.MkdirAll(set, 0o700); err != nil {
		t.Fatal(err)
	}

	if got := driverLibrary(d); got != "" {
		t.Errorf("driverLibrary found %s in a set with no library", got)
	}

	want := filepath.Join(set, DLLName)
	if err := os.WriteFile(want, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := paths.Restrict(want, false); err != nil {
		t.Fatal(err)
	}

	if got := driverLibrary(d); got != want {
		t.Errorf("driverLibrary = %q, want the library in another build's set, %s", got, want)
	}
}

func makeZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractDLL(t *testing.T) {
	wantPath := "wintun/bin/" + runtime.GOARCH + "/" + DLLName
	wantBody := []byte("MZ-fake-wintun")

	t.Run("valid extraction", func(t *testing.T) {
		zipped := makeZip(t, map[string][]byte{
			"wintun/bin/other/wintun.dll": []byte("wrong"),
			wantPath:                      wantBody,
		})
		got, err := extractDLL(zipped)
		if err != nil {
			t.Fatalf("extractDLL: %v", err)
		}
		if !bytes.Equal(got, wantBody) {
			t.Errorf("extractDLL = %q, want %q", got, wantBody)
		}
	})

	t.Run("missing arch entry", func(t *testing.T) {
		zipped := makeZip(t, map[string][]byte{
			"wintun/bin/other/wintun.dll": []byte("wrong"),
		})
		_, err := extractDLL(zipped)
		if err == nil || !strings.Contains(err.Error(), wantPath) {
			t.Errorf("extractDLL = %v, want error naming %s", err, wantPath)
		}
	})

	t.Run("corrupt zip", func(t *testing.T) {
		if _, err := extractDLL([]byte("not a zip archive")); err == nil {
			t.Error("extractDLL(corrupt) succeeded, want error")
		}
	})
}

func TestDownloadWith(t *testing.T) {
	t.Run("non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "nope", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		_, err := downloadWith(t.Context(), downloadClient(), srv.URL, ZipSHA256)
		if err == nil || !strings.Contains(err.Error(), "503") {
			t.Errorf("downloadWith(503) = %v, want 503 status error", err)
		}
	})

	t.Run("sha256 mismatch", func(t *testing.T) {
		body := []byte("wrong-payload")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		}))
		defer srv.Close()

		_, err := downloadWith(t.Context(), downloadClient(), srv.URL, strings.Repeat("0", 64))
		if err == nil || !strings.Contains(err.Error(), "expected sha256") {
			t.Errorf("downloadWith(bad sha256) = %v, want sha256 mismatch error", err)
		}
	})

	t.Run("oversized body refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.CopyN(w, zeroReader{}, maxZip+1)
		}))
		defer srv.Close()

		_, err := downloadWith(t.Context(), downloadClient(), srv.URL, strings.Repeat("0", 64))
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Errorf("downloadWith(maxZip+1) = %v, want size-limit error containing %q", err, "exceeds")
		}
		if err != nil && strings.Contains(err.Error(), "expected sha256") {
			t.Errorf("downloadWith(maxZip+1) reached sha256 check: %v", err)
		}
	})

	t.Run("cross-host redirect refused", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Error("redirect target must not be reached")
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/wintun.zip", http.StatusFound)
		}))
		defer origin.Close()

		_, err := downloadWith(t.Context(), downloadClient(), origin.URL, ZipSHA256)
		if err == nil || !strings.Contains(err.Error(), "refusing a redirect") {
			t.Errorf("downloadWith(cross-host redirect) = %v, want redirect refusal", err)
		}
	})

	t.Run("valid body matching sha256", func(t *testing.T) {
		body := []byte("good-payload")
		sum := sha256.Sum256(body)
		want := hex.EncodeToString(sum[:])

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		}))
		defer srv.Close()

		got, err := downloadWith(t.Context(), downloadClient(), srv.URL, want)
		if err != nil {
			t.Fatalf("downloadWith: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Errorf("downloadWith = %q, want %q", got, body)
		}
	})
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
