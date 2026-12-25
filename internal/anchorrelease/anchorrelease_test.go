package anchorrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/veil-net/conflux/internal/config"
)

// A release, served the way GitHub serves one: a release document listing assets by id,
// and an asset endpoint per id that answers with the bytes.
//
// Modelled on the real API rather than on what this package happens to need, because the
// gap between those two is where a fetcher that passes its tests and fails in CI lives.
type fakeRelease struct {
	tag    string
	commit string
	files  map[string][]byte

	// states overrides an asset's state, for the half-finished-release case.
	states map[string]string

	// manifestJSON overrides the generated manifest, for the malformed cases.
	manifestJSON string
	// served, when set, is what the asset endpoint answers for the manifest in place of
	// the file the release document lists and digests: a substitution past the API.
	served string
	// noDigest leaves the release document's digests out; manifestDigest overrides the
	// manifest's digest when set.
	noDigest       bool
	manifestDigest string

	// mu guards what the server records: Fetch downloads every binary at once, so the
	// handlers that append run side by side.
	mu       sync.Mutex
	requests []string
	tokens   []string
	authSeen []bool
}

// record notes a request, from whichever handler goroutine served it.
func (f *fakeRelease) record(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, present := r.Header["Authorization"]
	f.requests = append(f.requests, r.URL.Path)
	f.tokens = append(f.tokens, r.Header.Get("Authorization"))
	f.authSeen = append(f.authSeen, present)
}

func (f *fakeRelease) seenAuth() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.authSeen)
}

// seen is what the server recorded, copied under the lock.
func (f *fakeRelease) seen() (requests, tokens []string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.requests), slices.Clone(f.tokens)
}

func newRelease(files map[string][]byte) *fakeRelease {
	return &fakeRelease{
		tag:    "latest",
		commit: "0aea0f77bb77f8bbaa23c5055d9fe245d3a9bee2",
		files:  files,
		states: map[string]string{},
	}
}

func (f *fakeRelease) manifest(pin string, version int) string {
	if f.manifestJSON != "" {
		return f.manifestJSON
	}

	type entry struct {
		Name    string `json:"name"`
		Program string `json:"program"`
		OS      string `json:"os"`
		Arch    string `json:"arch"`
		Bytes   int64  `json:"bytes"`
		SHA256  string `json:"sha256"`
	}

	var entries []entry

	for name, body := range f.files {
		sum := sha256.Sum256(body)
		entries = append(entries, entry{
			Name:    name,
			Program: strings.SplitN(name, "-", 2)[0],
			OS:      "linux",
			Arch:    "amd64",
			Bytes:   int64(len(body)),
			SHA256:  hex.EncodeToString(sum[:]),
		})
	}

	// In one order, as a file is: the release document's digest of it and the bytes the
	// asset endpoint serves are two renderings that must agree.
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.Name, b.Name) })

	out, _ := json.Marshal(map[string]any{
		"formatVersion": version,
		"pin":           pin,
		"binaries":      entries,
	})

	return string(out)
}

// serve returns a server and the Source pointing at it. The manifest is built from files
// unless one was set explicitly.
func (f *fakeRelease) serve(t *testing.T, pin string, version int) (*httptest.Server, Source) {
	t.Helper()

	// ids are assigned in one pass so that the release document and the asset endpoints
	// agree without either being the source of truth for the other.
	ids := map[string]int64{}
	byID := map[int64]string{}

	var id int64 = 100

	names := []string{manifestName}
	for name := range f.files {
		names = append(names, name)
	}

	for _, name := range names {
		ids[name] = id
		byID[id] = name
		id++
	}

	bodies := func(name string) []byte {
		if name == manifestName {
			return []byte(f.manifest(pin, version))
		}

		return f.files[name]
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/repos/veil-net/anchor-public-releases/releases/tags/", func(w http.ResponseWriter, r *http.Request) {
		f.record(r)

		tag := strings.TrimPrefix(r.URL.Path, "/repos/veil-net/anchor-public-releases/releases/tags/")
		if tag != f.tag {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"Not Found"}`)

			return
		}

		type a struct {
			ID     int64  `json:"id"`
			Name   string `json:"name"`
			Size   int64  `json:"size"`
			State  string `json:"state"`
			Digest string `json:"digest,omitempty"`
		}

		var assets []a

		for _, name := range names {
			state := "uploaded"
			if s, ok := f.states[name]; ok {
				state = s
			}

			sum := sha256.Sum256(bodies(name))

			digest := "sha256:" + hex.EncodeToString(sum[:])
			if f.noDigest {
				digest = ""
			} else if name == manifestName && f.manifestDigest != "" {
				digest = f.manifestDigest
			}

			assets = append(assets, a{ID: ids[name], Name: name, Size: int64(len(bodies(name))), State: state, Digest: digest})
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":               42,
			"tag_name":         f.tag,
			"target_commitish": f.commit,
			"assets":           assets,
		})
	})

	mux.HandleFunc("/repos/veil-net/anchor-public-releases/releases/assets/", func(w http.ResponseWriter, r *http.Request) {
		f.record(r)

		var got int64
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/repos/veil-net/anchor-public-releases/releases/assets/"), "%d", &got)

		name, ok := byID[got]
		if !ok {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		if name == manifestName && f.served != "" {
			_, _ = w.Write([]byte(f.served))

			return
		}

		_, _ = w.Write(bodies(name))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	t.Setenv(config.InsecureAPIEnv, "1")

	return srv, Source{API: srv.URL, Repo: DefaultRepo, Tag: "latest", Token: "t0ken"}
}

func quiet(string, ...any) {}

const testPin = "realmtglwuedqqa33e364nv73p46jk3kwi67lxjmnntz2mv3mb3mklasq"

func pair() map[string][]byte {
	return map[string][]byte{
		"anchord-linux-amd64":   []byte(strings.Repeat("d", 4096)),
		"anchorctl-linux-amd64": []byte(strings.Repeat("c", 2048)),
	}
}

func TestFetchWritesVerifiedBinaries(t *testing.T) {
	files := pair()
	f := newRelease(files)
	_, src := f.serve(t, testPin, 1)

	dir := t.TempDir()

	want := []string{"anchord-linux-amd64", "anchorctl-linux-amd64"}
	if err := Fetch(context.Background(), src, want, dir, quiet); err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	for _, name := range want {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}

		if string(got) != string(files[name]) {
			t.Errorf("%s: wrong bytes", name)
		}

		// Not on Windows: Go maps a file mode to the read-only attribute there, so
		// Perm() never reports an executable bit whatever was asked for.
		if runtime.GOOS == "windows" {
			continue
		}

		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		if fi.Mode().Perm()&0o111 == 0 {
			t.Errorf("%s is not executable: %v", name, fi.Mode().Perm())
		}
	}
}

// TestFetchKeepsAVerifiedCopy: a binary already in place with the manifest's digest is
// not downloaded again, and one that differs from it -- a stale or a poisoned cache --
// is replaced by the verified download.
func TestFetchKeepsAVerifiedCopy(t *testing.T) {
	files := pair()
	f := newRelease(files)
	_, src := f.serve(t, testPin, 1)

	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "anchord-linux-amd64"), files["anchord-linux-amd64"], 0o755); err != nil {
		t.Fatal(err)
	}

	stale := []byte(strings.Repeat("x", len(files["anchorctl-linux-amd64"])))
	if err := os.WriteFile(filepath.Join(dir, "anchorctl-linux-amd64"), stale, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := Fetch(context.Background(), src, []string{"anchord-linux-amd64", "anchorctl-linux-amd64"}, dir, quiet); err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	var downloads []string

	requests, _ := f.seen()

	for _, p := range requests {
		if strings.Contains(p, "/releases/assets/") {
			downloads = append(downloads, p)
		}
	}

	// The manifest, and the one binary that did not match.
	if len(downloads) != 2 {
		t.Errorf("downloaded %d assets, want the manifest and the stale binary: %v", len(downloads), downloads)
	}

	if got, _ := os.ReadFile(filepath.Join(dir, "anchorctl-linux-amd64")); string(got) != string(files["anchorctl-linux-amd64"]) {
		t.Error("a binary that did not match the manifest was kept")
	}
}

// The token must reach the API and it must be a Bearer. A fetch that silently sent no
// credential would pass every other test here against a server that does not check one,
// and fail only against the private repository it exists for.
func TestFetchSendsTheToken(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 1)

	if err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet); err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	requests, tokens := f.seen()
	if len(tokens) == 0 {
		t.Fatal("no requests were made")
	}

	for i, got := range tokens {
		if got != "Bearer t0ken" {
			t.Errorf("request %d (%s) carried Authorization %q", i, requests[i], got)
		}
	}
}

func TestFetchRefusesAWrongDigest(t *testing.T) {
	files := pair()
	f := newRelease(files)

	// A manifest describing different bytes from the ones served: the substitution the
	// digest exists to catch.
	f.manifestJSON = f.manifest(testPin, 1)
	f.manifestJSON = strings.Replace(f.manifestJSON,
		hex.EncodeToString(sha256Of(files["anchord-linux-amd64"])),
		strings.Repeat("a", 64), 1)

	_, src := f.serve(t, testPin, 1)

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("want a digest refusal, got %v", err)
	}
}

// A failed fetch must leave nothing behind: not a half-written file, which the temp-and-rename
// keeps from being mistaken for a binary, and not the binaries that did arrive, which beside
// an older copy of the one that did not would be a pair from two builds.
func TestARefusedFetchWritesNothing(t *testing.T) {
	files := pair()
	f := newRelease(files)
	f.manifestJSON = strings.Replace(f.manifest(testPin, 1),
		hex.EncodeToString(sha256Of(files["anchord-linux-amd64"])),
		strings.Repeat("a", 64), 1)

	_, src := f.serve(t, testPin, 1)

	dir := t.TempDir()

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64", "anchorctl-linux-amd64"}, dir, quiet)
	if err == nil {
		t.Fatal("want a refusal")
	}

	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(left) != 0 {
		names := []string{}
		for _, e := range left {
			names = append(names, e.Name())
		}

		t.Fatalf("a refused fetch left %v behind", names)
	}
}

// TestFetchRollsBackRenamedTargetsOnRenameFailure: if moving one fetched binary into place
// fails after another has already replaced an existing binary (or created a new one), Fetch
// restores the previous file and removes the new one rather than leaving a mixed pair.
func TestFetchRollsBackRenamedTargetsOnRenameFailure(t *testing.T) {
	names := []string{"anchord-linux-amd64", "anchorctl-linux-amd64", "anchord-linux-arm64"}
	files := map[string][]byte{
		"anchord-linux-amd64":   []byte("new-anchord-amd64"),
		"anchorctl-linux-amd64": []byte("new-anchorctl-amd64"),
		"anchord-linux-arm64":   []byte("new-anchord-arm64"),
	}

	f := newRelease(files)
	_, src := f.serve(t, testPin, 1)

	for i, badName := range names {
		t.Run("fail-"+badName, func(t *testing.T) {
			existingName := names[(i+1)%len(names)]
			newName := names[(i+2)%len(names)]
			oldBytes := []byte("previous-version-" + existingName)

			dir := t.TempDir()

			if err := os.WriteFile(filepath.Join(dir, existingName), oldBytes, 0o755); err != nil {
				t.Fatal(err)
			}

			badDir := filepath.Join(dir, badName)
			if err := os.Mkdir(badDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(badDir, "keep"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}

			err := Fetch(context.Background(), src, names, dir, quiet)
			if err == nil {
				t.Fatal("want rename failure, got nil")
			}

			got, rerr := os.ReadFile(filepath.Join(dir, existingName))
			if rerr != nil {
				t.Fatalf("existing binary %s missing after rollback: %v", existingName, rerr)
			}
			if string(got) != string(oldBytes) {
				t.Errorf("%s bytes = %q, want restored %q", existingName, got, oldBytes)
			}

			if _, statErr := os.Stat(filepath.Join(dir, newName)); !os.IsNotExist(statErr) {
				t.Errorf("newly created %s still present after rollback (stat err: %v)", newName, statErr)
			}

			if _, statErr := os.Stat(filepath.Join(badDir, "keep")); statErr != nil {
				t.Errorf("existing directory %s was damaged: %v", badDir, statErr)
			}

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 2 {
				var gotNames []string
				for _, e := range entries {
					gotNames = append(gotNames, e.Name())
				}
				t.Errorf("unexpected leftover entries in %s: %v", dir, gotNames)
			}
		})
	}
}

// TestFetchRollsBackCommittedTargetsOnMidCommitRenameFailure exercises the real
// backup-and-rollback loop after earlier targets have already been renamed into place
// (bypassing the os.Lstat directory pre-flight via renameFile).
func TestFetchRollsBackCommittedTargetsOnMidCommitRenameFailure(t *testing.T) {
	files := map[string][]byte{
		"anchorctl-linux-amd64": []byte("new-anchorctl-amd64"),
		"anchord-linux-amd64":   []byte("new-anchord-amd64"),
		"anchord-linux-arm64":   []byte("new-anchord-arm64"),
	}
	f := newRelease(files)
	_, src := f.serve(t, testPin, 1)

	injectedErr := fmt.Errorf("injected rename failure")

	t.Run("fail second rename after existing first target committed", func(t *testing.T) {
		dir := t.TempDir()
		first := "anchorctl-linux-amd64"
		second := "anchord-linux-amd64"
		oldBytes := []byte("previous-version-anchorctl")

		if err := os.WriteFile(filepath.Join(dir, first), oldBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		origFI, err := os.Stat(filepath.Join(dir, first))
		if err != nil {
			t.Fatal(err)
		}

		origRename := renameFile
		t.Cleanup(func() { renameFile = origRename })

		calls := 0
		sawNewFirst := false
		renameFile = func(oldpath, newpath string) error {
			calls++
			if calls == 2 {
				got, rerr := os.ReadFile(filepath.Join(dir, first))
				sawNewFirst = rerr == nil && string(got) == string(files[first])
				return injectedErr
			}
			return origRename(oldpath, newpath)
		}

		err = Fetch(context.Background(), src, []string{first, second}, dir, quiet)
		if err == nil || !strings.Contains(err.Error(), injectedErr.Error()) {
			t.Fatalf("Fetch err = %v, want %v", err, injectedErr)
		}
		if !sawNewFirst {
			t.Fatal("first target was not yet renamed into place when second rename failed")
		}

		got, rerr := os.ReadFile(filepath.Join(dir, first))
		if rerr != nil {
			t.Fatalf("first target missing after rollback: %v", rerr)
		}
		if string(got) != string(oldBytes) {
			t.Errorf("%s bytes = %q, want restored %q", first, got, oldBytes)
		}
		restoredFI, err := os.Stat(filepath.Join(dir, first))
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(origFI, restoredFI) {
			t.Errorf("%s was not restored from its hard-link backup", first)
		}

		if _, statErr := os.Stat(filepath.Join(dir, second)); !os.IsNotExist(statErr) {
			t.Errorf("%s should not exist after rollback (stat err: %v)", second, statErr)
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != first {
			t.Errorf("unexpected leftover entries in %s: %v", dir, entries)
		}
	})

	t.Run("fail third rename restores existing first and removes newly created second", func(t *testing.T) {
		dir := t.TempDir()
		first := "anchorctl-linux-amd64"
		second := "anchord-linux-amd64"
		third := "anchord-linux-arm64"
		oldBytes := []byte("previous-version-anchorctl")

		if err := os.WriteFile(filepath.Join(dir, first), oldBytes, 0o755); err != nil {
			t.Fatal(err)
		}

		origRename := renameFile
		t.Cleanup(func() { renameFile = origRename })

		calls := 0
		sawBothCommitted := false
		renameFile = func(oldpath, newpath string) error {
			calls++
			if calls == 3 {
				b1, err1 := os.ReadFile(filepath.Join(dir, first))
				b2, err2 := os.ReadFile(filepath.Join(dir, second))
				sawBothCommitted = err1 == nil && string(b1) == string(files[first]) &&
					err2 == nil && string(b2) == string(files[second])
				return injectedErr
			}
			return origRename(oldpath, newpath)
		}

		err := Fetch(context.Background(), src, []string{first, second, third}, dir, quiet)
		if err == nil || !strings.Contains(err.Error(), injectedErr.Error()) {
			t.Fatalf("Fetch err = %v, want %v", err, injectedErr)
		}
		if !sawBothCommitted {
			t.Fatal("first and second targets were not yet committed when third rename failed")
		}

		got, rerr := os.ReadFile(filepath.Join(dir, first))
		if rerr != nil {
			t.Fatalf("first target missing after rollback: %v", rerr)
		}
		if string(got) != string(oldBytes) {
			t.Errorf("%s bytes = %q, want restored %q", first, got, oldBytes)
		}

		if _, statErr := os.Stat(filepath.Join(dir, second)); !os.IsNotExist(statErr) {
			t.Errorf("newly created %s still present after rollback (stat err: %v)", second, statErr)
		}
		if _, statErr := os.Stat(filepath.Join(dir, third)); !os.IsNotExist(statErr) {
			t.Errorf("%s should not exist after rollback (stat err: %v)", third, statErr)
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != first {
			t.Errorf("unexpected leftover entries in %s: %v", dir, entries)
		}
	})
}

func TestCommitStagedPreflightsAndSkipsSingleBackup(t *testing.T) {
	t.Run("cancelled context aborts and cleans staged", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "anchord-linux-amd64")
		tmp := filepath.Join(dir, ".anchor-tmp-1")
		if err := os.WriteFile(dest, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tmp, []byte("new"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		err := commitStaged(ctx, dir, map[string]string{dest: tmp})
		if err == nil {
			t.Fatal("commitStaged succeeded with cancelled context, want error")
		}
		if got, _ := os.ReadFile(dest); string(got) != "old" {
			t.Errorf("dest = %q, want old", got)
		}
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Errorf("staged tmp still present after cancel: %v", err)
		}
	})

	t.Run("late directory aborts before mutating earlier target", func(t *testing.T) {
		dir := t.TempDir()
		earlier := filepath.Join(dir, "a-existing")
		laterDir := filepath.Join(dir, "z-dir")
		if err := os.WriteFile(earlier, []byte("old-a"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(laterDir, 0o755); err != nil {
			t.Fatal(err)
		}

		tmpLater := filepath.Join(dir, ".anchor-tmp-z")
		if err := os.WriteFile(tmpLater, []byte("new-z"), 0o755); err != nil {
			t.Fatal(err)
		}

		// Point earlier's staged tmp at a missing file so any attempt to commit
		// earlier before pre-flighting laterDir fails with ErrNotExist instead of
		// "destination is a directory".
		missingTmp := filepath.Join(dir, ".anchor-tmp-missing")

		err := commitStaged(context.Background(), dir, map[string]string{
			earlier:  missingTmp,
			laterDir: tmpLater,
		})
		if err == nil || !strings.Contains(err.Error(), "destination is a directory") {
			t.Fatalf("commitStaged err = %v, want 'destination is a directory' from pre-flight", err)
		}
		if got, _ := os.ReadFile(earlier); string(got) != "old-a" {
			t.Errorf("earlier target = %q, want old-a", got)
		}
		if _, err := os.Stat(tmpLater); !os.IsNotExist(err) {
			t.Errorf("staged tmpLater still present: %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".anchor-bak-") {
				t.Errorf("unexpected backup created during pre-flight failure: %s", e.Name())
			}
		}
	})

	t.Run("single target commits without backup", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "anchord-linux-amd64")
		tmp := filepath.Join(dir, ".anchor-tmp-single")
		if err := os.WriteFile(dest, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tmp, []byte("new"), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := commitStaged(context.Background(), dir, map[string]string{dest: tmp}); err != nil {
			t.Fatalf("commitStaged single target: %v", err)
		}
		if got, _ := os.ReadFile(dest); string(got) != "new" {
			t.Errorf("dest = %q, want new", got)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "anchord-linux-amd64" {
			t.Errorf("unexpected entries after single-target commit: %v", entries)
		}
	})
}

// anchoradmin mints realm roots. Refused on sight in the release, before anything is
// downloaded -- not merely left unselected.
func TestFetchRefusesAnchoradminInTheRelease(t *testing.T) {
	files := pair()
	files["anchoradmin-linux-amd64"] = []byte("admin")

	f := newRelease(files)
	_, src := f.serve(t, testPin, 1)

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "anchoradmin") {
		t.Fatalf("want an anchoradmin refusal, got %v", err)
	}
}

func TestFetchNamesWhatIsMissing(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 1)

	want := []string{"anchord-linux-amd64", "anchord-darwin-arm64", "anchorctl-darwin-arm64"}

	err := Fetch(context.Background(), src, want, t.TempDir(), quiet)
	if err == nil {
		t.Fatal("want a missing-binaries refusal")
	}

	for _, name := range []string{"anchord-darwin-arm64", "anchorctl-darwin-arm64"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the error does not name %s: %v", name, err)
		}
	}
}

// A binary the manifest describes but that was never attached. Distinct from "not in the
// manifest", and the message says which -- they have different causes in anchor's
// publish step.
func TestFetchNamesAnUnattachedBinary(t *testing.T) {
	files := pair()
	f := newRelease(files)

	// Describe a third binary in the manifest without serving it.
	f.manifestJSON = strings.Replace(f.manifest(testPin, 1), `"binaries":[`,
		`"binaries":[{"name":"anchord-darwin-arm64","program":"anchord","os":"darwin","arch":"arm64","bytes":1,"sha256":"`+
			strings.Repeat("b", 64)+`"},`, 1)

	_, src := f.serve(t, testPin, 1)

	err := Fetch(context.Background(), src, []string{"anchord-darwin-arm64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "not attached to the release") {
		t.Fatalf("want an unattached refusal, got %v", err)
	}
}

func TestFetchRefusesAnUnknownFormatVersion(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 2)

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "format") {
		t.Fatalf("want a format refusal, got %v", err)
	}
}

func TestFetchRefusesAManifestWithNoPin(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, "", 1)

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("want a pin refusal, got %v", err)
	}
}

// A release with no manifest describes nothing, so nothing can be verified -- and the
// binaries are there, which is what makes this worth refusing rather than shrugging at.
func TestFetchRefusesAReleaseWithNoManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 1, "tag_name": "latest", "target_commitish": "abc",
			"assets": []map[string]any{
				{"id": 1, "name": "anchord-linux-amd64", "size": 4096, "state": "uploaded"},
			},
		})
	}))
	t.Cleanup(srv.Close)

	t.Setenv(config.InsecureAPIEnv, "1")

	src := Source{API: srv.URL, Repo: DefaultRepo, Tag: "latest", Token: "t0ken"}

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), manifestName) {
		t.Fatalf("want a missing-manifest refusal, got %v", err)
	}
}

// Half-uploaded assets mean the publish step is still running, or failed part way. Either
// way the release is not what the manifest claims yet.
func TestFetchRefusesAnUnfinishedRelease(t *testing.T) {
	f := newRelease(pair())
	f.states["anchord-linux-amd64"] = "starter"

	_, src := f.serve(t, testPin, 1)

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "not finished") {
		t.Fatalf("want an unfinished-release refusal, got %v", err)
	}
}

func TestFetchWithoutATokenSucceeds(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 1)

	src.Token = ""

	dir := t.TempDir()
	want := []string{"anchord-linux-amd64", "anchorctl-linux-amd64"}
	if err := Fetch(context.Background(), src, want, dir, quiet); err != nil {
		t.Fatalf("Fetch without token failed: %v", err)
	}

	reqs, tokens := f.seen()
	authSeen := f.seenAuth()
	if len(reqs) == 0 {
		t.Fatal("expected HTTP requests")
	}

	for i, got := range tokens {
		if authSeen[i] || got != "" {
			t.Errorf("request %d (%s) carried Authorization header (present=%v, value=%q), want omitted", i, reqs[i], authSeen[i], got)
		}
	}
}

func TestRateLimitHintsToken(t *testing.T) {
	unauth := Source{API: "https://api.github.com", Repo: DefaultRepo, Tag: "latest"}
	resp := &http.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"X-Ratelimit-Remaining": []string{"0"}},
		Request:    &http.Request{URL: &url.URL{Scheme: "https", Host: "api.github.com", Path: "/x"}},
	}

	err := statusErr(resp, unauth)
	if err == nil || !strings.Contains(err.Error(), "rate limit") || !strings.Contains(err.Error(), TokenEnv) {
		t.Fatalf("unauthenticated rate limit error = %v, want rate limit mentioning %s", err, TokenEnv)
	}

	auth := Source{API: "https://api.github.com", Repo: DefaultRepo, Tag: "latest", Token: "t0ken"}
	err = statusErr(resp, auth)
	if err == nil || !strings.Contains(err.Error(), "rate limit") || strings.Contains(err.Error(), "set "+TokenEnv) {
		t.Fatalf("authenticated rate limit error = %v, want rate limit without advising to set %s", err, TokenEnv)
	}
}

// A 404 on a fetch with a token raises both "no such tag" and "this token cannot see the
// repository"; without a token it points at the release tag and optionally setting a token.
func TestAMissingTagNamesBothCauses(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 1)

	src.Tag = "nope"

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil {
		t.Fatal("want a 404 refusal")
	}

	for _, s := range []string{"nope", "Contents: read", TokenEnv} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("the error does not mention %q: %v", s, err)
		}
	}

	src.Token = ""
	err = Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil {
		t.Fatal("want a 404 refusal without token")
	}

	for _, s := range []string{"nope", DefaultRepo, TokenEnv} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("unauthenticated 404 error does not mention %q: %v", s, err)
		}
	}
}

func TestARefusedTokenSaysSo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	t.Setenv(config.InsecureAPIEnv, "1")

	src := Source{API: srv.URL, Repo: DefaultRepo, Tag: "latest", Token: "expired"}

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "supplied token") || !strings.Contains(err.Error(), "no token is required") {
		t.Fatalf("want a 401 refusal wrapping ErrUnauthorized for default public repo, got %v", err)
	}

	privateErr := statusErr(&http.Response{StatusCode: http.StatusUnauthorized}, Source{Repo: "org/private-mirror", Tag: "latest", Token: "expired"})
	if !errors.Is(privateErr, ErrUnauthorized) || strings.Contains(privateErr.Error(), "no token is required") {
		t.Fatalf("private mirror 401 = %v, want ErrUnauthorized without public-repo hint", privateErr)
	}

	tag401 := statusErr(&http.Response{StatusCode: http.StatusNotFound}, Source{Repo: DefaultRepo, Tag: "v1(401)", Token: "t0ken"})
	if errors.Is(tag401, ErrUnauthorized) {
		t.Fatalf("404 for tag v1(401) must not match ErrUnauthorized: %v", tag401)
	}

	unauth := Source{API: srv.URL, Repo: DefaultRepo, Tag: "latest"}
	err = Fetch(context.Background(), unauth, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if !errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), TokenEnv) {
		t.Fatalf("unauthenticated 401 = %v, want ErrUnauthorized without blaming %s", err, TokenEnv)
	}
}

// TestA403SaysWhoRefused: a 403 from the API is the token's; one from the storage host a
// binary is redirected to, which is sent no token, is the signed link's, and saying the token
// lacks a permission there would send somebody to fix the wrong thing.
func TestA403SaysWhoRefused(t *testing.T) {
	src := Source{API: "https://api.github.com", Repo: DefaultRepo, Tag: "latest", Token: "t0ken"}

	for host, want := range map[string]string{
		"api.github.com":                       "Contents: read",
		"release-assets.githubusercontent.com": "signed link",
	} {
		resp := &http.Response{
			StatusCode: http.StatusForbidden,
			Header:     http.Header{},
			Request:    &http.Request{URL: &url.URL{Scheme: "https", Host: host, Path: "/x"}},
		}

		if err := statusErr(resp, src); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("a 403 from %s: %v, want it to say %q", host, err, want)
		}
	}

	unauthSrc := Source{API: "https://api.github.com", Repo: DefaultRepo, Tag: "latest"}
	resp := &http.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{},
		Request:    &http.Request{URL: &url.URL{Scheme: "https", Host: "api.github.com", Path: "/x"}},
	}
	if err := statusErr(resp, unauthSrc); err == nil || !strings.Contains(err.Error(), "private") || !strings.Contains(err.Error(), TokenEnv) {
		t.Errorf("unauthenticated 403 from api.github.com: %v, want private/%s hint", err, TokenEnv)
	}
}

func TestFetchRefusesPlainHTTPWithoutTheOverride(t *testing.T) {
	f := newRelease(pair())
	srv, src := f.serve(t, testPin, 1)

	// serve() sets the override; take it away again, which is the real configuration.
	t.Setenv(config.InsecureAPIEnv, "")

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("want a scheme refusal, got %v", err)
	}

	_ = srv
}

// A truncated download is a real binary of nearly the right size, which is the shape
// neither the size gate in `make dist` nor the header check in anchor's own test would
// catch. The byte count is checked before the digest so the message says which it was.
func TestFetchRefusesAShortBody(t *testing.T) {
	files := pair()
	f := newRelease(files)

	f.manifestJSON = f.manifest(testPin, 1)

	// Claim more bytes than are served.
	f.manifestJSON = strings.Replace(f.manifestJSON,
		fmt.Sprintf(`"bytes":%d`, len(files["anchord-linux-amd64"])),
		fmt.Sprintf(`"bytes":%d`, len(files["anchord-linux-amd64"])+1), 1)

	_, src := f.serve(t, testPin, 1)

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("want a short-body refusal, got %v", err)
	}
}

// The realm and the commit are the two lines worth reading on a fetch: they say which
// tree these binaries will talk to, and which anchor commit produced them.
func TestFetchReportsTheRealmAndCommit(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 1)

	var out strings.Builder

	log := func(format string, a ...any) { fmt.Fprintf(&out, format+"\n", a...) }

	if err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), log); err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	for _, s := range []string{testPin, f.commit, "veil-net/anchor-public-releases", "latest"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("the log does not mention %q:\n%s", s, out.String())
		}
	}
}

func sha256Of(b []byte) []byte {
	sum := sha256.Sum256(b)

	return sum[:]
}

// TestFetchHoldsTheManifestToTheRelease: manifest.json arrives through the same redirect
// as the binaries, so a manifest substituted there -- with digests to match substituted
// binaries -- would vouch for anything. It is held to the digest the release document,
// answered by the API itself, gives for it; and a release giving none is refused.
func TestFetchHoldsTheManifestToTheRelease(t *testing.T) {
	files := pair()
	evil := newRelease(map[string][]byte{"anchord-linux-amd64": []byte("not anchord")})

	f := newRelease(files)
	f.served = evil.manifest(testPin, 1)
	_, src := f.serve(t, testPin, 1)

	err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("want a refusal of the substituted manifest, got %v", err)
	}

	bare := newRelease(files)
	bare.noDigest = true
	_, src = bare.serve(t, testPin, 1)

	err = Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet)
	if err == nil || !strings.Contains(err.Error(), "vouches") {
		t.Fatalf("want a refusal of a release giving no digest, got %v", err)
	}
}

func TestFetchDeduplicatesWant(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 1)

	var out strings.Builder

	log := func(format string, a ...any) { fmt.Fprintf(&out, format+"\n", a...) }

	dir := t.TempDir()
	if err := Fetch(context.Background(), src, []string{"anchord-linux-amd64", "anchord-linux-amd64"}, dir, log); err != nil {
		t.Fatalf("Fetch with duplicate want: %v", err)
	}

	if !strings.Contains(out.String(), "1/1 in place, digests verified") {
		t.Errorf("summary log did not report deduplicated count 1/1:\n%s", out.String())
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 1 || entries[0].Name() != "anchord-linux-amd64" {
		t.Errorf("dir entries = %v, want only anchord-linux-amd64 (no leaked temp file)", entries)
	}
}

func TestFetchRedirectRules(t *testing.T) {
	// Cross-host redirect strips Authorization.
	var gotAuth string

	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(storage.Close)

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, storage.URL+"/asset", http.StatusFound)
	}))
	t.Cleanup(api.Close)

	t.Setenv(config.InsecureAPIEnv, "1")

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, api.URL+"/release", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer top-secret")

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("cross-host redirect: %v", err)
	}
	resp.Body.Close()

	if gotAuth != "" {
		t.Errorf("storage host received Authorization %q, want empty", gotAuth)
	}

	// Too many redirects refused.
	var loopURL string
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loopURL, http.StatusFound)
	}))
	t.Cleanup(loop.Close)
	loopURL = loop.URL

	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, loop.URL, nil)
	if resp, err := httpClient.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("redirect loop succeeded")
	} else if !strings.Contains(err.Error(), "too many redirects") {
		t.Errorf("redirect loop error = %v, want too many redirects", err)
	}

	// Downgrade to plain HTTP refused when InsecureAPIEnv is unset.
	t.Setenv(config.InsecureAPIEnv, "")
	downgradeReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://storage.example.com/bin", nil)
	originReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.github.com/repos/veil-net/anchor-public-releases", nil)
	if err := httpClient.CheckRedirect(downgradeReq, []*http.Request{originReq}); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Errorf("http downgrade error = %v, want plain http refusal", err)
	}
}

func TestFetchValidatesRepoFormat(t *testing.T) {
	f := newRelease(pair())
	_, base := f.serve(t, testPin, 1)

	bad := []string{
		"noslash",
		"/veil-net/anchor",
		"veil-net/anchor/",
		"veil-net/anchor/extra",
		"../anchor",
		"veil-net/..",
		"veil-net/.",
		"./anchor",
		"veil-net/anchor?x=1",
		"veil-net/anchor#frag",
		"veil-net/my anchor",
		"veil-net/anchor\t",
	}

	for _, repo := range bad {
		src := base
		src.Repo = repo
		if err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet); err == nil || !strings.Contains(err.Error(), "owner/name") {
			t.Errorf("Fetch(%q) = %v, want owner/name validation error", repo, err)
		}
	}
}

func TestFetchPrevalidatesManifestDigestsAndBounds(t *testing.T) {
	files := pair()
	goodHash := hex.EncodeToString(sha256Of(files["anchord-linux-amd64"]))

	cases := []struct {
		name string
		mut  func(string) string
		want string
	}{
		{
			name: "short sha256",
			mut:  func(m string) string { return strings.Replace(m, goodHash, "abcd", 1) },
			want: "SHA-256",
		},
		{
			name: "non-hex sha256",
			mut:  func(m string) string { return strings.Replace(m, goodHash, strings.Repeat("z", 64), 1) },
			want: "SHA-256",
		},
		{
			name: "negative bytes",
			mut: func(m string) string {
				return strings.Replace(m, fmt.Sprintf(`"bytes":%d`, len(files["anchord-linux-amd64"])), `"bytes":-1`, 1)
			},
			want: "bytes",
		},
		{
			name: "oversize bytes",
			mut: func(m string) string {
				return strings.Replace(m, fmt.Sprintf(`"bytes":%d`, len(files["anchord-linux-amd64"])), fmt.Sprintf(`"bytes":%d`, maxBinary+1), 1)
			},
			want: "bytes",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRelease(files)
			f.manifestJSON = tc.mut(f.manifest(testPin, 1))
			_, src := f.serve(t, testPin, 1)

			err := Fetch(context.Background(), src, []string{"anchord-linux-amd64", "anchorctl-linux-amd64"}, t.TempDir(), quiet)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Fetch = %v, want error mentioning %q", err, tc.want)
			}

			// Pre-validation must reject before downloading any binary asset.
			reqs, _ := f.seen()
			var assetGets int
			for _, p := range reqs {
				if strings.Contains(p, "/releases/assets/") {
					assetGets++
				}
			}
			if assetGets != 1 {
				t.Errorf("made %d asset requests, want only 1 (manifest.json): %v", assetGets, reqs)
			}
		})
	}

	// Non-hex manifest asset digest in the release document is also rejected.
	f := newRelease(files)
	f.manifestDigest = "sha256:" + strings.Repeat("z", 64)
	_, src := f.serve(t, testPin, 1)
	if err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet); err == nil || !strings.Contains(err.Error(), "vouches") {
		t.Errorf("non-hex manifest digest: got %v, want refusal mentioning vouches", err)
	}

	// Oversize manifest body produces a clear size error rather than a digest/JSON error.
	big := newRelease(files)
	big.manifestJSON = strings.Repeat(" ", maxManifest+1)
	_, src = big.serve(t, testPin, 1)
	if err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, t.TempDir(), quiet); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Errorf("oversize manifest: got %v, want error mentioning exceeded", err)
	}
}

func TestFetchUsesAnchorPublicReleasesByDefaultAndIgnoresCompanionAssets(t *testing.T) {
	if DefaultRepo != "veil-net/anchor-public-releases" {
		t.Fatalf("DefaultRepo = %q, want %q", DefaultRepo, "veil-net/anchor-public-releases")
	}

	files := pair()
	f := newRelease(files)
	f.manifestJSON = f.manifest(testPin, 1)
	f.files["proto.tar.gz"] = []byte("proto")

	srv, _ := f.serve(t, testPin, 1)
	src := Source{API: srv.URL}

	dir := t.TempDir()
	want := []string{"anchord-linux-amd64", "anchorctl-linux-amd64"}
	if err := Fetch(context.Background(), src, want, dir, quiet); err != nil {
		t.Fatalf("Fetch with default repo and companion assets: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "proto.tar.gz")); !os.IsNotExist(err) {
		t.Errorf("companion asset proto.tar.gz should not be downloaded to %s", dir)
	}
}

func TestFetchFailsFastOnBadDestDir(t *testing.T) {
	f := newRelease(pair())
	_, src := f.serve(t, testPin, 1)

	t.Run("missing directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")
		err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, dir, quiet)
		if err == nil {
			t.Fatal("Fetch succeeded for non-existent directory, want error")
		}
		if !strings.Contains(err.Error(), dir) {
			t.Errorf("error %q does not name destination directory %q", err, dir)
		}
		if reqs, _ := f.seen(); len(reqs) != 0 {
			t.Errorf("made %d HTTP requests before failing on missing dir: %v", len(reqs), reqs)
		}
	})

	t.Run("regular file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := Fetch(context.Background(), src, []string{"anchord-linux-amd64"}, file, quiet)
		if err == nil {
			t.Fatal("Fetch succeeded for regular file path, want error")
		}
		if !strings.Contains(err.Error(), file) {
			t.Errorf("error %q does not name destination path %q", err, file)
		}
		if reqs, _ := f.seen(); len(reqs) != 0 {
			t.Errorf("made %d HTTP requests before failing on non-directory path: %v", len(reqs), reqs)
		}
	})
}
