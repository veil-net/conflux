// Package anchorrelease fetches the anchor binaries from a release of the
// veil-net/anchor-public-releases repository.
//
// The binaries are not in git -- fourteen release builds are ~493 MiB -- so a machine
// with no anchor checkout fetches them from here.
//
// What is fetched is the *pinned* build. An anchor pinned to the genesis realm refuses to
// handshake with any other tree, which is the property worth having and the one a local
// `make dist` cannot give.
//
// # Authentication
//
// veil-net/anchor-public-releases is public, holding only the garbled, genesis-pinned
// anchord and lockdown anchorctl binaries, manifest.json, proto.tar.gz (anchor/v1), and
// release.json -- never anchor's source tree, anchoradmin, kyberspaced, or mobile bindings.
// No token is required; setting ANCHOR_RELEASE_TOKEN (or GITHUB_TOKEN / GH_TOKEN in
// anchor-fetch) raises the GitHub API rate limit.
//
// # Where a fetch can reach, and what vouches for what arrives
//
// Nothing here reads a URL out of a document. Every request is built from this package's
// own constants -- one API host, one repository, one tag -- and binaries are resolved by
// *asset name* within that single release. An asset download is answered with a redirect
// to GitHub's storage, which is followed; what makes that safe is that nothing fetched
// that way vouches for itself. The release document, which the API answers directly,
// gives each asset's SHA-256: manifest.json is held to it, and each binary to the digest
// manifest.json gives -- so substituted bytes anywhere past the API fail a compare.
package anchorrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/veil-net/conflux/internal/config"
)

const (
	// DefaultAPI, DefaultRepo and DefaultTag are the whole of the contract with anchor's
	// release pipeline. anchor publishes garbled anchord and lockdown anchorctl binaries
	// into veil-net/anchor-public-releases; the tag moves so `latest` always names anchor's
	// newest release build, which is the intent -- conflux ships the newest anchor, not a
	// remembered one. anchor also releases each build at a dated tag, YYYYMMDD-HHMMSS, which
	// stays, and a dev build, asked for, as the pre-release `dev-latest`, which conflux's
	// dev builds embed; -tag fetches either. A release is asked for by its tag, so a
	// pre-release is as reachable as any other.
	DefaultAPI  = "https://api.github.com"
	DefaultRepo = "veil-net/anchor-public-releases"
	DefaultTag  = "latest"

	// TokenEnv carries an optional credential (raises GitHub API rate limits, or reads a
	// private mirror). An environment variable and never a flag: a flag is visible in `ps`
	// to every other user on the machine, and lands in any CI log that echoes the command.
	TokenEnv = "ANCHOR_RELEASE_TOKEN"

	// manifestName is the asset that describes the others. Fetched first, and the only
	// asset whose name is known ahead of time.
	manifestName = "manifest.json"

	// formatVersion is the manifest shape this understands. A future version may mean
	// anything, so an unknown one is refused rather than guessed at -- the same rule
	// internal/enrol applies to a manifest it does not recognise.
	formatVersion = 1

	// maxManifest bounds the JSON; maxBinary bounds one download. An anchord is about
	// 47-51 MiB and anchorctl about 20-22.5 MiB, so 200 MiB is far above anything real and far below
	// anything that could fill a disk before the write fails.
	maxManifest = 1 << 20
	maxBinary   = 200 << 20

	releaseTimeout = 30 * time.Second
	binaryTimeout  = 10 * time.Minute
)

// Source is where the binaries come from. Zero fields take the defaults above, except
// Token, which has none.
type Source struct {
	API   string
	Repo  string
	Tag   string
	Token string
}

func (s Source) withDefaults() Source {
	if s.API == "" {
		s.API = DefaultAPI
	}

	if s.Repo == "" {
		s.Repo = DefaultRepo
	}

	if s.Tag == "" {
		s.Tag = DefaultTag
	}

	s.API = strings.TrimSuffix(s.API, "/")

	return s
}

// Binary is one entry in the manifest.
//
// No URL. The name is what locates the file, as an asset of the release being read; see
// the package comment.
type Binary struct {
	Name    string `json:"name"`
	Program string `json:"program"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
}

// Manifest is the asset that describes the rest of them.
type Manifest struct {
	FormatVersion int      `json:"formatVersion"`
	Pin           string   `json:"pin"`
	Binaries      []Binary `json:"binaries"`
}

type asset struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`

	// Digest is GitHub's "sha256:<hex>" of the asset, from the release document itself.
	Digest string `json:"digest"`
}

type release struct {
	TargetCommitish string  `json:"target_commitish"`
	Assets          []asset `json:"assets"`
}

// Fetch downloads every binary named by want into dir, verifying each against the digest
// the manifest gives for it.
//
// want is the set of file names conflux embeds -- "anchord-linux-amd64" and the other
// thirteen. It is passed in rather than derived here so that the list of targets stays in
// one place, scripts/anchor-bins.sh, which is also what prunes the directory.
func Fetch(ctx context.Context, src Source, want []string, dir string, log func(string, ...any)) error {
	src = src.withDefaults()

	if err := config.CheckAPIURL(src.API); err != nil {
		return err
	}

	repoPath, err := parseRepo(src.Repo)
	if err != nil {
		return err
	}

	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("destination directory %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("destination %s is not a directory", dir)
	}

	// Deduplicate want so repeated names never download into two staged temp files
	// for the same destination or distort the missing count.
	dedup := make([]string, 0, len(want))
	seen := make(map[string]struct{}, len(want))
	for _, name := range want {
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			dedup = append(dedup, name)
		}
	}
	want = dedup

	rel, err := lookup(ctx, src, repoPath)
	if err != nil {
		return err
	}

	assets := map[string]asset{}

	for _, a := range rel.Assets {
		// anchoradmin can mint realm roots. It has no business in a release and
		// certainly none in anchor/bin, every file of which is a candidate for being
		// embedded into every conflux a user runs. Refused on sight of it in the
		// release, before anything is downloaded -- if it is being published, that is
		// worth stopping over rather than quietly not selecting.
		if strings.HasPrefix(a.Name, "anchoradmin") {
			return fmt.Errorf("the release carries %q, which mints realm roots and must never be published", a.Name)
		}

		if a.State != "" && a.State != "uploaded" {
			return fmt.Errorf("the asset %q is in state %q, so the release is not finished", a.Name, a.State)
		}

		assets[a.Name] = a
	}

	m, err := manifest(ctx, src, repoPath, assets)
	if err != nil {
		return err
	}

	if m.FormatVersion != formatVersion {
		return fmt.Errorf("the release speaks manifest format %d and this conflux understands %d",
			m.FormatVersion, formatVersion)
	}

	if m.Pin == "" {
		return errors.New("the manifest carries no genesis pin, so nothing says which realm these are for")
	}

	byName := map[string]Binary{}

	for _, b := range m.Binaries {
		if b.Program == "anchoradmin" || strings.HasPrefix(b.Name, "anchoradmin") {
			return fmt.Errorf("the manifest describes %q, which mints realm roots and must never be published", b.Name)
		}

		byName[b.Name] = b
	}

	log("release: %s @ %s", src.Repo, src.Tag)
	log("commit:  %s", rel.TargetCommitish)
	log("realm:   %s", m.Pin)

	var missing []string

	// Both, because they are different failures with the same remedy: a binary the
	// manifest never described, and one it described that was not attached.
	for _, name := range want {
		if _, ok := byName[name]; !ok {
			missing = append(missing, name+" (not in the manifest)")
			continue
		}

		if _, ok := assets[name]; !ok {
			missing = append(missing, name+" (in the manifest, not attached to the release)")
		}
	}

	if len(missing) > 0 {
		sort.Strings(missing)

		return fmt.Errorf("the release serves %d of the %d binaries conflux embeds; missing:\n  %s",
			len(want)-len(missing), len(want), strings.Join(missing, "\n  "))
	}

	for _, name := range want {
		b := byName[name]
		if !validSHA256(b.SHA256) {
			return fmt.Errorf("the manifest gives a malformed SHA-256 for %s (%q)", name, b.SHA256)
		}

		if b.Bytes < 0 || b.Bytes > maxBinary {
			return fmt.Errorf("the manifest lists %s as %d bytes, outside the %d-byte limit", name, b.Bytes, maxBinary)
		}
	}

	// Every binary at once. Each is its own file, its own download and its own digest,
	// and taken one after another the fetch waits for the slowest part of the path
	// fourteen times over. The first failure stops the rest, and is the one reported.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error

		// staged is each binary downloaded and verified, by where it goes: moved there only
		// once every one has arrived, so a fetch that fails part way leaves the directory as
		// it found it, rather than one build's anchord beside another's anchorctl.
		staged = map[string]string{}
	)

	for _, name := range want {
		wg.Go(func() {
			b := byName[name]
			dest := filepath.Join(dir, name)

			// A file already there with the digest the manifest gives is this binary,
			// and is kept: a directory that survives between fetches -- a persistent
			// runner's cache -- then costs a read rather than a download. Anything
			// else is fetched.
			how := "cached"

			var (
				tmp string
				err error
			)

			if !matches(dest, b) {
				how = "fetched"
				tmp, err = download(ctx, src, repoPath, assets[name], b, dest)
			}

			mu.Lock()
			defer mu.Unlock()

			if tmp != "" {
				staged[dest] = tmp
			}

			switch {
			case err != nil && first == nil:
				first = fmt.Errorf("%s: %w", name, err)
				cancel()
			case err == nil:
				log("  ok   %-28s %5.1f MB  %s  %s", name, float64(b.Bytes)/(1<<20), b.SHA256[:12], how)
			}
		})
	}

	wg.Wait()

	if first == nil {
		first = commitStaged(ctx, dir, staged)
	} else {
		for _, tmp := range staged {
			_ = os.Remove(tmp) // what is left of a failed fetch
		}
	}

	if first == nil {
		log("%d/%d in place, digests verified", len(want), len(want))
	}

	return first
}

// renameFile moves a staged temp file into place; tests override it to inject mid-commit
// rename failures after earlier targets have already been committed.
var renameFile = os.Rename

// commitStaged moves every staged temp file onto its destination in sorted order. It checks
// ctx and pre-flights every destination before mutating any file so a cancelled context,
// directory destination, or unreadable target leaves existing files untouched. For multi-file
// commits, each existing target is backed up in dir (preferring a hard link for regular files
// so there is no missing-file window before rename, falling back to rename otherwise); single-
// file commits replace directly with no backup. If any step fails, previously moved targets
// are restored (or removed when newly created) before returning the error.
func commitStaged(ctx context.Context, dir string, staged map[string]string) error {
	defer func() {
		for _, tmp := range staged {
			_ = os.Remove(tmp)
		}
	}()

	if err := ctx.Err(); err != nil {
		return err
	}

	dests := make([]string, 0, len(staged))
	for dest := range staged {
		dests = append(dests, dest)
	}
	sort.Strings(dests)

	existing := make(map[string]os.FileInfo, len(dests))
	for _, dest := range dests {
		fi, err := os.Lstat(dest)
		switch {
		case err == nil && fi.IsDir():
			return fmt.Errorf("rename %s to %s: destination is a directory", staged[dest], dest)
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return err
		case err == nil:
			existing[dest] = fi
		}
	}

	type applied struct {
		dest   string
		backup string // empty when dest did not exist before or single-target commit
	}

	needBackup := len(staged) > 1

	var (
		done     []applied
		firstErr error
	)

	for _, dest := range dests {
		tmp := staged[dest]

		var (
			backup string
			linked bool
		)
		if fi, ok := existing[dest]; ok && needBackup {
			bf, err := os.CreateTemp(dir, ".anchor-bak-*")
			if err != nil {
				firstErr = err
				break
			}

			backup = bf.Name()
			_ = bf.Close()

			if fi.Mode().IsRegular() {
				_ = os.Remove(backup)
				if err := os.Link(dest, backup); err == nil {
					linked = true
				}
			}

			if !linked {
				if err := os.Rename(dest, backup); err != nil {
					_ = os.Remove(backup)
					firstErr = err
					break
				}
			}
		}

		if err := renameFile(tmp, dest); err != nil {
			if linked {
				_ = os.Remove(backup)
			} else if backup != "" {
				if rerr := os.Rename(backup, dest); rerr != nil {
					err = errors.Join(err, fmt.Errorf("restore %s from %s: %w", dest, backup, rerr))
				}
			}
			firstErr = err
			break
		}

		delete(staged, dest)
		done = append(done, applied{dest: dest, backup: backup})
	}

	if firstErr != nil {
		for i := len(done) - 1; i >= 0; i-- {
			e := done[i]
			if e.backup == "" {
				if rerr := os.Remove(e.dest); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					firstErr = errors.Join(firstErr, fmt.Errorf("remove %s during rollback: %w", e.dest, rerr))
				}
				continue
			}

			if rerr := os.Rename(e.backup, e.dest); rerr != nil {
				firstErr = errors.Join(firstErr, fmt.Errorf("restore %s from %s: %w", e.dest, e.backup, rerr))
			}
		}

		return firstErr
	}

	for _, e := range done {
		if e.backup != "" {
			_ = os.Remove(e.backup)
		}
	}

	return nil
}

// matches reports whether path already holds exactly the binary b describes.
func matches(path string, b Binary) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	if fi, err := f.Stat(); err != nil || (b.Bytes != 0 && fi.Size() != b.Bytes) {
		return false
	}

	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return false
	}

	return strings.EqualFold(hex.EncodeToString(sum.Sum(nil)), b.SHA256)
}

func parseRepo(raw string) (string, error) {
	owner, name, ok := strings.Cut(raw, "/")
	if !ok || strings.Contains(name, "/") {
		return "", fmt.Errorf("%q is not an owner/name repository", raw)
	}

	for _, seg := range [2]string{owner, name} {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "?#") {
			return "", fmt.Errorf("%q is not an owner/name repository", raw)
		}

		for _, r := range seg {
			if unicode.IsSpace(r) {
				return "", fmt.Errorf("%q is not an owner/name repository", raw)
			}
		}
	}

	return url.PathEscape(owner) + "/" + url.PathEscape(name), nil
}

func validSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}

	_, err := hex.DecodeString(s)

	return err == nil
}

func assetDigest(a asset) (string, bool) {
	sum, ok := strings.CutPrefix(a.Digest, "sha256:")
	if !ok || !validSHA256(sum) {
		return "", false
	}

	return sum, true
}

// lookup reads the release at the configured tag.
//
// By tag rather than by "latest": latest is a heuristic over publication dates that a
// real product release cut in anchor would win, and conflux would then embed something
// that was never meant for it. A tag is exact.
func lookup(ctx context.Context, src Source, repoPath string) (*release, error) {
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()

	u := fmt.Sprintf("%s/repos/%s/releases/tags/%s", src.API, repoPath, url.PathEscape(src.Tag))

	resp, err := do(ctx, src, u, "application/vnd.github+json")
	if err != nil {
		return nil, fmt.Errorf("looking up the release: %w", err)
	}
	defer resp.Body.Close()

	if err := statusErr(resp, src); err != nil {
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("looking up the release: %w", err)
	}

	if len(body) > maxManifest {
		return nil, fmt.Errorf("the release document exceeded %d bytes", maxManifest)
	}

	var rel release
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("the release is not the JSON this expects: %w", err)
	}

	return &rel, nil
}

func manifest(ctx context.Context, src Source, repoPath string, assets map[string]asset) (*Manifest, error) {
	a, ok := assets[manifestName]
	if !ok {
		names := make([]string, 0, len(assets))
		for n := range assets {
			names = append(names, n)
		}

		sort.Strings(names)

		return nil, fmt.Errorf("the release at %s has no %s, so nothing describes its %d asset(s): %s",
			src.Tag, manifestName, len(names), strings.Join(names, ", "))
	}

	// The digests every binary is checked against are only as good as this one: it came
	// through the same redirect as the binaries, so it is held to the digest the release
	// document gives, which did not.
	want, ok := assetDigest(a)
	if !ok {
		return nil, fmt.Errorf("the release gives no SHA-256 for %s, so nothing vouches for the digests in it", manifestName)
	}

	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()

	resp, err := do(ctx, src, assetURL(src, repoPath, a), "application/octet-stream")
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", manifestName, err)
	}
	defer resp.Body.Close()

	if err := statusErr(resp, src); err != nil {
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", manifestName, err)
	}

	if len(body) > maxManifest {
		return nil, fmt.Errorf("%s exceeded %d bytes", manifestName, maxManifest)
	}

	if sum := sha256.Sum256(body); !strings.EqualFold(hex.EncodeToString(sum[:]), want) {
		return nil, fmt.Errorf("%s is not the file the release lists: its SHA-256 differs from %s", manifestName, want)
	}

	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("the manifest is not the JSON this expects: %w", err)
	}

	return &m, nil
}

// download writes one binary, verifying its digest before it is put in place.
//
// Into a temporary file next to the target and renamed, so an interrupted fetch cannot
// leave a half-written file that is a real binary of nearly the right size -- which is
// exactly the shape neither the size gate in `make dist` nor the header check in
// anchor.TestPairIsRealExecutables would catch.
func download(ctx context.Context, src Source, repoPath string, a asset, b Binary, dest string) (staged string, err error) {
	ctx, cancel := context.WithTimeout(ctx, binaryTimeout)
	defer cancel()

	resp, err := do(ctx, src, assetURL(src, repoPath, a), "application/octet-stream")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if err := statusErr(resp, src); err != nil {
		return "", err
	}

	tmp, err := os.CreateTemp(filepath.Dir(dest), ".anchor-fetch-*")
	if err != nil {
		return "", err
	}

	defer func() {
		tmp.Close()

		if err != nil {
			os.Remove(tmp.Name())
		}
	}()

	sum := sha256.New()

	n, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(resp.Body, maxBinary+1))
	if err != nil {
		return "", err
	}

	if n > maxBinary {
		return "", fmt.Errorf("response exceeded %d bytes", maxBinary)
	}

	if b.Bytes != 0 && n != b.Bytes {
		return "", fmt.Errorf("got %d bytes, the manifest says %d", n, b.Bytes)
	}

	if got := hex.EncodeToString(sum.Sum(nil)); !strings.EqualFold(got, b.SHA256) {
		return "", fmt.Errorf("sha256 is %s, the manifest says %s", got, b.SHA256)
	}

	if err := tmp.Chmod(0o755); err != nil {
		return "", err
	}

	if err := tmp.Close(); err != nil {
		return "", err
	}

	return tmp.Name(), nil
}

func assetURL(src Source, repoPath string, a asset) string {
	return fmt.Sprintf("%s/repos/%s/releases/assets/%d", src.API, repoPath, a.ID)
}

func do(ctx context.Context, src Source, u, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	if src.Token != "" {
		req.Header.Set("Authorization", "Bearer "+src.Token)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	return httpClient.Do(req)
}

// ErrUnauthorized is returned when GitHub responds with HTTP 401 Unauthorized.
var ErrUnauthorized = errors.New("unauthorized")

// statusErr turns the codes this actually meets into the sentence somebody can act on.
// A bare "404 Not Found" against a private repository is the least informative true
// statement available: it is what GitHub returns both for a tag that does not exist and
// for a token that cannot see the repository at all.
func statusErr(resp *http.Response, src Source) error {
	switch resp.StatusCode {
	case http.StatusOK:
		return nil

	case http.StatusUnauthorized:
		if src.Token == "" {
			return fmt.Errorf("GitHub refused the request (401): %w", ErrUnauthorized)
		}

		if src.Repo == DefaultRepo {
			return fmt.Errorf("GitHub refused the supplied token (401) -- most often expired (no token is required for public %s): %w", src.Repo, ErrUnauthorized)
		}

		return fmt.Errorf("GitHub refused the supplied token (401) -- most often expired: %w", ErrUnauthorized)

	case http.StatusForbidden:
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			if src.Token == "" {
				return fmt.Errorf("GitHub rate limit reached (403); set %s (or GITHUB_TOKEN / GH_TOKEN) for a higher limit", TokenEnv)
			}

			return errors.New("GitHub rate limit reached for the supplied token (403)")
		}

		// A binary comes from the storage host the API redirects to, which is sent no token:
		// its 403 is the signed link it was given, most often expired, and nothing the token
		// grants or lacks.
		if api, err := url.Parse(src.API); err == nil && resp.Request != nil && !strings.EqualFold(resp.Request.URL.Host, api.Host) {
			return fmt.Errorf("%s refused the download (403), which it does to a signed link once that has expired; fetch again",
				resp.Request.URL.Host)
		}

		if src.Token == "" {
			return fmt.Errorf("GitHub refused the request (403); if %s is private, set %s with Contents: read", src.Repo, TokenEnv)
		}

		return fmt.Errorf("GitHub refused the token (403). %s needs Contents: read on %s", TokenEnv, src.Repo)

	case http.StatusNotFound:
		if src.Token == "" {
			return fmt.Errorf(
				"no release tagged %q in %s (404) -- check that anchor has published %q (or set %s if %s is private)",
				src.Tag, src.Repo, src.Tag, TokenEnv, src.Repo)
		}

		return fmt.Errorf(
			"no release tagged %q in %s (404) -- or the token cannot see that repository at all, which GitHub reports the same way.\n"+
				"  Check: anchor's release.yml has published the %q tag, and %s grants Contents: read on %s",
			src.Tag, src.Repo, src.Tag, TokenEnv, src.Repo)

	default:
		return fmt.Errorf("GitHub answered %s", resp.Status)
	}
}

// httpClient is every request's. An asset download answers with a redirect to storage
// on another host, so a cross-host hop is expected and cannot be refused outright.
//
// Two things make that safe. CheckRedirect explicitly strips Authorization whenever
// the host changes (including subdomains and port changes), so the token never leaves
// the API host. And everything that comes back is checked: manifest.json against the
// digest the release document gives, and each binary against manifest.json's, so
// content substituted anywhere along the way fails a compare. What is still refused
// is a downgrade: a redirect to plain http, which would hand the bytes to anyone on
// the path.
var httpClient = &http.Client{
	CheckRedirect: config.CheckRedirect(false, 5),
}
