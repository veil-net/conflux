// Command anchor-fetch populates anchor/bin from a release of the anchor repository.
//
// Invoked by scripts/anchor-bins.sh when no local anchor checkout is available, which is
// the state CI is in and the state a fresh clone starts in.
//
// Go rather than shell, and a program rather than curl piped into a JSON parser, because
// docs/build.md promises "Go 1.27.5 or newer, and nothing else" and a fresh clone should
// not need python or jq to become buildable. It also puts the digest check, the redirect
// rules and the atomic write somewhere they can be tested.
//
// Deliberately imports no package that embeds anything. `go run ./cmd/anchor-fetch` has
// to work when anchor/bin is empty -- that is the only moment it is ever wanted -- so a
// dependency on the anchor package would make this unable to run in exactly the case it
// exists for.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/veil-net/conflux/internal/anchorrelease"
)

func main() {
	api := flag.String("api", anchorrelease.DefaultAPI, "the GitHub API to read the release from")
	repo := flag.String("repo", anchorrelease.DefaultRepo, "the owner/name holding the release")
	tag := flag.String("tag", anchorrelease.DefaultTag, "the release tag to fetch")
	dest := flag.String("dest", "anchor/bin", "where to write the binaries")
	want := flag.String("want", "", "comma-separated file names to fetch (required)")

	flag.Parse()

	rawNames := strings.FieldsFunc(*want, func(r rune) bool { return r == ',' })
	names := make([]string, 0, len(rawNames))
	seen := make(map[string]struct{}, len(rawNames))
	for _, n := range rawNames {
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		fmt.Fprintln(os.Stderr, "anchor-fetch: -want is required and names the files to fetch")
		os.Exit(2)
	}

	// The token is read from the environment and has no flag, deliberately: a flag is
	// visible in `ps` to every other user on the machine, and lands in any CI log that
	// echoes the command it ran.
	src := anchorrelease.Source{
		API:   *api,
		Repo:  *repo,
		Tag:   *tag,
		Token: os.Getenv(anchorrelease.TokenEnv),
	}

	// Interruptible, because this moves some 370 megabytes and the first
	// thing anybody does to a fetch that is taking too long is press ^C.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	log := func(format string, a ...any) { fmt.Fprintf(os.Stderr, "anchor-fetch: "+format+"\n", a...) }

	if err := anchorrelease.Fetch(ctx, src, names, *dest, log); err != nil {
		fmt.Fprintf(os.Stderr, "anchor-fetch: %v\n", err)
		os.Exit(1)
	}

	log("%d/%d in place, digests verified", len(names), len(names))
}
