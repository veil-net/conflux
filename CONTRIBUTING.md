# Contributing to conflux

Thank you for your interest in contributing to `conflux`.

## Quick start

All you need to build and test `conflux` is **Go 1.27.5 or newer**. No anchor checkout and no GitHub token are required.

1. Fork this repository and clone your fork.
2. Create a branch from `main`.
3. Build for your host platform:

   ```console
   $ make build
   ```

   `make build` automatically fetches the host platform's pinned `anchord` and `anchorctl` binaries from the public [`veil-net/anchor-public-releases`](https://github.com/veil-net/anchor-public-releases) release and verifies their SHA-256 digests before embedding them into `bin/conflux`.

4. For offline formatting, linting, and unit tests that do not need the real embedded binaries, you can write two-line placeholder text files instead:

   ```console
   $ make anchor-bins FETCH=0
   ```

   See [docs/build.md](docs/build.md) for cross-compilation (`make anchor-bins` and `make dist`) and build options.

## Verification checks

Run these checks locally before opening a pull request:

```console
$ make fmtcheck lint tidycheck vulncheck docscheck
$ go test -exec 'env GODEBUG=fips140=only' -race ./...
$ make cross
```

If you changed workflows or shell scripts, also run:

```console
$ actionlint
$ shellcheck install.sh scripts/*.sh test/*.sh
```

Note that `make lint` and `make vulncheck` skip gracefully if `staticcheck` or `govulncheck` is not installed.

## Engineering rules

- **FIPS 140-3 approved crypto only.** New cryptographic code must run cleanly under `GODEBUG=fips140=only`. Do not add unapproved algorithms or dependencies.
- **No WireGuard and no `anchoradmin`.** `conflux` wraps `anchord` and `anchorctl` only.
- **Keep secrets and binaries out of git.** Never commit `anchor/bin/*` binaries, `manifest.b64`, private keys, S3 credentials, or generated artifacts.
- **Keep code, tests, and docs together.** Update relevant tests and documentation in the same commit as any behavior or flag change. Add focused tests that reproduce a bug before fixing it.

## Pull requests

- Open pull requests against `main`.
- Fork pull requests are welcome. They automatically run the hosted `fork-check` CI job (with `linux-amd64` anchor binaries and no repository secrets or live API access).
- Maintainers run the full self-hosted and live-API integration CI before merging.
- By submitting a contribution, you agree that your contribution is licensed under the **Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International License (CC BY-NC-SA 4.0)**. See [LICENSE](LICENSE).
