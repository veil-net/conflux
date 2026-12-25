# Security policy

## Supported versions

Security fixes are applied to the `latest` release built from `main`. Older releases do not receive backports; upgrade to the latest release to receive fixes.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Report vulnerabilities privately using GitHub Security Advisories:

- <https://github.com/veil-net/conflux/security/advisories/new>

Include as much detail as is safe to share:

- `conflux version` output, OS, and architecture
- The affected operating mode or command (`up`, `proxy`, `seed`, `datanode`, `observe`, `cert`, `--ephemeral`, etc.)
- Steps to reproduce or a minimal proof of concept
- Any redacted output or logs — never attach `manifest.b64`, private keys, or S3 secret keys

## Scope

In scope for this repository:

- Local embedded binary extraction and integrity verification
- Manifest, credential, and configuration handling
- Privilege boundaries, service accounts, and file permissions
- Local control channel behavior
- Release fetcher and self-updater verification
- CLI flags, S3 gateway wiring, and environment handling

Protocol, handshake, and cryptographic issues in the underlying `anchord` / `anchorctl` binaries belong upstream in the anchor repository; if unsure, file the advisory here and maintainers will route it privately.

For details on `conflux`'s security model, privilege layout, and threat boundaries, see [docs/security.md](docs/security.md).
