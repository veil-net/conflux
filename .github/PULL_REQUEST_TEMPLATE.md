## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Related issue

<!-- e.g. Fixes #123 -->

## Verification checklist

- [ ] `make fmtcheck lint tidycheck vulncheck docscheck` passes
- [ ] `go test -exec 'env GODEBUG=fips140=only' -race ./...` passes
- [ ] `make cross` passes
- [ ] Workflows / shell scripts checked (`actionlint`, `shellcheck install.sh scripts/*.sh test/*.sh`) if touched
- [ ] Documentation and tests updated in the same commit as code changes
- [ ] No secrets, `manifest.b64`, private keys, S3 secret keys, or binaries are included in the diff

## License

By submitting this pull request, I agree that my contribution is licensed under [CC BY-NC-SA 4.0](LICENSE).
