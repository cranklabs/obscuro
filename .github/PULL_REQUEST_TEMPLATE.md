## Summary

<!-- Briefly describe what this PR changes and why. -->

## Linked Issue

<!-- Use `Closes #123` if this PR fully resolves the issue, or `Refs #123` otherwise. -->

-

## Verification

- [ ] `gofmt -l .` returns empty output
- [ ] `go vet ./...`, `go build ./...`, and `go test ./...` pass
- [ ] If `website/` changed: `pnpm lint`, `pnpm format:check`, and `pnpm build` pass
- [ ] Conventional Commit message/PR title used; `CHANGELOG.md` and `.release-please-manifest.json` were not edited by hand
- [ ] No plaintext secrets, decrypted output, or credentials are included
