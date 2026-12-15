# internal/store/

On-disk vault layout, namespace storage, and git-repo-root resolution (`store.go`, `namespace.go`, and tests).

## Files written under `<repoRoot>/.obscuro/` (mode `0700`)

| File                     | Mode | Schema                                                                                                          |
| ------------------------ | ---- | --------------------------------------------------------------------------------------------------------------- |
| `config.json`            | 0600 | `{ "salt": <b64>, "verification_token": <token>, "schema_version": 2, "password_backend": "keychain"\|"file"\|"none" }` |
| `secrets.json`           | 0600 | `{ "<NAME>": <ciphertext>, ... }` — `default` namespace flat map (keys sorted on JSON write)                    |
| `namespaces/<name>.json` | 0600 | Same flat-map format under `.obscuro/namespaces/` (dir mode `0700`); created on first write to a named namespace |

All JSON files are written atomically (`writeJSON`: `0o600` temp file + `os.Rename`). Callers must not write under `.obscuro/` directly.

- `schema_version` and `password_backend` use `omitempty`: legacy pre-v2 configs omit them and unmarshal as `0` and `""` (treated as `"none"`). `SaveConfig` always sets `SchemaVersion = 2`.
- `ValidateNamespace` enforces `^[a-z0-9][a-z0-9_-]{0,62}$` and rejects Windows-reserved device names (`con`, `prn`, `aux`, `nul`, `com1`–`com9`, `lpt1`–`lpt9`) on every platform.

## RepoRoot

`RepoRoot()` shells out to `git rev-parse --show-toplevel`, caches via `sync.Once`. Failure returns the _exact_ error string `"not inside a git repository — obscuro must be run within a git repo"` — `cmd/` matches user-facing wording on this. **Tests must call `ResetRoot()` after `os.Chdir`** or they will see another test's repo.

## Conventions

- All paths resolve through `Dir()` (which calls `RepoRoot()`); never join paths against CWD.
- Use `LoadNamespaceSecrets`, `SaveNamespaceSecrets`, `DeleteNamespaceSecret`, `ListNamespaces`, and `ValidateNamespace` for namespace-aware operations (`LoadSecrets`/`SaveSecrets`/`DeleteSecret` delegate to `DefaultNamespace`).
- Reading an absent namespace returns an empty map without creating any files; `ListNamespaces()` always includes `"default"` plus sorted persisted named namespaces.
- `LoadNamespaceSecrets` returns `map[string]string` of stored ciphertexts — decryption is the caller's job.
- `Init` writes `config.json` and an empty `secrets.json` (and will overwrite if called twice); `cmd/init.go` checks `IsInitialized()` first.

## Anti-patterns

- **Do not** add breaking changes to `Config` without versioning — old binaries must still ignore unknown fields cleanly and new binaries must handle zero-value missing fields.
- **Do not** export raw paths; expose them through `Dir()`/helpers so the cache stays authoritative.
- **Do not** use `ioutil.*` (deprecated); `os` + `encoding/json` only.
- **Do not** widen `0o700` directory or `0o600` file permissions — encrypted vault files live here.
