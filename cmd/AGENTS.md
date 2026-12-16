# cmd/

Cobra command layer. One file per verb, plus completion/backend/import helpers and per-command test files.

## Commands and Helpers

| File(s)                                                                         | Verb / Role                | Notes                                                                                                                                                                          |
| ------------------------------------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `root.go`                                                                       | `obscuro`                  | Root + `authenticate*()` + `getPassword()` + `effectiveMinCiphertextVersion()` + `shouldCheckForUpdate()` + `exitErr` + `PersistentPreRunE` namespace validation & update probe |
| `completion.go`                                                                 | —                          | Passwordless dynamic Cobra completions (`-n`, `--to-namespace`, secret `KEY`, `namespace delete`, enum flags `--backend`, `--on-conflict`, `--format`)                         |
| `init.go`                                                                       | `init`                     | Creates `.obscuro/`, honors `--password` → `--password-file` → `OBSCURO_PASSWORD` → TTY; headless runs skip the interactive backend selector                                   |
| `set.go`                                                                        | `set KEY`                  | Encrypt + store; supports `--value`, `--value-file -`, and in-process `--generate` (`--bytes 1..4096`, `--format base64url\|base64\|hex\|alphanumeric`, zero plaintext output) |
| `get.go`                                                                        | `get KEY`                  | Decrypt one secret to `cmd.Stdout` (enforces strict v2 policy)                                                                                                                 |
| `list.go`                                                                       | `list`                     | Names only in selected namespace, **no password required**; `--json` outputs `[]`; empty plain-text stdout is empty (`No secrets stored.` on stderr)                           |
| `mv.go`                                                                         | `mv SRC DST` (`rename`)    | AAD-safe in-memory re-encryption for same-namespace rename or `--to-namespace` move (`--force`/`-f`); upgrades legacy v1 sources to `"v2:"`                                   |
| `edit.go`                                                                       | `edit KEY`                 | Spawns `$EDITOR` on a private `0600` tempfile (zeroed on exit), re-encrypts on change                                                                                          |
| `remove.go`                                                                     | `remove KEY` (`rm`)        | Deletes key from the selected namespace                                                                                                                                        |
| `import.go`, `import_parse.go`, `import_tui.go`                                 | `import FILE`              | Imports `.env` via `godotenv.Read`, validates `^[A-Z][A-Z0-9_]*$` & non-empty values, interactive Bubble Tea picker or `--on-conflict=fail\|skip\|overwrite`                   |
| `inject.go`                                                                     | `inject`                   | Reads stdin, single-pass `__KEY__` replacement to `cmd.Stdout`; passwordless `--check`, zero-placeholder auth skip, `--strict` / `OBSCURO_INJECT_STRICT=1`                     |
| `run.go`                                                                        | `run -- COMMAND [args...]` | Loads namespace secrets into child env, strips `OBSCURO_PASSWORD` by default, supports `--no-override`, preserves stdio/signals/exit code without duplicate Cobra error line   |
| `namespace.go`                                                                  | `namespace list\|delete`   | Alias `namespaces`; passwordless `list [--json]`, authenticated `delete` (`rm`/`remove`, `--force`/`-f`, refuses `default` and non-empty without `--force`)                   |
| `migrate.go`                                                                    | `migrate`                  | Upgrades legacy v1 secrets + `verification_token` to `"v2:"` AAD; `--dry-run` (passwordless), `--json`, `--exit-code` (exit `2`), `--enforce-v2` (vault-wide live), exempt from `OBSCURO_STRICT_V2=1` |
| `rekey.go`                                                                      | `rekey`                    | Vault-wide only (rejects `-n`); rotates master password + 16-byte Argon2id salt (`--new-password`, `--new-password-file`, `OBSCURO_NEW_PASSWORD`, TTY confirm), stages all-or-nothing in memory, syncs `file`/`keychain` backends |
| `auth.go`                                                                       | `auth store/clear/status`  | Manages OS keychain & managed password-file backends; passwordless `status [--json] [--verbose]`; `store` cleans up prior backend; `clear` removes both                        |
| `doctor.go`                                                                     | `auth doctor`              | Diagnostic-only backend availability report; works pre-`init`, prints verbose output, always exits `0`                                                                         |
| `backend_detect.go`, `backend_tui.go`, `keychain_remediation.go`, `os_detect.go` | —                         | Backend probes, Bubble Tea backend selector TUI, OS/distro keychain remediation hints                                                                                          |
| `upgrade.go`                                                                    | `upgrade`                  | Self-update from `guneet-xyz/obscuro` Releases; SHA-256 + fail-closed keyless cosign verification, atomic rename                                                                |
| `version.go`                                                                    | `version`                  | Prints `internal/version.Version`                                                                                                                                              |
| `cmd_test.go`, `*_test.go`                                                      | —                          | Integration and unit tests; drive `rootCmd` with captured `Stdout`/`Stderr` and test seams                                                                                     |

## Adding a command

1. New file `cmd/<verb>.go`, `package cmd`.
2. Declare `var <verb>Cmd = &cobra.Command{ Use: "...", RunE: ... }`.
3. Register in that file's `init()`: `rootCmd.AddCommand(<verb>Cmd)` (NOT in `root.go`).
4. Use `RunE` (not `Run`) so errors propagate; `Execute()` exits with code `1` by default (or `exitErr.code`).
5. Payload → `Stdout` (the package var). Human/diagnostic text → `os.Stderr` or `cmd.ErrOrStderr()`.
6. To get a key, call `authenticate()` or `authenticateWithConfig()` — handles config load, password resolution, and policy-enforced verification token check.
7. Wire any dynamic passwordless flag/arg completions in `cmd/completion.go` (`registerCompletions`).
8. Add tests in `cmd/<verb>_test.go` (or `cmd_test.go`) using `setup(t)` + `execCmd(t, "verb", "args"...)`.

## Conventions specific to this package

- `Stdout io.Writer = os.Stdout` (`root.go`) is the **only** sink for command payload. Tests reassign it; never write payload to `os.Stdout` directly.
- Persistent flags `--password`/`-p`, `--password-file`, and `--namespace`/`-n` live on `rootCmd`; `getPassword()` reads the password flags and `cfg.PasswordBackend`.
- Update-check gating lives in `shouldCheckForUpdate(cmd)` (`cmd/root.go`): automatically skipped on `OBSCURO_NO_UPDATE_CHECK=1`, truthy `CI`, non-TTY stderr, `dev` version, completion commands, and `upgrade`/`version`/`help`/`run`/`inject`/`get`/`list`. Add new piped/scripted commands there if they should never emit update notices.
- Interactive prompts read from `openTTY()` (opens `/dev/tty` on Unix or `CONIN$` on Windows) so they work even when stdin is piped (`obscuro inject` case).
- Cobra does **not** reset package-level flag vars between `execCmd` invocations — reset any new package-level flag var or test seam in `setup(t)` (`cmd_test.go`) so tests don't leak state.

## Anti-patterns

- **Do not** call `os.Exit` inside a command — return an error (or `&exitErr{code, msg}`) from `RunE`.
- **Do not** print errors to `Stdout`; cobra prints `RunE` errors to stderr automatically.
- **Do not** make the update check or `fetchChangelog` blocking/fatal (`cmd/upgrade.go::fetchChangelog`).
- **Do not** add a command that decrypts without going through `authenticate()` / `authenticateWithConfig()` — bypasses the verification-token gate and strict v2 policy.
- **Do not** read CWD-relative paths; everything goes through `store.Dir()`.
