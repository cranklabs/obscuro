# cmd/

Cobra command layer. One file per verb, plus backend/import helpers and per-command test files.

## Commands and Helpers

| File(s)                                                           | Verb / Role                | Notes                                                                                                    |
| ----------------------------------------------------------------- | -------------------------- | -------------------------------------------------------------------------------------------------------- |
| `root.go`                                                         | `obscuro`                  | Root + `authenticate()` + `getPassword()` + `exitErr` + `PersistentPreRunE` namespace check & update probe |
| `init.go`                                                         | `init`                     | Creates `.obscuro/`, writes salt + verification token, optionally offers interactive backend selector    |
| `set.go`                                                          | `set KEY`                  | Encrypt + store; supports `--value` and `--value-file -` (stdin)                                         |
| `get.go`                                                          | `get KEY`                  | Decrypt one secret to `cmd.Stdout`                                                                       |
| `list.go`                                                         | `list`                     | Names only in selected namespace, **no password required**                                               |
| `edit.go`                                                         | `edit KEY`                 | Spawns `$EDITOR` on a private `0600` tempfile (zeroed on exit), re-encrypts on change                    |
| `remove.go`                                                       | `remove KEY`               | Deletes key from the selected namespace                                                                  |
| `import.go`, `import_parse.go`, `import_tui.go`                   | `import FILE`              | Imports `.env` via `godotenv.Read`, validates `^[A-Z][A-Z0-9_]*$` & non-empty values, interactive Bubble Tea picker or `--on-conflict=fail\|skip\|overwrite` |
| `inject.go`                                                       | `inject`                   | Reads stdin, decrypts referenced keys, single-pass `__KEY__` replacement to `cmd.Stdout`; `--strict` / `OBSCURO_INJECT_STRICT=1` |
| `run.go`                                                          | `run -- COMMAND [args...]` | Loads namespace secrets into child environment; preserves stdio, signals, and exit status                |
| `namespace.go`                                                    | `namespace list`           | Lists sorted namespaces (always includes `default`), alias `namespaces`, **no password required**        |
| `migrate.go`                                                      | `migrate`                  | Upgrades legacy v1 secrets and `config.json` `verification_token` to `"v2:"` AAD (vault-wide default, `-n <ns>` scoped); `--dry-run` is **passwordless**; live mode stages all-or-nothing in memory with zero v2 churn |
| `auth.go`                                                         | `auth store/clear/status`  | Manages OS keychain & managed password-file backends (`store` cleans up prior backend; `clear` removes both and sets `password_backend: "none"`) |
| `doctor.go`                                                       | `auth doctor`              | Diagnostic-only backend availability report; works pre-`init`, prints verbose output, always exits `0`   |
| `backend_detect.go`, `backend_tui.go`, `keychain_remediation.go`, `os_detect.go` | —             | Backend probes, Bubble Tea backend selector TUI, OS/distro keychain remediation hints                    |
| `upgrade.go`                                                      | `upgrade`                  | Self-update from `cranklabs/obscuro` Releases; SHA-256 + fail-closed keyless cosign verification, atomic rename |
| `version.go`                                                      | `version`                  | Prints `internal/version.Version`                                                                        |
| `cmd_test.go`, `*_test.go`                                        | —                          | Integration and unit tests; drive `rootCmd` with captured `Stdout`/`Stderr` and test seams               |

## Adding a command

1. New file `cmd/<verb>.go`, `package cmd`.
2. Declare `var <verb>Cmd = &cobra.Command{ Use: "...", RunE: ... }`.
3. Register in that file's `init()`: `rootCmd.AddCommand(<verb>Cmd)` (NOT in `root.go`).
4. Use `RunE` (not `Run`) so errors propagate; `Execute()` exits with code `1` by default (or `exitErr.code`).
5. Payload → `Stdout` (the package var). Human/diagnostic text → `os.Stderr` or `cmd.ErrOrStderr()`.
6. To get a key, call `authenticate()` — it handles config load, password resolution, and verification token check.
7. Add tests in `cmd/<verb>_test.go` (or `cmd_test.go`) using `setup(t)` + `execCmd(t, "verb", "args"...)`.

## Conventions specific to this package

- `Stdout io.Writer = os.Stdout` (`root.go`) is the **only** sink for command payload. Tests reassign it; never write payload to `os.Stdout` directly.
- Persistent flags `--password`/`-p`, `--password-file`, and `--namespace`/`-n` live on `rootCmd`; `getPassword()` reads the password flags and `cfg.PasswordBackend`.
- Skip the update check by name in `PersistentPreRunE` if your command shouldn't trigger it (currently exempt: `upgrade`, `version`).
- Interactive prompts read from `openTTY()` (opens `/dev/tty` on Unix or `CONIN$` on Windows) so they work even when stdin is piped (`obscuro inject` case).
- Cobra does **not** reset package-level flag vars between `execCmd` invocations — reset any new package-level flag var or test seam in `setup(t)` (`cmd_test.go`) so tests don't leak state.

## Anti-patterns

- **Do not** call `os.Exit` inside a command — return an error (or `&exitErr{code, msg}`) from `RunE`.
- **Do not** print errors to `Stdout`; cobra prints `RunE` errors to stderr automatically.
- **Do not** make the update check or `fetchChangelog` blocking/fatal (`cmd/upgrade.go::fetchChangelog`).
- **Do not** add a command that decrypts without going through `authenticate()` — bypasses the verification-token gate.
- **Do not** read CWD-relative paths; everything goes through `store.Dir()`.
