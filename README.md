# Obscuro

[![CI](https://github.com/cranklabs/obscuro/actions/workflows/ci.yml/badge.svg)](https://github.com/cranklabs/obscuro/actions/workflows/ci.yml)

Encrypted secrets in your repository that AI coding agents can use without reading them. Obscuro encrypts values with a password-derived key (Argon2id + AES-256-GCM) and stores them in `.obscuro/` at the git root. Agents (and people, and CI) can list secret names, run commands with secrets in the environment, and inject them into templates, without the decrypted values passing through their context, logs, or commits.

**Docs:** <https://cranklabs.github.io/obscuro/> · **Agent guide:** <https://cranklabs.github.io/obscuro/docs/agents> ([plain Markdown](https://cranklabs.github.io/obscuro/agents.md))

## Why agents

- **Values stay out of context.** `obscuro list` and `obscuro namespace list` show names without a password. `obscuro run -- CMD` and `obscuro inject` hand secrets directly to a process or deploy tool.
- **Non-interactive.** With the master password in your OS keychain (or a managed password file), every command works in an agent shell that has no terminal.
- **Safe to diff and commit.** The vault is ciphertext, so agent commits and code review never contain plaintext.
- **Generated secrets stay hidden.** `openssl rand -base64 32 | obscuro set SESSION_SECRET --value-file -` stores a new value without displaying it.

You keep the master password and set external secrets yourself; agents work with names. Point your agent at the guide, for example from your repository's `AGENTS.md`:

```md
Secrets are encrypted with Obscuro in `.obscuro/`. Follow https://cranklabs.github.io/obscuro/agents.md.
Never run `obscuro get`/`edit`, print secret values, or commit rendered output.
```

Agent rules are a convention, not a sandbox: an agent that can run `obscuro run` could also run `obscuro get`.

## Installation

### One-liner

```bash
curl -sSL https://raw.githubusercontent.com/cranklabs/obscuro/main/install.sh | sh
```

This downloads the latest prebuilt binary for your OS/architecture from [GitHub Releases](https://github.com/cranklabs/obscuro/releases), verifies its SHA-256 checksum, installs it to `~/.local/bin`, and optionally adds it to your `PATH`. No Go toolchain required.

Supported platforms: Linux (amd64, arm64), macOS (amd64, arm64), Windows (amd64, arm64).

To install a specific version or to a custom directory:

```bash
curl -sSL https://raw.githubusercontent.com/cranklabs/obscuro/main/install.sh | \
  OBSCURO_VERSION=v1.7.11 OBSCURO_INSTALL_DIR=/usr/local/bin bash
```

> **UNSAFE opt-out:** Setting `OBSCURO_INSECURE_SKIP_CHECKSUM=1` causes the installer to skip SHA-256 verification of the downloaded binary. This defeats the integrity check that protects you from tampered downloads or a compromised mirror. Don't use it unless you have a specific reason (for example, debugging the installer itself), and never use it in CI or production setups.

### Manual download

Grab the appropriate archive from [Releases](https://github.com/cranklabs/obscuro/releases/latest), verify it against `checksums.txt`, then move it onto your `PATH`:

```bash
mv obscuro-v1.7.11-linux-amd64 ~/.local/bin/obscuro
chmod +x ~/.local/bin/obscuro
```

### From source

Requires [Go 1.21+](https://go.dev/dl).

```bash
git clone https://github.com/cranklabs/obscuro.git
cd obscuro
go build -ldflags "-X github.com/janklabs/obscuro/internal/version.Version=$(git describe --tags --always)" -o obscuro .
mv obscuro ~/.local/bin/  # or anywhere on your PATH
```

## Quick start

```bash
# Initialize with a master password
obscuro init

# Store secrets
obscuro set API_KEY
obscuro set DB_PASS

# List all secret names (no password needed)
obscuro list

# Run a command with secrets in its environment
obscuro run -- docker compose up -d

# Retrieve a secret (prints the value; not for agents)
obscuro get API_KEY
```

## Usage

### Namespaces

Group secrets by environment or application with `--namespace` / `-n`. All
namespaces share the repository's master password and password-storage backend.
Without the flag, commands use `default`, which contains your existing secrets.
No migration or re-initialization is needed.

```bash
obscuro set API_KEY --namespace production
obscuro set API_KEY -n staging
obscuro get API_KEY -n production
obscuro list -n production
obscuro import secrets.env -n production --on-conflict=skip
obscuro namespace list
```

`set`, `get`, `edit`, `remove` (and `rm`), `list`, `import`, `inject`, and `run` operate
only on the selected namespace. The same key can have different values in each
namespace. Named namespaces are created on the first successful `set` or `import`;
reading an absent namespace treats it as empty and does not create files.
`obscuro namespace list` lists persisted namespaces plus `default`, sorted,
without requiring a password. Empty namespaces remain listed after their last
secret is removed.

`inject` never falls back to `default` or another namespace. Use `--strict` to
fail if a placeholder is missing from the selected namespace:

```bash
obscuro inject -n production --strict < manifest.yaml
helm install myrelease ./chart --post-renderer obscuro \
  --post-renderer-args inject \
  --post-renderer-args=--namespace=production \
  --post-renderer-args=--strict
```

Names must be 1–63 lowercase letters, digits, hyphens, or underscores, starting
with a letter or digit. Windows-reserved filenames (such as `con`, `nul`, `com1`,
or `lpt1`) are rejected on all platforms for portability. Selection is per
invocation; there is no saved active namespace. `init` and `auth` remain vault-wide.

> **Security note:** Namespaces are organizational groups, not access-control
> boundaries. Anyone with the master password can decrypt every namespace.
> Namespace names, like secret names, are public repository metadata.

### `obscuro init`

Creates the `.obscuro/` directory and sets up encryption. Prompts for a master password (with confirmation).

### `obscuro set KEY`

Encrypts and stores a secret. Prompts for the value interactively.

```bash
obscuro set API_KEY
# or non-interactively (from files)
obscuro set API_KEY --password-file ./pw.txt --value-file ./secret.txt
```

### `obscuro get KEY`

Decrypts and prints a secret value to stdout.

```bash
obscuro get API_KEY --password mypass
```

### `obscuro edit KEY`

Opens an existing secret in your default editor (`$EDITOR`, falling back to `vi`). The decrypted value is written to a temporary file with `0600` permissions, the editor is launched against that file, and the result is re-encrypted on save. If the value is unchanged the vault is not rewritten.

```bash
obscuro edit API_KEY
```

> **Security note:** The decrypted value is written to a temporary file while the editor is open. Editor swap, undo, or backup files (`.swp`, `~`, etc.) may create additional copies on disk. The temp file is deleted when the command exits and is created with restrictive permissions, but this is a defense-in-depth measure, not a forensic guarantee. Avoid editing secrets on shared or untrusted hosts.

### `obscuro remove KEY`

Removes a secret from the vault. Aliased as `obscuro rm`. Requires authentication so a casual reader cannot delete entries.

```bash
obscuro remove API_KEY
obscuro rm DB_PASS
```

### `obscuro list`

Lists stored secret names in the selected namespace. **No password is required**, by design. `list` is meant for use in scripts, CI, and shell completion.

> **Metadata leakage:** Secret *names* are stored as plaintext keys in `.obscuro/secrets.json` and are visible to anyone with read access to the repository, with no password needed. Only the *values* are encrypted. Don't put sensitive information (customer names, internal hostnames, ticket numbers) in secret names. Treat them as public.

### `obscuro inject`

Reads stdin, replaces all `__KEY__` placeholders with decrypted values, writes to stdout.

```bash
echo "token: __API_KEY__" | obscuro inject --password mypass
# Output: token: my-secret
```

By default, placeholders that don't match a stored secret are left in place and a warning is printed to stderr. Pass `--strict` (or set `OBSCURO_INJECT_STRICT=1`) to make `inject` fail with a non-zero exit code if any `__KEY__` placeholder in the input has no matching secret. Useful in CI to catch typos before they reach a cluster.

```bash
obscuro inject --strict < manifest.yaml > rendered.yaml
OBSCURO_INJECT_STRICT=1 helm install myrelease ./chart --post-renderer obscuro --post-renderer-args inject
```

### `obscuro run [flags] -- COMMAND [args...]`

Runs a command with secrets from the selected namespace loaded as environment
variables. For example, let Docker Compose read secrets without generating a
plaintext `.env` file:

```bash
obscuro set DB_PASSWORD -n my-app
obscuro run -n my-app -- docker compose up -d
```

Reference the variable in your Compose file with `${DB_PASSWORD}` or
`${DB_PASSWORD:?DB_PASSWORD is required}`. Unlike `inject`, `run` does not replace
`__KEY__` placeholders.

- Secrets override matching variables in the inherited environment, only for the
  child command and its descendants. Your shell's environment is unchanged.
- Without `-n`, only `default` is loaded; namespaces never inherit other secrets.
- The command runs in the current directory with stdin, stdout, stderr, and its
  exit code passed through. Put Obscuro flags before `--` and child flags after it.
- No shell is started implicitly. Use `sh -c '...'` explicitly for shell syntax.

Run only trusted commands: they can read, log, or persist their environment.
Obscuro itself does not write decrypted values to disk.

### obscuro import

Bulk-imports secrets from a `.env` file into the vault.

```
obscuro import FILE
```

Parses `FILE`, counts how many keys are new versus already present in the vault, and prints:

```
Found N new secrets and M pre-existing secrets in FILE.
```

When at least one key already exists, an interactive picker offers three options:

- **Import new secrets only** (leaves pre-existing values untouched)
- **Import new and overwrite existing**
- **Cancel**

When no pre-existing keys are found, the picker collapses to two options:

- **Import N new secret(s)**
- **Cancel**

After the selection runs, it prints:

```
Import complete: X added, Y overwritten, Z skipped.
```

For non-interactive/CI use, pass `--on-conflict` to skip the picker:

| Value | Behavior |
|-------|----------|
| `fail` (default) | Error out if any pre-existing key would be overwritten |
| `skip` | Import only new keys, silently skip pre-existing |
| `overwrite` | Import all keys, overwriting pre-existing values |

Keys must match `[A-Z][A-Z0-9_]*` (the same rule as `inject` placeholders). Empty values are rejected.

```bash
cat secrets.env
# API_KEY=my-api-key
# DB_PASS=supersecret

obscuro import secrets.env
# Found 2 new secrets and 0 pre-existing secrets in secrets.env.
# Import 2 new secret(s)
# Cancel
# ↑/↓ or k/j: navigate • enter: select • q/esc: cancel
```

In CI, resolve the password via `OBSCURO_PASSWORD` and pick a conflict strategy up front:

```bash
OBSCURO_PASSWORD=mypassword obscuro import secrets.env --on-conflict=skip
# Found 2 new secrets and 0 pre-existing secrets in secrets.env.
# Import complete: 2 added, 0 overwritten, 0 skipped.
```

### `obscuro migrate`

Upgrades legacy v1 ciphertexts to the v2 AAD format, binding each secret to its namespace and key name and upgrading `config.json`'s verification token.

```bash
# Audit vault format without a password or writing files
obscuro migrate --dry-run

# Migrate the entire vault (config.json, default, and all named namespaces)
obscuro migrate

# Migrate a single namespace only (leaves config.json and other namespaces untouched)
obscuro migrate -n production
```

Live migration validates and re-encrypts all legacy entries in memory before writing any file. Already-v2 entries are preserved untouched (zero nonce churn), and re-running `obscuro migrate` on an up-to-date vault modifies no files.

### `obscuro version`

Prints the current version.

```bash
obscuro version
# Output: obscuro v1.2.0
```

### `obscuro upgrade`

Upgrades to the latest release. Downloads the matching prebuilt binary from GitHub, verifies its SHA-256 checksum, and atomically replaces the current binary. No Go toolchain required.

```bash
obscuro upgrade
```

### `obscuro auth`

Manage OS keychain password storage.

```bash
obscuro auth store    # Verify and store password in OS keychain
obscuro auth clear    # Remove password from keychain
obscuro auth status   # Check if keychain has a stored password
```

### Flags

| Flag | Short | Scope | Description |
|------|-------|-------|-------------|
| `--password` | `-p` | All commands | Master password (skips interactive prompt) |
| `--password-file` | | All commands | Read master password from file (use `-` for stdin) |
| `--namespace` | `-n` | Secret commands | Select a secret namespace (default: `default`) |
| `--value` | | `set` only | Secret value (skips interactive prompt) |
| `--value-file` | | `set` only | Read secret value from file (use `-` for stdin) |
| `--dry-run` | | `migrate` only | Inspect vault format without decrypting, prompting, or writing files |

> **Security note:** `--password` and `--value` pass secrets as command-line arguments, which are visible to other users on the system via `ps` or `/proc`. Prefer `--password-file`, `--value-file`, the OS keychain, or the `OBSCURO_PASSWORD` environment variable on shared systems.

## Password resolution

The master password is resolved in this order:

1. `--password` / `-p` flag
2. `--password-file` flag (reads from file, or stdin with `-`)
3. OS keychain (macOS Keychain, Linux Secret Service)
4. `OBSCURO_PASSWORD` environment variable
5. Interactive terminal prompt

During `obscuro init`, you'll be asked to store the password in the OS keychain. Once stored, all subsequent commands (including `inject` as a Helm post-renderer) authenticate automatically with no flags, env vars, or prompts needed.

For CI/headless environments where no keychain is available, use the environment variable:

```bash
export OBSCURO_PASSWORD=mypassword
helm install myrelease ./chart --post-renderer obscuro --post-renderer-args inject
```

## Helm post-renderer

Use `obscuro inject` as a Helm post-renderer to replace placeholders in rendered manifests with decrypted secrets.

In your templates, use placeholders:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: app-secrets
stringData:
  api-key: __API_KEY__
  db-password: __DB_PASS__
```

Then deploy with:

```bash
helm install myrelease ./chart --post-renderer obscuro --post-renderer-args inject
```

## What gets committed

The vault files in `.obscuro/` are safe to commit:

- **`config.json`** — Argon2id salt and a verification token. The salt is not secret.
- **`secrets.json`** — The default namespace; all values are AES-256-GCM encrypted with random nonces.
- **`namespaces/<name>.json`** — Named namespaces, using the same encrypted flat-map format and master password.

## How it works

1. **`init`** generates a random salt and derives a 256-bit key from your password using Argon2id. A verification token (encrypted known string) is stored so future commands can check if the password is correct.
2. **`set`** derives the key, verifies it, then encrypts the value with AES-256-GCM using a random nonce. The nonce is prepended to the ciphertext and stored as base64.
3. **`get`** / **`inject`** derive the key, verify it, then decrypt.

Identical values produce different ciphertexts each time due to random nonces.

## Releases

Releases are automated with [release-please](https://github.com/googleapis/release-please) in [`.github/workflows/release.yml`](.github/workflows/release.yml). Commits on `main` follow [Conventional Commits](https://www.conventionalcommits.org/): `feat:` releases a minor version, `fix:` and `perf:` a patch, and `feat!:` or a `BREAKING CHANGE:` footer a major version. `docs:`, `ci:`, `chore:`, `test:` and `refactor:` commits don't release, and neither do commits that only change `website/` or `.github/workflows/` (release-please can only exclude whole directories, so all workflows are excluded along with the docs site's).

1. On every push to `main`, release-please opens or updates one release PR (`chore(main): release X.Y.Z`) with the next version in `.release-please-manifest.json` and the generated `CHANGELOG.md`. Because that PR is created by `GITHUB_TOKEN`, the workflow dispatches CI on its branch.
2. Merging the release PR is the approval to release. release-please creates the `vX.Y.Z` tag and a **draft** GitHub Release.
3. The full CI suite runs on that exact commit. Only if it passes are the binaries built from the same commit: `obscuro-vX.Y.Z-<os>-<arch>[.exe]` for Linux, macOS and Windows on amd64 and arm64 (`CGO_ENABLED=0`, `-trimpath`, version injected from the tag).
4. `checksums.txt` (SHA-256) is generated, every file is signed with [cosign](https://github.com/sigstore/cosign) keyless signing (`.sig` and `.pem` next to each file), and everything is uploaded to the draft.
5. Only then is the release published and marked latest, so `install.sh` and `obscuro upgrade` never see a release without its files.

Don't edit `CHANGELOG.md` or `.release-please-manifest.json` by hand, and don't push tags or create releases manually. If a release run fails, use "Re-run failed jobs" on it; the draft stays hidden until the run succeeds. If a workflow-only change (for example to the build flags in `release.yml`) needs its own release, set `"release-as": "X.Y.Z"` for `.` in `release-please-config.json` in a PR and remove it again after the release.

To verify a downloaded file:

```bash
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/cranklabs/obscuro/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature obscuro-vX.Y.Z-linux-amd64.sig \
  --certificate obscuro-vX.Y.Z-linux-amd64.pem \
  obscuro-vX.Y.Z-linux-amd64
```
