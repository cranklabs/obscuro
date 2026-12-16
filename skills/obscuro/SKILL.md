---
name: obscuro
description: Work safely with Obscuro encrypted repository secrets (.obscuro/) without exposing plaintext values — discover secret and namespace names, validate templates, run commands, inject manifests, generate/move secrets, and manage vault lifecycle.
---

# Obscuro Secret Management

Use this skill in any Git repository that stores encrypted secrets in `.obscuro/` using the `obscuro` CLI (`v1.16.0+`).

Authoritative guide: <https://guneet-xyz.github.io/obscuro/agents.md>

## Core Safety Rules

1. **NEVER read or print plaintext secrets.** Do not run `obscuro get`, `obscuro edit`, `obscuro run -- env`, `printenv`, or `echo $SECRET`, and do not print resolved `obscuro inject` output unless the user explicitly asks for that specific value.
2. **NEVER pass real secrets via CLI flags.** Never pass `--value`, `--password`, or `--new-password` on the command line (visible in `ps`, `/proc`, shell history, and transcripts). Use `--generate`, `--value-file -`, `--password-file`, or a stored backend (`keychain` / `file`).
3. **NEVER write or commit decrypted output.** Pipe `obscuro inject` output directly into the consuming tool (`kubectl`, `helm`, etc.) or an explicitly approved gitignored path.
4. **NEVER ask the user to paste secrets in chat.** Ask them to run `obscuro set KEY -n <ns>` in their own terminal instead.
5. **Do not perform destructive or vault-wide mutations without approval.** Do not run `obscuro init` in a repo that already has `.obscuro/`, and ask before running `remove`, `namespace delete`, live `migrate`, or `rekey`.
6. **Commit `.obscuro/` ciphertext changes** alongside config referencing them. Secret names and namespace names are plaintext metadata — keep them non-sensitive.

> **Convention, not a sandbox:** These rules are an agent convention, not an enforcement boundary. An agent with shell access that can run `obscuro run` could also run `obscuro get`; Obscuro makes the safe path easy rather than sandboxing the shell.

## Passwordless Discovery & Audit

All of these commands require **no password** and perform **no decryption**. Run them freely to inspect vault state:

```sh
obscuro version                         # verify CLI version
obscuro namespace list --json           # list namespaces (always includes "default")
obscuro list --json                     # list secret names in "default"
obscuro list -n <ns> --json             # list secret names in <ns> ([] when empty)
obscuro auth status --json              # check configured password backend (add --verbose for diagnostics)
obscuro auth doctor                     # detailed backend probe (works pre-init, always exits 0)
obscuro migrate --dry-run --json        # check for legacy v1 entries awaiting v2 AAD upgrade
obscuro migrate --dry-run --json --exit-code  # exits 2 if legacy v1 entries remain
obscuro inject -n <ns> --check < template.yaml # verify every __KEY__ placeholder exists (no decryption)
```

Notes:
- Namespaces never fall back to `default` or to each other.
- In plain-text mode, `obscuro list` writes empty stdout for an empty/absent namespace and `No secrets stored.` to stderr.

## Running Commands With Secrets (`obscuro run`)

Use `obscuro run` when a tool consumes secrets from environment variables:

```sh
obscuro run -n <ns> -- docker compose up -d
obscuro run -n <ns> -- npm run migrate
obscuro run --no-override -n <ns> -- npm start
obscuro run -n <ns> -- sh -c './build.sh && ./deploy.sh'
```

- Secrets from `<ns>` are injected only into the child process environment; the parent shell is untouched.
- `OBSCURO_PASSWORD` is automatically stripped from the child environment.
- Pass `--no-override` to preserve existing inherited environment variables over matching vault secrets.
- Put Obscuro flags before `--` and child command flags after `--`. No shell is started implicitly; wrap pipelines or `&&` in `sh -c '...'`.
- The child's exit status passes through cleanly without a duplicate Obscuro error line. Treat child stdout/stderr as untrusted for secret leakage.

## Template Injection & Helm Post-Renderer (`obscuro inject`)

Templates use `__KEY__` placeholders (`[A-Z][A-Z0-9_]*`), replaced in a single pass. If stdin contains zero placeholders, `inject` skips authentication and passes stdin through unchanged.

Always validate passwordlessly first, then render with `--strict` (or `OBSCURO_INJECT_STRICT=1`) piped straight to the consumer:

```sh
# 1. Validate placeholders without decrypting
obscuro inject -n <ns> --check < deploy/app.template.yaml

# 2. Render strictly and pipe straight to kubectl (empty stdout on failure)
obscuro inject -n <ns> --strict < deploy/app.template.yaml | kubectl apply -f -

# Helm post-renderer
helm upgrade --install myapp ./chart --post-renderer obscuro \
  --post-renderer-args inject \
  --post-renderer-args=--namespace=<ns> \
  --post-renderer-args=--strict
```

## Secret Provisioning & Lifecycle (Zero Plaintext Exposure)

- **Generate random secrets in-process** (preferred over external generators; prints zero plaintext):
  ```sh
  obscuro set SESSION_SECRET -n <ns> --generate --format base64url
  obscuro set SIGNING_KEY -n <ns> --generate --bytes 64 --format hex
  obscuro set DB_PASSWORD -n <ns> --generate --bytes 32 --format alphanumeric
  ```
  Formats: `base64url` (default), `base64`, `hex`, `alphanumeric`. Entropy: `--bytes 1..4096` (default `32`).

- **Pipe a specialized external generator** without displaying output:
  ```sh
  <custom-generator> | obscuro set KEY -n <ns> --value-file -
  ```

- **Rename or move secrets across namespaces** (never edit `.obscuro/*.json` manually — `"v2:"` GCM AAD binds `(namespace, key)`):
  ```sh
  obscuro mv OLD_KEY NEW_KEY -n <ns>
  obscuro mv SRC_KEY DST_KEY -n <src-ns> --to-namespace <dst-ns>
  # Add --force / -f only when intentionally overwriting an existing destination key
  ```

- **Bulk-import a `.env` file** without reading it:
  ```sh
  obscuro import .env -n <ns> --on-conflict=fail       # default non-interactive; refuses overwrites
  obscuro import .env -n <ns> --on-conflict=skip       # add new keys only
  obscuro import .env -n <ns> --on-conflict=overwrite  # replace existing keys
  ```
  Ask the user before deleting the plaintext `.env` file.

- **Delete a named namespace** (requires explicit approval + authentication; `default` cannot be deleted):
  ```sh
  obscuro namespace delete <ns>          # empty namespace only
  obscuro namespace delete <ns> --force  # non-empty namespace
  ```

- **Upgrade legacy `v1` vaults and enforce strict v2** (requires approval; confirm all clients run `v1.14.0+` first):
  ```sh
  obscuro migrate --dry-run --json       # passwordless audit first
  obscuro migrate --enforce-v2           # upgrades vault-wide to v2 AAD and sets min_ciphertext_version: 2
  ```

- **Rotate master password & Argon2id salt vault-wide** (requires approval; rejects `-n`; syncs stored `keychain`/`file` backend):
  ```sh
  obscuro rekey --password-file /path/to/old.pw --new-password-file /path/to/new.pw
  ```

## Headless & CI Setup

- **Headless initialization** (skips interactive backend picker):
  ```sh
  obscuro init --password-file /run/secrets/vault-pw
  # or via OBSCURO_PASSWORD from CI secret store
  ```
- **Non-interactive host password storage** (human runs once per machine):
  ```sh
  obscuro auth store --backend file       # headless hosts (mode 0600 XDG/AppData managed file)
  obscuro auth store --backend keychain   # desktop hosts with OS keychain
  ```
- **Strict v2 environment enforcement:** set `OBSCURO_STRICT_V2=1` to reject legacy `v1` ciphertexts (`obscuro migrate` remains exempt so legacy vaults can still be upgraded).
- **Update checks:** automatically skipped under `CI=true` and non-TTY stderr; set `OBSCURO_NO_UPDATE_CHECK=1` to silence explicitly.

## Quick Troubleshooting

| Error | Action |
| --- | --- |
| `cannot open terminal for password prompt` | No backend configured; ask user to run `obscuro auth store` (or use `--password-file` / `OBSCURO_PASSWORD` in CI). |
| `unresolved placeholders: KEY` | Check `obscuro list -n <ns> --json` and placeholder spelling; ask user to add external secrets. |
| `legacy v1 ciphertext rejected by strict v2 policy` | Audit with `obscuro migrate --dry-run --json` and ask user to run `obscuro migrate`. |
| `existing keys would be overwritten` | Re-run `obscuro import` with deliberate `--on-conflict=skip` or `--on-conflict=overwrite`. |
| `not initialized — run 'obscuro init' first` | No `.obscuro/` vault in this repo; ask user before initializing. |
