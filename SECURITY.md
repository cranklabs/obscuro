# Security Policy

## Supported Versions

Only the latest minor release line receives security updates and fixes:

| Version | Supported |
| ------- | --------- |
| `v1.16.x` (latest release) | :white_check_mark: |
| `< v1.16.0` | :x: |

We recommend keeping Obscuro up to date via `obscuro upgrade` (or `obscuro upgrade --require-signature` to require Sigstore Cosign verification).

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately using GitHub Private Vulnerability Reporting:

- **Preferred channel:** <https://github.com/guneet-xyz/obscuro/security/advisories/new>

When submitting a report, please include as much of the following as you can safely share:

- Affected Obscuro version (`obscuro version`) and OS/architecture
- Component or command involved (for example, `internal/crypto`, `obscuro inject`, `obscuro auth`, `install.sh`)
- Clear reproduction steps or a minimal proof of concept
- Assessment of potential impact and any suggested remediation

**Never include real production secrets, vault master passwords, or sensitive customer data in a vulnerability report.**

### Response & Disclosure Expectations

- **Acknowledgment:** We aim to acknowledge receipt of private reports within **48 hours** (2 business days).
- **Triage & updates:** We will work with you to reproduce the issue, assess severity, and share status updates as a fix is prepared.
- **Coordinated disclosure:** Please allow us reasonable time to develop, test, and publish a patched release before disclosing vulnerability details publicly. Once a fix is released, we will publish a GitHub Security Advisory crediting the reporter (unless you prefer to remain anonymous).

## Cryptographic Design & Release Verification

- **Key derivation:** Argon2id (`t=3`, `64 MiB` memory, `4` lanes) with a random 16-byte per-vault salt.
- **Authenticated encryption:** AES-256-GCM with fresh 12-byte random nonces and `"v2:"` canonical length-prefixed AAD binding each secret to its `(namespace, key)` pair (and a disjoint domain AAD for `config.json`'s verification token). Vaults can permanently enforce strict v2-only reads via `obscuro migrate --enforce-v2` or `OBSCURO_STRICT_V2=1`.
- **Release provenance:** Every official release publishes SHA-256 `checksums.txt` and keyless [Sigstore Cosign](https://github.com/sigstore/cosign) signatures bound to `.github/workflows/release.yml@refs/heads/main`. `obscuro upgrade` verifies checksums and automatically verifies Cosign signatures when `cosign` is on `PATH` (use `--require-signature` or `OBSCURO_REQUIRE_COSIGN=1` to fail closed when `cosign` is unavailable).

## Security Boundaries & Threat Model

Obscuro is designed to keep secret values encrypted at rest in Git repositories and out of accidental logs, commits, and AI coding-agent context windows. Please keep its explicit boundaries in mind:

- **Agent separation is a convention, not a hostile-agent sandbox.** If an AI coding agent has shell access to run `obscuro run` or `obscuro inject` with an unlocked password backend, it has the same OS privileges to invoke `obscuro get` or print child-process environments. Use Obscuro to prevent *accidental* secret exposure in context, diffs, and logs—not to confine an untrusted or adversarial agent.
- **Secret names and namespace names are plaintext metadata.** Keys in `.obscuro/secrets.json` and `.obscuro/namespaces/<name>.json` are readable without a password by design so agents, scripts, and CI can inspect metadata (`obscuro list`, `obscuro inject --check`). Do not embed sensitive data in secret or namespace names.
- **Namespaces are not access-control boundaries.** All namespaces in a repository share the same master password; anyone who can unlock the vault can decrypt every namespace.
- **Host-side exposure applies during active use.** Passing secrets via `--password`, `--new-password`, or `--value` exposes arguments in process listings (`ps` / `/proc`); prefer `--password-file`, `--value-file`, `--generate`, environment variables, or a stored backend (`keychain` / mode-`0600` managed `file`). `obscuro edit` writes a temporary `0600` file while your editor is open, and `obscuro run` hands decrypted values to the child process you invoke—only run trusted commands.
