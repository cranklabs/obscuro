# internal/crypto/

Argon2id KDF + AES-256-GCM with canonical AAD binding. Security-critical — change with care.

## Constants (do not alter without migration)

| Const        | Value  | Why                                       |
| ------------ | ------ | ----------------------------------------- |
| `SaltSize`   | 16 B   | Per-vault, stored b64 in `config.json`    |
| `KeySize`    | 32 B   | AES-256                                   |
| `NonceSize`  | 12 B   | GCM standard; **prepended to ciphertext** |
| `ArgonTime`  | 3      | Argon2id iterations                       |
| `ArgonMem`   | 64 MiB | Argon2id memory cost                      |
| `ArgonLanes` | 4      | Argon2id parallelism                      |

Changing any of these breaks decryption of existing vaults. Add a versioned config field first.

## Wire format & AAD binding

- **v2 (current write format):** `CiphertextVersionPrefix` (`"v2:"`) + `base64.StdEncoding(nonce ‖ ciphertext ‖ tag)`, sealed with non-nil canonical AAD.
- **Legacy v1 (read-only backward compatibility):** unprefixed `base64.StdEncoding(nonce ‖ ciphertext ‖ tag)` (no `:`, since `:` is outside the standard base64 alphabet), sealed with `nil` AAD. Existing vaults decrypt transparently unless strict v2 policy is active, and upgrade to `"v2:"` lazily as keys are rewritten/moved or in bulk via `obscuro migrate` / `obscuro rekey`.
- **Strict v2 policy (`DecryptSecretWithPolicy`, `VerifyKeyWithPolicy`, `ErrLegacyCiphertextRejected`):** when `minVersion >= 2` (set by `config.json` `min_ciphertext_version: 2` or `OBSCURO_STRICT_V2=1`), unprefixed legacy v1 ciphertexts and verification tokens are rejected immediately with `ErrLegacyCiphertextRejected` (allowing callers to distinguish policy rejection from wrong passwords).
- **Format classification (`ClassifyCiphertext`):** returns `CiphertextFormat` (`FormatLegacyV1` or `FormatV2`) using the same internal `parseCiphertext` helper as `decryptWithAADPolicy` so version-prefix validation cannot drift between `obscuro migrate` and decryption.
- **Strict no-fallback rule:** any ciphertext containing `:` is treated as versioned. Unknown version prefixes fail immediately (`unsupported ciphertext format version ... — upgrade obscuro`), and `"v2:"` ciphertexts **never** fall back to `nil` AAD on authentication failure. Stripping `"v2:"` from a v2 ciphertext fails GCM authentication because the tag covers the non-nil AAD.
- The nonce is generated fresh per call from `crypto/rand`; **never reuse a nonce with the same key**.

### Domain separation

- **Secrets (`EncryptSecret` / `DecryptSecret` / `DecryptSecretWithPolicy`):** `SecretAAD(namespace, name)` encodes `"obscuro:v2:secret:" ‖ uint64_be(len(namespace)) ‖ namespace ‖ uint64_be(len(name)) ‖ name`. Length-prefixing guarantees injectivity across arbitrary namespace/name strings (including `:`, NUL, and UTF-8). Empty `namespace` is rejected; empty `name` is permitted so downstream env-name guards can still run.
- **Verification token (`CreateVerificationToken` / `VerifyKey` / `VerifyKeyWithPolicy`):** sealed with `aadVerifyToken` (`"obscuro:v2:verify"`), strictly disjoint from all `SecretAAD` values so verification tokens and secrets cannot be transplanted across domains.
- AAD-less `Encrypt`/`Decrypt` are intentionally not exported; internal `encryptWithAAD`/`decryptWithAADPolicy` keep all callers bound to explicit domain AAD.

## Verification token

`CreateVerificationToken(key)` encrypts the constant `"obscuro-verify"` with `aadVerifyToken` and emits `"v2:..."`. Stored in `config.json` and checked by `VerifyKey` / `VerifyKeyWithPolicy` (constant-time `gcm.Open` plus `subtle.ConstantTimeCompare`). Legacy unprefixed v1 verification tokens remain accepted on read when `minVersion < 2`, and return `(false, ErrLegacyCiphertextRejected)` when `minVersion >= 2`.

## Anti-patterns

- **Do not** export AAD-less `Encrypt`/`Decrypt` helpers or fall back from `"v2:"` to `nil` AAD on auth failure.
- **Do not** supply a custom nonce — it's generated internally from `crypto/rand` for a reason.
- **Do not** swap to `crypto/sha256`-based KDFs; password-derived keys must be Argon2id.
- **Do not** log or return the derived key; pass `[]byte` and let it go out of scope.
- **Do not** use `bytes.Equal` for token comparison anywhere downstream — `subtle.ConstantTimeCompare` only (already imported).
