package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	SaltSize   = 16
	KeySize    = 32 // AES-256
	NonceSize  = 12 // GCM standard nonce
	ArgonTime  = 3
	ArgonMem   = 64 * 1024 // 64 MB
	ArgonLanes = 4

	// CiphertextVersionPrefix identifies AES-256-GCM ciphertexts sealed with
	// canonical Additional Authenticated Data (AAD). Ciphertexts without a
	// version prefix are legacy v1 ciphertexts sealed with nil AAD.
	CiphertextVersionPrefix = "v2:"

	ciphertextVersionV2   = "v2"
	aadSecretPrefix       = "obscuro:v2:secret:"
	aadVerifyToken        = "obscuro:v2:verify"
	verificationPlaintext = "obscuro-verify"
)

// GenerateSalt returns a random 16-byte salt.
func GenerateSalt() ([]byte, error) {
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}
	return salt, nil
}

// DeriveKey derives a 256-bit key from a password and salt using Argon2id.
func DeriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, ArgonTime, ArgonMem, ArgonLanes, KeySize)
}

// SecretAAD returns the canonical, collision-free Additional Authenticated Data
// binding a ciphertext to its (namespace, name) pair:
//
//	"obscuro:v2:secret:" || uint64_be(len(namespace)) || namespace || uint64_be(len(name)) || name
func SecretAAD(namespace, name string) []byte {
	buf := make([]byte, 0, len(aadSecretPrefix)+8+len(namespace)+8+len(name))
	buf = append(buf, aadSecretPrefix...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(namespace)))
	buf = append(buf, namespace...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(name)))
	buf = append(buf, name...)
	return buf
}

// EncryptSecret encrypts plaintext with AES-256-GCM bound to (namespace, name)
// via canonical AAD. Returns "v2:" + base64(nonce || ciphertext || tag).
func EncryptSecret(key, plaintext []byte, namespace, name string) (string, error) {
	if namespace == "" {
		return "", errors.New("namespace must not be empty")
	}
	return encryptWithAAD(key, plaintext, SecretAAD(namespace, name))
}

// DecryptSecret decrypts a secret ciphertext bound to (namespace, name).
// Versioned ("v2:") ciphertexts strictly require matching AAD; legacy
// unprefixed v1 ciphertexts are decrypted with nil AAD for backward
// compatibility.
func DecryptSecret(key []byte, encoded, namespace, name string) ([]byte, error) {
	if namespace == "" {
		return nil, errors.New("namespace must not be empty")
	}
	return decryptWithAAD(key, encoded, SecretAAD(namespace, name))
}

// encryptWithAAD encrypts plaintext with AES-256-GCM using the given AAD.
// Returns "v2:" + base64(nonce || ciphertext || tag).
func encryptWithAAD(key, plaintext, aad []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("creating cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("creating GCM: %w", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generating nonce: %w", err)
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, aad) // prepends nonce
	return CiphertextVersionPrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// CiphertextFormat identifies the wire format version of an encoded ciphertext.
type CiphertextFormat int

const (
	// FormatLegacyV1 is an unprefixed pre-AAD ciphertext sealed with nil AAD.
	FormatLegacyV1 CiphertextFormat = iota
	// FormatV2 is a "v2:"-prefixed ciphertext sealed with canonical AAD.
	FormatV2
)

// String returns a human-readable label for the ciphertext format.
func (f CiphertextFormat) String() string {
	switch f {
	case FormatLegacyV1:
		return "v1"
	case FormatV2:
		return "v2"
	default:
		return "unknown"
	}
}

// ClassifyCiphertext determines the wire format of an encoded ciphertext using
// the same version-prefix rule as decryption:
//   - No ':' separator: FormatLegacyV1 (unprefixed base64, nil AAD)
//   - "v2:" prefix: FormatV2 (canonical AAD)
//   - Any other "<prefix>:": error ("unsupported ciphertext format version ...")
func ClassifyCiphertext(encoded string) (CiphertextFormat, error) {
	format, _, err := parseCiphertext(encoded)
	return format, err
}

func parseCiphertext(encoded string) (CiphertextFormat, string, error) {
	prefix, rest, hasColon := strings.Cut(encoded, ":")
	if !hasColon {
		return FormatLegacyV1, encoded, nil
	}
	if prefix != ciphertextVersionV2 {
		return 0, "", fmt.Errorf("unsupported ciphertext format version %q — upgrade obscuro", prefix)
	}
	return FormatV2, rest, nil
}

// decryptWithAAD decrypts an encoded AES-256-GCM ciphertext. Versioned ("v2:")
// ciphertexts are authenticated strictly against aad without falling back to
// nil AAD. Legacy unprefixed v1 ciphertexts (containing no ':') are decrypted
// with nil AAD for backward compatibility with existing vaults.
func decryptWithAAD(key []byte, encoded string, aad []byte) ([]byte, error) {
	format, payload, err := parseCiphertext(encoded)
	if err != nil {
		return nil, err
	}
	var effectiveAAD []byte
	if format == FormatV2 {
		effectiveAAD = aad
	}

	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("decoding base64: %w", err)
	}
	if len(data) < NonceSize {
		return nil, errors.New("corrupted secret data: ciphertext too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM: %w", err)
	}
	nonce := data[:NonceSize]
	ciphertext := data[NonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, effectiveAAD)
	if err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}
	return plaintext, nil
}

// CreateVerificationToken encrypts a known string with verification-token AAD
// so we can later verify the master password without domain overlap with secrets.
func CreateVerificationToken(key []byte) (string, error) {
	return encryptWithAAD(key, []byte(verificationPlaintext), []byte(aadVerifyToken))
}

// VerifyKey checks that the given key can decrypt the verification token.
// Supports both v2 (AAD-bound) and legacy v1 (unprefixed, nil-AAD) tokens.
func VerifyKey(key []byte, token string) bool {
	plaintext, err := decryptWithAAD(key, token, []byte(aadVerifyToken))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(plaintext, []byte(verificationPlaintext)) == 1
}
