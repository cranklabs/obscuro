package store

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	DirName     = ".obscuro"
	ConfigFile  = "config.json"
	SecretsFile = "secrets.json"
)

var (
	repoRoot     string
	repoRootOnce sync.Once
	repoRootErr  error
)

// RepoRoot returns the git repository root directory.
// It caches the result after the first call.
func RepoRoot() (string, error) {
	repoRootOnce.Do(func() {
		out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
		if err != nil {
			repoRootErr = fmt.Errorf("not inside a git repository — obscuro must be run within a git repo")
			return
		}
		repoRoot = strings.TrimSpace(string(out))
	})
	return repoRoot, repoRootErr
}

// ResetRoot clears the cached repo root. Used in tests.
func ResetRoot() {
	repoRootOnce = sync.Once{}
	repoRoot = ""
	repoRootErr = nil
}

// Config holds the Argon2id salt, verification token, and vault policy metadata.
type Config struct {
	Salt              string `json:"salt"`               // base64-encoded
	VerificationToken string `json:"verification_token"` // base64(nonce||ciphertext)
	// SchemaVersion, PasswordBackend, and MinCiphertextVersion are additive
	// schema v2 omitempty fields. Missing fields (v1 or older v2 configs) are
	// read as zero values — SchemaVersion=0, PasswordBackend="" (treated as
	// "none"), MinCiphertextVersion=0 (allows legacy v1 and v2 ciphertexts).
	// Setting MinCiphertextVersion=2 enforces strict v2-only AAD ciphertexts.
	// Writers always emit schema_version: 2. json.Unmarshal ignores unknown
	// fields (old binaries reading new files) and zero-fills missing fields
	// (new binaries reading old files).
	SchemaVersion        int    `json:"schema_version,omitempty"`
	PasswordBackend      string `json:"password_backend,omitempty"`
	MinCiphertextVersion int    `json:"min_ciphertext_version,omitempty"`
}

// Dir returns the absolute path to the .obscuro directory at the repo root.
func Dir() (string, error) {
	root, err := RepoRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, DirName), nil
}

func configPath() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, ConfigFile), nil
}

func secretsPath() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, SecretsFile), nil
}

// IsInitialized returns true if the .obscuro directory and config exist.
func IsInitialized() bool {
	p, err := configPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Init creates the .obscuro directory, config, and empty secrets file.
func Init(salt []byte, verificationToken string) error {
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating directory: %w", err)
	}

	cp, err := configPath()
	if err != nil {
		return err
	}
	cfg := Config{
		Salt:              base64.StdEncoding.EncodeToString(salt),
		VerificationToken: verificationToken,
	}
	if err := writeJSON(cp, cfg); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}

	sp, err := secretsPath()
	if err != nil {
		return err
	}
	if err := writeJSON(sp, map[string]string{}); err != nil {
		return fmt.Errorf("writing secrets: %w", err)
	}
	return nil
}

// SaveConfig writes the config atomically (temp+rename), always emitting schema v2.
func SaveConfig(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("SaveConfig: nil config")
	}
	cfg.SchemaVersion = 2
	p, err := configPath()
	if err != nil {
		return err
	}
	return writeJSON(p, cfg)
}

// LoadConfig reads and parses the config file.
func LoadConfig() (*Config, error) {
	p, err := configPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	return &cfg, nil
}

// DecodeSalt returns the decoded salt from config.
func (c *Config) DecodeSalt() ([]byte, error) {
	return base64.StdEncoding.DecodeString(c.Salt)
}

// LoadSecrets reads the default namespace's secrets file into a map.
func LoadSecrets() (map[string]string, error) {
	return LoadNamespaceSecrets(DefaultNamespace)
}

func loadSecrets(p string) (map[string]string, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("reading secrets: %w", err)
	}
	var secrets map[string]string
	if err := json.Unmarshal(data, &secrets); err != nil {
		return nil, fmt.Errorf("parsing secrets: %w", err)
	}
	if secrets == nil {
		secrets = map[string]string{}
	}
	return secrets, nil
}

// SaveSecrets writes the default namespace's secrets map to disk.
func SaveSecrets(secrets map[string]string) error {
	return SaveNamespaceSecrets(DefaultNamespace, secrets)
}

// ListKeys returns sorted secret key names.
func ListKeys(secrets map[string]string) []string {
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// DeleteSecret removes a secret from the default namespace by key.
// It returns an error if the key does not exist.
func DeleteSecret(name string) error {
	return DeleteNamespaceSecret(DefaultNamespace, name)
}

func writeJSON(path string, v interface{}) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
