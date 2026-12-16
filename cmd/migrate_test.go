package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// resetMigrateFlags clears migrate and persistent flag state between execCmd
// calls because cobra/pflag retains both bound variable values and Flag.Changed
// across repeated rootCmd.Execute() invocations.
func resetMigrateFlags() {
	migrateDryRun = false
	migrateJSON = false
	migrateExitCode = false
	migrateEnforceV2 = false
	migrateCmd.SilenceErrors = false
	password = ""
	passwordFile = ""
	namespace = store.DefaultNamespace
	for _, name := range []string{"dry-run", "json", "exit-code", "enforce-v2", "namespace"} {
		if f := migrateCmd.Flags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
	for _, name := range []string{"namespace", "password", "password-file"} {
		if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
}

func execMigrate(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetMigrateFlags()
	return execCmd(t, args...)
}

func readFileBytes(t *testing.T, relPath string) []byte {
	t.Helper()
	data, err := os.ReadFile(relPath)
	if err != nil {
		t.Fatalf("reading %s: %v", relPath, err)
	}
	return data
}

func seedLegacyVault(t *testing.T, backend string) ([]byte, *store.Config) {
	t.Helper()
	salt, err := crypto.GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt: %v", err)
	}
	key := crypto.DeriveKey(testPassword, salt)
	v1Token := encryptLegacyV1ForTest(t, key, []byte("obscuro-verify"))

	if err := store.Init(salt, v1Token); err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if backend != "" {
		cfg.PasswordBackend = backend
		if err := store.SaveConfig(cfg); err != nil {
			t.Fatalf("SaveConfig: %v", err)
		}
		cfg, err = store.LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig after SaveConfig: %v", err)
		}
	}
	return key, cfg
}

func TestMigrateVaultWideFullUpgrade(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	key, origCfg := seedLegacyVault(t, "file")

	defaultPlain := map[string][]byte{
		"PLAIN":            []byte("alpha-secret-value"),
		"TRAILING_NEWLINE": []byte("line-with-newline\n"),
		"MULTILINE":        []byte("line1\nline2\r\n"),
		"WHITESPACE":       []byte("  padded secret \t "),
		"EMPTY":            []byte(""),
		"UTF8":             []byte("héllo 世界 🔐"),
		"BINARY":           {0x00, 0x01, 0x02, 0xff, 0xfe, 0x00},
	}
	prodPlain := map[string][]byte{
		"DB_PASS": []byte("prod-db-s3cr3t!"),
		"API_KEY": []byte("prod-api-key-999"),
	}
	stagingPlain := map[string][]byte{
		"STAGING_TOKEN": []byte("staging-token-xyz"),
	}

	writeV1Map := func(ns string, plain map[string][]byte) {
		m := make(map[string]string, len(plain))
		for k, v := range plain {
			m[k] = encryptLegacyV1ForTest(t, key, v)
		}
		if err := store.SaveNamespaceSecrets(ns, m); err != nil {
			t.Fatalf("SaveNamespaceSecrets(%s): %v", ns, err)
		}
	}
	writeV1Map(store.DefaultNamespace, defaultPlain)
	writeV1Map("production", prodPlain)
	writeV1Map("staging", stagingPlain)

	stdout, stderr, err := execMigrate(t, "migrate", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Verify output summary and deterministic sorted namespace order.
	wantSubstrings := []string{
		"Verification token (config.json): migrated to v2",
		`Namespace "default": migrated 7 secrets to v2 (0 already v2)`,
		`Namespace "production": migrated 2 secrets to v2 (0 already v2)`,
		`Namespace "staging": migrated 1 secret to v2 (0 already v2)`,
		"Migration complete: migrated 10 secrets and verification token to v2 AAD format (0 secrets already v2).",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q\ngot:\n%s", want, stdout)
		}
	}
	if strings.Index(stdout, `Namespace "default"`) > strings.Index(stdout, `Namespace "production"`) ||
		strings.Index(stdout, `Namespace "production"`) > strings.Index(stdout, `Namespace "staging"`) {
		t.Fatalf("namespaces not in sorted order:\n%s", stdout)
	}

	// Zero secret leakage: no plaintext value, salt, or password in stdout or stderr.
	combined := stdout + "\n" + stderr
	for _, forbidden := range []string{
		testPassword,
		origCfg.Salt,
		"alpha-secret-value",
		"prod-db-s3cr3t!",
		"prod-api-key-999",
		"staging-token-xyz",
		"héllo 世界",
		"padded secret",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("output leaked sensitive string %q:\n%s", forbidden, combined)
		}
	}

	// Verify config.json upgraded verification_token while preserving Salt & PasswordBackend.
	afterCfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !strings.HasPrefix(afterCfg.VerificationToken, crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected v2 verification_token, got %q", afterCfg.VerificationToken)
	}
	if afterCfg.Salt != origCfg.Salt {
		t.Fatalf("Salt changed: got %q, want %q", afterCfg.Salt, origCfg.Salt)
	}
	if afterCfg.PasswordBackend != "file" {
		t.Fatalf("PasswordBackend changed: got %q, want %q", afterCfg.PasswordBackend, "file")
	}
	if !crypto.VerifyKey(key, afterCfg.VerificationToken) {
		t.Fatal("VerifyKey failed on migrated v2 verification_token")
	}

	// Verify all secrets across every namespace are now v2 and decrypt to exact original bytes.
	checkNS := func(ns string, want map[string][]byte) {
		gotMap, err := store.LoadNamespaceSecrets(ns)
		if err != nil {
			t.Fatalf("LoadNamespaceSecrets(%s): %v", ns, err)
		}
		if len(gotMap) != len(want) {
			t.Fatalf("namespace %s count = %d, want %d", ns, len(gotMap), len(want))
		}
		for k, wantBytes := range want {
			enc, ok := gotMap[k]
			if !ok {
				t.Fatalf("namespace %s missing key %q", ns, k)
			}
			if !strings.HasPrefix(enc, crypto.CiphertextVersionPrefix) {
				t.Fatalf("namespace %s key %q not v2: %q", ns, k, enc)
			}
			if strings.Contains(combined, enc) {
				t.Fatalf("output leaked ciphertext for %s/%s", ns, k)
			}
			dec, err := crypto.DecryptSecret(key, enc, ns, k)
			if err != nil {
				t.Fatalf("DecryptSecret(%s, %s): %v", ns, k, err)
			}
			if !bytes.Equal(dec, wantBytes) {
				t.Fatalf("namespace %s key %q mismatch: got %x, want %x", ns, k, dec, wantBytes)
			}
			// Verify genuine AAD binding: wrong namespace must fail decryption.
			otherNS := "other"
			if ns == otherNS {
				otherNS = "default"
			}
			if _, err := crypto.DecryptSecret(key, enc, otherNS, k); err == nil {
				t.Fatalf("expected AAD mismatch for %s/%s decrypted under %s", ns, k, otherNS)
			}
		}
	}
	checkNS(store.DefaultNamespace, defaultPlain)
	checkNS("production", prodPlain)
	checkNS("staging", stagingPlain)

	// Verify CLI commands (get, run, inject) work on the migrated vault.
	out, _, err := execMigrate(t, "get", "TRAILING_NEWLINE", "--password", testPassword)
	if err != nil || out != "line-with-newline\n" {
		t.Fatalf("get TRAILING_NEWLINE: out=%q err=%v", out, err)
	}
	out, _, err = execMigrate(t, "get", "-n", "production", "DB_PASS", "--password", testPassword)
	if err != nil || out != "prod-db-s3cr3t!" {
		t.Fatalf("get -n production DB_PASS: out=%q err=%v", out, err)
	}

	out, _, err = execMigrate(t, append([]string{"run", "-n", "production", "--password", testPassword, "--"}, runHelperArgs(t, "env", "DB_PASS", "API_KEY")...)...)
	if err != nil {
		t.Fatalf("run -n production: %v", err)
	}
	var envGot map[string]string
	if err := json.Unmarshal([]byte(out), &envGot); err != nil {
		t.Fatalf("unmarshal run output: %v", err)
	}
	if envGot["DB_PASS"] != "prod-db-s3cr3t!" || envGot["API_KEY"] != "prod-api-key-999" {
		t.Fatalf("unexpected run env: %+v", envGot)
	}

	rootCmd.SetIn(strings.NewReader("token=__STAGING_TOKEN__\n"))
	out, _, err = execMigrate(t, "inject", "-n", "staging", "--password", testPassword)
	if err != nil || out != "token=staging-token-xyz\n" {
		t.Fatalf("inject -n staging: out=%q err=%v", out, err)
	}
}

func TestMigrateIdempotentZeroChurn(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, _ := seedLegacyVault(t, "keychain")
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"A": encryptLegacyV1ForTest(t, key, []byte("val-a")),
		"B": encryptLegacyV1ForTest(t, key, []byte("val-b")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"P": encryptLegacyV1ForTest(t, key, []byte("val-p")),
	}); err != nil {
		t.Fatal(err)
	}

	if _, _, err := execMigrate(t, "migrate", "--password", testPassword); err != nil {
		t.Fatalf("first migrate failed: %v", err)
	}

	files := []string{
		filepath.Join(".obscuro", "config.json"),
		filepath.Join(".obscuro", "secrets.json"),
		filepath.Join(".obscuro", "namespaces", "production.json"),
	}
	snapshots := make(map[string][]byte, len(files))
	for _, f := range files {
		snapshots[f] = readFileBytes(t, f)
	}

	// Second migrate must be a complete no-op with zero byte changes.
	stdout, _, err := execMigrate(t, "migrate", "--password", testPassword)
	if err != nil {
		t.Fatalf("second migrate failed: %v", err)
	}
	wantMsg := "Vault is already up to date (all 3 secrets and verification token use v2 AAD format)."
	if strings.TrimSpace(stdout) != wantMsg {
		t.Fatalf("second migrate stdout = %q, want %q", strings.TrimSpace(stdout), wantMsg)
	}
	for _, f := range files {
		got := readFileBytes(t, f)
		if !bytes.Equal(got, snapshots[f]) {
			t.Fatalf("file %s modified on idempotent re-run", f)
		}
	}

	// Dry-run on already-v2 vault also reports up to date without needing a password.
	t.Setenv("OBSCURO_PASSWORD", "")
	origPrompt := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		t.Fatalf("promptPasswordFn must not be called in --dry-run")
		return "", nil
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	stdout, _, err = execMigrate(t, "migrate", "--dry-run")
	if err != nil {
		t.Fatalf("dry-run on up-to-date vault failed: %v", err)
	}
	if strings.TrimSpace(stdout) != wantMsg {
		t.Fatalf("dry-run up-to-date stdout = %q, want %q", strings.TrimSpace(stdout), wantMsg)
	}
}

func TestMigrateMixedVaultOnlyRewritesLegacy(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)
	initVault(t) // Creates v2 verification_token in config.json.

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := cfg.DecodeSalt()
	if err != nil {
		t.Fatal(err)
	}
	key := crypto.DeriveKey(testPassword, salt)

	existingV2Default, err := crypto.EncryptSecret(key, []byte("keep-v2-default"), store.DefaultNamespace, "KEEP_V2")
	if err != nil {
		t.Fatal(err)
	}
	existingV2Prod, err := crypto.EncryptSecret(key, []byte("keep-v2-prod"), "production", "PROD_V2")
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"KEEP_V2":   existingV2Default,
		"LEGACY_V1": encryptLegacyV1ForTest(t, key, []byte("upgrade-me")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"PROD_V2": existingV2Prod,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("staging", map[string]string{
		"STAGE_V1": encryptLegacyV1ForTest(t, key, []byte("upgrade-stage")),
	}); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(".obscuro", "config.json")
	prodPath := filepath.Join(".obscuro", "namespaces", "production.json")
	origConfigBytes := readFileBytes(t, configPath)
	origProdBytes := readFileBytes(t, prodPath)

	stdout, _, err := execMigrate(t, "migrate", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate mixed vault failed: %v\nstdout: %s", err, stdout)
	}

	// Untouched config.json and production.json must remain byte-for-byte identical.
	if !bytes.Equal(readFileBytes(t, configPath), origConfigBytes) {
		t.Fatal("config.json was rewritten even though verification_token was already v2")
	}
	if !bytes.Equal(readFileBytes(t, prodPath), origProdBytes) {
		t.Fatal("namespaces/production.json was rewritten even though it had no legacy secrets")
	}

	// Existing v2 ciphertext in default must be byte-for-byte identical (no nonce churn).
	afterDefault, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if afterDefault["KEEP_V2"] != existingV2Default {
		t.Fatalf("KEEP_V2 ciphertext churned:\n got: %q\nwant: %q", afterDefault["KEEP_V2"], existingV2Default)
	}
	if !strings.HasPrefix(afterDefault["LEGACY_V1"], crypto.CiphertextVersionPrefix) {
		t.Fatalf("LEGACY_V1 was not upgraded to v2: %q", afterDefault["LEGACY_V1"])
	}
	plain, err := crypto.DecryptSecret(key, afterDefault["LEGACY_V1"], store.DefaultNamespace, "LEGACY_V1")
	if err != nil || string(plain) != "upgrade-me" {
		t.Fatalf("LEGACY_V1 decrypt mismatch: got=%q err=%v", plain, err)
	}

	afterStaging, err := store.LoadNamespaceSecrets("staging")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(afterStaging["STAGE_V1"], crypto.CiphertextVersionPrefix) {
		t.Fatalf("STAGE_V1 was not upgraded to v2: %q", afterStaging["STAGE_V1"])
	}
	plain, err = crypto.DecryptSecret(key, afterStaging["STAGE_V1"], "staging", "STAGE_V1")
	if err != nil || string(plain) != "upgrade-stage" {
		t.Fatalf("STAGE_V1 decrypt mismatch: got=%q err=%v", plain, err)
	}

	for _, want := range []string{
		"Verification token (config.json): already v2",
		`Namespace "default": migrated 1 secret to v2 (1 already v2)`,
		`Namespace "production": 0 migrated (1 already v2)`,
		`Namespace "staging": migrated 1 secret to v2 (0 already v2)`,
		"Migration complete: migrated 2 secrets to v2 AAD format (2 secrets already v2).",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q\ngot:\n%s", want, stdout)
		}
	}
}

func TestMigrateScopedNamespace(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, _ := seedLegacyVault(t, "")
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"DEF_KEY": encryptLegacyV1ForTest(t, key, []byte("default-val")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"PROD_KEY": encryptLegacyV1ForTest(t, key, []byte("prod-val")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("staging", map[string]string{
		"STAGE_KEY": encryptLegacyV1ForTest(t, key, []byte("stage-val")),
	}); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(".obscuro", "config.json")
	defaultPath := filepath.Join(".obscuro", "secrets.json")
	stagingPath := filepath.Join(".obscuro", "namespaces", "staging.json")

	origConfig := readFileBytes(t, configPath)
	origDefault := readFileBytes(t, defaultPath)
	origStaging := readFileBytes(t, stagingPath)

	// Migrate only production.
	stdout, _, err := execMigrate(t, "migrate", "-n", "production", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate -n production failed: %v", err)
	}
	if !strings.Contains(stdout, `Namespace "production": migrated 1 secret to v2 (0 already v2)`) {
		t.Fatalf("unexpected scoped stdout:\n%s", stdout)
	}
	if strings.Contains(stdout, "Verification token") || strings.Contains(stdout, `Namespace "default"`) || strings.Contains(stdout, `Namespace "staging"`) {
		t.Fatalf("scoped migration output mentioned out-of-scope targets:\n%s", stdout)
	}

	// Verify production upgraded while config.json, default, and staging are byte-for-byte untouched.
	prodSecrets, err := store.LoadNamespaceSecrets("production")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(prodSecrets["PROD_KEY"], crypto.CiphertextVersionPrefix) {
		t.Fatalf("PROD_KEY was not upgraded to v2: %q", prodSecrets["PROD_KEY"])
	}
	dec, err := crypto.DecryptSecret(key, prodSecrets["PROD_KEY"], "production", "PROD_KEY")
	if err != nil || string(dec) != "prod-val" {
		t.Fatalf("PROD_KEY decrypt mismatch: got=%q err=%v", dec, err)
	}
	if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
		t.Fatal("config.json was modified during -n production migrate")
	}
	if !bytes.Equal(readFileBytes(t, defaultPath), origDefault) {
		t.Fatal("secrets.json was modified during -n production migrate")
	}
	if !bytes.Equal(readFileBytes(t, stagingPath), origStaging) {
		t.Fatal("namespaces/staging.json was modified during -n production migrate")
	}

	// Re-running -n production reports already up to date and leaves production untouched.
	prodAfter := readFileBytes(t, filepath.Join(".obscuro", "namespaces", "production.json"))
	stdout, _, err = execMigrate(t, "migrate", "-n", "production", "--password", testPassword)
	if err != nil {
		t.Fatalf("second migrate -n production failed: %v", err)
	}
	if strings.TrimSpace(stdout) != `Namespace "production" is already up to date (1 secret uses v2 AAD format).` {
		t.Fatalf("unexpected second scoped stdout: %q", stdout)
	}
	if !bytes.Equal(readFileBytes(t, filepath.Join(".obscuro", "namespaces", "production.json")), prodAfter) {
		t.Fatal("production.json was rewritten on idempotent scoped migrate")
	}

	// Explicit -n default migrates ONLY default (still does not touch config.json or staging).
	stdout, _, err = execMigrate(t, "migrate", "-n", "default", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate -n default failed: %v", err)
	}
	if !strings.Contains(stdout, `Namespace "default": migrated 1 secret to v2 (0 already v2)`) {
		t.Fatalf("unexpected -n default stdout:\n%s", stdout)
	}
	if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
		t.Fatal("config.json was modified during explicit -n default migrate")
	}
	if !bytes.Equal(readFileBytes(t, stagingPath), origStaging) {
		t.Fatal("staging.json was modified during explicit -n default migrate")
	}

	// Absent namespace reports up-to-date and does NOT create a new namespace file.
	stdout, _, err = execMigrate(t, "migrate", "-n", "nonexistent", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate -n nonexistent failed: %v", err)
	}
	if strings.TrimSpace(stdout) != `Namespace "nonexistent" is already up to date (0 secrets).` {
		t.Fatalf("unexpected absent namespace stdout: %q", stdout)
	}
	if _, statErr := os.Stat(filepath.Join(".obscuro", "namespaces", "nonexistent.json")); !os.IsNotExist(statErr) {
		t.Fatalf("migrate -n nonexistent unexpectedly created namespace file: %v", statErr)
	}
}

func TestMigrateDryRunPasswordless(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, _ := seedLegacyVault(t, "")
	v2Default, err := crypto.EncryptSecret(key, []byte("v2-val"), store.DefaultNamespace, "NEW_KEY")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"OLD_KEY": encryptLegacyV1ForTest(t, key, []byte("secret-default-v1")),
		"NEW_KEY": v2Default,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"PROD_A": encryptLegacyV1ForTest(t, key, []byte("secret-prod-a")),
		"PROD_B": encryptLegacyV1ForTest(t, key, []byte("secret-prod-b")),
	}); err != nil {
		t.Fatal(err)
	}

	files := []string{
		filepath.Join(".obscuro", "config.json"),
		filepath.Join(".obscuro", "secrets.json"),
		filepath.Join(".obscuro", "namespaces", "production.json"),
	}
	snapshots := make(map[string][]byte, len(files))
	for _, f := range files {
		snapshots[f] = readFileBytes(t, f)
	}

	// Ensure NO password source exists and interactive prompt fails the test if invoked.
	t.Setenv("OBSCURO_PASSWORD", "")
	origPrompt := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		t.Fatalf("password prompt must not be called in --dry-run (prompt: %q)", prompt)
		return "", nil
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	// 1. Vault-wide --dry-run.
	stdout, stderr, err := execMigrate(t, "migrate", "--dry-run")
	if err != nil {
		t.Fatalf("vault-wide --dry-run failed: %v\nstderr: %s", err, stderr)
	}
	for _, want := range []string{
		"Dry run — no files were modified.",
		"Verification token (config.json): legacy v1 (would migrate to v2)",
		`Namespace "default": 1 legacy v1 (would migrate), 1 already v2`,
		`Namespace "production": 2 legacy v1 (would migrate), 0 already v2`,
		"Summary: would migrate 3 secrets and verification token to v2 AAD format (1 secret already v2).",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dry-run stdout missing %q\ngot:\n%s", want, stdout)
		}
	}
	for _, f := range files {
		if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
			t.Fatalf("file %s modified during vault-wide --dry-run", f)
		}
	}

	// 2. Scoped --dry-run with -n production.
	stdout, stderr, err = execMigrate(t, "migrate", "--dry-run", "-n", "production")
	if err != nil {
		t.Fatalf("scoped --dry-run failed: %v\nstderr: %s", err, stderr)
	}
	for _, want := range []string{
		"Dry run — no files were modified.",
		`Namespace "production": 2 legacy v1 (would migrate), 0 already v2`,
		`Summary: would migrate 2 secrets in namespace "production" to v2 AAD format (0 secrets already v2).`,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("scoped dry-run stdout missing %q\ngot:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "Verification token") || strings.Contains(stdout, `Namespace "default"`) {
		t.Fatalf("scoped dry-run leaked out-of-scope details:\n%s", stdout)
	}
	for _, f := range files {
		if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
			t.Fatalf("file %s modified during scoped --dry-run", f)
		}
	}

	// 3. --dry-run fails cleanly on unsupported version prefix ("v3:...").
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"FUTURE": "v3:YWJjZGVm",
	}); err != nil {
		t.Fatal(err)
	}
	_, _, err = execMigrate(t, "migrate", "--dry-run")
	if err == nil || !strings.Contains(err.Error(), `unsupported ciphertext format version "v3"`) {
		t.Fatalf("expected unsupported v3 error from --dry-run, got: %v", err)
	}
}

func TestMigrateAllOrNothingOnFailure(t *testing.T) {
	t.Run("corrupted_legacy_v1_in_later_namespace", func(t *testing.T) {
		setup(t)
		t.Cleanup(resetMigrateFlags)

		key, _ := seedLegacyVault(t, "")
		if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
			"GOOD_DEFAULT": encryptLegacyV1ForTest(t, key, []byte("good-default")),
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.SaveNamespaceSecrets("staging", map[string]string{
			"GOOD_STAGING": encryptLegacyV1ForTest(t, key, []byte("good-staging")),
			"CORRUPT":      "not-valid-base64!!!",
		}); err != nil {
			t.Fatal(err)
		}

		files := []string{
			filepath.Join(".obscuro", "config.json"),
			filepath.Join(".obscuro", "secrets.json"),
			filepath.Join(".obscuro", "namespaces", "staging.json"),
		}
		snapshots := make(map[string][]byte, len(files))
		for _, f := range files {
			snapshots[f] = readFileBytes(t, f)
		}

		stdout, _, err := execMigrate(t, "migrate", "--password", testPassword)
		if err == nil {
			t.Fatalf("expected error on corrupted secret, got nil (stdout: %s)", stdout)
		}
		if stdout != "" {
			t.Fatalf("expected empty stdout on failure, got %q", stdout)
		}
		for _, f := range files {
			if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
				t.Fatalf("all-or-nothing violated: %s was modified despite error", f)
			}
		}
	})

	t.Run("unknown_v3_prefix_in_later_namespace", func(t *testing.T) {
		setup(t)
		t.Cleanup(resetMigrateFlags)

		key, _ := seedLegacyVault(t, "")
		if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
			"GOOD_DEFAULT": encryptLegacyV1ForTest(t, key, []byte("good-default")),
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.SaveNamespaceSecrets("staging", map[string]string{
			"FUTURE_KEY": "v3:YWJjZGVm",
		}); err != nil {
			t.Fatal(err)
		}

		files := []string{
			filepath.Join(".obscuro", "config.json"),
			filepath.Join(".obscuro", "secrets.json"),
			filepath.Join(".obscuro", "namespaces", "staging.json"),
		}
		snapshots := make(map[string][]byte, len(files))
		for _, f := range files {
			snapshots[f] = readFileBytes(t, f)
		}

		stdout, _, err := execMigrate(t, "migrate", "--password", testPassword)
		if err == nil || !strings.Contains(err.Error(), `unsupported ciphertext format version "v3"`) {
			t.Fatalf("expected unsupported v3 error, got: %v", err)
		}
		if stdout != "" {
			t.Fatalf("expected empty stdout on failure, got %q", stdout)
		}
		for _, f := range files {
			if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
				t.Fatalf("all-or-nothing violated: %s was modified despite v3 error", f)
			}
		}
	})

	t.Run("unknown_v3_prefix_on_verification_token", func(t *testing.T) {
		setup(t)
		t.Cleanup(resetMigrateFlags)

		_, cfg := seedLegacyVault(t, "")
		cfg.VerificationToken = "v3:YWJjZGVm"
		if err := store.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}

		configPath := filepath.Join(".obscuro", "config.json")
		origConfig := readFileBytes(t, configPath)

		_, _, err := execMigrate(t, "migrate", "--password", testPassword)
		if err == nil || !strings.Contains(err.Error(), `unsupported ciphertext format version "v3"`) {
			t.Fatalf("expected unsupported v3 error on verification_token, got: %v", err)
		}
		if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
			t.Fatal("config.json modified despite v3 verification_token error")
		}
	})

	t.Run("wrong_password_writes_nothing", func(t *testing.T) {
		setup(t)
		t.Cleanup(resetMigrateFlags)

		key, _ := seedLegacyVault(t, "")
		if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
			"A": encryptLegacyV1ForTest(t, key, []byte("val")),
		}); err != nil {
			t.Fatal(err)
		}

		configPath := filepath.Join(".obscuro", "config.json")
		secretsPath := filepath.Join(".obscuro", "secrets.json")
		origConfig := readFileBytes(t, configPath)
		origSecrets := readFileBytes(t, secretsPath)

		_, _, err := execMigrate(t, "migrate", "--password", "wrong-password")
		if err == nil || !strings.Contains(err.Error(), "incorrect password") {
			t.Fatalf("expected incorrect password error, got: %v", err)
		}
		if !bytes.Equal(readFileBytes(t, configPath), origConfig) || !bytes.Equal(readFileBytes(t, secretsPath), origSecrets) {
			t.Fatal("vault files modified on wrong password")
		}
	})
}

func TestMigrateVerificationTokenOnly(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, _ := seedLegacyVault(t, "")
	v2Secret, err := crypto.EncryptSecret(key, []byte("already-v2"), store.DefaultNamespace, "KEY")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"KEY": v2Secret,
	}); err != nil {
		t.Fatal(err)
	}

	secretsPath := filepath.Join(".obscuro", "secrets.json")
	origSecrets := readFileBytes(t, secretsPath)

	stdout, _, err := execMigrate(t, "migrate", "--dry-run")
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !strings.Contains(stdout, "Summary: would migrate verification token to v2 AAD format (1 secret already v2).") {
		t.Fatalf("unexpected dry-run stdout:\n%s", stdout)
	}

	stdout, _, err = execMigrate(t, "migrate", "--password", testPassword)
	if err != nil {
		t.Fatalf("live migrate failed: %v", err)
	}
	if !strings.Contains(stdout, "Migration complete: migrated verification token to v2 AAD format (1 secret already v2).") {
		t.Fatalf("unexpected live stdout:\n%s", stdout)
	}

	// secrets.json must not have been rewritten.
	if !bytes.Equal(readFileBytes(t, secretsPath), origSecrets) {
		t.Fatal("secrets.json was rewritten even though all secrets were already v2")
	}
	afterCfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(afterCfg.VerificationToken, crypto.CiphertextVersionPrefix) {
		t.Fatalf("verification_token was not upgraded to v2: %q", afterCfg.VerificationToken)
	}
	if !crypto.VerifyKey(key, afterCfg.VerificationToken) {
		t.Fatal("VerifyKey failed on upgraded token")
	}
}

func TestMigrateUninitializedRepo(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	for _, args := range [][]string{
		{"migrate", "--dry-run"},
		{"migrate", "--password", testPassword},
	} {
		_, _, err := execMigrate(t, args...)
		if err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("execMigrate(%v): expected not initialized error, got: %v", args, err)
		}
	}
}

func TestMigrateEnforceV2FullUpgradeAndIdempotency(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, origCfg := seedLegacyVault(t, "file")
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"DEF_V1": encryptLegacyV1ForTest(t, key, []byte("default-secret")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"PROD_V1": encryptLegacyV1ForTest(t, key, []byte("prod-secret")),
	}); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := execMigrate(t, "migrate", "--enforce-v2", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate --enforce-v2 failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	for _, want := range []string{
		"Verification token (config.json): migrated to v2",
		`Namespace "default": migrated 1 secret to v2 (0 already v2)`,
		`Namespace "production": migrated 1 secret to v2 (0 already v2)`,
		"Strict v2 policy (config.json): enabled (min_ciphertext_version: 2)",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q\ngot:\n%s", want, stdout)
		}
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinCiphertextVersion != 2 {
		t.Fatalf("MinCiphertextVersion = %d, want 2", cfg.MinCiphertextVersion)
	}
	if cfg.SchemaVersion != 2 || cfg.Salt != origCfg.Salt || cfg.PasswordBackend != "file" {
		t.Fatalf("config fields unexpectedly changed: %+v", cfg)
	}
	if !strings.HasPrefix(cfg.VerificationToken, crypto.CiphertextVersionPrefix) {
		t.Fatalf("verification_token not upgraded to v2: %q", cfg.VerificationToken)
	}

	// Snapshot all vault files; idempotent re-run must write ZERO files.
	files := []string{
		filepath.Join(".obscuro", "config.json"),
		filepath.Join(".obscuro", "secrets.json"),
		filepath.Join(".obscuro", "namespaces", "production.json"),
	}
	snapshots := make(map[string][]byte, len(files))
	for _, f := range files {
		snapshots[f] = readFileBytes(t, f)
	}

	stdout, _, err = execMigrate(t, "migrate", "--enforce-v2", "--password", testPassword)
	if err != nil {
		t.Fatalf("second migrate --enforce-v2 failed: %v", err)
	}
	for _, want := range []string{
		"Vault is already up to date (all 2 secrets and verification token use v2 AAD format).",
		"Strict v2 policy (config.json): already enabled (min_ciphertext_version: 2)",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("idempotent stdout missing %q\ngot:\n%s", want, stdout)
		}
	}
	for _, f := range files {
		if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
			t.Fatalf("idempotent migrate --enforce-v2 modified %s", f)
		}
	}
}

func TestMigrateEnforceV2OnAlreadyV2Vault(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)
	initVault(t)

	if _, _, err := execCmd(t, "set", "DEF_KEY", "--value", "val1", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execCmd(t, "set", "-n", "production", "PROD_KEY", "--value", "val2", "--password", testPassword); err != nil {
		t.Fatal(err)
	}

	defaultPath := filepath.Join(".obscuro", "secrets.json")
	prodPath := filepath.Join(".obscuro", "namespaces", "production.json")
	origDefault := readFileBytes(t, defaultPath)
	origProd := readFileBytes(t, prodPath)

	stdout, _, err := execMigrate(t, "migrate", "--enforce-v2", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate --enforce-v2 on v2 vault failed: %v", err)
	}
	if !strings.Contains(stdout, "Strict v2 policy (config.json): enabled (min_ciphertext_version: 2)") {
		t.Fatalf("unexpected stdout:\n%s", stdout)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinCiphertextVersion != 2 {
		t.Fatalf("MinCiphertextVersion = %d, want 2", cfg.MinCiphertextVersion)
	}
	// Secret files must not be rewritten.
	if !bytes.Equal(readFileBytes(t, defaultPath), origDefault) {
		t.Fatal("secrets.json was rewritten even though all secrets were already v2")
	}
	if !bytes.Equal(readFileBytes(t, prodPath), origProd) {
		t.Fatal("namespaces/production.json was rewritten even though all secrets were already v2")
	}
}

func TestMigrateEnforceV2FlagGuards(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)
	initVault(t)

	cfgPath := filepath.Join(".obscuro", "config.json")
	origConfig := readFileBytes(t, cfgPath)

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "reject_with_dry_run",
			args:    []string{"migrate", "--dry-run", "--enforce-v2"},
			wantErr: "--enforce-v2 cannot be combined with --dry-run",
		},
		{
			name:    "reject_with_named_namespace",
			args:    []string{"migrate", "--enforce-v2", "-n", "production", "--password", testPassword},
			wantErr: "--enforce-v2 cannot be combined with --namespace/-n",
		},
		{
			name:    "reject_with_explicit_default_namespace",
			args:    []string{"migrate", "--enforce-v2", "-n", "default", "--password", testPassword},
			wantErr: "--enforce-v2 cannot be combined with --namespace/-n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := execMigrate(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("execMigrate(%v): err=%v, want substring %q", tc.args, err, tc.wantErr)
			}
			if stdout != "" {
				t.Fatalf("expected empty stdout on rejected flags, got %q", stdout)
			}
			if !bytes.Equal(readFileBytes(t, cfgPath), origConfig) {
				t.Fatal("config.json modified on rejected --enforce-v2 flags")
			}
		})
	}
}

func TestMigrateEnforceV2AllOrNothingOnFailure(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, _ := seedLegacyVault(t, "")
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"GOOD": encryptLegacyV1ForTest(t, key, []byte("good")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("staging", map[string]string{
		"CORRUPT": "not-valid-base64!!!",
	}); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(".obscuro", "config.json")
	defaultPath := filepath.Join(".obscuro", "secrets.json")
	stagingPath := filepath.Join(".obscuro", "namespaces", "staging.json")
	origCfg := readFileBytes(t, cfgPath)
	origDef := readFileBytes(t, defaultPath)
	origStg := readFileBytes(t, stagingPath)

	_, _, err := execMigrate(t, "migrate", "--enforce-v2", "--password", testPassword)
	if err == nil {
		t.Fatal("expected migrate --enforce-v2 to fail on corrupt secret")
	}
	if !bytes.Equal(readFileBytes(t, cfgPath), origCfg) ||
		!bytes.Equal(readFileBytes(t, defaultPath), origDef) ||
		!bytes.Equal(readFileBytes(t, stagingPath), origStg) {
		t.Fatal("all-or-nothing violated under --enforce-v2")
	}
}

func TestMigrateWorksWhenStrictV2EnvSet(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, _ := seedLegacyVault(t, "")
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"LEGACY_KEY": encryptLegacyV1ForTest(t, key, []byte("legacy-val")),
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OBSCURO_STRICT_V2", "1")

	// Normal read must be rejected under OBSCURO_STRICT_V2=1.
	_, _, err := execMigrate(t, "get", "LEGACY_KEY", "--password", testPassword)
	if !errors.Is(err, crypto.ErrLegacyCiphertextRejected) {
		t.Fatalf("expected ErrLegacyCiphertextRejected on get under OBSCURO_STRICT_V2=1, got: %v", err)
	}

	// Dry-run works passwordlessly under OBSCURO_STRICT_V2=1.
	t.Setenv("OBSCURO_PASSWORD", "")
	stdout, _, err := execMigrate(t, "migrate", "--dry-run")
	if err != nil || !strings.Contains(stdout, "1 legacy v1") {
		t.Fatalf("migrate --dry-run under OBSCURO_STRICT_V2=1: err=%v stdout=%q", err, stdout)
	}

	// Live migrate --enforce-v2 MUST succeed even when OBSCURO_STRICT_V2=1 is set.
	stdout, stderr, err := execMigrate(t, "migrate", "--enforce-v2", "--password", testPassword)
	if err != nil {
		t.Fatalf("migrate --enforce-v2 under OBSCURO_STRICT_V2=1 failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Now normal get works under OBSCURO_STRICT_V2=1 and min_ciphertext_version=2!
	got, _, err := execMigrate(t, "get", "LEGACY_KEY", "--password", testPassword)
	if err != nil || got != "legacy-val" {
		t.Fatalf("get after migrate: got=%q err=%v", got, err)
	}
}

func TestMigrateJSONDryRunAndLive(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, origCfg := seedLegacyVault(t, "")
	v2Default, err := crypto.EncryptSecret(key, []byte("already-v2-secret"), store.DefaultNamespace, "KEEP_V2")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"OLD_DEF": encryptLegacyV1ForTest(t, key, []byte("secret-default-v1")),
		"KEEP_V2": v2Default,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"PROD_A": encryptLegacyV1ForTest(t, key, []byte("secret-prod-a")),
		"PROD_B": encryptLegacyV1ForTest(t, key, []byte("secret-prod-b")),
	}); err != nil {
		t.Fatal(err)
	}

	// Passwordless vault-wide --dry-run --json.
	t.Setenv("OBSCURO_PASSWORD", "")
	origPrompt := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		t.Fatalf("promptPasswordFn must not be called in --dry-run --json")
		return "", nil
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	stdout, stderr, err := execMigrate(t, "migrate", "--dry-run", "--json")
	if err != nil {
		t.Fatalf("dry-run --json failed: %v\nstderr: %s", err, stderr)
	}
	for _, forbidden := range []string{origCfg.Salt, "secret-default-v1", "secret-prod-a", "already-v2-secret", v2Default} {
		if strings.Contains(stdout, forbidden) {
			t.Fatalf("JSON stdout leaked sensitive data %q:\n%s", forbidden, stdout)
		}
	}

	var dryReport migrateReport
	if err := json.Unmarshal([]byte(stdout), &dryReport); err != nil {
		t.Fatalf("invalid JSON from --dry-run --json: %v\nraw:\n%s", err, stdout)
	}
	if !dryReport.DryRun || dryReport.Scope != "vault" || dryReport.Namespace != "" {
		t.Fatalf("unexpected metadata: %+v", dryReport)
	}
	if dryReport.VerificationToken == nil || dryReport.VerificationToken.Format != "v1" || dryReport.VerificationToken.Migrated {
		t.Fatalf("unexpected verification_token: %+v", dryReport.VerificationToken)
	}
	if dryReport.MinCiphertextVersion != 0 || dryReport.EnforcedV2 || dryReport.UpToDate {
		t.Fatalf("unexpected policy/up_to_date: %+v", dryReport)
	}
	if len(dryReport.Namespaces) != 2 ||
		dryReport.Namespaces[0] != (migrateNamespaceReport{Name: "default", LegacyV1: 1, V2: 1, Migrated: 0}) ||
		dryReport.Namespaces[1] != (migrateNamespaceReport{Name: "production", LegacyV1: 2, V2: 0, Migrated: 0}) {
		t.Fatalf("unexpected namespaces: %+v", dryReport.Namespaces)
	}
	if dryReport.Totals != (migrateTotalsReport{LegacyV1: 3, V2: 1, Migrated: 0}) {
		t.Fatalf("unexpected totals: %+v", dryReport.Totals)
	}

	// Scoped --dry-run --json -n production.
	stdout, _, err = execMigrate(t, "migrate", "--dry-run", "--json", "-n", "production")
	if err != nil {
		t.Fatalf("scoped dry-run --json failed: %v", err)
	}
	var scopedReport migrateReport
	if err := json.Unmarshal([]byte(stdout), &scopedReport); err != nil {
		t.Fatalf("invalid JSON from scoped dry-run: %v\nraw:\n%s", err, stdout)
	}
	if !scopedReport.DryRun || scopedReport.Scope != "namespace" || scopedReport.Namespace != "production" {
		t.Fatalf("unexpected scoped metadata: %+v", scopedReport)
	}
	if scopedReport.VerificationToken != nil {
		t.Fatalf("expected nil verification_token in scoped JSON, got %+v", scopedReport.VerificationToken)
	}
	if scopedReport.Totals != (migrateTotalsReport{LegacyV1: 2, V2: 0, Migrated: 0}) || scopedReport.UpToDate {
		t.Fatalf("unexpected scoped totals/up_to_date: %+v", scopedReport)
	}

	// Live migrate --json --enforce-v2.
	stdout, _, err = execMigrate(t, "migrate", "--json", "--enforce-v2", "--password", testPassword)
	if err != nil {
		t.Fatalf("live migrate --json --enforce-v2 failed: %v", err)
	}
	var liveReport migrateReport
	if err := json.Unmarshal([]byte(stdout), &liveReport); err != nil {
		t.Fatalf("invalid JSON from live migrate: %v\nraw:\n%s", err, stdout)
	}
	if liveReport.DryRun || liveReport.Scope != "vault" || !liveReport.UpToDate {
		t.Fatalf("unexpected live metadata: %+v", liveReport)
	}
	if liveReport.VerificationToken == nil || liveReport.VerificationToken.Format != "v2" || !liveReport.VerificationToken.Migrated {
		t.Fatalf("unexpected live verification_token: %+v", liveReport.VerificationToken)
	}
	if liveReport.MinCiphertextVersion != 2 || !liveReport.EnforcedV2 {
		t.Fatalf("expected enforced v2 in live JSON: %+v", liveReport)
	}
	if len(liveReport.Namespaces) != 2 ||
		liveReport.Namespaces[0] != (migrateNamespaceReport{Name: "default", LegacyV1: 0, V2: 2, Migrated: 1}) ||
		liveReport.Namespaces[1] != (migrateNamespaceReport{Name: "production", LegacyV1: 0, V2: 2, Migrated: 2}) {
		t.Fatalf("unexpected live namespaces: %+v", liveReport.Namespaces)
	}
	if liveReport.Totals != (migrateTotalsReport{LegacyV1: 0, V2: 4, Migrated: 3}) {
		t.Fatalf("unexpected live totals: %+v", liveReport.Totals)
	}

	// Idempotent second live run with --json.
	stdout, _, err = execMigrate(t, "migrate", "--json", "--enforce-v2", "--password", testPassword)
	if err != nil {
		t.Fatalf("second live migrate --json failed: %v", err)
	}
	var secondReport migrateReport
	if err := json.Unmarshal([]byte(stdout), &secondReport); err != nil {
		t.Fatalf("invalid JSON from second live migrate: %v", err)
	}
	if secondReport.VerificationToken == nil || secondReport.VerificationToken.Migrated ||
		secondReport.Totals != (migrateTotalsReport{LegacyV1: 0, V2: 4, Migrated: 0}) ||
		!secondReport.EnforcedV2 || !secondReport.UpToDate {
		t.Fatalf("unexpected second live JSON: %+v", secondReport)
	}
}

func TestMigrateExitCode(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)

	key, _ := seedLegacyVault(t, "")
	v2Clean, err := crypto.EncryptSecret(key, []byte("clean-val"), "clean", "CLEAN_KEY")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"OLD_KEY": encryptLegacyV1ForTest(t, key, []byte("old-val")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("clean", map[string]string{
		"CLEAN_KEY": v2Clean,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Vault-wide --dry-run --exit-code returns exitErr code 2 with silent stderr.
	stdout, stderr, err := execMigrate(t, "migrate", "--dry-run", "--exit-code")
	var ee *exitErr
	if !errors.As(err, &ee) || ee.code != 2 {
		t.Fatalf("expected *exitErr{code: 2}, got err=%v", err)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for silenced --exit-code, got %q", stderr)
	}
	if !strings.Contains(stdout, "Dry run — no files were modified.") {
		t.Fatalf("expected dry-run report on stdout, got %q", stdout)
	}

	// 2. --dry-run --json --exit-code returns exitErr code 2 with pure JSON on stdout and empty stderr.
	stdout, stderr, err = execMigrate(t, "migrate", "--dry-run", "--json", "--exit-code")
	ee = nil
	if !errors.As(err, &ee) || ee.code != 2 {
		t.Fatalf("expected *exitErr{code: 2} with --json, got err=%v", err)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr with --json --exit-code, got %q", stderr)
	}
	var report migrateReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("expected pure JSON on stdout, got unmarshal error %v\nraw:\n%s", err, stdout)
	}
	if report.UpToDate || report.Totals.LegacyV1 != 1 {
		t.Fatalf("unexpected JSON report on exit 2: %+v", report)
	}

	// 3. Scoped --dry-run --exit-code on already-v2 namespace exits 0.
	stdout, stderr, err = execMigrate(t, "migrate", "--dry-run", "--exit-code", "-n", "clean")
	if err != nil {
		t.Fatalf("expected exit 0 on clean namespace, got err=%v stderr=%q", err, stderr)
	}
	if !strings.Contains(stdout, `Namespace "clean" is already up to date`) {
		t.Fatalf("unexpected clean namespace stdout: %q", stdout)
	}

	// 4. Migrate default namespace only -> verification token is still legacy v1,
	//    so vault-wide --dry-run --exit-code MUST still return exit code 2.
	if _, _, err := execMigrate(t, "migrate", "-n", "default", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	_, _, err = execMigrate(t, "migrate", "--dry-run", "--exit-code")
	ee = nil
	if !errors.As(err, &ee) || ee.code != 2 {
		t.Fatalf("expected exit 2 when only verification_token is legacy v1, got err=%v", err)
	}

	// 5. Live vault-wide migrate with --exit-code upgrades remaining token and exits 0.
	if _, _, err := execMigrate(t, "migrate", "--exit-code", "--password", testPassword); err != nil {
		t.Fatalf("live migrate --exit-code failed: %v", err)
	}

	// 6. Subsequent --dry-run --json --exit-code exits 0 with up_to_date: true.
	stdout, stderr, err = execMigrate(t, "migrate", "--dry-run", "--json", "--exit-code")
	if err != nil {
		t.Fatalf("expected exit 0 on up-to-date vault, got err=%v stderr=%q", err, stderr)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}
	report = migrateReport{}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("invalid JSON on up-to-date exit-code: %v", err)
	}
	if !report.UpToDate || report.Totals.LegacyV1 != 0 {
		t.Fatalf("expected up_to_date JSON report, got %+v", report)
	}
}
