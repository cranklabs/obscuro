package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// resetMvFlags clears mv and persistent flag state between execCmd calls
// because cobra/pflag retains both bound variable values and Flag.Changed.
func resetMvFlags() {
	mvToNamespace = ""
	mvForce = false
	password = ""
	passwordFile = ""
	namespace = store.DefaultNamespace
	for _, name := range []string{"to-namespace", "force"} {
		if f := mvCmd.Flags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
	for _, name := range []string{"namespace", "password", "password-file"} {
		if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
}

func execMv(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetMvFlags()
	return execCmd(t, args...)
}

func deriveTestKey(t *testing.T) []byte {
	t.Helper()
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	salt, err := cfg.DecodeSalt()
	if err != nil {
		t.Fatalf("DecodeSalt: %v", err)
	}
	return crypto.DeriveKey(testPassword, salt)
}

func TestMvSameNamespaceDefaultAndNamed(t *testing.T) {
	setup(t)
	t.Cleanup(resetMvFlags)
	initVault(t)

	const secretVal = "super-secret-value-same-ns"
	if _, _, err := execMv(t, "set", "OLD_KEY", "--value", secretVal, "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execMv(t, "set", "OTHER_KEY", "--value", "untouched", "--password", testPassword); err != nil {
		t.Fatal(err)
	}

	out, stderr, err := execMv(t, "mv", "OLD_KEY", "NEW_KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("mv in default namespace failed: %v", err)
	}
	if out != "" {
		t.Fatalf("expected empty stdout, got %q", out)
	}
	if !strings.Contains(stderr, "OLD_KEY") || !strings.Contains(stderr, "NEW_KEY") {
		t.Fatalf("unexpected stderr confirmation: %q", stderr)
	}
	if strings.Contains(stderr, secretVal) || strings.Contains(stderr, testPassword) {
		t.Fatalf("stderr leaked sensitive material: %q", stderr)
	}

	// Old key is gone; new key decrypts cleanly.
	if _, _, err := execMv(t, "get", "OLD_KEY", "--password", testPassword); err == nil {
		t.Fatal("OLD_KEY still exists after mv")
	}
	got, _, err := execMv(t, "get", "NEW_KEY", "--password", testPassword)
	if err != nil || got != secretVal {
		t.Fatalf("get NEW_KEY = %q, %v; want %q", got, err, secretVal)
	}
	// Sibling key untouched.
	other, _, err := execMv(t, "get", "OTHER_KEY", "--password", testPassword)
	if err != nil || other != "untouched" {
		t.Fatalf("OTHER_KEY changed: %q, %v", other, err)
	}

	// Verify stored ciphertext is v2 and strictly bound to (default, NEW_KEY) AAD.
	key := deriveTestKey(t)
	secrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatal(err)
	}
	enc := secrets["NEW_KEY"]
	if !strings.HasPrefix(enc, crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected v2 ciphertext prefix, got %q", enc)
	}
	if strings.Contains(stderr, enc) {
		t.Fatalf("stderr leaked ciphertext: %q", stderr)
	}
	if _, err := crypto.DecryptSecret(key, enc, store.DefaultNamespace, "OLD_KEY"); err == nil {
		t.Fatal("new ciphertext decrypted under old key AAD — AAD not rebound")
	}
	plain, err := crypto.DecryptSecret(key, enc, store.DefaultNamespace, "NEW_KEY")
	if err != nil || string(plain) != secretVal {
		t.Fatalf("DecryptSecret(default, NEW_KEY) = %q, %v", plain, err)
	}

	// Named namespace rename via both `mv` and alias `rename`.
	if _, _, err := execMv(t, "set", "PROD_A", "-n", "prod", "--value", "prod-secret-val", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execMv(t, "mv", "PROD_A", "PROD_B", "-n", "prod", "--password", testPassword); err != nil {
		t.Fatalf("mv in named namespace failed: %v", err)
	}
	if _, _, err := execMv(t, "rename", "PROD_B", "PROD_C", "-n", "prod", "--password", testPassword); err != nil {
		t.Fatalf("rename alias in named namespace failed: %v", err)
	}

	got, _, err = execMv(t, "get", "PROD_C", "-n", "prod", "--password", testPassword)
	if err != nil || got != "prod-secret-val" {
		t.Fatalf("get PROD_C in prod = %q, %v", got, err)
	}
	for _, gone := range []string{"PROD_A", "PROD_B"} {
		if _, _, err := execMv(t, "get", gone, "-n", "prod", "--password", testPassword); err == nil {
			t.Fatalf("%s still exists in prod after rename", gone)
		}
	}
	prodSecrets, err := store.LoadNamespaceSecrets("prod")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.DecryptSecret(key, prodSecrets["PROD_C"], "prod", "PROD_B"); err == nil {
		t.Fatal("renamed ciphertext decrypted under old key AAD in prod")
	}
	if _, err := crypto.DecryptSecret(key, prodSecrets["PROD_C"], store.DefaultNamespace, "PROD_C"); err == nil {
		t.Fatal("renamed ciphertext decrypted under wrong namespace AAD")
	}
}

func TestMvCrossNamespace(t *testing.T) {
	setup(t)
	t.Cleanup(resetMvFlags)
	initVault(t)

	const val = "line1\nline2-utf8-🔐-cross-ns-secret"
	if _, _, err := execMv(t, "set", "DB_URL", "--value", val, "--password", testPassword); err != nil {
		t.Fatal(err)
	}

	// default -> prod (different key name)
	out, stderr, err := execMv(t, "mv", "DB_URL", "PROD_DB_URL", "--to-namespace", "prod", "--password", testPassword)
	if err != nil {
		t.Fatalf("default -> prod mv failed: %v", err)
	}
	if out != "" {
		t.Fatalf("expected empty stdout, got %q", out)
	}
	if strings.Contains(stderr, val) || strings.Contains(stderr, testPassword) {
		t.Fatalf("stderr leaked sensitive material: %q", stderr)
	}

	if _, _, err := execMv(t, "get", "DB_URL", "--password", testPassword); err == nil {
		t.Fatal("DB_URL still exists in default after cross-namespace move")
	}
	got, _, err := execMv(t, "get", "PROD_DB_URL", "-n", "prod", "--password", testPassword)
	if err != nil || got != val {
		t.Fatalf("get PROD_DB_URL in prod = %q, %v", got, err)
	}

	// Verify AAD strictly bound to (prod, PROD_DB_URL), not (default, DB_URL) or (default, PROD_DB_URL).
	key := deriveTestKey(t)
	prodSecrets, err := store.LoadNamespaceSecrets("prod")
	if err != nil {
		t.Fatal(err)
	}
	prodEnc := prodSecrets["PROD_DB_URL"]
	if !strings.HasPrefix(prodEnc, crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected v2 ciphertext in prod, got %q", prodEnc)
	}
	if _, err := crypto.DecryptSecret(key, prodEnc, store.DefaultNamespace, "DB_URL"); err == nil {
		t.Fatal("moved ciphertext decrypted under old (default, DB_URL) AAD")
	}
	if _, err := crypto.DecryptSecret(key, prodEnc, store.DefaultNamespace, "PROD_DB_URL"); err == nil {
		t.Fatal("moved ciphertext decrypted under wrong namespace AAD")
	}

	// prod -> dev (keeping same key name across different namespaces)
	if _, _, err := execMv(t, "mv", "PROD_DB_URL", "PROD_DB_URL", "-n", "prod", "--to-namespace", "dev", "--password", testPassword); err != nil {
		t.Fatalf("prod -> dev mv failed: %v", err)
	}
	if _, _, err := execMv(t, "get", "PROD_DB_URL", "-n", "prod", "--password", testPassword); err == nil {
		t.Fatal("PROD_DB_URL still exists in prod after move to dev")
	}
	got, _, err = execMv(t, "get", "PROD_DB_URL", "-n", "dev", "--password", testPassword)
	if err != nil || got != val {
		t.Fatalf("get PROD_DB_URL in dev = %q, %v", got, err)
	}

	// dev -> default
	if _, _, err := execMv(t, "mv", "PROD_DB_URL", "RESTORED_DB_URL", "-n", "dev", "--to-namespace", "default", "--password", testPassword); err != nil {
		t.Fatalf("dev -> default mv failed: %v", err)
	}
	if _, _, err := execMv(t, "get", "PROD_DB_URL", "-n", "dev", "--password", testPassword); err == nil {
		t.Fatal("PROD_DB_URL still exists in dev after move to default")
	}
	got, _, err = execMv(t, "get", "RESTORED_DB_URL", "--password", testPassword)
	if err != nil || got != val {
		t.Fatalf("get RESTORED_DB_URL in default = %q, %v", got, err)
	}
}

func TestMvUpgradesLegacyV1ToV2AAD(t *testing.T) {
	setup(t)
	t.Cleanup(resetMvFlags)
	initVault(t)

	key := deriveTestKey(t)
	legacySameVal := "legacy-v1-same-ns-secret"
	legacyCrossVal := "legacy-v1-cross-ns-secret"

	v1Same := encryptLegacyV1ForTest(t, key, []byte(legacySameVal))
	v1Cross := encryptLegacyV1ForTest(t, key, []byte(legacyCrossVal))
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"V1_SAME":  v1Same,
		"V1_CROSS": v1Cross,
	}); err != nil {
		t.Fatal(err)
	}

	// Confirm both start as FormatLegacyV1.
	for _, enc := range []string{v1Same, v1Cross} {
		format, err := crypto.ClassifyCiphertext(enc)
		if err != nil || format != crypto.FormatLegacyV1 {
			t.Fatalf("expected legacy v1 format, got %v, %v", format, err)
		}
	}

	// Same-namespace mv upgrades v1 -> v2 AAD.
	if _, _, err := execMv(t, "mv", "V1_SAME", "V2_SAME", "--password", testPassword); err != nil {
		t.Fatalf("mv legacy v1 same-ns failed: %v", err)
	}
	// Cross-namespace mv upgrades v1 -> v2 AAD.
	if _, _, err := execMv(t, "mv", "V1_CROSS", "V2_CROSS", "--to-namespace", "staging", "--password", testPassword); err != nil {
		t.Fatalf("mv legacy v1 cross-ns failed: %v", err)
	}

	defaultSecrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := defaultSecrets["V1_SAME"]; ok {
		t.Fatal("V1_SAME still present")
	}
	if _, ok := defaultSecrets["V1_CROSS"]; ok {
		t.Fatal("V1_CROSS still present")
	}
	format, err := crypto.ClassifyCiphertext(defaultSecrets["V2_SAME"])
	if err != nil || format != crypto.FormatV2 {
		t.Fatalf("V2_SAME format = %v, %v; want FormatV2", format, err)
	}
	if _, err := crypto.DecryptSecret(key, defaultSecrets["V2_SAME"], store.DefaultNamespace, "V1_SAME"); err == nil {
		t.Fatal("upgraded V2_SAME decrypted under old key AAD")
	}
	got, _, err := execMv(t, "get", "V2_SAME", "--password", testPassword)
	if err != nil || got != legacySameVal {
		t.Fatalf("get V2_SAME = %q, %v", got, err)
	}

	stagingSecrets, err := store.LoadNamespaceSecrets("staging")
	if err != nil {
		t.Fatal(err)
	}
	format, err = crypto.ClassifyCiphertext(stagingSecrets["V2_CROSS"])
	if err != nil || format != crypto.FormatV2 {
		t.Fatalf("V2_CROSS format = %v, %v; want FormatV2", format, err)
	}
	if _, err := crypto.DecryptSecret(key, stagingSecrets["V2_CROSS"], store.DefaultNamespace, "V1_CROSS"); err == nil {
		t.Fatal("upgraded V2_CROSS decrypted under old (default, V1_CROSS) AAD")
	}
	got, _, err = execMv(t, "get", "V2_CROSS", "-n", "staging", "--password", testPassword)
	if err != nil || got != legacyCrossVal {
		t.Fatalf("get V2_CROSS in staging = %q, %v", got, err)
	}
}

func TestMvConflictAndForce(t *testing.T) {
	setup(t)
	t.Cleanup(resetMvFlags)
	initVault(t)

	for _, args := range [][]string{
		{"set", "SRC", "--value", "src-val"},
		{"set", "DST", "--value", "dst-val"},
		{"set", "CROSS_SRC", "--value", "cross-src-val"},
		{"set", "CROSS_DST", "-n", "prod", "--value", "cross-dst-val"},
	} {
		if _, _, err := execMv(t, append(args, "--password", testPassword)...); err != nil {
			t.Fatal(err)
		}
	}

	// Same-namespace conflict rejected without --force; both untouched.
	if _, _, err := execMv(t, "mv", "SRC", "DST", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected conflict error, got %v", err)
	}
	gotSrc, _, err := execMv(t, "get", "SRC", "--password", testPassword)
	if err != nil || gotSrc != "src-val" {
		t.Fatalf("SRC modified on conflict: %q, %v", gotSrc, err)
	}
	gotDst, _, err := execMv(t, "get", "DST", "--password", testPassword)
	if err != nil || gotDst != "dst-val" {
		t.Fatalf("DST modified on conflict: %q, %v", gotDst, err)
	}

	// Same-namespace overwrite succeeds with --force.
	if _, _, err := execMv(t, "mv", "SRC", "DST", "--force", "--password", testPassword); err != nil {
		t.Fatalf("mv --force failed: %v", err)
	}
	if _, _, err := execMv(t, "get", "SRC", "--password", testPassword); err == nil {
		t.Fatal("SRC still exists after mv --force")
	}
	gotDst, _, err = execMv(t, "get", "DST", "--password", testPassword)
	if err != nil || gotDst != "src-val" {
		t.Fatalf("DST after --force = %q, %v; want src-val", gotDst, err)
	}

	// Cross-namespace conflict rejected without --force; both namespaces untouched.
	if _, _, err := execMv(t, "mv", "CROSS_SRC", "CROSS_DST", "--to-namespace", "prod", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected cross-namespace conflict error, got %v", err)
	}
	gotCrossSrc, _, err := execMv(t, "get", "CROSS_SRC", "--password", testPassword)
	if err != nil || gotCrossSrc != "cross-src-val" {
		t.Fatalf("CROSS_SRC modified on conflict: %q, %v", gotCrossSrc, err)
	}
	gotCrossDst, _, err := execMv(t, "get", "CROSS_DST", "-n", "prod", "--password", testPassword)
	if err != nil || gotCrossDst != "cross-dst-val" {
		t.Fatalf("CROSS_DST modified on conflict: %q, %v", gotCrossDst, err)
	}

	// Cross-namespace overwrite succeeds with -f shorthand.
	if _, _, err := execMv(t, "mv", "CROSS_SRC", "CROSS_DST", "--to-namespace", "prod", "-f", "--password", testPassword); err != nil {
		t.Fatalf("cross-namespace mv -f failed: %v", err)
	}
	if _, _, err := execMv(t, "get", "CROSS_SRC", "--password", testPassword); err == nil {
		t.Fatal("CROSS_SRC still exists after cross-namespace mv -f")
	}
	gotCrossDst, _, err = execMv(t, "get", "CROSS_DST", "-n", "prod", "--password", testPassword)
	if err != nil || gotCrossDst != "cross-src-val" {
		t.Fatalf("CROSS_DST after -f = %q, %v; want cross-src-val", gotCrossDst, err)
	}
}

func TestMvErrorsAndValidation(t *testing.T) {
	setup(t)
	t.Cleanup(resetMvFlags)

	// Uninitialized repo fails clearly.
	if _, _, err := execMv(t, "mv", "A", "B", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected uninitialized error, got %v", err)
	}

	initVault(t)
	if _, _, err := execMv(t, "set", "A", "--value", "val-a", "--password", testPassword); err != nil {
		t.Fatal(err)
	}

	// Validation errors happen before prompting for password.
	withFakePassword(t)

	// Identical source and destination.
	for _, args := range [][]string{
		{"mv", "A", "A"},
		{"mv", "A", "A", "-n", "prod"},
		{"mv", "A", "A", "-n", "prod", "--to-namespace", "prod"},
		{"mv", "A", "A", "--to-namespace", "default"},
	} {
		if _, _, err := execMv(t, args...); err == nil || !strings.Contains(err.Error(), "identical") {
			t.Errorf("%v: expected identical error, got %v", args, err)
		}
	}

	// Invalid --to-namespace (including explicit empty string).
	for _, badNS := range []string{"", "../escape", "Production", "con", "bad/ns"} {
		if _, _, err := execMv(t, "mv", "A", "B", "--to-namespace", badNS); err == nil || !strings.Contains(err.Error(), "invalid namespace") {
			t.Errorf("--to-namespace %q: expected invalid namespace error, got %v", badNS, err)
		}
	}

	// Empty key names rejected before authentication.
	if _, _, err := execMv(t, "mv", "", "B"); err == nil || !strings.Contains(err.Error(), "source key") {
		t.Fatalf("empty source key: got %v", err)
	}
	if _, _, err := execMv(t, "mv", "A", ""); err == nil || !strings.Contains(err.Error(), "destination key") {
		t.Fatalf("empty dest key: got %v", err)
	}

	// Wrong password fails and leaves vault unchanged.
	if _, _, err := execMv(t, "mv", "A", "B", "--password", "wrong"); err == nil || !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected incorrect password error, got %v", err)
	}
	got, _, err := execMv(t, "get", "A", "--password", testPassword)
	if err != nil || got != "val-a" {
		t.Fatalf("A changed after wrong password: %q, %v", got, err)
	}

	// Missing source key fails cleanly and does not create destination namespace file.
	if _, _, err := execMv(t, "mv", "MISSING", "B", "--to-namespace", "never-created", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "never-created.json")); !os.IsNotExist(err) {
		t.Fatalf("failed mv created destination namespace file: %v", err)
	}
}

func TestMvStrictV2Policy(t *testing.T) {
	t.Run("rejects_legacy_v1_secret_and_accepts_v2", func(t *testing.T) {
		for _, trigger := range strictV2Triggers() {
			t.Run(trigger.name, func(t *testing.T) {
				setup(t)
				t.Cleanup(resetMvFlags)
				initVault(t)

				key := deriveTestKey(t)
				v2Default, err := crypto.EncryptSecret(key, []byte("v2-secret-val"), store.DefaultNamespace, "V2_KEY")
				if err != nil {
					t.Fatal(err)
				}
				if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
					"V1_KEY": encryptLegacyV1ForTest(t, key, []byte("legacy-v1-val")),
					"V2_KEY": v2Default,
				}); err != nil {
					t.Fatal(err)
				}

				v2Prod, err := crypto.EncryptSecret(key, []byte("prod-existing-val"), "production", "PROD_EXISTING")
				if err != nil {
					t.Fatal(err)
				}
				if err := store.SaveNamespaceSecrets("production", map[string]string{
					"PROD_EXISTING": v2Prod,
				}); err != nil {
					t.Fatal(err)
				}

				trigger.apply(t)

				configPath := filepath.Join(".obscuro", "config.json")
				defaultPath := filepath.Join(".obscuro", "secrets.json")
				prodPath := filepath.Join(".obscuro", "namespaces", "production.json")
				origConfig := readFileBytes(t, configPath)
				origDefault := readFileBytes(t, defaultPath)
				origProd := readFileBytes(t, prodPath)

				// Same-namespace mv of legacy v1 secret must be rejected with zero disk writes.
				stdout, _, err := execMv(t, "mv", "V1_KEY", "V1_RENAMED", "--password", testPassword)
				assertLegacyV1Rejected(t, "mv same-ns legacy v1", err)
				if stdout != "" {
					t.Fatalf("expected empty stdout on rejected mv, got %q", stdout)
				}
				if !bytes.Equal(readFileBytes(t, defaultPath), origDefault) {
					t.Fatal("default secrets.json was modified after rejected same-ns mv")
				}

				// Cross-namespace mv of legacy v1 secret (new key and --force overwrite) must be rejected cleanly.
				stdout, _, err = execMv(t, "mv", "V1_KEY", "PROD_NEW", "--to-namespace", "production", "--password", testPassword)
				assertLegacyV1Rejected(t, "mv cross-ns legacy v1", err)
				if stdout != "" {
					t.Fatalf("expected empty stdout on rejected cross-ns mv, got %q", stdout)
				}

				stdout, _, err = execMv(t, "mv", "V1_KEY", "PROD_EXISTING", "--to-namespace", "production", "--force", "--password", testPassword)
				assertLegacyV1Rejected(t, "mv cross-ns legacy v1 --force", err)
				if stdout != "" {
					t.Fatalf("expected empty stdout on rejected cross-ns mv --force, got %q", stdout)
				}

				// Cross-namespace mv into a brand-new namespace must not create the namespace file.
				_, _, err = execMv(t, "mv", "V1_KEY", "NEW_KEY", "--to-namespace", "never-created", "--password", testPassword)
				assertLegacyV1Rejected(t, "mv cross-ns legacy v1 new namespace", err)
				if _, statErr := os.Stat(filepath.Join(".obscuro", "namespaces", "never-created.json")); !os.IsNotExist(statErr) {
					t.Fatalf("rejected mv created destination namespace file: %v", statErr)
				}

				for _, check := range []struct {
					path string
					want []byte
				}{
					{configPath, origConfig},
					{defaultPath, origDefault},
					{prodPath, origProd},
				} {
					if !bytes.Equal(readFileBytes(t, check.path), check.want) {
						t.Fatalf("%s was modified despite strict v2 rejection", check.path)
					}
				}

				// Moving v2 secrets still succeeds under strict v2 (same-ns and cross-ns).
				if _, _, err := execMv(t, "mv", "V2_KEY", "V2_RENAMED", "--password", testPassword); err != nil {
					t.Fatalf("mv same-ns v2 failed under strict v2: %v", err)
				}
				got, _, err := execMv(t, "get", "V2_RENAMED", "--password", testPassword)
				if err != nil || got != "v2-secret-val" {
					t.Fatalf("get V2_RENAMED = %q, %v; want v2-secret-val", got, err)
				}
				if _, _, err := execMv(t, "mv", "V2_RENAMED", "PROD_MOVED", "--to-namespace", "production", "--password", testPassword); err != nil {
					t.Fatalf("mv cross-ns v2 failed under strict v2: %v", err)
				}
				got, _, err = execMv(t, "get", "-n", "production", "PROD_MOVED", "--password", testPassword)
				if err != nil || got != "v2-secret-val" {
					t.Fatalf("get production PROD_MOVED = %q, %v; want v2-secret-val", got, err)
				}
			})
		}
	})

	t.Run("rejects_legacy_v1_verification_token", func(t *testing.T) {
		for _, trigger := range strictV2Triggers() {
			t.Run(trigger.name, func(t *testing.T) {
				setup(t)
				t.Cleanup(resetMvFlags)

				key, _ := seedLegacyVault(t, "")
				v2Secret, err := crypto.EncryptSecret(key, []byte("v2-val"), store.DefaultNamespace, "V2_KEY")
				if err != nil {
					t.Fatal(err)
				}
				if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
					"V2_KEY": v2Secret,
				}); err != nil {
					t.Fatal(err)
				}

				trigger.apply(t)

				configPath := filepath.Join(".obscuro", "config.json")
				defaultPath := filepath.Join(".obscuro", "secrets.json")
				origConfig := readFileBytes(t, configPath)
				origDefault := readFileBytes(t, defaultPath)

				_, _, err = execMv(t, "mv", "V2_KEY", "V2_MOVED", "--password", testPassword)
				assertLegacyV1Rejected(t, "mv legacy v1 verification_token", err)

				if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
					t.Fatal("config.json modified despite strict v2 rejection")
				}
				if !bytes.Equal(readFileBytes(t, defaultPath), origDefault) {
					t.Fatal("secrets.json modified despite strict v2 rejection")
				}
			})
		}
	})
}
