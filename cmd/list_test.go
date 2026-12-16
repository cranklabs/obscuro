package cmd

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/store"
)

func resetListFlags() {
	listJSON = false
	password = ""
	passwordFile = ""
	namespace = store.DefaultNamespace
	if f := listCmd.Flags().Lookup("json"); f != nil {
		f.Changed = false
	}
	for _, name := range []string{"namespace", "password", "password-file"} {
		if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
}

func execList(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetListFlags()
	return execCmd(t, args...)
}

func TestListEmptyNamespace_ScriptSafe(t *testing.T) {
	setup(t)
	t.Cleanup(resetListFlags)
	initVault(t)

	// Passwordless: any prompt attempt must fail, and wrong env password must not break listing.
	withFakePassword(t)
	t.Setenv("OBSCURO_PASSWORD", "wrong")

	// Empty default namespace.
	stdout, stderr, err := execList(t, "list")
	if err != nil {
		t.Fatalf("list on empty default namespace failed: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout for empty default namespace, got %q", stdout)
	}
	if !strings.Contains(stderr, "No secrets stored.") {
		t.Fatalf("expected stderr hint 'No secrets stored.', got %q", stderr)
	}

	// Absent named namespace (-n prod).
	stdout, stderr, err = execList(t, "list", "-n", "prod")
	if err != nil {
		t.Fatalf("list -n prod on empty/absent namespace failed: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout for empty prod namespace, got %q", stdout)
	}
	if !strings.Contains(stderr, "No secrets stored.") {
		t.Fatalf("expected stderr hint 'No secrets stored.' for -n prod, got %q", stderr)
	}

	// Explicitly saved empty named namespace.
	if err := store.SaveNamespaceSecrets("prod", map[string]string{}); err != nil {
		t.Fatalf("SaveNamespaceSecrets: %v", err)
	}
	stdout, stderr, err = execList(t, "list", "-n", "prod")
	if err != nil {
		t.Fatalf("list -n prod on empty file failed: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout for empty prod file, got %q", stdout)
	}
	if !strings.Contains(stderr, "No secrets stored.") {
		t.Fatalf("expected stderr hint 'No secrets stored.', got %q", stderr)
	}
}

func TestListPopulatedNamespace_SortedLines(t *testing.T) {
	setup(t)
	t.Cleanup(resetListFlags)
	initVault(t)

	// Unparseable ciphertexts prove list never decrypts values.
	if err := store.SaveNamespaceSecrets("default", map[string]string{
		"ZEBRA": "not-valid-ciphertext",
		"ALPHA": "not-valid-ciphertext",
		"BETA":  "not-valid-ciphertext",
	}); err != nil {
		t.Fatalf("SaveNamespaceSecrets default: %v", err)
	}
	if err := store.SaveNamespaceSecrets("prod", map[string]string{
		"PROD_Z": "not-valid-ciphertext",
		"PROD_A": "not-valid-ciphertext",
	}); err != nil {
		t.Fatalf("SaveNamespaceSecrets prod: %v", err)
	}

	withFakePassword(t)
	t.Setenv("OBSCURO_PASSWORD", "wrong")

	stdout, stderr, err := execList(t, "list")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if stdout != "ALPHA\nBETA\nZEBRA\n" {
		t.Fatalf("default list stdout = %q, want %q", stdout, "ALPHA\nBETA\nZEBRA\n")
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for populated list, got %q", stderr)
	}

	stdout, stderr, err = execList(t, "list", "-n", "prod")
	if err != nil {
		t.Fatalf("list -n prod failed: %v", err)
	}
	if stdout != "PROD_A\nPROD_Z\n" {
		t.Fatalf("prod list stdout = %q, want %q", stdout, "PROD_A\nPROD_Z\n")
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for populated prod list, got %q", stderr)
	}
}

func TestListJSON_BeforeInit(t *testing.T) {
	setup(t)
	t.Cleanup(resetListFlags)

	stdout, _, err := execList(t, "list", "--json")
	if err == nil {
		t.Fatal("expected error when vault is not initialized")
	}
	if !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected 'not initialized' error, got %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout on error, got %q", stdout)
	}
}

func TestListJSON_EmptyAndPopulatedAndNamespaces(t *testing.T) {
	setup(t)
	t.Cleanup(resetListFlags)
	initVault(t)

	// Passwordless: any prompt attempt must fail, and wrong env password must not break listing.
	withFakePassword(t)
	t.Setenv("OBSCURO_PASSWORD", "wrong")

	// Empty default namespace must emit [] (never null) and nothing on stderr.
	stdout, stderr, err := execList(t, "list", "--json")
	if err != nil {
		t.Fatalf("list --json on empty default failed: %v", err)
	}
	if stdout != "[]\n" {
		t.Fatalf("empty default list --json = %q, want %q", stdout, "[]\n")
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for empty list --json, got %q", stderr)
	}

	// Empty named namespace must emit [] (never null) and nothing on stderr.
	stdout, stderr, err = execList(t, "list", "--json", "-n", "prod")
	if err != nil {
		t.Fatalf("list --json -n prod on empty namespace failed: %v", err)
	}
	if stdout != "[]\n" {
		t.Fatalf("empty prod list --json = %q, want %q", stdout, "[]\n")
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for empty prod list --json, got %q", stderr)
	}

	// Populate default and prod with unparseable ciphertexts to prove passwordless behavior.
	if err := store.SaveNamespaceSecrets("default", map[string]string{
		"BETA":  "not-valid-ciphertext",
		"ALPHA": "not-valid-ciphertext",
	}); err != nil {
		t.Fatalf("SaveNamespaceSecrets default: %v", err)
	}
	if err := store.SaveNamespaceSecrets("prod", map[string]string{
		"DB_URL":  "not-valid-ciphertext",
		"API_KEY": "not-valid-ciphertext",
		"SECRET":  "not-valid-ciphertext",
	}); err != nil {
		t.Fatalf("SaveNamespaceSecrets prod: %v", err)
	}

	stdout, stderr, err = execList(t, "list", "--json")
	if err != nil {
		t.Fatalf("list --json on populated default failed: %v", err)
	}
	if stdout != "[\"ALPHA\",\"BETA\"]\n" {
		t.Fatalf("populated default list --json = %q, want %q", stdout, "[\"ALPHA\",\"BETA\"]\n")
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for populated list --json, got %q", stderr)
	}

	stdout, stderr, err = execList(t, "list", "-n", "prod", "--json")
	if err != nil {
		t.Fatalf("list -n prod --json failed: %v", err)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for populated prod list --json, got %q", stderr)
	}
	var parsed []string
	if err := json.Unmarshal([]byte(stdout), &parsed); err != nil {
		t.Fatalf("invalid JSON %q: %v", stdout, err)
	}
	wantProd := []string{"API_KEY", "DB_URL", "SECRET"}
	if !reflect.DeepEqual(parsed, wantProd) {
		t.Fatalf("parsed prod keys = %v, want %v (raw: %q)", parsed, wantProd, stdout)
	}

	// Removing all secrets in prod returns [] again.
	if err := store.SaveNamespaceSecrets("prod", map[string]string{}); err != nil {
		t.Fatalf("SaveNamespaceSecrets prod empty: %v", err)
	}
	stdout, stderr, err = execList(t, "list", "-n", "prod", "--json")
	if err != nil {
		t.Fatalf("list -n prod --json after emptying failed: %v", err)
	}
	if stdout != "[]\n" {
		t.Fatalf("emptied prod list --json = %q, want %q", stdout, "[]\n")
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr after emptying prod, got %q", stderr)
	}
}
