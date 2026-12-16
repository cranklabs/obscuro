package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/store"
)

func TestNamespaceSecretCommands(t *testing.T) {
	setup(t)
	initVault(t)
	cfgBefore, err := os.ReadFile(filepath.Join(".obscuro", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"default", "production", "staging"} {
		if _, _, err := execCmd(t, "set", "API_KEY", "-n", ns, "--password", testPassword, "--value", ns+"-value"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := execCmd(t, "set", "DEFAULT_ONLY", "--value", "default-only", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"default", "production", "staging"} {
		out, _, err := execCmd(t, "--namespace", ns, "get", "API_KEY", "--password", testPassword)
		if err != nil || out != ns+"-value" {
			t.Fatalf("get in %s = %q, %v", ns, out, err)
		}
	}
	// Omitting --namespace after a named operation still selects default.
	out, _, err := execCmd(t, "get", "API_KEY", "--password", testPassword)
	if err != nil || out != "default-value" {
		t.Fatalf("implicit default get = %q, %v", out, err)
	}
	out, _, err = execCmd(t, "list", "-n", "production", "--password", "wrong")
	if err != nil || out != "API_KEY\n" {
		t.Fatalf("names-only list = %q, %v", out, err)
	}
	if _, _, err := execCmd(t, "get", "DEFAULT_ONLY", "-n", "production", "--password", testPassword); err == nil {
		t.Fatal("get must not inherit default secrets")
	}
	if _, _, err := execCmd(t, "edit", "DEFAULT_ONLY", "-n", "production", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "not found in namespace 'production'") {
		t.Fatalf("edit must not inherit default secrets: %v", err)
	}
	if _, _, err := execCmd(t, "set", "API_KEY", "-n", "production", "--password", testPassword, "--value", "updated"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execCmd(t, "rm", "API_KEY", "-n", "production", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := execCmd(t, "list", "-n", "production")
	if err != nil || out != "" {
		t.Fatalf("list after remove = %q, %v", out, err)
	}
	if !strings.Contains(stderr, "No secrets stored.") {
		t.Fatalf("expected stderr hint after remove, got %q", stderr)
	}
	for _, ns := range []string{"default", "staging"} {
		out, _, err := execCmd(t, "get", "API_KEY", "-n", ns, "--password", testPassword)
		if err != nil || out != ns+"-value" {
			t.Fatalf("production mutations affected %s: %q, %v", ns, out, err)
		}
	}
	cfgAfter, err := os.ReadFile(filepath.Join(".obscuro", "config.json"))
	if err != nil || string(cfgAfter) != string(cfgBefore) {
		t.Fatalf("namespace operations changed vault configuration: %v", err)
	}
}

func TestNamespaceInjectIsolation(t *testing.T) {
	setup(t)
	initVault(t)
	for _, args := range [][]string{
		{"set", "API_KEY", "--value", "default-key"},
		{"set", "DEFAULT_ONLY", "--value", "must-not-inject"},
		{"set", "API_KEY", "--value", "prod-key", "-n", "production"},
	} {
		if _, _, err := execCmd(t, append(args, "--password", testPassword)...); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	rootCmd.SetIn(strings.NewReader("__API_KEY__ __DEFAULT_ONLY__"))
	out, stderr, err := execCmd(t, "inject", "-n", "production", "--password", testPassword)
	if err != nil || out != "prod-key __DEFAULT_ONLY__" || !strings.Contains(stderr, "unresolved placeholders: DEFAULT_ONLY") {
		t.Fatalf("namespaced inject: %q, %q, %v", out, stderr, err)
	}
	rootCmd.SetIn(strings.NewReader("__API_KEY__ __DEFAULT_ONLY__"))
	out, _, err = execCmd(t, "inject", "-n", "production", "--password", testPassword, "--strict")
	if err == nil || out != "" {
		t.Fatalf("strict inject must fail without output: %q, %v", out, err)
	}
	injectStrict = false
	rootCmd.SetIn(strings.NewReader("__API_KEY__"))
	out, _, err = execCmd(t, "inject", "-n", "missing", "--password", testPassword, "--strict")
	if err == nil || out != "" {
		t.Fatalf("absent namespace must not fall back: %q, %v", out, err)
	}
}

func TestNamespaceList(t *testing.T) {
	setup(t)
	if _, _, err := execCmd(t, "namespace", "list"); err == nil {
		t.Fatal("namespace list must require vault initialization")
	}
	initVault(t)
	out, _, err := execCmd(t, "namespace", "list")
	if err != nil || out != "default\n" {
		t.Fatalf("empty namespace list = %q, %v", out, err)
	}
	for _, ns := range []string{"staging", "production"} {
		// Invalid ciphertext is fine: namespace listing never decrypts values.
		if err := store.SaveNamespaceSecrets(ns, map[string]string{"KEY": "!!!"}); err != nil {
			t.Fatal(err)
		}
	}
	password = ""
	t.Setenv("OBSCURO_PASSWORD", "wrong")
	out, _, err = execCmd(t, "namespaces", "list")
	if err != nil || out != "default\nproduction\nstaging\n" {
		t.Fatalf("sorted namespace list = %q, %v", out, err)
	}
}

func TestInvalidNamespaceRejectedBeforeInputOrAuthentication(t *testing.T) {
	setup(t)
	withFakePassword(t) // Any attempted prompt fails this test.
	for _, args := range [][]string{
		{"set", "KEY", "--value", "value"}, {"get", "KEY"}, {"edit", "KEY"},
		{"remove", "KEY"}, {"list"}, {"inject"}, {"import", "missing.env"},
	} {
		for _, ns := range []string{"", "../escape", "Production"} {
			_, _, err := execCmd(t, append(args, "--namespace", ns)...)
			if err == nil || !strings.Contains(err.Error(), "invalid namespace") {
				t.Errorf("%v with namespace %q: %v", args, ns, err)
			}
		}
	}
	for _, ns := range []string{"", "../escape", "Production"} {
		_, _, err := execCmd(t, "run", "--namespace", ns, "--", "unused-command")
		if err == nil || !strings.Contains(err.Error(), "invalid namespace") {
			t.Errorf("run with namespace %q: %v", ns, err)
		}
	}
}

func TestNamespaceWrongPasswordDoesNotWrite(t *testing.T) {
	setup(t)
	initVault(t)
	if _, _, err := execCmd(t, "set", "KEY", "-n", "production", "--password", "wrong", "--value", "value"); err == nil || !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected password verification error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces")); !os.IsNotExist(err) {
		t.Fatalf("failed authentication created namespace: %v", err)
	}
}

func resetNamespaceFlags() {
	namespaceListJSON = false
	namespaceDeleteForce = false
	password = ""
	passwordFile = ""
	namespace = store.DefaultNamespace
	if f := namespaceListCmd.Flags().Lookup("json"); f != nil {
		f.Changed = false
	}
	if f := namespaceDeleteCmd.Flags().Lookup("force"); f != nil {
		f.Changed = false
	}
	for _, name := range []string{"namespace", "password", "password-file"} {
		if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
}

func execNamespace(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetNamespaceFlags()
	return execCmd(t, args...)
}

func TestNamespaceListJSON(t *testing.T) {
	setup(t)
	t.Cleanup(resetNamespaceFlags)

	if _, _, err := execNamespace(t, "namespace", "list", "--json"); err == nil {
		t.Fatal("namespace list --json must require vault initialization")
	}

	initVault(t)
	// Passwordless: any prompt attempt must fail, and wrong env password must not break listing.
	withFakePassword(t)
	t.Setenv("OBSCURO_PASSWORD", "wrong")

	out, _, err := execNamespace(t, "namespace", "list", "--json")
	if err != nil {
		t.Fatalf("namespace list --json on fresh vault: %v", err)
	}
	if out != "[\"default\"]\n" {
		t.Fatalf("fresh vault JSON = %q, want %q", out, "[\"default\"]\n")
	}

	for _, ns := range []string{"staging", "production", "alpha"} {
		// Unparseable ciphertext proves --json never decrypts secrets.
		if err := store.SaveNamespaceSecrets(ns, map[string]string{"KEY": "not-valid-ciphertext"}); err != nil {
			t.Fatal(err)
		}
	}

	out, _, err = execNamespace(t, "namespaces", "list", "--json")
	if err != nil {
		t.Fatalf("namespaces list --json: %v", err)
	}
	var parsed []string
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON %q: %v", out, err)
	}
	want := []string{"alpha", "default", "production", "staging"}
	if !reflect.DeepEqual(parsed, want) {
		t.Fatalf("parsed JSON = %v, want %v (raw: %q)", parsed, want, out)
	}

	// Deleting a namespace removes it from --json output.
	if _, _, err := execNamespace(t, "namespace", "delete", "production", "--force", "--password", testPassword); err != nil {
		t.Fatalf("namespace delete production --force: %v", err)
	}
	out, _, err = execNamespace(t, "namespace", "list", "--json")
	if err != nil {
		t.Fatalf("namespace list --json after delete: %v", err)
	}
	parsed = nil
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON after delete %q: %v", out, err)
	}
	wantAfter := []string{"alpha", "default", "staging"}
	if !reflect.DeepEqual(parsed, wantAfter) {
		t.Fatalf("parsed JSON after delete = %v, want %v", parsed, wantAfter)
	}
}

func TestNamespaceDelete(t *testing.T) {
	setup(t)
	t.Cleanup(resetNamespaceFlags)

	// Uninitialized repo fails clearly.
	if _, _, err := execNamespace(t, "namespace", "delete", "staging", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected uninitialized error, got %v", err)
	}

	initVault(t)
	if _, _, err := execNamespace(t, "set", "DEF_KEY", "--value", "def-val", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execNamespace(t, "set", "STAGE_KEY", "-n", "staging", "--value", "stage-val", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execNamespace(t, "set", "PROD_1", "-n", "production", "--value", "p1", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execNamespace(t, "set", "PROD_2", "-n", "production", "--value", "p2", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execNamespace(t, "set", "SINGLE", "-n", "onekey", "--value", "v1", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("emptyns", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("emptyns2", map[string]string{}); err != nil {
		t.Fatal(err)
	}

	cfgBefore, err := os.ReadFile(filepath.Join(".obscuro", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defaultBefore, err := os.ReadFile(filepath.Join(".obscuro", "secrets.json"))
	if err != nil {
		t.Fatal(err)
	}
	stagingBefore, err := os.ReadFile(filepath.Join(".obscuro", "namespaces", "staging.json"))
	if err != nil {
		t.Fatal(err)
	}

	// Reject invalid names and "default" before prompting for password.
	withFakePassword(t)
	for _, bad := range []string{"", "../escape", "Production", "con"} {
		if _, _, err := execNamespace(t, "namespace", "delete", bad); err == nil || !strings.Contains(err.Error(), "invalid namespace") {
			t.Errorf("delete invalid namespace %q: got %v", bad, err)
		}
	}
	if _, _, err := execNamespace(t, "namespace", "delete", "default"); err == nil || !strings.Contains(err.Error(), "cannot delete the default namespace") {
		t.Fatalf("delete default: got %v", err)
	}

	// Requires authentication: wrong password fails and does not delete.
	if _, _, err := execNamespace(t, "namespace", "delete", "emptyns", "--password", "wrong"); err == nil || !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("wrong password delete: got %v", err)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "emptyns.json")); err != nil {
		t.Fatalf("emptyns.json removed on wrong password: %v", err)
	}

	// Non-existent namespace fails clearly.
	if _, _, err := execNamespace(t, "namespace", "delete", "does-not-exist", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "namespace not found") {
		t.Fatalf("missing namespace delete: got %v", err)
	}

	// Non-empty namespaces rejected without --force (singular and plural counts).
	if _, _, err := execNamespace(t, "namespace", "delete", "onekey", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "1 secret") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("non-empty 1-secret delete: got %v", err)
	}
	if _, _, err := execNamespace(t, "namespace", "delete", "production", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "2 secrets") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("non-empty 2-secret delete: got %v", err)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "production.json")); err != nil {
		t.Fatalf("production.json deleted without --force: %v", err)
	}

	// Empty namespace deletes cleanly without --force.
	out, stderr, err := execNamespace(t, "namespace", "delete", "emptyns", "--password", testPassword)
	if err != nil {
		t.Fatalf("delete empty namespace failed: %v", err)
	}
	if out != "" || !strings.Contains(stderr, "emptyns") {
		t.Fatalf("unexpected delete output: stdout=%q stderr=%q", out, stderr)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "emptyns.json")); !os.IsNotExist(err) {
		t.Fatalf("emptyns.json still exists: %v", err)
	}

	// Alias `rm` deletes empty namespace without --force.
	if _, _, err := execNamespace(t, "namespace", "rm", "emptyns2", "--password", testPassword); err != nil {
		t.Fatalf("namespace rm failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "emptyns2.json")); !os.IsNotExist(err) {
		t.Fatalf("emptyns2.json still exists after rm: %v", err)
	}

	// Non-empty namespace deletes with --force.
	out, stderr, err = execNamespace(t, "namespace", "delete", "production", "--force", "--password", testPassword)
	if err != nil {
		t.Fatalf("delete production --force failed: %v", err)
	}
	if out != "" || !strings.Contains(stderr, "production") {
		t.Fatalf("unexpected force delete output: stdout=%q stderr=%q", out, stderr)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "production.json")); !os.IsNotExist(err) {
		t.Fatalf("production.json still exists after --force: %v", err)
	}

	// Alias `remove` with `-f` shorthand deletes non-empty namespace.
	if _, _, err := execNamespace(t, "namespace", "remove", "onekey", "-f", "--password", testPassword); err != nil {
		t.Fatalf("namespace remove -f failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "onekey.json")); !os.IsNotExist(err) {
		t.Fatalf("onekey.json still exists after remove -f: %v", err)
	}

	// config.json, default secrets.json, and staging.json remain byte-for-byte untouched.
	for path, before := range map[string][]byte{
		filepath.Join(".obscuro", "config.json"):                cfgBefore,
		filepath.Join(".obscuro", "secrets.json"):               defaultBefore,
		filepath.Join(".obscuro", "namespaces", "staging.json"): stagingBefore,
	} {
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Errorf("%s modified by namespace delete", path)
		}
	}
}
