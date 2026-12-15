package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestValidateNamespace(t *testing.T) {
	for _, name := range []string{DefaultNamespace, "production", "staging-2", "team_a", "123", strings.Repeat("a", 63)} {
		if err := ValidateNamespace(name); err != nil {
			t.Errorf("valid namespace %q: %v", name, err)
		}
	}
	for _, name := range []string{"", ".", "..", "../outside", "/absolute", `a\b`, "prod/dev", "Production", "a b", "a.json", "-prod", "_prod", "con", "nul", "com1", "lpt9", strings.Repeat("a", 64)} {
		if err := ValidateNamespace(name); err == nil {
			t.Errorf("invalid namespace %q accepted", name)
		}
	}
}

func TestNamespaceSecretsIsolationAndLegacyCompatibility(t *testing.T) {
	setup(t)
	if err := Init([]byte("0123456789abcdef"), "token"); err != nil {
		t.Fatal(err)
	}
	if err := SaveSecrets(map[string]string{"KEY": "legacy", "DEFAULT_ONLY": "default"}); err != nil {
		t.Fatal(err)
	}
	dir, _ := Dir()
	legacyBefore, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	if err != nil {
		t.Fatal(err)
	}
	for namespace, value := range map[string]string{"production": "prod", "staging": "stage"} {
		if err := SaveNamespaceSecrets(namespace, map[string]string{"KEY": value}); err != nil {
			t.Fatal(err)
		}
	}
	for namespace, value := range map[string]string{DefaultNamespace: "legacy", "production": "prod", "staging": "stage"} {
		secrets, err := LoadNamespaceSecrets(namespace)
		if err != nil {
			t.Fatal(err)
		}
		if secrets["KEY"] != value {
			t.Errorf("%s KEY = %q, want %q", namespace, secrets["KEY"], value)
		}
		if namespace != DefaultNamespace && len(secrets) != 1 {
			t.Errorf("%s inherited secrets: %v", namespace, secrets)
		}
	}
	if err := DeleteNamespaceSecret("production", "KEY"); err != nil {
		t.Fatal(err)
	}
	prod, err := LoadNamespaceSecrets("production")
	if err != nil || len(prod) != 0 {
		t.Fatalf("production after delete: %v, %v", prod, err)
	}
	if err := DeleteNamespaceSecret("production", "DEFAULT_ONLY"); err == nil {
		t.Fatal("delete must not fall back to the default namespace")
	}
	legacyAfter, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(legacyAfter) != string(legacyBefore) {
		t.Fatal("named namespace operations changed legacy secrets.json")
	}
	if err := SaveNamespaceSecrets(DefaultNamespace, map[string]string{"NEW": "value"}); err != nil {
		t.Fatal(err)
	}
	legacy, err := LoadSecrets()
	if err != nil || legacy["NEW"] != "value" {
		t.Fatalf("default namespace not readable through legacy API: %v, %v", legacy, err)
	}
}

func TestMissingNamespaceReadsDoNotCreateFiles(t *testing.T) {
	setup(t)
	if err := Init([]byte("0123456789abcdef"), "token"); err != nil {
		t.Fatal(err)
	}
	secrets, err := LoadNamespaceSecrets("missing")
	if err != nil || len(secrets) != 0 || secrets == nil {
		t.Fatalf("missing namespace: %v, %v", secrets, err)
	}
	if err := DeleteNamespaceSecret("missing", "KEY"); err == nil {
		t.Fatal("expected error for missing key")
	}
	dir, _ := Dir()
	if _, err := os.Stat(filepath.Join(dir, namespacesDir)); !os.IsNotExist(err) {
		t.Fatalf("reading absent namespace created a directory: %v", err)
	}
	names, err := ListNamespaces()
	if err != nil || !reflect.DeepEqual(names, []string{DefaultNamespace}) {
		t.Fatalf("namespaces = %v, %v", names, err)
	}
}

func TestNamespaceFilesPermissionsAndSortedKeys(t *testing.T) {
	setup(t)
	if err := Init([]byte("0123456789abcdef"), "token"); err != nil {
		t.Fatal(err)
	}
	if err := SaveNamespaceSecrets("production", map[string]string{"Z": "last", "A": "first"}); err != nil {
		t.Fatal(err)
	}
	dir, _ := Dir()
	p := filepath.Join(dir, namespacesDir, "production.json")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(string(data), `"A"`) > strings.Index(string(data), `"Z"`) {
		t.Fatalf("keys not sorted: %s", data)
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{filepath.Dir(p): 0o700, p: 0o600} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != mode {
				t.Errorf("%s permissions = %o, want %o", path, info.Mode().Perm(), mode)
			}
		}
	}
}

func TestListNamespacesSortedAndFiltersUnrelatedFiles(t *testing.T) {
	setup(t)
	if err := Init([]byte("0123456789abcdef"), "token"); err != nil {
		t.Fatal(err)
	}
	for _, namespace := range []string{"staging", "production", "alpha"} {
		if err := SaveNamespaceSecrets(namespace, nil); err != nil {
			t.Fatal(err)
		}
	}
	dir, _ := Dir()
	for _, name := range []string{"production.json.tmp", "README", "Invalid.json", "default.json"} {
		if err := os.WriteFile(filepath.Join(dir, namespacesDir, name), []byte("ignored"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, namespacesDir, "directory.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	names, err := ListNamespaces()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alpha", "default", "production", "staging"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("ListNamespaces = %v, want %v", names, want)
	}
}

func TestNamespaceStoreRejectsInvalidNames(t *testing.T) {
	setup(t)
	for _, name := range []string{"", "../outside", `..\outside`, "Production"} {
		if _, err := LoadNamespaceSecrets(name); err == nil {
			t.Errorf("LoadNamespaceSecrets(%q) succeeded", name)
		}
		if err := SaveNamespaceSecrets(name, map[string]string{"KEY": "value"}); err == nil {
			t.Errorf("SaveNamespaceSecrets(%q) succeeded", name)
		}
		if err := DeleteNamespaceSecret(name, "KEY"); err == nil {
			t.Errorf("DeleteNamespaceSecret(%q) succeeded", name)
		}
	}
}

func TestNamespaceCorruptJSONAndNullMap(t *testing.T) {
	setup(t)
	if err := Init([]byte("0123456789abcdef"), "token"); err != nil {
		t.Fatal(err)
	}
	if err := SaveNamespaceSecrets("production", nil); err != nil {
		t.Fatal(err)
	}
	p, _ := namespaceSecretsPath("production")
	if err := os.WriteFile(p, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNamespaceSecrets("production"); err == nil || !strings.Contains(err.Error(), "parsing secrets") {
		t.Fatalf("expected parse error, got %v", err)
	}
	if err := os.WriteFile(p, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := LoadNamespaceSecrets("production")
	if err != nil || secrets == nil {
		t.Fatalf("null JSON should load as a writable empty map: %v, %v", secrets, err)
	}
}

func TestNamespacesResolveFromSubdirectory(t *testing.T) {
	setup(t)
	if err := Init([]byte("0123456789abcdef"), "token"); err != nil {
		t.Fatal(err)
	}
	dir, _ := Dir()
	sub := filepath.Join(filepath.Dir(dir), "deep", "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(sub); err != nil {
		t.Fatal(err)
	}
	ResetRoot()
	if err := SaveNamespaceSecrets("production", map[string]string{"KEY": "value"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, namespacesDir, "production.json")); err != nil {
		t.Fatalf("namespace not stored at repo root: %v", err)
	}
}

func TestNamespaceExistsAndDelete(t *testing.T) {
	setup(t)

	// Uninitialized repo: default does not exist yet.
	exists, err := NamespaceExists(DefaultNamespace)
	if err != nil || exists {
		t.Fatalf("NamespaceExists(default) pre-init = %v, %v; want false, nil", exists, err)
	}

	if err := Init([]byte("0123456789abcdef"), "token"); err != nil {
		t.Fatal(err)
	}
	if err := SaveSecrets(map[string]string{"DEFAULT_KEY": "def"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveNamespaceSecrets("production", map[string]string{"PROD_KEY": "prod"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveNamespaceSecrets("staging", map[string]string{"STAGE_KEY": "stage"}); err != nil {
		t.Fatal(err)
	}

	// Capture config.json, secrets.json, and staging.json bytes to verify isolation.
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	cfgBefore, err := os.ReadFile(filepath.Join(dir, ConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	defaultBefore, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	if err != nil {
		t.Fatal(err)
	}
	stagingBefore, err := os.ReadFile(filepath.Join(dir, namespacesDir, "staging.json"))
	if err != nil {
		t.Fatal(err)
	}

	for ns, want := range map[string]bool{
		DefaultNamespace: true,
		"production":     true,
		"staging":        true,
		"missing":        false,
	} {
		got, err := NamespaceExists(ns)
		if err != nil || got != want {
			t.Errorf("NamespaceExists(%q) = %v, %v; want %v, nil", ns, got, err, want)
		}
	}

	// Reject invalid namespace names in both helpers.
	for _, bad := range []string{"", "../outside", "Production", "con"} {
		if _, err := NamespaceExists(bad); err == nil {
			t.Errorf("NamespaceExists(%q) succeeded", bad)
		}
		if err := DeleteNamespace(bad); err == nil {
			t.Errorf("DeleteNamespace(%q) succeeded", bad)
		}
	}

	// Reject deleting default namespace.
	if err := DeleteNamespace(DefaultNamespace); err == nil || !strings.Contains(err.Error(), "cannot delete the default namespace") {
		t.Fatalf("DeleteNamespace(default) = %v; want default-rejection error", err)
	}

	// Missing namespace returns ErrNamespaceNotFound.
	if err := DeleteNamespace("missing"); !errors.Is(err, ErrNamespaceNotFound) {
		t.Fatalf("DeleteNamespace(missing) = %v; want ErrNamespaceNotFound", err)
	}

	// A directory named like a namespace file is not a valid namespace and must not be removed.
	fakeDir := filepath.Join(dir, namespacesDir, "fakedir.json")
	if err := os.Mkdir(fakeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if exists, err := NamespaceExists("fakedir"); err != nil || exists {
		t.Fatalf("NamespaceExists(fakedir) = %v, %v; want false, nil", exists, err)
	}
	if err := DeleteNamespace("fakedir"); !errors.Is(err, ErrNamespaceNotFound) {
		t.Fatalf("DeleteNamespace(fakedir) = %v; want ErrNamespaceNotFound", err)
	}
	if info, err := os.Stat(fakeDir); err != nil || !info.IsDir() {
		t.Fatalf("DeleteNamespace removed or altered unrelated directory: %v", err)
	}

	// Delete production cleanly.
	if err := DeleteNamespace("production"); err != nil {
		t.Fatalf("DeleteNamespace(production): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, namespacesDir, "production.json")); !os.IsNotExist(err) {
		t.Fatalf("production.json still exists after delete: %v", err)
	}
	if exists, err := NamespaceExists("production"); err != nil || exists {
		t.Fatalf("NamespaceExists(production) after delete = %v, %v", exists, err)
	}
	// Deleting a second time returns ErrNamespaceNotFound.
	if err := DeleteNamespace("production"); !errors.Is(err, ErrNamespaceNotFound) {
		t.Fatalf("second DeleteNamespace(production) = %v; want ErrNamespaceNotFound", err)
	}

	names, err := ListNamespaces()
	if err != nil || !reflect.DeepEqual(names, []string{DefaultNamespace, "staging"}) {
		t.Fatalf("ListNamespaces after delete = %v, %v", names, err)
	}

	// Verify config.json, secrets.json, and staging.json are untouched.
	for path, before := range map[string][]byte{
		filepath.Join(dir, ConfigFile):                    cfgBefore,
		filepath.Join(dir, SecretsFile):                   defaultBefore,
		filepath.Join(dir, namespacesDir, "staging.json"): stagingBefore,
	} {
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Errorf("%s modified by DeleteNamespace", path)
		}
	}
}
