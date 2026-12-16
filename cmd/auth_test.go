package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/keychain"
	"github.com/guneet-xyz/obscuro/internal/pwfile"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// setIsolatedXDG points the managed pwfile backend at a fresh per-test
// directory so tests never touch the user's real ~/.config or %AppData%.
func setIsolatedXDG(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", dir)
	} else {
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
	return dir
}

func TestAuthClear_FileBackend_DeletesFileAndResetsConfig(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	setIsolatedXDG(t)
	initVault(t)
	t.Setenv("OBSCURO_PASSWORD", "")

	if _, stderr, err := execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "secret-val"); err != nil {
		t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
	}
	password = ""
	passwordFile = ""

	withFakeBackendProbes(t, []BackendStatus{
		{Kind: BackendKeychain, Name: "OS keychain", Available: true, Reason: "ready"},
		{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
	})
	withFakePassword(t, testPassword)

	if _, stderr, err := execCmd(t, "auth", "store", "--backend=file"); err != nil {
		t.Fatalf("auth store --backend=file failed: %v\nstderr: %s", err, stderr)
	}
	authBackend = ""

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.PasswordBackend != "file" {
		t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "file", cfg.PasswordBackend)
	}
	if !pwfile.Exists(cfg.Salt) {
		t.Fatal("expected managed password file to exist after auth store --backend=file")
	}

	pwPath, err := pwfile.Path(cfg.Salt)
	if err != nil {
		t.Fatalf("pwfile.Path: %v", err)
	}

	// Confirm vault currently auto-unlocks non-interactively via the managed file.
	origPrompt := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		return "", fmt.Errorf("cannot open terminal for password prompt: no tty")
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	stdout, _, err := execCmd(t, "get", "API_KEY")
	if err != nil {
		t.Fatalf("expected auto-unlock via file backend before auth clear, got error: %v", err)
	}
	if stdout != "secret-val" {
		t.Fatalf("expected 'secret-val', got %q", stdout)
	}

	// Now clear stored credentials.
	_, stderr, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("auth clear failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Managed password file removed.") {
		t.Fatalf("expected stderr to mention managed password file removal, got: %q", stderr)
	}

	if pwfile.Exists(cfg.Salt) {
		t.Fatal("expected managed password file to be deleted after auth clear")
	}
	if _, err := os.Stat(pwPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %q to be removed, stat err = %v", pwPath, err)
	}

	cfgAfter, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig after clear: %v", err)
	}
	if cfgAfter.PasswordBackend != "none" {
		t.Fatalf("expected cfg.PasswordBackend=%q after auth clear, got %q", "none", cfgAfter.PasswordBackend)
	}

	statusOut, _, err := execCmd(t, "auth", "status")
	if err != nil {
		t.Fatalf("auth status after clear failed: %v", err)
	}
	if !strings.Contains(statusOut, "Configured backend: none") {
		t.Fatalf("expected 'Configured backend: none' in auth status output, got: %q", statusOut)
	}

	// Subsequent non-interactive secret access must no longer auto-unlock.
	_, _, err = execCmd(t, "get", "API_KEY")
	if err == nil {
		t.Fatal("expected non-interactive get to fail after auth clear, but it succeeded")
	}
	if !strings.Contains(err.Error(), "cannot open terminal") {
		t.Fatalf("expected non-interactive prompt failure, got: %v", err)
	}
}

func TestAuthClear_FileBackend_MissingFile_IdempotentAndClearsConfig(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	setIsolatedXDG(t)
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.PasswordBackend = "file"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// First clear: file is already missing on disk, but configured backend should be reset.
	_, stderr, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("auth clear with missing pwfile failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "no managed password file found") {
		t.Fatalf("expected stderr to mention missing managed password file, got: %q", stderr)
	}

	cfgAfter, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig after clear: %v", err)
	}
	if cfgAfter.PasswordBackend != "none" {
		t.Fatalf("expected cfg.PasswordBackend=%q after clear, got %q", "none", cfgAfter.PasswordBackend)
	}

	// Second clear: completely idempotent no-op.
	_, stderr2, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("second auth clear failed: %v\nstderr: %s", err, stderr2)
	}
	if !strings.Contains(stderr2, "nothing to clear") {
		t.Fatalf("expected 'nothing to clear' on second clear, got: %q", stderr2)
	}
}

func TestAuthClear_ClearsBothKeychainAndFile(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	setIsolatedXDG(t)
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := keychain.Store(cfg.Salt, testPassword); err != nil {
		t.Fatalf("keychain.Store: %v", err)
	}
	if err := pwfile.Write(cfg.Salt, testPassword); err != nil {
		t.Fatalf("pwfile.Write: %v", err)
	}
	cfg.PasswordBackend = "file"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	_, stderr, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("auth clear failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Password removed from OS keychain.") {
		t.Fatalf("expected keychain removal message in stderr, got: %q", stderr)
	}
	if !strings.Contains(stderr, "Managed password file removed.") {
		t.Fatalf("expected pwfile removal message in stderr, got: %q", stderr)
	}
	if keychain.HasEntry(cfg.Salt) {
		t.Fatal("expected keychain entry to be removed")
	}
	if pwfile.Exists(cfg.Salt) {
		t.Fatal("expected managed password file to be removed")
	}

	cfgAfter, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfgAfter.PasswordBackend != "none" {
		t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "none", cfgAfter.PasswordBackend)
	}
}

func TestAuthClear_FileBackend_DeleteFailureReturnsError(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	setIsolatedXDG(t)
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.PasswordBackend = "file"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// Place a non-empty directory at the password file path so os.Remove fails
	// deterministically on all POSIX users (including root) and Windows.
	pwPath, err := pwfile.Path(cfg.Salt)
	if err != nil {
		t.Fatalf("pwfile.Path: %v", err)
	}
	if err := os.MkdirAll(pwPath, 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", pwPath, err)
	}
	if err := os.WriteFile(filepath.Join(pwPath, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile blocker: %v", err)
	}

	_, stderr, err := execCmd(t, "auth", "clear")
	if err == nil {
		t.Fatalf("expected auth clear to fail when password file removal fails; stderr=%q", stderr)
	}
	if !strings.Contains(err.Error(), "removing password file") {
		t.Fatalf("expected 'removing password file' in error, got: %v", err)
	}
	if strings.Contains(stderr, "Managed password file removed.") {
		t.Fatalf("must not print success message when deletion fails; stderr=%q", stderr)
	}

	// Config must remain untouched when deletion failed.
	cfgAfter, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfgAfter.PasswordBackend != "file" {
		t.Fatalf("expected cfg.PasswordBackend to remain %q after failed delete, got %q", "file", cfgAfter.PasswordBackend)
	}
}

func TestAuthClear_FileBackend_InvalidXDGConfigHomeReturnsError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("XDG_CONFIG_HOME is not used on Windows")
	}
	setup(t)
	useMockKeyring(t)
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.PasswordBackend = "file"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	t.Setenv("XDG_CONFIG_HOME", "relative/config")

	_, stderr, err := execCmd(t, "auth", "clear")
	if err == nil {
		t.Fatalf("expected auth clear to fail with relative XDG_CONFIG_HOME; stderr=%q", stderr)
	}
	if !strings.Contains(err.Error(), "resolving password file path") {
		t.Fatalf("expected 'resolving password file path' error, got: %v", err)
	}
	if strings.Contains(stderr, "removed") {
		t.Fatalf("must not print removal success on path resolution failure; stderr=%q", stderr)
	}

	cfgAfter, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfgAfter.PasswordBackend != "file" {
		t.Fatalf("expected cfg.PasswordBackend to remain %q on error, got %q", "file", cfgAfter.PasswordBackend)
	}
}

func TestAuthClear_KeychainBackend_ResetsConfigToNone(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	setIsolatedXDG(t)
	initVault(t)
	password = ""

	withFakeBackendProbes(t, []BackendStatus{
		{Kind: BackendKeychain, Name: "OS keychain", Available: true, Reason: "ready"},
		{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
	})
	withFakePassword(t, testPassword)

	if _, stderr, err := execCmd(t, "auth", "store", "--backend=keychain"); err != nil {
		t.Fatalf("auth store --backend=keychain failed: %v\nstderr: %s", err, stderr)
	}
	authBackend = ""

	_, stderr, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("auth clear failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Password removed from OS keychain.") {
		t.Fatalf("expected keychain removal message, got: %q", stderr)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if keychain.HasEntry(cfg.Salt) {
		t.Fatal("expected keychain entry to be removed")
	}
	if cfg.PasswordBackend != "none" {
		t.Fatalf("expected cfg.PasswordBackend=%q after clear, got %q", "none", cfg.PasswordBackend)
	}
}

func TestAuthStore_SwitchingBackends_DeletesPreviousCredential(t *testing.T) {
	t.Run("file_to_keychain", func(t *testing.T) {
		setup(t)
		useMockKeyring(t)
		setIsolatedXDG(t)
		initVault(t)
		password = ""

		withFakeBackendProbes(t, []BackendStatus{
			{Kind: BackendKeychain, Name: "OS keychain", Available: true, Reason: "ready"},
			{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
		})
		withFakePassword(t, testPassword, testPassword)

		if _, stderr, err := execCmd(t, "auth", "store", "--backend=file"); err != nil {
			t.Fatalf("auth store --backend=file failed: %v\nstderr: %s", err, stderr)
		}
		authBackend = ""

		cfg, err := store.LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if !pwfile.Exists(cfg.Salt) {
			t.Fatal("expected pwfile to exist after storing with file backend")
		}

		if _, stderr, err := execCmd(t, "auth", "store", "--backend=keychain"); err != nil {
			t.Fatalf("auth store --backend=keychain failed: %v\nstderr: %s", err, stderr)
		}
		authBackend = ""

		cfg, err = store.LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.PasswordBackend != "keychain" {
			t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "keychain", cfg.PasswordBackend)
		}
		if !keychain.HasEntry(cfg.Salt) {
			t.Fatal("expected keychain entry after switching to keychain")
		}
		if pwfile.Exists(cfg.Salt) {
			t.Fatal("expected previous managed password file to be removed when switching to keychain")
		}
	})

	t.Run("keychain_to_file", func(t *testing.T) {
		setup(t)
		useMockKeyring(t)
		setIsolatedXDG(t)
		initVault(t)
		password = ""

		withFakeBackendProbes(t, []BackendStatus{
			{Kind: BackendKeychain, Name: "OS keychain", Available: true, Reason: "ready"},
			{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
		})
		withFakePassword(t, testPassword, testPassword)

		if _, stderr, err := execCmd(t, "auth", "store", "--backend=keychain"); err != nil {
			t.Fatalf("auth store --backend=keychain failed: %v\nstderr: %s", err, stderr)
		}
		authBackend = ""

		cfg, err := store.LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if !keychain.HasEntry(cfg.Salt) {
			t.Fatal("expected keychain entry after storing with keychain backend")
		}

		if _, stderr, err := execCmd(t, "auth", "store", "--backend=file"); err != nil {
			t.Fatalf("auth store --backend=file failed: %v\nstderr: %s", err, stderr)
		}
		authBackend = ""

		cfg, err = store.LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.PasswordBackend != "file" {
			t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "file", cfg.PasswordBackend)
		}
		if !pwfile.Exists(cfg.Salt) {
			t.Fatal("expected pwfile after switching to file")
		}
		if keychain.HasEntry(cfg.Salt) {
			t.Fatal("expected previous keychain entry to be removed when switching to file")
		}
	})
}

func resetAuthStatusFlags() {
	authStatusJSON = false
	authVerbose = false
	authBackend = ""
	password = ""
	passwordFile = ""
	if f := authStatusCmd.Flags().Lookup("json"); f != nil {
		f.Changed = false
	}
	if f := authCmd.PersistentFlags().Lookup("verbose"); f != nil {
		f.Changed = false
	}
	if f := authStoreCmd.Flags().Lookup("backend"); f != nil {
		f.Changed = false
	}
}

func execAuthStatus(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetAuthStatusFlags()
	return execCmd(t, args...)
}

func TestAuthStatusJSON_BeforeInit(t *testing.T) {
	setup(t)
	t.Cleanup(resetAuthStatusFlags)

	stdout, _, err := execAuthStatus(t, "auth", "status", "--json")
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

func TestAuthStatusJSON_BackendsAndNonLeakage(t *testing.T) {
	cases := []struct {
		name             string
		configureBackend string
		wantConfigured   string
		storeInKeychain  bool
		storeInPwfile    bool
		probes           []BackendStatus
	}{
		{
			name:             "default_unset_reports_none",
			configureBackend: "",
			wantConfigured:   "none",
			probes: []BackendStatus{
				{
					Kind:      BackendKeychain,
					Name:      "OS keychain",
					Available: false,
					Reason:    "dbus session bus unreachable",
					Verbose:   []string{"DBUS_SESSION_BUS_ADDRESS: ", "install gnome-keyring"},
				},
				{
					Kind:      BackendFile,
					Name:      "managed file",
					Available: true,
					Reason:    "ready — writes to /tmp/fake.pw",
					Verbose:   []string{"resolved path: /tmp/fake.pw", "pwfile present: false"},
				},
			},
		},
		{
			name:             "file_backend_configured",
			configureBackend: "file",
			wantConfigured:   "file",
			storeInPwfile:    true,
			probes: []BackendStatus{
				{
					Kind:      BackendKeychain,
					Name:      "OS keychain",
					Available: true,
					Reason:    "ready",
					Verbose:   []string{"DBUS_SESSION_BUS_ADDRESS: unix:path=/run/user/1000/bus"},
				},
				{
					Kind:      BackendFile,
					Name:      "managed file",
					Available: true,
					Reason:    "ready — writes to /tmp/vault.pw",
					Verbose:   []string{"resolved path: /tmp/vault.pw", "pwfile present: true"},
				},
			},
		},
		{
			name:             "keychain_backend_configured",
			configureBackend: "keychain",
			wantConfigured:   "keychain",
			storeInKeychain:  true,
			probes: []BackendStatus{
				{
					Kind:      BackendKeychain,
					Name:      "OS keychain",
					Available: true,
					Reason:    "ready",
					Verbose:   []string{"DBUS_SESSION_BUS_ADDRESS: unix:path=/run/user/1000/bus"},
				},
				{
					Kind:      BackendFile,
					Name:      "managed file",
					Available: true,
					Reason:    "ready",
					Verbose:   nil,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetAuthStatusFlags)
			useMockKeyring(t)
			setIsolatedXDG(t)
			initVault(t)

			cfg, err := store.LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if tc.configureBackend != "" {
				cfg.PasswordBackend = tc.configureBackend
				if err := store.SaveConfig(cfg); err != nil {
					t.Fatalf("SaveConfig: %v", err)
				}
			}
			if tc.storeInKeychain {
				if err := keychain.Store(cfg.Salt, testPassword); err != nil {
					t.Fatalf("keychain.Store: %v", err)
				}
			}
			if tc.storeInPwfile {
				if err := pwfile.Write(cfg.Salt, testPassword); err != nil {
					t.Fatalf("pwfile.Write: %v", err)
				}
			}

			withFakeBackendProbes(t, tc.probes)
			// Passwordless: any prompt attempt must fail, and wrong env password must be ignored.
			withFakePassword(t)
			t.Setenv("OBSCURO_PASSWORD", "wrong-password-must-not-leak")

			repoRoot, err := store.RepoRoot()
			if err != nil {
				t.Fatalf("RepoRoot: %v", err)
			}

			stdout, stderr, err := execAuthStatus(t, "auth", "status", "--json")
			if err != nil {
				t.Fatalf("auth status --json failed: %v\nstderr: %s", err, stderr)
			}
			if stderr != "" {
				t.Fatalf("expected empty stderr for auth status --json, got %q", stderr)
			}

			// Verify raw JSON never leaks raw salt, verification token, or passwords.
			for label, secret := range map[string]string{
				"raw salt":           cfg.Salt,
				"verification token": cfg.VerificationToken,
				"master password":    testPassword,
				"env password":       "wrong-password-must-not-leak",
			} {
				if strings.Contains(stdout, secret) {
					t.Fatalf("auth status --json leaked %s in output: %s", label, stdout)
				}
			}

			// Parse into generic map to assert exact keys and absence of "verbose" without --verbose.
			var raw map[string]any
			if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
				t.Fatalf("invalid JSON %q: %v", stdout, err)
			}
			for _, key := range []string{"configured_backend", "backends", "salt_fingerprint", "repo"} {
				if _, ok := raw[key]; !ok {
					t.Fatalf("missing top-level JSON key %q in %s", key, stdout)
				}
			}
			rawBackends, ok := raw["backends"].([]any)
			if !ok || len(rawBackends) != 2 {
				t.Fatalf("expected 2 backends in JSON, got %#v", raw["backends"])
			}
			for i, rb := range rawBackends {
				m, ok := rb.(map[string]any)
				if !ok {
					t.Fatalf("backend[%d] is not an object: %#v", i, rb)
				}
				if _, hasVerbose := m["verbose"]; hasVerbose {
					t.Fatalf("backend[%d] unexpectedly included 'verbose' without --verbose: %s", i, stdout)
				}
			}

			// Parse into typed report and assert every field.
			var report authStatusReport
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatalf("unmarshal authStatusReport: %v", err)
			}
			if report.ConfiguredBackend != tc.wantConfigured {
				t.Fatalf("configured_backend = %q, want %q", report.ConfiguredBackend, tc.wantConfigured)
			}
			wantFingerprint := cfg.Salt[:8]
			if report.SaltFingerprint != wantFingerprint {
				t.Fatalf("salt_fingerprint = %q, want %q", report.SaltFingerprint, wantFingerprint)
			}
			if report.Repo != repoRoot {
				t.Fatalf("repo = %q, want %q", report.Repo, repoRoot)
			}
			if len(report.Backends) != 2 {
				t.Fatalf("len(backends) = %d, want 2", len(report.Backends))
			}
			for i, want := range tc.probes {
				got := report.Backends[i]
				if got.Kind != want.Kind || got.Name != want.Name || got.Available != want.Available || got.Reason != want.Reason {
					t.Fatalf("backend[%d] = %+v, want kind=%q name=%q available=%t reason=%q", i, got, want.Kind, want.Name, want.Available, want.Reason)
				}
				if got.Verbose != nil {
					t.Fatalf("backend[%d].Verbose = %v, want nil without --verbose", i, *got.Verbose)
				}
			}
		})
	}
}

func TestAuthStatusJSON_Verbose(t *testing.T) {
	setup(t)
	t.Cleanup(resetAuthStatusFlags)
	useMockKeyring(t)
	setIsolatedXDG(t)
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.PasswordBackend = "file"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if err := pwfile.Write(cfg.Salt, testPassword); err != nil {
		t.Fatalf("pwfile.Write: %v", err)
	}

	// Probe 0 has populated verbose lines; probe 1 has nil verbose lines (must serialize as [], never null).
	probes := []BackendStatus{
		{
			Kind:      BackendKeychain,
			Name:      "OS keychain",
			Available: false,
			Reason:    "dbus session bus unreachable",
			Verbose:   []string{"DBUS_SESSION_BUS_ADDRESS: ", "install gnome-keyring"},
		},
		{
			Kind:      BackendFile,
			Name:      "managed file",
			Available: true,
			Reason:    "ready",
			Verbose:   nil,
		},
	}
	withFakeBackendProbes(t, probes)
	withFakePassword(t)

	stdout, stderr, err := execAuthStatus(t, "auth", "status", "--json", "--verbose")
	if err != nil {
		t.Fatalf("auth status --json --verbose failed: %v\nstderr: %s", err, stderr)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got %q", stderr)
	}
	if strings.Contains(stdout, cfg.Salt) || strings.Contains(stdout, testPassword) || strings.Contains(stdout, cfg.VerificationToken) {
		t.Fatalf("auth status --json --verbose leaked sensitive material: %s", stdout)
	}

	// Confirm raw JSON includes "verbose" on both entries and uses [] (not null) for empty verbose.
	var raw struct {
		Backends []map[string]any `json:"backends"`
	}
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		t.Fatalf("invalid JSON %q: %v", stdout, err)
	}
	if len(raw.Backends) != 2 {
		t.Fatalf("expected 2 backends, got %d", len(raw.Backends))
	}
	for i, b := range raw.Backends {
		v, ok := b["verbose"]
		if !ok {
			t.Fatalf("backend[%d] missing 'verbose' key with --verbose: %s", i, stdout)
		}
		if v == nil {
			t.Fatalf("backend[%d].verbose must be [] not null: %s", i, stdout)
		}
	}

	var report authStatusReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("unmarshal authStatusReport: %v", err)
	}
	if report.Backends[0].Verbose == nil || !reflect.DeepEqual(*report.Backends[0].Verbose, probes[0].Verbose) {
		t.Fatalf("backend[0].verbose = %v, want %v", report.Backends[0].Verbose, probes[0].Verbose)
	}
	if report.Backends[1].Verbose == nil || len(*report.Backends[1].Verbose) != 0 {
		t.Fatalf("backend[1].verbose = %v, want empty non-nil slice", report.Backends[1].Verbose)
	}

	// Real probes with mock keyring + isolated XDG also produce valid JSON and never leak secrets.
	origProbes := backendProbesFn
	backendProbesFn = defaultBackendProbes
	t.Cleanup(func() { backendProbesFn = origProbes })

	realOut, realErr, err := execAuthStatus(t, "auth", "status", "--json", "--verbose")
	if err != nil {
		t.Fatalf("auth status --json --verbose with real probes failed: %v\nstderr: %s", err, realErr)
	}
	if realErr != "" {
		t.Fatalf("expected empty stderr with real probes, got %q", realErr)
	}
	if strings.Contains(realOut, cfg.Salt) || strings.Contains(realOut, testPassword) || strings.Contains(realOut, cfg.VerificationToken) {
		t.Fatalf("real probe auth status --json --verbose leaked sensitive material: %s", realOut)
	}
	var realReport authStatusReport
	if err := json.Unmarshal([]byte(realOut), &realReport); err != nil {
		t.Fatalf("invalid JSON from real probes %q: %v", realOut, err)
	}
	if realReport.ConfiguredBackend != "file" || len(realReport.Backends) != 2 {
		t.Fatalf("unexpected real probe report: %+v", realReport)
	}
	if realReport.Backends[0].Verbose == nil || len(*realReport.Backends[0].Verbose) == 0 {
		t.Fatalf("expected keychain verbose diagnostics from real probe, got %v", realReport.Backends[0].Verbose)
	}
	if realReport.Backends[1].Verbose == nil || len(*realReport.Backends[1].Verbose) == 0 {
		t.Fatalf("expected file verbose diagnostics from real probe, got %v", realReport.Backends[1].Verbose)
	}
}
