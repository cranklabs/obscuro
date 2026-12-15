package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/janklabs/obscuro/internal/keychain"
	"github.com/janklabs/obscuro/internal/pwfile"
	"github.com/janklabs/obscuro/internal/store"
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
