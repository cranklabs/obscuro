package pwfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// setXDG points the pwfile base directory at a fresh per-test temp dir so
// no test touches the real ~/.config. On Windows os.UserConfigDir reads
// %AppData%, so that variable is set instead.
func setXDG(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", dir)
	} else {
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
	return dir
}

// TestWriteRead_Roundtrip verifies a value written under a salt is read back verbatim.
func TestWriteRead_Roundtrip(t *testing.T) {
	setXDG(t)

	if err := Write("saltA", "pw"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	got, err := Read("saltA")
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if got != "pw" {
		t.Errorf("Read(%q) = %q, want %q", "saltA", got, "pw")
	}
}

// TestFileMode0600 verifies the password file is written with 0600 permissions on unix.
func TestFileMode0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode check skipped on Windows")
	}
	setXDG(t)

	if err := Write("saltA", "pw"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	path, err := Path("saltA")
	if err != nil {
		t.Fatalf("Path failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q) failed: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file mode = %o, want 0600", perm)
	}
}

// TestParentDirCreated verifies Write creates <XDG>/obscuro/vaults with mode 0700 on unix.
func TestParentDirCreated(t *testing.T) {
	xdg := setXDG(t)

	if err := Write("saltA", "pw"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	vaultsDir := filepath.Join(xdg, "obscuro", "vaults")
	info, err := os.Stat(vaultsDir)
	if err != nil {
		t.Fatalf("Stat(%q) failed: %v", vaultsDir, err)
	}
	if !info.IsDir() {
		t.Fatalf("%q is not a directory", vaultsDir)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("dir mode = %o, want 0700", perm)
	}
}

// TestReadMissingReturnsErrNotFound verifies Read on an unknown salt returns ErrNotFound.
func TestReadMissingReturnsErrNotFound(t *testing.T) {
	setXDG(t)

	_, err := Read("neverwritten")
	if err == nil {
		t.Fatal("Read on missing file returned nil error")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("errors.Is(err, ErrNotFound) = false; err = %v", err)
	}
}

// TestDeleteIdempotent verifies Delete on a missing file returns nil, and repeated
// Delete calls after a Write both succeed.
func TestDeleteIdempotent(t *testing.T) {
	setXDG(t)

	if err := Delete("neverwritten"); err != nil {
		t.Errorf("Delete on missing file: got %v, want nil", err)
	}

	if err := Write("saltA", "pw"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := Delete("saltA"); err != nil {
		t.Errorf("first Delete after Write: got %v, want nil", err)
	}
	if err := Delete("saltA"); err != nil {
		t.Errorf("second Delete after Write: got %v, want nil", err)
	}
}

// TestExistsAfterWrite verifies Exists tracks Write and Delete.
func TestExistsAfterWrite(t *testing.T) {
	setXDG(t)

	if err := Write("saltA", "pw"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if !Exists("saltA") {
		t.Error("Exists after Write = false, want true")
	}

	if err := Delete("saltA"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if Exists("saltA") {
		t.Error("Exists after Delete = true, want false")
	}
}

// TestWriteOverwrites verifies a second Write for the same salt replaces the first.
func TestWriteOverwrites(t *testing.T) {
	setXDG(t)

	if err := Write("saltA", "pw1"); err != nil {
		t.Fatalf("first Write failed: %v", err)
	}
	if err := Write("saltA", "pw2"); err != nil {
		t.Fatalf("second Write failed: %v", err)
	}

	got, err := Read("saltA")
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if got != "pw2" {
		t.Errorf("Read(%q) = %q, want %q", "saltA", got, "pw2")
	}
}

// TestDifferentSaltsIsolated verifies entries under different salts do not collide.
func TestDifferentSaltsIsolated(t *testing.T) {
	setXDG(t)

	if err := Write("saltA", "pw1"); err != nil {
		t.Fatalf("Write saltA failed: %v", err)
	}
	if err := Write("saltB", "pw2"); err != nil {
		t.Fatalf("Write saltB failed: %v", err)
	}

	gotA, err := Read("saltA")
	if err != nil {
		t.Fatalf("Read saltA failed: %v", err)
	}
	if gotA != "pw1" {
		t.Errorf("Read(saltA) = %q, want %q", gotA, "pw1")
	}

	gotB, err := Read("saltB")
	if err != nil {
		t.Fatalf("Read saltB failed: %v", err)
	}
	if gotB != "pw2" {
		t.Errorf("Read(saltB) = %q, want %q", gotB, "pw2")
	}
}

// chdirTemp changes the working directory to a fresh temp dir and restores the
// original working directory on test cleanup.
func chdirTemp(t *testing.T) string {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir(%q): %v", dir, err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	return dir
}

// TestBaseDir_UnsetHomeAndXDG verifies that when neither XDG_CONFIG_HOME nor
// HOME (APPDATA on Windows) is set, all pwfile operations fail with a clear
// error and never create a relative .config directory inside CWD.
func TestBaseDir_UnsetHomeAndXDG(t *testing.T) {
	cwd := chdirTemp(t)
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", "")
	} else {
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("HOME", "")
	}

	if p, err := Path("saltA"); err == nil {
		t.Fatalf("Path succeeded with unset HOME/XDG: got %q, want error", p)
	}
	if err := Write("saltA", "secret"); err == nil {
		t.Fatal("Write succeeded with unset HOME/XDG, want error")
	}
	if _, err := Read("saltA"); err == nil {
		t.Fatal("Read succeeded with unset HOME/XDG, want error")
	} else if errors.Is(err, ErrNotFound) {
		t.Fatalf("Read returned ErrNotFound instead of config resolution error: %v", err)
	}
	if err := Delete("saltA"); err == nil {
		t.Fatal("Delete succeeded with unset HOME/XDG, want error")
	}
	if Exists("saltA") {
		t.Error("Exists = true with unset HOME/XDG, want false")
	}

	if _, err := os.Stat(filepath.Join(cwd, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected .config created in CWD %q (stat err=%v)", cwd, err)
	}
}

// TestBaseDir_RelativeXDGConfigHome verifies that relative XDG_CONFIG_HOME
// values are rejected even when HOME is set, and nothing is written inside CWD.
func TestBaseDir_RelativeXDGConfigHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("XDG_CONFIG_HOME is not used on Windows")
	}

	cases := []string{
		"relative/config",
		"./.config",
		".",
		"../outside",
	}

	for _, rel := range cases {
		t.Run(rel, func(t *testing.T) {
			cwd := chdirTemp(t)
			t.Setenv("HOME", t.TempDir())
			t.Setenv("XDG_CONFIG_HOME", rel)

			if p, err := Path("saltA"); err == nil {
				t.Fatalf("Path(%q) = %q, want error", rel, p)
			} else if !strings.Contains(err.Error(), "absolute") {
				t.Fatalf("Path error %q should mention 'absolute'", err)
			}

			if err := Write("saltA", "secret"); err == nil {
				t.Fatalf("Write succeeded for relative XDG_CONFIG_HOME=%q, want error", rel)
			}
			if _, err := Read("saltA"); err == nil {
				t.Fatalf("Read succeeded for relative XDG_CONFIG_HOME=%q, want error", rel)
			} else if errors.Is(err, ErrNotFound) {
				t.Fatalf("Read returned ErrNotFound for relative XDG_CONFIG_HOME=%q: %v", rel, err)
			}
			if err := Delete("saltA"); err == nil {
				t.Fatalf("Delete succeeded for relative XDG_CONFIG_HOME=%q, want error", rel)
			}
			if Exists("saltA") {
				t.Errorf("Exists = true for relative XDG_CONFIG_HOME=%q, want false", rel)
			}

			entries, err := os.ReadDir(cwd)
			if err != nil {
				t.Fatalf("ReadDir(%q): %v", cwd, err)
			}
			if len(entries) != 0 {
				t.Fatalf("expected CWD %q to remain empty, found %d entries", cwd, len(entries))
			}
		})
	}
}

// TestBaseDir_RelativeHome verifies that a relative HOME value is rejected when
// XDG_CONFIG_HOME is unset and nothing is created inside CWD.
func TestBaseDir_RelativeHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HOME fallback is not used on Windows")
	}
	cwd := chdirTemp(t)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "relative-home")

	if p, err := Path("saltA"); err == nil {
		t.Fatalf("Path succeeded with relative HOME: got %q, want error", p)
	} else if !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("Path error %q should mention 'absolute'", err)
	}
	if err := Write("saltA", "secret"); err == nil {
		t.Fatal("Write succeeded with relative HOME, want error")
	}

	entries, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", cwd, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected CWD %q to remain empty, found %d entries", cwd, len(entries))
	}
}

// TestBaseDir_ValidAbsoluteXDGConfigHome verifies an absolute XDG_CONFIG_HOME
// resolves under <XDG_CONFIG_HOME>/obscuro/vaults even when HOME is unset.
func TestBaseDir_ValidAbsoluteXDGConfigHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("XDG_CONFIG_HOME is not used on Windows")
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("HOME", "")

	p, err := Path("saltA")
	if err != nil {
		t.Fatalf("Path failed with absolute XDG_CONFIG_HOME: %v", err)
	}
	if !filepath.IsAbs(p) {
		t.Fatalf("Path(%q) is not absolute", p)
	}
	wantPrefix := filepath.Join(xdg, "obscuro", "vaults") + string(filepath.Separator)
	if !strings.HasPrefix(p, wantPrefix) {
		t.Fatalf("Path = %q, want prefix %q", p, wantPrefix)
	}

	if err := Write("saltA", "secret"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	got, err := Read("saltA")
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if got != "secret" {
		t.Fatalf("Read = %q, want %q", got, "secret")
	}
}

// TestBaseDir_NormalHomeResolution verifies that when XDG_CONFIG_HOME is unset
// and HOME is a valid absolute directory, pwfile resolves to ~/.config/obscuro/vaults.
func TestBaseDir_NormalHomeResolution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HOME fallback is not used on Windows")
	}
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", home)

	p, err := Path("saltA")
	if err != nil {
		t.Fatalf("Path failed with valid HOME: %v", err)
	}
	if !filepath.IsAbs(p) {
		t.Fatalf("Path(%q) is not absolute", p)
	}
	wantPrefix := filepath.Join(home, ".config", "obscuro", "vaults") + string(filepath.Separator)
	if !strings.HasPrefix(p, wantPrefix) {
		t.Fatalf("Path = %q, want prefix %q", p, wantPrefix)
	}

	if err := Write("saltA", "secret"); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if !Exists("saltA") {
		t.Fatal("Exists = false after Write, want true")
	}
	if err := Delete("saltA"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if Exists("saltA") {
		t.Fatal("Exists = true after Delete, want false")
	}
}
