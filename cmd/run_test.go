package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// The test binary doubles as a portable child command, without requiring a shell.
func TestRunHelperProcess(t *testing.T) {
	separator := slices.Index(os.Args, "--")
	if separator < 0 || len(os.Args) <= separator+2 || os.Args[separator+1] != "obscuro-run-test-helper" {
		return
	}
	args := os.Args[separator+2:]
	switch args[0] {
	case "env":
		values := make(map[string]string)
		for _, name := range args[1:] {
			if value, ok := os.LookupEnv(name); ok {
				values[name] = value
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(values)
	case "args":
		_ = json.NewEncoder(os.Stdout).Encode(args[1:])
	case "io":
		_, _ = io.Copy(os.Stdout, os.Stdin)
		fmt.Fprintln(os.Stderr, "child stderr")
	case "cwd":
		dir, err := os.Getwd()
		if err != nil {
			os.Exit(1)
		}
		fmt.Fprint(os.Stdout, dir)
	case "marker":
		if err := os.WriteFile(args[1], []byte("started"), 0o600); err != nil {
			os.Exit(1)
		}
	case "exit":
		if len(args) > 2 {
			fmt.Fprintln(os.Stderr, args[2])
		}
		code, _ := strconv.Atoi(args[1])
		os.Exit(code)
	case "signal":
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM)
		fmt.Fprintln(os.Stdout, os.Getpid())
		<-signals
		os.Exit(23)
	case "terminate":
		process, _ := os.FindProcess(os.Getpid())
		_ = process.Signal(syscall.SIGTERM)
		select {}
	case "cli":
		rootCmd.SetArgs(args[1:])
		Execute()
	default:
		os.Exit(2)
	}
	os.Exit(0)
}

func runHelperArgs(t *testing.T, args ...string) []string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return append([]string{executable, "-test.run=^TestRunHelperProcess$", "--", "obscuro-run-test-helper"}, args...)
}

func saveRunSecrets(t *testing.T, ns string, values map[string]string) {
	t.Helper()
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := cfg.DecodeSalt()
	if err != nil {
		t.Fatal(err)
	}
	key := crypto.DeriveKey(testPassword, salt)
	secrets := make(map[string]string, len(values))
	for name, value := range values {
		encrypted, err := crypto.EncryptSecret(key, []byte(value), ns, name)
		if err != nil {
			t.Fatal(err)
		}
		secrets[name] = encrypted
	}
	if err := store.SaveNamespaceSecrets(ns, secrets); err != nil {
		t.Fatal(err)
	}
}

func setupRun(t *testing.T) {
	t.Helper()
	setup(t)
	runNoOverride = false
	runCmd.SilenceErrors = false
	t.Cleanup(func() {
		runNoOverride = false
		runCmd.SilenceErrors = false
	})
}

func TestRunNamespaceEnvironment(t *testing.T) {
	setupRun(t)
	initVault(t)
	t.Setenv("OBSCURO_RUN_SHARED", "parent-value")
	t.Setenv("OBSCURO_RUN_INHERITED", "keep-me")
	// Ensure these names are absent even if the developer has set them locally.
	for _, name := range []string{"OBSCURO_RUN_DEFAULT_ONLY", "OBSCURO_RUN_ADDED", "OBSCURO_RUN_EMPTY"} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	saveRunSecrets(t, "default", map[string]string{
		"OBSCURO_RUN_SHARED":       "default-value",
		"OBSCURO_RUN_DEFAULT_ONLY": "default-only",
	})
	values := map[string]string{
		"OBSCURO_RUN_SHARED": "spaces 'quotes' \"double quotes\" $literal=equals\nsecond line",
		"OBSCURO_RUN_ADDED":  "namespace-value",
		"OBSCURO_RUN_EMPTY":  "",
	}
	saveRunSecrets(t, "my-app", values)
	keys := []string{"OBSCURO_RUN_SHARED", "OBSCURO_RUN_DEFAULT_ONLY", "OBSCURO_RUN_ADDED", "OBSCURO_RUN_EMPTY", "OBSCURO_RUN_INHERITED"}
	child := runHelperArgs(t, append([]string{"env"}, keys...)...)
	args := append([]string{"run", "-n", "my-app", "--password", testPassword, "--"}, child...)
	out, stderr, err := execCmd(t, args...)
	if err != nil || stderr != "" {
		t.Fatalf("run failed: %v, stderr: %q", err, stderr)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	values["OBSCURO_RUN_INHERITED"] = "keep-me"
	if !reflect.DeepEqual(got, values) {
		t.Fatalf("child environment = %q, want %q", got, values)
	}
	if os.Getenv("OBSCURO_RUN_SHARED") != "parent-value" {
		t.Fatal("run changed the parent environment")
	}
	if _, ok := os.LookupEnv("OBSCURO_RUN_ADDED"); ok {
		t.Fatal("run added a secret to the parent environment")
	}
	// A subsequent invocation without -n must still select default.
	out, _, err = execCmd(t, append([]string{"run", "--password", testPassword, "--"}, child...)...)
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["OBSCURO_RUN_SHARED"] != "default-value" || got["OBSCURO_RUN_DEFAULT_ONLY"] != "default-only" {
		t.Fatalf("default namespace not selected: %q", got)
	}
	if _, ok := got["OBSCURO_RUN_ADDED"]; ok {
		t.Fatal("default namespace inherited secrets from my-app")
	}
}

func TestRunEmptyOrAbsentNamespace(t *testing.T) {
	setupRun(t)
	initVault(t)
	t.Setenv("OBSCURO_RUN_SHARED", "inherited")
	child := runHelperArgs(t, "env", "OBSCURO_RUN_SHARED")
	for _, ns := range []string{"default", "absent"} {
		out, _, err := execCmd(t, append([]string{"run", "-n", ns, "--password", testPassword, "--"}, child...)...)
		if err != nil || strings.TrimSpace(out) != `{"OBSCURO_RUN_SHARED":"inherited"}` {
			t.Fatalf("empty namespace %s: output %q, error %v", ns, out, err)
		}
		if ns == "default" {
			saveRunSecrets(t, "default", map[string]string{"OBSCURO_RUN_SHARED": "must-not-fall-back"})
		}
	}
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces")); !os.IsNotExist(err) {
		t.Fatalf("reading absent namespace created files: %v", err)
	}
}

func TestRunPassesArgumentsLiterally(t *testing.T) {
	setupRun(t)
	initVault(t)
	want := []string{"compose", "up", "-d", "-n", "child-namespace", "--password", "child-password", "--help", "--", "two words", "$API_KEY", "*", ""}
	child := runHelperArgs(t, append([]string{"args"}, want...)...)
	// Also accept simple commands without a separator; child flags still belong
	// to the child once its executable has been encountered.
	for _, prefix := range [][]string{{"run", "--password", testPassword, "--"}, {"run", "--password", testPassword}} {
		out, _, err := execCmd(t, append(prefix, child...)...)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("child args = %q, want %q", got, want)
		}
	}
}

func TestRunStreamsAndWorkingDirectory(t *testing.T) {
	setupRun(t)
	initVault(t)
	if err := os.Mkdir("app", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir("app"); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	store.ResetRoot()
	rootCmd.SetIn(strings.NewReader("input passed through\n"))
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	out, stderr, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "io")...)...)
	if err != nil || out != "input passed through\n" || stderr != "child stderr\n" {
		t.Fatalf("stdio = %q, %q, %v", out, stderr, err)
	}
	out, _, err = execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "cwd")...)...)
	if err != nil || out != dir {
		t.Fatalf("child cwd = %q, %v; want %q", out, err, dir)
	}
}

func TestRunExitStatus(t *testing.T) {
	setupRun(t)
	initVault(t)
	for _, code := range []int{0, 7, 42, 127} {
		_, stderr, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "exit", strconv.Itoa(code))...)...)
		if code == 0 {
			if err != nil || stderr != "" {
				t.Fatalf("exit 0: err=%v, stderr=%q", err, stderr)
			}
			continue
		}
		var exit *exitErr
		if !errors.As(err, &exit) || exit.code != code {
			t.Fatalf("exit status = %v, want %d", err, code)
		}
		if stderr != "" {
			t.Fatalf("non-zero child exit (%d) printed unexpected stderr: %q", code, stderr)
		}
	}
	// Child's own stderr must be preserved without Cobra appending an Error line.
	_, stderr, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "exit", "42", "child boom")...)...)
	var exit *exitErr
	if !errors.As(err, &exit) || exit.code != 42 {
		t.Fatalf("exit status = %v, want 42", err)
	}
	if stderr != "child boom\n" {
		t.Fatalf("stderr = %q, want %q", stderr, "child boom\n")
	}
	// Verify Execute() returns the child's status to the OS with silent Cobra stderr.
	child := runHelperArgs(t, "exit", "42")
	args := runHelperArgs(t, append([]string{"cli", "run", "--password", testPassword, "--"}, child...)...)
	process := exec.Command(args[0], args[1:]...)
	var cliStderr bytes.Buffer
	process.Stderr = &cliStderr
	var procExit *exec.ExitError
	if err := process.Run(); !errors.As(err, &procExit) || procExit.ExitCode() != 42 {
		t.Fatalf("CLI exit status = %v, want 42", err)
	}
	if cliStderr.String() != "" {
		t.Fatalf("CLI non-zero child exit printed unexpected stderr: %q", cliStderr.String())
	}
	// And Execute() preserves child stderr without appending Cobra's duplicate error.
	childWithStderr := runHelperArgs(t, "exit", "42", "child failure detail")
	args = runHelperArgs(t, append([]string{"cli", "run", "--password", testPassword, "--"}, childWithStderr...)...)
	process = exec.Command(args[0], args[1:]...)
	cliStderr.Reset()
	process.Stderr = &cliStderr
	procExit = nil
	if err := process.Run(); !errors.As(err, &procExit) || procExit.ExitCode() != 42 {
		t.Fatalf("CLI exit status with stderr = %v, want 42", err)
	}
	if cliStderr.String() != "child failure detail\n" {
		t.Fatalf("CLI stderr = %q, want %q", cliStderr.String(), "child failure detail\n")
	}
}

func TestRunRejectsMissingCommand(t *testing.T) {
	setupRun(t)
	withFakePassword(t)
	for _, args := range [][]string{{"run"}, {"run", "--"}} {
		_, stderr, err := execCmd(t, args...)
		if err == nil || !strings.Contains(err.Error(), "requires at least 1 arg") {
			t.Fatalf("expected missing-command error, got %v", err)
		}
		if !strings.Contains(stderr, "requires at least 1 arg") {
			t.Fatalf("expected missing-command error on stderr, got %q", stderr)
		}
	}
}

func TestRunAuthenticationFailureDoesNotStartCommand(t *testing.T) {
	setupRun(t)
	marker := filepath.Join(t.TempDir(), "started")
	child := runHelperArgs(t, "marker", marker)
	for _, initialized := range []bool{false, true} {
		want := "not initialized"
		if initialized {
			initVault(t)
			want = "incorrect password"
		}
		out, stderr, err := execCmd(t, append([]string{"run", "--password", "wrong-password", "--"}, child...)...)
		if err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Fatalf("authentication failure = %q, %v; want %q", out, err, want)
		}
		if !strings.Contains(stderr, want) {
			t.Fatalf("authentication failure stderr = %q; want substring %q", stderr, want)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("child started before authentication: %v", err)
		}
	}
}

func TestRunCorruptSecretDoesNotStartCommand(t *testing.T) {
	setupRun(t)
	initVault(t)
	const value = "must-not-be-logged"
	saveRunSecrets(t, "default", map[string]string{"A_VALID": value})
	secrets, err := store.LoadSecrets()
	if err != nil {
		t.Fatal(err)
	}
	secrets["Z_CORRUPTED"] = "!!!"
	if err := store.SaveSecrets(secrets); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "started")
	out, stderr, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "marker", marker)...)...)
	if err == nil || !strings.Contains(err.Error(), "Z_CORRUPTED") || out != "" {
		t.Fatalf("corrupt-secret error = %q, %v", out, err)
	}
	if !strings.Contains(stderr, "Z_CORRUPTED") {
		t.Fatalf("corrupt-secret stderr = %q; want substring Z_CORRUPTED", stderr)
	}
	if strings.Contains(stderr, value) || strings.Contains(err.Error(), value) {
		t.Fatal("run logged a decrypted value")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child started despite a corrupt secret: %v", err)
	}
}

func TestRunRejectsInvalidEnvironmentEntries(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{"empty name", "", "value"},
		{"equals in name", "BAD=KEY", "value"},
		{"NUL in name", "BAD\x00KEY", "value"},
		{"NUL in value", "KEY", "private\x00value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupRun(t)
			initVault(t)
			saveRunSecrets(t, "default", map[string]string{tc.key: tc.value})
			marker := filepath.Join(t.TempDir(), "started")
			out, stderr, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "marker", marker)...)...)
			if err == nil || !strings.Contains(err.Error(), "cannot be used as an environment variable") || out != "" {
				t.Fatalf("invalid environment entry = %q, %v", out, err)
			}
			if !strings.Contains(stderr, "cannot be used as an environment variable") {
				t.Fatalf("invalid environment stderr = %q; want diagnostic message", stderr)
			}
			if strings.Contains(stderr, tc.value) || strings.Contains(err.Error(), tc.value) {
				t.Fatal("error exposed the secret value")
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("child started despite invalid environment: %v", err)
			}
		})
	}
}

func TestRunMissingExecutable(t *testing.T) {
	setupRun(t)
	initVault(t)
	_, stderr, err := execCmd(t, "run", "--password", testPassword, "--", filepath.Join(t.TempDir(), "missing"))
	var exit *exitErr
	if err == nil || errors.As(err, &exit) || !strings.Contains(err.Error(), "running command") {
		t.Fatalf("expected process-start error, got %v", err)
	}
	if !strings.Contains(stderr, "running command") {
		t.Fatalf("expected process-start error on stderr, got %q", stderr)
	}
}

func TestRunForwardsTermination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not support sending SIGTERM with os.Process.Signal")
	}
	setupRun(t)
	initVault(t)
	child := runHelperArgs(t, "signal")
	args := runHelperArgs(t, append([]string{"cli", "run", "--password", testPassword, "--"}, child...)...)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, args[0], args[1:]...)
	stdout, err := process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = process.Process.Kill() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("waiting for child readiness: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	childProcess, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	finished := false
	t.Cleanup(func() {
		if !finished {
			_ = childProcess.Kill()
		}
		_ = childProcess.Release()
	})
	if err := process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := process.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("child did not receive forwarded termination: %v", err)
	}
	finished = true
}

func TestRunSignalExitStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not support sending SIGTERM with os.Process.Signal")
	}
	setupRun(t)
	initVault(t)
	_, stderr, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "terminate")...)...)
	var exit *exitErr
	if !errors.As(err, &exit) || exit.code != 128+int(syscall.SIGTERM) {
		t.Fatalf("signal exit status = %v, want %d", err, 128+int(syscall.SIGTERM))
	}
	if stderr != "" {
		t.Fatalf("signal child exit printed unexpected stderr: %q", stderr)
	}
}

func TestBuildRunEnv(t *testing.T) {
	t.Run("strips OBSCURO_PASSWORD and overrides by default", func(t *testing.T) {
		inherited := []string{
			"PATH=/usr/bin",
			"OBSCURO_PASSWORD=super-secret-master",
			"SHARED=from-env",
			"EMPTY_ENV=",
		}
		secrets := []runEnvEntry{
			{name: "SHARED", value: "from-vault"},
			{name: "EMPTY_ENV", value: "vault-fills-empty"},
			{name: "ADDED", value: "new-secret"},
		}
		got := buildRunEnv(inherited, secrets, false, false)
		want := []string{
			"PATH=/usr/bin",
			"SHARED=from-vault",
			"EMPTY_ENV=vault-fills-empty",
			"ADDED=new-secret",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("buildRunEnv = %q, want %q", got, want)
		}
	})

	t.Run("noOverride preserves inherited including empty and still strips OBSCURO_PASSWORD", func(t *testing.T) {
		inherited := []string{
			"OBSCURO_PASSWORD=super-secret-master",
			"SHARED=from-env",
			"EMPTY_ENV=",
		}
		secrets := []runEnvEntry{
			{name: "SHARED", value: "from-vault"},
			{name: "EMPTY_ENV", value: "vault-should-not-override"},
			{name: "ADDED", value: "new-secret"},
		}
		got := buildRunEnv(inherited, secrets, true, false)
		want := []string{
			"SHARED=from-env",
			"EMPTY_ENV=",
			"ADDED=new-secret",
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("buildRunEnv(noOverride) = %q, want %q", got, want)
		}
	})

	t.Run("explicit vault OBSCURO_PASSWORD secret is applied after stripping inherited master password", func(t *testing.T) {
		inherited := []string{"OBSCURO_PASSWORD=caller-master-password", "KEEP=1"}
		secrets := []runEnvEntry{{name: "OBSCURO_PASSWORD", value: "explicit-vault-secret"}}
		for _, noOverride := range []bool{false, true} {
			got := buildRunEnv(inherited, secrets, noOverride, false)
			want := []string{"KEEP=1", "OBSCURO_PASSWORD=explicit-vault-secret"}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("buildRunEnv(noOverride=%v) = %q, want %q", noOverride, got, want)
			}
		}
	})

	t.Run("case-insensitive matching on Windows", func(t *testing.T) {
		inherited := []string{
			"=C:=C:\\work",
			"obscuro_password=caller-master",
			"shared=from-env",
			"empty_var=",
		}
		secrets := []runEnvEntry{
			{name: "SHARED", value: "from-vault"},
			{name: "EMPTY_VAR", value: "from-vault-empty"},
			{name: "NEW_KEY", value: "added"},
		}
		gotNoOverride := buildRunEnv(inherited, secrets, true, true)
		wantNoOverride := []string{
			"=C:=C:\\work",
			"shared=from-env",
			"empty_var=",
			"NEW_KEY=added",
		}
		if !reflect.DeepEqual(gotNoOverride, wantNoOverride) {
			t.Fatalf("Windows noOverride = %q, want %q", gotNoOverride, wantNoOverride)
		}

		gotOverride := buildRunEnv(inherited, secrets, false, true)
		wantOverride := []string{
			"=C:=C:\\work",
			"SHARED=from-vault",
			"EMPTY_VAR=from-vault-empty",
			"NEW_KEY=added",
		}
		if !reflect.DeepEqual(gotOverride, wantOverride) {
			t.Fatalf("Windows override = %q, want %q", gotOverride, wantOverride)
		}
	})

	t.Run("Unix preserves lowercase obscuro_password", func(t *testing.T) {
		inherited := []string{"OBSCURO_PASSWORD=master", "obscuro_password=unrelated"}
		got := buildRunEnv(inherited, nil, false, false)
		want := []string{"obscuro_password=unrelated"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Unix case sensitivity = %q, want %q", got, want)
		}
	})

	t.Run("returns non-nil empty slice when only OBSCURO_PASSWORD was inherited", func(t *testing.T) {
		got := buildRunEnv([]string{"OBSCURO_PASSWORD=master"}, nil, false, false)
		if got == nil || len(got) != 0 {
			t.Fatalf("got = %#v, want non-nil empty slice", got)
		}
	})
}

func TestRunStripsObscuroPassword(t *testing.T) {
	setupRun(t)
	initVault(t)
	saveRunSecrets(t, "default", map[string]string{
		"OBSCURO_RUN_SECRET": "decrypted-value",
	})

	// Clear package-level --password flag left by initVault so authentication
	// genuinely resolves the master password from OBSCURO_PASSWORD.
	password = ""
	t.Setenv("OBSCURO_PASSWORD", testPassword)

	child := runHelperArgs(t, "env", "OBSCURO_PASSWORD", "OBSCURO_RUN_SECRET")
	out, stderr, err := execCmd(t, append([]string{"run", "--"}, child...)...)
	if err != nil || stderr != "" {
		t.Fatalf("run with OBSCURO_PASSWORD auth failed: err=%v, stderr=%q", err, stderr)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if _, leaked := got["OBSCURO_PASSWORD"]; leaked {
		t.Fatal("OBSCURO_PASSWORD leaked into child environment")
	}
	if got["OBSCURO_RUN_SECRET"] != "decrypted-value" {
		t.Fatalf("OBSCURO_RUN_SECRET = %q, want %q", got["OBSCURO_RUN_SECRET"], "decrypted-value")
	}
	if os.Getenv("OBSCURO_PASSWORD") != testPassword {
		t.Fatal("run modified parent OBSCURO_PASSWORD")
	}

	// Also stripped when authenticating via --password while OBSCURO_PASSWORD is set.
	out, stderr, err = execCmd(t, append([]string{"run", "--password", testPassword, "--"}, child...)...)
	if err != nil || stderr != "" {
		t.Fatalf("run with --password failed: err=%v, stderr=%q", err, stderr)
	}
	got = nil
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if _, leaked := got["OBSCURO_PASSWORD"]; leaked {
		t.Fatal("OBSCURO_PASSWORD leaked when --password flag was used")
	}

	// Explicit vault secret named OBSCURO_PASSWORD is still injected (not the inherited master password).
	saveRunSecrets(t, "default", map[string]string{
		"OBSCURO_PASSWORD":   "vault-explicit-value",
		"OBSCURO_RUN_SECRET": "decrypted-value",
	})
	for _, flagArgs := range [][]string{{"run", "--"}, {"run", "--no-override", "--"}} {
		password = ""
		runNoOverride = false
		out, stderr, err = execCmd(t, append(flagArgs, child...)...)
		if err != nil || stderr != "" {
			t.Fatalf("%v failed: err=%v, stderr=%q", flagArgs, err, stderr)
		}
		got = nil
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got["OBSCURO_PASSWORD"] != "vault-explicit-value" {
			t.Fatalf("%v: OBSCURO_PASSWORD = %q, want %q", flagArgs, got["OBSCURO_PASSWORD"], "vault-explicit-value")
		}
	}
}

func TestRunNoOverride(t *testing.T) {
	setupRun(t)
	initVault(t)
	t.Setenv("OBSCURO_RUN_EXISTING", "from-parent")
	t.Setenv("OBSCURO_RUN_EMPTY_PARENT", "")
	t.Setenv("OBSCURO_RUN_UNSET", "")
	if err := os.Unsetenv("OBSCURO_RUN_UNSET"); err != nil {
		t.Fatal(err)
	}

	saveRunSecrets(t, "default", map[string]string{
		"OBSCURO_RUN_EXISTING":     "from-vault",
		"OBSCURO_RUN_EMPTY_PARENT": "from-vault-over-empty",
		"OBSCURO_RUN_UNSET":        "from-vault-only",
	})

	keys := []string{"OBSCURO_RUN_EXISTING", "OBSCURO_RUN_EMPTY_PARENT", "OBSCURO_RUN_UNSET"}
	child := runHelperArgs(t, append([]string{"env"}, keys...)...)

	// With --no-override: inherited vars (including empty "") win; unset vault keys still load.
	out, stderr, err := execCmd(t, append([]string{"run", "--no-override", "--password", testPassword, "--"}, child...)...)
	if err != nil || stderr != "" {
		t.Fatalf("run --no-override failed: err=%v, stderr=%q", err, stderr)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	wantNoOverride := map[string]string{
		"OBSCURO_RUN_EXISTING":     "from-parent",
		"OBSCURO_RUN_EMPTY_PARENT": "",
		"OBSCURO_RUN_UNSET":        "from-vault-only",
	}
	if !reflect.DeepEqual(got, wantNoOverride) {
		t.Fatalf("--no-override env = %#v, want %#v", got, wantNoOverride)
	}

	// Default behavior (without --no-override): vault secrets override inherited vars.
	runNoOverride = false
	out, stderr, err = execCmd(t, append([]string{"run", "--password", testPassword, "--"}, child...)...)
	if err != nil || stderr != "" {
		t.Fatalf("default run failed: err=%v, stderr=%q", err, stderr)
	}
	got = nil
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	wantDefault := map[string]string{
		"OBSCURO_RUN_EXISTING":     "from-vault",
		"OBSCURO_RUN_EMPTY_PARENT": "from-vault-over-empty",
		"OBSCURO_RUN_UNSET":        "from-vault-only",
	}
	if !reflect.DeepEqual(got, wantDefault) {
		t.Fatalf("default env = %#v, want %#v", got, wantDefault)
	}
}

func TestRunNoOverrideInterspersedFlags(t *testing.T) {
	setupRun(t)
	initVault(t)
	want := []string{"--no-override", "--other", "value"}
	child := runHelperArgs(t, append([]string{"args"}, want...)...)

	// Both with explicit -- separator and without it, --no-override before the
	// command applies to obscuro while --no-override after it reaches the child.
	for _, prefix := range [][]string{
		{"run", "--no-override", "--password", testPassword, "--"},
		{"run", "--no-override", "--password", testPassword},
		{"run", "--password", testPassword, "--"},
		{"run", "--password", testPassword},
	} {
		runNoOverride = false
		out, stderr, err := execCmd(t, append(prefix, child...)...)
		if err != nil || stderr != "" {
			t.Fatalf("%v failed: err=%v, stderr=%q", prefix, err, stderr)
		}
		var got []string
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%v child args = %q, want %q", prefix, got, want)
		}
	}
}

func TestRunErrorsStillPrintToStderrAfterSilentChildExit(t *testing.T) {
	setupRun(t)
	initVault(t)

	// 1. Trigger a non-zero child exit, which sets cmd.SilenceErrors = true.
	_, stderr, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "exit", "42")...)...)
	var exit *exitErr
	if !errors.As(err, &exit) || exit.code != 42 {
		t.Fatalf("expected exit 42, got %v", err)
	}
	if stderr != "" {
		t.Fatalf("expected silent stderr for child exit, got %q", stderr)
	}

	// 2. Immediately invoke genuine obscuro errors WITHOUT manually resetting
	// runCmd.SilenceErrors: RunE must re-enable error output on stderr.
	_, stderr, err = execCmd(t, append([]string{"run", "--password", "wrong-password", "--"}, runHelperArgs(t, "exit", "0")...)...)
	if err == nil || !strings.Contains(stderr, "incorrect password") {
		t.Fatalf("auth error after silent child exit: err=%v, stderr=%q", err, stderr)
	}

	// Trigger silent exit again, then verify exec.Start failure still prints to stderr.
	_, stderr, err = execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "exit", "9")...)...)
	if !errors.As(err, &exit) || exit.code != 9 || stderr != "" {
		t.Fatalf("expected silent exit 9, got err=%v, stderr=%q", err, stderr)
	}
	_, stderr, err = execCmd(t, "run", "--password", testPassword, "--", filepath.Join(t.TempDir(), "does-not-exist"))
	if err == nil || !strings.Contains(stderr, "running command") {
		t.Fatalf("exec start error after silent child exit: err=%v, stderr=%q", err, stderr)
	}

	// 3. Verify genuine obscuro errors print to stderr via the real Execute() CLI entrypoint.
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{
			name: "wrong password",
			args: append([]string{"cli", "run", "--password", "wrong-password", "--"}, runHelperArgs(t, "exit", "0")...),
			want: "incorrect password",
		},
		{
			name: "missing executable",
			args: []string{"cli", "run", "--password", testPassword, "--", filepath.Join(t.TempDir(), "does-not-exist")},
			want: "running command",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			procArgs := runHelperArgs(t, tc.args...)
			process := exec.Command(procArgs[0], procArgs[1:]...)
			var cliStderr bytes.Buffer
			process.Stderr = &cliStderr
			var procExit *exec.ExitError
			if err := process.Run(); !errors.As(err, &procExit) || procExit.ExitCode() != 1 {
				t.Fatalf("CLI exit = %v, want exit code 1", err)
			}
			if !strings.Contains(cliStderr.String(), tc.want) {
				t.Fatalf("CLI stderr = %q, want substring %q", cliStderr.String(), tc.want)
			}
		})
	}
}
