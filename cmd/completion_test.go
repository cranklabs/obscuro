package cmd

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/guneet-xyz/obscuro/internal/version"
	"github.com/spf13/cobra"
)

func withStderrTTY(t *testing.T, isTTY bool) {
	t.Helper()
	orig := isStderrTTYFn
	isStderrTTYFn = func() bool { return isTTY }
	t.Cleanup(func() { isStderrTTYFn = orig })
}

func withUpdateCheckCounter(t *testing.T, latest string, err error) *atomic.Int32 {
	t.Helper()
	var count atomic.Int32
	orig := fetchLatestTagFn
	fetchLatestTagFn = func() (string, error) {
		count.Add(1)
		return latest, err
	}
	t.Cleanup(func() { fetchLatestTagFn = orig })
	return &count
}

func withNoPasswordPrompt(t *testing.T) {
	t.Helper()
	t.Setenv("OBSCURO_PASSWORD", "")
	orig := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		t.Fatalf("unexpected password prompt during completion: %q", prompt)
		return "", nil
	}
	t.Cleanup(func() { promptPasswordFn = orig })
}

func resetCompletionFlagState() {
	namespace = store.DefaultNamespace
	mvToNamespace = ""
	authBackend = ""
	onConflict = "fail"
	setFormat = defaultGenerateFormat

	for _, pair := range []struct {
		cmd  *cobra.Command
		name string
	}{
		{rootCmd, "namespace"},
		{mvCmd, "to-namespace"},
		{authStoreCmd, "backend"},
		{importCmd, "on-conflict"},
		{setCmd, "format"},
	} {
		if f := pair.cmd.Flag(pair.name); f != nil {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
	}
}

func removeDefaultCompletionCmd() {
	for _, sub := range rootCmd.Commands() {
		if sub.Name() == "completion" {
			rootCmd.RemoveCommand(sub)
			return
		}
	}
}

// execCompletion invokes rootCmd for completion commands (__complete,
// __completeNoDesc, or completion <shell>) capturing Cobra's OutOrStdout,
// ErrOrStderr, and os.Stderr.
func execCompletion(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetCompletionFlagState()
	removeDefaultCompletionCmd()

	var outBuf, cobraErrBuf, osStderrBuf bytes.Buffer
	rootCmd.SetOut(&outBuf)
	rootCmd.SetErr(&cobraErrBuf)
	Stdout = &outBuf
	rootCmd.SetArgs(args)

	origOSStderr := os.Stderr
	r, w, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatalf("os.Pipe: %v", pipeErr)
	}
	os.Stderr = w
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&osStderrBuf, r)
		close(done)
	}()

	err := rootCmd.Execute()

	_ = w.Close()
	<-done
	os.Stderr = origOSStderr
	Stdout = os.Stdout
	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)
	removeDefaultCompletionCmd()
	resetCompletionFlagState()

	return outBuf.String(), cobraErrBuf.String() + osStderrBuf.String(), err
}

func parseCompletionOutput(t *testing.T, out string) ([]string, cobra.ShellCompDirective) {
	t.Helper()
	trimmed := strings.TrimRight(out, "\r\n")
	if trimmed == "" {
		t.Fatalf("expected completion output with directive line, got empty output")
	}
	lines := strings.Split(trimmed, "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if !strings.HasPrefix(last, ":") {
		t.Fatalf("expected trailing directive line starting with ':', got %q (full output: %q)", last, out)
	}
	dirNum, err := strconv.Atoi(strings.TrimPrefix(last, ":"))
	if err != nil {
		t.Fatalf("parsing directive %q: %v", last, err)
	}
	var items []string
	for _, line := range lines[:len(lines)-1] {
		items = append(items, strings.TrimSpace(line))
	}
	return items, cobra.ShellCompDirective(dirNum)
}

func TestShouldCheckForUpdate(t *testing.T) {
	setUpgradeVersion(t, "v1.0.0")
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "")
	t.Setenv("CI", "")
	withStderrTTY(t, true)

	// Build a synthetic Cobra completion command tree matching InitDefaultCompletionCmd.
	compRoot := &cobra.Command{Use: "completion"}
	compBash := &cobra.Command{Use: "bash"}
	compZsh := &cobra.Command{Use: "zsh"}
	compFish := &cobra.Command{Use: "fish"}
	compPS := &cobra.Command{Use: "powershell"}
	compRoot.AddCommand(compBash, compZsh, compFish, compPS)

	completeReq := &cobra.Command{Use: cobra.ShellCompRequestCmd}
	completeNoDescReq := &cobra.Command{Use: cobra.ShellCompNoDescRequestCmd}
	helpCmd := &cobra.Command{Use: "help"}

	skipped := []struct {
		name string
		cmd  *cobra.Command
	}{
		{"nil", nil},
		{"__complete", completeReq},
		{"__completeNoDesc", completeNoDescReq},
		{"completion", compRoot},
		{"completion bash", compBash},
		{"completion zsh", compZsh},
		{"completion fish", compFish},
		{"completion powershell", compPS},
		{"help", helpCmd},
		{"upgrade", upgradeCmd},
		{"version", versionCmd},
		{"run", runCmd},
		{"inject", injectCmd},
		{"get", getCmd},
		{"list", listCmd},
		{"namespace list", namespaceListCmd},
	}

	for _, tc := range skipped {
		t.Run("skip/"+tc.name, func(t *testing.T) {
			if shouldCheckForUpdate(tc.cmd) {
				t.Errorf("shouldCheckForUpdate(%s) = true, want false", tc.name)
			}
		})
	}

	interactive := []struct {
		name string
		cmd  *cobra.Command
	}{
		{"set", setCmd},
		{"migrate", migrateCmd},
		{"rekey", rekeyCmd},
		{"edit", editCmd},
		{"remove", removeCmd},
		{"mv", mvCmd},
		{"namespace delete", namespaceDeleteCmd},
	}

	for _, tc := range interactive {
		t.Run("check/"+tc.name, func(t *testing.T) {
			if !shouldCheckForUpdate(tc.cmd) {
				t.Errorf("shouldCheckForUpdate(%s) = false, want true", tc.name)
			}
		})
	}

	t.Run("skip/non-TTY stderr", func(t *testing.T) {
		withStderrTTY(t, false)
		if shouldCheckForUpdate(setCmd) {
			t.Errorf("shouldCheckForUpdate(set) with non-TTY stderr = true, want false")
		}
	})

	t.Run("skip/OBSCURO_NO_UPDATE_CHECK=1", func(t *testing.T) {
		t.Setenv("OBSCURO_NO_UPDATE_CHECK", "1")
		if shouldCheckForUpdate(setCmd) {
			t.Errorf("shouldCheckForUpdate(set) with OBSCURO_NO_UPDATE_CHECK=1 = true, want false")
		}
	})

	t.Run("skip/CI=true", func(t *testing.T) {
		t.Setenv("CI", "true")
		if shouldCheckForUpdate(setCmd) {
			t.Errorf("shouldCheckForUpdate(set) with CI=true = true, want false")
		}
	})

	t.Run("skip/CI=1", func(t *testing.T) {
		t.Setenv("CI", "1")
		if shouldCheckForUpdate(setCmd) {
			t.Errorf("shouldCheckForUpdate(set) with CI=1 = true, want false")
		}
	})

	t.Run("check/CI=false", func(t *testing.T) {
		t.Setenv("CI", "false")
		if !shouldCheckForUpdate(setCmd) {
			t.Errorf("shouldCheckForUpdate(set) with CI=false = false, want true")
		}
	})

	t.Run("skip/dev version", func(t *testing.T) {
		prev := version.Version
		version.Version = "dev"
		t.Cleanup(func() { version.Version = prev })
		if shouldCheckForUpdate(setCmd) {
			t.Errorf("shouldCheckForUpdate(set) with version=dev = true, want false")
		}
	})
}

func TestUpdateCheckEndToEnd(t *testing.T) {
	setup(t)
	initVault(t)
	if _, _, err := execCmd(t, "set", "API_KEY", "--value", "secret", "--password", testPassword); err != nil {
		t.Fatalf("seed secret: %v", err)
	}

	setUpgradeVersion(t, "v1.0.0")
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "")
	t.Setenv("CI", "")
	withStderrTTY(t, true)
	calls := withUpdateCheckCounter(t, "v2.0.0", nil)

	// Piped / machine-consumed / completion commands must NEVER fire the update check,
	// even when stderr is a TTY and version != "dev".
	for _, args := range [][]string{
		{"version"},
		{"list"},
		{"namespace", "list"},
		{"get", "API_KEY", "--password", testPassword},
	} {
		_, stderr, err := execCmd(t, args...)
		if err != nil {
			t.Fatalf("execCmd(%v) failed: %v", args, err)
		}
		if strings.Contains(stderr, "A new version of obscuro is available") {
			t.Errorf("execCmd(%v) unexpectedly printed update notice: %q", args, stderr)
		}
	}
	for _, args := range [][]string{
		{cobra.ShellCompRequestCmd, "get", ""},
		{cobra.ShellCompNoDescRequestCmd, "get", ""},
		{"completion", "bash"},
		{"completion", "zsh"},
	} {
		_, stderr, err := execCompletion(t, args...)
		if err != nil {
			t.Fatalf("execCompletion(%v) failed: %v", args, err)
		}
		if strings.Contains(stderr, "A new version of obscuro is available") {
			t.Errorf("execCompletion(%v) unexpectedly printed update notice: %q", args, stderr)
		}
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("expected 0 update-check network calls across skipped commands, got %d", got)
	}

	// Non-TTY stderr skips update check even on an interactive command (set).
	withStderrTTY(t, false)
	_, stderr, err := execCmd(t, "set", "OTHER_KEY", "--value", "v2", "--password", testPassword)
	if err != nil {
		t.Fatalf("set (non-TTY) failed: %v", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("expected 0 update-check calls on non-TTY stderr, got %d", got)
	}
	if strings.Contains(stderr, "A new version of obscuro is available") {
		t.Errorf("non-TTY stderr unexpectedly printed update notice: %q", stderr)
	}

	// TTY stderr on an interactive command DOES fire the update check and prints the notice.
	withStderrTTY(t, true)
	_, stderr, err = execCmd(t, "set", "OTHER_KEY", "--value", "v3", "--password", testPassword)
	if err != nil {
		t.Fatalf("set (TTY) failed: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 update-check call on interactive TTY command, got %d", got)
	}
	if !strings.Contains(stderr, "A new version of obscuro is available: v2.0.0 (current: v1.0.0)") {
		t.Errorf("expected update notice on TTY stderr, got %q", stderr)
	}
}

func TestCompletionNamespaces(t *testing.T) {
	setup(t)
	initVault(t)
	for _, ns := range []string{"staging", "production"} {
		if _, _, err := execCmd(t, "set", "KEY", "-n", ns, "--value", "v", "--password", testPassword); err != nil {
			t.Fatalf("seed %s: %v", ns, err)
		}
	}

	setUpgradeVersion(t, "v1.0.0")
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "")
	t.Setenv("CI", "")
	withStderrTTY(t, true)
	calls := withUpdateCheckCounter(t, "v9.9.9", nil)
	withNoPasswordPrompt(t)

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"short flag -n empty", []string{cobra.ShellCompRequestCmd, "-n", ""}, []string{"default", "production", "staging"}},
		{"long flag --namespace empty", []string{cobra.ShellCompRequestCmd, "--namespace", ""}, []string{"default", "production", "staging"}},
		{"short flag -n prefix", []string{cobra.ShellCompRequestCmd, "-n", "p"}, []string{"production"}},
		{"subcommand -n empty", []string{cobra.ShellCompRequestCmd, "get", "-n", ""}, []string{"default", "production", "staging"}},
		{"mv --to-namespace empty", []string{cobra.ShellCompRequestCmd, "mv", "--to-namespace", ""}, []string{"default", "production", "staging"}},
		{"mv --to-namespace prefix", []string{cobra.ShellCompRequestCmd, "mv", "--to-namespace", "st"}, []string{"staging"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := execCompletion(t, tc.args...)
			if err != nil {
				t.Fatalf("execCompletion(%v) error: %v", tc.args, err)
			}
			got, dir := parseCompletionOutput(t, out)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("completions = %v, want %v", got, tc.want)
			}
			if dir != cobra.ShellCompDirectiveNoFileComp {
				t.Errorf("directive = %v, want ShellCompDirectiveNoFileComp", dir)
			}
		})
	}

	if got := calls.Load(); got != 0 {
		t.Errorf("expected 0 update-check calls during namespace completion, got %d", got)
	}
}

func TestCompletionSecretKeys(t *testing.T) {
	setup(t)
	initVault(t)
	for _, k := range []string{"ZETA", "ALPHA", "BETA"} {
		if _, _, err := execCmd(t, "set", k, "--value", "val-"+k, "--password", testPassword); err != nil {
			t.Fatalf("seed default %s: %v", k, err)
		}
	}
	for _, k := range []string{"PROD_B", "PROD_A"} {
		if _, _, err := execCmd(t, "set", k, "-n", "production", "--value", "val-"+k, "--password", testPassword); err != nil {
			t.Fatalf("seed production %s: %v", k, err)
		}
	}

	setUpgradeVersion(t, "v1.0.0")
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "")
	t.Setenv("CI", "")
	withStderrTTY(t, true)
	calls := withUpdateCheckCounter(t, "v9.9.9", nil)
	withNoPasswordPrompt(t)

	defaultKeys := []string{"ALPHA", "BETA", "ZETA"}
	prodKeys := []string{"PROD_A", "PROD_B"}

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"get default", []string{cobra.ShellCompRequestCmd, "get", ""}, defaultKeys},
		{"get prefix", []string{cobra.ShellCompRequestCmd, "get", "A"}, []string{"ALPHA"}},
		{"get NoDesc", []string{cobra.ShellCompNoDescRequestCmd, "get", ""}, defaultKeys},
		{"-n production get", []string{cobra.ShellCompRequestCmd, "-n", "production", "get", ""}, prodKeys},
		{"get -n production", []string{cobra.ShellCompRequestCmd, "get", "-n", "production", ""}, prodKeys},
		{"--namespace production get prefix", []string{cobra.ShellCompRequestCmd, "--namespace", "production", "get", "PROD_B"}, []string{"PROD_B"}},
		{"set default", []string{cobra.ShellCompRequestCmd, "set", ""}, defaultKeys},
		{"edit default", []string{cobra.ShellCompRequestCmd, "edit", ""}, defaultKeys},
		{"remove default", []string{cobra.ShellCompRequestCmd, "remove", ""}, defaultKeys},
		{"rm alias default", []string{cobra.ShellCompRequestCmd, "rm", ""}, defaultKeys},
		{"mv arg 0 default", []string{cobra.ShellCompRequestCmd, "mv", ""}, defaultKeys},
		{"rename alias arg 0 default", []string{cobra.ShellCompRequestCmd, "rename", ""}, defaultKeys},
		{"mv arg 0 production", []string{cobra.ShellCompRequestCmd, "-n", "production", "mv", ""}, prodKeys},
		{"mv arg 1 empty", []string{cobra.ShellCompRequestCmd, "mv", "ALPHA", ""}, nil},
		{"get arg 1 empty", []string{cobra.ShellCompRequestCmd, "get", "ALPHA", ""}, nil},
		{"set arg 1 empty", []string{cobra.ShellCompRequestCmd, "set", "ALPHA", ""}, nil},
		{"edit arg 1 empty", []string{cobra.ShellCompRequestCmd, "edit", "ALPHA", ""}, nil},
		{"remove arg 1 empty", []string{cobra.ShellCompRequestCmd, "remove", "ALPHA", ""}, nil},
		{"absent namespace returns empty", []string{cobra.ShellCompRequestCmd, "-n", "absent", "get", ""}, nil},
		{"invalid namespace returns empty cleanly", []string{cobra.ShellCompRequestCmd, "-n", "../bad", "get", ""}, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := execCompletion(t, tc.args...)
			if err != nil {
				t.Fatalf("execCompletion(%v) error: %v", tc.args, err)
			}
			got, dir := parseCompletionOutput(t, out)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("completions = %v, want %v", got, tc.want)
			}
			if dir != cobra.ShellCompDirectiveNoFileComp {
				t.Errorf("directive = %v, want ShellCompDirectiveNoFileComp", dir)
			}
		})
	}

	// Completing an absent namespace must remain strictly read-only.
	if _, err := os.Stat(filepath.Join(".obscuro", "namespaces", "absent.json")); !os.IsNotExist(err) {
		t.Errorf("completion created absent namespace file: err=%v", err)
	}

	if got := calls.Load(); got != 0 {
		t.Errorf("expected 0 update-check calls during key completion, got %d", got)
	}
}

func TestCompletionNamespaceDelete(t *testing.T) {
	setup(t)
	initVault(t)
	withNoPasswordPrompt(t)

	// Vault with only default namespace returns empty (default cannot be deleted).
	out, _, err := execCompletion(t, cobra.ShellCompRequestCmd, "namespace", "delete", "")
	if err != nil {
		t.Fatalf("namespace delete completion error: %v", err)
	}
	got, dir := parseCompletionOutput(t, out)
	if len(got) != 0 {
		t.Errorf("expected empty completions with only default namespace, got %v", got)
	}
	if dir != cobra.ShellCompDirectiveNoFileComp {
		t.Errorf("directive = %v, want ShellCompDirectiveNoFileComp", dir)
	}

	for _, ns := range []string{"staging", "production"} {
		if _, _, err := execCmd(t, "set", "K", "-n", ns, "--value", "v", "--password", testPassword); err != nil {
			t.Fatalf("seed %s: %v", ns, err)
		}
	}

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"excludes default", []string{cobra.ShellCompRequestCmd, "namespace", "delete", ""}, []string{"production", "staging"}},
		{"rm alias excludes default", []string{cobra.ShellCompRequestCmd, "namespace", "rm", ""}, []string{"production", "staging"}},
		{"prefix filter", []string{cobra.ShellCompRequestCmd, "namespace", "delete", "st"}, []string{"staging"}},
		{"arg 1 returns empty", []string{cobra.ShellCompRequestCmd, "namespace", "delete", "production", ""}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := execCompletion(t, tc.args...)
			if err != nil {
				t.Fatalf("execCompletion(%v) error: %v", tc.args, err)
			}
			got, dir := parseCompletionOutput(t, out)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("completions = %v, want %v", got, tc.want)
			}
			if dir != cobra.ShellCompDirectiveNoFileComp {
				t.Errorf("directive = %v, want ShellCompDirectiveNoFileComp", dir)
			}
		})
	}
}

func TestCompletionStaticFlags(t *testing.T) {
	setup(t)
	withNoPasswordPrompt(t)

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"auth store --backend", []string{cobra.ShellCompRequestCmd, "auth", "store", "--backend", ""}, []string{"keychain", "file"}},
		{"auth store --backend prefix", []string{cobra.ShellCompRequestCmd, "auth", "store", "--backend", "k"}, []string{"keychain"}},
		{"import --on-conflict", []string{cobra.ShellCompRequestCmd, "import", "--on-conflict", ""}, []string{"fail", "skip", "overwrite"}},
		{"set --format", []string{cobra.ShellCompRequestCmd, "set", "--format", ""}, []string{"base64url", "base64", "hex", "alphanumeric"}},
		{"set --format prefix", []string{cobra.ShellCompRequestCmd, "set", "--format", "b"}, []string{"base64url", "base64"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := execCompletion(t, tc.args...)
			if err != nil {
				t.Fatalf("execCompletion(%v) error: %v", tc.args, err)
			}
			got, dir := parseCompletionOutput(t, out)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("completions = %v, want %v", got, tc.want)
			}
			if dir != cobra.ShellCompDirectiveNoFileComp {
				t.Errorf("directive = %v, want ShellCompDirectiveNoFileComp", dir)
			}
		})
	}
}

func TestCompletionUninitializedAndOutsideGitRepo(t *testing.T) {
	invocations := [][]string{
		{cobra.ShellCompRequestCmd, "-n", ""},
		{cobra.ShellCompRequestCmd, "get", ""},
		{cobra.ShellCompRequestCmd, "mv", ""},
		{cobra.ShellCompRequestCmd, "mv", "--to-namespace", ""},
		{cobra.ShellCompRequestCmd, "namespace", "delete", ""},
	}

	t.Run("uninitialized git repo", func(t *testing.T) {
		setup(t) // git init only; obscuro init NOT run
		withNoPasswordPrompt(t)
		for _, args := range invocations {
			out, _, err := execCompletion(t, args...)
			if err != nil {
				t.Fatalf("execCompletion(%v) error: %v", args, err)
			}
			got, dir := parseCompletionOutput(t, out)
			if len(got) != 0 {
				t.Errorf("execCompletion(%v) = %v, want empty", args, got)
			}
			if dir != cobra.ShellCompDirectiveNoFileComp {
				t.Errorf("execCompletion(%v) directive = %v, want ShellCompDirectiveNoFileComp", args, dir)
			}
		}
	})

	t.Run("outside git repo", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chdir(dir); err != nil {
			t.Fatal(err)
		}
		store.ResetRoot()
		t.Cleanup(store.ResetRoot)
		withNoPasswordPrompt(t)

		for _, args := range invocations {
			out, _, err := execCompletion(t, args...)
			if err != nil {
				t.Fatalf("execCompletion(%v) error: %v", args, err)
			}
			got, compDir := parseCompletionOutput(t, out)
			if len(got) != 0 {
				t.Errorf("execCompletion(%v) = %v, want empty", args, got)
			}
			if compDir != cobra.ShellCompDirectiveNoFileComp {
				t.Errorf("execCompletion(%v) directive = %v, want ShellCompDirectiveNoFileComp", args, compDir)
			}
		}
	})
}

func TestCompletionScripts(t *testing.T) {
	setup(t)
	setUpgradeVersion(t, "v1.0.0")
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "")
	t.Setenv("CI", "")
	withStderrTTY(t, true)
	calls := withUpdateCheckCounter(t, "v9.9.9", nil)
	withNoPasswordPrompt(t)

	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(shell, func(t *testing.T) {
			out, stderr, err := execCompletion(t, "completion", shell)
			if err != nil {
				t.Fatalf("completion %s failed: %v (stderr: %s)", shell, err, stderr)
			}
			if !strings.Contains(out, "obscuro") || !strings.Contains(out, cobra.ShellCompRequestCmd) {
				t.Errorf("completion %s output missing expected markers (len=%d)", shell, len(out))
			}
			if strings.Contains(stderr, "A new version of obscuro is available") {
				t.Errorf("completion %s unexpectedly printed update notice: %q", shell, stderr)
			}
		})
	}

	// Passing an invalid -n flag to completion must not fail PersistentPreRunE.
	out, _, err := execCompletion(t, "-n", "../invalid", "completion", "bash")
	if err != nil {
		t.Fatalf("completion bash with invalid -n failed: %v", err)
	}
	if !strings.Contains(out, "obscuro") {
		t.Errorf("completion bash with invalid -n produced empty/unexpected output")
	}

	if got := calls.Load(); got != 0 {
		t.Errorf("expected 0 update-check calls across completion script generation, got %d", got)
	}
}
