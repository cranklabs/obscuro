package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/janklabs/obscuro/internal/crypto"
	"github.com/janklabs/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var runNoOverride bool

const obscuroPasswordEnv = "OBSCURO_PASSWORD"

type runEnvEntry struct {
	name  string
	value string
}

// buildRunEnv builds the child process environment from the inherited
// environment and decrypted namespace secrets:
//   - OBSCURO_PASSWORD is stripped from the inherited environment so the vault
//     master password is not exposed to the child process.
//   - When noOverride is false, namespace secrets override matching inherited
//     environment variables in place (without leaving duplicate keys).
//   - When noOverride is true, inherited environment variables (excluding the
//     stripped OBSCURO_PASSWORD) take precedence over matching namespace
//     secrets, even when the inherited value is empty.
//   - When caseInsensitive is true (Windows), key matching is case-insensitive.
func buildRunEnv(inherited []string, secrets []runEnvEntry, noOverride, caseInsensitive bool) []string {
	norm := func(k string) string {
		if caseInsensitive {
			return strings.ToLower(k)
		}
		return k
	}
	passwordKey := norm(obscuroPasswordEnv)

	env := make([]string, 0, len(inherited)+len(secrets))
	indexByKey := make(map[string]int, len(inherited)+len(secrets))
	inheritedKeys := make(map[string]bool, len(inherited))

	for _, entry := range inherited {
		k, _, hasEq := strings.Cut(entry, "=")
		if hasEq && k != "" {
			nk := norm(k)
			if nk == passwordKey {
				continue
			}
			inheritedKeys[nk] = true
			if idx, exists := indexByKey[nk]; exists {
				env[idx] = entry
				continue
			}
			indexByKey[nk] = len(env)
		}
		env = append(env, entry)
	}

	for _, s := range secrets {
		nk := norm(s.name)
		if noOverride && inheritedKeys[nk] {
			continue
		}
		if idx, exists := indexByKey[nk]; exists {
			env[idx] = s.name + "=" + s.value
			continue
		}
		indexByKey[nk] = len(env)
		env = append(env, s.name+"="+s.value)
	}

	return env
}

var runCmd = &cobra.Command{
	Use:   "run [flags] -- COMMAND [args...]",
	Short: "Run a command with secrets loaded as environment variables",
	Long: `Decrypts all secrets in the selected namespace and adds them to the command's
environment. Secrets override existing environment variables with the same name
unless --no-override is set. OBSCURO_PASSWORD is stripped from the inherited
environment so the vault master password is not exposed to the child process.
Without --namespace/-n, only the default namespace is loaded.

The command runs directly, without a shell, in the current working directory.
Its stdin, stdout, stderr, and exit status are preserved. Your shell's environment
is not modified, and Obscuro does not write decrypted values to disk.

Place Obscuro flags before -- and the command and its arguments after it.`,
	Example: `  obscuro run -n my-app -- docker compose up -d
  obscuro run -- npm start
  obscuro run --no-override -- npm start
  obscuro run -n production -- sh -c './build.sh && ./deploy.sh'`,
	Args:                  cobra.MinimumNArgs(1),
	DisableFlagsInUseLine: true,
	SilenceUsage:          true,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Ensure genuine obscuro errors (auth, decryption, invalid env, exec
		// start) are always printed by Cobra. Only non-zero child exits silence
		// Cobra's duplicate error line below.
		cmd.SilenceErrors = false

		key, err := authenticate()
		if err != nil {
			return err
		}
		secrets, err := store.LoadNamespaceSecrets(namespace)
		if err != nil {
			return err
		}

		names := store.ListKeys(secrets)
		secretEntries := make([]runEnvEntry, 0, len(names))
		for _, name := range names {
			if name == "" || strings.ContainsAny(name, "=\x00") {
				return fmt.Errorf("secret %q cannot be used as an environment variable: name is empty or contains '=' or NUL", name)
			}
			value, err := crypto.DecryptSecret(key, secrets[name], namespace, name)
			if err != nil {
				return fmt.Errorf("decrypting secret %q: %w", name, err)
			}
			if strings.IndexByte(string(value), 0) >= 0 {
				return fmt.Errorf("secret %q cannot be used as an environment variable: value contains NUL", name)
			}
			secretEntries = append(secretEntries, runEnvEntry{name: name, value: string(value)})
		}

		child := exec.CommandContext(cmd.Context(), args[0], args[1:]...)
		child.Env = buildRunEnv(os.Environ(), secretEntries, runNoOverride, runtime.GOOS == "windows")
		child.Stdin = cmd.InOrStdin()
		child.Stdout = Stdout
		child.Stderr = cmd.ErrOrStderr()

		if err := runWithSignals(child); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code := exit.ExitCode()
				if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
					code = 128 + int(status.Signal())
				}
				cmd.SilenceErrors = true
				return &exitErr{code: code, msg: fmt.Sprintf("command exited with status %d", code)}
			}
			return fmt.Errorf("running command: %w", err)
		}
		return nil
	},
}

// runWithSignals forwards interrupts and termination requests while waiting for
// the child. On Unix, this also handles signals sent only to Obscuro's PID.
func runWithSignals(child *exec.Cmd) error {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	if err := child.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case sig := <-signals:
				_ = child.Process.Signal(sig)
			case <-done:
				return
			}
		}
	}()
	return child.Wait()
}

func init() {
	runCmd.Flags().BoolVar(&runNoOverride, "no-override", false, "keep existing environment variables instead of overriding them with vault secrets")
	// Once the executable is encountered, remaining flags belong to it. The
	// explicit -- separator is recommended but not required for simple commands.
	runCmd.Flags().SetInterspersed(false)
	rootCmd.AddCommand(runCmd)
}
