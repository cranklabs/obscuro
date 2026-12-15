package cmd

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/janklabs/obscuro/internal/crypto"
	"github.com/janklabs/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var injectStrict bool
var injectCheck bool

var placeholderRe = regexp.MustCompile(`__([A-Z][A-Z0-9_]*)__`)

var injectCmd = &cobra.Command{
	Use:   "inject",
	Short: "Replace __KEY__ placeholders in stdin with decrypted secrets",
	Long: `Reads stdin, replaces all __KEY__ placeholders with their decrypted
secret values from the selected namespace, and writes the result to stdout.
Use --namespace/-n to select a namespace; secrets never fall back to another namespace.

Designed for use as a Helm post-renderer:
  helm install myrelease ./chart --post-renderer obscuro --post-renderer-args inject

If stdin contains no __KEY__ placeholders, authentication and decryption are
skipped and stdin is passed through unchanged.

Use --check to validate that every __KEY__ placeholder in stdin exists in the
selected namespace without authenticating, decrypting any secret values, or
writing template output to stdout.

By default, unresolved placeholders are left as-is and reported to stderr.
Use --strict (or set OBSCURO_INJECT_STRICT=1) to fail when placeholders cannot
be resolved; in strict mode no output is written to stdout on failure.`,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if !store.IsInitialized() {
			return fmt.Errorf("not initialized — run 'obscuro init' first")
		}

		strict := injectStrict || os.Getenv("OBSCURO_INJECT_STRICT") == "1"

		input, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}

		referencedSet := map[string]struct{}{}
		for _, m := range placeholderRe.FindAllSubmatch(input, -1) {
			referencedSet[string(m[1])] = struct{}{}
		}
		referenced := make([]string, 0, len(referencedSet))
		for name := range referencedSet {
			referenced = append(referenced, name)
		}
		sort.Strings(referenced)

		if injectCheck {
			secrets, err := store.LoadNamespaceSecrets(namespace)
			if err != nil {
				return err
			}

			var missing []string
			for _, name := range referenced {
				if _, ok := secrets[name]; !ok {
					missing = append(missing, name)
				}
			}

			if len(missing) > 0 {
				return fmt.Errorf("unresolved placeholders: %s", strings.Join(missing, ", "))
			}

			if len(referenced) == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "No placeholders found.")
				return nil
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "Verified: %s\n", strings.Join(referenced, ", "))
			return nil
		}

		if len(referenced) == 0 {
			fmt.Fprintln(cmd.ErrOrStderr(), "No secrets injected.")
			fmt.Fprint(Stdout, string(input))
			return nil
		}

		key, err := authenticate()
		if err != nil {
			return err
		}

		secrets, err := store.LoadNamespaceSecrets(namespace)
		if err != nil {
			return err
		}

		decrypted := make(map[string]string, len(referenced))
		var unresolved []string
		for _, name := range referenced {
			enc, ok := secrets[name]
			if !ok {
				unresolved = append(unresolved, name)
				continue
			}
			plain, err := crypto.DecryptSecret(key, enc, namespace, name)
			if err != nil {
				return fmt.Errorf("decrypting '%s': %w", name, err)
			}
			decrypted[name] = string(plain)
		}

		if len(unresolved) > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: unresolved placeholders: %s\n", strings.Join(unresolved, ", "))
		}

		if strict && len(unresolved) > 0 {
			return fmt.Errorf("unresolved placeholders: %s", strings.Join(unresolved, ", "))
		}

		output, injected := replacePlaceholders(string(input), decrypted)

		if len(injected) > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "Injected: %s\n", strings.Join(injected, ", "))
		} else if len(unresolved) == 0 {
			fmt.Fprintln(cmd.ErrOrStderr(), "No secrets injected.")
		}

		fmt.Fprint(Stdout, output)
		return nil
	},
}

// replacePlaceholders performs a single-pass substitution of __KEY__ placeholders
// in input using decrypted values. Substituted values are never re-scanned,
// preventing double-substitution when a secret value contains another placeholder.
// It returns the rendered output and the sorted, deduplicated list of injected keys.
func replacePlaceholders(input string, decrypted map[string]string) (string, []string) {
	if len(decrypted) == 0 {
		return input, nil
	}

	injectedSet := make(map[string]struct{}, len(decrypted))
	output := placeholderRe.ReplaceAllStringFunc(input, func(match string) string {
		name := match[2 : len(match)-2]
		if value, ok := decrypted[name]; ok {
			injectedSet[name] = struct{}{}
			return value
		}
		return match
	})

	injected := make([]string, 0, len(injectedSet))
	for name := range injectedSet {
		injected = append(injected, name)
	}
	sort.Strings(injected)
	return output, injected
}

func init() {
	injectCmd.Flags().BoolVar(&injectStrict, "strict", false, "fail on unresolved __KEY__ placeholders (default: warn-only)")
	injectCmd.Flags().BoolVar(&injectCheck, "check", false, "validate that all __KEY__ placeholders exist in the selected namespace without decrypting or writing output")
	rootCmd.AddCommand(injectCmd)
}
