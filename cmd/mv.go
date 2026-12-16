package cmd

import (
	"fmt"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var mvToNamespace string
var mvForce bool

var mvCmd = &cobra.Command{
	Use:     "mv <source-key> <dest-key>",
	Aliases: []string{"rename"},
	Short:   "Rename or move a secret across namespaces with AAD re-encryption",
	Long: `Renames a secret within the selected namespace, or moves it into another
namespace with --to-namespace. Because v2 ciphertexts authenticate their
(namespace, key) pair via AAD, mv decrypts the secret in memory, re-encrypts
it under the destination (namespace, key) in v2 format, and removes the old key.

Same-namespace renames are persisted in a single atomic write. Cross-namespace
moves persist the destination namespace before removing the source key so a
write failure never loses the secret.`,
	Example: `  obscuro mv OLD_KEY NEW_KEY
  obscuro rename OLD_KEY NEW_KEY -n staging
  obscuro mv DB_URL DB_URL --to-namespace production
  obscuro mv API_KEY PROD_API_KEY -n staging --to-namespace production --force`,
	Args:         cobra.ExactArgs(2),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		srcKey := args[0]
		dstKey := args[1]

		if srcKey == "" {
			return fmt.Errorf("source key cannot be empty")
		}
		if dstKey == "" {
			return fmt.Errorf("destination key cannot be empty")
		}

		srcNS := namespace
		dstNS := srcNS
		if cmd.Flags().Changed("to-namespace") || mvToNamespace != "" {
			if err := store.ValidateNamespace(mvToNamespace); err != nil {
				return err
			}
			dstNS = mvToNamespace
		}

		if srcNS == dstNS && srcKey == dstKey {
			return fmt.Errorf("source and destination are identical (secret '%s' in namespace '%s')", srcKey, srcNS)
		}

		key, cfg, err := authenticateWithConfig()
		if err != nil {
			return err
		}
		defer clear(key)

		srcSecrets, err := store.LoadNamespaceSecrets(srcNS)
		if err != nil {
			return err
		}
		srcEnc, ok := srcSecrets[srcKey]
		if !ok {
			return fmt.Errorf("secret '%s' not found in namespace '%s'", srcKey, srcNS)
		}

		var dstSecrets map[string]string
		if srcNS == dstNS {
			dstSecrets = srcSecrets
		} else {
			dstSecrets, err = store.LoadNamespaceSecrets(dstNS)
			if err != nil {
				return err
			}
		}

		if _, exists := dstSecrets[dstKey]; exists && !mvForce {
			return fmt.Errorf("secret '%s' already exists in namespace '%s' — pass --force to overwrite", dstKey, dstNS)
		}

		plaintext, err := decryptSecretForVault(cfg, key, srcEnc, srcNS, srcKey)
		if err != nil {
			return fmt.Errorf("decrypting secret '%s' in namespace '%s': %w", srcKey, srcNS, err)
		}
		defer clear(plaintext)

		dstEnc, err := crypto.EncryptSecret(key, plaintext, dstNS, dstKey)
		if err != nil {
			return fmt.Errorf("encrypting secret '%s' for namespace '%s': %w", dstKey, dstNS, err)
		}

		if srcNS == dstNS {
			dstSecrets[dstKey] = dstEnc
			delete(dstSecrets, srcKey)
			if err := store.SaveNamespaceSecrets(srcNS, dstSecrets); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Secret '%s' renamed to '%s' in namespace '%s'.\n", srcKey, dstKey, srcNS)
			return nil
		}

		// Cross-namespace move: write destination first so a failure never loses the secret.
		dstSecrets[dstKey] = dstEnc
		if err := store.SaveNamespaceSecrets(dstNS, dstSecrets); err != nil {
			return fmt.Errorf("saving destination namespace %q: %w", dstNS, err)
		}
		delete(srcSecrets, srcKey)
		if err := store.SaveNamespaceSecrets(srcNS, srcSecrets); err != nil {
			return fmt.Errorf("removing '%s' from source namespace %q (secret was already saved in namespace %q as '%s'): %w", srcKey, srcNS, dstNS, dstKey, err)
		}

		fmt.Fprintf(cmd.ErrOrStderr(), "Secret '%s' moved from namespace '%s' to '%s' in namespace '%s'.\n", srcKey, srcNS, dstKey, dstNS)
		return nil
	},
}

func init() {
	mvCmd.Flags().StringVar(&mvToNamespace, "to-namespace", "", "destination namespace (defaults to source --namespace)")
	mvCmd.Flags().BoolVarP(&mvForce, "force", "f", false, "overwrite destination key if it already exists")
	rootCmd.AddCommand(mvCmd)
}
