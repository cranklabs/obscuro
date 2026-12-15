package cmd

import (
	"fmt"

	"github.com/janklabs/obscuro/internal/crypto"
	"github.com/janklabs/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var getCmd = &cobra.Command{
	Use:          "get KEY",
	Short:        "Decrypt and print a secret value",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		key, err := authenticate()
		if err != nil {
			return err
		}

		secrets, err := store.LoadNamespaceSecrets(namespace)
		if err != nil {
			return err
		}

		encrypted, ok := secrets[name]
		if !ok {
			return fmt.Errorf("secret '%s' not found in namespace '%s'", name, namespace)
		}

		plaintext, err := crypto.DecryptSecret(key, encrypted, namespace, name)
		if err != nil {
			return fmt.Errorf("decrypting secret: %w", err)
		}

		fmt.Fprint(Stdout, string(plaintext))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(getCmd)
}
