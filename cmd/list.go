package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var listJSON bool

var listCmd = &cobra.Command{
	Use:          "list",
	Short:        "List secret keys in the selected namespace",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if !store.IsInitialized() {
			return fmt.Errorf("not initialized — run 'obscuro init' first")
		}

		secrets, err := store.LoadNamespaceSecrets(namespace)
		if err != nil {
			return err
		}

		keys := store.ListKeys(secrets)
		if keys == nil {
			keys = []string{}
		}

		if listJSON {
			data, err := json.Marshal(keys)
			if err != nil {
				return fmt.Errorf("encoding secret keys as JSON: %w", err)
			}
			fmt.Fprintln(Stdout, string(data))
			return nil
		}

		if len(keys) == 0 {
			fmt.Fprintln(cmd.ErrOrStderr(), "No secrets stored.")
			return nil
		}

		for _, k := range keys {
			fmt.Fprintln(Stdout, k)
		}
		return nil
	},
}

func init() {
	listCmd.Flags().BoolVar(&listJSON, "json", false, "output sorted secret key names as a JSON array")
	rootCmd.AddCommand(listCmd)
}
