package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var namespaceListJSON bool
var namespaceDeleteForce bool

var namespaceCmd = &cobra.Command{
	Use:     "namespace",
	Aliases: []string{"namespaces"},
	Short:   "Manage secret namespaces",
	Long: `Namespaces group secrets within one repository vault and share its master password.
Select a namespace with --namespace/-n on secret commands. The default namespace
contains existing secrets. Named namespaces are created automatically by set or import.`,
}

var namespaceListCmd = &cobra.Command{
	Use:          "list",
	Short:        "List namespaces without decrypting secrets",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if !store.IsInitialized() {
			return fmt.Errorf("not initialized — run 'obscuro init' first")
		}
		names, err := store.ListNamespaces()
		if err != nil {
			return err
		}
		if namespaceListJSON {
			data, err := json.Marshal(names)
			if err != nil {
				return fmt.Errorf("encoding namespaces as JSON: %w", err)
			}
			fmt.Fprintln(Stdout, string(data))
			return nil
		}
		for _, name := range names {
			fmt.Fprintln(Stdout, name)
		}
		return nil
	},
}

var namespaceDeleteCmd = &cobra.Command{
	Use:          "delete NAME",
	Aliases:      []string{"rm", "remove"},
	Short:        "Delete a named namespace",
	Long:         `Removes a named namespace file (.obscuro/namespaces/<NAME>.json) after authenticating. Refuses to delete the default namespace or a non-empty namespace unless --force is passed.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		if err := store.ValidateNamespace(name); err != nil {
			return err
		}
		if name == store.DefaultNamespace {
			return fmt.Errorf("cannot delete the default namespace")
		}

		key, err := authenticate()
		if err != nil {
			return err
		}
		clear(key)

		exists, err := store.NamespaceExists(name)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("namespace %q: %w", name, store.ErrNamespaceNotFound)
		}

		if !namespaceDeleteForce {
			secrets, err := store.LoadNamespaceSecrets(name)
			if err != nil {
				return err
			}
			if len(secrets) > 0 {
				noun := "secrets"
				if len(secrets) == 1 {
					noun = "secret"
				}
				return fmt.Errorf("namespace %q contains %d %s — pass --force to delete", name, len(secrets), noun)
			}
		}

		if err := store.DeleteNamespace(name); err != nil {
			return err
		}

		fmt.Fprintf(cmd.ErrOrStderr(), "Namespace %q deleted.\n", name)
		return nil
	},
}

func init() {
	namespaceListCmd.Flags().BoolVar(&namespaceListJSON, "json", false, "output sorted namespace names as a JSON array")
	namespaceDeleteCmd.Flags().BoolVarP(&namespaceDeleteForce, "force", "f", false, "delete namespace even if it contains secrets")
	namespaceCmd.AddCommand(namespaceListCmd)
	namespaceCmd.AddCommand(namespaceDeleteCmd)
	rootCmd.AddCommand(namespaceCmd)
}
