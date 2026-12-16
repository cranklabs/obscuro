package cmd

import (
	"fmt"

	"github.com/guneet-xyz/obscuro/internal/version"
	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the current version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Fprintf(Stdout, "obscuro %s\n", version.Version)
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
