package cmd

import (
	"strings"
	"sync"

	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var postInitCompletionsOnce sync.Once

// registerCompletions attaches passwordless dynamic completion handlers to
// commands and flags. It is safe to call more than once: it is invoked from
// root.go::init() (once rootCmd's persistent flags exist) and once more via
// ensurePostInitCompletions() in PersistentPreRunE so flags defined in files
// whose init() runs lexically after root.go (such as set.go) are also wired.
func registerCompletions(root *cobra.Command) {
	registerFlagCompletionOnce(root, "namespace", completeNamespaces)
	registerFlagCompletionOnce(mvCmd, "to-namespace", completeNamespaces)
	registerFlagCompletionOnce(authStoreCmd, "backend", completeStaticValues("keychain", "file"))
	registerFlagCompletionOnce(importCmd, "on-conflict", completeStaticValues("fail", "skip", "overwrite"))
	registerFlagCompletionOnce(setCmd, "format", completeStaticValues("base64url", "base64", "hex", "alphanumeric"))

	getCmd.ValidArgsFunction = completeSecretKeys
	setCmd.ValidArgsFunction = completeSecretKeys
	editCmd.ValidArgsFunction = completeSecretKeys
	removeCmd.ValidArgsFunction = completeSecretKeys
	mvCmd.ValidArgsFunction = completeSecretKeys
	namespaceDeleteCmd.ValidArgsFunction = completeNamedNamespaces
}

// ensurePostInitCompletions completes flag completion registration after all
// package init() functions have finished.
func ensurePostInitCompletions(root *cobra.Command) {
	postInitCompletionsOnce.Do(func() {
		registerCompletions(root)
	})
}

func registerFlagCompletionOnce(cmd *cobra.Command, flagName string, fn cobra.CompletionFunc) {
	if cmd == nil || cmd.Flag(flagName) == nil {
		return
	}
	if _, exists := cmd.GetFlagCompletionFunc(flagName); exists {
		return
	}
	_ = cmd.RegisterFlagCompletionFunc(flagName, fn)
}

// completeNamespaces suggests sorted namespace names from the initialized vault
// without prompting for a password or decrypting any secret.
func completeNamespaces(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if !store.IsInitialized() {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names, err := store.ListNamespaces()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return filterPrefix(names, toComplete), cobra.ShellCompDirectiveNoFileComp
}

// completeNamedNamespaces suggests persisted named namespaces (excluding
// "default", which cannot be deleted) for arg 0 of `namespace delete`.
func completeNamedNamespaces(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	if !store.IsInitialized() {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names, err := store.ListNamespaces()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var named []string
	for _, name := range names {
		if name == store.DefaultNamespace {
			continue
		}
		if strings.HasPrefix(name, toComplete) {
			named = append(named, name)
		}
	}
	return named, cobra.ShellCompDirectiveNoFileComp
}

// completeSecretKeys suggests sorted secret key names from the active namespace
// for arg 0 without prompting for a password or decrypting any secret.
func completeSecretKeys(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	if !store.IsInitialized() {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ns := completionNamespace(cmd)
	secrets, err := store.LoadNamespaceSecrets(ns)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	keys := store.ListKeys(secrets)
	return filterPrefix(keys, toComplete), cobra.ShellCompDirectiveNoFileComp
}

// completionNamespace resolves the active namespace for completion, respecting
// any -n/--namespace flag parsed onto cmd.
func completionNamespace(cmd *cobra.Command) string {
	ns := namespace
	if cmd != nil {
		if f := cmd.Flags().Lookup("namespace"); f != nil {
			if v := f.Value.String(); v != "" {
				ns = v
			}
		}
	}
	if ns == "" {
		return store.DefaultNamespace
	}
	return ns
}

// completeStaticValues returns a CompletionFunc that suggests fixed enum values
// filtered by toComplete with file completion disabled.
func completeStaticValues(values ...string) cobra.CompletionFunc {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return filterPrefix(values, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

func filterPrefix(items []string, prefix string) []string {
	if prefix == "" {
		if len(items) == 0 {
			return nil
		}
		out := make([]string, len(items))
		copy(out, items)
		return out
	}
	var out []string
	for _, item := range items {
		if strings.HasPrefix(item, prefix) {
			out = append(out, item)
		}
	}
	return out
}
