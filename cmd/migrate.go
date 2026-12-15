package cmd

import (
	"fmt"
	"io"
	"sort"

	"github.com/janklabs/obscuro/internal/crypto"
	"github.com/janklabs/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var migrateDryRun bool

type namespaceMigrationStats struct {
	name     string
	legacyV1 int
	v2       int
}

type stagedNamespace struct {
	stats    namespaceMigrationStats
	secrets  map[string]string
	modified bool
}

var migrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Upgrade legacy v1 vault entries to the v2 AAD ciphertext format",
	Long: `Re-encrypts legacy unprefixed (v1) ciphertexts into the authenticated v2 AAD
format, binding each secret to its namespace and key name and binding the
verification token in config.json to its own domain.

By default, migrate operates vault-wide across config.json's verification token,
the default namespace, and all named namespaces. Pass --namespace/-n to migrate
only a single namespace (without touching config.json or other namespaces).

Use --dry-run to inspect vault format status without decrypting secrets,
prompting for a password, or modifying any files.

Live migration validates and stages all changes in memory before writing any
files. Already-v2 entries are left untouched with zero nonce churn.`,
	Example: `  obscuro migrate --dry-run
  obscuro migrate
  obscuro migrate -n production --dry-run
  obscuro migrate -n production`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         migrateRunE,
}

func migrateRunE(cmd *cobra.Command, args []string) error {
	if !store.IsInitialized() {
		return fmt.Errorf("not initialized — run 'obscuro init' first")
	}

	vaultWide := !cmd.Flags().Changed("namespace")

	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}

	var targetNamespaces []string
	if vaultWide {
		targetNamespaces, err = store.ListNamespaces()
		if err != nil {
			return err
		}
		sort.Strings(targetNamespaces)
	} else {
		targetNamespaces = []string{namespace}
	}

	if migrateDryRun {
		return runMigrateDryRun(Stdout, cfg, vaultWide, targetNamespaces)
	}

	return runMigrateLive(Stdout, cfg, vaultWide, targetNamespaces)
}

func runMigrateDryRun(w io.Writer, cfg *store.Config, vaultWide bool, targetNamespaces []string) error {
	var tokenLegacyV1 bool
	if vaultWide {
		tokenFormat, err := crypto.ClassifyCiphertext(cfg.VerificationToken)
		if err != nil {
			return fmt.Errorf("verification token in config.json: %w", err)
		}
		tokenLegacyV1 = tokenFormat == crypto.FormatLegacyV1
	}

	stats := make([]namespaceMigrationStats, 0, len(targetNamespaces))
	for _, ns := range targetNamespaces {
		secrets, err := store.LoadNamespaceSecrets(ns)
		if err != nil {
			return err
		}

		nsStat := namespaceMigrationStats{name: ns}
		for _, name := range store.ListKeys(secrets) {
			format, err := crypto.ClassifyCiphertext(secrets[name])
			if err != nil {
				return fmt.Errorf("namespace %q secret %q: %w", ns, name, err)
			}
			switch format {
			case crypto.FormatLegacyV1:
				nsStat.legacyV1++
			case crypto.FormatV2:
				nsStat.v2++
			}
		}
		stats = append(stats, nsStat)
	}

	printMigrationReport(w, true, vaultWide, tokenLegacyV1, stats)
	return nil
}

func runMigrateLive(w io.Writer, cfg *store.Config, vaultWide bool, targetNamespaces []string) error {
	tokenFormat, err := crypto.ClassifyCiphertext(cfg.VerificationToken)
	if err != nil {
		return fmt.Errorf("verification token in config.json: %w", err)
	}

	key, err := authenticate()
	if err != nil {
		return err
	}

	// Stage all namespace changes in memory before writing any file on disk.
	staged := make([]stagedNamespace, 0, len(targetNamespaces))
	totalLegacyV1 := 0

	for _, ns := range targetNamespaces {
		secrets, err := store.LoadNamespaceSecrets(ns)
		if err != nil {
			return err
		}

		updated := make(map[string]string, len(secrets))
		nsStat := namespaceMigrationStats{name: ns}
		modified := false

		for _, name := range store.ListKeys(secrets) {
			enc := secrets[name]
			format, err := crypto.ClassifyCiphertext(enc)
			if err != nil {
				return fmt.Errorf("namespace %q secret %q: %w", ns, name, err)
			}
			switch format {
			case crypto.FormatV2:
				updated[name] = enc
				nsStat.v2++
			case crypto.FormatLegacyV1:
				plaintext, err := crypto.DecryptSecret(key, enc, ns, name)
				if err != nil {
					return fmt.Errorf("decrypting secret %q in namespace %q: %w", name, ns, err)
				}
				reencrypted, err := crypto.EncryptSecret(key, plaintext, ns, name)
				if err != nil {
					return fmt.Errorf("encrypting secret %q in namespace %q: %w", name, ns, err)
				}
				updated[name] = reencrypted
				nsStat.legacyV1++
				totalLegacyV1++
				modified = true
			}
		}

		staged = append(staged, stagedNamespace{
			stats:    nsStat,
			secrets:  updated,
			modified: modified,
		})
	}

	// Stage verification_token upgrade in memory before writing any file.
	tokenLegacyV1 := vaultWide && tokenFormat == crypto.FormatLegacyV1
	var upgradedCfg *store.Config
	if tokenLegacyV1 {
		newToken, err := crypto.CreateVerificationToken(key)
		if err != nil {
			return fmt.Errorf("creating v2 verification token: %w", err)
		}
		cfgCopy := *cfg
		cfgCopy.VerificationToken = newToken
		upgradedCfg = &cfgCopy
	}

	stats := make([]namespaceMigrationStats, 0, len(staged))
	for _, s := range staged {
		stats = append(stats, s.stats)
	}

	// Nothing needed migration: write zero files.
	if totalLegacyV1 == 0 && upgradedCfg == nil {
		printMigrationReport(w, false, vaultWide, false, stats)
		return nil
	}

	// Write phase: only atomically persist modified files.
	for _, s := range staged {
		if !s.modified {
			continue
		}
		if err := store.SaveNamespaceSecrets(s.stats.name, s.secrets); err != nil {
			return fmt.Errorf("saving namespace %q: %w", s.stats.name, err)
		}
	}
	if upgradedCfg != nil {
		if err := store.SaveConfig(upgradedCfg); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}
	}

	printMigrationReport(w, false, vaultWide, tokenLegacyV1, stats)
	return nil
}

func printMigrationReport(w io.Writer, dryRun, vaultWide, tokenLegacyV1 bool, stats []namespaceMigrationStats) {
	totalLegacyV1 := 0
	totalV2 := 0
	for _, s := range stats {
		totalLegacyV1 += s.legacyV1
		totalV2 += s.v2
	}
	totalSecrets := totalLegacyV1 + totalV2

	if totalLegacyV1 == 0 && (!vaultWide || !tokenLegacyV1) {
		if vaultWide {
			switch totalSecrets {
			case 0:
				fmt.Fprintln(w, "Vault is already up to date (0 secrets; verification token uses v2 AAD format).")
			case 1:
				fmt.Fprintln(w, "Vault is already up to date (1 secret and verification token use v2 AAD format).")
			default:
				fmt.Fprintf(w, "Vault is already up to date (all %d secrets and verification token use v2 AAD format).\n", totalSecrets)
			}
		} else {
			ns := stats[0].name
			switch totalSecrets {
			case 0:
				fmt.Fprintf(w, "Namespace %q is already up to date (0 secrets).\n", ns)
			case 1:
				fmt.Fprintf(w, "Namespace %q is already up to date (1 secret uses v2 AAD format).\n", ns)
			default:
				fmt.Fprintf(w, "Namespace %q is already up to date (all %d secrets use v2 AAD format).\n", ns, totalSecrets)
			}
		}
		return
	}

	if dryRun {
		fmt.Fprintln(w, "Dry run — no files were modified.")
		if vaultWide {
			if tokenLegacyV1 {
				fmt.Fprintln(w, "Verification token (config.json): legacy v1 (would migrate to v2)")
			} else {
				fmt.Fprintln(w, "Verification token (config.json): already v2")
			}
		}
		for _, s := range stats {
			if s.legacyV1 > 0 {
				fmt.Fprintf(w, "Namespace %q: %d legacy v1 (would migrate), %d already v2\n", s.name, s.legacyV1, s.v2)
			} else {
				fmt.Fprintf(w, "Namespace %q: 0 legacy v1, %d already v2\n", s.name, s.v2)
			}
		}
		fmt.Fprintf(w, "Summary: would migrate %s to v2 AAD format (%s already v2).\n",
			formatMigrationTarget(vaultWide, stats, totalLegacyV1, tokenLegacyV1),
			pluralSecrets(totalV2))
		return
	}

	if vaultWide {
		if tokenLegacyV1 {
			fmt.Fprintln(w, "Verification token (config.json): migrated to v2")
		} else {
			fmt.Fprintln(w, "Verification token (config.json): already v2")
		}
	}
	for _, s := range stats {
		if s.legacyV1 > 0 {
			fmt.Fprintf(w, "Namespace %q: migrated %s to v2 (%d already v2)\n", s.name, pluralSecrets(s.legacyV1), s.v2)
		} else {
			fmt.Fprintf(w, "Namespace %q: 0 migrated (%d already v2)\n", s.name, s.v2)
		}
	}
	fmt.Fprintf(w, "Migration complete: migrated %s to v2 AAD format (%s already v2).\n",
		formatMigrationTarget(vaultWide, stats, totalLegacyV1, tokenLegacyV1),
		pluralSecrets(totalV2))
}

func formatMigrationTarget(vaultWide bool, stats []namespaceMigrationStats, totalLegacyV1 int, tokenLegacyV1 bool) string {
	if !vaultWide {
		return fmt.Sprintf("%s in namespace %q", pluralSecrets(totalLegacyV1), stats[0].name)
	}
	switch {
	case totalLegacyV1 > 0 && tokenLegacyV1:
		return fmt.Sprintf("%s and verification token", pluralSecrets(totalLegacyV1))
	case totalLegacyV1 > 0:
		return pluralSecrets(totalLegacyV1)
	default:
		return "verification token"
	}
}

func pluralSecrets(n int) string {
	if n == 1 {
		return "1 secret"
	}
	return fmt.Sprintf("%d secrets", n)
}

func init() {
	migrateCmd.Flags().BoolVar(&migrateDryRun, "dry-run", false, "inspect vault format and report what would be migrated without decrypting or writing files")
	rootCmd.AddCommand(migrateCmd)
}
