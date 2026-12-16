package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var (
	migrateDryRun    bool
	migrateJSON      bool
	migrateExitCode  bool
	migrateEnforceV2 bool
)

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

type migrateTokenReport struct {
	Format   string `json:"format"`
	Migrated bool   `json:"migrated"`
}

type migrateNamespaceReport struct {
	Name     string `json:"name"`
	LegacyV1 int    `json:"legacy_v1"`
	V2       int    `json:"v2"`
	Migrated int    `json:"migrated"`
}

type migrateTotalsReport struct {
	LegacyV1 int `json:"legacy_v1"`
	V2       int `json:"v2"`
	Migrated int `json:"migrated"`
}

type migrateReport struct {
	DryRun               bool                     `json:"dry_run"`
	Scope                string                   `json:"scope"`
	Namespace            string                   `json:"namespace,omitempty"`
	VerificationToken    *migrateTokenReport      `json:"verification_token,omitempty"`
	MinCiphertextVersion int                      `json:"min_ciphertext_version"`
	EnforcedV2           bool                     `json:"enforced_v2"`
	Namespaces           []migrateNamespaceReport `json:"namespaces"`
	Totals               migrateTotalsReport      `json:"totals"`
	UpToDate             bool                     `json:"up_to_date"`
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
prompting for a password, or modifying any files. Combine with --json for
machine-readable output and --exit-code (exit 2 when legacy v1 entries remain)
for CI gating.

Pass --enforce-v2 (vault-wide live runs only) to record min_ciphertext_version=2
in config.json after verifying or upgrading all entries, permanently rejecting
legacy v1 ciphertexts on future reads. Set OBSCURO_STRICT_V2=1 to enforce strict
v2-only mode from the environment; migrate itself still accepts legacy v1 vaults
so operators can upgrade them even when OBSCURO_STRICT_V2=1 is set.

Live migration validates and stages all changes in memory before writing any
files. Already-v2 entries are left untouched with zero nonce churn.`,
	Example: `  obscuro migrate --dry-run
  obscuro migrate --dry-run --json --exit-code
  obscuro migrate
  obscuro migrate --enforce-v2
  obscuro migrate -n production --dry-run
  obscuro migrate -n production`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         migrateRunE,
}

func migrateRunE(cmd *cobra.Command, args []string) error {
	// Ensure genuine errors are always printed by Cobra; only --exit-code
	// status-2 gating silences Cobra's error line below.
	cmd.SilenceErrors = false

	vaultWide := !cmd.Flags().Changed("namespace")
	if migrateEnforceV2 && migrateDryRun {
		return fmt.Errorf("--enforce-v2 cannot be combined with --dry-run")
	}
	if migrateEnforceV2 && !vaultWide {
		return fmt.Errorf("--enforce-v2 cannot be combined with --namespace/-n (strict v2 policy is vault-wide)")
	}

	if !store.IsInitialized() {
		return fmt.Errorf("not initialized — run 'obscuro init' first")
	}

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
		return runMigrateDryRun(cmd, Stdout, cfg, vaultWide, targetNamespaces)
	}

	return runMigrateLive(cmd, Stdout, cfg, vaultWide, targetNamespaces)
}

func runMigrateDryRun(cmd *cobra.Command, w io.Writer, cfg *store.Config, vaultWide bool, targetNamespaces []string) error {
	var tokenFormat crypto.CiphertextFormat
	var tokenLegacyV1 bool
	if vaultWide {
		var err error
		tokenFormat, err = crypto.ClassifyCiphertext(cfg.VerificationToken)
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

	report := buildMigrationReport(true, vaultWide, tokenFormat, tokenLegacyV1, cfg.MinCiphertextVersion, stats)

	if migrateJSON {
		if err := writeMigrationJSON(w, report); err != nil {
			return err
		}
	} else {
		printMigrationReport(w, true, vaultWide, tokenLegacyV1, stats, false, false)
	}

	if migrateExitCode && !report.UpToDate {
		cmd.SilenceErrors = true
		return &exitErr{code: 2, msg: "legacy v1 entries remain"}
	}
	return nil
}

func runMigrateLive(cmd *cobra.Command, w io.Writer, cfg *store.Config, vaultWide bool, targetNamespaces []string) error {
	tokenFormat, err := crypto.ClassifyCiphertext(cfg.VerificationToken)
	if err != nil {
		return fmt.Errorf("verification token in config.json: %w", err)
	}

	key, _, err := authenticateAllowLegacy()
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

	// Stage config.json changes (verification_token upgrade and/or --enforce-v2)
	// in memory before writing any file.
	tokenLegacyV1 := vaultWide && tokenFormat == crypto.FormatLegacyV1
	enforceV2Changed := migrateEnforceV2 && cfg.MinCiphertextVersion < minCiphertextVerV2
	enforceV2Already := migrateEnforceV2 && cfg.MinCiphertextVersion >= minCiphertextVerV2

	var upgradedCfg *store.Config
	if tokenLegacyV1 || enforceV2Changed {
		cfgCopy := *cfg
		if tokenLegacyV1 {
			newToken, err := crypto.CreateVerificationToken(key)
			if err != nil {
				return fmt.Errorf("creating v2 verification token: %w", err)
			}
			cfgCopy.VerificationToken = newToken
		}
		if enforceV2Changed {
			cfgCopy.MinCiphertextVersion = minCiphertextVerV2
		}
		upgradedCfg = &cfgCopy
	}

	stats := make([]namespaceMigrationStats, 0, len(staged))
	for _, s := range staged {
		stats = append(stats, s.stats)
	}

	finalMinVersion := cfg.MinCiphertextVersion
	if upgradedCfg != nil {
		finalMinVersion = upgradedCfg.MinCiphertextVersion
	}

	// Write phase: only atomically persist modified files.
	// Persist namespace secret files before config.json so min_ciphertext_version=2
	// is never written ahead of upgraded secrets.
	if totalLegacyV1 > 0 || upgradedCfg != nil {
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
	}

	report := buildMigrationReport(false, vaultWide, tokenFormat, tokenLegacyV1, finalMinVersion, stats)
	if migrateJSON {
		return writeMigrationJSON(w, report)
	}
	printMigrationReport(w, false, vaultWide, tokenLegacyV1, stats, enforceV2Changed, enforceV2Already)
	return nil
}

func buildMigrationReport(dryRun, vaultWide bool, tokenFormat crypto.CiphertextFormat, tokenLegacyV1 bool, minCiphertextVersion int, stats []namespaceMigrationStats) migrateReport {
	report := migrateReport{
		DryRun:               dryRun,
		Scope:                "vault",
		MinCiphertextVersion: minCiphertextVersion,
		EnforcedV2:           minCiphertextVersion >= minCiphertextVerV2,
		Namespaces:           make([]migrateNamespaceReport, 0, len(stats)),
	}
	if !vaultWide && len(stats) > 0 {
		report.Scope = "namespace"
		report.Namespace = stats[0].name
	}
	if vaultWide {
		finalFormat := tokenFormat.String()
		tokenMigrated := false
		if !dryRun && tokenLegacyV1 {
			finalFormat = crypto.FormatV2.String()
			tokenMigrated = true
		}
		report.VerificationToken = &migrateTokenReport{
			Format:   finalFormat,
			Migrated: tokenMigrated,
		}
	}

	for _, s := range stats {
		var nsReport migrateNamespaceReport
		if dryRun {
			nsReport = migrateNamespaceReport{
				Name:     s.name,
				LegacyV1: s.legacyV1,
				V2:       s.v2,
				Migrated: 0,
			}
		} else {
			nsReport = migrateNamespaceReport{
				Name:     s.name,
				LegacyV1: 0,
				V2:       s.v2 + s.legacyV1,
				Migrated: s.legacyV1,
			}
		}
		report.Namespaces = append(report.Namespaces, nsReport)
		report.Totals.LegacyV1 += nsReport.LegacyV1
		report.Totals.V2 += nsReport.V2
		report.Totals.Migrated += nsReport.Migrated
	}

	report.UpToDate = report.Totals.LegacyV1 == 0 && (!vaultWide || report.VerificationToken.Format == crypto.FormatV2.String())
	return report
}

func writeMigrationJSON(w io.Writer, report migrateReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func printMigrationReport(w io.Writer, dryRun, vaultWide, tokenLegacyV1 bool, stats []namespaceMigrationStats, enforceV2Changed, enforceV2Already bool) {
	totalLegacyV1 := 0
	totalV2 := 0
	for _, s := range stats {
		totalLegacyV1 += s.legacyV1
		totalV2 += s.v2
	}
	totalSecrets := totalLegacyV1 + totalV2

	printEnforceStatus := func() {
		if enforceV2Changed {
			fmt.Fprintf(w, "Strict v2 policy (config.json): enabled (min_ciphertext_version: %d)\n", minCiphertextVerV2)
		} else if enforceV2Already {
			fmt.Fprintf(w, "Strict v2 policy (config.json): already enabled (min_ciphertext_version: %d)\n", minCiphertextVerV2)
		}
	}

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
		printEnforceStatus()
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
	printEnforceStatus()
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
	migrateCmd.Flags().BoolVar(&migrateJSON, "json", false, "emit machine-readable JSON migration report to stdout")
	migrateCmd.Flags().BoolVar(&migrateExitCode, "exit-code", false, "exit with status 2 if any targeted legacy v1 entries remain (useful with --dry-run in CI)")
	migrateCmd.Flags().BoolVar(&migrateEnforceV2, "enforce-v2", false, "set min_ciphertext_version=2 in config.json after verifying or migrating the entire vault to v2")
	rootCmd.AddCommand(migrateCmd)
}
