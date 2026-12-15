package cmd

import (
	"reflect"
	"strings"
	"testing"

	"github.com/janklabs/obscuro/internal/crypto"
	"github.com/janklabs/obscuro/internal/store"
)

// seedVaultSecrets initializes a vault and encrypts the given plaintext secrets
// directly with a single Argon2id derivation so CLI inject tests stay fast.
func seedVaultSecrets(t *testing.T, plain map[string]string) {
	t.Helper()
	initVault(t)
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	salt, err := cfg.DecodeSalt()
	if err != nil {
		t.Fatalf("DecodeSalt: %v", err)
	}
	key := crypto.DeriveKey(testPassword, salt)
	encrypted := make(map[string]string, len(plain))
	for k, v := range plain {
		enc, err := crypto.EncryptSecret(key, []byte(v), store.DefaultNamespace, k)
		if err != nil {
			t.Fatalf("EncryptSecret(%q): %v", k, err)
		}
		encrypted[k] = enc
	}
	if err := store.SaveSecrets(encrypted); err != nil {
		t.Fatalf("SaveSecrets: %v", err)
	}
}

func TestReplacePlaceholders_NoDoubleSubstitution(t *testing.T) {
	decrypted := map[string]string{
		"A": "prefix-__B__-suffix",
		"B": "TOP_SECRET",
	}

	// Run repeatedly to ensure Go's randomized map iteration order cannot
	// affect output or cause double-substitution.
	for i := 0; i < 100; i++ {
		out, injected := replacePlaceholders("__A__", decrypted)
		if out != "prefix-__B__-suffix" {
			t.Fatalf("iter %d: expected %q, got %q", i, "prefix-__B__-suffix", out)
		}
		if !reflect.DeepEqual(injected, []string{"A"}) {
			t.Fatalf("iter %d: expected injected [A], got %v", i, injected)
		}

		out, injected = replacePlaceholders("a: __A__\nb: __B__\n", decrypted)
		want := "a: prefix-__B__-suffix\nb: TOP_SECRET\n"
		if out != want {
			t.Fatalf("iter %d: expected %q, got %q", i, want, out)
		}
		if !reflect.DeepEqual(injected, []string{"A", "B"}) {
			t.Fatalf("iter %d: expected injected [A B], got %v", i, injected)
		}
	}
}

func TestReplacePlaceholders_MutualAndChainedReferences(t *testing.T) {
	t.Run("mutual reference", func(t *testing.T) {
		decrypted := map[string]string{
			"A": "__B__",
			"B": "__A__",
		}
		for i := 0; i < 100; i++ {
			out, injected := replacePlaceholders("__A__ __B__", decrypted)
			if out != "__B__ __A__" {
				t.Fatalf("iter %d: expected %q, got %q", i, "__B__ __A__", out)
			}
			if !reflect.DeepEqual(injected, []string{"A", "B"}) {
				t.Fatalf("iter %d: expected injected [A B], got %v", i, injected)
			}

			out, _ = replacePlaceholders("__B__ __A__", decrypted)
			if out != "__A__ __B__" {
				t.Fatalf("iter %d: expected %q, got %q", i, "__A__ __B__", out)
			}
		}
	})

	t.Run("multi-hop chain", func(t *testing.T) {
		decrypted := map[string]string{
			"A": "__B__",
			"B": "__C__",
			"C": "LEAF",
		}
		for i := 0; i < 100; i++ {
			out, injected := replacePlaceholders("__A__ -> __B__ -> __C__", decrypted)
			want := "__B__ -> __C__ -> LEAF"
			if out != want {
				t.Fatalf("iter %d: expected %q, got %q", i, want, out)
			}
			if !reflect.DeepEqual(injected, []string{"A", "B", "C"}) {
				t.Fatalf("iter %d: expected injected [A B C], got %v", i, injected)
			}
		}
	})

	t.Run("self reference", func(t *testing.T) {
		decrypted := map[string]string{
			"SELF": "__SELF__",
		}
		out, injected := replacePlaceholders("val=__SELF__", decrypted)
		if out != "val=__SELF__" {
			t.Fatalf("expected %q, got %q", "val=__SELF__", out)
		}
		if !reflect.DeepEqual(injected, []string{"SELF"}) {
			t.Fatalf("expected injected [SELF], got %v", injected)
		}
	})
}

func TestReplacePlaceholders_EdgeCases(t *testing.T) {
	cases := []struct {
		name         string
		input        string
		decrypted    map[string]string
		wantOut      string
		wantInjected []string
	}{
		{
			name:         "repeated occurrences deduplicated and sorted",
			input:        "__Z__-__A__-__Z__-__A__",
			decrypted:    map[string]string{"A": "alpha", "Z": "omega"},
			wantOut:      "omega-alpha-omega-alpha",
			wantInjected: []string{"A", "Z"},
		},
		{
			name:         "empty secret value",
			input:        "pre-__EMPTY__-post",
			decrypted:    map[string]string{"EMPTY": ""},
			wantOut:      "pre--post",
			wantInjected: []string{"EMPTY"},
		},
		{
			name:         "dollar signs in secret value not expanded",
			input:        "hash=__HASH__ ref=__REF__",
			decrypted:    map[string]string{"HASH": "$2a$10$abc$1$$0", "REF": "${HOME}"},
			wantOut:      "hash=$2a$10$abc$1$$0 ref=${HOME}",
			wantInjected: []string{"HASH", "REF"},
		},
		{
			name:         "unknown placeholders preserved verbatim",
			input:        "__KNOWN__ __MISSING_A__ __MISSING_B__",
			decrypted:    map[string]string{"KNOWN": "yes"},
			wantOut:      "yes __MISSING_A__ __MISSING_B__",
			wantInjected: []string{"KNOWN"},
		},
		{
			name:         "empty decrypted map leaves input untouched",
			input:        "__MISSING__ plain text",
			decrypted:    map[string]string{},
			wantOut:      "__MISSING__ plain text",
			wantInjected: nil,
		},
		{
			name:         "digits and underscores in valid keys",
			input:        "__KEY_1__ __A0_B9__",
			decrypted:    map[string]string{"KEY_1": "one", "A0_B9": "two"},
			wantOut:      "one two",
			wantInjected: []string{"A0_B9", "KEY_1"},
		},
		{
			name:         "non-uppercase placeholders untouched",
			input:        "__lowercase__ __MY-KEY__ __1DIGIT__",
			decrypted:    map[string]string{"lowercase": "nope", "MY-KEY": "nope", "1DIGIT": "nope"},
			wantOut:      "__lowercase__ __MY-KEY__ __1DIGIT__",
			wantInjected: []string{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, injected := replacePlaceholders(tc.input, tc.decrypted)
			if out != tc.wantOut {
				t.Fatalf("output: want %q, got %q", tc.wantOut, out)
			}
			if !reflect.DeepEqual(injected, tc.wantInjected) {
				t.Fatalf("injected: want %v, got %v", tc.wantInjected, injected)
			}
		})
	}
}

func TestInjectSinglePassNoDoubleSubstitutionCLI(t *testing.T) {
	setup(t)
	seedVaultSecrets(t, map[string]string{
		"A": "prefix-__B__-suffix",
		"B": "TOP_SECRET",
	})
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	// Only __A__ referenced in input.
	rootCmd.SetIn(strings.NewReader("__A__"))
	stdout, stderr, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "prefix-__B__-suffix" {
		t.Fatalf("expected %q, got %q", "prefix-__B__-suffix", stdout)
	}
	if !strings.Contains(stderr, "Injected: A\n") {
		t.Fatalf("expected 'Injected: A' in stderr, got %q", stderr)
	}

	// Both __A__ and __B__ referenced in input — multi-pass ReplaceAll would
	// randomly expand __B__ inside A's substituted value.
	const input = "first: __A__\nsecond: __B__\n"
	const want = "first: prefix-__B__-suffix\nsecond: TOP_SECRET\n"
	for i := 0; i < 5; i++ {
		rootCmd.SetIn(strings.NewReader(input))
		stdout, stderr, err = execCmd(t, "inject", "--password", testPassword)
		if err != nil {
			t.Fatalf("iter %d: inject failed: %v", i, err)
		}
		if stdout != want {
			t.Fatalf("iter %d: expected %q, got %q", i, want, stdout)
		}
		if !strings.Contains(stderr, "Injected: A, B\n") {
			t.Fatalf("iter %d: expected 'Injected: A, B' in stderr, got %q", i, stderr)
		}
	}
}

func TestInjectMutualReferenceCLI(t *testing.T) {
	setup(t)
	seedVaultSecrets(t, map[string]string{
		"A": "__B__",
		"B": "__A__",
	})
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	for i := 0; i < 5; i++ {
		rootCmd.SetIn(strings.NewReader("__A__ __B__"))
		stdout, stderr, err := execCmd(t, "inject", "--password", testPassword)
		if err != nil {
			t.Fatalf("iter %d: inject failed: %v", i, err)
		}
		if stdout != "__B__ __A__" {
			t.Fatalf("iter %d: expected %q, got %q", i, "__B__ __A__", stdout)
		}
		if !strings.Contains(stderr, "Injected: A, B\n") {
			t.Fatalf("iter %d: expected 'Injected: A, B' in stderr, got %q", i, stderr)
		}
	}
}

func TestInjectRepeatedEmptyAndDollarValuesCLI(t *testing.T) {
	setup(t)
	seedVaultSecrets(t, map[string]string{
		"DUP":    "val",
		"EMPTY":  "",
		"BCRYPT": "$2a$10$abc$1$$def",
		"KEY_1":  "one",
	})
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	input := "__DUP__/__DUP__|pre-__EMPTY__-post|__BCRYPT__|__KEY_1__"
	want := "val/val|pre--post|$2a$10$abc$1$$def|one"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, stderr, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != want {
		t.Fatalf("expected %q, got %q", want, stdout)
	}
	if !strings.Contains(stderr, "Injected: BCRYPT, DUP, EMPTY, KEY_1\n") {
		t.Fatalf("expected sorted deduplicated injected keys in stderr, got %q", stderr)
	}
}

func TestInjectUnknownPlaceholdersSortedAndStrictCLI(t *testing.T) {
	setup(t)
	seedVaultSecrets(t, map[string]string{
		"KNOWN": "ok",
	})
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	input := "__Z_MISS__ __KNOWN__ __A_MISS__ __Z_MISS__"

	// Non-strict mode: preserves unknown placeholders verbatim and warns with sorted keys.
	rootCmd.SetIn(strings.NewReader(input))
	stdout, stderr, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("lenient inject failed: %v", err)
	}
	if stdout != "__Z_MISS__ ok __A_MISS__ __Z_MISS__" {
		t.Fatalf("lenient stdout mismatch: got %q", stdout)
	}
	if !strings.Contains(stderr, "warning: unresolved placeholders: A_MISS, Z_MISS\n") {
		t.Fatalf("expected sorted unresolved warning in stderr, got %q", stderr)
	}
	if !strings.Contains(stderr, "Injected: KNOWN\n") {
		t.Fatalf("expected 'Injected: KNOWN' in stderr, got %q", stderr)
	}

	// Strict mode via flag: sorted error, no stdout written.
	rootCmd.SetIn(strings.NewReader(input))
	stdout, stderr, err = execCmd(t, "inject", "--password", testPassword, "--strict")
	if err == nil {
		t.Fatal("expected error in --strict mode")
	}
	if err.Error() != "unresolved placeholders: A_MISS, Z_MISS" {
		t.Fatalf("expected sorted strict error, got %q", err.Error())
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout in --strict mode, got %q", stdout)
	}
	if !strings.Contains(stderr, "warning: unresolved placeholders: A_MISS, Z_MISS\n") {
		t.Fatalf("expected sorted unresolved warning in stderr, got %q", stderr)
	}

	// Strict mode via environment variable.
	injectStrict = false
	t.Setenv("OBSCURO_INJECT_STRICT", "1")
	rootCmd.SetIn(strings.NewReader(input))
	stdout, _, err = execCmd(t, "inject", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error with OBSCURO_INJECT_STRICT=1")
	}
	if err.Error() != "unresolved placeholders: A_MISS, Z_MISS" {
		t.Fatalf("expected sorted strict env error, got %q", err.Error())
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout with OBSCURO_INJECT_STRICT=1, got %q", stdout)
	}
}

func TestInjectNonUppercaseStoredKeysUntouchedCLI(t *testing.T) {
	setup(t)
	seedVaultSecrets(t, map[string]string{
		"lowercase": "lower-val",
		"MY-KEY":    "hyphen-val",
	})
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	// Placeholder syntax is strictly __([A-Z][A-Z0-9_]*)__, matching importKeyRe.
	// Keys stored outside that syntax are never matched as placeholders in either mode.
	input := "__lowercase__ __MY-KEY__"
	rootCmd.SetIn(strings.NewReader(input))
	stdout, stderr, err := execCmd(t, "inject", "--password", testPassword, "--strict")
	if err != nil {
		t.Fatalf("unexpected error in strict mode for non-matching placeholders: %v", err)
	}
	if stdout != input {
		t.Fatalf("expected input preserved verbatim %q, got %q", input, stdout)
	}
	if !strings.Contains(stderr, "No secrets injected.") {
		t.Fatalf("expected 'No secrets injected.' in stderr, got %q", stderr)
	}
}
