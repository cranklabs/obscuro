package cmd

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

const (
	defaultGenerateBytes  = 32
	minGenerateBytes      = 1
	maxGenerateBytes      = 4096
	defaultGenerateFormat = "base64url"

	alphanumericAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	// Largest multiple of len(alphanumericAlphabet) (62) <= 256 for unbiased rejection sampling.
	alphanumericMaxByte = (256 / len(alphanumericAlphabet)) * len(alphanumericAlphabet)
)

var secretValue string
var secretValueFile string
var setGenerate bool
var setBytes int
var setFormat string

var setCmd = &cobra.Command{
	Use:   "set KEY",
	Short: "Set an encrypted secret",
	Long: `Encrypts and stores a secret under KEY in the selected namespace.

By default, prompts interactively for the secret value. Use --value or
--value-file to supply a value non-interactively, or --generate to create a
cryptographically random secret in-process without printing it to stdout or
stderr.

When --generate is set, --bytes controls the entropy in bytes (1..4096, default
32) and --format selects the encoding:
  - base64url    unpadded URL-safe base64 (default)
  - base64       standard base64
  - hex          lowercase hexadecimal
  - alphanumeric ASCII [A-Za-z0-9] via unbiased rejection sampling, with
                 character length ceil(8 * bytes / log2(62)) to preserve at
                 least 8*bytes bits of entropy (e.g. 32 bytes -> 43 chars)`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		if err := validateSetFlags(cmd); err != nil {
			return err
		}

		key, err := authenticate()
		if err != nil {
			return err
		}

		var plaintext []byte
		if setGenerate {
			generated, err := generateSecret(rand.Reader, setBytes, setFormat)
			if err != nil {
				return err
			}
			defer clear(generated)
			plaintext = generated
		} else if secretValue != "" {
			plaintext = []byte(secretValue)
		} else if secretValueFile != "" {
			v, err := readSecretFile(secretValueFile)
			if err != nil {
				return fmt.Errorf("reading value file: %w", err)
			}
			plaintext = []byte(v)
		} else {
			fmt.Fprintf(os.Stderr, "Enter the secret value for '%s'.\n", name)
			v, err := promptPasswordFn("Enter secret value: ")
			if err != nil {
				return fmt.Errorf("reading secret: %w", err)
			}
			plaintext = []byte(v)
		}

		if len(plaintext) == 0 {
			return fmt.Errorf("secret value cannot be empty")
		}

		encrypted, err := crypto.EncryptSecret(key, plaintext, namespace, name)
		if err != nil {
			return err
		}

		secrets, err := store.LoadNamespaceSecrets(namespace)
		if err != nil {
			return err
		}
		secrets[name] = encrypted
		if err := store.SaveNamespaceSecrets(namespace, secrets); err != nil {
			return err
		}

		fmt.Fprintf(os.Stderr, "Secret '%s' was set.\n", name)
		return nil
	},
}

func validateSetFlags(cmd *cobra.Command) error {
	flags := cmd.Flags()
	if setGenerate {
		if flags.Changed("value") || secretValue != "" {
			return fmt.Errorf("cannot combine --generate with --value")
		}
		if flags.Changed("value-file") || secretValueFile != "" {
			return fmt.Errorf("cannot combine --generate with --value-file")
		}
		if setBytes < minGenerateBytes || setBytes > maxGenerateBytes {
			return fmt.Errorf("--bytes must be between %d and %d (got %d)", minGenerateBytes, maxGenerateBytes, setBytes)
		}
		switch setFormat {
		case "base64url", "base64", "hex", "alphanumeric":
		default:
			return fmt.Errorf("invalid --format %q: must be one of base64url, base64, hex, alphanumeric", setFormat)
		}
		return nil
	}

	if flags.Changed("bytes") {
		return fmt.Errorf("--bytes requires --generate")
	}
	if flags.Changed("format") {
		return fmt.Errorf("--format requires --generate")
	}
	return nil
}

// alphanumericLength returns the smallest number of [A-Za-z0-9] characters
// carrying at least n bytes (8*n bits) of entropy: ceil(8*n / log2(62)).
func alphanumericLength(n int) int {
	return int(math.Ceil(float64(n*8) / math.Log2(float64(len(alphanumericAlphabet)))))
}

func generateSecret(randReader io.Reader, numBytes int, format string) ([]byte, error) {
	if numBytes < minGenerateBytes || numBytes > maxGenerateBytes {
		return nil, fmt.Errorf("--bytes must be between %d and %d (got %d)", minGenerateBytes, maxGenerateBytes, numBytes)
	}

	switch format {
	case "base64url":
		raw := make([]byte, numBytes)
		defer clear(raw)
		if _, err := io.ReadFull(randReader, raw); err != nil {
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		out := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
		base64.RawURLEncoding.Encode(out, raw)
		return out, nil
	case "base64":
		raw := make([]byte, numBytes)
		defer clear(raw)
		if _, err := io.ReadFull(randReader, raw); err != nil {
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		out := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
		base64.StdEncoding.Encode(out, raw)
		return out, nil
	case "hex":
		raw := make([]byte, numBytes)
		defer clear(raw)
		if _, err := io.ReadFull(randReader, raw); err != nil {
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		out := make([]byte, hex.EncodedLen(len(raw)))
		hex.Encode(out, raw)
		return out, nil
	case "alphanumeric":
		return generateAlphanumeric(randReader, numBytes)
	default:
		return nil, fmt.Errorf("invalid --format %q: must be one of base64url, base64, hex, alphanumeric", format)
	}
}

func generateAlphanumeric(randReader io.Reader, numBytes int) ([]byte, error) {
	length := alphanumericLength(numBytes)
	out := make([]byte, length)

	chunkSize := length + length/16 + 1
	if chunkSize > 4096 {
		chunkSize = 4096
	}
	buf := make([]byte, chunkSize)
	defer clear(buf)

	written := 0
	for written < length {
		need := length - written
		readLen := need + need/16 + 1
		if readLen > len(buf) {
			readLen = len(buf)
		}
		n, err := randReader.Read(buf[:readLen])
		for _, b := range buf[:n] {
			if int(b) >= alphanumericMaxByte {
				continue
			}
			out[written] = alphanumericAlphabet[int(b)%len(alphanumericAlphabet)]
			written++
			if written == length {
				break
			}
		}
		if written == length {
			break
		}
		if err != nil {
			clear(out)
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		if n == 0 {
			clear(out)
			return nil, fmt.Errorf("generating random bytes: %w", io.ErrUnexpectedEOF)
		}
	}
	return out, nil
}

func init() {
	setCmd.Flags().StringVar(&secretValue, "value", "", "secret value (avoids interactive prompt; visible in process list)")
	setCmd.Flags().StringVar(&secretValueFile, "value-file", "", "read secret value from file (or - for stdin)")
	setCmd.Flags().BoolVar(&setGenerate, "generate", false, "generate a cryptographically random secret value in-process without printing it")
	setCmd.Flags().IntVar(&setBytes, "bytes", defaultGenerateBytes, "number of random bytes of entropy for --generate (1..4096)")
	setCmd.Flags().StringVar(&setFormat, "format", defaultGenerateFormat, "output encoding for --generate: base64url, base64, hex, alphanumeric")
	rootCmd.AddCommand(setCmd)
}
