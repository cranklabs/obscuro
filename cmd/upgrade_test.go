package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func repoRootFromCaller(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(filepath.Dir(file))
}

func writeFakeCosign(t *testing.T, exitCode int, output string) (binPath, argsLogPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake cosign shell helper requires POSIX sh")
	}
	dir := t.TempDir()
	argsLogPath = filepath.Join(dir, "cosign-args.txt")
	binPath = filepath.Join(dir, "cosign")
	script := fmt.Sprintf(`#!/bin/sh
for arg in "$@"; do
  printf '%%s\n' "$arg" >> %q
done
printf '%%s\n' %q >&2
exit %d
`, argsLogPath, output, exitCode)
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake cosign: %v", err)
	}
	return binPath, argsLogPath
}

func newUpgradeCosignServer(t *testing.T, withSig, withCert bool, assetBody []byte) *httptest.Server {
	t.Helper()
	tag := "v2.0.0"
	assetName, err := assetNameFor(tag, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatalf("assetNameFor: %v", err)
	}
	sum := sha256.Sum256(assetBody)
	checksumsBody := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tag_name":%q}`, tag)
	})
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/download/"+tag+"/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			_, _ = w.Write([]byte(checksumsBody))
		case strings.HasSuffix(r.URL.Path, ".sig"):
			if !withSig {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("fake-signature"))
		case strings.HasSuffix(r.URL.Path, ".pem"):
			if !withCert {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("fake-certificate"))
		default:
			_, _ = w.Write(assetBody)
		}
	})
	return httptest.NewServer(mux)
}

func resetUpgradeTestSeams(t *testing.T) {
	t.Helper()
	prevLookPath := lookPath
	prevReplace := replaceBinary
	prevStderr := upgradeStderr
	prevReqSig := upgradeRequireSignature
	prevSkip := upgradeSkipChecksum
	t.Cleanup(func() {
		lookPath = prevLookPath
		replaceBinary = prevReplace
		upgradeStderr = prevStderr
		upgradeRequireSignature = prevReqSig
		upgradeSkipChecksum = prevSkip
	})
	upgradeRequireSignature = false
	upgradeSkipChecksum = false
}

func TestCosignCertIdentityRegex(t *testing.T) {
	re, err := regexp.Compile(cosignCertIdentityRegex)
	if err != nil {
		t.Fatalf("cosignCertIdentityRegex failed to compile: %v", err)
	}

	valid := "https://github.com/guneet-xyz/obscuro/.github/workflows/release.yml@refs/heads/main"
	if !re.MatchString(valid) {
		t.Fatalf("expected regex %q to match %q", cosignCertIdentityRegex, valid)
	}

	rejected := []string{
		"https://github.com/cranklabs/obscuro/.github/workflows/release.yml@refs/heads/main",
		"https://github.com/cranklabs/obscuro/.github/workflows/release.yml@refs/tags/v1.13.0",
		"https://github.com/janklabs/obscuro/.github/workflows/release.yml@refs/heads/main",
		"https://github.com/janklabs/obscuro/.github/workflows/release.yml@refs/tags/v1.13.0",
		"https://github.com/guneet-xyz/obscuro/.github/workflows/release.yml@refs/heads/feature",
		"https://github.com/guneet-xyz/obscuro/.github/workflows/release.yml@refs/heads/main-evil",
		"https://github.com/guneet-xyz/obscuro/.github/workflows/release.yml@refs/tags/v1.13.0",
		"https://github.com/guneet-xyz/obscuro/.github/workflows/ci.yml@refs/heads/main",
		"https://github.com/otherorg/obscuro/.github/workflows/release.yml@refs/heads/main",
		"https://evil.example/https://github.com/guneet-xyz/obscuro/.github/workflows/release.yml@refs/heads/main",
		"https://github.com/guneet-xyz/obscuro/.github/workflows/release.yml@refs/heads/main/extra",
	}
	for _, candidate := range rejected {
		if re.MatchString(candidate) {
			t.Errorf("expected regex %q to reject %q", cosignCertIdentityRegex, candidate)
		}
	}
}

func TestUpgradeDefaultRepoURLsPointToGuneetXYZ(t *testing.T) {
	if repoOwner != "guneet-xyz" {
		t.Fatalf("expected repoOwner to be %q, got %q", "guneet-xyz", repoOwner)
	}
	for name, val := range map[string]string{
		"apiReleasesURL": apiReleasesURL,
		"apiLatestURL":   apiLatestURL,
		"downloadBase":   downloadBase,
	} {
		if !strings.Contains(val, "guneet-xyz/obscuro") {
			t.Errorf("%s = %q does not reference guneet-xyz/obscuro", name, val)
		}
		if strings.Contains(val, "cranklabs/obscuro") {
			t.Errorf("%s = %q still references cranklabs/obscuro", name, val)
		}
		if strings.Contains(val, "janklabs/obscuro") {
			t.Errorf("%s = %q still references janklabs/obscuro", name, val)
		}
	}
}

func TestUpgradeFallbackReinstallMessageUsesGuneetXYZ(t *testing.T) {
	setup(t)
	resetUpgradeTestSeams(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.1.0")

	_, stderr, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected upgrade error when server returns 500")
	}
	if !strings.Contains(stderr, "https://raw.githubusercontent.com/guneet-xyz/obscuro/main/install.sh") {
		t.Fatalf("expected reinstall URL to reference guneet-xyz/obscuro, got stderr: %q", stderr)
	}
	if strings.Contains(stderr, "cranklabs/obscuro") {
		t.Fatalf("reinstall message must not reference cranklabs/obscuro, got stderr: %q", stderr)
	}
	if strings.Contains(stderr, "janklabs/obscuro") {
		t.Fatalf("reinstall message must not reference janklabs/obscuro, got stderr: %q", stderr)
	}
}

func TestUpgradeFailsClosedWhenCosignVerifyFails(t *testing.T) {
	cases := []struct {
		name       string
		requireFlg bool
		envVal     string
	}{
		{name: "default_opportunistic_mode", requireFlg: false, envVal: ""},
		{name: "require_signature_flag", requireFlg: true, envVal: ""},
		{name: "env_obscuro_require_cosign", requireFlg: false, envVal: "1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			resetUpgradeTestSeams(t)
			t.Setenv("OBSCURO_REQUIRE_COSIGN", tc.envVal)
			upgradeRequireSignature = tc.requireFlg

			fakeCosign, _ := writeFakeCosign(t, 1, "Error: signature mismatch")
			lookPath = func(file string) (string, error) {
				if file == "cosign" {
					return fakeCosign, nil
				}
				return "", exec.ErrNotFound
			}

			targetDir := t.TempDir()
			targetBin := filepath.Join(targetDir, "obscuro")
			origContents := []byte("original-installed-binary")
			if err := os.WriteFile(targetBin, origContents, 0o755); err != nil {
				t.Fatalf("write target binary: %v", err)
			}

			replaced := false
			replaceBinary = func(src, dst string) error {
				replaced = true
				return atomicReplace(src, targetBin)
			}

			var stderr bytes.Buffer
			upgradeStderr = &stderr

			srv := newUpgradeCosignServer(t, true, true, []byte("tampered-binary-bytes"))
			defer srv.Close()

			err := runUpgradeFromURLs(
				"v1.0.0",
				srv.URL+"/releases/latest",
				srv.URL+"/download",
				srv.URL+"/releases",
			)
			if err == nil {
				t.Fatal("expected error when cosign verify-blob fails, got nil")
			}
			if !strings.Contains(err.Error(), "cosign verification failed") {
				t.Fatalf("expected 'cosign verification failed' in error, got: %v", err)
			}
			if !strings.Contains(err.Error(), "signature mismatch") {
				t.Fatalf("expected cosign output in error, got: %v", err)
			}
			if replaced {
				t.Fatal("replaceBinary must NOT be called when cosign verification fails")
			}

			gotContents, readErr := os.ReadFile(targetBin)
			if readErr != nil {
				t.Fatalf("read target binary: %v", readErr)
			}
			if !bytes.Equal(gotContents, origContents) {
				t.Fatalf("existing binary was modified: want %q, got %q", origContents, gotContents)
			}
		})
	}
}

func TestUpgradeSucceedsWhenCosignVerifyPasses(t *testing.T) {
	setup(t)
	resetUpgradeTestSeams(t)
	t.Setenv("OBSCURO_REQUIRE_COSIGN", "")

	fakeCosign, argsLog := writeFakeCosign(t, 0, "Verified OK")
	lookPath = func(file string) (string, error) {
		if file == "cosign" {
			return fakeCosign, nil
		}
		return "", exec.ErrNotFound
	}

	targetDir := t.TempDir()
	targetBin := filepath.Join(targetDir, "obscuro")
	if err := os.WriteFile(targetBin, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("write target binary: %v", err)
	}

	newBinary := []byte("verified-new-binary-v2.0.0")
	replaced := false
	replaceBinary = func(src, dst string) error {
		replaced = true
		return atomicReplace(src, targetBin)
	}

	var stderr bytes.Buffer
	upgradeStderr = &stderr

	srv := newUpgradeCosignServer(t, true, true, newBinary)
	defer srv.Close()

	err := runUpgradeFromURLs(
		"v1.0.0",
		srv.URL+"/releases/latest",
		srv.URL+"/download",
		srv.URL+"/releases",
	)
	if err != nil {
		t.Fatalf("expected upgrade to succeed when cosign passes, got: %v", err)
	}
	if !replaced {
		t.Fatal("expected replaceBinary to be called after successful cosign verification")
	}
	if !strings.Contains(stderr.String(), "cosign signature verified") {
		t.Fatalf("expected 'cosign signature verified' on stderr, got: %q", stderr.String())
	}

	gotContents, readErr := os.ReadFile(targetBin)
	if readErr != nil {
		t.Fatalf("read target binary: %v", readErr)
	}
	if !bytes.Equal(gotContents, newBinary) {
		t.Fatalf("target binary mismatch: want %q, got %q", newBinary, gotContents)
	}

	argsBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read cosign args log: %v", err)
	}
	args := strings.Split(strings.TrimSpace(string(argsBytes)), "\n")
	if len(args) < 10 {
		t.Fatalf("unexpected cosign arg count (%d): %v", len(args), args)
	}
	if args[0] != "verify-blob" {
		t.Errorf("arg[0] = %q, want verify-blob", args[0])
	}
	if args[1] != "--certificate-identity-regexp" || args[2] != cosignCertIdentityRegex {
		t.Errorf("unexpected identity regexp args: %q %q", args[1], args[2])
	}
	if args[3] != "--certificate-oidc-issuer" || args[4] != cosignOIDCIssuer {
		t.Errorf("unexpected oidc issuer args: %q %q", args[3], args[4])
	}
	if args[5] != "--signature" || !strings.HasSuffix(args[6], ".sig") {
		t.Errorf("unexpected signature args: %q %q", args[5], args[6])
	}
	if args[7] != "--certificate" || !strings.HasSuffix(args[8], ".pem") {
		t.Errorf("unexpected certificate args: %q %q", args[7], args[8])
	}
}

func TestUpgradeCosignAbsentFallbackAndStrictFailure(t *testing.T) {
	t.Run("opportunistic_falls_back_to_sha256_when_cosign_not_installed", func(t *testing.T) {
		setup(t)
		resetUpgradeTestSeams(t)
		t.Setenv("OBSCURO_REQUIRE_COSIGN", "")
		lookPath = func(string) (string, error) { return "", exec.ErrNotFound }

		replaced := false
		replaceBinary = func(src, dst string) error {
			replaced = true
			return nil
		}

		var stderr bytes.Buffer
		upgradeStderr = &stderr

		srv := newUpgradeCosignServer(t, true, true, []byte("valid-binary"))
		defer srv.Close()

		err := runUpgradeFromURLs(
			"v1.0.0",
			srv.URL+"/releases/latest",
			srv.URL+"/download",
			srv.URL+"/releases",
		)
		if err != nil {
			t.Fatalf("expected opportunistic fallback when cosign is absent, got: %v", err)
		}
		if !replaced {
			t.Fatal("expected replaceBinary to be called on SHA-256 fallback")
		}
		if !strings.Contains(stderr.String(), "cosign not in PATH") {
			t.Fatalf("expected note about cosign not in PATH, got: %q", stderr.String())
		}
		if !strings.Contains(stderr.String(), "falling back to SHA-256 checksum only") {
			t.Fatalf("expected SHA-256 fallback wording in stderr, got: %q", stderr.String())
		}
	})

	t.Run("strict_env_fails_when_cosign_not_installed", func(t *testing.T) {
		setup(t)
		resetUpgradeTestSeams(t)
		t.Setenv("OBSCURO_REQUIRE_COSIGN", "1")
		lookPath = func(string) (string, error) { return "", exec.ErrNotFound }

		replaced := false
		replaceBinary = func(src, dst string) error {
			replaced = true
			return nil
		}

		srv := newUpgradeCosignServer(t, true, true, []byte("valid-binary"))
		defer srv.Close()

		err := runUpgradeFromURLs(
			"v1.0.0",
			srv.URL+"/releases/latest",
			srv.URL+"/download",
			srv.URL+"/releases",
		)
		if err == nil {
			t.Fatal("expected error when OBSCURO_REQUIRE_COSIGN=1 and cosign is absent")
		}
		if !strings.Contains(err.Error(), "cosign binary required") {
			t.Fatalf("expected 'cosign binary required' in error, got: %v", err)
		}
		if replaced {
			t.Fatal("replaceBinary must NOT be called when required cosign binary is absent")
		}
	})
}

func TestUpgradeSignatureArtifacts404FallbackAndStrictFailure(t *testing.T) {
	t.Run("opportunistic_falls_back_when_sig_and_pem_404", func(t *testing.T) {
		setup(t)
		resetUpgradeTestSeams(t)
		t.Setenv("OBSCURO_REQUIRE_COSIGN", "")

		// Even if cosign is present, missing .sig/.pem on legacy releases degrades to SHA-256.
		fakeCosign, _ := writeFakeCosign(t, 1, "should not be invoked")
		lookPath = func(string) (string, error) { return fakeCosign, nil }

		replaced := false
		replaceBinary = func(src, dst string) error {
			replaced = true
			return nil
		}

		var stderr bytes.Buffer
		upgradeStderr = &stderr

		srv := newUpgradeCosignServer(t, false, false, []byte("legacy-binary"))
		defer srv.Close()

		err := runUpgradeFromURLs(
			"v1.0.0",
			srv.URL+"/releases/latest",
			srv.URL+"/download",
			srv.URL+"/releases",
		)
		if err != nil {
			t.Fatalf("expected opportunistic fallback when .sig/.pem return 404, got: %v", err)
		}
		if !replaced {
			t.Fatal("expected replaceBinary to be called when .sig/.pem are absent in default mode")
		}
		if !strings.Contains(stderr.String(), "no cosign signature available") {
			t.Fatalf("expected note about missing signature artifacts, got: %q", stderr.String())
		}
		if !strings.Contains(stderr.String(), "falling back to SHA-256 checksum only") {
			t.Fatalf("expected SHA-256 fallback wording in stderr, got: %q", stderr.String())
		}
	})

	t.Run("strict_flag_fails_when_sig_and_pem_404", func(t *testing.T) {
		setup(t)
		resetUpgradeTestSeams(t)
		t.Setenv("OBSCURO_REQUIRE_COSIGN", "")
		upgradeRequireSignature = true

		replaced := false
		replaceBinary = func(src, dst string) error {
			replaced = true
			return nil
		}

		srv := newUpgradeCosignServer(t, false, false, []byte("legacy-binary"))
		defer srv.Close()

		err := runUpgradeFromURLs(
			"v1.0.0",
			srv.URL+"/releases/latest",
			srv.URL+"/download",
			srv.URL+"/releases",
		)
		if err == nil {
			t.Fatal("expected error when --require-signature is set and .sig/.pem return 404")
		}
		if !strings.Contains(err.Error(), "cosign signature artifacts unavailable") {
			t.Fatalf("expected 'cosign signature artifacts unavailable' in error, got: %v", err)
		}
		if !strings.Contains(err.Error(), "404") || !isHTTPNotFound(err) {
			t.Fatalf("expected underlying 404 diagnostic to be preserved in error, got: %v", err)
		}
		if replaced {
			t.Fatal("replaceBinary must NOT be called when signature artifacts are missing under --require-signature")
		}
	})

	t.Run("strict_env_fails_when_pem_404", func(t *testing.T) {
		setup(t)
		resetUpgradeTestSeams(t)
		t.Setenv("OBSCURO_REQUIRE_COSIGN", "1")

		replaced := false
		replaceBinary = func(src, dst string) error {
			replaced = true
			return nil
		}

		srv := newUpgradeCosignServer(t, true, false, []byte("partial-sig-binary"))
		defer srv.Close()

		err := runUpgradeFromURLs(
			"v1.0.0",
			srv.URL+"/releases/latest",
			srv.URL+"/download",
			srv.URL+"/releases",
		)
		if err == nil {
			t.Fatal("expected error when OBSCURO_REQUIRE_COSIGN=1 and .pem returns 404")
		}
		if !strings.Contains(err.Error(), "cosign signature artifacts unavailable") {
			t.Fatalf("expected 'cosign signature artifacts unavailable' in error, got: %v", err)
		}
		if replaced {
			t.Fatal("replaceBinary must NOT be called when .pem is missing under OBSCURO_REQUIRE_COSIGN=1")
		}
	})
}

func newUpgradeCustomArtifactServer(t *testing.T, assetBody []byte, sigHandler, certHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	tag := "v2.0.0"
	assetName, err := assetNameFor(tag, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatalf("assetNameFor: %v", err)
	}
	sum := sha256.Sum256(assetBody)
	checksumsBody := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tag_name":%q}`, tag)
	})
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/download/"+tag+"/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			_, _ = w.Write([]byte(checksumsBody))
		case strings.HasSuffix(r.URL.Path, ".sig"):
			sigHandler(w, r)
		case strings.HasSuffix(r.URL.Path, ".pem"):
			certHandler(w, r)
		default:
			_, _ = w.Write(assetBody)
		}
	})
	return httptest.NewServer(mux)
}

func TestUpgradeFailsClosedOnNon404AndPartialSignatureArtifacts(t *testing.T) {
	okHandler := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}
	}
	statusHandler := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, http.StatusText(code), code)
		}
	}
	resetHandler := func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("ResponseWriter does not implement http.Hijacker")
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Fatalf("hijack: %v", err)
		}
		_ = conn.Close()
	}
	truncatedHandler := func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("ResponseWriter does not implement http.Hijacker")
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			t.Fatalf("hijack: %v", err)
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
		_ = buf.Flush()
		_ = conn.Close()
	}

	cases := []struct {
		name           string
		requireSig     bool
		sigHandler     http.HandlerFunc
		certHandler    http.HandlerFunc
		wantErrSubstrs []string
	}{
		{
			name:           "http_500_on_sig_default_mode",
			sigHandler:     statusHandler(http.StatusInternalServerError),
			certHandler:    okHandler("fake-cert"),
			wantErrSubstrs: []string{"downloading cosign signature", "500"},
		},
		{
			name:           "http_500_on_pem_default_mode",
			sigHandler:     okHandler("fake-sig"),
			certHandler:    statusHandler(http.StatusInternalServerError),
			wantErrSubstrs: []string{"downloading cosign certificate", "500"},
		},
		{
			name:           "http_429_and_503_default_mode",
			sigHandler:     statusHandler(http.StatusTooManyRequests),
			certHandler:    statusHandler(http.StatusServiceUnavailable),
			wantErrSubstrs: []string{"downloading cosign signature artifacts", "429", "503"},
		},
		{
			name:           "http_500_on_sig_require_signature_preserves_diagnostics",
			requireSig:     true,
			sigHandler:     statusHandler(http.StatusInternalServerError),
			certHandler:    okHandler("fake-cert"),
			wantErrSubstrs: []string{"downloading cosign signature", "500"},
		},
		{
			name:           "transport_reset_on_sig_default_mode",
			sigHandler:     resetHandler,
			certHandler:    okHandler("fake-cert"),
			wantErrSubstrs: []string{"downloading cosign signature"},
		},
		{
			name:           "transport_reset_on_pem_default_mode",
			sigHandler:     okHandler("fake-sig"),
			certHandler:    resetHandler,
			wantErrSubstrs: []string{"downloading cosign certificate"},
		},
		{
			name:           "truncated_body_on_sig_default_mode",
			sigHandler:     truncatedHandler,
			certHandler:    okHandler("fake-cert"),
			wantErrSubstrs: []string{"downloading cosign signature", "unexpected EOF"},
		},
		{
			name:           "truncated_body_on_pem_default_mode",
			sigHandler:     okHandler("fake-sig"),
			certHandler:    truncatedHandler,
			wantErrSubstrs: []string{"downloading cosign certificate", "unexpected EOF"},
		},
		{
			name:           "partial_sig_200_pem_404_default_mode",
			sigHandler:     okHandler("fake-sig"),
			certHandler:    statusHandler(http.StatusNotFound),
			wantErrSubstrs: []string{"incomplete cosign signature artifacts", "cosign signature artifacts unavailable", "404"},
		},
		{
			name:           "partial_sig_404_pem_200_default_mode",
			sigHandler:     statusHandler(http.StatusNotFound),
			certHandler:    okHandler("fake-cert"),
			wantErrSubstrs: []string{"incomplete cosign signature artifacts", "cosign signature artifacts unavailable", "404"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			resetUpgradeTestSeams(t)
			t.Setenv("OBSCURO_REQUIRE_COSIGN", "")
			upgradeRequireSignature = tc.requireSig

			targetDir := t.TempDir()
			targetBin := filepath.Join(targetDir, "obscuro")
			origContents := []byte("original-installed-binary")
			if err := os.WriteFile(targetBin, origContents, 0o755); err != nil {
				t.Fatalf("write target binary: %v", err)
			}

			replaced := false
			replaceBinary = func(src, dst string) error {
				replaced = true
				return atomicReplace(src, targetBin)
			}

			var stderr bytes.Buffer
			upgradeStderr = &stderr

			srv := newUpgradeCustomArtifactServer(t, []byte("candidate-binary"), tc.sigHandler, tc.certHandler)
			defer srv.Close()

			err := runUpgradeFromURLs(
				"v1.0.0",
				srv.URL+"/releases/latest",
				srv.URL+"/download",
				srv.URL+"/releases",
			)
			if err == nil {
				t.Fatal("expected upgrade to fail closed, got nil")
			}
			for _, substr := range tc.wantErrSubstrs {
				if !strings.Contains(err.Error(), substr) {
					t.Errorf("expected error %q to contain %q", err.Error(), substr)
				}
			}
			if replaced {
				t.Fatal("replaceBinary must NOT be called when signature artifact download fails or is partial")
			}

			gotContents, readErr := os.ReadFile(targetBin)
			if readErr != nil {
				t.Fatalf("read target binary: %v", readErr)
			}
			if !bytes.Equal(gotContents, origContents) {
				t.Fatalf("existing binary was modified: want %q, got %q", origContents, gotContents)
			}
		})
	}
}

func TestVerifyCosignSignatureEmptyOutputFormatting(t *testing.T) {
	setup(t)
	resetUpgradeTestSeams(t)

	falsePath, err := exec.LookPath("false")
	if err != nil {
		t.Skip("false binary not found")
	}
	lookPath = func(string) (string, error) { return falsePath, nil }

	var stderr bytes.Buffer
	err = verifyCosignSignature("bin", "sig", "cert", false, &stderr)
	if err == nil {
		t.Fatal("expected error when cosign exits non-zero")
	}
	if strings.Contains(err.Error(), ": :") {
		t.Fatalf("error must not contain empty double-colon segment, got: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "cosign verification failed:") {
		t.Fatalf("expected 'cosign verification failed:' prefix, got: %q", err.Error())
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected wrapped *exec.ExitError, got: %v", err)
	}
}

func TestInstallScriptSyntaxAndRepoReference(t *testing.T) {
	root := repoRootFromCaller(t)
	installPath := filepath.Join(root, "install.sh")

	data, err := os.ReadFile(installPath)
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	content := string(data)

	if strings.Contains(content, "cranklabs/obscuro") {
		t.Fatal("install.sh must not contain cranklabs/obscuro references")
	}
	if strings.Contains(content, "janklabs/obscuro") {
		t.Fatal("install.sh must not contain janklabs/obscuro references")
	}
	if !strings.Contains(content, `REPO="guneet-xyz/obscuro"`) {
		t.Fatal(`install.sh must set REPO="guneet-xyz/obscuro"`)
	}
	if !strings.Contains(content, `COSIGN_IDENTITY_REGEXP='^https://github\.com/guneet-xyz/obscuro/\.github/workflows/release\.yml@refs/heads/main$'`) {
		t.Fatal("install.sh must set COSIGN_IDENTITY_REGEXP for guneet-xyz/obscuro")
	}

	if shPath, err := exec.LookPath("sh"); err == nil {
		if out, err := exec.Command(shPath, "-n", installPath).CombinedOutput(); err != nil {
			t.Fatalf("sh -n install.sh failed: %v\n%s", err, out)
		}
	}
}

func TestUpgradeGoHasNoLegacyRepoURLs(t *testing.T) {
	root := repoRootFromCaller(t)
	upgradePath := filepath.Join(root, "cmd", "upgrade.go")

	data, err := os.ReadFile(upgradePath)
	if err != nil {
		t.Fatalf("read cmd/upgrade.go: %v", err)
	}

	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if strings.Contains(lower, "cranklabs") || strings.Contains(lower, "janklabs") {
			t.Errorf("cmd/upgrade.go:%d unexpectedly references legacy repo: %s", i+1, trimmed)
		}
	}
}
