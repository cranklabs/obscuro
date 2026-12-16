package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type installServerOpts struct {
	version       string
	assetBody     []byte
	checksumsBody string // if empty, computed from assetBody
	sigHandler    http.HandlerFunc
	certHandler   http.HandlerFunc
}

func newInstallTestServer(t *testing.T, opts installServerOpts) (*httptest.Server, string) {
	t.Helper()
	if opts.version == "" {
		opts.version = "v1.16.0"
	}
	assetName, err := assetNameFor(opts.version, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatalf("assetNameFor: %v", err)
	}
	checksumsBody := opts.checksumsBody
	if checksumsBody == "" {
		sum := sha256.Sum256(opts.assetBody)
		checksumsBody = fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)
	}
	sigHandler := opts.sigHandler
	if sigHandler == nil {
		sigHandler = func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("fake-signature"))
		}
	}
	certHandler := opts.certHandler
	if certHandler == nil {
		certHandler = func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("fake-certificate"))
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + assetName:
			_, _ = w.Write(opts.assetBody)
		case "/checksums.txt":
			_, _ = w.Write([]byte(checksumsBody))
		case "/" + assetName + ".sig":
			sigHandler(w, r)
		case "/" + assetName + ".pem":
			certHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	return httptest.NewServer(mux), assetName
}

type fakeCosignSpec struct {
	present  bool
	exitCode int
	output   string
}

type installRunResult struct {
	err         error
	stdout      string
	stderr      string
	installDir  string
	tmpDir      string
	cosignArgs  string
	installedAt string
}

// buildIsolatedBinDir creates a minimal PATH directory containing only the
// POSIX tools required by install.sh, plus an optional fake cosign executable.
// This ensures tests do not accidentally pick up a real cosign binary on the host.
func buildIsolatedBinDir(t *testing.T, cosignSpec fakeCosignSpec) (binDir, argsLog string) {
	t.Helper()
	binDir = t.TempDir()

	requiredTools := []string{
		"sh", "curl", "uname", "mktemp", "tr", "sed", "grep", "awk",
		"mkdir", "mv", "chmod", "rm", "basename", "dirname",
	}
	for _, tool := range requiredTools {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("required host tool %q not found in PATH: %v", tool, err)
		}
		if err := os.Symlink(p, filepath.Join(binDir, tool)); err != nil {
			t.Fatalf("symlink %s: %v", tool, err)
		}
	}

	hasSHA := false
	for _, shaTool := range []string{"sha256sum", "shasum"} {
		if p, err := exec.LookPath(shaTool); err == nil {
			if err := os.Symlink(p, filepath.Join(binDir, shaTool)); err != nil {
				t.Fatalf("symlink %s: %v", shaTool, err)
			}
			hasSHA = true
		}
	}
	if !hasSHA {
		t.Skip("neither sha256sum nor shasum found in PATH")
	}

	if cosignSpec.present {
		argsLog = filepath.Join(t.TempDir(), "cosign-args.txt")
		cosignPath := filepath.Join(binDir, "cosign")
		script := fmt.Sprintf(`#!/bin/sh
for arg in "$@"; do
  printf '%%s\n' "$arg" >> %q
done
printf '%%s\n' %q >&2
exit %d
`, argsLog, cosignSpec.output, cosignSpec.exitCode)
		if err := os.WriteFile(cosignPath, []byte(script), 0o755); err != nil {
			t.Fatalf("write fake cosign: %v", err)
		}
	}

	return binDir, argsLog
}

func runInstallScript(t *testing.T, srvURL string, cosignSpec fakeCosignSpec, extraEnv ...string) installRunResult {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("install.sh tests require POSIX sh")
	}

	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX sh not found in PATH")
	}

	binDir, argsLog := buildIsolatedBinDir(t, cosignSpec)
	installDir := t.TempDir()
	homeDir := t.TempDir()
	tmpDir := t.TempDir()

	installPath := filepath.Join(repoRootFromCaller(t), "install.sh")
	cmd := exec.Command(shPath, installPath)
	cmd.Stdin = strings.NewReader("")

	env := []string{
		"PATH=" + binDir,
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
		"OBSCURO_INSTALL_DIR=" + installDir,
		"OBSCURO_VERSION=v1.16.0",
		"OBSCURO_DOWNLOAD_BASE=" + srvURL,
	}
	env = append(env, extraEnv...)
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()

	var cosignArgs string
	if argsLog != "" {
		if data, readErr := os.ReadFile(argsLog); readErr == nil {
			cosignArgs = string(data)
		}
	}

	return installRunResult{
		err:         runErr,
		stdout:      stdout.String(),
		stderr:      stderr.String(),
		installDir:  installDir,
		tmpDir:      tmpDir,
		cosignArgs:  cosignArgs,
		installedAt: filepath.Join(installDir, "obscuro"),
	}
}

func assertTempDirClean(t *testing.T, tmpDir string) {
	t.Helper()
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("read tmpDir: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("expected install.sh to clean up temp files, leftover entries: %v", names)
	}
}

func assertBinaryNotInstalled(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("expected binary NOT to be installed at %s, but it exists", path)
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat %s: %v", path, err)
	}
}

func assertBinaryInstalled(t *testing.T, path string, wantBody []byte) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("expected installed binary at %s: %v", path, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("expected installed binary %s to be executable, mode=%v", path, info.Mode())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read installed binary: %v", err)
	}
	if !bytes.Equal(got, wantBody) {
		t.Fatalf("installed binary content mismatch: want %q, got %q", wantBody, got)
	}
}

func TestInstallScriptPOSIXSyntax(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh syntax check requires POSIX sh")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX sh not found in PATH")
	}

	installPath := filepath.Join(repoRootFromCaller(t), "install.sh")
	if out, err := exec.Command(shPath, "-n", installPath).CombinedOutput(); err != nil {
		t.Fatalf("sh -n install.sh failed: %v\n%s", err, out)
	}

	data, err := os.ReadFile(installPath)
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	content := string(data)
	if !strings.HasPrefix(content, "#!/bin/sh\n") {
		t.Fatal("install.sh must begin with #!/bin/sh")
	}
	for _, bashism := range []string{"[[", "local ", "pipefail"} {
		if strings.Contains(content, bashism) {
			t.Errorf("install.sh must remain pure POSIX sh (found %q)", bashism)
		}
	}
}

func TestInstallScriptCosignPassInstallsBinary(t *testing.T) {
	body := []byte("#!/bin/sh\necho obscuro v1.16.0\n")
	srv, assetName := newInstallTestServer(t, installServerOpts{assetBody: body})
	defer srv.Close()

	res := runInstallScript(t, srv.URL, fakeCosignSpec{
		present:  true,
		exitCode: 0,
		output:   "Verified OK",
	})
	if res.err != nil {
		t.Fatalf("expected install.sh to succeed with passing cosign, got: %v\nstdout:\n%s\nstderr:\n%s", res.err, res.stdout, res.stderr)
	}

	assertBinaryInstalled(t, res.installedAt, body)
	assertTempDirClean(t, res.tmpDir)

	args := strings.Split(strings.TrimSpace(res.cosignArgs), "\n")
	if len(args) != 10 {
		t.Fatalf("unexpected cosign arg count (%d): %v", len(args), args)
	}
	if args[0] != "verify-blob" {
		t.Errorf("arg[0] = %q, want verify-blob", args[0])
	}
	if args[1] != "--certificate-identity-regexp" || args[2] != cosignCertIdentityRegex {
		t.Errorf("unexpected identity regexp args: %q %q (want %q)", args[1], args[2], cosignCertIdentityRegex)
	}
	if args[3] != "--certificate-oidc-issuer" || args[4] != cosignOIDCIssuer {
		t.Errorf("unexpected oidc issuer args: %q %q (want %q)", args[3], args[4], cosignOIDCIssuer)
	}
	if args[5] != "--signature" || !strings.HasSuffix(args[6], assetName+".sig") {
		t.Errorf("unexpected signature args: %q %q", args[5], args[6])
	}
	if args[7] != "--certificate" || !strings.HasSuffix(args[8], assetName+".pem") {
		t.Errorf("unexpected certificate args: %q %q", args[7], args[8])
	}
	if !strings.HasSuffix(args[9], assetName) {
		t.Errorf("unexpected target asset arg: %q (want suffix %q)", args[9], assetName)
	}
}

func TestInstallScriptCosignFailClosed(t *testing.T) {
	cases := []struct {
		name     string
		extraEnv []string
	}{
		{name: "default_mode", extraEnv: nil},
		{name: "require_cosign_mode", extraEnv: []string{"OBSCURO_REQUIRE_COSIGN=1"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newInstallTestServer(t, installServerOpts{assetBody: []byte("tampered-binary")})
			defer srv.Close()

			res := runInstallScript(t, srv.URL, fakeCosignSpec{
				present:  true,
				exitCode: 1,
				output:   "Error: signature mismatch",
			}, tc.extraEnv...)
			if res.err == nil {
				t.Fatalf("expected install.sh to fail closed when cosign fails\nstdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, "cosign signature verification failed") {
				t.Errorf("expected cosign failure message on stderr, got: %q", res.stderr)
			}
			if !strings.Contains(res.stderr, "signature mismatch") {
				t.Errorf("expected cosign stderr output to be surfaced, got: %q", res.stderr)
			}
			assertBinaryNotInstalled(t, res.installedAt)
			assertTempDirClean(t, res.tmpDir)
		})
	}
}

func TestInstallScriptDownloadErrorsAndPartialArtifactsFailClosed(t *testing.T) {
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
		name        string
		sigHandler  http.HandlerFunc
		certHandler http.HandlerFunc
		wantSubstr  string
	}{
		{
			name:        "http_500_on_sig_default_mode",
			sigHandler:  statusHandler(http.StatusInternalServerError),
			certHandler: okHandler("fake-cert"),
			wantSubstr:  "failed to download cosign signature artifacts",
		},
		{
			name:        "http_500_on_pem_default_mode",
			sigHandler:  okHandler("fake-sig"),
			certHandler: statusHandler(http.StatusInternalServerError),
			wantSubstr:  "failed to download cosign signature artifacts",
		},
		{
			name:        "http_429_and_503_default_mode",
			sigHandler:  statusHandler(http.StatusTooManyRequests),
			certHandler: statusHandler(http.StatusServiceUnavailable),
			wantSubstr:  "failed to download cosign signature artifacts",
		},
		{
			name:        "partial_200_404_default_mode",
			sigHandler:  okHandler("fake-sig"),
			certHandler: statusHandler(http.StatusNotFound),
			wantSubstr:  "incomplete cosign signature artifacts",
		},
		{
			name:        "partial_404_200_default_mode",
			sigHandler:  statusHandler(http.StatusNotFound),
			certHandler: okHandler("fake-cert"),
			wantSubstr:  "incomplete cosign signature artifacts",
		},
		{
			name:        "truncated_body_on_sig_default_mode",
			sigHandler:  truncatedHandler,
			certHandler: okHandler("fake-cert"),
			wantSubstr:  "failed to download cosign signature artifacts",
		},
		{
			name:        "connection_reset_on_pem_default_mode",
			sigHandler:  okHandler("fake-sig"),
			certHandler: resetHandler,
			wantSubstr:  "failed to download cosign signature artifacts",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newInstallTestServer(t, installServerOpts{
				assetBody:   []byte("candidate-binary"),
				sigHandler:  tc.sigHandler,
				certHandler: tc.certHandler,
			})
			defer srv.Close()

			res := runInstallScript(t, srv.URL, fakeCosignSpec{
				present:  true,
				exitCode: 0,
				output:   "should not be invoked",
			})
			if res.err == nil {
				t.Fatalf("expected install.sh to fail closed in default mode\nstdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, tc.wantSubstr) {
				t.Errorf("expected stderr to contain %q, got: %q", tc.wantSubstr, res.stderr)
			}
			if res.cosignArgs != "" {
				t.Errorf("cosign must not be invoked when signature artifacts fail to download; got args: %q", res.cosignArgs)
			}
			assertBinaryNotInstalled(t, res.installedAt)
			assertTempDirClean(t, res.tmpDir)
		})
	}
}

func TestInstallScriptCosign404FallbackAndStrict(t *testing.T) {
	notFound := func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}
	body := []byte("legacy-release-binary")

	t.Run("default_mode_falls_back_to_sha256", func(t *testing.T) {
		srv, _ := newInstallTestServer(t, installServerOpts{
			assetBody:   body,
			sigHandler:  notFound,
			certHandler: notFound,
		})
		defer srv.Close()

		// Use a failing fake cosign to prove it is never invoked on 404/404.
		res := runInstallScript(t, srv.URL, fakeCosignSpec{
			present:  true,
			exitCode: 1,
			output:   "should not be invoked",
		})
		if res.err != nil {
			t.Fatalf("expected fallback to SHA-256 on 404/404 in default mode, got: %v\nstderr:\n%s", res.err, res.stderr)
		}
		if !strings.Contains(res.stderr, "no cosign signature available for this release; falling back to SHA-256 checksum only") {
			t.Errorf("expected fallback note on stderr, got: %q", res.stderr)
		}
		if res.cosignArgs != "" {
			t.Errorf("cosign must not be invoked when both .sig and .pem are 404; got args: %q", res.cosignArgs)
		}
		assertBinaryInstalled(t, res.installedAt, body)
		assertTempDirClean(t, res.tmpDir)
	})

	t.Run("require_cosign_fails_closed_on_404_404", func(t *testing.T) {
		srv, _ := newInstallTestServer(t, installServerOpts{
			assetBody:   body,
			sigHandler:  notFound,
			certHandler: notFound,
		})
		defer srv.Close()

		res := runInstallScript(t, srv.URL, fakeCosignSpec{
			present:  true,
			exitCode: 0,
			output:   "should not be invoked",
		}, "OBSCURO_REQUIRE_COSIGN=1")
		if res.err == nil {
			t.Fatalf("expected failure on 404/404 when OBSCURO_REQUIRE_COSIGN=1\nstdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, "cosign signature artifacts unavailable") {
			t.Errorf("expected unavailable artifacts error on stderr, got: %q", res.stderr)
		}
		assertBinaryNotInstalled(t, res.installedAt)
		assertTempDirClean(t, res.tmpDir)
	})
}

func TestInstallScriptMissingCosignFallbackAndStrict(t *testing.T) {
	body := []byte("sha256-verified-binary")

	t.Run("default_mode_falls_back_to_sha256", func(t *testing.T) {
		srv, _ := newInstallTestServer(t, installServerOpts{assetBody: body})
		defer srv.Close()

		res := runInstallScript(t, srv.URL, fakeCosignSpec{present: false})
		if res.err != nil {
			t.Fatalf("expected fallback to SHA-256 when cosign is missing, got: %v\nstderr:\n%s", res.err, res.stderr)
		}
		if !strings.Contains(res.stderr, "cosign not in PATH; verified via SHA-256 checksum only") {
			t.Errorf("expected missing-cosign note on stderr, got: %q", res.stderr)
		}
		assertBinaryInstalled(t, res.installedAt, body)
		assertTempDirClean(t, res.tmpDir)
	})

	t.Run("require_cosign_fails_closed_when_missing", func(t *testing.T) {
		srv, _ := newInstallTestServer(t, installServerOpts{assetBody: body})
		defer srv.Close()

		res := runInstallScript(t, srv.URL, fakeCosignSpec{present: false}, "OBSCURO_REQUIRE_COSIGN=1")
		if res.err == nil {
			t.Fatalf("expected failure when cosign is missing and OBSCURO_REQUIRE_COSIGN=1\nstdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, "cosign not found in PATH but OBSCURO_REQUIRE_COSIGN=1 is set") {
			t.Errorf("expected missing-cosign strict error on stderr, got: %q", res.stderr)
		}
		assertBinaryNotInstalled(t, res.installedAt)
		assertTempDirClean(t, res.tmpDir)
	})
}

func TestInstallScriptSHA256MismatchFailsClosed(t *testing.T) {
	assetName, err := assetNameFor("v1.16.0", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatalf("assetNameFor: %v", err)
	}
	wrongChecksum := strings.Repeat("0", 64) + "  " + assetName + "\n"

	srv, _ := newInstallTestServer(t, installServerOpts{
		assetBody:     []byte("corrupted-binary"),
		checksumsBody: wrongChecksum,
	})
	defer srv.Close()

	res := runInstallScript(t, srv.URL, fakeCosignSpec{
		present:  true,
		exitCode: 0,
		output:   "should not be invoked",
	})
	if res.err == nil {
		t.Fatalf("expected install.sh to fail on SHA-256 mismatch\nstdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "Checksum mismatch") {
		t.Errorf("expected checksum mismatch error on stderr, got: %q", res.stderr)
	}
	if res.cosignArgs != "" {
		t.Errorf("cosign must not be invoked after SHA-256 mismatch; got args: %q", res.cosignArgs)
	}
	assertBinaryNotInstalled(t, res.installedAt)
	assertTempDirClean(t, res.tmpDir)
}
