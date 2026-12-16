#!/bin/sh
set -eu

REPO="guneet-xyz/obscuro"
INSTALL_DIR="${OBSCURO_INSTALL_DIR:-$HOME/.local/bin}"
BINARY="obscuro"
VERSION="${OBSCURO_VERSION:-latest}"
REQUIRE_COSIGN="${OBSCURO_REQUIRE_COSIGN:-0}"
COSIGN_IDENTITY_REGEXP='^https://github\.com/guneet-xyz/obscuro/\.github/workflows/release\.yml@refs/heads/main$'
COSIGN_OIDC_ISSUER='https://token.actions.githubusercontent.com'

info() { printf "\033[1;34m==>\033[0m %s\n" "$1"; }
warn() { printf "\033[1;33mwarn:\033[0m %s\n" "$1" >&2; }
err()  { printf "\033[1;31merror:\033[0m %s\n" "$1" >&2; exit 1; }

# Download URL to DEST while capturing both curl's exit code and HTTP status.
# Sets global FETCH_RC and FETCH_STATUS (POSIX sh has no `local`).
fetch_with_status() {
  FETCH_RC=0
  FETCH_STATUS=$(curl -sSL -w '%{http_code}' -o "$2" "$1") || FETCH_RC=$?
}

prompt_yes() {
  printf "%s" "$1"
  IFS= read -r answer || answer=""
  case "$answer" in
    [Yy]|[Yy][Ee][Ss]) return 0 ;;
    *) return 1 ;;
  esac
}

for cmd in curl uname mktemp; do
  command -v "$cmd" >/dev/null 2>&1 || err "$cmd is required but not installed"
done

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in
  linux|darwin) ;;
  msys*|mingw*|cygwin*) OS="windows" ;;
  *) err "Unsupported OS: $OS" ;;
esac

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) err "Unsupported architecture: $ARCH" ;;
esac

EXT=""
[ "$OS" = "windows" ] && EXT=".exe"

if [ "$VERSION" = "latest" ]; then
  info "Resolving latest version..."
  VERSION=$(curl -fsSL -o /dev/null -w '%{url_effective}' \
    "https://github.com/$REPO/releases/latest" | sed 's|.*/tag/||')
  [ -n "$VERSION" ] || err "Could not determine latest version"
fi

SKIP="${OBSCURO_INSECURE_SKIP_CHECKSUM:-0}"

if [ -x "$INSTALL_DIR/$BINARY" ]; then
  CURRENT=$("$INSTALL_DIR/$BINARY" version 2>/dev/null || echo "unknown")
  printf "\033[1;33m%s is already installed (%s).\033[0m\n" "$BINARY" "$CURRENT"
  if [ -t 0 ]; then
    if ! prompt_yes "Reinstall $VERSION? [y/N] "; then
      info "Cancelled."
      exit 0
    fi
  fi
fi

DOWNLOAD_BASE="${OBSCURO_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download/$VERSION}"
DOWNLOAD_BASE="${DOWNLOAD_BASE%/}"

ASSET="obscuro-${VERSION}-${OS}-${ARCH}${EXT}"
URL="${DOWNLOAD_BASE}/${ASSET}"
SUMS_URL="${DOWNLOAD_BASE}/checksums.txt"
SIG_URL="${DOWNLOAD_BASE}/${ASSET}.sig"
CERT_URL="${DOWNLOAD_BASE}/${ASSET}.pem"

WORK_DIR=$(mktemp -d)
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

info "Downloading $ASSET..."
if ! curl -fsSL -o "$WORK_DIR/$ASSET" "$URL"; then
  err "Failed to download $URL (no prebuilt binary for ${OS}/${ARCH} in ${VERSION}?)"
fi

# OBSCURO_INSECURE_SKIP_CHECKSUM=1 bypasses SHA-256 verification (UNSAFE)
info "Downloading checksums..."
if curl -fsSL -o "$WORK_DIR/checksums.txt" "$SUMS_URL"; then
  info "Verifying checksum..."
  if command -v sha256sum >/dev/null 2>&1; then
    SHASUM="sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    SHASUM="shasum -a 256"
  else
    if [ "$SKIP" = "1" ]; then
      warn "No sha256 tool available; skipping verification (OBSCURO_INSECURE_SKIP_CHECKSUM=1) — UNSAFE"
      SHASUM=""
    else
      err "Need sha256sum or shasum to verify download. Install one (e.g., 'apt install coreutils' or it is bundled with macOS), or set OBSCURO_INSECURE_SKIP_CHECKSUM=1 to bypass (UNSAFE)."
    fi
  fi

  if [ -n "$SHASUM" ]; then
    EXPECTED=$(grep " ${ASSET}\$" "$WORK_DIR/checksums.txt" | awk '{print $1}')
    [ -n "$EXPECTED" ] || err "Checksum for $ASSET not found in checksums.txt"
    ACTUAL=$($SHASUM "$WORK_DIR/$ASSET" | awk '{print $1}')
    if [ "$EXPECTED" != "$ACTUAL" ]; then
      err "Checksum mismatch! expected=$EXPECTED actual=$ACTUAL"
    fi
    info "Checksum OK"
  fi
else
  if [ "$SKIP" = "1" ]; then
    warn "Skipping checksum verification (OBSCURO_INSECURE_SKIP_CHECKSUM=1) — UNSAFE"
  else
    err "Failed to download checksums.txt from $SUMS_URL. Set OBSCURO_INSECURE_SKIP_CHECKSUM=1 to bypass (UNSAFE)."
  fi
fi

# Keyless Cosign verification (fail-closed on signature errors, partial artifacts,
# or download failures; set OBSCURO_REQUIRE_COSIGN=1 to require cosign & signatures).
SIG_FILE="$WORK_DIR/${ASSET}.sig"
CERT_FILE="$WORK_DIR/${ASSET}.pem"

if command -v cosign >/dev/null 2>&1; then
  info "Downloading cosign signature artifacts..."
  fetch_with_status "$SIG_URL" "$SIG_FILE"
  SIG_RC=$FETCH_RC
  SIG_STATUS=$FETCH_STATUS

  fetch_with_status "$CERT_URL" "$CERT_FILE"
  CERT_RC=$FETCH_RC
  CERT_STATUS=$FETCH_STATUS

  if [ "$SIG_RC" -eq 0 ] && [ "$SIG_STATUS" = "200" ] && \
     [ "$CERT_RC" -eq 0 ] && [ "$CERT_STATUS" = "200" ]; then
    info "Verifying cosign signature..."
    if ! cosign verify-blob \
      --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" \
      --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
      --signature "$SIG_FILE" \
      --certificate "$CERT_FILE" \
      "$WORK_DIR/$ASSET"; then
      err "cosign signature verification failed for $ASSET"
    fi
    info "Cosign signature OK"
  elif [ "$SIG_RC" -eq 0 ] && [ "$SIG_STATUS" = "404" ] && \
       [ "$CERT_RC" -eq 0 ] && [ "$CERT_STATUS" = "404" ]; then
    if [ "$REQUIRE_COSIGN" = "1" ]; then
      err "cosign signature artifacts unavailable for $ASSET (HTTP 404 for .sig and .pem; unset OBSCURO_REQUIRE_COSIGN to bypass)"
    fi
    warn "no cosign signature available for this release; falling back to SHA-256 checksum only"
  elif [ "$SIG_RC" -eq 0 ] && [ "$SIG_STATUS" = "200" ] && \
       [ "$CERT_RC" -eq 0 ] && [ "$CERT_STATUS" = "404" ]; then
    err "incomplete cosign signature artifacts for $ASSET (.sig HTTP 200, .pem HTTP 404)"
  elif [ "$SIG_RC" -eq 0 ] && [ "$SIG_STATUS" = "404" ] && \
       [ "$CERT_RC" -eq 0 ] && [ "$CERT_STATUS" = "200" ]; then
    err "incomplete cosign signature artifacts for $ASSET (.sig HTTP 404, .pem HTTP 200)"
  else
    err "failed to download cosign signature artifacts for $ASSET (.sig curl=$SIG_RC http=${SIG_STATUS:-none}; .pem curl=$CERT_RC http=${CERT_STATUS:-none})"
  fi
else
  if [ "$REQUIRE_COSIGN" = "1" ]; then
    err "cosign not found in PATH but OBSCURO_REQUIRE_COSIGN=1 is set (install cosign from https://github.com/sigstore/cosign/releases or unset OBSCURO_REQUIRE_COSIGN)"
  fi
  warn "cosign not in PATH; verified via SHA-256 checksum only"
fi

mkdir -p "$INSTALL_DIR"
mv "$WORK_DIR/$ASSET" "$INSTALL_DIR/${BINARY}${EXT}"
chmod +x "$INSTALL_DIR/${BINARY}${EXT}"
info "Installed $BINARY $VERSION to $INSTALL_DIR/${BINARY}${EXT}"

if echo ":$PATH:" | grep -q ":$INSTALL_DIR:"; then
  info "$INSTALL_DIR is already in your PATH. You're all set."
  exit 0
fi

printf "\n\033[1;33m%s is not in your PATH.\033[0m\n" "$INSTALL_DIR"
if [ ! -t 0 ]; then
  printf "Add it manually by appending to your shell profile:\n  export PATH=\"%s:\$PATH\"\n" "$INSTALL_DIR"
  exit 0
fi

if prompt_yes "Add it to your shell profile? [y/N] "; then
  SHELL_NAME=$(basename "${SHELL:-}")
  case "$SHELL_NAME" in
    zsh)  PROFILE="$HOME/.zshrc" ;;
    bash)
      if [ -f "$HOME/.bash_profile" ]; then
        PROFILE="$HOME/.bash_profile"
      else
        PROFILE="$HOME/.bashrc"
      fi
      ;;
    fish) PROFILE="$HOME/.config/fish/config.fish" ;;
    *)    PROFILE="$HOME/.profile" ;;
  esac

  if [ "$SHELL_NAME" = "fish" ]; then
    LINE="set -gx PATH $INSTALL_DIR \$PATH"
  else
    LINE="export PATH=\"$INSTALL_DIR:\$PATH\""
  fi

  mkdir -p "$(dirname "$PROFILE")"
  {
    echo ""
    echo "# Added by obscuro installer"
    echo "$LINE"
  } >> "$PROFILE"

  info "Added to $PROFILE. Run 'source $PROFILE' or open a new shell."
else
  printf "Add this to your shell profile manually:\n  export PATH=\"%s:\$PATH\"\n" "$INSTALL_DIR"
fi
