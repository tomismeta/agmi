#!/bin/sh
# Install the verified prebuilt Linux x86-64 static `agmi` binary.
# Honors optional AGMI_VERSION (e.g. vX.Y.Z) and AGMI_INSTALL_DIR (default: ~/.local/bin).
set -eu

REPO="tomismeta/agmi"
INSTALL_DIR="${AGMI_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
  printf 'Prebuilt static binaries are currently published for Linux x86_64 (detected %s %s).\n' "$OS" "$ARCH" >&2
  printf 'Install from crates.io instead:\n  cargo install agmi --locked\n' >&2
  exit 1
fi

for tool in curl sha256sum tar install mktemp grep; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Missing required tool: %s\n' "$tool" >&2
    exit 1
  fi
done

if [ -n "${AGMI_VERSION:-}" ]; then
  TAG="$AGMI_VERSION"
else
  TAG="$(
    curl --proto '=https' --tlsv1.2 -fsSL \
      -H 'Accept: application/vnd.github+json' \
      "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1
  )"
fi

case "$TAG" in
  *[!0-9A-Za-z._-]*|''|*..*)
    printf 'Could not resolve a valid release tag (got: %s)\n' "${TAG:-<empty>}" >&2
    exit 1
    ;;
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *)
    printf 'Could not resolve a valid release tag (got: %s)\n' "${TAG:-<empty>}" >&2
    exit 1
    ;;
esac

ARCHIVE="agmi-${TAG}-x86_64-unknown-linux-musl.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

printf 'Downloading %s...\n' "$ARCHIVE"
curl --proto '=https' --tlsv1.2 -fsSL -o "${TMP}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
curl --proto '=https' --tlsv1.2 -fsSL -o "${TMP}/SHA256SUMS" "${BASE_URL}/SHA256SUMS"

MATCH="$(grep -F "  ${ARCHIVE}" "${TMP}/SHA256SUMS" || true)"
if [ -z "$MATCH" ]; then
  printf 'SHA256SUMS does not contain an entry for %s\n' "$ARCHIVE" >&2
  exit 1
fi
printf '%s\n' "$MATCH" | (cd "$TMP" && sha256sum --strict -c -)

tar -xzf "${TMP}/${ARCHIVE}" -C "$TMP" agmi
install -Dm0755 "${TMP}/agmi" "${INSTALL_DIR}/agmi"

printf 'Installed %s (%s)\n' "${INSTALL_DIR}/agmi" "$("${INSTALL_DIR}/agmi" --version)"
case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf 'Add %s to your PATH, e.g.:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
