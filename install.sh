#!/bin/sh
# Install the verified prebuilt Linux x86-64 static `agmi` binary.
# Honors optional AGMI_VERSION (e.g. vX.Y.Z) and AGMI_INSTALL_DIR (default: ~/.local/bin).
# For unattended managed user-systemd installation (`agmi install`), download into a
# separate bootstrap directory (e.g. AGMI_INSTALL_DIR=/tmp/agmi-bootstrap) so
# ~/.local/bin/agmi remains free for the managed release symlink.
# Requires curl, tar, awk, mktemp, and sha256sum (or shasum).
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

for tool in curl tar awk sed head mktemp mkdir cp chmod mv; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Missing required tool: %s\n' "$tool" >&2
    exit 1
  fi
done

if command -v sha256sum >/dev/null 2>&1; then
  verify_sha256() { sha256sum -c -; }
elif command -v shasum >/dev/null 2>&1; then
  verify_sha256() { shasum -a 256 -c -; }
else
  printf 'Missing required checksum tool: sha256sum or shasum\n' >&2
  exit 1
fi

if [ -n "${AGMI_VERSION:-}" ]; then
  TAG="$AGMI_VERSION"
else
  TAG="$(
    curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 -fsSL \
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

# Refuse downgrading below v0.6.0 on hosts configured for the built-in spool harness.
TAG_NO_V="${TAG#v}"
TAG_MAJOR="${TAG_NO_V%%.*}"
TAG_REST="${TAG_NO_V#*.}"
TAG_MINOR="${TAG_REST%%.*}"
if [ "$TAG_MAJOR" -eq 0 ] && [ "$TAG_MINOR" -lt 6 ]; then
  PRIMARY_CONFIG="${AGMI_CONFIG:-$HOME/.config/agmi/config.toml}"
  XDG_CONFIG=""
  if [ -z "${AGMI_CONFIG:-}" ] && [ -n "${XDG_CONFIG_HOME:-}" ] && [ "${XDG_CONFIG_HOME}/agmi/config.toml" != "$PRIMARY_CONFIG" ]; then
    XDG_CONFIG="${XDG_CONFIG_HOME}/agmi/config.toml"
  fi
  for CONFIG_FILE in "$PRIMARY_CONFIG" "$XDG_CONFIG"; do
    if [ -n "$CONFIG_FILE" ] && [ -f "$CONFIG_FILE" ] && grep -Eq '^[[:space:]]*harness[[:space:]]*=[[:space:]]*"spool"' "$CONFIG_FILE"; then
      printf 'Refusing to install %s: %s configures harness = "spool", which requires agmi >= v0.6.0.\n' "$TAG" "$CONFIG_FILE" >&2
      exit 1
    fi
  done
fi

ARCHIVE="agmi-${TAG}-x86_64-unknown-linux-musl.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP="$(mktemp -d)"
STAGE=""
cleanup() {
  rm -rf "${TMP:-}"
  if [ -n "${STAGE:-}" ]; then
    rm -f "$STAGE"
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

printf 'Downloading %s...\n' "$ARCHIVE"
curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 -fsSL -o "${TMP}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 -fsSL -o "${TMP}/SHA256SUMS" "${BASE_URL}/SHA256SUMS"

# Require exactly one SHA256SUMS line whose filename field equals ARCHIVE verbatim.
if ! MATCH="$(
  awk -v f="$ARCHIVE" '
    NF == 2 && $2 == f { print; c++ }
    END { exit (c == 1 ? 0 : 1) }
  ' "${TMP}/SHA256SUMS"
)" || [ -z "$MATCH" ]; then
  printf 'SHA256SUMS must contain exactly one entry for %s\n' "$ARCHIVE" >&2
  exit 1
fi
printf '%s\n' "$MATCH" | (cd "$TMP" && verify_sha256)

tar -xzf "${TMP}/${ARCHIVE}" -C "$TMP" agmi
mkdir -p "$INSTALL_DIR"
DEST="${INSTALL_DIR}/agmi"
if [ -L "$DEST" ]; then
  printf 'Refusing to install: %s is a symlink (likely a managed agmi install); run "agmi update" instead.\n' "$DEST" >&2
  exit 1
fi
if [ -d "$DEST" ]; then
  printf 'Refusing to install: destination %s is a directory\n' "$DEST" >&2
  exit 1
fi
# Stage beside the destination, verify execution before publishing, then atomically rename.
STAGE="$(mktemp "${INSTALL_DIR}/.agmi.install.XXXXXX")"
cp "${TMP}/agmi" "$STAGE"
chmod 0755 "$STAGE"
INSTALLED_VERSION="$("$STAGE" --version)"
mv -f "$STAGE" "$DEST"
STAGE=""

printf 'Installed %s (%s)\n' "$DEST" "$INSTALLED_VERSION"
case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf 'Add %s to your PATH, e.g.:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
