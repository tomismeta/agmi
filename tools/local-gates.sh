#!/usr/bin/env bash
# Deterministic local verification gates for agmi.
# Uses a /tmp target dir by default on macOS to avoid filesystem hardlink/xattr ENOATTR errors.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.96.0}"
if [[ "$(uname -s)" == "Darwin" ]]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/agmi-local-gates-target}"
fi

PRIOR_BIN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prior)
      PRIOR_BIN="$2"
      shift 2
      ;;
    *)
      echo "usage: $0 [--prior /path/to/prior-agmi]" >&2
      exit 2
      ;;
  esac
done

echo "==> cargo fmt --check"
cargo fmt --check

echo "==> cargo clippy --all-targets -- -D warnings"
cargo clippy --all-targets -- -D warnings

echo "==> cargo test --lib"
cargo test --lib

echo "==> cargo test --bin agmi"
cargo test --bin agmi

if [[ -n "$PRIOR_BIN" ]]; then
  echo "==> cargo build --bin agmi"
  cargo build --bin agmi
  CAND_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/agmi"
  echo "==> tools/rollback-drill.py ($PRIOR_BIN <-> $CAND_BIN)"
  python3 tools/rollback-drill.py --prior "$PRIOR_BIN" --candidate "$CAND_BIN"
fi

echo "==> local-gates: PASS"
