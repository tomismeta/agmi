#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.96.0}"
if [[ "$(uname -s)" == "Darwin" ]]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/agmi-local-gates-target}"
fi

PRIOR_BIN=""
PRIOR_SHA256="${AGMI_PRIOR_SHA256:-}"
REHEARSAL=0
SKIP_FORMAL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prior)
      PRIOR_BIN="$2"
      shift 2
      ;;
    --prior-sha256)
      PRIOR_SHA256="$2"
      shift 2
      ;;
    --rehearsal)
      REHEARSAL=1
      shift 1
      ;;
    --skip-formal)
      SKIP_FORMAL=1
      shift 1
      ;;
    *)
      echo "usage: $0 [--prior /path/to/prior-agmi|v0.7.0] [--prior-sha256 HEX] [--rehearsal] [--skip-formal]" >&2
      exit 2
      ;;
  esac
done

echo "==> cargo fmt --all -- --check"
cargo +1.96.0 fmt --all -- --check

echo "==> cargo clippy --locked --all-targets -- -D warnings"
cargo +1.96.0 clippy --locked --all-targets -- -D warnings

echo "==> Cargo.lock transport/dependency & package-list policy check"
reqwest_tree="$(cargo +1.96.0 tree --locked -e features -i reqwest)"
for forbidden in native-tls default-tls http2 system-proxy; do
  if printf '%s\n' "$reqwest_tree" | grep -Fq "$forbidden"; then
    echo "forbidden reqwest feature detected: $forbidden" >&2
    exit 1
  fi
done
python3 -B "$REPO_ROOT/tools/ci-helpers.py" crypto-single-provider >/dev/null
python3 -B "$REPO_ROOT/tools/ci-helpers.py" check-crate-list --allow-dirty >/dev/null

echo "==> cargo test --locked --lib --bin agmi"
cargo +1.96.0 test --locked --lib --bin agmi

echo "==> python3 -B -m unittest discover -s tests -p test_qualification.py"
python3 -B -m unittest discover -s tests -p test_qualification.py

echo "==> python3 -B -m unittest discover -s tests -p test_release_signing.py"
python3 -B -m unittest discover -s tests -p test_release_signing.py

if [[ "$SKIP_FORMAL" -eq 0 ]]; then
  if ! command -v lake >/dev/null 2>&1; then
    echo "ERROR: Lean toolchain (lake) missing; install Lean 4.36.0 or pass --skip-formal for non-qualifying run" >&2
    exit 1
  fi
  echo "==> formal/lean lake build + axiom check + lockstep"
  (cd "$REPO_ROOT/formal/lean" && lake build)
  python3 -B "$REPO_ROOT/tools/verify-formal.py" lean "$REPO_ROOT/formal/lean"
  lockstep_out="$(cargo +1.96.0 test --locked --test formal_conformance -- --ignored --exact lockstep)"
  printf '%s\n' "$lockstep_out"
  if ! printf '%s\n' "$lockstep_out" | grep -Fq "test result: ok. 1 passed; 0 failed;"; then
    echo "ERROR: formal_conformance lockstep did not execute exactly 1 passing test" >&2
    exit 1
  fi
fi

CAND_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/agmi"

echo "==> cargo build --locked --bin agmi"
cargo +1.96.0 build --locked --bin agmi

echo "==> python3 -B tests/transport_fixture.py"
python3 -B tests/transport_fixture.py --binary "$CAND_BIN"

if [[ -n "$PRIOR_BIN" ]]; then
  CAND_SHA256="$(python3 -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$CAND_BIN")"
  DRILL_ARGS=(--prior "$PRIOR_BIN" --candidate "$CAND_BIN" --candidate-sha256 "$CAND_SHA256")
  if [[ -n "$PRIOR_SHA256" ]]; then
    DRILL_ARGS+=(--prior-sha256 "$PRIOR_SHA256")
  fi
  if [[ "$REHEARSAL" -eq 1 ]]; then
    DRILL_ARGS+=(--allow-rehearsal)
  fi
  echo "==> tools/rollback-drill.py (${DRILL_ARGS[*]})"
  python3 -B tools/rollback-drill.py "${DRILL_ARGS[@]}"
fi

echo "==> local-gates: PASS"
