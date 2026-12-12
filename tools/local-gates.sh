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
    *)
      echo "usage: $0 [--prior /path/to/prior-agmi|v0.4.4] [--prior-sha256 HEX] [--rehearsal]" >&2
      exit 2
      ;;
  esac
done

echo "==> cargo fmt --all -- --check"
cargo +1.96.0 fmt --all -- --check

echo "==> cargo clippy --locked --all-targets -- -D warnings"
cargo +1.96.0 clippy --locked --all-targets -- -D warnings

echo "==> Cargo.lock transport/dependency policy check"
python3 -B - <<'PY'
import subprocess, sys
tree = subprocess.check_output(
    ["cargo", "+1.96.0", "tree", "--locked", "-e", "features", "-i", "reqwest"],
    text=True,
)
for forbidden in ("native-tls", "default-tls", "http2", "system-proxy"):
    if forbidden in tree:
        raise SystemExit(f"forbidden reqwest feature detected: {forbidden}\n{tree}")
PY

echo "==> cargo test --locked --lib --bin agmi"
cargo +1.96.0 test --locked --lib --bin agmi

echo "==> python3 -B -m unittest discover -s tests -p test_qualification.py"
python3 -B -m unittest discover -s tests -p test_qualification.py

if command -v lake >/dev/null 2>&1 && [[ -f "$REPO_ROOT/formal/lean/lakefile.toml" ]]; then
  echo "==> formal/lean lake build + axiom check + lockstep"
  (cd "$REPO_ROOT/formal/lean" && lake build)
  python3 -B - "$REPO_ROOT/formal/lean" <<'PY'
import pathlib, re, subprocess, sys
lean_dir = pathlib.Path(sys.argv[1])
forbidden_re = re.compile(r"\b(sorry|admit|native_decide|axiom|unsafe)\b")
for p in sorted(lean_dir.rglob("*.lean")):
    if ".lake" in p.parts:
        continue
    text = p.read_text(encoding="utf-8")
    if forbidden_re.search(text):
        raise SystemExit(f"forbidden Lean construct in {p}")
check = "\n".join([
    "import Agmi",
    "#print axioms Agmi.AnswerLoop.allowance_includes_comparison",
    "#print axioms Agmi.AnswerLoop.debit_step_bounded",
    "#print axioms Agmi.AnswerLoop.debit_trace_bounded",
])
proc = subprocess.run(
    ["lake", "env", "lean", "--stdin"],
    cwd=lean_dir,
    input=check,
    capture_output=True,
    text=True,
    check=True,
)
allowed = {"propext", "Classical.choice", "Quot.sound"}
for line in proc.stdout.splitlines():
    if "depends on axioms:" in line:
        raw = line.split("[", 1)[1].rsplit("]", 1)[0]
        used = {x.strip() for x in raw.split(",") if x.strip()}
        extra = used - allowed
        if extra:
            raise SystemExit(f"disallowed Lean axioms: {extra} in {line}")
PY
  cargo +1.96.0 test --locked --test formal_conformance -- --ignored --exact lockstep
fi

if [[ -n "$PRIOR_BIN" ]]; then
  echo "==> cargo build --locked --bin agmi"
  cargo +1.96.0 build --locked --bin agmi
  CAND_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/agmi"
  DRILL_ARGS=(--prior "$PRIOR_BIN" --candidate "$CAND_BIN")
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
