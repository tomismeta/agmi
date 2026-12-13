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
      echo "usage: $0 [--prior /path/to/prior-agmi|v0.4.4] [--prior-sha256 HEX] [--rehearsal] [--skip-formal]" >&2
      exit 2
      ;;
  esac
done

echo "==> cargo fmt --all -- --check"
cargo +1.96.0 fmt --all -- --check

echo "==> cargo clippy --locked --all-targets -- -D warnings"
cargo +1.96.0 clippy --locked --all-targets -- -D warnings

echo "==> Cargo.lock transport/dependency & package-list policy check"
python3 -B - <<'PY'
import re, subprocess
tree = subprocess.check_output(
    ["cargo", "+1.96.0", "tree", "--locked", "-e", "features", "-i", "reqwest"],
    text=True,
)
for forbidden in ("native-tls", "default-tls", "http2", "system-proxy"):
    if forbidden in tree:
        raise SystemExit(f"forbidden reqwest feature detected: {forbidden}\n{tree}")

ring_tree = subprocess.check_output(
    ["cargo", "+1.96.0", "tree", "--locked", "-i", "ring"],
    text=True,
)
ring_versions = sorted(set(re.findall(r"(?m)^ring v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)", ring_tree)))
if len(ring_versions) != 1:
    raise SystemExit(f"expected single locked ring version, got {ring_versions}\n{ring_tree}")

pkg_files = [
    line.strip()
    for line in subprocess.check_output(
        ["cargo", "+1.96.0", "package", "--list", "--locked", "--allow-dirty"],
        text=True,
    ).splitlines()
    if line.strip()
]
leaked = [
    p for p in pkg_files
    if p.startswith(("formal/", "tools/")) or p == "tests/formal_conformance.rs"
]
if leaked:
    raise SystemExit(f"forbidden files leaked into published crate: {leaked}")
PY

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
  python3 -B - "$REPO_ROOT/formal/lean" <<'PY'
import pathlib, re, subprocess, sys
lean_dir = pathlib.Path(sys.argv[1])
forbidden_re = re.compile(r"\b(sorry|admit|native_decide|axiom|unsafe)\b")
def strip_lean_comments_and_protocol_strings(src: str, allow_protocol_literals: bool) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        if src[i:i+2] == "--":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if src[i:i+2] == "/-":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i:i+2] == "/-":
                    depth += 1
                    i += 2
                elif src[i:i+2] == "-/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue
        if src[i] == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            lit = src[i:j]
            if allow_protocol_literals and lit in ('"R.admit"', '"R.admit expects 1 argument"'):
                out.append('""')
            else:
                out.append(lit)
            i = j
            continue
        out.append(src[i])
        i += 1
    return "".join(out)
for p in sorted(lean_dir.rglob("*.lean")):
    if ".lake" in p.parts:
        continue
    code_only = strip_lean_comments_and_protocol_strings(p.read_text(encoding="utf-8"), p.name == "Main.lean")
    if forbidden_re.search(code_only):
        raise SystemExit(f"forbidden Lean construct in {p}")
expected_theorems = [
    "Agmi.AnswerLoop.reservation_unique",
    "Agmi.AnswerLoop.no_launch_at_zero_headroom",
    "Agmi.AnswerLoop.zero_deadline_no_launch",
    "Agmi.AnswerLoop.charge_exact",
    "Agmi.AnswerLoop.launch_to_unknown_conserves_charge",
    "Agmi.AnswerLoop.unknown_stops_inference",
    "Agmi.AnswerLoop.unknown_only_verified_incumbent",
    "Agmi.AnswerLoop.veto_excludes_winner",
    "Agmi.AnswerLoop.swap_preserves_ruling",
    "Agmi.AnswerLoop.rule_failure_overrides_grade",
    "Agmi.AnswerLoop.equal_passing_promotes",
    "Agmi.AnswerLoop.strict_equal_low_keeps",
    "Agmi.AnswerLoop.lower_grade_blocked_if_incumbent_valid",
    "Agmi.AnswerLoop.allowance_includes_comparison",
    "Agmi.AnswerLoop.debit_step_bounded",
    "Agmi.AnswerLoop.debit_trace_bounded",
    "Agmi.Fairness.empty_iff_no_choice",
    "Agmi.Fairness.winner_is_eligible",
    "Agmi.Fairness.unserved_precedes_served",
    "Agmi.Fairness.minimum_freshness_due_lane",
    "Agmi.Fairness.reset_exactly_eligible",
    "Agmi.Fairness.excluded_bits_preserved",
    "Agmi.Fairness.winner_marked_served",
    "Agmi.Fairness.failed_admission_stutters",
    "Agmi.Fairness.miss_rank_decreases",
    "Agmi.Fairness.unserved_within_three",
    "Agmi.Fairness.continuous_within_five",
    "Agmi.Fairness.five_bound_tight",
    "Agmi.Fairness.infinite_opportunities_recur",
    "Agmi.Reconciliation.streak_bounded",
    "Agmi.Reconciliation.complete_404_advances",
    "Agmi.Reconciliation.transient_preserves_only_two",
    "Agmi.Reconciliation.other_resets",
    "Agmi.Reconciliation.retirement_requires_provenance_age_and_relevance",
    "Agmi.Reconciliation.blocking_never_decays",
    "Agmi.Reconciliation.retirement_no_replay_or_certainty_change",
    "Agmi.Reconciliation.closed_not_automatic",
    "Agmi.Reconciliation.cadence_floor_monotone",
    "Agmi.Reconciliation.child_depth_bounded",
    "Agmi.Reconciliation.complete_target_before_refresh",
    "Agmi.Reconciliation.partial_never_absent",
    "Agmi.Reconciliation.dispatch_requires_all_live_fences",
    "Agmi.Reconciliation.send_requires_commit_and_witness",
    "Agmi.Lifecycle.cancel_monotone",
    "Agmi.Lifecycle.rejected_preserves_restoration",
    "Agmi.Lifecycle.inherited_never_self_cancels",
    "Agmi.Lifecycle.cancelled_never_restores",
    "Agmi.Lifecycle.startup_requires_ready_selected_compatible",
    "Agmi.Lifecycle.clear_source_requires_no_commit",
    "Agmi.Lifecycle.approval_preserves_target_authority",
    "Agmi.Lifecycle.shift_preserves_inodes_and_token",
    "Agmi.Lifecycle.established_never_fresh",
    "Agmi.Lifecycle.crash_preserves_committed_prefix",
    "Agmi.Lifecycle.supported_nonterminal_enabled",
    "Agmi.Lifecycle.progress_step_decreases",
    "Agmi.Lifecycle.progress_reachable_of_invariant",
    "Agmi.Lifecycle.preconversion_completable",
    "Agmi.Lifecycle.cancelled_preconversion_cleanup_reachable",
    "Agmi.Lifecycle.cancelled_after_switch_reachable",
    "Agmi.Lifecycle.approved_conversion_pinned_reachable",
    "Agmi.Lifecycle.preseal_shift_repreview_reachable",
    "Agmi.Lifecycle.sealed_uniform_shift_resume_reachable",
    "Agmi.Lifecycle.first_init_interruption_reachable",
    "Agmi.Lifecycle.supported_deadlock_free",
    "Agmi.Lifecycle.fair_run_eventually_terminal",
    "Agmi.Lifecycle.switch_crash_leaves_unloaded_supported",
    "Agmi.Lifecycle.post_switch_unloaded_recovery_reachable",
    "Agmi.Outcome.contradiction_no_replay",
    "Agmi.Outcome.malformed_no_authority",
    "Agmi.Outcome.mismatch_not_usable",
    "Agmi.Outcome.queue_implies_pending",
    "Agmi.Outcome.resource_scope_requires_bound_pending",
    "Agmi.Outcome.expiry_only_bound_undisputed",
    "Agmi.Outcome.dispute_survives_clean_expiry",
    "Agmi.Outcome.failure_not_receipt_final",
    "Agmi.Outcome.processed_requires_nonce",
    "Agmi.Outcome.unknown_registration_no_retry",
    "Agmi.Outcome.minimum_dominates_both",
    "Agmi.Outcome.registration_floor_saturates",
    "Agmi.Outcome.clean_refusal_reachable",
    "Agmi.Outcome.canonical_expiry_reachable",
    "Agmi.Outcome.usable_iff_authority",
    "Agmi.Outcome.terminal_markers_block_pending_refusal_expiry",
    "Agmi.Outcome.duplicate_flight_nonpending_conflict",
    "Agmi.Outcome.terminal_rejection_strict",
    "Agmi.UpdatePolicy.unsupported_precedes_identity",
    "Agmi.UpdatePolicy.identical_never_replaces",
    "Agmi.UpdatePolicy.older_dirty_unreleased_preserved",
    "Agmi.UpdatePolicy.same_commit_no_rebuild",
    "Agmi.UpdatePolicy.equal_version_no_replacement",
    "Agmi.UpdatePolicy.compare_requires_strict_successor",
    "Agmi.UpdatePolicy.available_iff_exact_descendant",
    "Agmi.UpdatePolicy.inverse_requires_exact_ancestry",
    "Agmi.UpdatePolicy.bad_compare_never_available",
    "Agmi.UpdatePolicy.foreign_pins_hide_good",
    "Agmi.UpdatePolicy.fresh_requires_active_success_and_time",
    "Agmi.UpdatePolicy.selected_digest_never_offers_self",
    "Agmi.UpdatePolicy.failed_or_elapsed_never_fresh",
    "Agmi.UpdatePolicy.comparison_finishes_in_two_steps",
    "Agmi.UpdatePolicy.eligible_successor_reachable",
    "Agmi.UpdatePolicy.fresh_good_visible_until_due",
]
check = "\n".join(["import Agmi"] + [f"#print axioms {t}" for t in expected_theorems])
proc = subprocess.run(
    ["lake", "env", "lean", "--stdin"],
    cwd=lean_dir,
    input=check,
    capture_output=True,
    text=True,
    check=True,
)
allowed = {"propext", "Classical.choice", "Quot.sound"}
seen = set()
for line in proc.stdout.splitlines():
    for t in expected_theorems:
        if f"'{t}'" in line:
            seen.add(t)
    if "depends on axioms:" in line:
        raw = line.split("[", 1)[1].rsplit("]", 1)[0]
        extra = {x.strip() for x in raw.split(",") if x.strip()} - allowed
        if extra:
            raise SystemExit(f"disallowed Lean axioms: {extra} in {line}")
missing = set(expected_theorems) - seen
if missing:
    raise SystemExit(f"missing verified Lean theorem outputs: {sorted(missing)}")
PY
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
