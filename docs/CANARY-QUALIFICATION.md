# Canary & Live Qualification Playbook

Standard pre-tag qualification procedure for `agmi` release candidates. Runs outside deterministic CI so commit and release CI stay fast (~3.5m / ~6.5m) while real harnesses, real models, real Linux `/proc` permissions, and messy production state are verified before tagging.

## Prerequisites
- Full Linux CI qualification (`workflow_dispatch` with `full_qualification=true`) is 100% green and `SHA256SUMS` for `agmi-linux-x64-qualified` are verified.
- Canary hosts cover the required canary harnesses (one Hermes host and one OMP host), while remaining hosts stay untouched on the prior stable tag (N−1).

## 1. Canary Deploy (Zero-Downtime Drain)
1. Stage the CI-qualified binary and verify its SHA-256 digest on each canary.
2. Upgrade via `agmi update --binary <staged> --sha256 <digest> --drain-seconds 300`.
3. Verify `agmi releases list --json` reports `process_scan_verified: true`, `current` equals the candidate release ID, and `rollback_target` points to the prior stable tag.
4. Remove the temporary staged binary after activation.

## 2. Operator UX Pass (Read-Only, Zero Model Spend)
Run on each canary (or via a read-only operator session):
- `agmi health --summary` and `agmi status` (confirm coherent headline/countdown, zero `Next: agmi status` self-loops).
- `agmi doctor`, `agmi reads`, `agmi epoch` (bare latest local work epoch), `agmi commands` (compact human output) and `agmi --json commands`.
- `agmi lane show answer` (confirm CAS `control_token` is visible here and redacted in `status`/`health`).
- `agmi releases prune --dry-run` (confirm preview parity with apply under real `systemd --user` `/proc`).

## 3. Offline Real-Model `simulate` Gate (`tools/live-qualify.py`)
"Offline" means `submits_to_minepoa=false` and `mutates_production_journal=false`; confirmed runs still spend real model provider tokens up to `--max-total-calls`.

1. Preview first (zero model calls):
   ```bash
   python3 tools/live-qualify.py --operations <op_id> --max-total-calls 14 --expected-sha256 <sha256>
   ```
2. Run confirmed on both Hermes and OMP hosts (fresh + submitted seed):
   ```bash
   python3 tools/live-qualify.py --operations <op_id> --max-total-calls 14 --expected-sha256 <sha256> --confirm
   python3 tools/live-qualify.py --operations <op_id> --start-from submitted --max-total-calls 8 --expected-sha256 <sha256> --confirm
   ```
3. **Hard gates (must be 0 failures):**
   - Zero MinePOA submissions or production DB mutations.
   - Zero contradictory `Select` verdicts or promotions of rule-ineligible drafts.
   - Zero paid slots or post-loop comparison calls after an `unknown` slot.
   - Zero surviving simulation child workers and stable live daemon PID / `NRestarts` / idle RSS delta.
4. **Rate gate honesty & in-process call caps:** `tools/live-qualify.py` forwards each operation's previewed cap via `agmi simulate answer --max-total-calls N` so confirmed execution enforces the approved bound against its final loaded configuration before any solver qualification or model launch, requires managed Linux daemon samples (or explicit `--unmanaged` which marks daemon stability `unassessed`), and partitions `Select` telemetry strictly by `(requested_harness, observed_provider, observed_model, observed_reasoning)` — reporting `rate_gate=insufficient_evidence` whenever any route has fewer than 60 executed `Select` invocations (one-sided 95% upper bound <5% at 0 invalids and 0 unknowns). Inspect `select_telemetry.routes` and `unattributed` separately.

## 4. Live Epoch Soak & Resource Trend
- Observe at least one full live epoch (AnswerLoop -> Answer submit -> Mine -> Judge) on both harnesses.
- Sample `systemctl --user show agmi.service -p MainPID,NRestarts,MemoryCurrent,MemoryPeak`, `/proc/<MainPID>/status` (`VmRSS`), `/proc/<MainPID>/fd` count, and SQLite WAL size before, during, and after the epoch to confirm flat idle memory and zero child/FD leaks.

## 5. Quiesced Production Rollback & Forward Drill
After the soaked epoch settles, on one authorized canary at a time:
1. Roll back to the verified prior stable release (`agmi update --release <prior-release-id>`), verifying `/proc/<MainPID>/exe`, `agmi.service` + `agmi-health.timer` intent, journal identity, retained unknowns, and unchanged dispatch counts against real candidate-written SQLite rows.
2. Re-upgrade forward to the candidate release and verify the same invariants.
