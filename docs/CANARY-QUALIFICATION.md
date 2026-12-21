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

On each canary, start with `agmi health --summary`, then inspect `status`,
`status --brief`, `status --watch`, full `health` and `doctor`. Compare human
output with default `--json` and use `--verbose` where supported to check omitted
evidence. Also inspect `reads`, `epoch`, `recover triage` and `commands`. Use
saved, sanitized examples for states not present live; do not induce an outage,
repair a journal or spend model calls for this pass.

Score each row **0, 0.5 or 1**. Require **at least 9.5/10** and **1 on every
row numbered 1–6 and 10**. Record the evidence for each score; missing evidence
is not a pass.

| # | Check | Full credit |
|---|---|---|
| 1 | Ten-second decision | Without docs, identify ACT, REVIEW, WAIT, MONITOR or CLEAR, the affected scope and next step. |
| 2 | Machine parity | Full, compact, summary and watch views agree across text and JSON for equivalent evidence; [exit codes](OPERATIONS.md#operator-decision) retain their command-specific meanings. |
| 3 | Outage handling | Distinguish bounded waits from sustained or unproven outages. No automatic recovery claim for an unverified controller. |
| 4 | Judge scope | Distinguish a same-assignment fence from exhausted capacity or missing inventory; do not claim blanket failure or eligibility. |
| 5 | Recovery closure | Every triage bucket has a safe next step or an explicit stopping point, including unbound and retired work. |
| 6 | Action safety | No self-links, clipped safety conditions or unmarked writes. Surface authorization, stopped-writer and network prerequisites. |
| 7 | Accounting | Tracked and disposition totals reconcile separately. Investigation and fresh-work views can overlap. |
| 8 | Telemetry | Explain logical vs. wire counts, usable vs. changed, read pressure, earliest probe eligibility and per-origin windows. |
| 9 | Evidence | Dates include a time zone; compare like revisions. Lint is advisory, usage is scoped and checkpoint finality is not settlement. |
| 10 | Continuity | Check `omp`, Hermes, spool and OpenClaw evidence plus the [legacy watcher fallback](OPERATIONS.md#operator-decision) on `v0.6.0` without `operator_decision`. |

Check that `agmi lane show answer` exposes the CAS `control_token` but `status`
and `health` do not. Inspect `agmi releases prune --dry-run` protection and
process-scan evidence against the live user service without pruning.

**Release advisory (separate from the read-only pass):** Check which release
`/releases/latest` actually names. Only a known unsigned pre-signing release
explains an expected `update_signature_missing`. A missing or invalid signature
on a signed release is a defect; stop and investigate. Verify signed fixtures
without bypassing trust. `agmi update --check` reads the network and writes
passive user-cache evidence.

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
4. **Statistical threshold (`>= 60` per route) vs. bounded canary smoke:** `tools/live-qualify.py` forwards each operation's previewed cap via `agmi simulate answer --max-total-calls N` so confirmed execution enforces the approved bound against its final loaded configuration before any solver qualification or model launch, requires managed Linux daemon samples (or explicit `--unmanaged` which marks daemon stability `unassessed` and cannot sign off a canary), and partitions executed `Select` telemetry strictly by `(requested_harness, observed_provider, observed_model, observed_reasoning)` without pooling routes. Any route with fewer than **60** executed `Select` invocations reports `rate_gate=insufficient_evidence` (never a statistical pass; `>= 60` with `0` invalid and `0` unknown establishes a one-sided 95% zero-failure upper bound below 5%). A small operator-authorized canary run is **bounded canary smoke evidence only** — never claim a statistical rate-gate pass from `< 60` samples, and never raise call caps or expand to 60 samples without separate operator authorization. Inspect `select_telemetry.routes` and `unattributed` separately.

## 4. Live Epoch Soak & Resource Trend
- Observe a full live epoch (AnswerLoop -> Answer submit -> Mine -> Judge) on both harnesses and at least two complete epoch transitions plus a controlled restart before broader fleet expansion.
- Sample `systemctl --user show agmi.service -p MainPID,NRestarts,MemoryCurrent,MemoryPeak`, `/proc/<MainPID>/status` (`VmRSS`), `/proc/<MainPID>/fd` count, and SQLite WAL size before, during, and after the epoch (matched idle readings) to confirm `NRestarts=0` (excluding the documented manual restart), idle RSS delta `<= 16 MiB`, and zero child/FD or continuing idle WAL leaks.

## 5. Quiesced Production Rollback & Forward Drill
After the soaked epoch settles, on one authorized canary at a time:
1. Roll back to the verified prior stable release (`agmi update --release <prior-release-id>`), verifying `/proc/<MainPID>/exe`, `agmi.service` + `agmi-health.timer` intent, journal identity, retained unknowns, and unchanged dispatch counts against real candidate-written SQLite rows.
2. Re-upgrade forward to the candidate release and verify the same invariants.
