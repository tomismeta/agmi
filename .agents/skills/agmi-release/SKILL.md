---
name: agmi-release
description: Turnkey release workflow for agmi (isolated ovnfs checkout, bounded Opus+Astra multi-model reviews, frozen 10-dimension scorecard, N-1 rollback drill, shadow reads, Linux CI qualification, canary soak, and OIDC crates.io publish).
---

# `agmi` Release Playbook

Follow these exact phases in order. Never skip `ovnfs snap` checkpoints, never exceed 2 Astra audit rounds per wave without explicit user approval, and never run autonomous review loops after 10:00 PM MT.

## Phase 0 — Isolation & Baseline
1. Create an isolated `ovnfs` checkout on branch `feat/vX.Y.Z` from `origin/main` (leave the clean checkout untouched; **no GitHub PRs**).
2. Snapshot baseline: `ovnfs snap <checkout> -m "pre-wave0-clean" --wait`.
3. Capture baseline repo metrics and run the **frozen 10-dimension baseline scorecard** using [review/rubric.md](review/rubric.md) + [review/threat-model.md](review/threat-model.md) (verify echoed `rubric_version` and `rubric_sha256`).

## Phase 1 — Pre-Code Critique (Opus)
- Send the draft wave plan to **Claude Opus 5.5** (`--mode plan`, read-only) to verify file:line assumptions, N-1 rollback traps, and scope cuts before editing production Rust.
- Lock scope with the user.

## Phase 2 — Wave Execution + Bounded Multi-Model Review
For each code wave:
1. Take `ovnfs snap <checkout> -m "pre-waveN" --wait`.
2. Implement cleanly within LOC budget; run `tools/local-gates.sh` and `tools/rollback-drill.py --prior <N-1-bin> --candidate <candidate-bin>`.
3. Commit the wave and snapshot `pre-waveN-astra-r1`.
4. **Astra R1** (`gpt-6.2-astra` max, read-only): run [review/r1.md](review/r1.md) on the scoped wave diff with neutral factual gate logs and [review/threat-model.md](review/threat-model.md).
5. **Opus Triage** (`claude-opus-5-5-high`, read-only): run [review/triage.md](review/triage.md) to classify every finding `FIX` / `DEFER` / `REJECT` and enforce bloat circuit breakers (`<=150` LOC/fix, `<=10%` review-driven wave LOC).
6. Apply minimal fixes + real end-to-end regression tests, commit, snapshot `pre-waveN-astra-r2`.
7. **Astra R2** (`gpt-6.2-astra` max, read-only): run [review/r2.md](review/r2.md) on the **fix delta ONLY** (zero new discovery or sibling widening). Stop at Round 2.

## Phase 3 — Code Freeze, Shadow Reads & Linux CI
1. Run **Opus code-freeze deletion/simplicity review** + **Astra frozen 10-dimension Code-Freeze scorecard** (same `rubric_sha256` as baseline).
2. Run **read-only shadow reads (`query_only`)** using the candidate binary against read-only **copies** of live fleet SQLite DBs & configs across `health --summary`, `status`, `reads`, `epoch`, `recover triage`, and `logs`.
3. Run full local gates (`tools/local-gates.sh`), push `feat/vX.Y.Z` (**no PR**), and qualify all 22 Linux CI jobs (`workflow_dispatch` with `full_qualification=true`).

## Phase 4 — Canary Soak & Human Hold
1. Follow [review/canary-signoff.md](review/canary-signoff.md) and [docs/CANARY-QUALIFICATION.md](../../../docs/CANARY-QUALIFICATION.md).
2. **HOLD strictly** for explicit user sign-off before merging to `main`, tagging `vX.Y.Z`, publishing GitHub Release (draft → sequential `--clobber` asset upload → verify byte-for-byte → publish), triggering `publish-crate.yml` (`release` env OIDC Trusted Publishing), or promoting non-canary hosts.
