# Fixed Threat Model (agmi, v1.0)

THREAT MODEL — FIXED. Do not extend it, and do not rate findings outside it.

IN SCOPE:
- Remote API/MinePOA responses: malformed, stale, duplicated, reordered, inconsistently paginated, HTTP 4xx/5xx, timeouts.
- Model/harness output (Hermes, OMP, OpenClaw): any length, prose-wrapped, off-vocabulary, contradictory, crashes/timeouts.
- Crash/kill/power loss at any instruction; concurrent agmi processes (daemon, CLI, update, health timer).
- State written BY ANY RELEASED agmi (>= v0.3.2) or the candidate, via its own code paths (especially N-1 bidirectional rollback).
- Supported CLI flags misused; non-interactive SSH/systemd env; real Linux `/proc` and `systemd --user`.
- Upstream harness drift (`omp` 19.3.x–19.4.x).

OUT OF SCOPE (list once under `OUT_OF_MODEL`, no severity, no fix):
- Writes to agmi-owned SQLite/journal/config outside agmi code (manual SQL, hand-edited JSON/DB).
- JSON that `serde_json` never emits into app-written columns (duplicate keys, `\u0000` in keys, `-0`, `1e400`).
- Hostile same-UID processes, tampering with `0700` state dirs, storage bit rot.
- Hypothetical external integrations not documented in `docs/`.

SEVERITY:
- `Critical`: reproduced (failing test or live observation) spend loss, data loss, broken rollback, or stalled fleet, reachable from in-scope inputs.
- `High`: in-scope actor + concrete trigger sequence + failing test or repro command. **No repro = Medium max automatically.**
- `Medium`: in-scope but unreproduced, or diagnostics-only correctness gap.
- `Low`: test quality, naming, documentation.
