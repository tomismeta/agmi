# Frozen 10-Dimension Engineering Scorecard Rubric (rubric_version: v1.0)

Score each dimension out of `10.0` in **`0.5` increments ONLY** (`7.0`, `7.5`, `8.0`, `8.5`, `9.0`, `9.5`, `10.0`). Equal weight (report exact equal-weight average to 2 decimals). Trend reading ONLY — never a pass/fail gate. Echo `rubric_version` and `rubric_sha256` verbatim at the top of your report.

1. **Correctness & state-machine safety** — admission, submission, AnswerLoop arbitration, failure conservation, zero silent replay.
2. **Concurrency, durability & crash recovery** — SQLite locking, WAL hygiene, atomic writes, graceful drain, crash/restart recovery.
3. **Security at declared trust boundaries** — credentials, harness isolation, `PATH`/executable trust, CAS tokens. Findings outside the fixed Threat Model score zero (neither positive nor negative).
4. **Compatibility & rollback** — real N-1 binary compatibility, format-5 stability, additive `agmi.cli.v1` JSON.
5. **Harness & model-contract fidelity** — Hermes, OMP (`19.3.x–19.4.x`), OpenClaw, and real LLM output distributions (rationales, prose-wrapping, vocab).
6. **Operator UX & diagnostics** — `status`/`health`/`doctor`/`epoch`/`reads`/`triage`/`releases`, including dirty-state UX on real hosts.
7. **Performance & resource hygiene** — daemon idle RAM/FDs, SQLite/WAL growth, read/polling churn, CI speed.
8. **Test signal quality** — discriminating, writer-produced tests and real Linux container assertions (raw test count earns nothing).
9. **Simplicity & change economy** — LOC per fix, deletions, one decoder per concept, absence of synthetic tamper defenses (evaluated using script-computed repo metrics supplied in the prompt).
10. **Scope discipline** — alignment with plan, non-goals, and zero feature creep or defensive bloat.
