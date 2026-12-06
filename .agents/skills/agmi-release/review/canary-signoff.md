# Canary & Pre-Tag Signoff Checklist

Verify ALL items before asking the user to approve merge → `main`, tagging `vX.Y.Z`, GitHub Release, `crates.io` publish, or non-canary promotion:

- **Code freeze gates:** Opus code-freeze deletion/simplicity review complete; Astra frozen `v1.0` Code-Freeze 10-dim scorecard recorded with identical `rubric_sha256` to baseline.
- **Shadow reads (`query_only`):** Candidate binary ran read-only across copies of all live fleet SQLite DBs & configs (`health --summary`, `status`, `reads`, `epoch`, `recover triage`, `logs`) with 0 errors and verified OX.
- **Local + CI qualification:** `tools/local-gates.sh`, 9-way `tools/rollback-drill.py` (`N-1 <-> candidate`, including in-flight `loop_active`), and all 22 Linux CI qualification jobs green (`workflow_dispatch` with `full_qualification=true`).
- **Canary soak:** Exact CI-qualified SHA-256 deployed on both Hermes and OMP canary hosts via `agmi update --binary ... --sha256 ... --drain-seconds 300`; `tools/live-qualify.py --confirm` hard gates `0` failures; full live epoch soak with `NRestarts=0`, flat RSS/FD/WAL trend, isolated read-only host-agent OX sign-off, and quiesced rollback + forward drill via `agmi update --release <prior-release-id>`.
- **Human hold:** Present full evidence summary and wait for explicit user approval before merging, tagging, publishing, or rolling out to control hosts.
