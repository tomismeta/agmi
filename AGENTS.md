# `agmi` Contributor Invariants

- **Journal & rollback compatibility:** Keep SQLite journal format `5` and full bidirectional N−1 rollback safety — the candidate must read N−1 state and N−1 must cleanly resume candidate-written state, including in-flight `loop_active` runs.
- **Protected contracts:** Do not change `resolve_verdict`, `next_directive()`, strict `config.toml` fields, or `consecutive_404` (`0..=2`) / `retired` semantics without a deliberate migration plan.
- **No hardcoded release versions:** Never embed release version literals in `src/`; derive version metadata from Cargo (`Cargo.toml` / `CARGO_PKG_VERSION`).
- **Trust boundaries:** Follow [SECURITY.md#trust-boundaries](SECURITY.md#trust-boundaries) for in-scope vs. out-of-scope inputs and failure-conservation boundaries.
- **Local verification:** Run `tools/local-gates.sh --prior <N-1-binary>` to exercise formatting, Clippy, unit/binary tests, and the bidirectional N−1 rollback drill.
