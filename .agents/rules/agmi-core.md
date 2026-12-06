# agmi Core Repository Rules

- **Workspace & branch discipline:** Do substantive/release work in an isolated `ovnfs` checkout on a feature branch (never dirty the clean reference repo; never open GitHub PRs unless explicitly asked). Take `ovnfs snap` checkpoints before risky edits and before each review round.
- **Compatibility & rollback:** Keep SQLite journal format `5` and full bidirectional N-1 rollback safety (including in-flight `loop_active` runs). Never alter `resolve_verdict`, `next_directive()`, strict `config.toml` fields, or `consecutive_404` (`0..=2`) / `retired` without a deliberate migration plan.
- **No version literals in prod code:** Never hardcode release version strings (e.g. `0.4.2`) in `src/`; derive from `Cargo.toml` / `CARGO_PKG_VERSION`.
- **macOS `ovnfs` Cargo builds:** Always set `CARGO_TARGET_DIR=/tmp/agmi-<branch>-target` and `PATH="$HOME/.cargo/bin:$PATH" RUSTUP_TOOLCHAIN=1.96.0` to avoid macOS xattr hardlink `ENOATTR` on `ovnfs`.
- **Threat model & anti-bloat:** Never add synthetic SQLite tamper checks, custom `serde::Deserializer` duplicate-key guards, SQL UDFs, new crates, or `sNN_`-named tests for out-of-model manual DB edits.
- **Release & live-host holds:** Never merge to `main`, tag, publish GitHub Releases / `crates.io`, or promote non-canary hosts without explicit user sign-off. Never interrupt active interactive TUI sessions on live hosts.
