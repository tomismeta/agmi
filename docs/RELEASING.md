# Releasing `agmi`

Concise end-to-end release runbook for maintainers.

## 1. Branch & Qualification (No PRs)
1. Develop in an isolated `ovnfs` checkout on branch `feat/vX.Y.Z` based on `origin/main` (keep the clean reference checkout untouched).
2. Bump `version` in `Cargo.toml` and update `Cargo.lock` before qualification CI so the CI-qualified canary binary reports `X.Y.Z` and matches the tagged release binary.
3. Run deterministic local gates + bidirectional N-1 rollback drill:
   ```sh
   tools/local-gates.sh --prior /path/to/agmi-prior
   ```
4. Run read-only shadow checks against copies of production SQLite state and configs.
5. Push `feat/vX.Y.Z` and run full 22-job Linux qualification CI (`workflow_dispatch` with `full_qualification=true`) on that exact commit.

## 2. Canary Soak
Follow [docs/CANARY-QUALIFICATION.md](CANARY-QUALIFICATION.md):
- Deploy the exact CI-qualified binary SHA-256 to canary hosts via `agmi update --binary <staged> --sha256 <sha256> --drain-seconds 300`.
- **Note on bundled guidance updates:** If bundled default prompt files (`defaults/answerloop_*.md`) changed in a release, upgrade between active AnswerLoop epochs (or with `--drain-seconds`) so any completed unsent `generated` winner submits before switching to the new `producer_revision`.
- Verify `tools/live-qualify.py --confirm` (`0` hard failures, flat RSS/FD/WAL trend), run a full live epoch soak (`NRestarts=0`), collect isolated host-agent OX sign-off, and drill rollback (`agmi update --release <prior-release-id>`) and forward activation.

## 3. Tag, GitHub Release & `crates.io` Publish (Explicit Approval Required)
1. Update `CHANGELOG.md` and `README.md`, fast-forward `main`, and push annotated tag `vX.Y.Z`.
2. Wait for the `vX.Y.Z` release workflow (all 22 qualification jobs) to pass and download the 5 qualified artifacts (`agmi-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`, `agmi-X.Y.Z.crate`, `agmi-X.Y.Z-third-party-sources.tar.gz`, `BUILD-INFO.txt`, `SHA256SUMS`).
3. Publish GitHub Release cleanly (create `--draft`, upload each asset sequentially with `--clobber`, publish `--draft=false --latest`, then download and verify every asset byte-for-byte with `cmp`).
4. Trigger `.github/workflows/publish-crate.yml` (`workflow_dispatch`) for tag `vX.Y.Z` and approve the protected `release` environment deployment gate (GitHub OIDC Trusted Publishing verifies `.crate` SHA-256, publishes to `crates.io`, and runs post-publish checksum/owner/isolated `cargo install` verification).
5. Promote remaining fleet hosts via native `agmi update` once the GitHub Release and `crates.io` checks pass.
