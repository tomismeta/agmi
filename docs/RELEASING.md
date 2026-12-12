# Releasing `agmi`

Concise end-to-end release runbook for maintainers.

## 1. Candidate Preparation & Qualification
1. Prepare a release candidate commit in a clean checkout based on `origin/main`, including final `Cargo.toml` version bump, `Cargo.lock` refresh, `CHANGELOG.md`, and `README.md` updates **before** final qualification so the CI-qualified canary binary reports `X.Y.Z` and matches the tagged release binary.
2. Run deterministic local gates, RustSec audit (`cargo audit --file /absolute/path/to/agmi/Cargo.lock --deny warnings`), and the bidirectional N−1 rollback drill:
   ```sh
   tools/local-gates.sh --prior /path/to/agmi-prior --prior-sha256 <prior-sha256>
   ```
3. Run read-only shadow checks against private copies of production SQLite state and configs covering **both** human output and default non-`--verbose` `--json` parity.
4. Push the candidate commit and run full Linux qualification CI (`workflow_dispatch` with `full_qualification=true`) on that exact SHA. If the candidate commit changes after qualification, requalify before tagging.

## 2. Pre-Tag Canary Soak
Follow [docs/CANARY-QUALIFICATION.md](CANARY-QUALIFICATION.md):
- Deploy the exact CI-qualified binary SHA-256 to **both** a Hermes canary host and an OMP canary host (holding remaining hosts on N−1) via `agmi update --binary <staged> --sha256 <sha256> --drain-seconds 300`.
- **Note on bundled guidance updates:** If bundled default prompt files (`defaults/answerloop_*.md`) changed in a release, upgrade between active AnswerLoop epochs (or with `--drain-seconds`) so any completed unsent `generated` winner submits before switching to the new `producer_revision`.
- Verify `tools/live-qualify.py --confirm` (`0` hard failures, flat RSS/FD/WAL trend), run a full live epoch soak (`NRestarts=0`), complete read-only operator verification, and drill rollback (`agmi update --release <prior-release-id>`) and forward activation.

## 3. Tag, GitHub Release & `crates.io` Publish
1. After canary sign-off, advance `main` to the exact qualified SHA and push annotated tag `vX.Y.Z`.
2. Wait for all required `vX.Y.Z` tag release qualification jobs to pass, download the 5 trusted tag-CI artifacts (`agmi-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`, `agmi-X.Y.Z.crate`, `agmi-X.Y.Z-third-party-sources.tar.gz`, `BUILD-INFO.txt`, `SHA256SUMS`), and verify that tag-CI `BUILD-INFO.txt` `commit` matches the exact qualified canary commit SHA and `binary_sha256` matches the soaked canary binary digest (hold and re-qualify if either diverges).
3. Publish the GitHub Release cleanly:
   - Create a `--draft` release and upload all 5 expected assets sequentially with `--clobber`.
   - While still in **draft**, re-download all 5 assets, compare every file byte-for-byte with `cmp` against the trusted tag-CI artifacts, and verify all 4 payload entries in `SHA256SUMS` (the manifest hashes the 4 payloads, not itself).
   - Only after verification passes, publish `--draft=false --latest`.
4. Trigger `.github/workflows/publish-crate.yml` (`workflow_dispatch`) for tag `vX.Y.Z` and approve the protected `release` environment deployment gate (GitHub OIDC Trusted Publishing verifies `.crate` SHA-256, publishes to `crates.io`, and runs post-publish checksum/owner/isolated `cargo install` verification).
5. Upgrade remaining hosts via native `agmi update --drain-seconds 300` once GitHub Release and `crates.io` checks pass.
