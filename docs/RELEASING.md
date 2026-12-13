# Releasing `agmi`

End-to-end release, offline Ed25519 signing, verification, and key-rotation runbook for maintainers.

## 1. Candidate Preparation & Qualification
1. Prepare the release candidate commit in an isolated checkout based on `origin/main`, including:
   - Final `Cargo.toml` version bump and `Cargo.lock` verification (only audited dependencies; single locked `ring` version; zero `formal/`, `tools/`, or `tests/formal_conformance.rs` files in `cargo package --list --locked`).
   - Audited production Ed25519 release public key(s) pinned in `src/update.rs` (`RELEASE_KEYS`), independently mirrored in `.github/workflows/publish-crate.yml` (`PINNED_RELEASE_KEYS_JSON`), and matching repository variable `AGMI_EXPECT_RELEASE_KEY_IDS`.
   - Final `CHANGELOG.md` and `README.md` updates **before** qualification so the CI-qualified canary binary reports `X.Y.Z` and matches the tagged release binary.
2. Run deterministic local gates (formatting, Clippy, dependency/package-list policy, unit tests, `test_qualification.py`, `test_release_signing.py`, Lean 4 + axiom/lockstep oracle, transport boundary fixture, and the 13-case bidirectional N−1 rollback drill) plus RustSec audit (`cargo audit --file /absolute/path/to/agmi/Cargo.lock --deny warnings` from outside the checkout):
   ```sh
   tools/local-gates.sh --prior /path/to/agmi-prior --prior-sha256 <prior-sha256>
   ```
3. Run isolated read-only shadow checks against private copies of production SQLite state and configs covering **both** human output and default non-`--verbose` `--json` parity.
4. Push the candidate commit and run full Linux qualification CI (`workflow_dispatch` with `full_qualification=true`) on that exact SHA (`formal-lean`, `formal-kani`, `transport-boundaries`, `updater-verify`, `acceptance-n-minus-one`, `acceptance-systemd-*`, `qualify-release`, and `ci-gate` must all succeed). If the candidate commit changes after qualification, requalify before tagging.

## 2. Pre-Tag Canary Soak
Follow [docs/CANARY-QUALIFICATION.md](CANARY-QUALIFICATION.md):
- Deploy the exact CI-qualified binary SHA-256 to **both** a Hermes canary host and an OMP canary host (holding remaining hosts on N−1) via `agmi update --binary <staged> --sha256 <sha256> --drain-seconds 300`.
- **Expected pre-tag advisory behavior:** Because `v0.5.0+` requires a valid Ed25519 signature for every remote release discovery, background/explicit checks against an unsigned prior `/releases/latest` (such as `v0.4.4`) intentionally fail closed (`update_signature_missing`). Isolate this expected refusal from release/signature defects and verify signed-publication handling separately without any bypass.
- **Note on bundled guidance updates:** If bundled default prompt files (`defaults/answerloop_*.md`) changed in a release, upgrade between active AnswerLoop epochs (or with `--drain-seconds`) so any completed unsent `generated` winner submits before switching to the new `producer_revision`.
- Verify `tools/live-qualify.py --confirm` (`0` hard failures, flat RSS/FD/WAL trend), run the live epoch soak (`NRestarts=0` excluding documented manual restart), complete read-only operator verification, and drill quiesced rollback (`agmi update --release <prior-release-id>`) and forward activation.

## 3. Offline Ed25519 Key Setup (One-Time / Rotation)
Generate and back up release signing keys strictly **offline** on a controlled signing host outside GitHub and CI (OpenSSL `>= 3`):
```sh
umask 077
openssl genpkey -algorithm ED25519 -aes-256-cbc -out agmi-release-key.pem
chmod 0600 agmi-release-key.pem
openssl pkey -in agmi-release-key.pem -pubout -out agmi-release-key.pub.pem
```
Derive the raw 32-byte public key hex and 64-lowerhex `key_id` (`sha256(raw_32_bytes)`) from the verified 44-byte Ed25519 SPKI DER (`302a300506032b6570032100` + 32 bytes). Keep an encrypted backup of the private key under separate physical custody with a tested recovery procedure. Only the public key, key ID fingerprint, and final detached `SHA256SUMS.sig` may leave offline custody.

## 4. Tag, Offline Signing, Draft-Before-Publish & `crates.io` Publish
1. After explicit canary sign-off, fast-forward `main` to the exact qualified canary SHA and push annotated tag `vX.Y.Z` on that identical SHA.
2. Wait for all required `vX.Y.Z` tag CI jobs (`ci-gate` green, including `updater-verify` pin check against `AGMI_EXPECT_RELEASE_KEY_IDS`) to pass. Download the **5** trusted tag-CI release artifacts from `agmi-linux-x64-qualified`:
   - `BUILD-INFO.txt`
   - `SHA256SUMS`
   - `agmi-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`
   - `agmi-X.Y.Z-third-party-sources.tar.gz`
   - `agmi-X.Y.Z.crate`
   Verify that tag-CI `BUILD-INFO.txt` `commit` matches the exact qualified canary commit SHA, `binary_sha256` matches the soaked canary binary digest, and `sha256sum --strict --check SHA256SUMS` passes (hold and re-qualify if anything diverges).
3. Transfer the 5 verified files to the offline signing host and sign the exact 4-line `SHA256SUMS` bytes to produce the 6th asset (`SHA256SUMS.sig`):
   ```sh
   python3 -B tools/sign-release.py sign \
     --assets /path/to/ci-assets \
     --version X.Y.Z \
     --target x86_64-unknown-linux-musl \
     --private-key /secure/offline/agmi-release-key.pem \
     --expect-key-id <64-lowerhex-key-id>

   python3 -B tools/sign-release.py verify \
     --assets /path/to/ci-assets \
     --version X.Y.Z \
     --target x86_64-unknown-linux-musl \
     --public-key /path/to/agmi-release-key.pub.pem \
     --expect-key-id <64-lowerhex-key-id> \
     --expected-commit <40-lowerhex-tag-commit>
   ```
   (During a dual-key rotation overlap, pass `--private-key` / `--public-key` and `--expect-key-id` twice; `tools/sign-release.py` sorts rows strictly ascending by key ID.)
4. Publish the GitHub Release via **draft-before-publish** (all **6** assets):
   - Create a `--draft` release for `vX.Y.Z` and upload all 6 assets (`BUILD-INFO.txt`, `SHA256SUMS`, `SHA256SUMS.sig`, `agmi-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`, `agmi-X.Y.Z-third-party-sources.tar.gz`, `agmi-X.Y.Z.crate`) sequentially with `--clobber`.
   - While still in **draft**, re-download all 6 assets into a fresh directory, compare the original 5 files byte-for-byte with `cmp` against the trusted tag-CI artifacts, compare `SHA256SUMS.sig` byte-for-byte with `cmp` against the offline copy, and re-run `tools/sign-release.py verify --expected-commit <tag-commit>`.
   - Only after every check passes, publish `--draft=false --latest`. Any defect or mismatch freezes publication; never silently replace a published immutable asset set.
5. Re-fetch the public GitHub Release assets and verify them again, then trigger `.github/workflows/publish-crate.yml` (`workflow_dispatch`, first optionally with `dry_run=true`, then live) for tag `vX.Y.Z`:
   - The credential-free `verify` job (`contents: read` only, zero OIDC permission) downloads all 6 assets, verifies `SHA256SUMS.sig` **first** via trusted `tools/sign-release.py verify` against workflow-pinned `PINNED_RELEASE_KEYS_JSON`, checks all 4 checksums, `BUILD-INFO.txt`, extracted archive binary digest, `.crate` VCS commit, and byte-for-byte dry-run `.crate` equality.
   - Approve the protected `release` environment deployment gate for the `publish` job, which re-verifies tag immutability, signature, and `SHA256SUMS`/`SHA256SUMS.sig`/`.crate` digests **before** exchanging an OIDC token and invoking `tools/publish-crate.py --publish`.
   - Confirm the credential-free `post-verify` job passes crates.io API checksum, sparse index, owner, download hash, and fresh isolated `cargo install` checks.
6. Roll out remaining hosts sequentially after explicit sign-off:
   - Hosts on pre-signing `v0.4.4`: verify all 6 published assets offline with `tools/sign-release.py verify` (using the independently distributed release key fingerprint), extract the verified binary, and bootstrap via `agmi update --binary <staged> --sha256 <binary-sha256> --drain-seconds 300`.
   - Hosts already on `v0.5.0+`: upgrade via native Ed25519-verified `agmi update --drain-seconds 300`.

## 5. Signing Key Rotation & Compromise Procedure
- **Planned rotation (key `A` -> key `B`):**
  1. Release `R1` embeds `[A, B]` in `src/update.rs` (`RELEASE_KEYS`) and `publish-crate.yml`, and is dual-signed by **both** `A` and `B` (so existing `A`-only hosts verify `A` and ignore the unknown companion `B`, while publisher gates verify both).
  2. Once supported hosts run `R1` (or `>= R1`), release `R2` embeds `[B]` only and is still dual-signed by `A` and `B` during the overlap window.
  3. After fleet inventory confirms no supported `A`-only clients remain, subsequent releases embed `[B]` only and sign with `B` only.
- **Key compromise:** If an active signing key is compromised, `A`-only binaries cannot safely rotate over the remote channel. Halt remote release promotion immediately, publish an advisory, generate a clean offline replacement key, and upgrade hosts via independently authenticated local bootstrap (`agmi update --binary <staged> --sha256 <digest>`).
