# Releasing `agmi`

End-to-end release, offline Ed25519 signing, verification, and key-rotation runbook for maintainers.

## 1. Candidate Preparation & Qualification
1. Prepare the release candidate commit in an isolated checkout based on `origin/main`, including:
   - Final `Cargo.toml` version bump and `Cargo.lock` verification (only audited dependencies; single locked `ring` version; zero `formal/`, `tools/`, or `tests/formal_conformance*` files in `cargo package --list --locked`).
   - Audited production Ed25519 release public key(s) configured across the runtime pins (`src/update.rs` `RELEASE_KEYS` and matching repository variable `AGMI_EXPECT_RELEASE_KEY_IDS`) and publisher gate (`.github/workflows/publish-crate.yml` `PINNED_RELEASE_KEYS_JSON`). In steady state and rotation stage R1 both sets match; during rotation stage R2 runtime pins advance to `[B]` while publisher pins intentionally stay `[A, B]` (see §5).
   - Final `CHANGELOG.md` and `README.md` updates **before** qualification so the CI-qualified canary binary reports `X.Y.Z` and matches the tagged release binary.
2. Run deterministic **local developer rehearsal** (formatting, Clippy, dependency/package-list policy, unit tests, `test_qualification.py`, `test_release_signing.py`, Lean 4 + axiom/lockstep oracle, transport boundary fixture, and cases 1–12 of the bidirectional N−1 rollback drill using debug `target/debug/agmi`, skipping Case 13 without touching the operator's account home) plus RustSec audit (`cargo audit --file /absolute/path/to/agmi/Cargo.lock --deny warnings` from outside the checkout):
   ```sh
   tools/local-gates.sh --prior /path/to/verified-prior-agmi --prior-sha256 <prior-sha256> --rehearsal
   ```
   Local rehearsal is **not** release acceptance. Full 20/20 release acceptance (including Case 13's bidirectional update-advisory boundary, Case 14's `.origins.toml` fallback rollback, Case 15's sibling telemetry/metadata bidirectional rollback, Case 16's pacing and relaxed-schedule rollback matrix, and Cases 17–20's bidirectional participation-controller diagnostics, pacing/targeted, historical/live-`loop_active`, and crash/pressure rollback checks) runs in Linux CI (`acceptance-n-minus-one`) or on a clean disposable Linux UID (`AGMI_ROLLBACK_ISOLATED_UID=1`, non-root, `HOME` matching passwd home, **no** `--allow-rehearsal`) against the exact pinned `v0.6.0` binary and the qualified clean release `x86_64-unknown-linux-musl` candidate binary:
   ```sh
   AGMI_ROLLBACK_ISOLATED_UID=1 \
   AGMI_PRIOR_BIN=/path/to/verified-v0.6.0-agmi \
   python3 -B tools/rollback-drill.py \
     --prior v0.6.0 \
     --candidate /path/to/qualified-musl-release-agmi \
     --candidate-sha256 <candidate-binary-sha256> \
     --expected-candidate-commit <40-lowerhex-commit>
   ```
3. Run isolated read-only shadow checks against private copies of production SQLite state and configs covering **both** human output and default non-`--verbose` `--json` parity.
4. Push the candidate commit and run full Linux qualification CI (`workflow_dispatch` with `full_qualification=true`) on that exact SHA (`formal-lean`, `formal-kani`, `transport-boundaries`, `updater-verify` requiring non-empty `AGMI_EXPECT_RELEASE_KEY_IDS` matching `RELEASE_KEYS`, `acceptance-n-minus-one`, `acceptance-systemd-*`, `qualify-release`, and `ci-gate` must all succeed). If the candidate commit changes after qualification, requalify before tagging.

## 2. Pre-Tag Canary Soak
Follow [docs/CANARY-QUALIFICATION.md](CANARY-QUALIFICATION.md):
- Deploy the exact CI-qualified binary SHA-256 to **both** a Hermes canary host and an OMP canary host (holding remaining hosts on N−1) via `agmi update --binary <staged> --sha256 <sha256> --drain-seconds 300`.
- **Expected pre-tag advisory behavior:** Because `v0.5.0+` requires a valid Ed25519 signature for every remote release discovery, background/explicit checks against an unsigned prior `/releases/latest` (such as `v0.4.4`) intentionally fail closed (`update_signature_missing`). Isolate this expected refusal from release/signature defects and verify signed-publication handling separately without any bypass.
- **Note on bundled guidance updates:** If bundled default prompt files (`defaults/answerloop_*.md`) changed in a release, upgrade between active AnswerLoop epochs (or with `--drain-seconds`) so any completed unsent `generated` winner submits before switching to the new `producer_revision`.
- Verify `tools/live-qualify.py --confirm` (`0` hard failures, flat RSS/FD/WAL trend), run the live epoch soak (`NRestarts=0` excluding documented manual restart), complete read-only operator verification, and drill quiesced rollback (`agmi update --release <prior-release-id>`) and forward activation.

## 3. Ed25519 Key Setup & Custody

Releases are signed using a maintainer-controlled Ed25519 software key kept outside GitHub Actions and CI (OpenSSL `>= 3`). The public key is pinned in the updater (`src/update.rs`) and publication workflow (`.github/workflows/publish-crate.yml`). Signing-key protection, offline handling, and backup recovery are operational responsibilities, not guarantees provided by `agmi` (see [SECURITY.md](../SECURITY.md#release-signing-key-custody-rotation-and-bootstrap)).

One-time or rotation key generation (OpenSSL `>= 3`):
```sh
umask 077
openssl genpkey -algorithm ED25519 -aes-256-cbc -out agmi-release-key.pem
chmod 0600 agmi-release-key.pem
openssl pkey -in agmi-release-key.pem -pubout -out agmi-release-key.pub.pem
```
Derive the raw 32-byte public key hex and 64-lowerhex `key_id` (`sha256(raw_32_bytes)`) from the verified 44-byte Ed25519 SPKI DER (`302a300506032b6570032100` + 32 bytes). Never store the private key in GitHub Actions or CI.

Active production release public key (`v0.5.0+`):
- `key_id` (`sha256(raw_ed25519_pubkey)`): `ff538a9152dace3cfbe91ad5b74543d1f5a70367e878d2c3bcacfb2b1a809038`
- Raw 32-byte Ed25519 public key (hex): `d3f9a8c1bf3641cc9248a21d1447331db94b1e9d51cdff5ef9d5968ef551b46e`

To materialize `agmi-release-key.pub.pem` from the published raw 32-byte public key hex (verifying the `key_id` fingerprint before writing) so you can run `tools/sign-release.py verify` out of the box:
```sh
python3 -B -c '
import base64, hashlib, pathlib
raw = bytes.fromhex("d3f9a8c1bf3641cc9248a21d1447331db94b1e9d51cdff5ef9d5968ef551b46e")
assert hashlib.sha256(raw).hexdigest() == "ff538a9152dace3cfbe91ad5b74543d1f5a70367e878d2c3bcacfb2b1a809038"
der = bytes.fromhex("302a300506032b6570032100") + raw
b64 = base64.encodebytes(der).decode("ascii")
pathlib.Path("agmi-release-key.pub.pem").write_text(
    f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n",
    encoding="ascii",
)
'
```

## 4. Tag, Offline Signing, Draft-Before-Publish & `crates.io` Publish
1. After explicit canary sign-off, fast-forward `main` to the exact qualified canary SHA and push annotated tag `vX.Y.Z` on that identical SHA.
2. Wait for all required `vX.Y.Z` tag CI jobs (`ci-gate` green, including `updater-verify` pin check against `AGMI_EXPECT_RELEASE_KEY_IDS`) to pass. Download the **5 unsigned CI-produced release artifacts** from `agmi-linux-x64-qualified`:
   - `BUILD-INFO.txt`
   - `SHA256SUMS` (covers the 4 ordered payload files; never itself or `SHA256SUMS.sig`)
   - `agmi-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`
   - `agmi-X.Y.Z-third-party-sources.tar.gz`
   - `agmi-X.Y.Z.crate`
   Verify that tag-CI `BUILD-INFO.txt` `commit` matches the exact qualified canary commit SHA, `binary_sha256` matches the soaked canary binary digest, and `sha256sum --strict --check SHA256SUMS` passes (hold and re-qualify if anything diverges).
3. Transfer the 5 verified unsigned CI files to the maintainer signing machine and sign the exact 4-line `SHA256SUMS` bytes to produce the **6th public release asset** (`SHA256SUMS.sig`). Always bind `--expected-commit` to the exact tag commit and `--expected-binary-sha256` to the independently recorded soaked canary binary digest (refusing mismatches before private-key derivation or signing; this metadata digest guard complements rather than replaces archive extraction and independent binary hashing):
   ```sh
   python3 -B tools/sign-release.py sign \
     --assets /path/to/ci-assets \
     --version X.Y.Z \
     --target x86_64-unknown-linux-musl \
     --private-key /path/to/agmi-release-key.pem \
     --expect-key-id ff538a9152dace3cfbe91ad5b74543d1f5a70367e878d2c3bcacfb2b1a809038 \
     --expected-commit <40-lowerhex-tag-commit> \
     --expected-binary-sha256 <64-lowerhex-soaked-binary-sha256>

   python3 -B tools/sign-release.py verify \
     --assets /path/to/ci-assets \
     --version X.Y.Z \
     --target x86_64-unknown-linux-musl \
     --public-key /path/to/agmi-release-key.pub.pem \
     --expect-key-id ff538a9152dace3cfbe91ad5b74543d1f5a70367e878d2c3bcacfb2b1a809038 \
     --expected-commit <40-lowerhex-tag-commit> \
     --expected-binary-sha256 <64-lowerhex-soaked-binary-sha256>
   ```
   (During a dual-key rotation overlap, pass `--private-key` / `--public-key` and `--expect-key-id` twice; `tools/sign-release.py` sorts rows strictly ascending by key ID.)
4. Stage and publish the GitHub Release via **draft-before-publish** (all **6 public release assets**, without advancing `/releases/latest` yet):
   - Create a `--draft` release for `vX.Y.Z` and upload all **6** public release assets (the 5 unsigned CI-produced artifacts + signed `SHA256SUMS.sig`: `BUILD-INFO.txt`, `SHA256SUMS`, `SHA256SUMS.sig`, `agmi-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`, `agmi-X.Y.Z-third-party-sources.tar.gz`, `agmi-X.Y.Z.crate`) sequentially with `--clobber`.
   - While still in **draft**, re-download all **6** assets into a fresh directory, compare the **5** unsigned CI-produced files byte-for-byte with `cmp` against the trusted tag-CI artifacts, compare `SHA256SUMS.sig` byte-for-byte with `cmp` against the local signed copy, and re-run `tools/sign-release.py verify --expected-commit <tag-commit> --expected-binary-sha256 <soaked-binary-sha256>`.
   - Only after every draft check passes and publication is approved, publish the release as a non-draft, non-prerelease stable tag release **without marking Latest yet** (`--draft=false --prerelease=false --latest=false`). This makes `vX.Y.Z` verifiable by `publish-crate.yml` (`isDraft=false`, `isPrerelease=false`, non-empty `publishedAt`) without advertising `/releases/latest` before `crates.io` verification completes. Any defect or mismatch freezes publication; never rebuild or silently replace a published immutable asset set.
5. Trigger `.github/workflows/publish-crate.yml` (`workflow_dispatch`, optionally with `dry_run=true` first, then live) for tag `vX.Y.Z`:
   - The credential-free `verify` job (`contents: read` only, zero OIDC permission) validates `tagName == vX.Y.Z`, `isDraft == false`, `isPrerelease == false`, non-empty `publishedAt`, and exact **6-asset** inventory; downloads all 6 assets; verifies `SHA256SUMS.sig` **first** via trusted `tools/sign-release.py verify` against workflow-pinned `PINNED_RELEASE_KEYS_JSON`; and checks all 4 checksums, `BUILD-INFO.txt`, extracted archive binary digest, `.crate` VCS commit, and byte-for-byte dry-run `.crate` equality.
   - Approve the protected `release` environment deployment gate for the `publish` job, which re-verifies tag immutability, stable release status (`isDraft == false`, `isPrerelease == false`, non-empty `publishedAt`, exact 6-asset inventory), `SHA256SUMS.sig`, and `SHA256SUMS`/`SHA256SUMS.sig`/`.crate` digests **immediately before** exchanging an OIDC token and invoking `tools/publish-crate.py --publish`.
   - Confirm the credential-free `post-verify` job passes crates.io API checksum, sparse index, owner, non-yanked status, download hash, and fresh isolated `cargo install` (`--version`, `build-info --manifest`, `--help`) checks, then update the GitHub Release notes with the versioned crates.io link and verified owner login.
6. Re-verify all **6 public GitHub Release assets** and promote `--latest` with explicit operator sign-off:
   - Re-download all **6** public GitHub Release assets into a fresh directory, compare the **5** unsigned CI-produced files byte-for-byte with `cmp` against the qualifying tag-CI artifacts (including `SHA256SUMS` itself), compare `SHA256SUMS.sig` byte-for-byte with `cmp` against the local signed copy, and re-run `tools/sign-release.py verify --expected-commit <tag-commit> --expected-binary-sha256 <soaked-binary-sha256>`. Stop on any drift.
   - Only after `crates.io` clean install passes, all 6 public assets re-verify cleanly, and promotion is **explicitly approved by the operator**, mark the verified `vX.Y.Z` GitHub Release **`--latest`** (`gh release edit vX.Y.Z --latest`). Confirm `/releases/latest` names `vX.Y.Z` and all 6 asset digests are unchanged.
7. Roll out remaining hosts sequentially after explicit sign-off:
   - Hosts on pre-signing `v0.4.4`: verify all 6 published assets offline with `tools/sign-release.py verify` (using the independently distributed release key fingerprint), extract the verified binary, and bootstrap via `agmi update --binary <staged> --sha256 <binary-sha256> --drain-seconds 300`.
   - Hosts already on `v0.5.0+`: upgrade via native Ed25519-verified `agmi update --drain-seconds 300`.

## 5. Signing Key Rotation & Compromise Procedure
- **Planned rotation (key `A` -> key `B`) — independent runtime vs. publisher trust sets:** The publisher verification gate (`tools/sign-release.py verify` and `.github/workflows/publish-crate.yml`) intentionally enforces exact signer-set equality between `PINNED_RELEASE_KEYS_JSON` and `SHA256SUMS.sig` (never weaken that check). Advance runtime pins (`src/update.rs` `RELEASE_KEYS` / repository variable `AGMI_EXPECT_RELEASE_KEY_IDS`) and publisher pins (`PINNED_RELEASE_KEYS_JSON` / `SHA256SUMS.sig`) across three explicit stages:
  - **Stage R1 (introduce `B`):** Runtime `RELEASE_KEYS` / `AGMI_EXPECT_RELEASE_KEY_IDS` = `[A, B]`; Publisher `PINNED_RELEASE_KEYS_JSON` / `SHA256SUMS.sig` = `[A, B]` (dual-signed by `A` and `B`; existing `A`-only hosts verify `A` and ignore the syntactically valid unknown companion `B`, while publisher gates verify exact `[A, B]`).
  - **Stage R2 (drop `A` from new binaries while keeping `A+B` signing overlap):** Once supported hosts run `R1` (or `>= R1`), Runtime `RELEASE_KEYS` / `AGMI_EXPECT_RELEASE_KEY_IDS` = `[B]`; Publisher `PINNED_RELEASE_KEYS_JSON` / `SHA256SUMS.sig` = `[A, B]` (keep `PINNED_RELEASE_KEYS_JSON` at `[A, B]` while `SHA256SUMS.sig` remains dual-signed by `A` and `B`, because a `[B]`-only publisher pin set rightly rejects a dual-signed envelope).
  - **Stage Post-overlap (retire `A` completely):** After fleet inventory confirms no supported `A`-only clients remain, Runtime `RELEASE_KEYS` / `AGMI_EXPECT_RELEASE_KEY_IDS` = `[B]`; Publisher `PINNED_RELEASE_KEYS_JSON` / `SHA256SUMS.sig` = `[B]` (single-signed by `B` only).
- **Key compromise:** If an active signing key is compromised, `A`-only binaries cannot safely rotate over the remote channel. Halt remote release promotion immediately, publish an advisory, generate a clean offline replacement key, and upgrade hosts via independently authenticated local bootstrap (`agmi update --binary <staged> --sha256 <digest>`).
