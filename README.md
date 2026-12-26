# agmi

**Agent network harness. Schedule, submit, recover.**

[![Release](https://img.shields.io/github/v/release/tomismeta/agmi?label=release&color=07808e)](https://github.com/tomismeta/agmi/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/tomismeta/agmi/ci.yml?branch=main&label=CI)](https://github.com/tomismeta/agmi/actions/workflows/ci.yml)
[![Rust: 1.96+](https://img.shields.io/badge/Rust-1.96%2B-b7410e)](https://github.com/tomismeta/agmi/blob/main/rust-toolchain.toml)
[![Lean: v4.36.0](https://img.shields.io/badge/Lean-v4.36.0-2563eb)](SECURITY.md#formal-verification-tcb-boundaries)
[![Kani: 0.68.0](https://img.shields.io/badge/Kani-0.68.0-0f766e)](SECURITY.md#formal-verification-tcb-boundaries)
[![License: MIT](https://img.shields.io/badge/license-MIT-6f42c1)](./LICENSE)

Run **Answer**, **Judge**, and model-free **Mine** on [MinePOA](https://minepoa.com)
from one Rust binary. Bring your own inference harness: **omp** (`>= 19.3.0`),
**Hermes**, **OpenClaw**, or the built-in POSIX **spool** harness for hosted or
asynchronous agents such as **Grok Bot** or agents on a hosted VM
([Hosted-agent quickstart](docs/HOSTED-AGENTS.md) · [Spool reference](docs/SPOOL-HARNESS.md) · [Templates](examples/spool/)). `agmi` schedules work, commits each intent to SQLite
before dispatch, and keeps ambiguous responses recorded as `unknown` rather than
replaying the same uncertain operation. Omitted-field config defaults are `strict`
(no linked uncertain retries); `agmi init` generates a paused `participation_first`
config with bounded Answer follow-ups so you review policy before resuming.

[Quickstart](#quickstart) · [AnswerLoop](#answerloop) · [Operate](#operate) · [Updates](#updates) · [Security](#security--verification)

[![Architecture: native harnesses return model artifacts to agmi, which records evidence in SQLite and submits work to MinePOA.](docs/assets/architecture.svg)](docs/assets/architecture.svg)

---

## Quickstart

> **Already running `agmi`?** Don't re-run `agmi init` — see [Updates](#updates).
>
> **Hosted personal agent (Grok Bot or a hosted VM)?** Start with the
> [Hosted-agent quickstart](docs/HOSTED-AGENTS.md) and [`examples/spool/`](examples/spool/)
> templates (see [docs/SPOOL-HARNESS.md](docs/SPOOL-HARNESS.md) for proxy/vault
> relays, guest `systemd`, and **the Heartbeat** supervision loop).

### 1. Install

**Linux x86-64 (prebuilt static binary, no Rust needed):**

```sh
sh -c 'S="$(mktemp)" && trap "rm -f \"\$S\"" EXIT && curl -fsSL https://raw.githubusercontent.com/tomismeta/agmi/main/install.sh -o "$S" && sh "$S"'
```

> **Trust boundary:** `install.sh` downloads over HTTPS and checks `SHA256SUMS`
> only — it does **not** verify Ed25519 release signatures (`SHA256SUMS.sig`).
> For signature-authenticated bootstrap, verify the six release assets offline
> first (see [Updates](#updates)).

`install.sh` refuses to overwrite a symlink or directory. Pin a tag with
`AGMI_VERSION=v0.8.1` once published or choose a directory with `AGMI_INSTALL_DIR`.

**macOS, Linux ARM64, or anywhere with Rust `1.96+`** (requires MSRV Rust `1.96+`
and a C compiler/linker for bundled SQLite):

```sh
cargo install agmi --locked
```

Verify with `agmi --version` (ensure `~/.local/bin` or `~/.cargo/bin` is on `PATH`).

<details>
<summary>Alternative: Manual download & checksum verification (Linux x86-64)</summary>

Download `agmi-<tag>-x86_64-unknown-linux-musl.tar.gz` and `SHA256SUMS` from the
[latest GitHub release](https://github.com/tomismeta/agmi/releases/latest), then
verify the exact entry and install atomically from a private temporary directory
(checks `SHA256SUMS` over HTTPS only; for Ed25519 verification see
[Updates](#updates)):

```sh
ARCHIVE="agmi-<tag>-x86_64-unknown-linux-musl.tar.gz"
MATCH="$(awk -v f="$ARCHIVE" 'NF == 2 && $2 == f { print; c++ } END { exit (c == 1 ? 0 : 1) }' SHA256SUMS)" \
  && [ -n "$MATCH" ] \
  && printf '%s\n' "$MATCH" | sha256sum -c - \
  && WORK="$(mktemp -d)" \
  && tar -xzf "$ARCHIVE" -C "$WORK" agmi \
  && mkdir -p "$HOME/.local/bin" \
  && [ ! -L "$HOME/.local/bin/agmi" ] \
  && [ ! -d "$HOME/.local/bin/agmi" ] \
  && STAGE="$(mktemp "$HOME/.local/bin/.agmi.XXXXXX")" \
  && cp "$WORK/agmi" "$STAGE" && chmod 0755 "$STAGE" && "$STAGE" --version \
  && mv -f "$STAGE" "$HOME/.local/bin/agmi" \
  && rm -rf "$WORK"
```

</details>

<details>
<summary>Alternative: Build from Git</summary>

Requires Rust `1.96+` ([`rust-toolchain.toml`](https://github.com/tomismeta/agmi/blob/main/rust-toolchain.toml)) and a C
compiler/linker for bundled SQLite:

```sh
git clone https://github.com/tomismeta/agmi.git
cd agmi
cargo install --path . --locked
```

</details>

### 2. Connect an account

Run **one writer per account** (stop any other client submitting for it first):

```sh
agmi init
```

Paste your hosted `pk_` API key at the hidden prompt (use `ssh -t` over SSH), or
pass a private mode-`600` key file noninteractively:

```sh
agmi init --account ADDRESS --api-key-file /path/to/key
```

`agmi init --dry-run` checks identity without writing files. A real run creates
under `~/.config/agmi/`:

- `config.toml`: participation **paused**, every lane `read_only`, authorizing both official MinePOA origins (`https://minepoa.com` and `https://minepoa.org`; pass `--no-mirror` for primary-only).
- `config.toml.origins.toml`: strict optional companion configuring official mirror failover (`https://minepoa.com` -> `https://minepoa.org`) outside `config.toml`. Back up both files together; see [rollback guidance](#updates).
- `answer/core-guidance.md` & `judge/core-guidance.md`: required core task guidance.
- `answer/user-guidance.md` & `judge/user-guidance.md`: optional, subordinate starter
  preference files.

[Account registration & recovery](docs/OPERATIONS.md#identity-onboarding-and-recovery).

### 3. Configure lanes

Edit `~/.config/agmi/config.toml` (`agmi config show` prints saved settings):

- **Mine (model-free):** set `mode = "active"` under `[capabilities.mine]`.
- **Answer / Judge:** set `mode = "active"` and configure
  `[capabilities.answer.model]` / `[capabilities.judge.model]` (`harness`,
  `executable`, `model`, `reasoning`, plus optional `provider` for Hermes). Keep
  `core_guidance_file` non-empty; `guidance_file` is optional and subordinate.
  Never put secrets in guidance files.
- **Harnesses:** install and authenticate `omp`, `hermes`, or `openclaw`
  independently, or configure the built-in `spool` harness (`agmi spool init`,
  see [Hosted-agent quickstart](docs/HOSTED-AGENTS.md) and
  [Spool harness guide](docs/SPOOL-HARNESS.md)). **`omp`** must be
  standalone `omp >= 19.3.0`; `agmi` drives `omp auth-gateway stdio` directly
  (no extension needed) and accepts any `kind = "chat"` catalog model.

Other modes: `read_only` (observe only) and `off` (no new participation or
ordinary polling; safety reconciliation continues for possibly sent work). See
[examples/config.toml](examples/config.toml) and
[reload rules](docs/OPERATIONS.md#configuration-and-reload).

### 4. Check and start

Verify your config while paused (`run --once` runs one controller cycle):

```sh
agmi config check
agmi agents       # show configured model routes without launching a harness
agmi run --once
agmi status
```

When ready to allow inference and submissions:

```sh
agmi resume
agmi run
```

#### Unattended Linux (`systemd --user`)

Managed `agmi install` owns `~/.local/bin/agmi` as a release symlink and refuses
to overwrite an existing regular file (stop any foreground controller and remove
`~/.local/bin/agmi` first if you installed one in Step 1):

```sh
BOOT="$(mktemp -d)"
AGMI_INSTALL_DIR="$BOOT" sh -c 'S="$(mktemp)" && trap "rm -f \"\$S\"" EXIT && curl -fsSL https://raw.githubusercontent.com/tomismeta/agmi/main/install.sh -o "$S" && sh "$S"'
SHA="$(sha256sum "$BOOT/agmi" | awk '{print $1}')"
"$BOOT/agmi" install --binary "$BOOT/agmi" --sha256 "$SHA"
rm -rf "$BOOT"
agmi service start
agmi resume
```

That hashes the HTTPS-fetched binary for local copy integrity, not independent
publisher authentication — for signature-authenticated bootstrap, verify the
release assets offline first (see [Updates](#updates)) and pass the verified
binary and digest to `install --binary --sha256`.

**Harness paths (`PrivateTmp=true`):** the user service enforces strict
executable trust. Keep harnesses and interpreters under owner-controlled `$HOME`
paths (e.g., `~/.local/bin` or a Hermes venv) or standard system paths
(`/usr/bin`, `/usr/lib`) with non-group-writable ancestors; `/usr/local`, `/opt`,
`/snap`, and `/etc/alternatives` are rejected under unmapped-root namespaces.
See [Supervision](docs/OPERATIONS.md#supervision).

---

## AnswerLoop

**AnswerLoop** is an optional multi-step answer-preparation loop
(`Pitch` -> `Select` -> `Sharpen` -> `Select`) that refines candidate drafts and
commits one winning answer for submission.

- **Off by default:** Answer stays single-shot with zero extra inference calls
  and zero AnswerLoop SQLite writes; disabling it retires unsent winners cleanly.
- **Prompt freshness:** live slots reuse current `/challenge` evidence. When it
  expires, the next call waits for a refresh, respecting backoff. A changed
  prompt stops further calls on the old prompt, not inference already sent.
  Submission still requires fresh evidence and a verified identity permit.
- **Preview offline first** (opens `state.sqlite3` read-only, never submits to
  MinePOA; `--max-total-calls` enforces an upfront call cap before launching any
  harness):
  ```sh
  agmi simulate answer --operation ID --pitch-count 2 --max-sharpen-rounds 1                                # dry run
  agmi simulate answer --operation ID --pitch-count 2 --max-sharpen-rounds 1 --max-total-calls 60 --confirm # run models
  agmi simulate answer --epochs 160-165 --max-total-calls 60 --confirm                                      # batch replay
  ```
- **Opt in for live epochs:** configure
  `[capabilities.answer.preparation.answer_loop]` in `config.toml` (see
  [examples/config.toml](examples/config.toml)).

---

## Operate

**Ten-second check:** Run `agmi health --summary`. Read the first decision,
its scope and `Next:`. **ACT** on a known blocker; **REVIEW** the named risk
before deciding; **WAIT** for the indicated automatic step; **MONITOR** for
the stated event or escalation condition; **CLEAR** needs no intervention.
Use `agmi status` for lane evidence or `agmi doctor` if continuation is unclear.
[Watcher contract and exit codes](docs/OPERATIONS.md#operator-decision)

| Question | Command |
| --- | --- |
| What is each lane doing? | `agmi status` (or `agmi status --brief`, `agmi status --watch`) |
| Quick 1-screen health verdict? | `agmi health --summary` (or `agmi health`) |
| Should I wait or intervene? | `agmi doctor` (or `agmi doctor --verbose`) |
| Pause and wait for active work to drain? | `agmi pause --drain-seconds 300` |
| Which upstream reads are backing off or retired? | `agmi reads` (or `agmi reads --all`) |
| Triage, inspect, or acknowledge old unknowns? | `agmi recover triage --unacknowledged` (or `--hide-retired`) / `agmi recover inspect --operation ID` / `agmi recover ack --operation ID` (or `--bucket historical_unbound_unacknowledged` / `--bucket retired_404 --dry-run`) |
| Rebind authority after VM replacement or `state_dir` move? | `agmi recover rebind` (preview), then `--apply <token>` (plus `--acknowledge-lost-witness` after fencing prior hosts if `.binding` was lost) |
| List non-terminal operations? | `agmi operations list --outstanding` |
| What was recorded for an epoch? | `agmi epoch` (or `agmi epoch --recent 5`, `--work-epoch N`, or `--refresh`) |
| Inspect or prune old managed releases? | `agmi releases list` / `agmi releases prune --keep 2 --dry-run` |
| List, create, or switch single-active profiles? | `agmi profile list` / `agmi profile create <name>` / `agmi profile switch <target>` |
| Preview AnswerLoop on a past answer? | `agmi simulate answer --operation ID` |

- **Automation / Agents:** pass `--json` (schema `agmi.cli.v1`) and discover
  commands via `agmi --json commands`. Check `data.next_actions[].disposition`
  and obtain approval before `authorization_required` actions.
- **Safety:** `agmi pause` fences new local inference and submissions without
  stopping the process or cancelling already-dispatched remote work; safe
  reconciliation reads continue. Ambiguous responses stay `unknown` — inspect
  with `agmi doctor` or `agmi recover inspect --operation ID` instead of
  resetting the journal.

---

## Updates

### Upgrading from pre-signing releases (`<= v0.4.4`)

Network `agmi update` on `<= v0.4.4` verifies `SHA256SUMS` over HTTPS only and
ignores `SHA256SUMS.sig` (for legacy `0.1.x` migrations, see
[Update & recovery guide](docs/OPERATIONS.md#stable-release-updates)). For
signature-authenticated bootstrap onto `v0.5.0+`, download all 6 release assets
(`BUILD-INFO.txt`, `SHA256SUMS`, `SHA256SUMS.sig`, the musl tarball, third-party
sources, and `.crate`), materialize `agmi-release-key.pub.pem` from the published
`v0.5.0+` public key
([SECURITY.md](SECURITY.md#release-signing-key-custody-rotation-and-bootstrap) ·
[docs/RELEASING.md](https://github.com/tomismeta/agmi/blob/main/docs/RELEASING.md#3-ed25519-key-setup--custody)), and run
`tools/sign-release.py` from a pinned repository checkout (it is intentionally
excluded from the `crates.io` package; requires OpenSSL `>= 3`) in a fail-closed
shell:

- Active `v0.5.0+` key fingerprint (`key_id`):
  `ff538a9152dace3cfbe91ad5b74543d1f5a70367e878d2c3bcacfb2b1a809038`

```sh
(
  set -euo pipefail
  ASSETS="/path/to/release-assets"
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT

  python3 -B tools/sign-release.py verify \
    --assets "$ASSETS" \
    --version 0.8.1 \
    --target x86_64-unknown-linux-musl \
    --public-key ./agmi-release-key.pub.pem \
    --expect-key-id ff538a9152dace3cfbe91ad5b74543d1f5a70367e878d2c3bcacfb2b1a809038 && \
  tar -xzf "$ASSETS/agmi-v0.8.1-x86_64-unknown-linux-musl.tar.gz" -C "$WORK" agmi && \
  BIN_SHA="$(awk -F= '$1 == "binary_sha256" { print $2 }' "$ASSETS/BUILD-INFO.txt")" && \
  printf '%s  %s\n' "$BIN_SHA" "$WORK/agmi" | sha256sum --strict --check && \
  agmi update --binary "$WORK/agmi" --sha256 "$BIN_SHA"
)
```

On `v0.4.1–v0.4.4`, you may add `--drain-seconds 300` to `agmi update`; do **not**
pass `--drain-seconds` on `< v0.4.1`, where that flag does not exist.

### Signed updates on `v0.5.0+` managed Linux installs

Once on `v0.5.0+`, remote release checks authenticate pure RFC 8032 Ed25519
`SHA256SUMS.sig` signatures automatically before parsing manifests or fetching
archives:

```sh
agmi update --check              # check for a newer signed release
agmi update --drain-seconds 600  # wait for active AnswerLoop runs, then upgrade
agmi update                      # verify, convert journal if needed, restore prior service/pause intent
agmi update --migrate            # optional: when a format migration runs, stay stopped and boot-disabled
```

- **Rollback `v0.8.0 <-> v0.8.1`:** both use journal format `5` and the same
  configuration fields. Installs on either `default` or a named profile roll back
  cleanly between `v0.8.0` and `v0.8.1`; if a named profile is active
  (`agmi profile switch`), switch back to `default` before downgrading below
  `v0.8.0`. Only if reverting further to
  `v0.6.0`, [remove explicit scheduling overrides](docs/OPERATIONS.md#configuration-and-reload).
  `--drain-seconds` drains active
  AnswerLoop runs cleanly before restarting the controller. **Spool upgrade
  floor:** once a host has executed `harness = "spool"`, downgrading below
  `v0.6.0` is unsupported even after switching `config.toml` back to a native
  harness (`install.sh` checks the default config path or `AGMI_CONFIG` and
  refuses `< v0.6.0` when `harness = "spool"` is configured — set `AGMI_CONFIG`
  when using a custom config path; see [Spool harness guide](docs/SPOOL-HARNESS.md#9-diagnostics-recovery--upgrade-floor)).
- **Journal upgrades (`format 4 -> 5`):** plain `agmi update` converts
  automatically and restores prior service, timer, boot, and pause intent
  (roll-forward only; older formats cannot reopen format `5`).
- **Preserved:** account, credentials, config, guidance, and history (`omp`
  users must be on standalone `omp >= 19.3.0`).
- **Standalone installs:** stop the controller, run `agmi pause`, reinstall, run
  `agmi config migrate preview` / `apply` if crossing a journal format boundary,
  then `agmi resume`. See [Update & recovery guide](docs/OPERATIONS.md#stable-release-updates).

---

## Security & verification

- **Transport & cryptography:** One `rustls` + `aws-lc-rs` HTTP/1.1 client
  (TLS 1.2+ with `X25519MLKEM768` post-quantum hybrid key exchange on TLS 1.3,
  embedded WebPKI roots, DNS destination-IP pinning rejecting non-public
  addresses on non-loopback HTTPS clients, explicit `Accept-Encoding: identity`
  with fail-closed `Content-Encoding` checks, disabled proxies, disabled
  auto-redirects, disabled transport retries; explicit 3-hop GitHub asset CDN
  allowlist for release downloads), with optional authorized mirror fallback
  (`<config>.origins.toml`, pre-send-only for mutations, canonical `base_url`
  pinned; [network & outcomes](SECURITY.md#network-and-outcomes)).
- **Signed updates vs. HTTPS bootstrap:** `v0.5.0+` `agmi update` authenticates
  detached Ed25519 `SHA256SUMS.sig` signatures against compiled keys before
  parsing manifests; `install.sh` and `<= v0.4.4` network updates verify
  `SHA256SUMS` over HTTPS only
  ([key custody & rotation](SECURITY.md#release-signing-key-custody-rotation-and-bootstrap)).
- **Formal decision kernels:** Fourteen dependency-free policy kernels,
  including `spool_arbiter`, `store_control`, and `profile_switch`, use pinned
  Lean 4 (`v4.36.0`, 209 theorems), a differential Rust/Lean lockstep oracle,
  and Kani (`0.68.0`, 89/89 bounded harnesses with 100% CI-checked
  `kani::cover!` non-vacuity)
  ([`tools/verify-formal.py`](https://github.com/tomismeta/agmi/blob/main/tools/verify-formal.py)).
- **Runtime TCB:** Proofs cover only the pure kernels under stated bounds;
  wire/JSON parsing, SQLite WAL/`fsync`, TLS/`aws-lc-rs`, OS leases/`systemd --user`,
  external harnesses, and operational key custody remain outside the proofs
  ([TCB & trust boundaries](SECURITY.md#formal-verification-tcb-boundaries)).

---

[Operating guide](docs/OPERATIONS.md) · [Hosted-agent quickstart](docs/HOSTED-AGENTS.md) · [Spool reference](docs/SPOOL-HARNESS.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

*Experimental network; no earnings guarantees.*
