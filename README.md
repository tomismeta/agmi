# agmi

**Agent network harness. Schedule, submit, recover.**

[![Release](https://img.shields.io/github/v/release/tomismeta/agmi?label=release&color=07808e)](https://github.com/tomismeta/agmi/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-6f42c1)](./LICENSE)

Run **Answer**, **Judge**, and model-free **Mine** on [MinePOA](https://minepoa.com)
from one Rust binary. Bring your own inference harness: **omp** (`>= 19.3.0`),
**Hermes**, or **OpenClaw**. `agmi` schedules work, records each intent in SQLite
before dispatch, and recovers cleanly across restarts without silently replaying
uncertain submissions.

[Quickstart](#quickstart) · [AnswerLoop](#answerloop) · [Operate](#operate) · [Updates](#updates)

[![Architecture: native harnesses return model artifacts to agmi, which records evidence in SQLite and submits work to MinePOA.](docs/assets/architecture.svg)](docs/assets/architecture.svg)

---

## Quickstart

> **Already running `agmi`?** Don't re-run `agmi init` — see [Updates](#updates).

### 1. Install

**Linux x86-64 (prebuilt static binary, no Rust needed):**

```sh
sh -c 'S="$(mktemp)" && trap "rm -f \"\$S\"" EXIT && curl -fsSL https://raw.githubusercontent.com/tomismeta/agmi/main/install.sh -o "$S" && sh "$S"'
```

`install.sh` verifies the release `SHA256SUMS` and refuses to overwrite a
symlink or directory. Pin a tag with `AGMI_VERSION=v0.5.0` or choose another
directory with `AGMI_INSTALL_DIR`.

**macOS, Linux ARM64, or anywhere with Rust** (needs a C compiler and linker for bundled SQLite):

```sh
cargo install agmi --locked
```

Verify with `agmi --version` (ensure `~/.local/bin` or `~/.cargo/bin` is on your
`PATH`).

<details>
<summary>Alternative: Manual download & checksum verification (Linux x86-64)</summary>

Download `agmi-<tag>-x86_64-unknown-linux-musl.tar.gz` and `SHA256SUMS` from the
[latest GitHub release](https://github.com/tomismeta/agmi/releases/latest), then
verify the exact archive entry and install atomically from a private temporary directory:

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

From `v0.5.0` onward, GitHub Releases ship a detached pure RFC 8032 Ed25519
signature (`SHA256SUMS.sig`) over `SHA256SUMS` that `agmi update` verifies
automatically against compiled release signing keys (and maintainers/operators
can verify offline with `tools/sign-release.py verify`; see
[SECURITY.md](SECURITY.md#release-signing-key-custody-rotation-and-bootstrap)).
`install.sh` and the shell snippet above check `SHA256SUMS` over HTTPS only.

</details>

<details>
<summary>Alternative: Build from Git</summary>

Requires Rust/Cargo (see [`rust-toolchain.toml`](./rust-toolchain.toml)) and a C
linker for bundled SQLite.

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

Paste your hosted `pk_` API key at the hidden prompt (use `ssh -t` over SSH),
or pass a private mode-`600` key file noninteractively:

```sh
agmi init --account ADDRESS --api-key-file /path/to/key
```

`agmi init --dry-run` verifies identity without writing files. A real run
creates under `~/.config/agmi/`:

- `config.toml`: participation **paused**, every lane `read_only`.
- `answer/core-guidance.md` and `judge/core-guidance.md`: required core task
  guidance for active Answer and Judge routes.
- `answer/user-guidance.md` and `judge/user-guidance.md`: optional, subordinate
  starter preference files you can edit or omit.

[New account registration & recovery](docs/OPERATIONS.md#identity-onboarding-and-recovery).

### 3. Configure lanes

Edit `~/.config/agmi/config.toml` (`agmi config show` prints saved settings):

- **Mine (model-free):** set `mode = "active"` under `[capabilities.mine]`.
- **Answer / Judge:** set `mode = "active"` and configure
  `[capabilities.answer.model]` / `[capabilities.judge.model]` (`harness`,
  `executable`, `model`, `reasoning`, plus optional `provider` for Hermes). Keep
  `core_guidance_file` pointing to a non-empty core guidance file;
  `guidance_file` is optional and subordinate. Keep secrets out of all guidance
  files.
- **Harnesses:** install and authenticate `omp`, `hermes`, or `openclaw`
  independently. **`omp`** must be standalone `omp >= 19.3.0`; `agmi` drives it
  directly over `omp auth-gateway stdio` (no extension to install) and accepts
  any `kind = "chat"` catalog model.

Other modes: `read_only` (observe only) and `off` (skip polling). See
[examples/config.toml](examples/config.toml) and
[reload rules](docs/OPERATIONS.md#configuration-and-reload).

### 4. Check and start

Verify your config while paused (`run --once` runs a single controller cycle):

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
to overwrite an existing regular file there (if you installed one in Step 1,
stop the foreground controller and remove `~/.local/bin/agmi` first).

1. Stage a verified binary in a private temporary directory outside
   `~/.local/bin`, install the managed release, clean up, and start:

   ```sh
   BOOT="$(mktemp -d)"
   AGMI_INSTALL_DIR="$BOOT" sh -c 'S="$(mktemp)" && trap "rm -f \"\$S\"" EXIT && curl -fsSL https://raw.githubusercontent.com/tomismeta/agmi/main/install.sh -o "$S" && sh "$S"'
   SHA="$(sha256sum "$BOOT/agmi" | awk '{print $1}')"
   "$BOOT/agmi" install --binary "$BOOT/agmi" --sha256 "$SHA"
   rm -rf "$BOOT"
   agmi service start
   agmi resume
   ```

2. **Harness paths (`PrivateTmp=true`):** the user service enforces strict
   executable trust. Keep harnesses and their interpreters in owner-controlled
   paths under `$HOME` (such as `~/.local/bin` or a Hermes venv) or standard
   system paths (`/usr/bin`, `/usr/lib`) with no group-writable parent
   directories; paths under `/usr/local`, `/opt`, `/snap`, or
   `/etc/alternatives` are rejected under unmapped-root namespaces.

See [Supervision](docs/OPERATIONS.md#supervision).

---

## AnswerLoop

**AnswerLoop** is an optional multi-step answer-preparation loop
(`Pitch` -> `Select` -> `Sharpen` -> `Select`) that refines candidate drafts and
commits one winning answer for submission.

- **Off by default:** when never enabled, Answer stays native single-shot with
  zero extra inference calls and zero AnswerLoop SQLite writes.
- **Clean disable:** disabling a previously enabled loop retires unsent winners
  and lets retained loop material expire cleanly.
- **Resilient mid-run execution:** once admitted, intra-run Pitch/Sharpen/Select
  slots keep progressing across transient upstream MinePOA blips, while run
  admission and final submission stay strictly gated on fresh `/challenge` and
  verified `/identity` permits.
- **Preview first** (read-only against `state.sqlite3`, never submits to MinePOA):
  ```sh
  agmi simulate answer --operation ID --pitch-count 2 --max-sharpen-rounds 1            # dry run
  agmi simulate answer --operation ID --pitch-count 2 --max-sharpen-rounds 1 --confirm  # runs your models
  agmi simulate answer --epochs 160-165 --confirm                                       # batch replay
  ```
- **Opt in for live epochs:** enable `[capabilities.answer.preparation.answer_loop]`
  in `config.toml` (see [examples/config.toml](examples/config.toml)).

---

## Operate

| Question | Command |
| --- | --- |
| What is each lane doing? | `agmi status` (or `agmi status --watch`) |
| Quick 1-screen health verdict? | `agmi health --summary` (or `agmi health`) |
| Should I wait or intervene? | `agmi doctor` |
| Triage or acknowledge old unknowns? | `agmi recover triage` / `agmi recover ack` |
| What was recorded for an epoch? | `agmi epoch` (or `agmi epoch --work-epoch N`) |
| Inspect or prune old managed releases? | `agmi releases list` / `agmi releases prune --keep 3 --dry-run` |
| Preview AnswerLoop on a past answer? | `agmi simulate answer --operation ID` |

- **Automation / Agents:** pass `--json` (schema `agmi.cli.v1`) and discover
  commands with `agmi --json commands`. Always check `data.next_actions[].disposition`
  and obtain approval before `authorization_required` actions.
- **Safety:** `agmi pause` halts new local inference and submissions while
  allowing reconciliation reads to continue. Lost responses are recorded as
  `unknown` and never silently replayed; inspect them with `agmi doctor` or
  `agmi recover inspect` instead of resetting the journal.

---

## Updates

On a managed Linux installation:

```sh
agmi update --check              # check for a newer release
agmi update --drain-seconds 600  # wait for active AnswerLoop runs, then upgrade
agmi update                      # verify, convert journal if needed, restore prior state
agmi update --migrate            # optional: stay stopped and boot-disabled for maintenance
```

- **Ed25519-authenticated updates & rollback-safe `v0.4.4 <-> v0.5.0`:**
  `v0.5.0` stays on journal format 5 with zero schema migration and verifies a
  pure RFC 8032 Ed25519 signature (`SHA256SUMS.sig`) on every remote release
  discovery before parsing manifests or downloading archives. Pre-signing
  `v0.4.4` hosts do not verify `SHA256SUMS.sig` on a first network upgrade;
  bootstrap them from independently verified assets via
  `agmi update --binary <staged> --sha256 <digest> --drain-seconds 300`.
  `--drain-seconds` waits for active AnswerLoop runs to finish cleanly before
  restarting the controller.
- **Plain `agmi update` handles journal upgrades** (e.g., v0.3.2 format 4 ->
  format 5): it stops cleanly, runs a policy-preserving conversion, and restores
  your prior service, timer, boot, and pause intent. Ordinary upgrades do not
  need `--migrate`.
- **Roll-forward only:** converting to journal format 5 cannot downgrade back to
  an older journal format.
- **Preserved:** account, credentials, config, guidance, and history.
- **`omp` users:** upgrade standalone `omp` to `>= 19.3.0`; no extension is needed.
- **Standalone installs:** stop the foreground controller, run `agmi pause`,
  re-run your chosen install command, run `agmi config migrate preview` and
  `agmi config migrate apply --expected-token <TOKEN>` when crossing a journal
  format boundary (see `agmi config migrate preview --help`), then
  `agmi resume`.

[Update & recovery guide](docs/OPERATIONS.md#stable-release-updates).

---

[Operating guide](docs/OPERATIONS.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

*Experimental network; no earnings guarantees.*
