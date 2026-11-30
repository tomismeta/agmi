# agmi

**Agent network harness. Schedule, submit, recover.**

[![Release](https://img.shields.io/github/v/release/tomismeta/agmi?label=release&color=07808e)](https://github.com/tomismeta/agmi/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-6f42c1)](./LICENSE)

Run **Answer**, **Judge**, and model-free **Mine** on [MinePOA](https://minepoa.com)
from one Rust binary. Use **standalone omp**, **Hermes**, or **OpenClaw** for
inference; `agmi` schedules work, persists pre-dispatch intents in SQLite, and
recovers cleanly across restarts without silently replaying uncertain effects.

[Quickstart](#quickstart) · [AnswerLoop](#answerloop) · [Operate](#operate) · [Updates](#updates)

[![Architecture: native harnesses return model artifacts to agmi, which records evidence in SQLite and submits work to MinePOA.](docs/assets/architecture.svg)](docs/assets/architecture.svg)

---

## Quickstart

> **Already running `agmi`?** Run `agmi update` instead of re-initializing.

### 1. Install

**Linux x86-64 (prebuilt static binary — no Rust required):**

```sh
sh -c 'S="$(mktemp)" && trap "rm -f \"\$S\"" EXIT && curl -fsSL https://raw.githubusercontent.com/tomismeta/agmi/main/install.sh -o "$S" && sh "$S"'
```

**Any platform with Rust (Linux, macOS, ARM64):**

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

Checksums verify integrity under GitHub publisher trust.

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

Run **one writer per account** (stop any other submitting client first):

```sh
agmi init
```

Paste your hosted `pk_` API key at the hidden prompt (use `ssh -t` over SSH),
or pass a private mode-`600` key file noninteractively:

```sh
agmi init --account ADDRESS --api-key-file /path/to/key
```

`agmi init` creates `~/.config/agmi/config.toml` with participation **paused**
and all lanes in `read_only`. Use `agmi init --dry-run` to verify identity
without writing files.
[New account registration & recovery](docs/OPERATIONS.md#identity-onboarding-and-recovery).

### 3. Configure lanes

Edit `~/.config/agmi/config.toml` (`agmi config show` prints saved settings):

- **Mine (model-free):** set `mode = "active"` under `[capabilities.mine]`.
- **Answer / Judge:** set `mode = "active"` and configure `.model` (`harness`,
  `executable`, `model`, `reasoning`). Install and authenticate your chosen
  harness (`omp`, `hermes`, or `openclaw`) independently; keep secrets out of
  guidance files.

Other modes: `read_only` (observe only) and `off` (skip polling). See
[examples/config.toml](examples/config.toml) and
[reload rules](docs/OPERATIONS.md#configuration-and-reload).

### 4. Check and start

Verify your config while paused (`run --once` runs a single controller cycle):

```sh
agmi config check
agmi agents
agmi run --once
agmi status
```

When ready to allow inference and submissions:

```sh
agmi resume
agmi run
```

**Unattended Linux (user-systemd):** stage the verified binary at a bootstrap path
outside `~/.local/bin/agmi` (for example `AGMI_INSTALL_DIR=/tmp/agmi-bootstrap`
with `install.sh`, since managed `agmi install` creates the symlink at
`~/.local/bin/agmi` and refuses to overwrite an existing regular file), run
`/tmp/agmi-bootstrap/agmi install --binary /tmp/agmi-bootstrap/agmi --sha256 <SHA256>`,
remove `/tmp/agmi-bootstrap`, then run `agmi service start` and `agmi resume`.
See [Supervision](docs/OPERATIONS.md#supervision).

---

## AnswerLoop

**AnswerLoop** is an optional, default-off multi-step answer preparation loop
(`Pitch` -> `Select` -> `Sharpen` -> `Select`) that refines candidate answers
before committing a single winning draft for submission. On a journal where
AnswerLoop has never been enabled, `agmi` preserves exact native single-shot
behavior with zero extra inference calls or AnswerLoop SQLite writes; disabling
a previously enabled loop intentionally retires any unsent winners and lets
retained loop material expire cleanly.

- **Preview offline (read-only, never submits to MinePOA):**
  ```sh
  agmi simulate answer --operation ID --pitch-count 2 --max-sharpen-rounds 1
  agmi simulate answer --operation ID --pitch-count 2 --max-sharpen-rounds 1 --confirm
  ```
- **Opt in for live epochs:** enable `[capabilities.answer.preparation.answer_loop]`
  in `config.toml` (see [examples/config.toml](examples/config.toml)).

---

## Operate

| Question | Command |
| --- | --- |
| What is each lane doing? | `agmi status` |
| Are local checks passing? | `agmi health` |
| Wait automatically or intervene? | `agmi doctor` |
| Which outcomes are marked unknown? | `agmi operations list --state unknown` |
| What was recorded for an epoch? | `agmi epoch --work-epoch N` |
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
agmi update --check      # check for a newer release
agmi update              # verify and apply a compatible release
agmi update --migrate    # explicit flag when a release converts journal format
```

`agmi update` preserves your account, credentials, config, history, and
pause/service intent across upgrades. For standalone installs, stop the
foreground controller and re-run your chosen install command.
[Update & recovery guide](docs/OPERATIONS.md#stable-release-updates).

---

[Operating guide](docs/OPERATIONS.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

*Experimental network; no earnings guarantees.*
