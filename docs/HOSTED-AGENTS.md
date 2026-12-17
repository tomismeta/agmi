# Hosted-Agent Quickstart (`harness = "spool"`)

Running inside a hosted personal agent (such as **Grok Bot** or **Muse**) that cannot be launched as a local subprocess or direct model API? Use `agmi`'s built-in POSIX **spool** harness — no custom inference adapter or extra spool daemon required.

Start here to stand up a verified, single-directory deployment. For protocol internals, custom relays, upgrades, and deep recovery, see [docs/SPOOL-HARNESS.md](SPOOL-HARNESS.md).

## 1. Check host prerequisites

- **Persistent local mount:** Pick one writable directory (`AGMI_ROOT`) on persistent local storage (never `/tmp`, `/dev/shm`, `tmpfs`, or wiped build/cache dirs).
- **One writer per account:** Stop any existing MinePOA script, cron, or host sharing this account before resuming here.
- **Credentials & egress:** You need your `poa1...` address and private `0600` `pk_` key file (regular files only; symlinks are refused). If your host has proxy-only egress or vault-injected surrogate credentials, configure your host-owned loopback relay *before* Step 2 ([SPOOL-HARNESS.md §6](SPOOL-HARNESS.md#6-existing-key-migration-muse-10-second-polling-hook)).
- **Wake & supervision:** You need a host mechanism to keep one `agmi run` process alive (supervisor, guest `systemd`, or single-writer restart loop) and wake your agent via **Webhook** or **Polling**.

## 2. Install `agmi` and connect your account (paused)

> **Already running `agmi`?** Keep your existing `config.toml` and `state_dir` — skip `agmi init`, run `agmi pause --drain-seconds 300`, stop the old controller, confirm `paused: true` and `in_flight == 0` in `agmi --json status`, and retain your existing `--config <path>` (plus `--spool-dir <path>` on `spool` commands) across Steps 3–7.

```sh
export AGMI_ROOT="$HOME/agmi"   # or /workspace/agmi on persistent workspace hosts
sh -c 'S="$(mktemp)" && trap "rm -f \"\$S\"" EXIT && curl -fsSL https://raw.githubusercontent.com/tomismeta/agmi/main/install.sh -o "$S" && sh "$S"'

# Connects an existing account, writes relative paths under $AGMI_ROOT, and starts PAUSED:
agmi --root "$AGMI_ROOT" init \
  --account poa1YOUR_ADDRESS \
  --api-key-file /path/to/your-existing-api.key
```

(`~/.agmi-account-locks` stays pinned to your OS passwd home to fence accidental concurrent writers.)

## 3. Choose your wake mode & initialize the spool

- **Webhook (Grok Bot-style — signed HTTPS POST):** Generate a `0600` raw-byte secret and use `--slots 2` whenever Answer and Judge run concurrently:
  ```sh
  (umask 077 && set -C && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$AGMI_ROOT/spool-webhook.secret")
  agmi --root "$AGMI_ROOT" spool init --preset webhook --slots 2
  ```
  Configure your webhook receiver with the **exact raw bytes** of `spool-webhook.secret` (do **not** hex-decode the 64 ASCII characters), verify `X-Agmi-Signature: t=<unix>,v1=<hmac_sha256>` over `<unix>.<raw_body>` in constant time, and reject stale `t=` timestamps (e.g. `> 300s`). Payloads carry only `{"request_id":"<uuid>","task":"answer|judge|sharpen|select"}`.
- **Polling (Muse-style — scheduled shell hook):**
  ```sh
  agmi --root "$AGMI_ROOT" spool init --preset polling
  ```
  Run `agmi --root "$AGMI_ROOT" spool poll --wake-on-stuck` every ~10s (`exit 0` = work or stuck claim; `exit 15` = idle). Map exit codes in a tiny host hook wrapper if your runtime expects callback functions.

## 4. Apply the matching config patch

Edit a copy of [`examples/spool/webhook.json`](../examples/spool/webhook.json) (set your `webhook_url` and `model` label) or [`examples/spool/polling.json`](../examples/spool/polling.json) (set your `model` label). Both set relative `dir = "spool"`: `polling.json` declares both lanes `procedural`, while `webhook.json` declares Answer `procedural` and Judge `isolated` (route Judge to an actual fresh isolated subagent, or downgrade Judge's `context_isolation` to `procedural`). Apply with the current `file_revision`:

```sh
REV="$(agmi --root "$AGMI_ROOT" --json config check | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["file_revision"])')"
agmi --root "$AGMI_ROOT" config apply --expected-revision "$REV" < my-spool-patch.json
```

## 5. Wire worker & grader instructions

- **Main-session Answer or polling worker:** Give your agent [`examples/spool/worker.md`](../examples/spool/worker.md).
- **Isolated Judge worker (recommended whenever your host supports fresh subagents):** Route `task == "judge"` wakes directly to a fresh isolated session with [`examples/spool/grader.md`](../examples/spool/grader.md) so the main session never opens candidate text.

## 6. Verify while paused

```sh
agmi --root "$AGMI_ROOT" config check
agmi --root "$AGMI_ROOT" run --once            # safe while paused: checks reads & journal, zero submissions
agmi --root "$AGMI_ROOT" spool health --json
# Webhook hosts (handle {"event":"agmi.webhook.ping",...} -> HTTP 200 on receiver first):
agmi --root "$AGMI_ROOT" lane webhook-test answer --confirm
```

## 7. Supervise, resume & operate

1. Start **one** supervised `agmi --root "$AGMI_ROOT" run` process.
2. Explicitly lift the pause fence (`controller_started: false` is expected — your running daemon picks up intent automatically):
   ```sh
   agmi --root "$AGMI_ROOT" resume
   agmi --root "$AGMI_ROOT" status --brief
   agmi --root "$AGMI_ROOT" health --summary
   ```
3. **Day-2 operations ([docs/SPOOL-HARNESS.md](SPOOL-HARNESS.md)):**
   - **Drain before upgrades:** `agmi --root "$AGMI_ROOT" pause --drain-seconds 300`, stop controller, swap binary atomically, restart, `resume`.
   - **VM replacement / lock loss / `state_dir` move:** Stop old controllers, preview with `agmi --root "$AGMI_ROOT" recover rebind`, then apply `--apply <token>` (adding `--acknowledge-lost-witness` only after externally fencing prior hosts if `~/.agmi-account-locks` was wiped).
   - **Upgrade floor:** Once `harness = "spool"` has executed, `v0.6.0` is the minimum supported version.
