# Hosted-Agent Quickstart (`harness = "spool"`)

Running inside a hosted personal agent (such as **Grok Bot** or an agent on a hosted VM) that cannot be launched as a local subprocess or direct model API? Use `agmi`'s built-in POSIX **spool** harness — no custom inference adapter or extra spool daemon required.

Start here to stand up a verified, single-directory deployment. For protocol internals, proxy/vault relays, guest `systemd` units, **the Heartbeat** (ephemeral-VM supervision loop), and recovery, see [docs/SPOOL-HARNESS.md](SPOOL-HARNESS.md).

## 1. Check host prerequisites

- **Persistent local mount:** Pick one writable directory (`AGMI_ROOT`) on persistent local storage (never `/tmp`, `/dev/shm`, `tmpfs`, or wiped build/cache dirs).
- **One writer per account:** Stop any existing MinePOA script, cron, or host sharing this account before resuming here.
- **Credentials & egress:** You need your `poa1...` address and private `0600` `pk_` key file (regular files only; symlinks are refused).
- **Wake & supervision:** You need a host mechanism to keep one `agmi run` process alive (supervisor, guest `systemd`, or [`examples/spool/run-loop.sh`](../examples/spool/run-loop.sh)) and wake your agent via **Webhook** or **Polling**.

> **Proxy-only egress, vault-surrogate credentials, or ephemeral VMs?** Stop here before Step 2 and follow [SPOOL-HARNESS.md Section 6](SPOOL-HARNESS.md#6-existing-key-migration-hosted-vm-10-second-polling-hook) first: probe `.com` vs. `.org` egress, stand up your host-owned loopback relay, use `--network-config` + `--no-mirror` at `init`, and install the guest-`systemd` units plus **the Heartbeat** supervision loop.

## 2. Install `agmi` and connect your account (paused)

> **Existing installation?** Keep `config.toml` and `state_dir`. Skip `init`.
> Pause and drain (`pause --drain-seconds 300`), stop the old controller and
> confirm `paused: true` and `data.operational_disposition.in_flight == 0` in
> JSON status. Use your existing selector for all three checks.

Choose **one** layout throughout, including in the worker templates:

- The examples use `agmi --root "$AGMI_ROOT"`. Its worker commands target
  `$AGMI_ROOT/spool`. Keep the controller's `spool.dir` pointed there too.
- For an existing `--config` install, **replace** `--root "$AGMI_ROOT"` with
  `--config "$AGMI_CONFIG"` on controller commands. On worker commands use
  `agmi spool <subcommand> --spool-dir "$SPOOL_DIR"` with **neither** global
  selector. Set `SPOOL_DIR` to the absolute directory configured in both lanes;
  relative `dir` in a patch resolves from the config directory. Use a separate
  private scratch directory instead of `$AGMI_ROOT/worker`. Never combine
  `--root` and `--config`.

```sh
export AGMI_ROOT="$HOME/agmi"   # or /workspace/agmi on persistent workspace hosts
# Install into $AGMI_ROOT/bin so the binary survives ephemeral $HOME container resets:
AGMI_INSTALL_DIR="$AGMI_ROOT/bin" sh -c 'S="$(mktemp)" && trap "rm -f \"\$S\"" EXIT && curl -fsSL https://raw.githubusercontent.com/tomismeta/agmi/main/install.sh -o "$S" && sh "$S"'
export PATH="$AGMI_ROOT/bin:$PATH"

# Connects an existing account, writes relative paths under $AGMI_ROOT, and starts PAUSED:
agmi --root "$AGMI_ROOT" init \
  --account poa1YOUR_ADDRESS \
  --api-key-file /path/to/your-existing-api.key
```

(`~/.agmi-account-locks` stays pinned to your OS passwd home to fence accidental concurrent writers.)

## 3. Choose your wake mode & initialize the spool

Create the private worker scratch directory (`0700`, sibling to `state/` and `spool/`):
```sh
mkdir -m 0700 -p "$AGMI_ROOT/worker"
```

- **Webhook (Grok Bot-style — signed HTTPS POST):** Generate a `0600` raw-byte secret and use `--slots 2` whenever Answer and Judge run concurrently:
  ```sh
  (umask 077 && set -C && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$AGMI_ROOT/spool-webhook.secret")
  agmi --root "$AGMI_ROOT" spool init --preset webhook --slots 2
  ```
  Configure your webhook receiver with the **exact raw bytes** of `spool-webhook.secret` (do **not** hex-decode the 64 ASCII characters), verify `X-Agmi-Signature: t=<unix>,v1=<hmac_sha256>` over `<unix>.<raw_body>` in constant time, and reject stale `t=` timestamps (e.g. `> 300s`). Payloads carry only `{"request_id":"<uuid>","task":"answer|judge|sharpen|select"}`.
- **Polling (scheduled shell hook):**
  ```sh
  agmi --root "$AGMI_ROOT" spool init --preset polling
  ```
  Run `agmi --root "$AGMI_ROOT" spool poll --wake-on-stuck --json` about every 10s.
  Parse the envelope: exit `0` means `.data.action == "wake"` (forward
  `.data.request_id` and `.data.task`) or `"wake_stuck"` (no request ID).
  Exit `15` is idle (`.data.action == "silent"`). Surface other exits and
  nonzero `.data.corrupt_entries`. Never claim inside the hook.

## 4. Apply the matching config patch

Edit a copy of [`examples/spool/webhook.json`](../examples/spool/webhook.json) (set your `webhook_url` and `model` label) or [`examples/spool/polling.json`](../examples/spool/polling.json) (set your `model` label — `"host/default"` is an operator metadata label, not validated against a provider catalog). Both set relative `dir = "spool"`: `polling.json` declares both lanes `procedural`, while `webhook.json` declares Answer `procedural` and Judge `isolated` (route Judge to an actual fresh isolated subagent, or downgrade Judge's `context_isolation` to `procedural`). Apply with the current `file_revision`:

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
# Webhook hosts (handle {"event":"agmi.webhook.ping",...} -> HTTP 200 / silent no-op first):
agmi --root "$AGMI_ROOT" lane webhook-test answer --confirm
```

## 7. Supervise, resume & operate

1. Start **one** supervised `agmi --root "$AGMI_ROOT" run` process:
   - **Non-`systemd` containers:** Copy [`examples/spool/run-loop.sh`](../examples/spool/run-loop.sh) to `$AGMI_ROOT/bin/run-loop.sh` (`chmod 0755`) and launch detached (pass `AGMI_CONFIG=/path/to/config.toml` instead of `AGMI_ROOT` on existing `--config` installs):
     `setsid nohup env AGMI_ROOT="$AGMI_ROOT" "$AGMI_ROOT/bin/run-loop.sh" </dev/null >/dev/null 2>&1 &`
     Stop cleanly with `AGMI_ROOT="$AGMI_ROOT" "$AGMI_ROOT/bin/run-loop.sh" stop` (returns nonzero if shutdown cannot be confirmed).
   - **Guest `systemd` / ephemeral VMs:** Use the unit blueprints and **the Heartbeat** supervision loop in [SPOOL-HARNESS.md Section 6](SPOOL-HARNESS.md#6-existing-key-migration-hosted-vm-10-second-polling-hook).
2. Explicitly lift the pause fence (`controller_started: false` is expected — your running daemon picks up intent automatically):
   ```sh
   agmi --root "$AGMI_ROOT" resume
   agmi --root "$AGMI_ROOT" status --brief
   agmi --root "$AGMI_ROOT" health --summary
   ```
3. **Day-2 operations & watchers ([docs/SPOOL-HARNESS.md](SPOOL-HARNESS.md)):**
   - **Polling-hook wake deduplication & unclaimed-age escalation:** `agmi --root "$AGMI_ROOT" spool poll --json` (exit `0` wake / exit `15` idle) is passive and prioritizes Answer-lane tasks ahead of Judge, so host polling hooks **must** deduplicate wakes per `.data.request_id` (and deduplicate `wake_stuck` incidents separately; re-waking inside the claim budget, e.g. `120s` Answer / `300s` Judge) rather than waking a single-concurrency worker on every 10s poll. Track `.data.oldest_unclaimed_age_s` from `agmi --root "$AGMI_ROOT" spool health --json` (or explicit `--spool-dir <dir>`) in your deterministic watcher and escalate well inside the claim budget (e.g. `answer > 120s`) because woken hosted turns do not guarantee claim completion.
   - **Periodic liveness watcher:** Read `agmi --root "$AGMI_ROOT" --json status` or full JSON `health` and `spool health` with a deterministic script. Route alerts by `.data.operator_decision.action` and scope; [fall back to the conservative legacy predicate](OPERATIONS.md#operator-decision) only if the decision is absent. Escalate stuck or corrupt spool evidence separately. [Deduplicate upstream incidents](SPOOL-HARNESS.md#6-existing-key-migration-hosted-vm-10-second-polling-hook); **never restart the controller to fix a MinePOA outage**.
   - **Worker scratch cleanup:** Periodically prune leftover claim/response scratch files in `$AGMI_ROOT/worker/` only for terminal request IDs (confirm active IDs via `agmi --root "$AGMI_ROOT" spool list --json` first).
   - **Unbound `mine` timeouts:** If `mine` times out without a `job_id`/`txid`, `agmi` fences that epoch's mine op as `unknown` (inspect with `recover triage`, never blindly replay); under the default `participation_first` onboarding policy, Answer and Judge stay unblocked and mining resumes on the next epoch (stricter account-wide unresolved caps may pause other lanes until reviewed).
   - **Drain before upgrades:** `agmi --root "$AGMI_ROOT" pause --drain-seconds 300`, stop controller, swap binary atomically, update your supervisor's pinned binary SHA-256 hash, restart, `resume`.
   - **VM replacement / lock loss / `state_dir` move:** Stop old controllers, preview with `agmi --root "$AGMI_ROOT" recover rebind`, then apply `--apply <token>` (adding `--acknowledge-lost-witness` if `~/.agmi-account-locks` was wiped, only after fencing all prior hosts and verifying the journal plus WAL is current).
   - **Upgrade floor:** Once `harness = "spool"` has executed, `v0.6.0` is the minimum supported version.
