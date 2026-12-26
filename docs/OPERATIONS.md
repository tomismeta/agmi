# Operations reference

[Quickstart](../README.md) · [Architecture](../ARCHITECTURE.md) · [Security](../SECURITY.md)

## Agent administration

Use `--json` for versioned responses; inspect the exit status and any returned envelope. Diagnostics can return evidence on stdout even with a nonzero exit. `commands` describes effects and private outputs. The examples below use the default configuration; commands supporting custom configuration accept `--config PATH`. Managed `update` resolves the canonical configuration itself and rejects `--config`, even when it names that same file.

Suggested command actions carry the selected configuration's absolute path, so an agent may change working directory without changing accounts. `authorization_required` is not permission: never execute a mutating suggestion merely because it was returned. The default CLI and installed-service path is `~/.config/agmi/config.toml`, independent of `XDG_CONFIG_HOME`; another `--config` needs separate foreground supervision.

CLI and installer defaults follow process `HOME`; the systemd unit resolves `%h` from the service account. Do not override `HOME` when administering that installed service. An overridden home is a separate CLI/installer context, not a supported way to relocate the unit's configuration.

```sh
agmi --json config schema
agmi --json config show
# FILE_REVISION is data.file_revision from config show or config check.
printf '%s\n' '{"capabilities":{"answer":{"participation":{"mode":"participation_first","uncertainty_grace_seconds":300}}}}' |
  agmi --json config apply --expected-revision "$FILE_REVISION" --dry-run
# Remove --dry-run to save the validated patch.
agmi --json status
agmi --json reads
agmi --json operations list --outstanding --limit 20
agmi --json operations list --state unknown --limit 20
agmi --json recover grants --limit 20
```

`config apply` accepts a bounded nested JSON merge patch on stdin. All settings—including models, harnesses, reasoning, capability modes, guidance references, deadlines and participation policy—use this path. Null removes a field; the resulting configuration must validate. Updates are atomic and compare the expected file revision under a shared CLI lock. Initialized account/state boundaries cannot be changed. TOML is canonicalized; comments and formatting are not retained. External editors that ignore this lock are outside its concurrency guarantee.

Saved `config apply` patches also take the account admission gate. A change to strict/off therefore serializes with the final dispatch check; it may wait for an in-flight bounded request and cannot retract that request. Dry-run validates a snapshot without acquiring this gate.

Compare like revisions. The **build** identifies executable code. Only
`file_revision` (the saved TOML bytes) authorizes a config edit. The **effective**
revision covers validated inputs, including guidance. The **accepted lane config**
revision identifies a lane snapshot, not the whole file or build. Compare
`agmi --json config check` → `.data.effective_revision` (alias `revision`) with
`agmi --json status` → `.data.effective_runtime.revision` for the same account.
A mismatch or missing runtime report does not establish application. A match is
last-reported agreement, not proof of what a particular model call consumed:
`runtime_application=unverified`. Neither `status` nor `health` rereads private
guidance to attest it.

`config show` does not read private guidance; `config check` validates it. A
conflict names the failed flag and current token. Reread revisions after a conflict
or I/O error and review before retrying. Invalid edits do not partially apply.
`config state-path` uses a JSON envelope with `--json` and plain text otherwise.
`build-info --manifest` is the explicit raw installer-manifest exception.

`status.work.<kind>.wait` and each `operations list` row expose elapsed generation, unsent-since-capture, queued and unresolved-effect ages with their retained start timestamps. Ages apply only to the current phase; missing, pruned or invalid timing evidence is `null`, never reconstructed from the latest poll time. Retry states do not report an unsent-since-capture age: that interval can include an earlier submission and queue wait. Read these alongside `status.work.reason` and `next_action`: a current cause does not explain every second of historical elapsed time.

```sh
agmi --json guidance show --kind answer
# Use config_file_revision and guidance_revision from that private response.
agmi --json guidance set --kind answer \
  --expected-config-revision "$FILE_REVISION" \
  --expected-revision "$GUIDANCE_REVISION" < answer-guidance.txt
```

Guidance commands read/write private UTF-8 content, not model instructions in argv. An unconfigured route can create its conventional guidance file; `missing` is a create-only revision token. Guidance updates reload without restarting. Do not forward private guidance or `recover inspect` output. Operation and grant lists expose sanitized, bounded pages; use `next_before` as the next `--before` cursor. No administration command above calls a model or submits MinePOA work.

`reads` reports current identity, lane discovery, assignment and operation-binding read state without making requests. The view is bounded to 256 rows with `reads_truncated`; identity/discovery are prioritized, and retired binding history remains durable but is not presented as current. Human output groups idle historical job/receipt reads by default (`--all` lists every row; `--json` always emits the complete bounded array). Local retry clocks, same-resource minima and `shared_not_before` remain distinct. `status.data.work` explains each lane's phase, canonical admission decision and next action; a deadline is not permission or a recovery promise. Heartbeat, useful progress and current-epoch answer evidence remain separate. `logs` prints operation-scoped events with `#<operation_id>` inline and preserves additive `operation_id` in JSON.

For interrupted registration, see [identity onboarding and recovery](#identity-onboarding-and-recovery).

## Operator decision

Run `agmi health --summary` for the headline. `status` (including `--brief` and
`--watch`), `health` (including `--summary`) and `doctor` expose the same decision
shape in `agmi.cli.v1`. Checks differ by command; use the decision on that report.

| `.data.operator_decision` | Meaning |
|---|---|
| `action` | Highest applicable priority: `act` > `review` > `wait` > `monitor` > `none`. |
| `scope` | `controller`, `account`, `answer`, `judge`, `mine` or `unknown`. Use the cited assignment or operation to narrow a lane finding. |
| `reason` | Stable diagnostic code for the selected finding. |
| `next_at` | Unix seconds for the next evidenced step, or `null` when no time is established. Not a completion promise or permission to dispatch. |

- **ACT** — address a known blocker. Inspect `next_actions[].disposition` and obtain authorization for changes.
- **REVIEW** — inspect the named risk or uncertainty. Do not assume an entire lane is down.
- **WAIT** — a bounded automatic step is evidenced. Recheck at the stated time or after the in-flight observation; escalate if the wait outlasts its evidence.
- **MONITOR** — watch for the indicated event. Reassess if evidence stays stale, the issue persists or a work deadline is threatened. Do not infer automatic recovery from a recent heartbeat.
- **CLEAR** (`none`) — no operator action indicated. This does not establish remote finality or erase history.

**Legacy watchers:** Prefer `operator_decision` whenever present. On older
binaries such as `v0.6.0`, read full JSON `status` or `health`. The conservative
`operator_action_required` predicate is `intervention.status == "operator_required" || intervention.status == "undetermined"`.
If the boolean is absent, check **both** statuses; if neither field is available,
treat the evidence as unknown. It is not an alias for ACT. Neither `healthy=false`
nor an exit code alone means an operator must restart the controller.

### Command exit codes

`agmi --json commands` exposes `output_contract.exit_codes`. Invalid arguments
normally exit `2`; execution failures normally exit `1`. Read the envelope even
on an unsuccessful check.

| Command | Exit contract |
|---|---|
| `health`, `health --summary` | `0` operationally clear under selected checks; `1` unhealthy, including degraded, blocked or missing required evidence. |
| `health --managed-exit` | Also `3` for a proven bounded wait (`timed_wait` or `active_in_flight`) with no independent failure. The managed unit accepts `0` and `3`; this does not turn a wait into healthy evidence. |
| `doctor` | `0` only for a verified unattended path without repair scan/application failure; otherwise `1`, even if some repairs applied. |
| `status`, `reads`, `commands` | `0` when the requested report succeeds, not a health verdict. |
| `epoch` | Local evidence may include unknowns and exit `0`. A failed `--refresh` exits `1` even if some evidence was retained. |
| `spool poll` | `0` wake (including requested stuck alerts), `15` idle. [Other spool exits](SPOOL-HARNESS.md#4-agmi-spool-subcommands--exit-codes). |

## Operator telemetry

- **Identity:** `components.api.identity.read_availability` describes recent
  read evidence. `credential_validity` and `credential_checked_at` describe
  the last on-demand check, not an active permit. An idle account can report
  `verified` with `unknown` availability when that read becomes stale.
  These local reports do not probe the API.
- **Requests (`request_activity`, rolling 15m/1h):** `log` = logical demand;
  `join` = consumers sharing a dispatch; `disp` = dispatches; `att` = wire
  attempts, including fallback. `ok` = usable results, **of which** `chg`
  changed evidence. `restr` = restricted; `def` = deferred. Do not sum these
  as disjoint outcomes. `saturated` means counter overflow, not exhausted capacity.
  Judge inventory changes compare the same offset within ordinary or targeted
  reads, not consecutive pages. The first observation of a page counts as a change.
  `request_activity.restrictions`, when available, counts each restricted
  flight once: `server_minimum` takes precedence over `malformed_retry_after`,
  then `bare_429`. Only a valid minimum is a server-provided deadline.
- **Network windows** describe attempts and delivery per origin. `fallback_success`
  is a [logical request ratio](#operator-glossary), not the success rate of a
  mirror or the fraction of traffic sent there.
- **Read pressure** separates aggregate, origin and endpoint-class breakers.
  Closed means no breaker hold at that scope, not guaranteed admission. Background
  `X/Y` is in use versus the current concurrency limit. `next_probe_at` is the
  earliest probe eligibility, not a scheduled retry or promised recovery.
- **Schedule:** Use `agmi --json reads` for `.data.read_schedule`. It is not a
  top-level `status` field, even with `--verbose`. Scheduled-idle lanes can show
  `work.<lane>.observation_schedule`. Empty or unavailable schedules are omitted;
  stopped or mismatched controllers lose runtime telemetry. Compact output may
  omit detail. Missing evidence is not a zero counter or proof of idleness.
  Distinguish checkpoint poll cadence from `operation_backoff`, historical
  rechecks and mandatory server floors.
- **Counts:** Tracked work partitions into remote effects, model attempts and
  confirmed work (still pollable or settlement window closed). Disposition is
  a separate partition of the same population. Reviewable items, nonblocking
  remote effects, eligible follow-ups and active reads can overlap; do not add
  those views to either total. Samples are not totals.
- **Answer evidence:** Challenge observation, local draft, submission, receipt,
  checkpoint finality and published close settlement are different stages.
  `unknown_outcomes` counts attempts, not necessarily missed epochs.
  `lint=[crammed]` on the current/latest Answer is a non-gating naturalness
  advisory, not a rejection or jury grade. `slow_slot` means at least 90 seconds;
  `high_output_tokens` means at least 6,000 output tokens for a slot.
  `unknown_artifact` points to an uncertain slot, not a rejected candidate.
  Check `quality_telemetry.unknown_artifact_count` and the affected slot's
  `reason_code` (for example, `artifact_json_invalid`). Raw model output is private.

## Epoch evidence

```sh
agmi epoch
agmi epoch --recent 5
agmi --json epoch --work-epoch "$WORK_EPOCH" # --epoch aliases --work-epoch
agmi --json epoch --work-epoch "$WORK_EPOCH" --refresh # evidence-directed close discovery
agmi --json epoch --close-epoch "$CLOSE_EPOCH" --refresh
agmi --json epoch --work-epoch "$WORK_EPOCH" --close-epoch "$CLOSE_EPOCH" --refresh --raw
```

Bare `agmi epoch` defaults to the latest local work epoch; `--recent <N>` (`1..=20`) summarizes the latest distinct local work epochs without querying the network; passing both `--work-epoch` (or `--epoch`) and `--close-epoch` is useful when older work settles at a later close. The default is local-only, with 50 rows; `--limit 1..100` and `next_before`/`--before` paginate selected operation history. Counts describe that page and its coverage, not an inferred complete account history. Passed, failed, expired, pending-as-of-close and unknown remain distinct; jury alignment is not proof a local grade transaction settled.

`epoch --refresh` is a public network read plus a private report-cache write, without credentials, guidance or models. With `--close-epoch`, it refreshes that published close directly; without `--close-epoch`, it runs bounded evidence-directed discovery against up to four published close candidates for the selected work epoch, failing closed when discovery is ambiguous or incomplete and persisting failed probe retry floors. Unsupported/custom authorities refuse rather than query another network. Failed refreshes preserve each source's original last-good time and coverage and exit nonzero even when some positive evidence was retained. A local view may succeed with unknown outcomes. Reports never resolve journal uncertainty or authorize replay.

`--raw` additionally downloads a bounded close record to a private temporary file, verifies the publisher-index length/hash, then retains relevant facts. It can read up to 65 MiB beyond compact reports and take another 60 seconds. An exact account reward is a node-reported close amount, not independently verified payment or an allocation to answers/lanes. Explicit zero differs from a missing account entry. Aggregate expiry reports and absent rows cannot prove an individual answer failed or remains pending.

`--private` exposes private bindings, submitted content and actual captured novelty context; the retained last-eight-answer context is not a complete mechanism taxonomy. Keep that output private. Disposable mode-0600 caches live under owned `state_dir/reports`; only explicit refresh creates or replaces them. No recurring report poll, strategy change or new inference is introduced.



## Modes and effects

| Capability | `active` | `read_only` | `off` |
|---|---|---|---|
| `answer` | Observe, prepare and submit eligible answers | Observe/reconcile; no new model or submission | No new participation or ordinary polling; safety reconciliation continues |
| `judge` | Observe assignments, prepare judgments and submit | Observe/reconcile; no new model or submission | No new participation or ordinary polling; safety reconciliation continues |
| `mine` | Submit hosted attestation requests at configured cadence | Observe without invoking the mutating mine endpoint | No new participation or ordinary polling; safety reconciliation continues |

Set `capabilities.<lane>.mode` to choose each mode. Each lane has its own native controller; modes do not create additional runtimes or journal writers.

Off and pause do not abandon already possibly-sent work: allowlisted identity, job and receipt reads continue. Stop the runtime for strict no-network operation; local status/health remain offline. This safety-read contract replaces the earlier off=no-polling behavior.

**Local pause does not stop server-side auto-mining.** MinePOA may enable that after accepting an answer. A request already transmitted cannot be recalled. GET does not imply read-only: the hosted mine endpoint mutates network state.

## Configuration and reload

This source tree accepts one current configuration shape, without `schema_version`. Released v0.1.1 configuration and earlier per-lane files carrying that marker are not accepted by the normal reader; use [explicit migration](#atomic-capability-migration). Each `capabilities.answer`, `.judge` and `.mine` table owns `mode`, `timeouts`, `schedule` and `participation`. Answer/judge additionally own `model` and `preparation`; mining is model-free. Only shared identity read policy (`identity`) and shutdown policy (`runtime.shutdown_seconds`) remain outside the lanes.

Each lane's base schedule is 120-second polling, 120-second observation max age, 180-second retry, a 900-second exponential-backoff cap and 30-second deterministic staggering. Targeted preflight pacing stays clamped to half `observation_max_age_seconds`; ordinary background discovery anchors at `min(poll_seconds, max(1, observation_max_age_seconds / 2))` plus deterministic account spread within `min(jitter_seconds, observation_max_age_seconds / 4, observation_max_age_seconds - base - 2)` (60–90 seconds at defaults, re-anchored on application if a slow response overruns the launch deadline, while observation TTL remains `observation_max_age_seconds` and slow HTTP within `read_http_seconds` can still expire cached observations). New configs explicitly set discovery retry/backoff to 30/120 seconds and queued-job polling to 15 seconds initially, capped at 120 seconds. Existing files that omit these overrides retain base retry/backoff. The mining interval is 86400 seconds when `each_epoch` is false; new configs set `each_epoch = true`.

`schedule.observation_max_age_seconds` independently limits usable discovery evidence (default 120 seconds). It is not the HTTP request timeout. Targeted preflight pacing stays clamped to half this age (minimum one second), while ordinary background discovery adds deterministic spread within nominal freshness headroom (`min(jitter_seconds, max_age / 4, max_age - base - 2)`) and persists its durable deadline in SQLite (re-anchoring on application if a slow response overruns the launch deadline, with bounded residual clamping across restarts). Optional hot-reloadable controls: `runtime.coalesce_discovery` (defaults to `true` when omitted) coalesces simultaneous ordinary `/challenge` polls for Answer and Mine into one physical GET when identity, origin, authority, and `read_http_seconds` match (with phase-locked cadence when poll/max_age/jitter and effective `idle_extension_seconds` also match); `capabilities.<lane>.schedule.idle_extension_seconds` (`0..=15`) controls idle discovery relaxation: omitting it (`None`) enables both the legacy `<= 15s` idle extension and the transparent runtime-only `scheduled_idle` overlay on quiet active lanes (see [Operator telemetry](#operator-telemetry) for schedule visibility and revoked immediately on new work, causal wake, failure, or `now == wake_at`); explicitly setting `15` pins legacy `<= 15s` idle relaxation only (opting out of `scheduled_idle`); explicitly setting `0` disables idle relaxation live. Both fields are supported by `v0.7.0`; clear any explicit overrides via JSON `null` in `agmi config apply` before downgrading to `v0.6.0`. Server restrictions and failure backoff still take precedence; slow HTTP within `read_http_seconds` or an outage can still leave evidence stale without silently extending its validity. Each page retains its original completion time and expiry.

The mining interval starts with a new operation's first durable dispatch intent, not preparation. A draft discarded during fresh challenge validation does not consume the interval; a possibly-sent request does, including an unknown outcome. This local cadence survives restart, while safe retries of that same operation do not restart it. `each_epoch = true` instead limits new mining attempts to one per observed epoch; neither mode bypasses server-imposed request minima.

The latest completed mining operation remains visible in `status.work.mine` during the current epoch's scheduled wait. Health requires fresh matching epoch evidence; completion does not hide newer failed work or pending/uncertain work, or satisfy a new epoch or an already-due interval. For interval mining, `completion_valid_until` carries the deadline and health rechecks it at report time.

New completed mining records retain validated `ok` and unsigned `attested`, including zero. Operation pages label old absent evidence `not_recorded`, not zero. Completion/counts are node observations, never payment proof; evidence retained before a bookkeeping crash does not settle the operation.

Failures belong to identity, one lane's discovery, one assignment, or an operation's exact job/receipt binding revision. A slow or missing job does not impose local backoff on another job or lane. Rebinding retires the old read key; late completions cannot update the replacement binding's clocks or state. Genuine account/route/resource restrictions still constrain every applicable request.

Hot changes recompute local delay from the original failure time, never from reload time. They cannot shorten a retained server minimum or conservative legacy floor. Deterministic identity staggering is added after the local exponential cap; final waits can exceed the cap when staggering or a genuine restriction requires it. `0` disables staggering.
`reads` and operation evidence expose bounded error categories, never raw provider
messages or credentials. HTTP status and transport/body failure remain separate
evidence: an interrupted 503 body may be labeled `timeout`, not a proven halt.

| Category | Next action |
| --- | --- |
| Validated success (`200`) | Apply only the expected route evidence; for included Answer/Judge effects, poll the existing receipt until settled. |
| Valid queued acknowledgement (`202` or `duplicate_in_flight` with a usable job binding) | Poll that same job after its retained minimum; do not submit it again. |
| `halt_middleware`, `endpoint_halted`, `service_unavailable`, `bad_gateway`, `gateway_timeout`, `upstream_error` | Let scheduled read recovery proceed; inspect freshness and work deadlines. |
| `rate_limited`, `answer_global_ceiling`, `grade_queue_full` | Honor the retained retry floor; do not restart to bypass it. |
| `authentication_rejected`, `permission_denied` | Inspect credential configuration with `config check` and recorded endpoint evidence with `reads`; neither validates a credential remotely. Do not move credentials into a URL or register a replacement identity. A 403 alone does not prove an invalid key. |
| `redirect_refused`, `not_found`, `gone`, `request_rejected`, `upstream_rejected` | Inspect the configured network profile and operation evidence. A missing job or receipt is not proof a write failed. |
| Bound job `404` | Keep the original binding unresolved; allow scheduled polling. Inspect if stale or blocking, but do not treat a `404` as replay authority. |
| `invalid_json`, `body_interrupted`, `response_too_large`, `timeout`, `connect` | Preserve uncertainty and let the owning read's backoff run; escalate if evidence becomes stale or work overdue. |

The longest parseable `Retry-After` header (seconds or HTTP-date) and valid top-level JSON `retry_after_seconds` wins. An ambiguous bound `408` body is quarantined as outcome evidence, but its valid delay still applies. Complete JSON bodies that echo credentials or carry trailing data are discarded (`null`) while retaining sanitized contradiction metadata and valid top-level `retry_after_seconds`; unparseable, interrupted, or oversized bodies retain independent header evidence. A valid queued `202` minimum is resource-local, not a global pause. A stale completion can retain a genuine limit without changing the operation. Deadlines and reported minima larger than the journal can store saturate at its maximum instead of dropping the restriction.

An authenticated headerless `429` (no parseable `Retry-After` header) always applies a fixed, versioned 30-second local account cooldown anchored to the original observation—alongside any valid body `retry_after_seconds` minimum so a shorter body delay cannot suppress the 30-second local floor (effective deadline at least `observed_at + 30`). Displayed deadlines mean **retry no earlier than**, not “the service will recover then.” Free-form outage prose never supplies a recovery timestamp.

A `429` or `503` during a public Judge transaction lookup can defer that
transaction alone. A valid `Retry-After` survives a failed body read. This is
not an account cooldown and does not defer unrelated assignments.

For submissions, a complete, structurally valid JSON HTTP 429 refusal or a 503
with the exact halt middleware error on answer/judge submission permits retry
of retained work after backoff and fresh eligibility checks. This follows the upstream developer's pre-acceptance rejection contract;
it is not a general rule that all 4xx/5xx responses prove nonexecution.
Acceptance indicators or contradictory response fields prevent this shortcut.
Generic 503, 502/504, interrupted responses and timeouts remain uncertain.
Job/receipt lookup errors never establish rejection of the original submission.
A bound `408 job_expired` permits retry only when it contains the canonical
expiry fields and no processing or acceptance evidence. An incomplete expiry
does not disqualify a later clean result. Neither a wire-supplied internal code
nor repeated delay fields create a dispute without conflicting outcome evidence.
Contradictory expiry and its retry floor commit together with the original binding;
a later expiry alone cannot clear that dispute. Same-epoch answer retries
stop for that dispute, but authoritative job or receipt evidence can still
settle the original operation.
The current release uses journal format 5; older binaries cannot open format-5
journals directly and do not honor the retained dispute fence. Do not start an
older controller against this journal; roll forward to a compatible release.
Retained server minima still apply, including an earlier one-hour `Retry-After`;
maintenance prose or an expected server fix does not shorten them.

Accepted bound jobs can opt into a separate polling policy:

```toml
[capabilities.answer.schedule.queued_job_polling]
initial_seconds = 15
max_seconds = 120
```

Configure this separately for each lane. Both positive fields are required, with initial no greater than maximum. Intervals grow with queued-phase age; jitter stays within the local cap. Same-resource/server/legacy minima still win, and conversion to integer timestamps adds one conservative second. Missing phase evidence uses the cap. Omission preserves normal retry cadence. To disable answer's override, apply `{"capabilities":{"answer":{"schedule":{"queued_job_polling":null}}}}`. This affects bound-job reads, not write retries, receipt cadence or participation authorization.
Already-due jobs continue through bounded reconciliation batches without the normal poll sleep. Polling intervals are scheduling targets, not upper bounds on upstream response latency.

Each lane has independent `timeouts.http_seconds` and `read_http_seconds`; neither inherits the other's value. New configs set 120-second identity and lane reads, 90-second effect requests, and 600-second model attempts. Omitted fields still load as 90-second reads/effects and 300-second model attempts. Effectful mining GET uses the effect deadline. `capabilities.mine.schedule.each_epoch = true` replaces interval cadence with one explicit mining attempt per freshly observed epoch, whether answered or not. [MinePOA permits mining anytime](https://minepoa.com/go.md), but rewards require an answered epoch; local permission is not an earnings claim. Proven nonacceptance can retry captured work; uncertain mining is not repeatedly issued within that epoch.

Startup, polling and retries use deterministic identity-based staggering without peer coordination. Ready effects use the [served-in-round fairness policy](#configurable-uncertainty-policy), not fixed answer priority or a reservation for future work. Its successful-opportunity bound is not a wall-clock or upstream-availability guarantee.

One runtime and journal owner collect results. Each lane has one discovery/freshness pipeline and two reconciliation slots with its own due cursor. Answer and judge each have one independent native model task. Shared identity verification and account-effect admission each have one slot. Slow retained reads do not own the effect slot or consume another lane's reconciliation slots.

The selected effect retains account and lane admission guards through response bookkeeping. Gate-dependent preparation, abstention and native launch defer without inventing failures or another attempt; result collection and safety recovery remain live. Global pause can wait for an in-flight bounded effect; lane pause waits for its own lane, not a sibling's effect. After acknowledgement, new starts require current authorization. Neither acknowledgement nor local shutdown recalls transmitted requests.

Answer/judge `preparation` defaults to `retry_uncertain = false`, `max_attempts_per_work = 2` (finite values 1–8), and `max_uncertain_replacements_per_work = 1` (0–8). `while_blocked` defaults true for answer and false for judge. Explicit `max_attempts_per_work = "unbounded"` authorizes paced recurring attempts after conclusively finished unusable output while work remains eligible; it is not a monetary budget. Possibly-running same-work inference remains separately limited to the original unresolved launch plus the configured replacement allowance, and requires `retry_uncertain`. Proven nonexecution does not consume an inference attempt; age, restart and manual abandonment do not refund possible execution. Existing retry schedules remain binding. Preparing behind uncertainty never authorizes submission. Preflight and pending admission/revalidation waits consume the same original execution deadline and cannot renew it.

New configs explicitly enable `retry_uncertain` and `while_blocked` on Answer and Judge, with two attempts and at most one replacement for possibly-running inference per work item. An uncertain attempt may still incur a charge even when no usable result was captured.

`run --once` takes a finite entry-time plan: at most two entry-due recovery reads per lane, one model attempt per model lane and one effect per lane, with bounded discovery/freshness. It drains owned handles but does not wait for future grace/cadence deadlines, discover later grants or replenish completed work indefinitely. Ordinary `run` continues scheduling.
Both modes can call models and submit eligible work; neither is a diagnostic. The returned `run_mode` and `stopped` fields describe the finished invocation, not what it accomplished. `pause` and `resume` record local intent; neither starts a controller or recalls work already sent.

The runtime reloads model guidance and ordinary participation policy at safe boundaries. Invalid edits are reported without partially applying them. Account, chain, credential reference and state directory remain identity boundaries for existing state. Network profile changes additionally require a stopped, drained runtime; see below. A different account needs separate configuration/state. Model changes apply to new model calls; in-flight work retains its captured configuration. Pause and capability policy are rechecked before dispatch.

Valid lane-only reloads do not invalidate shared identity authority or another lane's observations. Diagnostics use captured effective lane revisions; they do not read guidance to reconstruct them or borrow desired settings when evidence is missing.

Configuration inspection shows references and model names, not credential values. `agents` reports configured routes; it does not claim they are authenticated or invoke a model.

`capabilities.judge.excluded_assignments = []` lists assignment transaction IDs. IDs must be 64 hexadecimal characters; matching ignores case. Exclusions reload and are checked before selection, abstention and admission. Only proven-unsent work is released; queued or possibly-sent work continues reconciling. A cooled or in-flight hydration candidate does not monopolize selection when another eligible assignment is available.

### Network profiles

[`defaults/network.toml`](../defaults/network.toml) centralizes shipped `base_url`, `chain`, `trusted_origins` and every API route under `[api]`, including `chain_path`. The binary embeds these defaults; editing the checkout file alone does not reconfigure an installed binary. Override runtime settings in `[network]` and typed relative route paths in `[network.api]`, or supply a profile to onboarding with `--network-config FILE`.

```toml
[network.api]
chain_path = "/chain/{chain}"
challenge = "/api/hosted/challenge"
job = "/api/job/{id}"
```

Omitted routes inherit shipped defaults. Templates are origin-relative paths, not arbitrary URLs; required placeholders are exact path segments (`{chain}`, `{address}` or `{id}` as appropriate). Methods, authentication requirements and effect classification remain fixed by endpoint type: changing a path cannot make mining read-only. All outbound HTTP clients share one rustls-only TLS 1.2+ HTTP/1.1 transport that ignores ambient proxy variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`), disables automatic redirects, disables transport retries, and enforces HTTPS for all non-loopback origins; stale pooled socket recovery is limited to one retry on eligible non-effect GET reads and never replays Mine GET, Answer/Judge POST, or registration POST.

**Adding an origin to `trusted_origins` explicitly authorizes delivering the hosted API key there.** Trust is not inferred merely from changing `base_url`. Use only an origin whose operator you trust with that credential; a profile is security-sensitive even when it contains no secret.

### Configurable origin fallback (`<config>.origins.toml`)

Delivery mirrors are configured separately from canonical backend identity (`network.base_url`) and credential authorization (`network.trusted_origins`) via a strict optional companion file (`<config>.origins.toml`, e.g., `~/.config/agmi/config.toml.origins.toml`; see [`examples/config.toml.origins.toml`](../examples/config.toml.origins.toml)). The companion is supported by `v0.7.0`. [Remove newer scheduling overrides](#configuration-and-reload) if reverting further to `v0.6.0`.

`doctor` distinguishes saved origin policy from last-reported delivery; neither
attests current application. A mirror is optional. Invalid policy is a controller
blocker (`origin_policy_invalid`), not a timed lane wait. Use `config check` with
the same account selector and have the owner restore or replace the companion.
JSON `null` on stdin to `config apply --origins` can remove even malformed bytes,
but only with **both** previously authorized `--expected-revision` and
`--expected-origins-revision` values. Ordinary `show`/`check` cannot supply them
when parsing fails. Do not guess tokens or treat removal as inspection.

- **Configurable fields:** `base_url` and `chain` (must match `config.toml`), `fallback_origins` (`0..=3` distinct origins explicitly present in `network.trusted_origins`), `max_attempts` (`N..=min(N+1, 5)`, default `N+1` with the extra slot strictly for stale pooled GET recovery), `connect_timeout_seconds` (`1..=15`, default `5`), `read_attempt_seconds` (`1..=60`, default `15`), and `sticky_seconds` (`0..=3600`, default `300`, `0` disables stickiness).
- **New installs vs. existing fleets:** `defaults/network.toml` remains `https://minepoa.com`-only so upgrading an existing host never silently widens credential trust. Fresh MinePOA onboarding (`agmi init`, `agmi config init`, `agmi identity create`) authorizes both official origins (`https://minepoa.com`, `https://minepoa.org`) and creates `<config>.origins.toml` by default (pass `--no-mirror` for primary-only). Existing hosts opt in explicitly with `agmi config apply --minepoa-mirror enable --expected-revision <rev> --expected-origins-revision missing` (or generic `agmi config apply --origins`). Back up `config.toml` and `<config>.origins.toml` together; `agmi doctor` warns if multiple trusted origins exist without a companion.
- **Safety boundaries:** Reads advance on connect failure, header timeout, or clean edge `502`/`503`/`504`/`520..=530` responses without `Retry-After`, body retry, halt, or malformed JSON evidence; `429` and `Retry-After` restrictions immediately veto concurrent secondary attempts across lanes. Effectful mutations (`Answer` POST, `Grade` POST, `Mine` GET) advance **only** on positively identified pre-send connector failures within valid dispatch cutoffs and never replay after potential delivery; `POST /register` stays pinned to the challenge origin, and public epoch reports intersect fallbacks strictly with official report replicas. Canonical `base_url`, SQLite restriction keys, and epoch cache provenance never change.

API route changes require stopped, drained state. Prepared work, retryable model attempts, unresolved operations and confirmed operations still awaiting finality block the change; pausing alone is insufficient, and a route edit cannot rebind old evidence. Restore `status.data.network_routing.bound_api` to reconcile under the recorded profile. Never discard unknowns to enable a new route. A permitted change clears stale identity/eligibility observations and invalidates old manual grants, including when first binding a custom profile to a legacy journal. Server retry floors remain. An initialized account's origin remains immutable even when drained. Trust-list edits must continue to authorize that origin; normal model, guidance and participation-policy hot reload remains unchanged.

Normal runtime and diagnostic readers require the current journal format. Before changing routes on an older journal, complete its supported explicit stopped migration under the recorded profile. Migration preserves uncertainty and retry evidence; it does not itself prove that routing is drained.

### Configurable uncertainty policy

Each lane has its own `capabilities.<lane>.participation` policy. `agmi init` and `agmi config init` save the fleet policy for new configurations and leave the lanes read-only: `participation_first` with `max_unresolved_operations = "unbounded"` on all three lanes. Existing files keep their policy; omitted modes load as `strict` and omitted caps load as four per lane. `agmi config schema` shows changed values as `onboarding_default` alongside the omitted-field `default`.

| `mode` | New work behind account-wide unresolved effects |
|---|---|
| `strict` | Wait for authoritative resolution |
| `participation_first` | With a numeric exposure cap, permit overlap after applicable uncertainty grace; with explicit `"unbounded"`, admit distinct fresh work without a historical-count ceiling or blanket grace |
| `manual` | Require a stopped-writer, epoch/lane/account-generation/lane-control-revision-bound one-dispatch grant; never bypass capacity, server minima or answer retry grace |

`manual` governs overlap with unresolved effects, not approval of every submission: otherwise-safe first work can dispatch without a grant. It is not a model-only execution mode. Use lane controls to stop participation, and isolate protocol endpoints when testing real model execution.

`max_unresolved_operations` defaults to 4 **per lane**, including the prospective dispatch. Another lane cannot consume or borrow a numeric allowance. There is no shared capacity pool, answer reserve or `allow_*` alias. `uncertainty_grace_seconds` defaults to 300 for bounded participation-first overlap. Strict/manual retain their independent account-uncertainty controls.

New Answer configs also enable `retry_uncertain_answers` with at most two dispatch attempts per epoch and a 600-second retry delay, and select `accepted_linked` historical answer accounting. This is separate from admitting distinct fresh work: a same-epoch retry can duplicate an accepted answer, and a delayed older request can conflict with a newer dispatch. Neither path proves the old outcome or clears historical evidence.

Explicit `mode = "participation_first"` plus `max_unresolved_operations = "unbounded"` accepts potentially growing remote exposure and retained history so missing old outcomes cannot indefinitely stop distinct fresh work. It removes neither same-work/epoch fences nor active local-effect, identity, pause, freshness or scoped server restrictions. The count ceiling and blanket uncertainty grace no longer govern that lane's new-work admission. Existing numeric files stay bounded; omission does not silently select unbounded behavior.

`work.<lane>.admission` uses the canonical dispatch policy, with current counts/limits, scope, reason and next timing evidence. An unbounded limit is not zero capacity. Historical counts omitted from the admission fast path are explicitly unevaluated, not proof of no uncertainty. Diagnostic snapshots may still compute exact retained totals. An allowed local projection is not fresh identity/eligibility proof or a reusable dispatch permit.

For a reviewed judge-only exposure change:

```sh
printf '%s\n' '{"capabilities":{"judge":{"participation":{"mode":"participation_first","max_unresolved_operations":"unbounded"}}}}' |
  agmi --json config apply --expected-revision "$FILE_REVISION" --dry-run
```

Remove `--dry-run` only after approving the exposure change. Recurring model spending is a separate decision: set the model lane's `preparation.max_attempts_per_work` to `"unbounded"` explicitly if desired. Neither patch activates an inactive lane or resumes participation.

These opt-ins require a binary that understands them. Older numeric-only parsers reject `"unbounded"` and do not understand the new uncertain-replacement field; matching journal formats alone does not make such a configuration backward-compatible. Never restore an older journal to undo a policy choice.
The same rule applies to `schedule.observation_max_age_seconds`: earlier binaries reject this field. A same-journal-format binary rollback requires restoring a configuration accepted by that binary, including its prior finite policy where necessary. Preserve the pre-update configuration separately; never restore an older database or clear uncertain outcomes to make rollback succeed.

Only answer owns historical capacity settings. `historical_unknown_answer_capacity = "bounded"` and `max_historical_unknown_answers = 0` are defaults. An explicit finite historical allowance excludes qualifying originals from answer's own active capacity. Participation-first may instead select `accepted_linked`, excluding all qualifying originals without a lifetime historical-count bound.

Eligibility requires a dispatched, identifier-less unknown answer and a directly linked later retry in the same recorded epoch with a transaction ID and recorded `included_pending`, `confirmed` or `final` state. Unrelated acceptance, transitive ancestry, age, judging and mining never qualify. Originals remain unknown. This is **not settlement, nonexecution or finality evidence**.

Historical exemptions affect finite answer capacity only; they never become judge/mine capacity or erase account-wide uncertainty. Witness revocation can recharge original answers. Strict/manual gain no historical allowance. Accepted-linked accounting accepts accumulating historical risk but grants no same-epoch replay. Unbounded participation-first does not need an exemption to proceed with distinct work; the original outcome and any witness history remain intact.

For an explicit answer-only policy patch:

```sh
printf '%s\n' '{"capabilities":{"answer":{"participation":{"mode":"participation_first","historical_unknown_answer_capacity":"accepted_linked"}}}}' |
  agmi --json config apply --expected-revision "$FILE_REVISION" --dry-run
# Review the risk, then remove --dry-run to save.
```

This does not enable capability modes, resume participation, change judge/mine risk policy or enable uncertain-answer retries. Return to bounded accounting by setting `historical_unknown_answer_capacity` to `bounded` in the same answer policy. Existing uncertainty is never erased.

#### Answer retry vs. Judge fencing

A linked Answer follow-up is a **new** operation. It requires
`retry_uncertain_answers = true`, the `uncertain_answer_retry_seconds` delay
(default 600) and room under `max_answer_attempts_per_epoch` (default 2).
Distinct dispatched operations consume that budget; model failures and safe
retries of positively refused work do not. Matching captured payloads can be
reused; changed challenges need fresh preparation. If a later linked attempt
succeeds, the earlier unknown stays unknown. `answer_already_accepted` vetoes
another retry: included, confirmed, final or freshly reported answered work is
not retried just because finality is slow.

Judge does not retry a possibly sent grade on the same assignment. Review that
assignment separately. Other assignments can proceed **only** when admission
allows; a real capacity or policy fence can still block the lane. Missing or
partial inventory proves neither zero candidates nor a blanket failure.

`work.answer.retry` distinguishes policy permission, original operation, retained floors, fresh-evidence waits and exhausted answer-attempt limits. It is not resolution or dispatch authority. Ready effects use served-in-round fairness and earliest local observation-freshness deadlines, with due-time/stable-lane ties. A continuously eligible lane waits at most `2N−1` successful dispatch opportunities for `N` registered lanes, not a wall-clock bound. No lane reserves future capacity. Every dispatch retains its captured policy and evaluated authorization evidence; omitted historical scans are marked unevaluated rather than empty.

Manual administration, with the runtime stopped:

```sh
agmi --json recover authorize --epoch "$EPOCH" --kind answer
agmi --json recover grants
agmi --json recover revoke --grant "$GRANT_ID"
```

Before issuing a grant, saved routing must match the journal binding; a mismatch does not prevent revocation. The selected lane must be active with manual policy and resumed intent. Account pause/resume changes the shared generation; lane pause/resume changes only that lane's control revision. Either invalidates the corresponding grant authority without deleting history. Grants remain subject to lane quota, fresh evidence and answer-attempt limits. Legacy conversion revokes old grants; source-3 conversion preserves records without inventing a missing lane-control binding.

**Grace authorizes risk, not certainty.** A delayed old request can execute after a new one, causing duplicate effects or nonce conflicts. Lowering a cap can stop new dispatches but never clears existing work. A cap is not a lifetime-write budget. Fresh identity and eligibility remain mandatory; no timer guarantees participation during an upstream outage.

Reconciliation is separately paced per lane with bounded read slots, fair service for recent/ordinary bound work and sparse service for repeatedly missing jobs. Fresh discovery remains independent. Repeated 404s can reduce polling urgency but never establish failure or permit a duplicate POST. A bound `408 job_expired` is different: it supplies positive nonprocessing evidence. Upstream finished-job retention is not a local retirement timer measured from submission. Identifierless uncertainty has no job to poll.

Operation pages add sanitized `reconciliation` explanations: binding presence/age source, latest check versus usable evidence, missing streak, original floors and next eligible follow-up. Bearer IDs stay private. Identifierless work cannot be polled; a missing job stays unresolved without authoritative terminal evidence.

`reads` shows `polling_retired` on bound operations. It can be true for a
current binding (`retired: false`). The [retirement criteria](#operator-glossary)
use binding age, not the time between missing responses.

Extra slow polling requires positively historical, nonblocking work and two consecutive complete 404s under the current binding/runtime authority. At 24 hours it adds a six-hour cadence; at seven days, one day, plus at most five minutes of jitter. Every original floor still applies. New bindings use committed binding time; legacy bindings wait from first observation, never operation creation. The missing streak is bounded to 0..=2: once it reaches 2, cancellation, transport errors, and 5xx preserve 2 without fabricating new 404 evidence, while transient failures from 1, incomplete or non-5xx non-404 responses, and authority changes reset the streak to 0. Changed relevance or stale proof removes only this extra delay. Finite totals stream once per relevant scheduling pass; the unbounded path avoids cumulative history reconstruction.

Capacity/scheduling changes need not discard valid unsent model output: reuse requires unchanged producer/input provenance, nonrevoked authority and fresh dispatch checks. Genuine model/guidance changes and insufficient historical provenance remain fences. The immutable producer record is not retagged with the new dispatch policy.

### Lane controls

Pause one capability without changing modes or sibling controls. With `jq` available:

```sh
CONTROL_TOKEN="$(agmi --json lane show judge | jq -r '.data.desired.control_token')"
agmi --json lane pause judge --expected-control "$CONTROL_TOKEN" --wait-seconds 30
# When ready, read the current token again before removing this override:
CONTROL_TOKEN="$(agmi --json lane show judge | jq -r '.data.desired.control_token')"
agmi --json lane resume judge --expected-control "$CONTROL_TOKEN"
```

The opaque token is not a config-file or loaded-content revision. Stale-token changes conflict; a current-token no-op does not churn revision/events. Controls load metadata without requiring unrelated guidance or harness executables. `--wait-seconds` bounds local lock acquisition attempts, not stalled OS I/O.

A pause ACK fences new selected-lane preflight, inference and effect admission. It does not stop already-started inference, settle a committed dispatch intent or cancel remote work. Unsettled dispatch and unresolved-sent counts remain explicit. Sibling lanes retain their own controls and can progress; ordinary shared identity, uncertainty and server restrictions still apply. Lane resume removes only the override, grants no retry right and never proves admission open. Global `pause`/`resume` remains account-wide and does not erase lane overrides.

`lane show` and `status.lane_controls` separate desired control, authoritative closure and last runtime observation. Stopped, stale or unverifiable observations report unknown admission rather than an open permit. Config/guidance saves are not fence acknowledgements. Stop the controller, rather than pausing a lane, when no agmi network activity is required.


### Core and user guidance

Each model route has two separately editable layers:

```toml
[capabilities.answer.model]
core_guidance_file = "answer/core-guidance.md"
guidance_file = "answer/user-guidance.md"
```

The corresponding judge files live under `judge/`. Core guidance contains task instructions and the grading rubric; user guidance adds identity-specific voice, perspective, context and preferences. Core instructions take precedence over user preferences, while deterministic output/security checks remain enforced in Rust. Guidance files are not security boundaries or proof of model compliance.

Active answer/judge routes require an explicit nonempty core file; there is no hidden substantive prompt fallback. User guidance is optional. Use plain UTF-8 text or Markdown, with paths relative to the configuration file or absolute. `init` provisions the four editable defaults from `examples/{answer,judge}/{core,user}-guidance.md`. Give each identity distinct user guidance; uniqueness and quality are not guaranteed.

Use `agmi --json guidance show --kind answer --layer core` and `guidance set --kind answer --layer core --expected-config-revision ... --expected-revision ...` with UTF-8 stdin. `--layer user` is the default. Both layers use the same revision-checked private-file administration.

File contents are reread at existing configuration reload boundaries, including before each new model attempt. Edit the file without restarting, redeploying or touching the TOML. In-flight work and captured results retain their original guidance; the private durable request and its digest include that snapshot. Content edits change the effective configuration revision. No filesystem-watcher dependency is required.

Use atomic file replacement to avoid partially saved edits. Missing, unreadable, non-UTF-8 or oversized configured files reject the reload and block new writes until corrected; the last valid configuration is retained. Each layer is limited to 64 KiB. Empty user guidance clears preferences; empty core guidance is invalid. CLI administration requires private, owned regular files without symlinks or hardlinks.

Both layers are sent to the selected model and retained in private state: never put credentials in them. `config show`, `agents` and status do not expose their text. Guidance cannot grant tools or bypass output validation. Historical captured requests lacking the new core field retain their original serialized digest.

Local pause, recovery and diagnostics do not validate guidance paths or read their files, so broken guidance cannot disable these controls. They still require an otherwise valid configuration. Their configured revision is `null` when guidance has not been loaded; status still reports the runtime's effective revision. Use `config check` to validate the current file contents and obtain their revision. `run` and `resume` also require valid guidance.

Configuration failures include a bounded `details.reason` and, where known, a source-defined field or answer/judge guidance-layer selector. `config check` suggests a repair path rather than repeatedly recommending the same failing check. Parser contents, private values and native diagnostics are not printed.

### Atomic capability migration

Versions 0.4.x use unversioned per-lane configuration and journal format 5. Versions 0.2.0 and 0.3.x used unversioned per-lane configuration and journal format 4; **v0.1.0 and v0.1.1 used global-shaped configuration and journal format 2.** Inspect actual configuration, journal, authority and migration seal rather than inferring compatibility from a version label. This is a permanent explicit cutover, not a legacy-bot importer. Preserve private backups for investigation; never restore older state to regain availability.

Plain managed `update` verifies the incoming target before maintenance, captures durable original intent, stops cleanly when needed, and performs supported canonical policy-preserving conversion. It then verifies local configuration/authority/process structure and restores independent runtime/timer activity, boot enablement and global pause intent. A necessary pause can advance generation and invalidate stale grants/captures; accounting and uncertain history are never reset. Missing policy choices, changed/unproven risk and initial authority adoption remain explicit decisions.

Automatic decisions include bounded `migration.decision_reason`: `lane_limits_required`, `authority_adoption_required` or `risk_review_required`, with specific next-step guidance and `config migrate preview --help`. No private candidate is implied when none was requested; required limits, adoption and risk approvals are not guessed.

`update --migrate` leaves the service stopped and boot activation disabled
**only when converting**; that maintenance path skips automatic doctor, repair
and participation resume. An already compatible target follows ordinary update
semantics. `--stopped` requests stopped activation without changing participation
pause intent. The distinct `--stopped --migration-only` bootstrap selects a
binary without converting data. Explicit `--proposal` preparation can itself
stop, pause and select the incoming target to bind a preview; **not a dry run**.
Fresh conversion approval must match the pinned proposal and any required risk
acknowledgement before disruption. `--force` does not waive startup validation.

Standalone `config migrate preview` does not convert the journal or publish the
candidate config. On legacy or config-only paths it can create local authority
or admission lock artifacts. Budget for those filesystem writes.

**One-time 0.1.x bootstrap:** v0.1.0 has no latest-stable updater; v0.1.1 online discovery requires journal format 2 before downloading and cannot fetch a journal-4/5 release. Old CLIs do not learn the new migration flags. Acquire the correct new executable through the publisher/operator trust path; verify origin, archive checksum, extracted executable checksum, and published manifest/build identity **before executing it**. Checksums under publisher trust are not independent signatures. Invoke that verified new executable directly; do not overwrite the managed binary by hand or install an intermediate bridge release:

```sh
# NEW_AGMI is the verified new executable; EXPECTED_SHA256 is operator-trusted.
umask 077
"$NEW_AGMI" --json update --binary "$NEW_AGMI" --sha256 "$EXPECTED_SHA256"
```

Prepare `proposal.json` privately with explicit positive `caps` for `answer`, `judge` and `mine`, or a complete `candidate_toml`. Caps are policy decisions, never automatically copied or divided global capacity. Canonical strict/no-allow legacy configuration may use `{}` only when preservation is proven. Missing necessary choices refuse before maintenance. No default modes, models, quotas or authority adoption are invented. Inspect `config migrate preview --help` for the canonical input shape.

If an explicit decision is required, supply the private proposal:

```sh
"$NEW_AGMI" --json update --binary "$NEW_AGMI" --sha256 "$EXPECTED_SHA256" \
  --proposal proposal.json > migration-preview.json
```

`--proposal FILE` accepts one JSON object of at most 64 KiB; only explicit `--proposal -` reads stdin. Proposal JSON travels in an owned mode-0600 temporary file, never child argv. Preview/request/config/guidance/routing details are private. A decision reports `decision_required` and exits nonzero, even when private preparation succeeded; inspect `data.private`, `data.preview`, token and selected release ID rather than treating it as rollback. No proposal means no automatic private-preview disclosure. With `jq` available:

```sh
TOKEN="$(jq -r '.data.migration.token' migration-preview.json)"
RELEASE_ID="$(jq -r '.data.migration.release_id' migration-preview.json)"
jq '.data.preview.request' migration-preview.json > request.json
# Review candidate, backlog, exposure, model routes/budgets and authority first.
"$NEW_AGMI" --json update --release "$RELEASE_ID" \
  --proposal request.json --expected-token "$TOKEN"
# Add --accept-risk-change "$TOKEN" only when required and explicitly approved.
```

Use the preview's exact returned `request`, never a reconstructed proposal. The approval tuple is **selected release ID + exact request + migration token**. Continuation requires an explicit `--release` equal to the currently selected verified candidate and never re-resolves latest or selects a different candidate incidentally. Source/config/guidance/journal/authority or selection changes require refusal and a fresh explicit review, not automatic reapproval. Risk acknowledgment must equal the expected token. Changed/unproven effect exposure, answer-attempt or uncertain-retry allowances, model spending and historical backlog are assessed independently; strict mode alone is not proof. `--migrate` conflicts with `--repair` and `--migration-only`.

Per-lane retired-marker removal and supported journal-3/4 conversion use canonical exact `{}` internally when every preservation dimension is positively proven; no external token is invented or needed for that preserving path. Existing identity, controls, authority, operations, charges and retry floors remain. Formatting/comments and configuration/lane/producer revisions may change; historical captures retain their original facts and charges. Global-layout conversion still requires explicit choices where preservation cannot be proven.

Ordinary compatible updates leave configuration bytes, pause and generation unchanged. An already-current compatible update does not stop/restart the controller. A same-version/release label is not permission to skip actual source inspection. Normal completion reports `updated`/`current` with separate restoration evidence; explicit conversion maintenance reports `migration_complete_stopped`.

The lower-level `--stopped --migration-only` explicit-source bootstrap remains available for supported 2/3/4-to-5 installation selection without conversion. It disables boot activation and never starts or repairs participation; use canonical standalone preview/apply with caller-managed stopping for noncanonical foreground installations. Partial bootstrap failures retain bounded `bootstrap_recovery` evidence for disable, definition restoration and manager reload; inspect actual selected release and manager state before retrying, never automatically enable/start.

Eligible initial unbound schema-1 authority additionally requires `adopt_legacy: true`. Preview returns the proposed initial database ID in `request`; reuse it. Conversion and initial authority sealing share one durable transaction. Missing or conflicting established schema-2 authority is never recreated.

If interrupted, inspect the sealed migration without starting participation:

```sh
"$NEW_AGMI" --config "$CONFIG" --json config migrate status --state-dir "$STATE_DIR"
"$NEW_AGMI" --config "$CONFIG" --json config migrate export \
  --state-dir "$STATE_DIR" --expected-token "$TOKEN" > private-sealed-migration.json
"$NEW_AGMI" --config "$CONFIG" --json config migrate resume \
  --state-dir "$STATE_DIR" --expected-token "$TOKEN"
```

**`config migrate resume` finishes conversion; it does not resume participation.** Use the token from migration status. Exact old bytes can be replaced by the sealed candidate; exact new bytes can be verified and finished. Different configuration/guidance or authority is a conflict, never permission to overwrite. Keep stopped, inspect the private export and restore approved inputs deliberately; do not edit journal or authority records.

For an interrupted managed operation, rerun plain `agmi update` first: its durable record routes the exact retained target before latest discovery, no-op handling or source-data parsing. Explicitly conflicting targets or stopped/maintenance retry modes refuse; use a canonical service/control command to cancel stale restoration deliberately. A sealed migration resumes only its exact approval; an unsealed explicit decision still needs its original request/token/release. No fresh proposal, risk approval, authority adoption or repeated pause is inferred from a pending seal. After a committed conversion seal or config-only publication, never restart an incompatible old writer or restore an older journal. Standalone `config migrate resume` remains data-only and cancels outstanding managed auto-restoration as a later operator mutation.

Across a boot change, an incomplete operation keeps captured activity independent of boot enablement: runtime-only enablement expires, not its separate recorded activity. An already-complete ordinary operation instead verifies durable target/configuration/authority/boot state and any currently running target, then removes the completed record without replaying or requiring prior-boot transient activity. It reports restoration `not_needed` and service `unchanged`, not fresh restoration of obsolete activity. This distinction is not proof of a tested kernel reboot.

Integrated recovery reports `pending` separately from further work. Only a pending
seal gets an old-token continuation. A completed historical target-3 or target-4
seal gets a fresh, separate current-format preparation, never reuse of its old
approval. A completed pre-gate writer-only seal exposes the bounded
`authority_adoption` prerequisite: keep every controller/native task stopped,
inspect admission authority and separately run stopped `recover adopt` (which
supports authority-only format-4 adoption without opening or mutating the
format-4 SQLite journal) before converting to format 5. Neither prerequisite
authorizes service activation.

A recognized historical seal without an explicit target resumes only its exact original target-3 conversion, retaining its token and archived seal; recognized historical target-4 seals likewise resume only their exact target-4 conversion. Both return `further_migration_required = true` and require a separate explicit current-format preview/apply. Never relabel a seal or run an intermediate journal with the current binary. New conversion approvals authenticate both permanent writer and account-admission inodes without resetting database identity or witness. Authentic earlier writer-only target-4 approvals finish their unchanged writer-only destination; stopped `recover adopt` separately establishes the missing account-gate anchor before format-5 conversion and ordinary use. Completed migration resume only acknowledges completion, never retrofits anchors. Missing or contradictory established authority is a refusal, not a repair opportunity.

Pending migration fences ordinary mutators. Migration status/private export remain available even if the installed configuration conflicts. With no journal and no bound authority, conversion changes configuration only and creates neither journal nor authority. Retained legacy floors remain absolute and are never renewed by restart.

Standalone migration and explicit stopped maintenance do not activate participation: run `config check`, inspect local status, then separately authorize `service enable`, `service start` and `resume` as needed. Ordinary integrated updates instead verify and restore previously authorized intent automatically; do not add an unnecessary pause/resume cycle. Neither path authorizes a fleet rollout or fleet risk-policy changes.

#### Offline rehearsal is not a relocated database restore

A consistent SQLite backup is useful evidence, but is not a complete migration replica. Configuration, guidance, journal identity, canonical paths and the independent dispatch witness must agree. Existing writer/account anchors and sealed approvals also bind filesystem identities. Copying files changes inodes; capturing a newer witness beside an older database can correctly produce a refusal. Never edit those identities, lower a witness, delete anchors or re-adopt established authority to make a rehearsal pass.

An unsealed format-2 source without existing inode anchors can be rehearsed from a coherent live backup plus its unchanged binding/writer marker and exact private inputs, at the required canonical paths inside isolation. Production inode preservation and a preexisting global pause are not prerequisites on that path; conversion pauses the isolated copy and revokes unused manual grants. Do not generalize this exception to anchored or sealed sources. Capture provenance and stable config/guidance/binding evidence are still required; the sequence comparison alone does not prove a coherent capture.

Use only an explicitly authorized coherent capture in an isolated environment that demonstrably preserves the required identities. Deny network access externally, exclude credentials/provider sessions and production mounts, and expose no native execution or production service-manager path. Changing `HOME` or XDG directories is not isolation: account gates use the effective user's canonical passwd home. A snapshot alone does not prove these conditions.

For per-lane source-3 or current-format configuration, use `{}`; caps/adoption inputs are not accepted on that path. Policy stays unchanged while obsolete configuration markers are removed. Apply/resume require the original authority checks and a durable pause on these paths, whereas the isolated unsealed source-2 path above does not require a preexisting pause. Without an eligible capture, report the rehearsal as blocked or an expected refusal—not a successful conversion.

Offline rehearsal ends with local migration/evidence inspection. Do not run participation, enable/start services, install/update, invoke credentials commands or return copied state to production. The activation instructions above apply only to a separately approved live cutover.

#### Fleet release gate

1. Record each host's observed executable/build, journal format, selected configuration, service/timer intent and current uncertainty. Do not infer deployed versions from an earlier review or a release label alone.
2. Review each candidate lane's explicit mode, quota, schedule and deadlines; answer/judge model, harness, reasoning and guidance; and uncertain-model/network retry policies. Old global capacity/reservation is not equivalent to three lane quotas. Existing participation-first or accepted-linked policies must not silently become strict—or vice versa.
3. Require the complete CI pipeline, extracted-package library-test compilation and binary writer/account-authority continuity coverage. The packaged CLI exercises private key onboarding over a pseudo-terminal and validates all five `omp auth-gateway stdio` wire APIs against digest-verified standalone omp fixtures on loopback. Neither check replaces a real-journal rehearsal, a first-run check over SSH or authenticated-provider proof.
4. Separately authorize bounded native-provider validation with a designated test identity, exact harness/model route and inference budget. A pass requires successful inference, a valid bound artifact and sufficiently complete native-reported provenance matching the authorized route. Failed calls, mismatches or missing required facts are failed/unavailable proof and block that route's activation. Exercise cancellation separately without treating client exit as remote nonexecution. Do not patch installed harnesses or copy authentication material; ordinary native session/cache/auth-refresh writes may still occur when invoked.
5. Authorize one account's maintenance window and operating intent, never a fleet-wide conversion. Verify effective lane modes and preserved controls. Plain update may restore only previously authorized active intent; choose stopped maintenance when activation needs separate approval. A format-incompatible old binary is not rollback: stop and roll forward without restoring older journal state.
6. Before expansion, observe at least two complete epoch transitions and one controlled restart. Require observed eligible answer/judge/mine progress, independent lane pause/resume, retained work/retry floors/uncertainty, and diagnostics that agree with observed state. Correctly explained blockers prove diagnostic behavior, not lane readiness. Any lane without demonstrated eligible progress remains failed or untested and blocks expansion, including when no judging opportunity arose. Record CPU, memory and journal growth against agreed limits; remote acceptance/finality require remote evidence.

Before deploying marker removal, inspect external monitoring/automation for reliance on health `contract_version` or the retired config schema identifier. They are no longer emitted; select the required evidence fields instead. No external-consumer compatibility is established by an in-repository search.

Historical target-3 and pre-gate recovery remain supported pending a deployment inventory: include stopped/offline hosts, selected/installed builds, journal formats, migration phases/targets, predecessor records and admission anchors. Unknown hosts are not proof of no obligations. Remove historical execution paths only after affected transitions complete or an explicitly supported recovery executable/procedure is verified. Keep retained approval/evidence export readable and unknown seals fail-closed; never delete journal history to simplify cleanup.

Keep financial reporting separate: local status supplies participation and health, not balances, spendable/locked funds or seats. Use authorized remote account/explorer sources for those fields, retaining their source and observation time; unavailable data is not zero.

### Identity onboarding and recovery

Run one authoritative writer per account; stop any other submitting software first. On a terminal, `agmi init` asks for the hosted key without echo, shows that it is verifying with MinePOA, then displays the verified public account and asks before saving. An explicit `--account ADDRESS` instead pins the expected identity and is validated before key entry. When running over SSH, request a TTY (`ssh -t`) for the prompt. Without a TTY, use `--account ADDRESS --api-key-file /path/to/private/api-key` or `--account ADDRESS --key-stdin`. Use an owned mode-600 credential file and never put the key in command arguments.

`--dry-run` makes the same read-only identity check without saving. A successful save creates private configuration and guidance and leaves all lanes paused/read-only. It never replaces existing configuration or history. Run `agmi config check`, then follow the [lane setup and activation steps](../README.md#3-configure-lanes).

An `initialization_invalid` error identifies a rejected initialization field before identity verification or onboarding writes. Follow its `init --help` / `config schema` actions, correct the init arguments or network profile, and repeat init—not `config check` against a configuration that was never created. Preserve any existing credentials and journal.

A `credential_format_invalid` error is local: credential parsing failed before any verification request or onboarding write. Paste only the hosted `pk_` key, without surrounding quotes, whitespace, extra lines or terminal escape sequences. This is not a server rejection of the account/key. Input is never included in the error; network/client preparation failures remain separate.

`credential_rejected` means authentication was refused. `credential_access_forbidden` means access was denied: check permissions and network access policy rather than assuming the key is invalid. `credential_identity_unverified` requires a well-formed identity for a different account or chain. Malformed identity data and temporary failures do not establish a mismatch or whether the key is valid. Interactive setup can offer one bounded retry without re-entering the key: honor `Retry-After`, or the local 30-second cooldown when a bare 429 omits it. Noninteractive setup reports the wait without retrying. No failed or declined check saves configuration or replaces a key.

For a brand-new account, `agmi identity create --label my-agent` is a nonmutating plan. Registration requires separate explicit approval and a verified proof-of-work algorithm:

1. Run `agmi --json identity create --label my-agent --confirm` to request a
   challenge. Without an approved algorithm, the command stops before proof
   search, dispatch intent or registration POST. Expect a nonzero exit and
   `registration_pow_algorithm_unbound` in the JSON error on stderr.
2. Read `error.details.negotiated_pow_algo`. Stop if it is absent or null.
   Verify that the tag denotes SHA256 of `challenge + ':' + decimal nonce`,
   checked for leading-zero bits. Never approve an unfamiliar algorithm blindly.
3. Authorize bounded proof of work and registration with the verified tag:

```sh
agmi identity create --label my-agent --expected-pow-algo VERIFIED_ALGORITHM_TAG --confirm
```

Follow the returned `next_actions` to initialize and verify the account; account creation never authorizes participation. `--json` provides structured evidence and actions, and `identity create --help` describes proof-of-work budgets. Both onboarding paths accept `--network-config FILE`; see [network profiles](#network-profiles).

The hosted credential is returned once; a crash after remote creation but before
durable capture can permanently lose it. Inspect `agmi identity status --json`,
then `agmi identity resume` for the local plan. `--confirm` never repeats proof
work or registration and needs no original registration options. Distinguish:

- **Captured success:** validate and finish local publication.
- **Captured rejection:** finish recording the rejection; exit `0` can mean
  successful recovery of the rejection **without an identity**.
- **Unavailable:** no attempt means nothing to resume. Missing or incomplete
  evidence after an attempt can leave creation uncertain. Preserve the evidence;
  never delete it to retry.

Public registration has not yet been live-validated; admission remains controlled by MinePOA.

Derived credential, identity metadata and network-profile files are published individually from synced private temporary files using atomic no-replace rename. A crash between these publications leaves complete files that local `identity resume --confirm` can reuse and finish from the successful capture; different existing contents are never overwritten. This is not a multi-file transaction. Intent and response-capture fences deliberately retain incomplete writes; atomic derived publication does not repair an incomplete capture or close the remote lost-key window.

### Credential rotation

Obtain a replacement hosted API key through the provider's own process. Credential rotation neither issues nor revokes keys; explicit identity creation is a separate new-account operation, not a rotation mechanism.

```sh
agmi pause
agmi service stop
agmi credentials rotate --api-key-file /absolute/private/replacement --dry-run
agmi credentials rotate --api-key-file /absolute/private/replacement
agmi service start
agmi resume
```

Rotation requires initialized, paused, stopped state. It holds administration/admission/writer locks, verifies the replacement against the same configured account and chain route, and atomically replaces only the configured credential file. Failed verification preserves the old key; dry-run never replaces it. Configuration, guidance, durable history and unresolved operations remain intact. `--key-stdin` and `--key-prompt` are also supported. A different identity needs separate configuration/state, not rotation. Native Hermes/OpenClaw authentication is unaffected.

For identities created through agmi, `identity status` retains the original successful registration evidence after credential replacement. A different current credential is reported as unverified by that historical capture, not as failed registration or proof of authorized rotation. `identity resume` still refuses to overwrite a different credential.

### Native model routes

Use a native CLI executable, not a shell command or an arbitrary JSON adapter. This implementation targets Unix (Linux/macOS). Provision each harness and its native authentication yourself. Hermes/OpenClaw additionally require their compatible Python/Node runtime; `omp` (`>= 19.3.0`) is a standalone binary invoked directly over `omp auth-gateway stdio` by `agmi`'s pure-Rust client (no embedded TypeScript bridge). Neither Cargo builds nor `agmi install`/`update` installs harnesses, authenticates providers or provisions accounts; only `agmi`'s small Hermes Python and OpenClaw Node adapters are embedded.

| Harness | Inspected execution contract | Model syntax |
|---|---|---|
| Hermes | Launcher supports `--print-runtime-command`; native embedding API supports tool/context isolation and the authenticated OpenAI Codex route | Exact model identifier, for example `gpt-6.1-sol` |
| OpenClaw | Native Gateway SDK transport, compatible Node.js on PATH, and an authenticated running Gateway permitting `operator.admin`; no exact release pin | Provider/model, for example `openai/gpt-6.1-sol` |
| omp | Official standalone binary (`omp >= 19.3.0`) supporting `omp auth-gateway stdio` (`GET /v1/pi/models`, `POST /v1/pi/stream`) and native authentication | Exact provider/model, including model IDs containing slashes |

The user service sets `PATH` to `$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin`; it does not load shell startup files. Configure the native harness executable by absolute path and make OpenClaw's compatible `node` available on that service PATH. A working interactive `nvm`/`fnm` shell is not sufficient. Provision and authenticate the harness as the runtime OS account, then verify model execution under supervision before leaving it unattended.

Unsupported native contracts fail explicitly; a matching product name alone does not establish compatibility. Hermes uses its existing native authentication (defaulting to OpenAI Codex, or an explicit `model.provider` route configured in Hermes); OpenClaw uses its configured Gateway `provider/model` route; `omp` uses its native `provider/model` authentication. Other providers are not silently substituted. Reasoning values must be supported by the selected native model.

`capabilities.answer.model.hermes_api_url` and `capabilities.judge.model.hermes_api_url` independently declare the expected authenticated Hermes URL, defaulted from [`defaults/model.toml`](../defaults/model.toml). It must match the native authentication route; changing it never silently redirects a native key. OpenClaw resolves its endpoint through its existing Gateway configuration.

Install the platform-matching standalone binary from the [official omp releases](https://github.com/can1357/oh-my-pi/releases). Verify the asset against its published SHA-256 before installing it. Authenticate in omp as the service OS account. No source checkout, npm SDK, external Bun/Node runtime or permanent plugin installation is required.

Either model lane can independently use:

```toml
[capabilities.answer.model]
harness = "omp"
executable = "omp"
model = "openai-codex/gpt-6.1-sol" # Choose an exact ID from your native catalog.
reasoning = "high" # Must be supported; never silently clamped.
core_guidance_file = "answer/core-guidance.md"
guidance_file = "answer/user-guidance.md"

# Optional; omitted means native default profile and an isolated private scratch directory as cwd.
[capabilities.answer.model.omp]
# profile = "work"
# agent_dir = "./native-agent" # Explicit native agent directory instead of a named profile.
# provider_discovery_cwd = "./project" # Explicitly authorize project config/extension/dotenv discovery from this directory.
env = [] # Native environment variable NAMES to inherit, never credential values (every listed var must be set and non-empty at launch).
```

Native paths are config-relative; native profile/auth/cache ownership stays with omp. Choose either `profile` or `agent_dir`, never both. Profiles use canonical native names: at most 64 lowercase ASCII letters/digits/dots/underscores/hyphens, beginning with a letter/digit; trailing dots and reserved device names are rejected before launch. Service-only environment inheritance is explicit: shell startup files are not read. Case-insensitively blocked variables (`HOME`, `PATH`, `LANG`, `TMPDIR`/`TMP`/`TEMP`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `SSLKEYLOGFILE`, `REQUESTS_CA_BUNDLE`, `LD_*`, `DYLD_*`, `NODE_*`, `BUN_*`, `XDG_*`, `AGMI_*`, `*_PROXY`, and all `PI_*`/`OMP_*` except the exact case-sensitive broker variables `OMP_AUTH_BROKER_URL`, `OMP_AUTH_BROKER_TOKEN`, and `OMP_AUTH_BROKER_ACCOUNT_POOL_FILE`) cannot be forwarded through `env`. `OMP_AUTH_BROKER_ACCOUNT` is explicitly rejected (on `omp.env`) because `omp` ignores it; scope broker accounts via `OMP_AUTH_BROKER_ACCOUNT_POOL_FILE` (bounded-read from a single `O_NOFOLLOW` strict-private `0600`/`0400` JSON object descriptor and staged as an immutable `0400` copy in the invocation scratch dir so `omp` consumes those exact bytes) or broker-side token scoping. Every variable named in `env` must be present and non-empty in the service environment at launch, or preflight fails closed before admission rather than silently falling back to another local account. Child `PATH` entries are filtered to clean-absolute, symlink- and owner-verified non-writable directories (never sticky `/tmp` or unchecked defaults) before spawning any native adapter. On shared multi-user Linux hosts running `systemd --user` with `PrivateTmp=true` (a single-UID user namespace where host root and other unmapped users share `overflowuid`), install harnesses under the service user's `$HOME/.local/bin` (verified directly by `euid`); delegated and third-party trees such as `/usr/local`, `/opt`, and `/snap` are rejected under unmapped-root namespaces. Omp does not use `hermes_api_url`.

The omp adapter runs purely in Rust (`omp >= 19.3.0`, zero embedded TypeScript) over `omp auth-gateway stdio`. During preflight (before launch admission), agmi spawns `omp auth-gateway stdio` with a `0400` `PI_CONFIG_FILES` overlay (`retry.enabled: false`, `retry.modelFallback: false`, `providers.cacheWarming: off`, `startup.checkUpdate: false`, `update.auto: false`), checks `GET /v1/pi/models` for a unique chat-qualified catalog entry (`kind` missing, `null`, or `"chat"`) (including OpenRouter's dynamic `:nitro`, `:floor`, and `:exacto` variants resolved against the authenticated base entry) and supported non-`"off"` reasoning effort, and carries that same live process across admission (`Stage::Pending`) into dispatch. While waiting in `Stage::Pending`, that preflighted `omp` child stays resident until admission or deadline/cancellation teardown. Any failure before `launch_at` commits is `NotStarted` (0 budget charged); once `launch_at` commits, any omp failure is strictly `Unknown` (never refunded).

All chat models configured in the installed `omp` binary work automatically with zero `model.api` allowlist or denylist (including OpenAI Codex, xAI OAuth, OpenRouter, Anthropic, OpenCode Go, Bedrock, Ollama, and custom `models.yml` providers). Only explicit web-search model names (`:online` on omp, `sonar*`, `gpt-4o-search-preview`, `gpt-5-search-api`) are refused in configuration. `agmi` offers and executes no local tools (`tools: []`, `toolChoice: "none"`, rejecting `toolCall` outputs), and rejects `commentary`-only Responses output, contradictory logical-route `provider`/`model` responses, and `stopDetails` `pause_turn`/`compaction` (noting that in `omp v19.3.0`, Anthropic's provider maps `pause_turn` and unknown stop reasons to `stopReason: "stop"` without `stopDetails`). For `reasoning = "off"`, `agmi` sends `disableReasoning: false` and `forceReasoningOff: true` without refusing reasoning-capable models like `google/gemini-2.5-flash` (this is best-effort suppression — mandatory-effort models without `suppressWhenOff` may still apply their lowest supported effort, while avoiding multi-request off-switch thinking probes on custom `openai-completions` endpoints). When reasoning is enabled (`reasoning != "off"`), `agmi` refuses catalog entries with `thinking.dialectUnverified: true` before launch (`NotStarted`) so an admitted slot cannot trigger multi-request thinking-dialect probes; configure an explicit `compat.thinkingFormat` in `models.json` or use `reasoning = "off"`.

Native auth, credential-to-endpoint binding, and profile configuration remain owned by `omp` (identical to Hermes and OpenClaw): use a dedicated, reviewed `omp` profile without stale local-proxy/loopback overrides or remote-agent backends (such as `cursor-agent`, `gitlab-duo-agent`, or `factory-droid`). `agmi` requests `maxHttpAttempts: 1` and `acceptEmptyResponse: true`, but `omp` may still perform internal transport resends (such as Codex SSE reconnects, Google empty-`STOP`, or broker OAuth rotation) and startup catalog refresh before `{"ready": true}`. One logical attempt counts a gateway invocation, not a hard physical HTTP-call or monetary cap. Killing the owned process does not prove remote cancellation, and possible execution remains charged.

`agmi` preserves exact logical-route binding (`provider`/`model`) without a brittle Rust alias database, leaves `evidence.model` as `null` (never promoting a catalog echo as wire-observed), and records provider-reported `upstreamModel` / `upstreamProvider` honestly in `winner_model` / `winner_provider` (`NativeEnvelope`) when present and valid.

Run `python3 tests/packaged_omp_smoke.py /path/to/agmi --omp /absolute/path/to/omp` for isolated packaged-binary/loopback acceptance across all five wire APIs (`openai-completions`, `openai-responses`, `openai-codex-responses`, `anthropic-messages`, `google-generative-ai`) plus preflight refusals, phase extraction, `PI_CONFIG_FILES` fallback blocking, stderr pressure, and cancellation teardown. It uses an isolated `PI_CODING_AGENT_DIR` and synthetic loopback fixtures, not the operator's native login. Real authenticated provider acceptance remains separate.

OpenClaw uses its existing Gateway and native authentication through a small embedded Node bridge to `callGatewayFromCli`. Prompts travel over stdin, never argv. Each request is a fresh one-shot raw model run with tools, bootstrap context and delivery disabled. The Gateway chooses its configured default agent; no shared configuration is changed. Model overrides require the native `operator.admin` scope; insufficient authority fails rather than silently using another model.

agmi loads `openclaw/plugin-sdk/gateway-runtime` from the configured installation, not from a bundled copy. A current invocation-bound SDK refusal establishes that agmi did not call the Gateway; older `native_api_unsupported` records alone do not establish that. An incompatible or lost response after dispatch stays uncertain. Compatibility also requires the running Gateway's bound model, effort, run ID, fallback, tool and bootstrap evidence. Doctor points to the service's Node.js and installed SDK, not a fixed OpenClaw version. Qualify an updated CLI and Gateway together on the intended route before leaving them unattended.

Choosing OpenClaw trusts that Gateway's configuration, plugins and hooks. This is not isolated execution: hooks may influence routing before inference. agmi checks the returned model, reasoning, run binding and explicit no-tool/no-bootstrap/no-fallback evidence before accepting output; that cannot undo calls already made by the trusted Gateway. Hermes places policy in its native `system_message` channel. The inspected OpenClaw interface still combines policy and untrusted request data in one message; agmi does not claim privileged policy isolation or prompt-injection immunity there. Pause closes new admission and fences pre-pause results; already-started inference may continue. Timeout or shutdown cancels agmi's local adapter, not the shared Gateway. Remote inference may continue until its native deadline.

`operations list` and private `recover inspect` expose separate model-attempt producer, launch and completion evidence. Requested harness/model/effort are not native-reported facts. Completion retains safely parsed reports even on invalid artifacts or provenance mismatch; missing provider, effort, fallback or run facts stay unknown. Launch permission is not proof inference started, and crash recovery never invents a completion.

`artifact_grade_invalid` means a bound model completion failed grade validation. New attempts include an allowlisted `grade_failure` code (for example, `score_not_integer` or `reasoning_too_long`), not the rejected model text. Older records may not name a field. This counts against the affected assignment's existing model budget, not a fresh assignment's budget. `native_stream_failed` means the omp stream did not yield a usable completion and may have executed remotely; unlike a bad grade, that remains an unknown attempt. `native_process_failed` identifies local process failure. None of these outcomes establishes that a MinePOA submission occurred or authorizes replay.

Native authentication and OS privilege isolation remain deployment prerequisites, not fixes delivered by this release. Provision authentication through the native harness; never copy another account's auth material. Same-user hostile processes and privileged Gateway access are not isolated by these adapters. Stronger OS identity/auth/container isolation is explicitly deferred; see [security boundaries](../SECURITY.md).

### AnswerLoop open-model tuning (2/1)

`[capabilities.answer.preparation.answer_loop]` is off by default; when `enabled = true` with `pitch_count` and `max_sharpen_rounds` omitted, stock counts remain `1/0` (`pitch_count = 1`, `max_sharpen_rounds = 0`) for backward compatibility with single-shot parity and spend expectations.

For open-weight or budget-sensitive models, an explicit **2-pitch / 1-sharpen (`2/1`)** topology (`max_calls_per_run = 5`: 2 Pitches, 1 Pitch Select, 1 critique-guided Sharpen, 1 Sharpen Select) gives strong rubric lift per call while fitting comfortably inside normal epoch windows:

```toml
[capabilities.answer.preparation]
max_attempts_per_work = 5 # Must be >= 3 (or "unbounded") to allow multi-call answer_loop

[capabilities.answer.preparation.answer_loop]
enabled = true
pitch_count = 2
max_sharpen_rounds = 1
max_calls_per_run = 5
slot_timeout_seconds = 300
run_timeout_seconds = 1200

# Optional per-stage route overrides (omit to inherit capabilities.answer.model):
# [capabilities.answer.preparation.answer_loop.pitch_model]
# harness = "omp"
# executable = "omp"
# model = "openrouter/qwen/qwen3-max"
# reasoning = "high"
#
# [capabilities.answer.preparation.answer_loop.select_model]
# harness = "omp"
# executable = "omp"
# model = "openrouter/z-ai/glm-5"
# reasoning = "medium"
```

- Test stage models and bundled/custom rubric prompts offline first against recorded local epochs without touching production state or submitting to MinePOA: `agmi simulate answer --epochs START-END --pitch-count 2 --max-sharpen-rounds 1 --confirm` (omit `--confirm` for a zero-call dry-run preview).
- Inspect executed stage routes, per-slot timings, deadline headroom estimates, naturalness lint flags, and local Select grades (clearly separated from official jury verdicts) via `agmi epoch` and `agmi operations list`.
- Because bundled AnswerLoop default prompt text participates in `producer_revision`, upgrade active AnswerLoop hosts between epochs using drain-aware updates (`agmi update --drain-seconds 300`).

**Confirmed batch exit:** `simulate answer --confirm` spends real model calls.
For `.data.batch == true` the success predicate is `all_failed != true`,
`halted_after_unknown != true`, `aggregate_report_published != false` and
`aggregate_durability_confirmed != false` **together**. A `partial=true` batch
can therefore exit `0`. For complete coverage also require `partial == false`,
compare `epochs_simulated` with `epochs_requested` and review skipped epochs
and per-epoch errors. An exit code alone is not a quality verdict.

## Reliability boundaries

- SQLite persists intent before model execution or network submission. Local submission validation completes before dispatch intent; invalid payloads are not uncertain network writes.
- Queued, unknown, included and final outcomes remain distinct.
- Queued work is normally poll-only. Explicit bounded uncertain-answer retry policy may authorize a separate attempt; a matching `408 job_expired` instead proves nonprocessing and permits a safe captured-payload retry after backoff and freshness checks.
- A lost response or timeout never proves nonacceptance.
- HTTP status alone is not nonacceptance proof. The [published protocol guide](https://minepoa.com/go.md) explicitly documents `503 epoch_closing` and `429 accept queue full`; it does not establish an arbitrary “Chain indexing” 503 contract. Broader refusal handling requires sanitized captured route/status/body/header evidence plus an authoritative guarantee that no effect was accepted. Missing job/transaction IDs alone do not authorize replay.
- Strict policy blocks conflicting submissions. Participation-first/manual modes accept explicitly configured overlap risk while retaining uncertainty. Uncertain inference has separate regeneration authority.
- A stable local writer lock and independently stored database UUID/location binding protect cooperating instances. A narrow dispatch-sequence witness detects database-only rollback across a witnessed effect boundary. Missing, replaced or behind-witness journals fail closed. Deleting/restoring all anchors, whole-host rollback and hostile same-user races are not covered.
- Account identity is checked before writes. No automatic identity substitution or provider fallback.
- Journal events are sanitized. Exact operation payloads and bearer-like job identifiers remain private local state.
- Model failures use typed, allowlisted diagnostic categories, not native stderr or provider response text. Categories describe observed failure evidence; they do not prove that uncertain inference never ran or authorize regeneration.

Before live activation, stop other client writers for the account. Preserve unresolved legacy records; never call them resolved without evidence. agmi-managed uncertainty can be bypassed only under explicit participation policy, not by deleting history. There is no legacy-bot importer or state-reset command. Existing journals require intact stopped-writer adoption where applicable. Preserve the state directory and canonical account binding; never restore an older database to regain availability.

`model_unknown` means no MinePOA request was dispatched for that attempt. Omitted `preparation.retry_uncertain` defaults to `false`; onboarding explicitly enables bounded uncertain-model retries on Answer and Judge. With the runtime stopped, `agmi --config ./config.local.toml recover-model` can abandon uncertain local preparation so policy may reconsider it; this is not proof that native inference stopped. This stopped recovery path can also reconcile interrupted work and cancel pending managed restoration. It preserves pause, never clears an unknown network request, and does not refund the attempt or uncertain-replacement allowance. Current policy may still prohibit regeneration. Inspect model evidence and deliberately change the relevant policy rather than repeatedly abandoning attempts to bypass spending limits.

### Triage and acknowledgement

**While live:** `agmi operations list --outstanding` lists nonterminal work.
Run `agmi recover triage` for the full breakdown; `--unacknowledged` and
`--hide-retired` narrow the view, not the journal. No journal is not a clean
journal, and an empty filter does not prove no other uncertainty exists.
`agmi recover inspect --operation ID` is read-only but **private**: do not
forward the captured payload, admission evidence or identifiers.

| Evidence | Safe next step |
|---|---|
| In flight or bound to a job/transaction | Let active reads reconcile; inspect `agmi reads` and retry floors. A past epoch alone is not terminal. |
| Current unbound, including unassessed work | Inspect the operation and lane policy. No identifier means no safe job lookup; do not guess one or resend. |
| Model uncertainty | Inspect the attempt and regeneration policy. `recover-model` is separate stopped maintenance, not a submission repair. |
| Historical unbound, unacknowledged | Review privately; preview the matching audit bucket below. |
| Retired 404 | No automatic polls. Retain the fence, review for acknowledgement or use stopped on-demand resolution if new evidence warrants it. |
| Acknowledged history or closed settlement window | Retain for audit; no cleanup required. A closed window is not checkpoint finality. |

Unused same-epoch Answer retry budget does not make an older unbound outcome
current once a newer epoch is established. For Judge, an exact `already_attempted`
exclusion can count as historical after two epoch advances when a fresh,
complete inventory postdates the operation. This is not proof of settlement
or permission to retry. `recover triage` excludes automatic waits and live
dispatches from `actionable_count`. `uncertainty_summary.awaiting_checkpoint_finality`
is still the combined total; use `active_awaiting_checkpoint` for open waits
and `settlement_window_closed` for history.

For `ack`, only a bulk **preview** can run alongside the writer. Optionally
narrow either bucket with `--lane` or `--older-than` (at most 500 per run):

```sh
agmi recover ack --bucket historical_unbound_unacknowledged --dry-run
agmi recover ack --bucket retired_404 --dry-run
```

**During authorized maintenance:** Stop the writer (pause alone is insufficient).
Recheck the scope, then remove `--dry-run` from the reviewed bucket command, or
acknowledge one inspected item with `agmi recover ack --operation ID`. A preview
is not a reservation. `ack` is an **audit-only local write**: it does not change
the outcome, waive a fence, refund an attempt or authorize replay. Unbound
unknowns never auto-expire by age. Restart only according to prior operator intent.

**Resolution is not inspection.** With the writer stopped, `agmi recover resolve --operation ID` can make an authenticated network read and write reconciliation
evidence to the journal. Check attempted versus skipped, the evidence source and
any restriction or retry deadline. Optional `--job-id` or `--txid` must match the
existing binding. A timeout, missing assignment or later policy grant cannot
supply terminal proof.

Historical refusal recovery is a separate, local-only operator action with the
writer stopped:

```sh
agmi --json recover resolve --operation "$OPERATION_ID" --refusal --dry-run
# Review eligibility and evidence_limit, then use that preview's token.
agmi --json recover resolve --operation "$OPERATION_ID" --refusal --apply "$PREVIEW_TOKEN"
```

This retires an eligible operation as `refused`, not successful and not scheduled
for replay. Retained request, artifact, submission evidence, retry floors and
dispatch history remain intact; the resolution is audited. A changed preview
cannot authorize application, and repeating an applied token is idempotent.
Recovery requires positive retained refusal evidence and excludes bound or
contradictory acceptance evidence. Old generic `service_unavailable` or
`endpoint_halted` diagnostics do not establish the exact halt response and cannot
authorize historical 503 recovery. Missing original response details remain an
explicit evidence limitation, not reconstructed proof.
An unexpired server delay blocks retirement even if a crash interrupted the
normal retry-timing update after response capture.
For legacy 429s, approval applies the developer-reported pre-acceptance contract
to the retained status/category. Original response fields that were not retained
cannot be rechecked; this is an explicit recovery-policy decision, not newly
observed upstream execution evidence. Any retained acceptance or contradiction
evidence still excludes recovery.

### Inference and dispatch boundaries

Admission and actual handoff are distinct. Account and lane gates fence new
starts through native spawn, the `omp` request write or spool publication.
Waiting for locks or revalidation consumes the original budget; handoff checks
do not renew it. The initial HTTP attempt also rechecks its cutoff. Pause
acknowledgement cannot cancel inference or a request already sent.

AnswerLoop admits the **run** against the participation permit, not a new run
per slot. Live model calls reuse fresh challenge evidence and wait for a refresh
when it expires. A newer prompt, an epoch change or an already-answered
challenge stops spending on the old work. Neither backoff nor a refresh extends
the original deadline. Submission of the winner remains a separate admission
decision. For spool work a visible request can still be
`NotStarted` when a winning `Void` proves it was **never claimed**. A claimed
or indeterminate start is not refunded on timeout. See the [spool arbitration
rules](SPOOL-HARNESS.md#1-five-noun-mental-model).

Models return only task payloads: an answer, or a score and reasoning. agmi generates the native invocation identity outside the prompt and validates the returned native run against it. Hermes additionally binds the session, task, turn and exact current user/terminal assistant boundary; OpenClaw must return the invocation's native run ID. Unsupported native APIs fail preflight; mismatched completion evidence remains unknown and charged, not a valid artifact or permission to submit. Historical binding failures are not repaired by this cutover. Existing harness installations and authentication are untouched.

Assignments use the returned `answer_epoch`, never the inventory's current epoch. Bounded offset pagination deduplicates canonical transaction IDs, preserves partial coverage and prioritizes supplied expiry with deterministic ties. Moving/partial inventories never prove a sent operation failed. Missing target metadata triggers selected-transaction hydration; missing authoritative original words prevents judging. Supplied author history is candidate-bound and labelled missing, supplied or truncated; supplied does not mean exhaustive. Answer novelty context may include locally submitted text with unresolved acceptance.

Discovery persists its offset after validated pages, continuing bounded four-page windows across restart rather than repeatedly visiting only the first 400 assignments. Offsets above 10,000 remain traversable. Partial, duplicate-heavy or nonzero-start windows never establish complete absence; prepared targets retain their own bounded freshness lookup. Permanently obsolete unsent preparations retire without waiting for admission, while temporary backoff or capacity blockage preserves reusable work.

## Doctor and unattended status

```sh
agmi doctor
agmi doctor --repair
```

`doctor` is local and read-only by default. It combines health, separate answer/
judge/mine progress, intervention requirements and eligible guarded repairs.
It does not contact MinePOA, invoke a model or read credentials. Add `--json`
for the same machine-readable assessment.

| Command | Question it answers |
| --- | --- |
| `status` | What does the local snapshot show for each lane? This does not check disk headroom. |
| `health` | Do the selected operational checks pass, including the configured disk check? |
| `doctor` | Which lanes have a verified unattended path, and what should I inspect? Also previews guarded repairs. |
| `service status` | What did user systemd observe for the controller, last health probe, and timer? This does not establish lane health or admission. |

Human diagnostics separate the controller, each lane, and retained risk. Use
`--json` for `agmi.cli.v1`, and `--verbose` on `status`, `health`, or `doctor`
for retained evidence omitted from the default report.
Readiness and intervention use the same evidence expiry. A stale completion can
leave health degraded while the controller refreshes it automatically.
Nonblocking historical uncertainty is still reported as risk, not as a current
new-work blocker, under finite as well as unbounded policy. Current actions take
precedence over background reconciliation. Shell-rendered actions preserve the selected configuration path.
Where retained evidence identifies blocking local operation IDs, use `agmi operations list` to inspect them. A bound evidence read returning 404 does not prove the original submission failed or that another poll will settle it. A scheduled poll is not permission to replay.

`intervention.next_observation` identifies a relevant local identity, job or
receipt read when the evidence supports one. It names the read owner (which
can differ from the blocked lane), the local operation and binding
revision when applicable, and the governing read floor. It describes the
earliest evidenced observation, not when all blockers will clear. A read
that is eligible is not necessarily scheduled to run immediately. For a
bound 404 the diagnostic separates historical cadence qualification from
the floor actually governing the next eligible poll.
For a selected bound read, `work.<lane>.next_at` uses the same floor and is
absent while the read is in flight. `operations list` uses the same captured
runtime policy and lane revisions without loading guidance from disk.

In diagnostic JSON, `retry_floor` identifies the latest recorded admission wait;
`next_at` cannot precede an active request restriction just because an operation
backoff expires sooner. The existing `shared_server_restriction` reason code
can also describe a local or unattributed restriction. For read waits,
`server_floor_at`, `local_retry_at`, and `retained_floor_at` distinguish server
minima, local delays, and conservative legacy floors.
`unattributed_shared_floor_at` reports a later shared floor without reliable
source evidence. This does not change when the controller retries.
Accepted/included work awaiting finality is also background follow-up when the canonical policy permits fresh participation. Its age alone does not make an open lane unhealthy. Same-work uncertainty, unavailable fresh evidence and actual admission fences still do. Model-failure diagnostics come from immutable model completion, not a later receipt or protocol error.
Use the [decision and exit table](#operator-decision) rather than treating a
successful snapshot or scheduled retry as proof of remote finality.
`status.assessment_scope` makes its local snapshot scope explicit; it does not
probe filesystem headroom. `health`/`doctor` include their configured disk check.
Each `work.<lane>.operational` describes current lane health;
`work.<lane>.background_recovery` separately describes retained outcome follow-up
and inspection actions, not retry authority or a requirement to clear history.
`lane show`, `lane pause` and `lane resume` report control/admission evidence;
they do not certify operational health.

Each `work.<lane>` separates `intent` (requested and effective mode, pause,
and reload), `admission.state` (whether the local write path is fenced), and
`continuation` (what can continue unattended). `continuation` identifies the
next stage, reason, and a not-before floor when one was established. An
`automatic_step` can be narrower: preparation may be eligible while submission
is fenced; a job may be polled while its outcome remains unknown.

For Judge, `assessment` reports coverage, expiry, candidate counts, and
exclusions. A complete `0/3` with three conclusively exhausted assignments
means no retry remains for those assignments, not that a human must intervene
before the controller can grade new work. A separate assignment on backoff
still has its own wait. Expired or missing inventory is not evidence of zero.

The legacy `progress` and `intervention` fields remain; root
`intervention.owner` identifies the controller or lane responsible for the
primary recommendation. `next_actions[].disposition` separates inspecting,
waiting, changing intent, and explicit repair. A suggested mutation is not
authorization.

| Intervention | Operator meaning |
| --- | --- |
| `none_required` | No intervention indicated for this lane; inspect progress and effective mode. |
| `automatic_recovery` | A local recovery step is evidenced. Check the live controller and whether the step is only a read; a next observation is not a resolution. |
| `operator_required` | A known fence requires operator action; use the reported action, not a blind replay. |
| `undetermined` | Evidence is missing, stale or inconclusive. Inspect before assuming recovery or failure. |

Root `intervention.unattended` is `true` only with an attributable continuous
controller, resumed participation, an active capability, and no required
human intervention or unknown required path. `false` also covers deliberate
inactivity; `null` preserves insufficient evidence. A heartbeat, `run --once`,
or a matched process without current journal evidence does not establish
continuation. Completion is scoped to fresh local evidence, not rewards.

The installed `agmi-health.service` uses [managed exit codes](#command-exit-codes).
A qualified wait does not change `ok`, `healthy`, readiness issues or authority.
An independently failing check is not excused by another lane's retry deadline.
The read-only probe runs without a private `/tmp` mount so its Linux user
namespace can verify the controller executable in `/proc`. The controller
and its native model workspace remain isolated; if process attribution is
unavailable, the probe does not claim a proven wait.
Doctor probes user-systemd autostart and linger only for the installation it can
attribute to the selected configuration. Caller-managed installs need their own
supervisor checks. Inspect service and timer separately: a dangling timer link
needs review even with the service enabled. If writer authority is unavailable,
check `writer_authority.state` and `recovery_prerequisite` before attempting repair.

### Guarded doctor repair

`doctor --repair` authorizes only token-fenced refusal recovery and local legacy
identity-evidence normalization. **Each invocation creates and freezes its own
candidate set.** A previous read-only preview is not an approval token or a
reservation. No copied tokens or IDs are required. Check eligible, shown and
omitted counts; `agmi --json doctor --verbose` gives more detail. For execution
the 2 MiB updater receipt budget reserves 128 KiB for other fields and allows
7,680 rows (`2 × eligible + ineligible`, including possible outcomes). An
oversized plan fails with `repair_receipt_too_large` before service stop or
repair; it is never silently applied as a truncated batch.

Before managed stop, doctor checks saved companion metadata and routing
eligibility under existing authority without rebinding the account. On managed
Linux installations, invoke standalone `doctor --repair` from the selected
managed release executable (`~/.local/bin/agmi`) rather than an out-of-sync
standalone binary on `PATH`. An invalid
[origin policy](#configurable-origin-fallback-configoriginstoml) blocks repair
(`execution=not_started`); fix it before requesting repair again. Eligibility
and tokens are rechecked under the configuration, account and admission locks.
Changed candidates are skipped, not replaced with newly eligible work.

Review evidence limits and retry floors for each refusal class. Legacy 429 retirement
uses the developer-reported rejection policy: the original response body was not
retained, hidden contradictions cannot be ruled out, and no new upstream
verification is performed. This proves no independent finality.

Older builds used the same identity flag for a timeout and an actual rejection.
Doctor can normalize an eligible legacy `false` flag into explicit
`legacy_unknown` evidence, preserving the original failure and an audit record.
It does not infer why that old check failed, mark identity verified, rotate
credentials or clear a classified authentication/account mismatch. Changed
evidence between preview and application is not overwritten; the repair reports
`skipped`, including through `update --repair`. Repeated repair is a no-op.
Legacy identity flags can be normalized within a supported current journal; doctor does not perform a schema conversion. Use explicit migration for older journals. Retry deadlines, prepared work, uncertain submissions and model attempts remain intact; normalization is not verification.

Only when eligible work exists, doctor can stop a validated matching canonical
Linux user-systemd runtime and restore its previous running state. A previously
stopped runtime stays stopped; pause, configuration, guidance, timer and enablement
are preserved. Normal graceful-shutdown uncertainty remains possible. A restored
runtime may resume its already-configured network/model work; doctor itself
does not replay submissions or authorize model abandonment/regeneration.

Noncanonical configurations, absent installations and unsupported hosts remain
caller-managed: repair requires their writer to be stopped. Failed integrity,
ownership, override or manager checks on an existing canonical installation
refuse automatic repair; correct the installation or use explicit stopped-writer
recovery. Doctor does not kill unmanaged processes.

`repairs` separates eligible, ineligible, applied and skipped records, failures
and restoration evidence. Partial progress is retained. Ambiguous writes,
generic historical 503s and model-only unknowns are not cleared. No history reset,
nonce change, capacity increase or policy relaxation occurs. Failed restoration
requires attention; a hard kill, process abort or host failure can prevent it.
A newly restored process without a fresh controller observation remains
`undetermined`, not a claim that participation has resumed.

`repairs.counts` are exact when available, independently of compact detail.
Inspect each outcome, any failure and runtime restoration separately. A repair
can be `applied` yet the command exit nonzero because the account remains paused,
other blockers persist or a later step failed. Missing receipts after launch do
not establish that nothing changed; inspect before retrying.

## Storage ownership

Use `agmi config show` for configured paths and `agmi config state-path` for the resolved journal directory; neither requires reading credential contents. Managed installations keep configuration under `~/.config/agmi`, immutable releases under `~/.local/share/agmi/releases`, and OS registration links in `~/.local/bin` and `~/.config/systemd/user`. The journal uses the configured `state_dir`, which can differ from the release parent. Existing configured locations and account-authority locks are not relocated by an update.

The default `~/.config/agmi/credential` is a private hosted MinePOA API key, not a self-custody wallet signing key or seed phrase. Referenced credentials may live elsewhere; they are not automatically owned for deletion. Preserve credentials and guidance separately from disposable workspaces and release artifacts, and keep credential backups private.

The journal/WAL, canonical account bindings, registration intents/captures and retained request restrictions are durable evidence. Report records under `state_dir/reports` also carry retry minima; removing a file called a cache is not permission to forget a server restriction. Back up a consistent journal with SQLite-aware or fully quiescent procedures, not the live main file alone. A backup is not automatically a restartable clone.

Fresh initialization and registration use the same platform data-directory default for journal state. A retained registration attempt keeps its originally bound destination, including older config-local state, even if the current environment/default changes. The shared default may already contain managed releases; existing journal/WAL/SHM artifacts still prevent registering a new identity into it.

## Supervision

The canonical Rust Linux user-systemd installer stages versioned matching binary/unit sets under `~/.local/share/agmi/releases`; no user-systemd shell installer is shipped (`install.sh` only downloads and verifies the standalone binary). State, credentials and native authentication stay outside those release sets. Build from this Git checkout or a Cargo package retaining `.cargo_vcs_info.json`; `agmi build-info --manifest` exposes commit, dirty marker, target, schema and embedded unit/adapter checksums. The installer requires known commit/dirty labels. Cargo package VCS labels are metadata, not signed source proof; an archive without either its own Git identity or valid Cargo VCS metadata remains unknown.

```sh
# EXPECTED_SHA256 must come from an operator-trusted source.
agmi install --binary /absolute/path/to/agmi --sha256 "$EXPECTED_SHA256" --dry-run
agmi install --binary /absolute/path/to/agmi --sha256 "$EXPECTED_SHA256"
agmi service start
agmi service status
# Inspect configured modes and health, then explicitly authorize participation:
agmi resume
```

Fresh `install` stages and activates a verified release while stopped, then enables the user units (`Type=notify` with `READY=1` emitted after initial runtime state refresh and `STOPPING=1` on shutdown, `LimitCORE=0`, and `Environment="AGMI_MANAGED_SERVICE=1"` on canonical `--config "%h/.config/agmi/config.toml"`); it does not start or resume participation and refuses an existing installation. Passive `doctor` output also reports `credential_custody` (`two_uid_configured` vs. `single_uid_fence_only`) based on local file ownership without probing external accounts. Rust owns filesystem changes, hashing, unit rendering and cutover control flow; only system integration invokes `systemctl`/`systemd-analyze`. `service start|stop|restart|enable|disable|status` provides explicit supervision controls without changing participation pause. Linux user-systemd and the standard configuration layout are required; configure user lingering if supervision must survive logout.

### Single-active named profiles

One managed `agmi` instance can hold multiple isolated account profiles while running **only one active profile at a time**:

```sh
agmi profile list
agmi profile create staging --account "$ADDR" --api-key-file /path/to/key
agmi profile create staging-copy --from default --account "$ADDR2" --api-key-file /path/to/key2
agmi profile show staging
agmi profile switch staging --drain-seconds 60 --dry-run
agmi profile switch staging --drain-seconds 60          # preserves target pause state
agmi profile switch staging --drain-seconds 60 --resume # explicitly resumes target
```

- **Isolation:** `default` uses the canonical `~/.config/agmi/config.toml` layout. Named profiles live under `~/.local/share/agmi-profiles/<name>/` (`config.toml`, `state/`, guidance files) with strict cross-profile namespace, account, credential, and `state_dir` disjointness. `--from` clones capability settings and configured guidance roles only — never SQLite state, credentials, or webhook secrets.
- **Selecting a profile on CLI commands:** Pass global `--profile <name>` or set `AGMI_PROFILE=<name>` (mutually exclusive with `--config` and `--root`) to inspect or administer any inactive or active profile directly.
- **Drain-safe atomic switch:** `agmi profile switch` drains the active profile under the profile namespace and installer leases, stops the managed controller, atomically advances the active target pointer, restarts the managed service (verifying `systemd` `InvocationID` rotation), and preserves the target profile's paused state unless `--resume` is explicitly passed. Interrupted switches recover deterministically from durable switch state on rerun.
- **Rollback boundary:** Shipped systemd units keep canonical `--config "%h/.config/agmi/config.toml"` so hosts running `default` roll back cleanly to `v0.7.1`. If a named profile is active (`active_profile != "default"`), switch back to `default` before downgrading below `v0.8.0` (downgrading directly is refused with `profile_downgrade_refused`).

Disabling boot activation preserves the exact unit-definition symlink targets,
including relative targets, so a later `service enable` remains possible without
reinstallation. Unexpected replacement definitions are not overwritten or reported
as successfully restored. Disable/enable does not start services or change pause.

`cargo install` normally puts the administration CLI in `~/.cargo/bin`; service installation separately manages `~/.local/bin/agmi` through its release activation pointer. Updating the Cargo-installed CLI alone does not update a running service. `agmi update` updates the canonical managed service, not arbitrary executables on `PATH`; it inspects the selected managed release rather than assuming the invoking CLI is the installed version.

### Stable-release updates

```sh
agmi update --check
agmi update --dry-run
agmi update
agmi update --repair
```

The default source is the latest published stable GitHub release in
`tomismeta/agmi`, not the `main` branch. Discovery reads bounded release metadata
over HTTPS, requires the exact six-asset release set (`BUILD-INFO.txt`,
`SHA256SUMS`, `SHA256SUMS.sig`, the target binary tarball, the third-party
sources tarball, and the `.crate` archive), and verifies the pure RFC 8032
Ed25519 signature in `SHA256SUMS.sig` over the exact raw `SHA256SUMS` bytes
against compiled release signing public keys **before** parsing any manifest
line, selecting hashes, trusting availability, or downloading an archive.
Downloads remain limited to the fixed publisher and at most three manual HTTPS
redirects to allowlisted GitHub release-asset CDN hosts. Archive and
extracted-binary digests, target, embedded identity and stable update protocol
are checked before handoff. The incoming target classifies actual source data;
archives cannot supply arbitrary extraction paths or symlinks.

Every new remote discovery from `v0.5.0` onward fails closed on signature or
trust errors with bounded diagnostic codes (`update_signature_missing`,
`update_signature_invalid`, `update_trust_unavailable`,
`update_version_conflict`) without leaking file contents or disabling ongoing
participation. Pre-signing `v0.4.4` binaries do not verify `SHA256SUMS.sig` on
a first network upgrade; bootstrap them from independently verified release
assets using local `agmi update --binary <path> --sha256 <digest>`.

`update --check` is a network read plus a passive user-cache write. It needs no
configuration, journal or daemon. Failed or refused fresh checks exit nonzero;
inspect availability, reason and dated last-good evidence. Neither `--check` nor
`--dry-run` executes incoming code, activates, repairs or converts. Operational
compatibility is `not_assessed`, not a promise of installability. `--check` cannot
be combined with `--migrate`.
Automatic activation requires verified signatures, host/build compatibility,
protocol fencing and conservative version/commit ancestry evidence. Dirty,
divergent or unproven source ordering is not resolved by downgrading. Equal
stable versions with differing commits or digests refuse online replacement
(`update_version_conflict`), and clean same-commit/different-digest rebuilds
likewise refuse online substitution (`same_commit_different_build_preserved`);
different builds of the same version or commit are never silently substituted.
The selected-release fence is rechecked under the installer lock. Explicit local
sources remain operator-selected: to intentionally adopt an Ed25519-signed
published release of the same semver over a pre-tag or local build, verify all
six published release assets offline against the pinned signing key with
`tools/sign-release.py verify` (extracting only `agmi` into private staging and
checking its digest against `binary_sha256` in the authenticated `BUILD-INFO.txt`,
not the tarball digest), then install explicitly via
`agmi update --binary <staged-agmi> --sha256 <binary_sha256> --drain-seconds 300`.
Local `--binary --sha256` authenticates the operator-supplied binary digest;
publisher provenance comes from the preceding offline Ed25519 verification.


Incoming published builds must advertise `update_protocol=1` in their verified
build manifest: this guarantees support for the lock-held selected-release fence.
Older builds without that protocol (including the original v0.1.0 artifact) and
unknown protocols are reported as incompatible during discovery, never offered
for automatic activation. Explicit local installation remains available; the
updater does not weaken its concurrency safeguard to accommodate older installers.

Protocol 1 fences distribution/selection, not universal data compatibility. Its
fixed required manifest fields remain unchanged; journal format is positive bounded
identity metadata, not equality with the downloading caller. A future target must
understand the actual source, request a real decision or refuse before unsafe
maintenance. A journal-number change alone needs no bridge or updater-protocol
bump. Frozen published clients retain the one-time bootstrap limitation above.

Downloads finish before managed cutover. A private
`~/.local/share/agmi/releases/.update-state.json` captures the pinned source/target
and original intent before disable/stop/pause. Its stable routing header is readable
independently of the target-owned payload. Reruns reconcile that same target, not a
new latest release. Corrupt/unknown records, missing or changed retained binaries,
unknown protocols and selection outside the recorded source/target refuse.

The permanent mode-0600 `.install-lock` uses an OS-lifetime lease, not age/PID
reclamation; never delete or replace it. An old installer lock directory reports
`legacy_install_lock` and needs explicit inspection, never automatic stale deletion.
Frozen installers do not understand the new regular-file lease. The updater's
retained control child shares validated ownership; runtime/provider children do not.

Identity, credentials, model/reasoning settings, guidance, budgets, uncertainty,
charges and retry floors are preserved. Compatible updates keep configuration
bytes, pause and generation unchanged; conversion may canonicalize formatting and
invalidate stale grants. No account reinitialization, model abandonment, replay,
budget reset or journal rewind occurs. Running, paused and stopped intent remain
independent; runtime-only enablement expires across a changed kernel boot.

Later canonical controls—including same-valued pause/resume/stop—durably cancel
historical automatic restoration. Global pause restoration is conditional under
the account admission gate and one SQL transaction. Raw `systemctl`, external
editors and retained older CLIs are not transactionally observable controls: do not
race them against an update; inspect conflicts instead of assuming their intent
can be inferred. A cancelled completed conversion may finalize without restoring
old activity/pause/boot intent, reported explicitly as `cancelled`, not `restored`.

After a successful ordinary update or no-op, the selected executable runs
read-only doctor by default. `update --repair` instead authorizes the same
[guarded repair](#guarded-doctor-repair), including its frozen invocation,
receipt cap and legacy-429 limitation. Checks, dry runs and failed installations
never start repair. A later repair or drain refusal can exit nonzero **after**
installation; inspect installation, repair counts, truncation and restoration
independently. Older selected binaries may omit `operator_decision`; use the
[legacy fallback](#operator-decision), not a fabricated CLEAR.

JSON `data.update`, `data.installation`, `data.compatibility`, `data.migration`,
`data.restoration`, `data.repair` and `data.readiness` are separate outcomes.
`installation.operation_mode` identifies recorded `standard`/`maintenance` mode,
including a plain rerun of stopped maintenance; absent mode evidence stays unknown.
Decision, conflict, recovery and restoration-incomplete outcomes imply no rollback
or permission to restart. Explicit maintenance reports restoration `not_needed`,
never verified prior-intent restoration, and does not run doctor/repair automatically.

Structural restoration verifies actual executable digest, current systemd
MainPID/InvocationID, effective configuration revision and authority. Aggregate
`healthy=true`, empty uncertainty, fresh upstream evidence and model/provider calls
are not installation gates. Unhealthy doctor evidence does not undo an update;
readiness may be unavailable if the selected binary cannot provide that contract.
The report identifies that doctor executable's release and rechecks selection
afterward. Changed or unverifiable selection makes diagnosis `stale` and removes
readiness claims; completed repair effects remain reported. Guarded repair itself
retains the existing installer lock and runtime validation. This is a point-in-time
observation, not a guarantee that another operator cannot update afterward.
There is no background updater, release channel switch or automatic rollback.

Explicit pinned/offline paths remain available:

```sh
agmi update --binary /absolute/path/to/new-agmi --sha256 "$EXPECTED_SHA256" --dry-run
agmi update --binary /absolute/path/to/new-agmi --sha256 "$EXPECTED_SHA256"
# Or stage without activation, then activate the returned release ID:
agmi install --stage-only --binary /absolute/path/to/new-agmi --sha256 "$EXPECTED_SHA256"
# Also accepts an already retained compatible release:
agmi update --release "$RELEASE_ID"
```

Updates preserve independent runtime/timer activity and boot enablement; `--stopped` selects a stopped cutover. A conflicting stopped/maintenance override on an existing durable operation refuses instead of silently restoring activity. An incoming binary is privately copied and digest-checked before execution; its embedded installer/assets own cutover. Explicit local sources make no discovery requests. Dry-run is nonexecuting, not proof of operational compatibility. Installed, loaded and running identities are separate evidence.

Release staging and activation use synced artifacts and atomic publication/pointer replacement. An incomplete cutover preserves bounded phase/control evidence and its pinned record; failure never automatically reverts selection or journal. Once participation has been conditionally restored, a later timer/diagnostic failure does not blindly stop or erase completed progress. Delegating-parent interruption can retain the child's completed evidence without claiming either rollback or a stopped service. Inspect those outcomes and rerun pinned recovery.

Before manager-facing actions, agmi requires the OS account's canonical home, matching manager unit-search paths and loaded-unit file ownership. `manager_context_mismatch` requires correcting HOME/session selection or resolving conflicting units; `service_state_unavailable` requires readable, stable runtime/timer state before retrying. Stage-only writes the release tree without creating binary-link/user-unit directories or contacting the manager. Retained rendered units are checked against their binary's embedded template hashes, not just mutable checksum files.

Installer failures include a finite `failure_code` and relevant repair guidance without forwarding raw subprocess output. Installation needs an executable temporary filesystem for its private candidate copy; use an appropriate `TMPDIR` when the default temporary directory is mounted `noexec`. Do not disable host protections globally to install a release.

Compatible updates use normal activation without extra pause/resume. Completed
unsent drafts survive stop/start and are revalidated before dispatch; paused/off
or obsolete work is not silently revived. Clean shutdown captures completed model
results; genuine unfinished execution remains uncertain.

Older configuration/journals use canonical conversion through plain update when
preservation is proven, not implicit `recover adopt`. Initial legacy adoption
remains an explicit approval. Current-format first anchoring requires intact
writer, account gate, binding/UUID/witness and lane evidence. Stop every controller
and native task first: an unanchored gate cannot prove that an older detached gate
has no owner. Writer-only anchoring is not complete account authority. Inode
continuity is not proof of a live process; inspect authority prerequisites before
resuming. Missing established authority is never recreated, and adoption is not
proof that an old snapshot is current.

Missing or unsafe unanchored lock evidence reports `authority_incomplete`, not an adoptable first-anchor state. Do not delete or recreate locks to make adoption pass.

Retained binaries are rollback candidates only when journal compatibility matches
and the digest-verified target reports `bound_dispute_fence=1` via
`build-info --installer-capabilities`. That check is separate from the v1
release manifest. An unfenced target can be staged and inspected, but managed
activation refuses it (`target_replay_fence_required`), even with `--stopped`
and both units disabled. The refusal leaves the selected release and service
intent unchanged. Do not bypass it by directly launching the older binary
against the journal. If no compatible target is available, stop or roll forward
without rewinding state.

The current CLI also refuses `service start`, `restart`, and `enable`, and
detached controller startup or mutating recovery for the canonical managed
configuration, if the selected release lacks the fence
(`selected_replay_fence_required`). Inspection, `service stop`, and
`service disable` remain available. The refusal does not disable existing boot
activation; explicitly stop and disable an old selection if leaving it in place.

Staging checks artifact/retention space plus a 256 MiB journal/WAL reserve without pruning history. There is no automatic release pruning: protect the selected release, releases still used by live processes, pinned update source/target/definitions and validated compatible recovery artifacts. Age, directory count or unavailable process observation cannot prove a release is unused. Never delete the permanent installer/account lease files, pending transaction, journal/WAL, credentials or unknown outcomes to free space. Any cleanup needs a separate owner-verified inventory and authorization.

The example uses control-group cleanup, restrictive umask, private temporary files and restart-on-failure. The service manager owns private model scratch at `%t/agmi` (normally `/run/user/<uid>/agmi`); each native child uses its own private invocation workspace as `TMPDIR`. Foreground execution retains the OS-selected temporary root. Runtime storage can be memory-backed and capacity-limited; do not put update archives or durable state there. Explicit start-rate limits also count manual service starts. `TimeoutStopSec=infinity` prevents systemd truncating captured deadlines; agmi bounds shutdown, but a shutdown bug still needs operator intervention.

`PrivateTmp` namespace enforcement depends on systemd/kernel support. Private managed model workspaces do not depend on it: their service-owned runtime root and per-invocation permissions remain the storage boundary.

Workspace allocation failures distinguish a missing/unusable root, capacity/quota, permission/read-only filesystem and other local faults. Inspect the running controller's temporary root, not just the diagnostic CLI's environment. Doctor reports guidance but `doctor --repair` does not repair model workspaces. A restart can renew a deleted private temporary namespace, but it stops active model calls; assess in-flight work before explicitly restarting. No local fault authorizes replay or resetting attempts, identities, pause state or retry floors.

Do not rename, replace or delete an active temporary root or workspace. Cleanup follows owned pathnames; it does not recover externally rebound paths. A manually displaced root can retain files outside systemd's managed pathname, even after shutdown. Preserve it and inspect ownership after callers end; do not treat namespace renewal as permission to delete active work.

Account locks live under `.agmi-account-locks` in the operating-system user's canonical home, independently of the state directory and `HOME`/XDG overrides; a tighter sandbox must allow access there. The example is not a complete security sandbox for a compromised harness or local account.

### Passive release notices

Human/JSON `health`, `status` and `doctor` show `release_advisory` from a local durable record without networking, creating or migrating files, or changing their verdict. Availability (`current`, `available`, `unknown`) and freshness (`fresh`, `stale`, `missing`, `unavailable`) differ. `storage`, `adoption_required`, `retry_not_before` and `next_due_at` expose storage and retry state. Notices compare the selected managed release, not a stale invoking CLI or last-reported daemon. Running/selected mismatch calls for service inspection, not another installation. Unmanaged/custom builds use their installation owner; a notice is not permission or proof an update is installable.

A normal managed daemon checks asynchronously with startup staggering and at least six hours between automatic attempts. `AGMI_UPDATE_CHECKS=0` disables them; invalid values also disable them. Set it in the foreground process or a user-service environment override. Effective background policy is captured separately from TOML. Disabling it does not hide applicable cached evidence or prohibit explicit checks.

Checks share a private permanent OS lease and bounded 128 KiB durable record under the OS account home's `.local/share/agmi/update-advisory/`. This account-wide evidence does not follow a configured journal, `HOME` override or `XDG_CACHE_HOME`; it is durable restriction and attempt evidence, not a disposable cache, and its loss or inaccessibility is an error rather than permission to recreate an unrestricted record. Signed discoveries namespace their opaque attempt and good context strings with `signed1:<sha256(sorted raw pinned public keys)>:` inside the unchanged record schema so unsigned legacy records (including prior `v0.4.4` entries) and foreign keysets never confer positive availability while still preserving durable retry floors (`retry_not_before`, `next_due_at`) and unfinished-attempt fences. Explicit checks have a 20-second total budget and five-second logical request budgets; source throttling floors also apply explicitly. Failed checks preserve dated compatible good evidence, never fresh success. There is no sender, automatic install, delivery ledger or channel credential store; notices are not host-down monitoring.

Ordinary automatic/explicit checks adopt the previous `~/.cache/agmi/update.json` (`XDG_CACHE_HOME` when set), preserving retry floors, due times, incomplete attempts and dated evidence. Adoption requires a stable selected owner after the native update transaction; pristine unmanaged standalone checks still need no configuration or journal. Before this one-time cutover, finish pre-cutover release-check processes, including standalone waiters. Retained old binaries thereafter are inspection/recovery artifacts, not supported controller or release-check invocations: new code cannot fence unchanged old checkers. The exact adopted source record is retired only after durable commit; its old lease is left inert. There is no separate adoption command or automatic pruning.

Normal shutdown cancels discovery and allows 2,500 ms for local finalization, preserving prior evidence and source floors. A hard kill or failed/stalled record commit beyond that allowance can instead leave `previous_attempt_incomplete`; further checks then refuse because a missing source floor has no provable expiry. Inspect storage before recovery—deleting evidence is not proof that a restriction expired. Missing, malformed or inaccessible durable evidence remains unknown; it is not permission to recreate an unrestricted record. This exceptional advisory failure never blocks participation or changes account health.

### Help, completions and following logs

`agmi --help` lists everyday workflows; command-specific help explains examples
and side effects. `agmi --json commands` describes effects and output contracts
without loading configuration. Shell completions come from the same command
definitions, not a separately maintained command list:

```sh
agmi completions bash
agmi completions zsh
agmi completions fish
agmi logs --follow --limit 50
agmi --json logs --follow
```

Completion output is a script on stdout, or a normal `{shell, script}` data
envelope with `--json`. Printing it never installs shell files.

Snapshot `logs` is unchanged. Following first emits the selected retained tail
oldest-first, then newly recorded event IDs. JSON mode emits one `agmi.cli.v1`
`log_event` envelope per line with only `id`, `at`, `event` and `kind`. It does not
read private payloads, credentials or guidance, initialize state, or call an API.
Ctrl-C/SIGTERM and a closed output pipe stop following cleanly.

The journal normally retains only the newest 2,000 events. Following uses bounded
pages and short read snapshots; it does not pin the WAL while waiting. A retention
gap, regressed cursor or replaced journal stops with a specific error instead of
silently skipping or replaying records. Restart following explicitly after
inspection; it cannot recover already-pruned history.

### Local health checks

```sh
~/.local/bin/agmi --config ~/.config/agmi/config.toml --json health
systemctl --user status agmi.service agmi-health.timer
journalctl --user --user-unit=agmi-health.service
```

`agmi --json service status` also reports `data.manager.controller`,
`health_probe`, and `health_timer` independently. A failed previous probe
and a running controller can coexist. The previous probe's exit code is not
the result of a new health check; `data.output` retains legacy manager text.

Health is a local, read-only check: no network requests, model calls, credential/guidance reads or state initialization. Unhealthy checks return nonzero with structured issues for stale/stopped execution, blocked or unobserved admission, overdue work, missed-answer evidence, identity failures, inactive participation and low disk space. Evidence reflects local observations, not a fresh network verification or proof of rewards. Warnings are reported separately from health failures: a healthy runtime may have warnings, and warnings alone preserve a successful exit status. Healthy with warnings still reports attention required. Historical unknowns alone never fail a lane with a genuinely open fresh path, under finite as well as explicitly unbounded policy; this never turns age, missing jobs, or unrelated acceptance into terminal evidence. Neither warnings nor a healthy result permit replaying uncertain work.

`hosted_identity_unobserved` means no identity result exists yet for unpaused active participation. It is an operational readiness failure, not a fabricated mismatch; the evidence stays null. Paused or read-only installations do not acquire this failure merely for avoiding upstream requests.

`hosted_identity` separates the latest verification outcome from availability:
timeouts, disconnected reads, rate limits and temporary server errors do not prove
bad credentials. Automatic recovery requires an identity read in flight or
scheduled pending/observably eligible work that can retry verification. A retained
backoff deadline alone is only a not-before floor, not a scheduled identity job;
without a demonstrated recovery path the result stays undetermined.
Completed answers/mines and an idle judge keep
their progress labels; they do not erase identity uncertainty or independent
operator-required blockers. The existing bounded read backoff remains in force,
including server minimums. Identity outcomes, completed-read evidence and their
retry state are committed together.

Explicit authentication rejection or a confirmed account/chain mismatch requires
operator attention. Later timeouts or malformed replies cannot erase that
rejection; only matching verification clears it. A 403 is a reason to inspect
access policy, not proof that rotating a key will help. Missing or malformed
identity data stays unverified. `hosted_identity_verified` is a derived nullable
summary, not permission to submit: every submission retains the fresh identity
guard. Legacy unknown evidence and successful doctor cleanup are not verification.

Thresholds are CLI options: `--stale-seconds`, `--work-seconds`, `--answer-grace-seconds`, `--min-free-mib` and `--expect-participation`. For deliberate read-only observation use `--expect-participation false`; a live controller is still required. Active work is evaluated against captured deadlines/effective policy rather than silently adopting a newly edited timeout. Health distinguishes desired/effective policy, heartbeat, progress and admission blocking. Repeated unchanged receipts are observations, not fresh transition events.

Participation opt-out waives intentional pause/mode/reload expectations, not
intrinsic controller faults, captured-work deadlines, current bound-read failures
or active-lane accounting. Superseded, wrong-binding and unrelated discovery
failures do not become current-operation dependencies.
`participation.lanes.<lane>.pre_intent_blocker` retains the canonical blocker before
intent overlays: explicit null means none; unavailable evidence is unknown.
Strict uncertainty, manual authorization, quotas and server restrictions therefore
remain visible beneath a pause. This diagnostic field is never a permit.
Disk findings affect the core only and take precedence over start/resume/wait
recommendations. Verified doctor restoration supersedes stale stopped evidence,
not independent faults or the need for a new runtime observation.

Missing or incomplete captured policy, including any lane revision, yields `effective_policy_unavailable`, unknown controller/capability readiness and a failed health check—not defaults or freshness borrowed from desired configuration. An assessment marked stale by its projected authority/control/config stamp cannot establish current work even when its timestamps are recent. `thresholds.timing_source` distinguishes effective evidence from unavailable timing; unknown effective timing and epoch freshness are null. Run a compatible controller normally to publish its loaded policy; never manufacture it by editing the journal.

`operational.status` separates `clear` (no observed operational issue under the requested checks), `blocked` (admission fenced), `degraded` (other operational issues) and `unknown` (required policy or admission evidence unavailable). Top-level `healthy` and the exit status reflect these operational conditions. Retained unknown outcomes are warnings (`pending_outcome_uncertain`), not operational failures by themselves: healthy participation can report `attention_required = true` and `risk.attention_required = true`. Actual admission blocks still fail health, as do stale or missing observations, overdue work, exhausted finite capacity, strict-policy uncertainty gates and other operational faults. Background-resource failure never poisons a healthy sibling lane. This classification never changes journal outcomes, risk counts, admission limits or replay safeguards, and never guarantees every retained outcome will resolve or proves independent finality.

`operational_now` labels current state; `historical_uncertainty` conservatively describes retained-history scope, and the [operator decision](#operator-decision) separates recommended action from audit attention. `severity` retains unknown/blocked/degraded distinctions. Refresh failure is transient only while original complete proof for that same lane remains valid; no new grace timer or borrowed freshness hides authentication, admission or overdue-work faults.

Health exposes `components.controller`, `.answer`, `.judge`, `.mine` and `api.identity`, `api.lanes.{answer,judge,mine}`, plus per-binding `api.resources`. Each health entry has `state`, bounded `reasons`, nullable observation/age and structured next actions; lane entries include effective mode. Resource entries identify owner, purpose, local operation and binding revision—not raw bearer identifiers.

`api.resources_truncated` discloses bounded read presentation; missing coverage is unknown, not proof of automatic recovery. Health still evaluates every `pending_work` operation independently of this presentation cap. Effective timing thresholds are lane-owned under `thresholds.lanes`; no lane borrows another's desired timeout.

| State | Meaning |
| --- | --- |
| `ok` | Recent local evidence supports current operation or a legitimate idle/read-only state. |
| `degraded` | Observed work or a relevant API dependency needs attention. |
| `blocked` | A known controller or capability fence prevents participation. |
| `unknown` | Evidence is missing, stale, inconsistent or future-dated. |
| `disabled` | The effective capability mode is `off`. |

Agents may render `ok` green, `degraded` yellow and `blocked` red, but must retain
distinct unknown/disabled states rather than inventing success. No new health
field changes admission, risk accounting or the existing exit-status contract.
In particular, a degraded or unknown API component need not make overall health
fail when no current work depends on it.

API components describe **last recorded usable reads**, never fresh probes or
write-endpoint availability. HTTP 200 alone is not usable-success evidence.
Old success/failure becomes `unknown` after `--stale-seconds`; an in-flight read
does not refresh the previous result. `last_http_status_observed_at` uses an
independent HTTP-success timestamp for 2xx statuses; it is null for other statuses
because existing journals do not independently date them. Cancellation/recovery
must not make an old status appear newly observed. `retry_at` is a retained
scheduling deadline, not a recovery prediction. Component actions never authorize replay.

Fresh complete judging inventory with no eligible work is `ok` under any participation policy, even when it
contains ineligible entries, unless overdue work or recent hydration failure
needs attention. Partial coverage is not proof of an empty work queue.
Retained unknown effects remain in `risk`/warnings independently of component state.
Completed current work never hides another overdue operation in that capability.
Deliberate read-only observation does not require write-identity verification;
a known identity mismatch still matters. A recent assignment-evidence failure
degrades active judging while selection is missing or nonempty but ineligible,
unless a usable selection/preparation supersedes it. This reports recent failure,
not proof that every remaining candidate needs that endpoint. A fresh empty
inventory or stale failure does not acquire that degradation.

Health checks every entry in `pending_work`, not only the representative oldest `pending` operation, so an old unknown cannot hide later overdue queued, dispatching or model work. Missing admission evidence is reported as `admission_blocked = null` with `admission_unobserved`, never as an open admission boundary.

Awaiting inference admission uses the captured original pending deadline, not a renewed budget or an absent launch timestamp. Expiry is a prelaunch failure condition; a missing historical bound is unknown. A future-dated judge assessment makes clock evidence unverifiable and fails aggregate health, even when the controller heartbeat itself is current.

`oldest_unresolved_operation` and `oldest_unresolved_since` identify historical uncertainty; health also reports `oldest_unresolved_age_seconds`. They do not identify the current cause or duration of an admission block. Use `admission_blocked`, `affected_capabilities` and each `work` entry's reason/deadline for current policy waits.

`work.judge.assessment` and `lane_participation.{answer,judge}` expose sourced opportunity assessments with original `observed_at`, finite `valid_until`, coverage, candidate/exclusion counts and explicit unobserved outcomes. Judge eligibility requires usable parsed input, not merely an identifier. Read-only assessment may hydrate evidence but creates no operations, grants, model calls or submissions. Partial inventory never proves global absence. Account generation, lane-control revision, loaded lane configuration and runtime authority fence stale snapshots; stopped/stale assessments remain visible but cannot claim current eligibility. Model attempts and operation outcomes are separate counts, not proof of correctness, payment or finality.

Controller heartbeat advances before each bounded HTTP wait, not just at the start of a potentially long cycle. Manual recovery does not refresh it or reload model guidance. Missing both captured and effective model timing produces `model_deadline_unavailable`, not a deadline guessed from desired configuration.

`last_reported_build` and `heartbeat_recent` are persisted reports, not live identity. `process_identity` is `not_assessed`, `observed_match`, `mismatch`, `stopped` or `unavailable`, with bounded `process_observation` details. Managed Linux inspection compares invocation, PID start identity, authority/configuration and stable selected/running executable objects within a 500 ms observation budget. `observed_match` is not a new SHA256 check, immutable-file guarantee or cryptographic attestation. Unsupported/standalone/permission-limited inspection stays explicit without independently failing health; conclusive mismatch/stopped evidence matters. Explicit installer lifecycle checks retain full integrity verification.

Disk headroom warns below the larger of 512 MiB or four times `--min-free-mib`; the configured minimum remains the unhealthy floor. Zero disables both. The two-minute timer keeps findings local in exit status/journal. Default diagnostics use a bounded allowlist; `--verbose` retains detail. Presentation truncation never supplies admission or recovery proof.

### One local notification surface

Use health/status and the existing service journal. agmi sends no Telegram/webhook/native-channel messages and maintains no delivery state. Retire only positively identified AGMI-specific delivery jobs through supported per-job controls, retaining private recovery copies and any uncertain in-flight sends; never disable inference, chat, gateways or unrelated schedules. Retirement is separate operational work, not an installer side effect. Local signals do not establish human receipt or host-down coverage or authorize replay, restarts or deleting uncertainty.

## Verification and publication

Source/package builds require Unix, Rust/Cargo 1.96+ and a C compiler/linker for bundled SQLite. Tests additionally require Node.js and Python 3 for native/process fixtures, but no OpenClaw installation or live credentials. Use `cargo install agmi --locked --version VERSION` for a registry release or `cargo install --path . --locked` from its checkout. Both install the CLI only, not systemd services or native harnesses.

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --all -- --check
cargo build --locked
python3 tests/recovery_smoke.py target/debug/agmi
python3 tests/recovery_smoke.py target/debug/agmi --bound-job
python3 tests/recovery_smoke.py target/debug/agmi --stalled-judge
python3 tests/continuity_smoke.py target/debug/agmi
python3 tests/registration_smoke.py target/debug/agmi
python3 tests/endpoints_smoke.py target/debug/agmi
python3 tests/installer_smoke.py target/debug/agmi
```

Build and inspect the local distributable, then install its extracted sources independently of the checkout:

```sh
cargo package --locked --list --allow-dirty
cargo package --locked --allow-dirty
package_root="$(mktemp -d)"
version="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "agmi"))')"
tar -xzf "target/package/agmi-$version.crate" -C "$package_root"
cargo install --path "$package_root/agmi-$version" --locked --root "$package_root/install"
"$package_root/install/bin/agmi" build-info --manifest
```

`cargo package` verifies the packaged build; the separate temporary install checks the extracted source workflow without replacing the normal CLI. Keep `.cargo_vcs_info.json` with the extracted sources. `--allow-dirty` records dirty source rather than certifying a clean release; omit it for a clean release candidate. `build.rs` only derives labels and hashes embedded assets: it never installs, authenticates or provisions. It uses the package's own Git checkout, or Cargo's JSON VCS metadata when outside that checkout, and never an enclosing repository's identity. Neither source labels nor packaged files are signed provenance.

The explicit package allowlist includes Rust sources and integration tests, the two embedded native adapters (Python and JavaScript; `omp` uses pure Rust), defaults, guidance, unit templates and public documentation. The adapters run only when their harness route is invoked; Cargo does not install or authenticate those harnesses. The archive excludes release tools, external process fixtures, private inputs and generated release binaries. Inspect the actual archive, not just the allowlist.

The process fixture also supports `--harness hermes` for its Python-only fake native transport; this does not require Node.js or a real Hermes account. Native authentication still needs separate real-harness acceptance.

`python3 tests/native_bridge_smoke.py` executes the actual embedded Python and Node bridges against isolated native API substitutes. It covers authentication-route checks, isolation settings, policy delivery, failure cleanup and encoded input limits without live credentials. This is separate from the scheduler fixtures' fake inference transports.

Linux CI builds the native-musl candidate with `bash tools/build-linux-musl.sh`
using Rust 1.96.0, Zig 0.17.1, cargo-zigbuild 0.24.1 and LLVM 22.1.8. The script
verifies that the final ELF links its allocator from Rust's musl archive and
emits a link map and digest-bound provenance. CI verifies the shipped archive
with the production updater verifier, then runs `tests/packaged_omp_smoke.py`
with the extracted source-package binary and the exact binary extracted from
the updater archive. The digest-verified standalone omp fixtures run without external networking,
including `omp 19.0.1` clean Phase 1 refusal verification and 5-API loopback acceptance against `omp 19.3.0`.
Keep the checked archive, `BUILD-INFO.txt`, `SHA256SUMS` and allocator evidence
together; a fresh rebuild is a different candidate.
Publish only from a successful `ci` push-to-`main` run for the exact commit
being tagged. Both `rustsec` and `rust` must finish successfully; a skipped,
missing or failed audit or a previous commit's audit cannot qualify a release.
CI dry-runs `cargo publish` without credentials in a fresh target directory.
It builds the distributable with `cargo package --locked --registry crates-io`,
requires byte-for-byte equality with the dry-run archive, then records the
checksum before extracting, installing and exercising the staged archive.
It also builds the archive's Rustdoc with warnings treated as errors.
The qualified GitHub release carries six assets: the five CI-produced files
(`BUILD-INFO.txt`, `SHA256SUMS`, the Linux musl archive, the locked dependency
source companion, and the tested source `.crate`) plus the offline-produced
detached Ed25519 signature `SHA256SUMS.sig`. The Linux archive contains third-party
license and notice texts, including Rust and musl, and points to the companion
for MPL-covered source. The `SHA256SUMS` file covers the four ordered payload
assets (never itself or `SHA256SUMS.sig`), and `SHA256SUMS.sig` signs the exact
raw bytes of `SHA256SUMS`.

CI also runs `tests/systemd_smoke.py` on the extracted Linux release binary in
the disposable image defined by `tests/systemd_fixture.Dockerfile`. The
container owns its user manager, home and units; it has no external network or
host home/bus/cgroup mounts. This exercises real install/update/retained-release
activation and post-switch failure cleanup. Do not run this fixture against a
production user's services.

Automated-update acceptance also exercised checksum-verified published v0.1.0 and
v0.1.1 journal-2 clients through the documented verified-new-CLI bootstrap,
unchanged-policy source-3 conversion with sealed interruption/public pinned recovery,
and journal-4 marker removal from a running old writer. These synthetic, loopback-only
accounts retained authority and approved policy and finished paused, stopped and
boot-disabled. Compatible updates preserved independent runtime/timer intent.
Use a release-profile executable for the resource-capped fixture; debug builds are
not production performance evidence. These updater runs did not include a fresh
kernel reboot or production/native-provider authentication.

Local protocol/model fixtures exercise deterministic lifecycle boundaries; they do not prove production authentication or live network outcomes. Production activation needs separate end-to-end verification with the real account and configured harness.

Linux host acceptance has exercised authenticated Hermes and existing-Gateway OpenClaw answer/judge inference, authenticated hosted reads, guidance hot reload and repair, concurrent pause, second-writer rejection, crash/restart recovery and clean shutdown. A bounded live canary on two independent accounts submitted one current-epoch answer, one eligible judgment and one explicit mine request per account. Answers reached node-reported checkpoint coverage; judgments reached receipt inclusion, with checkpoint coverage not established in this canary. Queued judgments were recovered read-only after correcting the protocol's `answer_epoch` and grading-result `id` fields, without resubmission. Both accounts were paused after the bounded test. These observations are not independent cryptographic finality verification or proof of unattended operation.

Historical pilot checks on three independent Linux identities across both harnesses exercised the shared installer, user services, graceful stop, automatic crash restart with preserved state/pause, and scheduled health execution. Answers and judgments reached node-reported inclusion or receipt confirmation. Upstream read failures and uncertain judging inference were retained without replay. These observations do not establish the deployed identity of the current checkout, public registration compatibility or a completed long-running stability study. Health findings remain local; no external notification channel or earnings verification is established.

Atomic-capability acceptance includes local macOS proof for independent lane pause/resume, read-only answer/judge assessment, deadline classification, authority replacement refusal and authentic pre-change migration/refusal. Authorized isolated Linux checks additionally exercised real systemd install/update/retained activation, cutover cancellation, post-switch cleanup, sealed conversion interruption/recovery, old-binary refusal and automatic crash restart with preserved work and pause intent. Actual preflight/inference handoffs retained their account gate under injected `execve` delay; replacement/unlink could not produce a pause acknowledgment. An authentic pre-gate executable generated an approval whose exact token, seal and writer-only destination survived recovery, followed by separate stopped gate adoption. A genuine dedicated-host kernel reboot preserved disabled boot intent, journal/evidence, authority inodes, configuration, guidance and credentials in the retained isolated environment. Historical executables were built from hash-verified preserved source, not represented as published releases. Native/provider and protocol endpoints in those checks were substitutes; they did not prove installed-provider behavior.

Subsequent bounded acceptance exercised authenticated Hermes and existing-Gateway OpenClaw answer/grade execution using the native adapters from `c3640a3`, with synthetic loopback protocol identities and no MinePOA requests. Both harnesses returned valid bound artifacts with matching native-envelope provider/model/reasoning evidence: Hermes `gpt-6.1-sol` at max/high, OpenClaw `gpt-6.1-sol` at ultra/high. A 60-second Hermes answer probe timed out; a separately authorized attempt within the deployed 600-second limit succeeded. Timeout and explicit OpenClaw interruption retained unknown execution/stop evidence, not proof of remote cancellation or stopped billing. Manual uncertainty policy did not prevent first synthetic submissions; loopback isolation—not that policy—contained protocol effects. Protected copies of three real format-2 journals also converted offline with original operation fields, database identity and dispatch witness preserved, leaving copies paused. These checks do not establish live fleet participation, sustained stability, earnings or a rollout approval.

### crates.io publication

The registry distributes the standalone CLI, not a supported Rust SDK or a
second managed-update feed. Use the same version and tag on both channels.
Before release approval, inspect the qualified `.crate` and audit the
source/history for secrets; review third-party license and source obligations.
A registry 404 is not a reservation. Check the name again before the first
upload and do not publish a placeholder.

1. Record the successful CI run and attempt for the full tagged commit. Download
   its `agmi-linux-x64-qualified` artifact (the **5 unsigned CI-produced files**:
   `BUILD-INFO.txt`, `SHA256SUMS`, the musl binary archive, the third-party
   sources archive, and the `.crate`). Verify `SHA256SUMS` and that
   `BUILD-INFO.txt` names that exact commit and version. On a controlled offline
   signing host (outside GitHub Actions), sign `SHA256SUMS` with
   `tools/sign-release.py sign` to produce the **6th public release asset**
   (`SHA256SUMS.sig`), and self-verify all six files with
   `tools/sign-release.py verify --expected-commit <sha>`. Stage all **6 public
   release assets** in a GitHub release **draft** for the verified tag,
   re-download all six while still in draft, byte-compare the five unsigned CI
   files with `cmp` against the trusted CI artifacts and `SHA256SUMS.sig`
   against the offline copy, and re-run `tools/sign-release.py verify` before
   approving publication. Publish the verified draft as a stable tag release
   **without marking Latest yet** (`--draft=false --prerelease=false
   --latest=false`) without rebuilding.
2. Trigger `.github/workflows/publish-crate.yml` (`workflow_dispatch`) for the
   verified tag (or use the manual bootstrap procedure below only when creating
   a brand-new crate name). The workflow splits credential-free verification
   (`verify` job, `contents: read` only) from the protected `publish` job
   (`environment: release`, `id-token: write`): `verify` validates `tagName`,
   `isDraft=false`, `isPrerelease=false`, non-empty `publishedAt`, and the exact
   six-asset inventory, downloads all six GitHub Release assets, verifies
   `SHA256SUMS.sig` **first** via `tools/sign-release.py verify` against
   workflow-pinned public keys, checks all four checksums, archive binary
   digest, `.crate` VCS commit, and credential-free dry-run `.crate` byte
   equality. Only after `verify` passes and the `release` environment gate is
   approved does `publish` re-check stable release status (`isDraft=false`,
   `isPrerelease=false`, non-empty `publishedAt`, exact six-asset inventory),
   tag immutability, `SHA256SUMS.sig`, and asset digests immediately before
   minting a short-lived OIDC token and running `tools/publish-crate.py
   --publish`. A separate credential-free `post-verify` job then verifies the
   public crates.io API checksum, sparse index, owner login, downloaded `.crate`
   hash, and clean `cargo install`.
   For manual bootstrap (only if Trusted Publishing is unavailable):

   ```bash
   (
     set +x
     set -euo pipefail
     test -z "$(git status --porcelain)"
     tag=$(git describe --tags --exact-match --match 'v[0-9]*')
     export AGMI_CRATE_VERSION="${tag#v}"
     (cd "$CI_ASSETS" && sha256sum --strict --check SHA256SUMS)
     grep -Fx "commit=$(git rev-parse HEAD)" "$CI_ASSETS/BUILD-INFO.txt"
     grep -Fx "package_version=$AGMI_CRATE_VERSION" "$CI_ASSETS/BUILD-INFO.txt"
     crate="agmi-$AGMI_CRATE_VERSION.crate"
     dry_run_root=$(mktemp -d)
     trap 'rm -rf -- "$dry_run_root"' EXIT
     unset AGMI_CRATES_IO_TOKEN CARGO_REGISTRY_TOKEN CARGO_REGISTRIES_CRATES_IO_TOKEN
     CARGO_HOME="$dry_run_root/cargo-home" \
       cargo +1.96.0 publish --locked --registry crates-io --dry-run --no-verify \
         --target-dir "$dry_run_root/target"
     cmp -- "$dry_run_root/target/package/tmp-crate/$crate" "$CI_ASSETS/$crate"
     AGMI_CRATE_SHA256=$(sha256sum "$CI_ASSETS/$crate" | cut -d ' ' -f 1)
     export AGMI_CRATE_SHA256
     read -rsp 'crates.io publish token: ' AGMI_CRATES_IO_TOKEN
     printf '\n'
     export AGMI_CRATES_IO_TOKEN
     RUSTUP_TOOLCHAIN=1.96.0 ./tools/publish-crate.py --publish
   )
   ```

   `--no-verify` avoids rebuilding with publication credentials; the exact
   archive already passed the credential-free CI build and extracted-package
   checks. Cargo repackages for upload. crates.io uses `registry.credential-provider`
   (not `registries.crates-io.credential-provider`); the sole provider compares
   Cargo's publish name, version and checksum to the qualified archive. Stop
   on mismatch instead of bypassing it.
3. Verify the public version, owner, non-yanked status and downloaded `.crate`
   hash. Install the exact version in a fresh Cargo root, outside the checkout,
   and run that binary's `--version`, `build-info --manifest` and `--help`.
   Check the package README, links, docs.rs landing page and registry security
   tab; avoid claiming platform support not exercised by the release.
   Once the registry install passes, update the GitHub release notes with the
   versioned crates.io link and verified owner login. This confirms the
   official Cargo install route; a matching crate name alone does not.
4. Before managed-channel promotion, re-download all **6 public GitHub Release
   assets** (`BUILD-INFO.txt`, `SHA256SUMS`, `SHA256SUMS.sig`, the musl archive,
   the third-party sources archive, and the `.crate`), byte-compare the **5
   unsigned CI-produced files** against the qualifying tag-CI artifacts again
   (including `SHA256SUMS` itself), byte-compare `SHA256SUMS.sig` against the
   offline copy, and re-run `tools/sign-release.py verify --expected-commit
   <sha>`. Stop on any drift. Only after the registry install passes, all six
   public assets re-verify cleanly, and promotion is explicitly approved by the
   operator, mark the verified GitHub release **`--latest`** (`gh release edit
   vX.Y.Z --latest`). Confirm `/releases/latest` names that tag and that all six
   asset digests are unchanged. (See [docs/RELEASING.md](https://github.com/tomismeta/agmi/blob/main/docs/RELEASING.md) for the
   complete end-to-end release and key-rotation runbook.)

If only GitHub is available, say so and retry only the missing registry step.
After an uncertain upload, check the registry before retrying; only a confirmed
404 means absent. The same version with the expected owner and identical bytes
needs no second upload. A public version with incorrect bytes needs a new
patch, not a retag or replacement. Yanking stops normal new resolution, not
existing installs or locked builds.

After the bootstrap, configure a protected `release` environment and register
its exact repository, workflow and environment with crates.io before enabling
OIDC publication. Keep the exact-commit and archive gates, exchange for a
short-lived token in the publish job only, and check its provenance afterward.
Do not add a permanent token to CI.

## Operator glossary

Key terms used across `status`, `health`, `doctor`, `reads`, `epoch`, and `recover`:

- **Operational health (`clear` / `degraded` / `blocked` / `unknown`) vs. participation states:** Operational health (`operational.status`) reports whether the controller, identity, and active lane dependencies are healthy right now (`clear` when no active operational issues exist, including normal operation or legitimate idle/read-only state; `degraded` for attention-worthy operational issues, overdue work, or local faults; `blocked` for admission or policy fences blocking active participation; and `unknown` when local evidence is missing or unreadable; individual component rows separately report `ok` / `degraded` / `blocked` / `disabled` / `unknown`). Participation states separately track what an individual operation or epoch reached on MinePOA:
  - `answered`: submitted and accepted locally by the node (before later receipt or settlement confirmation).
  - `included` (`included_pending`): transaction inclusion (`txid`) observed before receipt confirmation (no on-chain receipt observed yet).
  - `confirmed`: on-chain receipt observed by the node (`receipt_included`), establishing receipt confirmation while remaining distinct from checkpoint finality and published epoch settlement.
  - `checkpoint-final` (`final`): receipt observed across a checkpoint (node-reported local finality evidence, not independent payment proof).
  - `settled`: corroborated by published epoch settlement reports (`agmi epoch --close-epoch <N> --refresh`), never inferred from receipt polling alone.
  - `settlement_window_closed`: a closed-epoch `confirmed` transaction past the checkpoint settlement polling window (`>= 4` epochs and `>= 6h` grace); automatic receipt polling stops while the journal keeps `confirmed` honestly without fabricating `final`.
- **Uncertainty & retry lineage:**
  - `unknown`: an ambiguous dispatch or poll (such as a timeout, interrupted body, or missing binding/receipt) where remote execution cannot be proven or ruled out; automatic same-operation replay remains fenced.
  - **Linked Answer retry (`retry_uncertain_answers`):** a policy-authorized follow-up Answer operation in the same epoch (subject to retry delay and `max_answer_attempts_per_epoch`) carrying explicit accepted duplicate-submission risk while preserving the original `unknown` record intact.
  - **Retained risk history:** durable historical accounting rows (such as past-epoch `unknown`s, superseded `model_unknown` attempts, acknowledged historical items, or `settlement_window_closed` entries) surfaced for audit visibility rather than active incidents or current new-work blockers.
- **Reconciliation & retirement:**
  - `active` background polling: scheduled job or receipt reconciliation governed by per-binding backoff, server retry floors, and lane read slots.
  - **Polling retired (`missing_job_retired`):** a nonblocking historical job needs at least 14 days of **binding age**, two qualifying consecutive complete `404` responses and recent same-origin `2xx` reachability. This does **not** mean 14 days of continuous `404`s. In `reads`, `polling_retired` describes automatic polling, while `retired` describes a superseded binding. Polling stops without changing `unknown`/`queued`, authorizing replay or clearing the routing fence. On-demand `agmi recover resolve --operation ID` still works with the writer stopped.
  - **Latest failure vs. retirement basis:** the most recent probe error (for example, a transient `5xx` or timeout) is reported separately from the durable retirement basis (the proven consecutive `404` streak plus age/reachability qualification); neither erases the other or proves remote nonexecution.
- **Origin fallback delivery:**
  - `failover_count`: count of failover switches onto an authorized fallback mirror (from primary or from another fallback mirror, excluding ordinary failback to primary, and still incrementing on fallback failover even when `sticky_seconds = 0` / stickiness is disabled), not a total request count or success percentage.
  - **Logical fallback success rate:** `usable_fallback_completions / logical_requests_attempting_fallback`, measuring how often logical requests that attempted a fallback origin returned a usable response; reported as unavailable when `0` logical requests attempted fallback, and excluding single-attempt sticky-mirror hits where no fallback occurred on that request.
    A successful HTTP status alone does not establish a usable read or promote a mirror. For example, an empty JSON object is not a usable challenge.
- **Profiles (three distinct scopes):**
  - **Account profile (`agmi profile`, global `--profile <name>`, `AGMI_PROFILE`):** an isolated single-active MinePOA account configuration and journal managed under `~/.local/share/agmi-profiles/<name>` (with `'default'` at `~/.config/agmi/config.toml`).
  - **Network profile (`--network-config`, `defaults/network.toml`):** the chain identifier, base origin, `trusted_origins`, and API route paths used to talk to a MinePOA network.
  - **Native harness profile (`capabilities.<lane>.model.profile`):** an optional standalone `omp` agent profile name owned by `omp` itself for model auth/cache scoping (mutually exclusive with `agent_dir`).

See [architecture](../ARCHITECTURE.md) and [security boundaries](../SECURITY.md). Protocol reference: [MinePOA agent instructions](https://minepoa.com/go.md). Experimental network; no earnings or monetary-value guarantees.
