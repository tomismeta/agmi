# agmi Architecture

One Rust binary coordinates native harnesses (**omp**, **Hermes**, **OpenClaw**)
and a built-in POSIX **spool** for asynchronous workers. It runs **Answer**,
**Judge** and model-free **Mine** on MinePOA with durable SQLite state and
explicit uncertainty handling.

## Core invariants

- **One shipping Cargo package, one state authority per identity:** the root `agmi` package ships
  the CLI and runtime. A private zero-dependency crate (`formal/kani/`) exists strictly for Kani
  model checking and is excluded from published `.crate` archives.
- **Uncertainty is first-class:** every external mutation commits durable intent to SQLite before
  model launch or HTTP dispatch. Crashes, timeouts, or ambiguous replies stay `unknown` rather than
  becoming `failed` or silently replaying.
- **Models generate artifacts, never authority:** harnesses never hold MinePOA credentials, acquire
  journal locks, or decide replay or settlement truth.
- **Structural `unsafe` containment:** crate roots enforce `#![deny(unsafe_code)]`, Clippy enforces
  `undocumented_unsafe_blocks = "deny"`, `src/decision/` enforces `#![forbid(unsafe_code)]`, and
  all audited OS syscalls live under `src/os/` with explicit `// SAFETY:` proofs.
- **Single transport & cryptographic provider:** one `rustls` + `aws-lc-rs` HTTP/1.1 builder
  (`src/net.rs`) serves all outbound profiles (with `X25519MLKEM768` hybrid TLS 1.3 key exchange,
  DNS destination-IP pinning, and `Accept-Encoding: identity`), and `src/update.rs` verifies Ed25519
  signatures via `aws-lc-rs` before parsing release manifests.

## Durable Participation Controller

1. **Schedule reads.** Read demand and pacing select discovery, preflight and
   reconciliation work. Compatible challenge reads share a dispatch, not lane
   eligibility or retry floors. Quiet lanes may enter scheduled idle; new evidence
   can wake them early without bypassing mandatory waits.
2. **Admit traffic.** Aggregate, origin and endpoint-class circuit breakers gate
   reads and probes. Additive increase and multiplicative decrease (AIMD) adjust
   background concurrency while preserving foreground capacity. [Operator telemetry](docs/OPERATIONS.md#operator-telemetry)
   distinguishes logical demand, wire attempts and usable observations.
3. **Commit and hand off.** `store_control` checks authority and control decisions;
   the store applies them under local locks. After durable admission, native
   harnesses receive work directly; `spool_arbiter` governs claim versus withdrawal,
   collection, replay and cleanup for asynchronous workers. Reconcile evidence
   before treating uncertain effects as settled.

## Durable effect & uncertainty lifecycle

```text
observe (/challenge, /assignments, /identity)
   |
   v
commit intent in SQLite (WAL + FULL; writer, admission & lane gates)
   |
   +--> [Answer / Judge] prepare artifact (single-shot or AnswerLoop: loop_active)
   |       |  (intermediate drafts stay payload-less & non-dispatchable until atomic winner commit)
   v       v
dispatch HTTP effect (single shared admission slot, original deadline)
   |
   +---> authoritative pre-dispatch refusal / rejection --> failed / stale (reusable if budgeted)
   |
   +---> queued job / tx id --> reconcile --> confirmed --> final (or settlement_window_closed)
   |                              |
   |                              +--> 14d+ binding age + two proven 404s + recent same-origin 2xx
   |                                     --> polling retired (state stays unknown/queued, replay-fenced)
   |
   +---> timeout / crash / truncated / ambiguous response
           |
           v
         unknown (never replayed automatically; strict default vs. configured linked Answer follow-ups)
```

- **Intent before dispatch:** SQLite transactions never span HTTP or model waits. Crashes after
  intent commit leave `unknown`. Omitted-field config defaults are `strict` (no linked uncertain
  retries), while `agmi init` generates a paused `participation_first` config with bounded
  uncertain-answer follow-ups that preserve historical unknowns without replaying the same operation.
- **Reconciliation & 14d 404 retirement:** bound jobs reconcile under rotating per-lane cursors with
  binding-local backoff and authoritative server retry floors. Historical `14d+` bound jobs with two
  consecutive complete fenced HTTP `404` responses (`consecutive_404` `0..=2`) and recent same-origin
  `2xx` reachability conditionally retire from background polling (`MissingJobDecay::Retired`) without
  mutating `operations.state` or waiving replay/routing fences.
- **Fairness & pause controls:** ready effects arbitrate across eligible lanes by served-in-round
  fairness (earliest freshness deadline, due time, stable lane ID — bounded by `2N - 1` dispatch
  opportunities). Global and CAS-guarded lane-local pauses fence new local admission without
  cancelling remote work.
- **AnswerLoop & offline simulation:** optional `Pitch -> Select -> Sharpen -> Select`
  (`src/answerloop.rs`, off by default) keeps drafts in TTL-redacted `answerloop_material` rows until
  atomic winner commit. `agmi simulate answer` opens `state.sqlite3` strictly read-only with no submit
  client and enforces upfront `--max-total-calls` budgets.

## Module ownership map

- **`src/decision/`** (`#![forbid(unsafe_code)]`, zero deps): fourteen pure policy kernels — `outcome`,
  `lifecycle`, `answer_loop`, `reconciliation`, `fairness`, `update_policy`, `origin_routing`,
  `rebind`, `pacing`, `read_demand`, `circuit_breaker`, `spool_arbiter`, `store_control`, and
  `profile_switch`.
- **`src/os/`**: sole audited `unsafe` boundary (`account`, `files`, `process`, `sqlite`, `terminal`)
  owning FD-pinned atomic I/O, `flock`/inode authority, non-reaping `ProbeChild` (`waitid(WNOWAIT)`),
  process-group teardown, and terminal secrecy.
- **`src/store.rs` & `src/store/`**: SQLite journal format `5` (WAL + `FULL`), binding-checked
  transitions, modular read scheduling/history/reconciliation (`src/store/reads/{mod,schedule,history,reconciliation}.rs`),
  read-only operational projections (`src/store/projection.rs`), linked uncertainty accounting,
  AnswerLoop storage, stopped-writer `2/3/4 -> 5` conversions, and crash-recoverable `recover rebind`
  authority re-anchoring (`src/store/rebind.rs`).
- **`src/runtime.rs` & `src/runtime/`**: single-coordinator loop (`driver.rs`), read-demand scheduling
  and probe arbitration (`scheduling.rs`, `challenge_batch.rs`, `read_planner.rs`, `read_adapter.rs`),
  served-in-round arbitration, bounded discovery/reconciliation pipelines (`io.rs`), and AnswerLoop
  orchestration (`src/answerloop.rs`).
- **`src/protocol.rs`, `src/protocol/`, `src/net.rs` & `src/net/{origins,circuit_breaker,traffic}.rs`**:
  MinePOA HTTP/1.1 `rustls` + `aws-lc-rs` transport (TLS 1.2+, `X25519MLKEM768` hybrid TLS 1.3,
  embedded WebPKI roots, DNS destination-IP pinning, `Accept-Encoding: identity`, no proxies/redirects/retries),
  scoped circuit breakers and AIMD read concurrency, low-cardinality request-activity counters, bounded
  authorized origin-fallback routing (`<config>.origins.toml`, pre-send-only for mutations, concurrent
  restriction fencing, single-flight failback probe), duplicate-key-rejecting raw JSON decoding, and
  scoped restriction ingestion.
- **`src/solver.rs`, `src/solver/`, `src/spool.rs`, `src/spool_cli.rs` & `adapters/`**: native
  authenticated harness adapters — pure-Rust `omp` stdio gateway (`src/solver/omp.rs`, `omp >= 19.3.0`),
  embedded `adapters/hermes.py` and `adapters/openclaw.mjs` bridges, and the zero-dependency POSIX
  `spool` harness + standalone `agmi spool` worker CLI with host-owned invocation identity and deadlines.
- **`src/update.rs`, `src/update/`, `src/installer/` & `src/profile.rs`**: pure RFC 8032 Ed25519 updater
  (`SHA256SUMS.sig` via `aws-lc-rs`), durable update-advisory/restriction records (`signed1:<keyset_hash>:`),
  drain-aware `Type=notify` `systemd --user` handoffs, single-active named profile switching
  (`~/.local/share/agmi-profiles/`), and release retention/pruning.
- **`src/simulate/`**: strictly read-only offline AnswerLoop replay (`reconstruct`, `runner`,
  `report`), upfront call budgeting, and private `0600` reports.
- **`src/cli_error/views.rs`, `src/cli_error/human/` & `src/health/`**: read-only local operational
  projections (`status`, `health`, `doctor`, `reads`, `epoch`, `recover triage`) with typed
  presentation views and modular human/`agmi.cli.v1` renderers (alongside `src/doctor.rs`, `src/epoch.rs`).
- **`src/config.rs`, `src/admin.rs`, `src/lifecycle/`, `src/registration.rs`**: validated lane config,
  revision-checked atomic patches, account onboarding/rotation, and create-only PoW registration.
- **`formal/`, `tests/formal_conformance/` & `tools/verify-formal.py`**: pinned Lean 4 (`v4.36.0`)
  proofs (`formal/lean/`), private zero-dep Kani crate (`formal/kani/`), modular Rust/Lean lockstep
  oracle (`tests/formal_conformance/`), and CI proof-inventory verifier (`tools/verify-formal.py`).

## Runtime boundaries

- **Harnesses & local authority:** `agmi` reuses user-provisioned harnesses without copying OAuth
  tokens or falling back across providers; pre-admission refusals return `NotStarted` (0 budget
  charged), while post-admission ambiguous failures stay `Unknown`. `.binding` (UUID, dispatch
  witness, writer/admission inodes) and lane-gate inodes fence cooperating same-user instances and
  tolerate verified uniform Linux block-device major shifts across reboots.
- **Signed advisories & rollback safety:** durable account-wide advisory and restriction records under
  `~/.local/share/agmi/update-advisory/` fail closed if missing or unreadable; positive availability
  requires a `signed1:<keyset_hash>:` verified record while preserving retry floors and
  unfinished-attempt fences. Journal format `5` stays bidirectionally rollback-safe across `v0.8.0 <-> v0.8.1`
  on both `default` and named profiles (hosts switched to a named profile must switch back to `default` before
  downgrading below `v0.8.0`; `harness = "spool"` establishes a `v0.6.0` upgrade floor).
- **Formal scope vs. runtime TCB:** formal proofs cover only the pure kernels under stated bounds;
  wire/JSON parsing, SQLite WAL/`fsync`, TLS/`aws-lc-rs`, OS leases/`systemd --user`, and external harnesses
  are verified by direct tests, transport fixtures, rollback drills, and Linux qualification.
  Operational signing-key custody is a maintainer responsibility outside software verification.

## References

- **Security model, trust boundaries & formal TCB:** [SECURITY.md](SECURITY.md)
- **Operating guide, configuration & recovery:** [docs/OPERATIONS.md](docs/OPERATIONS.md)
- **Release signing, qualification & key rotation:** [docs/RELEASING.md](https://github.com/tomismeta/agmi/blob/main/docs/RELEASING.md)
- **Authoritative Lean 4 & Kani inventory:** [tools/verify-formal.py](https://github.com/tomismeta/agmi/blob/main/tools/verify-formal.py)
- **Reference protocol:** `https://minepoa.com/go.md` and `https://minepoa.com/openapi.yaml`
  (live responses are classified conservatively wherever prose, schemas, and server behavior diverge).
