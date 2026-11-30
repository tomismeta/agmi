//! Private, read-only historical AnswerLoop simulator (`agmi simulate answer`).
//!
//! Strictly opens the production journal via `Store::read_only`, has zero
//! MinePOA submit transport, never writes to production `state.sqlite3` or
//! config, and writes private `0o600` reports only when `--confirm` is passed.

use crate::answerloop::{
    BUNDLED_RUBRIC, BUNDLED_SELECT_GUIDANCE, BUNDLED_SHARPEN_GUIDANCE, FrozenPlan, LoopDirective,
    ObservedSlot, PresentationOrder, SelectChoice, SelectVerdict, SlotDecision, SlotExecution,
    SlotOutcome, Stage, deterministic_presentation_order, layer_stage_guidance, next_directive,
};
use crate::capability::LaneId;
use crate::config::{Config, Harness, MAX_ANSWERLOOP_GUIDANCE_BYTES, ModelConfig};
use crate::solver::contract::{
    AnswerTask, ModelSelection, NativeArtifact, NativeCompletion, NativeExecution, NativeOutcome,
    NativeReasonCode, NativeRequest, SelectTask, SharpenTask,
};
use crate::solver::{
    InferenceStart, PreflightCompletion, PreflightStart, SelectRequest, SharpenRequest,
    SolverRequest, new_invocation_id, start_preflight,
};
use crate::store::{OperationState, Store, now};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartFrom {
    Fresh,
    Submitted,
}

impl StartFrom {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "fresh" => Ok(Self::Fresh),
            "submitted" => Ok(Self::Submitted),
            _ => bail!("invalid --start-from value; expected fresh or submitted"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Submitted => "submitted",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SimulateAnswerOptions {
    pub operation_id: i64,
    pub pitch_count: Option<u32>,
    pub max_sharpen_rounds: Option<u32>,
    pub model: Option<String>,
    pub pitch_model: Option<String>,
    pub sharpen_model: Option<String>,
    pub select_model: Option<String>,
    pub rubric_file: Option<PathBuf>,
    pub sharpen_guidance_file: Option<PathBuf>,
    pub select_guidance_file: Option<PathBuf>,
    pub start_from: StartFrom,
    pub output: Option<PathBuf>,
    pub confirm: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HistoricalPayloadStatus {
    None,
    PreparedOnly,
    PossiblySent,
    ConfirmedSubmitted,
}

impl HistoricalPayloadStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PreparedOnly => "prepared_only",
            Self::PossiblySent => "possibly_sent",
            Self::ConfirmedSubmitted => "confirmed_submitted",
        }
    }

    const fn baseline_label(self) -> &'static str {
        match self {
            Self::ConfirmedSubmitted => "historical_submitted",
            Self::PossiblySent => "historical_possibly_sent",
            Self::PreparedOnly | Self::None => "historical_prepared",
        }
    }

    fn classify(op: &crate::store::Operation, has_answer: bool) -> Self {
        if !has_answer {
            return Self::None;
        }
        match OperationState::parse(&op.state) {
            Some(
                OperationState::Queued
                | OperationState::IncludedPending
                | OperationState::Confirmed
                | OperationState::Completed
                | OperationState::Final,
            ) => Self::ConfirmedSubmitted,
            Some(OperationState::Rejected | OperationState::Refused | OperationState::Expired)
                if op.job_id.is_some() || op.txid.is_some() =>
            {
                Self::ConfirmedSubmitted
            }
            Some(OperationState::Dispatching | OperationState::Unknown) => Self::PossiblySent,
            _ => Self::PreparedOnly,
        }
    }
}

struct ReconstructedInputs {
    operation_id: i64,
    work_key: String,
    epoch: u64,
    words: Vec<String>,
    min_chars: usize,
    max_chars: usize,
    history: Vec<String>,
    submitted_answer: Option<String>,
    payload_status: HistoricalPayloadStatus,
    historical_was_answerloop: bool,
    core_guidance: String,
    user_guidance: String,
    rubric: String,
    sharpen_guidance: String,
    select_guidance: String,
    provenance: Value,
    pitch_count: u32,
    max_sharpen_rounds: u32,
    derived_calls: u32,
    max_calls: u32,
    work_attempt_cap: Option<u32>,
    configured_max_calls_per_run: Option<u32>,
    budget_override: Option<Value>,
    slot_timeout_seconds: u64,
    run_timeout_seconds: u64,
    pitch_model: ModelConfig,
    sharpen_model: ModelConfig,
    select_model: ModelConfig,
    database_id: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn reserved_target(config_path: &Path, config: &Config, target: &Path) -> bool {
    crate::fs_util::is_reserved_target(
        config_path,
        &config.network.credential_file,
        &config.state_dir,
        target,
    )
}

fn open_private_dir(dir: &Path, create: bool) -> Result<Option<std::fs::File>> {
    let open_checked = |path: &Path| -> std::io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        opts.open(path)
    };
    let file = match open_checked(dir) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .context("cannot create private simulation directory")?;
            open_checked(dir).context("cannot open private simulation directory")?
        }
        Err(err) => {
            return Err(err).context("simulation directory must be a real non-symlink directory");
        }
    };
    let meta = file
        .metadata()
        .context("cannot inspect simulation directory")?;
    ensure!(
        meta.is_dir(),
        "simulation directory must be a real non-symlink directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
            "simulation directory must be owned by this user and private (0700)"
        );
    }
    Ok(Some(file))
}

/// Validate simulation report destination BEFORE dry-run returns or any model calls run.
/// Explicit `--output` may never target `config.toml`, `credential_file`, symlinks,
/// directories, or any path inside `state_dir`.
/// When `create_dir` is true, returns the pinned private parent directory FD so
/// report publication cannot race intermediate directory renames.
fn validate_report_destination(
    config_path: &Path,
    config: &Config,
    output: Option<&Path>,
    create_dir: bool,
) -> Result<Option<std::fs::File>> {
    if let Some(target) = output {
        ensure!(
            !reserved_target(config_path, config, target),
            "simulation --output cannot target configuration, credentials, or production state_dir"
        );
        if std::fs::symlink_metadata(target).is_ok() {
            bail!(
                "simulation --output already exists; refusing to replace an existing file or symlink"
            );
        }
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure!(
            !reserved_target(config_path, config, parent),
            "simulation --output parent cannot reside inside production state_dir"
        );
        open_private_dir(parent, create_dir)
    } else {
        let dir = config.state_dir.join("simulations");
        open_private_dir(&dir, create_dir)
    }
}

fn read_cli_guidance_file(
    config_path: &Path,
    config: &Config,
    path: &Path,
    required_nonblank: bool,
) -> Result<String> {
    let reserved = crate::fs_util::ReservedContext {
        config_path,
        credential_file: &config.network.credential_file,
        state_dir: &config.state_dir,
    };
    let bytes = crate::fs_util::read_bounded_regular_checked(
        path,
        MAX_ANSWERLOOP_GUIDANCE_BYTES,
        false,
        &reserved,
    )
    .map_err(|err| match err {
        crate::fs_util::RegularReadError::ReservedTarget => {
            anyhow::anyhow!(
                "simulation guidance file cannot target configuration, credentials, or state_dir"
            )
        }
        _ => anyhow::anyhow!("cannot read bounded regular guidance file"),
    })?;
    let text = String::from_utf8(bytes).context("guidance file is not valid UTF-8")?;
    ensure!(
        !text.contains('\0'),
        "guidance file cannot contain NUL bytes"
    );
    if required_nonblank {
        ensure!(!text.trim().is_empty(), "rubric file must not be blank");
    }
    Ok(text)
}

fn resolve_override_model(base: &ModelConfig, override_spec: Option<&str>) -> Result<ModelConfig> {
    let Some(spec) = override_spec else {
        ModelSelection::new(base)?;
        return Ok(base.clone());
    };
    let mut resolved = base.clone();
    let orig_harness = resolved.harness;
    let orig_provider = resolved.provider.clone();
    let (harness_opt, rest) = if let Some(rest) = spec.strip_prefix("omp:") {
        (Some(Harness::Omp), rest)
    } else if let Some(rest) = spec.strip_prefix("hermes:") {
        (Some(Harness::Hermes), rest)
    } else if let Some(rest) = spec.strip_prefix("openclaw:") {
        (Some(Harness::Openclaw), rest)
    } else {
        (None, spec)
    };
    if let Some(harness) = harness_opt {
        if harness != resolved.harness {
            resolved.executable = PathBuf::from(match harness {
                Harness::Omp => "omp",
                Harness::Hermes => "hermes",
                Harness::Openclaw => "openclaw",
            });
        }
        resolved.harness = harness;
        if harness != Harness::Omp {
            resolved.omp = None;
        }
        if harness != Harness::Hermes {
            resolved.provider = None;
        }
    }
    let model_spec = if let Some((model, reasoning)) = rest.rsplit_once('@') {
        resolved.reasoning = reasoning.to_owned();
        model
    } else {
        rest
    };
    if resolved.harness == Harness::Hermes {
        if let Some((provider, model)) = model_spec.split_once('/') {
            resolved.provider = if provider == "openai-codex" {
                None
            } else {
                Some(provider.to_owned())
            };
            resolved.model = model.to_owned();
        } else {
            resolved.provider = None;
            resolved.model = model_spec.to_owned();
        }
    } else {
        resolved.provider = None;
        resolved.model = model_spec.to_owned();
    }
    if resolved.harness != orig_harness || resolved.provider != orig_provider {
        resolved.hermes_api_url = crate::config::default_hermes_api_url();
    }
    ModelSelection::new(&resolved).context("invalid simulation stage model override")?;
    Ok(resolved)
}

fn route_summary(model: &ModelConfig) -> Value {
    let mut summary = json!({
        "harness": model.harness,
        "model": model.model,
        "reasoning": model.reasoning,
    });
    if let Some(provider) = &model.provider {
        summary["provider"] = json!(provider);
    }
    summary
}

fn reconstruct_inputs(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
) -> Result<ReconstructedInputs> {
    if opts.start_from == StartFrom::Submitted {
        ensure!(
            opts.pitch_count.is_none() && opts.pitch_model.is_none(),
            "--start-from submitted cannot specify --pitch-count or --pitch-model"
        );
    }
    let store = Store::read_only(config)?.context("journal not initialized")?;
    let op = store
        .operation(opts.operation_id)?
        .context("historical operation not found")?;
    ensure!(
        op.kind == LaneId::Answer,
        "historical operation is not an answer operation"
    );
    let database_id = store.database_identity()?.0;

    let solver_val = &op.request["solver"];
    let epoch = solver_val["epoch"]
        .as_u64()
        .context("historical operation missing solver.epoch")?;
    let min_chars = solver_val["min_chars"]
        .as_u64()
        .context("historical operation missing solver.min_chars")? as usize;
    let max_chars = solver_val["max_chars"]
        .as_u64()
        .context("historical operation missing solver.max_chars")? as usize;
    ensure!(
        min_chars > 0 && min_chars <= max_chars && max_chars <= 10_000,
        "historical operation has invalid answer length bounds"
    );
    let words: Vec<String> = solver_val["words"]
        .as_array()
        .context("historical operation missing solver.words")?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .context("historical operation has non-string challenge word")
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !words.is_empty(),
        "historical operation has empty challenge words"
    );
    let history: Vec<String> = solver_val
        .get("history")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let submitted_answer = op
        .payload
        .as_ref()
        .and_then(|p| p.get("answer"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let payload_status = HistoricalPayloadStatus::classify(&op, submitted_answer.is_some());
    if opts.start_from == StartFrom::Submitted {
        ensure!(
            submitted_answer.is_some()
                && payload_status == HistoricalPayloadStatus::ConfirmedSubmitted,
            "--start-from submitted requires a confirmed submitted operation (found {})",
            payload_status.as_str()
        );
    }

    let origin_operation_id = store.payload_origin_operation_id(opts.operation_id)?;
    let origin_op = if origin_operation_id == opts.operation_id {
        op.clone()
    } else {
        store
            .operation(origin_operation_id)?
            .context("payload-reuse origin operation not found")?
    };
    let origin_solver_val = &origin_op.request["solver"];
    let historical_run = store.answerloop_run(origin_operation_id)?;
    let historical_was_answerloop = historical_run.is_some();

    let base_answer_model = &config.capabilities.answer.model;
    let configured_al = config.capabilities.answer.preparation.answer_loop.as_ref();

    let (core_guidance, user_guidance, rubric, sharpen_guidance, select_guidance, provenance) =
        if historical_was_answerloop {
            let mats = store.answerloop_materials_by_role(origin_operation_id)?;
            let require_mat = |role: &str| -> Result<String> {
                match mats.get(role) {
                    Some(Some(text)) => Ok(text.clone()),
                    Some(None) => bail!(
                        "historical AnswerLoop material '{role}' has been redacted; cannot reconstruct faithfully"
                    ),
                    None => bail!("historical AnswerLoop material '{role}' is missing"),
                }
            };
            let core = require_mat("guidance_core")?;
            ensure!(
                !core.trim().is_empty(),
                "historical AnswerLoop core_guidance is blank"
            );
            let user = require_mat("guidance_user")?;
            let (rubric, rubric_src) = if let Some(path) = &opts.rubric_file {
                (
                    read_cli_guidance_file(config_path, config, path, true)?,
                    "cli_override",
                )
            } else {
                (require_mat("rubric")?, "historical_captured")
            };
            let (sharpen, sharpen_src) = if let Some(path) = &opts.sharpen_guidance_file {
                let user = read_cli_guidance_file(config_path, config, path, false)?;
                (
                    layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &user),
                    "cli_override",
                )
            } else {
                (require_mat("guidance_sharpen")?, "historical_captured")
            };
            let (select, select_src) = if let Some(path) = &opts.select_guidance_file {
                let user = read_cli_guidance_file(config_path, config, path, false)?;
                (
                    layer_stage_guidance(BUNDLED_SELECT_GUIDANCE, &user),
                    "cli_override",
                )
            } else {
                (require_mat("guidance_select")?, "historical_captured")
            };
            (
                core,
                user,
                rubric,
                sharpen,
                select,
                json!({
                    "origin_kind": "historical_answerloop",
                    "origin_operation_id": origin_operation_id,
                    "historical_payload_status": payload_status.as_str(),
                    "core_guidance": "historical_captured",
                    "user_guidance": "historical_captured",
                    "rubric": rubric_src,
                    "sharpen_guidance": sharpen_src,
                    "select_guidance": select_src,
                }),
            )
        } else {
            let core = origin_solver_val
                .get("core_guidance")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    solver_val
                        .get("core_guidance")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                })
                .context("historical native operation missing non-empty solver.core_guidance")?
                .to_owned();
            let user = origin_solver_val
                .get("guidance")
                .and_then(Value::as_str)
                .or_else(|| solver_val.get("guidance").and_then(Value::as_str))
                .unwrap_or("")
                .to_owned();
            let (rubric, rubric_src) = if let Some(path) = &opts.rubric_file {
                (
                    read_cli_guidance_file(config_path, config, path, true)?,
                    "cli_override",
                )
            } else if let Some(al) = configured_al
                && !al.rubric.trim().is_empty()
            {
                (al.rubric.to_string(), "simulation_supplied_config")
            } else if let Some(al) = configured_al
                && let Some(path) = &al.rubric_file
            {
                (
                    read_cli_guidance_file(config_path, config, path, true)?,
                    "simulation_supplied_config",
                )
            } else {
                (BUNDLED_RUBRIC.to_owned(), "simulation_supplied_bundled")
            };
            let (sharpen, sharpen_src) = if let Some(path) = &opts.sharpen_guidance_file {
                let user = read_cli_guidance_file(config_path, config, path, false)?;
                (
                    layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &user),
                    "cli_override",
                )
            } else if let Some(al) = configured_al
                && !al.sharpen_guidance.trim().is_empty()
            {
                (
                    layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &al.sharpen_guidance),
                    "simulation_supplied_config",
                )
            } else if let Some(al) = configured_al
                && let Some(path) = &al.sharpen_guidance_file
            {
                let user = read_cli_guidance_file(config_path, config, path, false)?;
                (
                    layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &user),
                    "simulation_supplied_config",
                )
            } else {
                (
                    BUNDLED_SHARPEN_GUIDANCE.to_owned(),
                    "simulation_supplied_bundled",
                )
            };
            let (select, select_src) = if let Some(path) = &opts.select_guidance_file {
                let user = read_cli_guidance_file(config_path, config, path, false)?;
                (
                    layer_stage_guidance(BUNDLED_SELECT_GUIDANCE, &user),
                    "cli_override",
                )
            } else if let Some(al) = configured_al
                && !al.select_guidance.trim().is_empty()
            {
                (
                    layer_stage_guidance(BUNDLED_SELECT_GUIDANCE, &al.select_guidance),
                    "simulation_supplied_config",
                )
            } else if let Some(al) = configured_al
                && let Some(path) = &al.select_guidance_file
            {
                let user = read_cli_guidance_file(config_path, config, path, false)?;
                (
                    layer_stage_guidance(BUNDLED_SELECT_GUIDANCE, &user),
                    "simulation_supplied_config",
                )
            } else {
                (
                    BUNDLED_SELECT_GUIDANCE.to_owned(),
                    "simulation_supplied_bundled",
                )
            };
            (
                core,
                user,
                rubric,
                sharpen,
                select,
                json!({
                    "origin_kind": "historical_native",
                    "origin_operation_id": origin_operation_id,
                    "historical_payload_status": payload_status.as_str(),
                    "core_guidance": "historical_captured",
                    "user_guidance": "historical_captured",
                    "rubric": rubric_src,
                    "sharpen_guidance": sharpen_src,
                    "select_guidance": select_src,
                }),
            )
        };

    let default_pitches = configured_al
        .filter(|al| al.pitch_count > 1 || al.max_sharpen_rounds > 0)
        .map_or(2, |al| al.pitch_count);
    let default_sharpens = configured_al
        .filter(|al| al.pitch_count > 1 || al.max_sharpen_rounds > 0)
        .map_or(1, |al| al.max_sharpen_rounds);

    let pitch_count = if opts.start_from == StartFrom::Submitted {
        1
    } else {
        opts.pitch_count.unwrap_or(default_pitches)
    };
    let max_sharpen_rounds = opts.max_sharpen_rounds.unwrap_or(default_sharpens);
    ensure!(
        (1..=8).contains(&pitch_count),
        "pitch_count must be between 1 and 8"
    );
    ensure!(
        max_sharpen_rounds <= 6,
        "max_sharpen_rounds must be between 0 and 6"
    );
    if opts.start_from == StartFrom::Submitted {
        ensure!(
            max_sharpen_rounds >= 1,
            "--start-from submitted requires max_sharpen_rounds >= 1"
        );
    }

    let derived_calls = if opts.start_from == StartFrom::Submitted {
        max_sharpen_rounds.saturating_mul(2).clamp(2, 32)
    } else {
        pitch_count
            .saturating_mul(2)
            .saturating_sub(1)
            .saturating_add(max_sharpen_rounds.saturating_mul(2))
            .clamp(1, 32)
    };
    let cli_count_override = opts.pitch_count.is_some() || opts.max_sharpen_rounds.is_some();
    let configured_cap = configured_al.and_then(|al| al.max_calls_per_run);
    let work_attempt_cap = config
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work
        .finite();
    let (live_max_calls, slot_timeout_seconds, live_run_timeout_seconds) = config
        .answerloop_effective_limits(
            derived_calls,
            configured_cap,
            configured_al.and_then(|al| al.slot_timeout_seconds),
            configured_al.and_then(|al| al.run_timeout_seconds),
        );
    let (max_calls, run_timeout_seconds, budget_override) =
        if cli_count_override && derived_calls > live_max_calls {
            let run_timeout = configured_al
                .and_then(|al| al.run_timeout_seconds)
                .unwrap_or_else(|| {
                    slot_timeout_seconds
                        .saturating_mul(u64::from(derived_calls))
                        .min(1800)
                        .max(slot_timeout_seconds)
                });
            (
                derived_calls,
                run_timeout,
                Some(json!({
                    "live_effective_max_calls": live_max_calls,
                    "configured_max_calls_per_run": configured_cap,
                    "work_attempt_cap": work_attempt_cap,
                    "effective_loop_max_calls": derived_calls,
                    "reason": "cli_stage_count_override",
                })),
            )
        } else {
            (live_max_calls, live_run_timeout_seconds, None)
        };

    let base_pitch = configured_al
        .and_then(|al| al.pitch_model.as_ref())
        .map_or_else(
            || base_answer_model.clone(),
            |m| m.to_model_config(base_answer_model),
        );
    let base_sharpen = configured_al
        .and_then(|al| al.sharpen_model.as_ref())
        .map_or_else(
            || base_answer_model.clone(),
            |m| m.to_model_config(base_answer_model),
        );
    let base_select = configured_al
        .and_then(|al| al.select_model.as_ref())
        .map_or_else(
            || base_answer_model.clone(),
            |m| m.to_model_config(base_answer_model),
        );

    let pitch_override = if opts.start_from == StartFrom::Submitted {
        None
    } else {
        opts.pitch_model.as_deref().or(opts.model.as_deref())
    };
    let sharpen_override = opts.sharpen_model.as_deref().or(opts.model.as_deref());
    let select_override = opts.select_model.as_deref().or(opts.model.as_deref());

    let pitch_model = resolve_override_model(&base_pitch, pitch_override)?;
    let sharpen_model = resolve_override_model(&base_sharpen, sharpen_override)?;
    let select_model = resolve_override_model(&base_select, select_override)?;

    Ok(ReconstructedInputs {
        operation_id: op.id,
        work_key: op.key,
        epoch,
        words,
        min_chars,
        max_chars,
        history,
        submitted_answer,
        payload_status,
        historical_was_answerloop,
        core_guidance,
        user_guidance,
        rubric,
        sharpen_guidance,
        select_guidance,
        provenance,
        pitch_count,
        max_sharpen_rounds,
        derived_calls,
        max_calls,
        work_attempt_cap,
        configured_max_calls_per_run: configured_cap,
        budget_override,
        slot_timeout_seconds,
        run_timeout_seconds,
        pitch_model,
        sharpen_model,
        select_model,
        database_id,
    })
}

async fn execute_native_slot(
    request: NativeRequest,
    model: ModelConfig,
    timeout: Duration,
) -> Result<NativeCompletion> {
    let selection = ModelSelection::new(&model)?;
    let preflight = match start_preflight(request, selection, timeout) {
        PreflightStart::Started(flight) => flight.collect().await,
        PreflightStart::Finished(done) => return Ok(done),
    };
    let pending = match preflight {
        PreflightCompletion::Pending(pending) => pending,
        PreflightCompletion::Finished(done) => return Ok(done),
    };
    let deadline = pending.execution_deadline();
    let flight = match pending.start(deadline) {
        InferenceStart::Started(flight) => flight,
        InferenceStart::Finished(done) => return Ok(*done),
    };
    Ok(flight.receive().await.finish())
}

fn map_execution(exec: NativeExecution) -> SlotExecution {
    match exec {
        NativeExecution::NotStarted => SlotExecution::NotStarted,
        NativeExecution::Completed => SlotExecution::Completed,
        NativeExecution::Unknown => SlotExecution::Unknown,
    }
}

fn map_outcome(out: NativeOutcome) -> SlotOutcome {
    match out {
        NativeOutcome::Captured => SlotOutcome::Captured,
        NativeOutcome::Invalid => SlotOutcome::Invalid,
        NativeOutcome::NotStarted => SlotOutcome::NotStarted,
        NativeOutcome::Unknown => SlotOutcome::Unknown,
    }
}

pub async fn simulate_answer(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
) -> Result<Value> {
    simulate_answer_with_runner(config_path, config, opts, execute_native_slot).await
}

async fn simulate_answer_with_runner<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
    mut runner: F,
) -> Result<Value>
where
    F: FnMut(NativeRequest, ModelConfig, Duration) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    validate_report_destination(config_path, config, opts.output.as_deref(), false)?;
    let inputs = reconstruct_inputs(config_path, config, opts)?;
    let comparison_planned =
        opts.start_from == StartFrom::Fresh && inputs.submitted_answer.is_some();
    let planned_total_calls = inputs
        .max_calls
        .saturating_add(u32::from(comparison_planned));

    let budget_clamped = (inputs.max_calls < inputs.derived_calls).then(|| {
        json!({
            "clamped": true,
            "derived_calls": inputs.derived_calls,
            "effective_loop_max_calls": inputs.max_calls,
            "work_attempt_cap": inputs.work_attempt_cap,
            "configured_max_calls_per_run": inputs.configured_max_calls_per_run,
            "warning": format!(
                "Planned AnswerLoop needs {} calls, but current config clamps loop_max_calls to {} (work_attempt_cap={:?}, configured_max_calls_per_run={:?}); later stages will be skipped unless you pass --pitch-count / --max-sharpen-rounds in simulation or raise capabilities.answer.preparation.max_attempts_per_work.",
                inputs.derived_calls,
                inputs.max_calls,
                inputs.work_attempt_cap,
                inputs.configured_max_calls_per_run
            ),
        })
    });
    let effective_limits = json!({
        "derived_calls": inputs.derived_calls,
        "loop_max_calls": inputs.max_calls,
        "comparison_select_planned": comparison_planned,
        "planned_total_calls": planned_total_calls,
        "slot_timeout_seconds": inputs.slot_timeout_seconds,
        "run_timeout_seconds": inputs.run_timeout_seconds,
        "work_attempt_cap": inputs.work_attempt_cap,
        "configured_max_calls_per_run": inputs.configured_max_calls_per_run,
    });
    let preview = json!({
        "mode": if opts.confirm { "confirmed" } else { "dry_run" },
        "confirmed": opts.confirm,
        "dry_run": !opts.confirm,
        "private": true,
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "operation_id": inputs.operation_id,
        "work_key": inputs.work_key,
        "epoch": inputs.epoch,
        "start_from": opts.start_from.as_str(),
        "historical_was_answerloop": inputs.historical_was_answerloop,
        "historical_submitted_present": inputs.submitted_answer.is_some(),
        "historical_payload_status": inputs.payload_status.as_str(),
        "pitch_count": if opts.start_from == StartFrom::Submitted { 0 } else { inputs.pitch_count },
        "max_sharpen_rounds": inputs.max_sharpen_rounds,
        "loop_max_calls": inputs.max_calls,
        "planned_max_calls": planned_total_calls,
        "comparison_select_planned": comparison_planned,
        "effective_limits": effective_limits,
        "budget_clamped": budget_clamped,
        "budget_override": inputs.budget_override,
        "source_provenance": inputs.provenance,
        "stage_routes": {
            "pitch": if opts.start_from == StartFrom::Submitted { Value::Null } else { route_summary(&inputs.pitch_model) },
            "sharpen": route_summary(&inputs.sharpen_model),
            "select": route_summary(&inputs.select_model),
        }
    });

    if !opts.confirm {
        let mut out = preview;
        out["next_action"] = json!(
            "rerun with --confirm to execute local simulation model calls (never submits to MinePOA)"
        );
        return Ok(out);
    }

    let started_at = now();
    let nonce = new_invocation_id()?;
    let run_id = format!(
        "sim-{}-{}-{}",
        inputs.operation_id,
        started_at,
        &sha256_hex(
            format!(
                "{}:{}:{}:{}:{}",
                inputs.database_id,
                inputs.operation_id,
                started_at,
                opts.start_from.as_str(),
                nonce,
            )
            .as_bytes()
        )[..12]
    );
    let run_deadline_at =
        started_at.saturating_add(inputs.run_timeout_seconds.min(i64::MAX as u64) as i64);
    let clamped_stage_timeout = || {
        let remaining_secs = u64::try_from(run_deadline_at.saturating_sub(now())).unwrap_or(1);
        Duration::from_secs(inputs.slot_timeout_seconds.min(remaining_secs).max(1))
    };
    let plan_max_calls = if opts.start_from == StartFrom::Submitted {
        // The seeded historical incumbent occupies one Completed slot in the pure
        // transition log without consuming a live simulated model call.
        inputs.max_calls.saturating_add(1)
    } else {
        inputs.max_calls
    };
    let plan = FrozenPlan {
        database_id: inputs.database_id.clone(),
        operation_id: inputs.operation_id,
        work_key: inputs.work_key.clone(),
        pitch_count: inputs.pitch_count,
        max_sharpen_rounds: inputs.max_sharpen_rounds,
        max_calls_per_run: plan_max_calls,
        slot_timeout_seconds: inputs.slot_timeout_seconds,
        run_deadline_at,
        material_retention_days: 30,
    };

    let mut observed_slots: Vec<ObservedSlot> = Vec::new();
    let mut drafts: HashMap<i64, String> = HashMap::new();
    let mut slot_reports: Vec<Value> = Vec::new();
    let mut next_slot_id: i64 = 1;
    let mut calls_used: u32 = 0;

    if opts.start_from == StartFrom::Submitted {
        let submitted = inputs
            .submitted_answer
            .clone()
            .expect("validated submitted answer");
        drafts.insert(next_slot_id, submitted.clone());
        observed_slots.push(ObservedSlot {
            id: next_slot_id,
            slot_index: 0,
            stage: Stage::Pitch,
            round: 0,
            parent_slot_id: None,
            incumbent_slot_id: None,
            challenger_slot_id: None,
            launch_at: None,
            execution: SlotExecution::Completed,
            outcome: SlotOutcome::Captured,
            decision: Some(SlotDecision::CandidateValid),
            answer_digest: Some(sha256_hex(submitted.as_bytes())),
            incumbent_disqualified: false,
            challenger_disqualified: false,
        });
        slot_reports.push(json!({
            "slot_id": next_slot_id,
            "slot_index": 0,
            "stage": "submitted_seed",
            "round": 0,
            "execution": "seeded",
            "outcome": "captured",
            "decision": "candidate_valid",
            "reason_code": "historical_submitted_seed",
            "observed_route": Value::Null,
            "draft_digest": sha256_hex(submitted.as_bytes()),
            "draft_answer": submitted,
        }));
        next_slot_id += 1;
    }

    let (winner_slot_id, stop_reason) = loop {
        let remaining_budget = inputs.max_calls.saturating_sub(calls_used);
        match next_directive(&plan, &observed_slots, u64::from(remaining_budget), now()) {
            LoopDirective::Wait => bail!("unexpected Wait in sequential simulator"),
            LoopDirective::CommitWinner {
                slot_id,
                stop_reason,
            } => break (Some(slot_id), stop_reason),
            LoopDirective::CloseNoWinner { stop_reason } => break (None, stop_reason),
            LoopDirective::RunPitch {
                slot_index,
                pitch_index,
            } => {
                let slot_id = next_slot_id;
                next_slot_id += 1;
                let req = NativeRequest::Answer(AnswerTask::new(SolverRequest {
                    id: format!("{run_id}-s{slot_index}"),
                    kind: LaneId::Answer,
                    epoch: inputs.epoch,
                    words: inputs.words.clone(),
                    min_chars: inputs.min_chars,
                    max_chars: inputs.max_chars,
                    assignment: None,
                    candidate: None,
                    history: inputs.history.clone(),
                    guidance: inputs.user_guidance.clone(),
                    core_guidance: inputs.core_guidance.clone(),
                    candidate_author: None,
                    author_history: None,
                })?);
                let timeout = clamped_stage_timeout();
                let comp = runner(req, inputs.pitch_model.clone(), timeout).await?;
                let exec = map_execution(comp.evidence.execution);
                let outcome = map_outcome(comp.evidence.outcome);
                if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                    calls_used = calls_used.saturating_add(1);
                }
                let mut reason = comp.evidence.reason_code.as_str().to_owned();
                let mut draft_text: Option<String> = None;
                let mut fallback_run_id: Option<String> = None;
                let mut decision = None;
                if let Ok(NativeArtifact::Answer(ans)) = comp.result {
                    let res = ans.into_result();
                    fallback_run_id = Some(res.run_id);
                    if let Some(text) = res.answer {
                        let digest = sha256_hex(text.as_bytes());
                        let inc_text = crate::answerloop::derive_incumbent(&observed_slots)
                            .and_then(|id| drafts.get(&id));
                        if crate::answerloop::disqualified_answer_digests(&observed_slots)
                            .contains(digest.as_str())
                        {
                            decision = Some(SlotDecision::CandidateInvalid);
                            reason = "draft_matches_disqualified_answer".into();
                        } else if inc_text.is_some_and(|inc| inc == &text) {
                            decision = Some(SlotDecision::CandidateInvalid);
                            reason = "pitch_identical_to_incumbent".into();
                        } else {
                            decision = Some(SlotDecision::CandidateValid);
                            drafts.insert(slot_id, text.clone());
                        }
                        draft_text = Some(text);
                    } else if exec == SlotExecution::Completed {
                        decision = Some(SlotDecision::CandidateInvalid);
                    }
                } else if exec == SlotExecution::Completed {
                    decision = Some(SlotDecision::CandidateInvalid);
                }
                let observed_route = crate::solver::contract::observed_route_value(
                    &comp.evidence.reported,
                    fallback_run_id.as_deref(),
                );
                observed_slots.push(ObservedSlot {
                    id: slot_id,
                    slot_index,
                    stage: Stage::Pitch,
                    round: pitch_index,
                    parent_slot_id: None,
                    incumbent_slot_id: crate::answerloop::derive_incumbent(&observed_slots),
                    challenger_slot_id: None,
                    launch_at: (exec != SlotExecution::NotStarted).then(now),
                    execution: exec,
                    outcome,
                    decision,
                    answer_digest: draft_text.as_deref().map(|s| sha256_hex(s.as_bytes())),
                    incumbent_disqualified: false,
                    challenger_disqualified: false,
                });
                slot_reports.push(json!({
                    "slot_id": slot_id,
                    "slot_index": slot_index,
                    "stage": "pitch",
                    "round": pitch_index,
                    "requested_route": route_summary(&inputs.pitch_model),
                    "observed_route": observed_route,
                    "execution": exec.as_str(),
                    "outcome": outcome.as_str(),
                    "decision": decision.map(SlotDecision::as_str),
                    "reason_code": reason,
                    "draft_digest": draft_text.as_deref().map(|s| sha256_hex(s.as_bytes())),
                    "draft_answer": draft_text,
                }));
            }
            LoopDirective::RunSharpen {
                slot_index,
                round,
                parent_slot_id,
            } => {
                let slot_id = next_slot_id;
                next_slot_id += 1;
                let incumbent_draft = drafts
                    .get(&parent_slot_id)
                    .context("missing incumbent draft for sharpen")?
                    .clone();
                let req = NativeRequest::Sharpen(SharpenTask::new(SharpenRequest {
                    id: format!("{run_id}-s{slot_index}"),
                    epoch: inputs.epoch,
                    words: inputs.words.clone(),
                    min_chars: inputs.min_chars,
                    max_chars: inputs.max_chars,
                    history: inputs.history.clone(),
                    incumbent_draft: incumbent_draft.clone(),
                    round,
                    rubric: inputs.rubric.clone(),
                    guidance: inputs.user_guidance.clone(),
                    core_guidance: inputs.core_guidance.clone(),
                    sharpen_guidance: inputs.sharpen_guidance.clone(),
                })?);
                let timeout = clamped_stage_timeout();
                let comp = runner(req, inputs.sharpen_model.clone(), timeout).await?;
                let exec = map_execution(comp.evidence.execution);
                let outcome = map_outcome(comp.evidence.outcome);
                if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                    calls_used = calls_used.saturating_add(1);
                }
                let mut reason = comp.evidence.reason_code.as_str().to_owned();
                let mut draft_text: Option<String> = None;
                let mut fallback_run_id: Option<String> = None;
                let mut decision = None;
                if let Ok(NativeArtifact::Answer(ans)) = comp.result {
                    let res = ans.into_result();
                    fallback_run_id = Some(res.run_id);
                    if let Some(text) = res.answer {
                        let digest = sha256_hex(text.as_bytes());
                        if crate::answerloop::disqualified_answer_digests(&observed_slots)
                            .contains(digest.as_str())
                        {
                            decision = Some(SlotDecision::CandidateInvalid);
                            reason = "draft_matches_disqualified_answer".into();
                        } else if text == incumbent_draft {
                            decision = Some(SlotDecision::CandidateInvalid);
                            reason = "sharpen_identical_to_incumbent".into();
                        } else {
                            decision = Some(SlotDecision::CandidateValid);
                            drafts.insert(slot_id, text.clone());
                        }
                        draft_text = Some(text);
                    } else if exec == SlotExecution::Completed {
                        decision = Some(SlotDecision::CandidateInvalid);
                    }
                } else if exec == SlotExecution::Completed {
                    decision = Some(SlotDecision::CandidateInvalid);
                }
                let observed_route = crate::solver::contract::observed_route_value(
                    &comp.evidence.reported,
                    fallback_run_id.as_deref(),
                );
                observed_slots.push(ObservedSlot {
                    id: slot_id,
                    slot_index,
                    stage: Stage::Sharpen,
                    round,
                    parent_slot_id: Some(parent_slot_id),
                    incumbent_slot_id: Some(parent_slot_id),
                    challenger_slot_id: None,
                    launch_at: (exec != SlotExecution::NotStarted).then(now),
                    execution: exec,
                    outcome,
                    decision,
                    answer_digest: draft_text.as_deref().map(|s| sha256_hex(s.as_bytes())),
                    incumbent_disqualified: false,
                    challenger_disqualified: false,
                });
                slot_reports.push(json!({
                    "slot_id": slot_id,
                    "slot_index": slot_index,
                    "stage": "sharpen",
                    "round": round,
                    "parent_slot_id": parent_slot_id,
                    "requested_route": route_summary(&inputs.sharpen_model),
                    "observed_route": observed_route,
                    "execution": exec.as_str(),
                    "outcome": outcome.as_str(),
                    "decision": decision.map(SlotDecision::as_str),
                    "reason_code": reason,
                    "draft_digest": draft_text.as_deref().map(|s| sha256_hex(s.as_bytes())),
                    "draft_answer": draft_text,
                }));
            }
            LoopDirective::RunSelect {
                slot_index,
                round,
                incumbent_slot_id,
                challenger_slot_id,
                presentation_order,
            } => {
                let slot_id = next_slot_id;
                next_slot_id += 1;
                let inc_text = drafts
                    .get(&incumbent_slot_id)
                    .context("missing incumbent draft for select")?
                    .clone();
                let chal_text = drafts
                    .get(&challenger_slot_id)
                    .context("missing challenger draft for select")?
                    .clone();
                let (candidate_a, candidate_b) = match presentation_order {
                    PresentationOrder::IncumbentFirst => (inc_text, chal_text),
                    PresentationOrder::ChallengerFirst => (chal_text, inc_text),
                };
                let req = NativeRequest::Select(SelectTask::new(SelectRequest {
                    id: format!("{run_id}-s{slot_index}"),
                    epoch: inputs.epoch,
                    words: inputs.words.clone(),
                    min_chars: inputs.min_chars,
                    max_chars: inputs.max_chars,
                    history: inputs.history.clone(),
                    candidate_a,
                    candidate_b,
                    rubric: inputs.rubric.clone(),
                    guidance: inputs.user_guidance.clone(),
                    core_guidance: inputs.core_guidance.clone(),
                    select_guidance: inputs.select_guidance.clone(),
                })?);
                let require_strict_upgrade = observed_slots
                    .iter()
                    .any(|s| s.id == challenger_slot_id && s.stage == Stage::Sharpen);
                let timeout = clamped_stage_timeout();
                let comp = runner(req, inputs.select_model.clone(), timeout).await?;
                let exec = map_execution(comp.evidence.execution);
                let outcome = map_outcome(comp.evidence.outcome);
                if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                    calls_used = calls_used.saturating_add(1);
                }
                let mut fallback_run_id: Option<String> = None;
                let (decision, reason, rationale, grades, inc_disq, chal_disq) = match comp.result {
                    Ok(NativeArtifact::Select(sel)) => {
                        fallback_run_id = Some(sel.run_id);
                        let (dec, rsn) = presentation_order.resolve_verdict(
                            SelectVerdict {
                                choice: sel.choice,
                                reason_code: sel.reason_code,
                                grade_a: sel.grade_a,
                                grade_b: sel.grade_b,
                                preserves_rules_a: sel.preserves_rules_a,
                                preserves_rules_b: sel.preserves_rules_b,
                            },
                            require_strict_upgrade,
                        );
                        let (inc_disq, chal_disq) = presentation_order
                            .rule_disqualifications(sel.preserves_rules_a, sel.preserves_rules_b);
                        (
                            Some(dec),
                            rsn.to_owned(),
                            Some(sel.rationale),
                            Some(json!({
                                "grade_a": sel.grade_a,
                                "grade_b": sel.grade_b,
                                "preserves_rules_a": sel.preserves_rules_a,
                                "preserves_rules_b": sel.preserves_rules_b,
                            })),
                            inc_disq,
                            chal_disq,
                        )
                    }
                    _ => {
                        let err_code = if comp.result.is_ok() {
                            NativeReasonCode::NativeArtifactInvalid.as_str()
                        } else {
                            comp.evidence.reason_code.as_str()
                        }
                        .to_owned();
                        if exec == SlotExecution::NotStarted || exec == SlotExecution::Completed {
                            (
                                Some(SlotDecision::KeepIncumbent),
                                err_code,
                                None,
                                None,
                                false,
                                false,
                            )
                        } else {
                            (
                                Some(SlotDecision::NoDecision),
                                err_code,
                                None,
                                None,
                                false,
                                false,
                            )
                        }
                    }
                };
                let observed_route = crate::solver::contract::observed_route_value(
                    &comp.evidence.reported,
                    fallback_run_id.as_deref(),
                );
                observed_slots.push(ObservedSlot {
                    id: slot_id,
                    slot_index,
                    stage: Stage::Select,
                    round,
                    parent_slot_id: None,
                    incumbent_slot_id: Some(incumbent_slot_id),
                    challenger_slot_id: Some(challenger_slot_id),
                    launch_at: (exec != SlotExecution::NotStarted).then(now),
                    execution: exec,
                    outcome,
                    decision,
                    answer_digest: None,
                    incumbent_disqualified: inc_disq,
                    challenger_disqualified: chal_disq,
                });
                slot_reports.push(json!({
                    "slot_id": slot_id,
                    "slot_index": slot_index,
                    "stage": "select",
                    "round": round,
                    "incumbent_slot_id": incumbent_slot_id,
                    "challenger_slot_id": challenger_slot_id,
                    "presentation_order": presentation_order.as_str(),
                    "requested_route": route_summary(&inputs.select_model),
                    "observed_route": observed_route,
                    "execution": exec.as_str(),
                    "outcome": outcome.as_str(),
                    "decision": decision.map(SlotDecision::as_str),
                    "reason_code": reason,
                    "rubric_verdict": grades,
                    "select_rationale": rationale,
                }));
            }
        }
    };

    let winner_answer = winner_slot_id.and_then(|id| drafts.get(&id).cloned());
    let mut simulated_local_comparison = Value::Null;
    if opts.start_from == StartFrom::Fresh
        && let (Some(submitted), Some(sim_winner)) =
            (inputs.submitted_answer.as_deref(), winner_answer.as_deref())
    {
        if submitted == sim_winner {
            simulated_local_comparison = json!({
                "official_grade": false,
                "historical_payload_status": inputs.payload_status.as_str(),
                "basis": "identical_to_historical_baseline",
                "preferred": "tie",
                "decision": "keep_incumbent",
                "reason_code": "tie_equivalent",
            });
        } else if now() >= run_deadline_at {
            simulated_local_comparison = json!({
                "official_grade": false,
                "historical_payload_status": inputs.payload_status.as_str(),
                "basis": "skipped_run_deadline_reached",
                "preferred": "undecided",
            });
        } else {
            let cmp_slot_index = observed_slots.len() as u32;
            let order = deterministic_presentation_order(
                &inputs.database_id,
                inputs.operation_id,
                cmp_slot_index,
            );
            let (candidate_a, candidate_b) = match order {
                PresentationOrder::IncumbentFirst => (submitted.to_owned(), sim_winner.to_owned()),
                PresentationOrder::ChallengerFirst => (sim_winner.to_owned(), submitted.to_owned()),
            };
            let req = NativeRequest::Select(SelectTask::new(SelectRequest {
                id: format!("{run_id}-cmp"),
                epoch: inputs.epoch,
                words: inputs.words.clone(),
                min_chars: inputs.min_chars,
                max_chars: inputs.max_chars,
                history: inputs.history.clone(),
                candidate_a,
                candidate_b,
                rubric: inputs.rubric.clone(),
                guidance: inputs.user_guidance.clone(),
                core_guidance: inputs.core_guidance.clone(),
                select_guidance: inputs.select_guidance.clone(),
            })?);
            let timeout = clamped_stage_timeout();
            let comp = runner(req, inputs.select_model.clone(), timeout).await?;
            let exec = map_execution(comp.evidence.execution);
            if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                calls_used = calls_used.saturating_add(1);
            }
            simulated_local_comparison = match comp.result {
                Ok(NativeArtifact::Select(sel)) => {
                    let observed_route = crate::solver::contract::observed_route_value(
                        &comp.evidence.reported,
                        Some(&sel.run_id),
                    );
                    let (dec, rsn) = order.resolve_verdict(
                        SelectVerdict {
                            choice: sel.choice,
                            reason_code: sel.reason_code,
                            grade_a: sel.grade_a,
                            grade_b: sel.grade_b,
                            preserves_rules_a: sel.preserves_rules_a,
                            preserves_rules_b: sel.preserves_rules_b,
                        },
                        false,
                    );
                    let preferred = if !sel.preserves_rules_a && !sel.preserves_rules_b {
                        "neither_eligible"
                    } else if sel.choice == SelectChoice::Tie {
                        "tie"
                    } else {
                        match dec {
                            SlotDecision::PromoteChallenger => "simulated_winner",
                            SlotDecision::KeepIncumbent => inputs.payload_status.baseline_label(),
                            _ => "undecided",
                        }
                    };
                    json!({
                        "official_grade": false,
                        "historical_payload_status": inputs.payload_status.as_str(),
                        "presentation_order": order.as_str(),
                        "observed_route": observed_route,
                        "preferred": preferred,
                        "decision": dec.as_str(),
                        "reason_code": rsn,
                        "grade_a": sel.grade_a,
                        "grade_b": sel.grade_b,
                        "preserves_rules_a": sel.preserves_rules_a,
                        "preserves_rules_b": sel.preserves_rules_b,
                        "rationale": sel.rationale,
                    })
                }
                _ => {
                    let observed_route = crate::solver::contract::observed_route_value(
                        &comp.evidence.reported,
                        None,
                    );
                    json!({
                        "official_grade": false,
                        "historical_payload_status": inputs.payload_status.as_str(),
                        "presentation_order": order.as_str(),
                        "observed_route": observed_route,
                        "preferred": "undecided",
                        "execution": exec.as_str(),
                        "reason_code": comp.evidence.reason_code.as_str(),
                    })
                }
            };
        }
    }

    let pinned_dir =
        validate_report_destination(config_path, config, opts.output.as_deref(), true)?
            .context("private simulation report directory descriptor unavailable")?;
    let report_path = if let Some(path) = &opts.output {
        path.clone()
    } else {
        config
            .state_dir
            .join("simulations")
            .join(format!("{run_id}.json"))
    };

    let report = json!({
        "private": true,
        "run_id": run_id,
        "operation_id": inputs.operation_id,
        "work_key": inputs.work_key,
        "epoch": inputs.epoch,
        "start_from": opts.start_from.as_str(),
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "historical_payload_status": inputs.payload_status.as_str(),
        "effective_limits": effective_limits,
        "budget_clamped": budget_clamped,
        "source_provenance": inputs.provenance,
        "stop_reason": stop_reason.as_str(),
        "calls_used": calls_used,
        "winner_slot_id": winner_slot_id,
        "winner_digest": winner_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "winner_answer": winner_answer,
        "historical_submitted_digest": inputs.submitted_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "simulated_local_comparison": simulated_local_comparison,
        "slots": slot_reports,
    });
    let report_bytes = serde_json::to_vec_pretty(&report)?;
    #[cfg(unix)]
    {
        let report_name = report_path
            .file_name()
            .context("simulation report path missing filename")?;
        crate::fs_util::atomic_write_new_in_dir(
            &pinned_dir,
            report_name,
            &report_bytes,
            "agmi-sim",
        )
        .context("cannot publish private simulation report without replacement")?;
    }
    #[cfg(not(unix))]
    {
        let _ = pinned_dir;
        crate::fs_util::atomic_write_new(&report_path, &report_bytes, "agmi-sim")
            .context("cannot publish private simulation report without replacement")?;
    }

    // Keep free-form model rationale prose strictly inside the private 0600 report file;
    // stdout carries only structured decisions, typed reason codes, and the report path.
    let mut stdout_comparison = simulated_local_comparison;
    if let Some(obj) = stdout_comparison.as_object_mut() {
        obj.remove("rationale");
    }

    Ok(json!({
        "private": true,
        "mode": "confirmed",
        "confirmed": true,
        "dry_run": false,
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "run_id": run_id,
        "report_path": report_path,
        "operation_id": inputs.operation_id,
        "start_from": opts.start_from.as_str(),
        "historical_payload_status": inputs.payload_status.as_str(),
        "budget_clamped": budget_clamped,
        "source_provenance": inputs.provenance,
        "stop_reason": stop_reason.as_str(),
        "calls_used": calls_used,
        "winner_slot_id": winner_slot_id,
        "winner_digest": winner_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "simulated_local_comparison": stdout_comparison,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answerloop::{SelectChoice, SelectReasonCode, StopReason};
    use crate::config::{AnswerLoopConfig, Mode};
    use crate::solver::SolverResult;
    use crate::solver::contract::{
        AnswerArtifact, NativeAttemptCompletion, NativePhase, NativeReasonCode, SelectArtifact,
    };
    use crate::store::answerloop::{
        AnswerLoopRunDraft, AnswerLoopSlotOutcome, AnswerLoopSlotReservation,
    };
    use crate::store::{
        AccountAdmissionGuard, AccountLock, AdmissionStampSnapshot, LaneAdmissionGuard,
    };
    use rusqlite::{Connection, params};

    fn sim_fixture() -> (tempfile::TempDir, Config, i64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let cred_path = dir.path().join("cred.txt");
        std::fs::write(&cred_path, "dummy-secret").unwrap();
        let mut config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        config.network.address = "0x1111111111111111111111111111111111111111".into();
        config.network.credential_file = cred_path;
        config.network.chain = format!(
            "sim-{}",
            &sha256_hex(dir.path().as_os_str().as_encoded_bytes())[..16]
        );
        config.capabilities.answer.mode = Mode::Active;
        config.capabilities.answer.model.core_guidance = "Answer with rigor.".into();
        config.capabilities.answer.preparation.max_attempts_per_work = 12.into();
        config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
            enabled: true,
            pitch_count: 2,
            max_sharpen_rounds: 1,
            run_timeout_seconds: Some(600),
            ..AnswerLoopConfig::default()
        });
        let (_lock, mut store) = AccountLock::acquire(&config).unwrap();
        let account = AccountAdmissionGuard::try_acquire(&config).unwrap();
        store.set_paused(false, &account).unwrap();
        store.set_authority_epoch(1).unwrap();
        let gate = LaneAdmissionGuard::try_acquire(&config, LaneId::Answer).unwrap();

        let stamp = AdmissionStampSnapshot {
            account_generation: store.control().unwrap().generation,
            lane_control_revision: store.lane_control(LaneId::Answer).unwrap().control_revision,
            authority_epoch: 1,
            lane_config_revision: config.lane_revision(LaneId::Answer).unwrap(),
        };
        let loop_req = json!({
            "epoch": 51,
            "solver": {
                "id": "loop-51",
                "kind": "answer",
                "epoch": 51,
                "min_chars": 10,
                "max_chars": 500,
                "words": ["state", "journal"],
                "history": ["Prior epoch state and journal entry."],
                "core_guidance": "stripped",
                "guidance": "stripped"
            }
        });
        let policy = json!({"lane_revision": stamp.lane_config_revision});
        let (op_loop, bind_loop) = store
            .begin_answerloop_preparation(
                &config,
                &account,
                &gate,
                &stamp,
                AnswerLoopRunDraft {
                    work_key: "51:loop",
                    epoch: 51,
                    request: &loop_req,
                    frozen_request_json: &serde_json::to_string(&loop_req).unwrap(),
                    core_guidance: "Historical loop core guidance.",
                    user_guidance: "Historical loop user guidance.",
                    sharpen_guidance: "Historical loop sharpen guidance.",
                    select_guidance: "Historical loop select guidance.",
                    rubric: "Historical loop rubric.",
                    policy: &policy,
                    retry: None,
                },
            )
            .unwrap()
            .unwrap();
        let s0 = store
            .reserve_answerloop_slot(
                &config,
                &account,
                &gate,
                &stamp,
                &bind_loop,
                AnswerLoopSlotReservation {
                    slot_index: 0,
                    stage: Stage::Pitch,
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: None,
                    challenger_slot_id: None,
                    presentation_order: None,
                    requested_route_json: "{}",
                    invocation_id: "inv-sim-0",
                    input_material_id: None,
                },
            )
            .unwrap()
            .unwrap();
        assert!(
            store
                .admit_answerloop_slot_launch(
                    &config,
                    &account,
                    &gate,
                    &stamp,
                    &bind_loop,
                    s0,
                    now() + 60,
                )
                .unwrap()
        );
        store
            .finish_answerloop_slot(
                &config,
                &bind_loop,
                AnswerLoopSlotOutcome {
                    slot_id: s0,
                    observed_route_json: None,
                    execution: SlotExecution::Completed,
                    outcome: SlotOutcome::Captured,
                    decision: Some(SlotDecision::CandidateValid),
                    reason_code: "ok",
                    draft_answer: Some("Historical AnswerLoop state and journal winner."),
                    select_rationale: None,
                },
            )
            .unwrap();
        store
            .commit_answerloop_winner(
                &config,
                &bind_loop,
                s0,
                StopReason::PlanCompleted,
                &json!({}),
            )
            .unwrap();
        let generation = store.control().unwrap().generation;
        drop(gate);
        drop(account);
        drop(store);
        drop(_lock);

        let db = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "UPDATE operations SET state='final' WHERE id=?1",
            [op_loop.id],
        )
        .unwrap();
        let native_req = json!({
            "epoch": 50,
            "solver": {
                "id": "native-50",
                "kind": "answer",
                "epoch": 50,
                "min_chars": 10,
                "max_chars": 500,
                "words": ["state", "journal"],
                "history": ["Prior epoch state and journal entry."],
                "core_guidance": "Historical native core guidance.",
                "guidance": "Historical native user guidance."
            }
        });
        let native_payload = json!({"answer": "Historical native state and journal answer."});
        db.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','50:native','final',?1,?2,?3,?4,0,1,1)",
            params![
                serde_json::to_string(&native_req).unwrap(),
                serde_json::to_string(&native_payload).unwrap(),
                generation,
                stamp.lane_config_revision,
            ],
        )
        .unwrap();
        let native_id = db.last_insert_rowid();
        drop(db);
        (dir, config, native_id, op_loop.id)
    }

    fn fake_ok_answer(text: &str) -> NativeCompletion {
        NativeCompletion {
            result: Ok(NativeArtifact::Answer(AnswerArtifact::from_test(
                SolverResult {
                    answer: Some(text.into()),
                    score: None,
                    reasoning: None,
                    provider: "test".into(),
                    model: "openai/test".into(),
                    run_id: "sim-run".into(),
                },
            ))),
            evidence: NativeAttemptCompletion {
                phase: NativePhase::ArtifactValidation,
                execution: NativeExecution::Completed,
                outcome: NativeOutcome::Captured,
                reason_code: NativeReasonCode::Captured,
                grade_failure: None,
                process_failure: None,
                collected_at: Some(now()),
                preflight_started_at: Some(now()),
                inference_spawned_at: Some(now()),
                reported: Default::default(),
                cancellation: Default::default(),
            },
        }
    }

    fn fake_ok_select(choice: SelectChoice) -> NativeCompletion {
        let (reason_code, grade_a, grade_b) = match choice {
            SelectChoice::A => (SelectReasonCode::StrongerMechanism, 3, 2),
            SelectChoice::B => (SelectReasonCode::StrongerMechanism, 2, 3),
            SelectChoice::Tie => (SelectReasonCode::TieEquivalent, 2, 2),
        };
        NativeCompletion {
            result: Ok(NativeArtifact::Select(SelectArtifact {
                choice,
                reason_code,
                grade_a,
                grade_b,
                preserves_rules_a: true,
                preserves_rules_b: true,
                rationale: "Selected draft explains concrete mechanism clearly.".into(),
                provider: "test".into(),
                model: "openai/test".into(),
                run_id: "sim-run".into(),
            })),
            evidence: NativeAttemptCompletion {
                phase: NativePhase::ArtifactValidation,
                execution: NativeExecution::Completed,
                outcome: NativeOutcome::Captured,
                reason_code: NativeReasonCode::Captured,
                grade_failure: None,
                process_failure: None,
                collected_at: Some(now()),
                preflight_started_at: Some(now()),
                inference_spawned_at: Some(now()),
                reported: Default::default(),
                cancellation: Default::default(),
            },
        }
    }

    #[tokio::test]
    async fn dry_run_and_confirmed_simulations_preserve_journal_and_enforce_start_from_rules() {
        let (dir, config, native_id, loop_id) = sim_fixture();
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
        let db_path = config.state_dir.join("state.sqlite3");
        let db_hash_before = sha256_hex(&std::fs::read(&db_path).unwrap());

        // 1. Dry-run on pre-AnswerLoop native op: ZERO model calls, explicit provenance labels.
        let mut called = 0u32;
        let dry = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: native_id,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
            |_, _, _| {
                called += 1;
                async { unreachable!("dry-run must never invoke solver") }
            },
        )
        .await
        .unwrap();
        assert_eq!(called, 0);
        assert_eq!(dry["dry_run"], true);
        assert_eq!(dry["submits_to_minepoa"], false);
        assert_eq!(dry["source_provenance"]["origin_kind"], "historical_native");
        assert_eq!(
            dry["source_provenance"]["core_guidance"],
            "historical_captured"
        );
        assert_eq!(
            dry["source_provenance"]["rubric"],
            "simulation_supplied_bundled"
        );

        // 2. --start-from submitted rejects --pitch-count / --pitch-model fail-closed.
        assert!(
            simulate_answer_with_runner(
                &config_path,
                &config,
                &SimulateAnswerOptions {
                    operation_id: native_id,
                    pitch_count: Some(2),
                    max_sharpen_rounds: Some(1),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Submitted,
                    output: None,
                    confirm: false,
                },
                |_, _, _| async { unreachable!() },
            )
            .await
            .is_err()
        );

        // 3. Confirmed --start-from fresh on historical AnswerLoop op: runs 2 pitches + select + sharpen + select + blind comparison!
        let mut pitch_calls = 0u32;
        let mut sharpen_calls = 0u32;
        let mut select_calls = 0u32;
        let res = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: true,
            },
            |req, _, _| {
                let resp = match req {
                    NativeRequest::Answer(_) => {
                        pitch_calls += 1;
                        fake_ok_answer(&format!(
                            "Simulated pitch {pitch_calls} state and journal explanation."
                        ))
                    }
                    NativeRequest::Sharpen(_) => {
                        sharpen_calls += 1;
                        fake_ok_answer("Simulated sharpened state and journal explanation.")
                    }
                    NativeRequest::Select(sel_task) => {
                        assert_eq!(
                            sel_task.request().history,
                            vec!["Prior epoch state and journal entry."]
                        );
                        assert_eq!(
                            sel_task.request().guidance,
                            "Historical loop user guidance."
                        );
                        select_calls += 1;
                        fake_ok_select(SelectChoice::A)
                    }
                    NativeRequest::Grade(_) => unreachable!(),
                };
                async move { Ok(resp) }
            },
        )
        .await
        .unwrap();
        assert_eq!(pitch_calls, 2);
        assert_eq!(sharpen_calls, 1);
        assert_eq!(select_calls, 3); // pitch compare + sharpen compare + blind comparison vs historical submitted
        assert_eq!(res["stop_reason"], "plan_completed");
        assert_eq!(res["simulated_local_comparison"]["official_grade"], false);
        assert!(res["simulated_local_comparison"]["observed_route"].is_object());
        let report_path = PathBuf::from(res["report_path"].as_str().unwrap());
        let report_json: Value =
            serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
        for slot in report_json["slots"].as_array().unwrap() {
            let obs = &slot["observed_route"];
            assert!(obs.is_object(), "slot missing observed_route: {slot}");
            assert!(obs["model"].is_null(), "never echo requested model: {obs}");
            assert_eq!(obs["run_id"].as_str(), Some("sim-run"));
        }
        assert!(report_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&report_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 4. Confirmed --start-from submitted runs ZERO Pitch calls, only Sharpen + Select!
        let mut sub_pitch = 0u32;
        let mut sub_sharpen = 0u32;
        let mut sub_select = 0u32;
        let res_sub = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: native_id,
                pitch_count: None,
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Submitted,
                output: None,
                confirm: true,
            },
            |req, _, _| {
                let resp = match req {
                    NativeRequest::Answer(_) => {
                        sub_pitch += 1;
                        unreachable!("submitted mode must never run pitch")
                    }
                    NativeRequest::Sharpen(_) => {
                        sub_sharpen += 1;
                        fake_ok_answer("Sharpened submitted state and journal improvement.")
                    }
                    NativeRequest::Select(_) => {
                        sub_select += 1;
                        fake_ok_select(SelectChoice::B)
                    }
                    NativeRequest::Grade(_) => unreachable!(),
                };
                async move { Ok(resp) }
            },
        )
        .await
        .unwrap();
        assert_eq!(sub_pitch, 0);
        assert_eq!(sub_sharpen, 1);
        assert_eq!(sub_select, 1);
        let sub_report_path = PathBuf::from(res_sub["report_path"].as_str().unwrap());
        let sub_report: Value =
            serde_json::from_slice(&std::fs::read(&sub_report_path).unwrap()).unwrap();
        assert_eq!(sub_report["slots"][0]["stage"], "submitted_seed");
        assert_eq!(
            sub_report["slots"][0].get("observed_route"),
            Some(&Value::Null)
        );
        assert!(res_sub["simulated_local_comparison"].is_null());

        // 5. Production state.sqlite3 was NEVER modified!
        assert_eq!(
            sha256_hex(&std::fs::read(&db_path).unwrap()),
            db_hash_before
        );

        // 6. Redacted historical AnswerLoop material fails closed before spending!
        {
            let (_lock, mut store) = AccountLock::acquire(&config).unwrap();
            store
                .prune_answerloop_material(100, now() + 40 * 86_400)
                .unwrap();
        }
        assert!(
            simulate_answer_with_runner(
                &config_path,
                &config,
                &SimulateAnswerOptions {
                    operation_id: loop_id,
                    pitch_count: Some(2),
                    max_sharpen_rounds: Some(1),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    output: None,
                    confirm: true,
                },
                |_, _, _| async { unreachable!("redacted material must fail before spending") },
            )
            .await
            .is_err()
        );

        // 7. Anti-clobber & anti-exfiltration: --output cannot target state.sqlite3,
        //    config.toml, or credential_file; --rubric-file cannot read credential_file.
        for forbidden_out in [&db_path, &config_path, &config.network.credential_file] {
            assert!(
                simulate_answer_with_runner(
                    &config_path,
                    &config,
                    &SimulateAnswerOptions {
                        operation_id: native_id,
                        pitch_count: Some(2),
                        max_sharpen_rounds: Some(0),
                        model: None,
                        pitch_model: None,
                        sharpen_model: None,
                        select_model: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        output: Some(forbidden_out.clone()),
                        confirm: false,
                    },
                    |_, _, _| async { unreachable!() },
                )
                .await
                .is_err(),
                "must refuse --output targeting {}",
                forbidden_out.display()
            );
        }
        assert!(
            simulate_answer_with_runner(
                &config_path,
                &config,
                &SimulateAnswerOptions {
                    operation_id: native_id,
                    pitch_count: Some(2),
                    max_sharpen_rounds: Some(0),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    rubric_file: Some(config.network.credential_file.clone()),
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    output: None,
                    confirm: false,
                },
                |_, _, _| async { unreachable!() },
            )
            .await
            .is_err(),
            "must refuse --rubric-file targeting credential_file"
        );

        // 8. Disabled-config guidance files load & layer bundled Sharpen/Select instructions,
        //    and cross-harness overrides reset executable & clear omp cleanly.
        let custom_rubric = dir.path().join("custom-rubric.md");
        let custom_select = dir.path().join("custom-select.md");
        std::fs::write(&custom_rubric, "Custom disabled-config rubric.").unwrap();
        std::fs::write(&custom_select, "Prefer concrete causal mechanisms.").unwrap();
        let mut disabled_cfg = config.clone();
        disabled_cfg.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
            enabled: false,
            pitch_count: 2,
            max_sharpen_rounds: 1,
            rubric_file: Some(custom_rubric),
            select_guidance_file: Some(custom_select),
            ..AnswerLoopConfig::default()
        });
        let reconstructed = reconstruct_inputs(
            &config_path,
            &disabled_cfg,
            &SimulateAnswerOptions {
                operation_id: native_id,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: Some("omp:openrouter/model-a@high".into()),
                sharpen_model: None,
                select_model: Some("hermes:gpt-5@medium".into()),
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
        )
        .unwrap();
        assert_eq!(reconstructed.rubric, "Custom disabled-config rubric.");
        assert!(
            reconstructed
                .select_guidance
                .contains(BUNDLED_SELECT_GUIDANCE)
        );
        assert!(
            reconstructed
                .select_guidance
                .contains("Prefer concrete causal mechanisms.")
        );
        assert_eq!(reconstructed.pitch_model.harness, Harness::Omp);
        assert_eq!(reconstructed.pitch_model.executable, PathBuf::from("omp"));
        assert_eq!(reconstructed.select_model.harness, Harness::Hermes);
        assert_eq!(
            reconstructed.select_model.executable,
            PathBuf::from("hermes")
        );
        assert!(reconstructed.select_model.omp.is_none());

        // 9. Pre-existing non-private (0755) state_dir/simulations directory fails closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sim_dir = config.state_dir.join("simulations");
            std::fs::set_permissions(&sim_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                simulate_answer_with_runner(
                    &config_path,
                    &config,
                    &SimulateAnswerOptions {
                        operation_id: native_id,
                        pitch_count: Some(2),
                        max_sharpen_rounds: Some(0),
                        model: None,
                        pitch_model: None,
                        sharpen_model: None,
                        select_model: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        output: None,
                        confirm: false,
                    },
                    |_, _, _| async { unreachable!() },
                )
                .await
                .is_err(),
                "0755 simulations directory must fail closed"
            );
            std::fs::set_permissions(&sim_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[tokio::test]
    async fn simulator_no_overwrite_unique_ids_reuse_chain_ties_budget_and_stdout_privacy() {
        let (dir, config, _native_id, loop_id) = sim_fixture();
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
        let db_path = config.state_dir.join("state.sqlite3");

        // H3: Existing regular --output file MUST be rejected before any model calls (never overwritten).
        let private_dir = dir.path().join("private-out");
        std::fs::create_dir_all(&private_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let existing_guidance = private_dir.join("active-guidance.md");
        std::fs::write(&existing_guidance, "DO NOT OVERWRITE").unwrap();
        let mut overwrite_calls = 0u32;
        assert!(
            simulate_answer_with_runner(
                &config_path,
                &config,
                &SimulateAnswerOptions {
                    operation_id: loop_id,
                    pitch_count: Some(2),
                    max_sharpen_rounds: Some(0),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    output: Some(existing_guidance.clone()),
                    confirm: true,
                },
                |_, _, _| {
                    overwrite_calls += 1;
                    async { unreachable!("must reject existing --output before launching solver") }
                },
            )
            .await
            .is_err()
        );
        assert_eq!(overwrite_calls, 0);
        assert_eq!(
            std::fs::read_to_string(&existing_guidance).unwrap(),
            "DO NOT OVERWRITE"
        );

        // 11. H3 + M1 + M3: Two runs in the same second get unique report paths; Tie reports "tie";
        //     rationale stays inside the private 0600 report file and NEVER appears on stdout JSON!
        let run_tie = |op_id: i64| {
            let cfg_path = config_path.clone();
            let cfg = config.clone();
            async move {
                simulate_answer_with_runner(
                    &cfg_path,
                    &cfg,
                    &SimulateAnswerOptions {
                        operation_id: op_id,
                        pitch_count: Some(2),
                        max_sharpen_rounds: Some(0),
                        model: None,
                        pitch_model: None,
                        sharpen_model: None,
                        select_model: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        output: None,
                        confirm: true,
                    },
                    |req, _, _| {
                        let resp = match req {
                            NativeRequest::Answer(_) => {
                                fake_ok_answer("Simulated tie state and journal candidate.")
                            }
                            NativeRequest::Select(_) => fake_ok_select(SelectChoice::Tie),
                            _ => unreachable!(),
                        };
                        async move { Ok(resp) }
                    },
                )
                .await
                .unwrap()
            }
        };
        let r1 = run_tie(loop_id).await;
        let r2 = run_tie(loop_id).await;
        assert_ne!(r1["run_id"], r2["run_id"]);
        assert_ne!(r1["report_path"], r2["report_path"]);
        assert_eq!(r1["simulated_local_comparison"]["preferred"], "tie");
        assert!(
            r1["simulated_local_comparison"].get("rationale").is_none(),
            "stdout summary must omit private rationale prose"
        );
        let report_file: Value = serde_json::from_str(
            &std::fs::read_to_string(r1["report_path"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        assert!(
            report_file["simulated_local_comparison"]["rationale"].is_string(),
            "private 0600 report must retain rationale"
        );

        // 12. M1: Payload-reuse retry follows origin's AnswerLoop materials and distinguishes
        //     `generated` (`prepared_only`) from `final` (`confirmed_submitted`).
        let db = Connection::open(&db_path).unwrap();
        let reuse_payload = json!({"answer": "Historical AnswerLoop state and journal winner."});
        let loop_req_json: String = db
            .query_row(
                "SELECT request FROM operations WHERE id=?1",
                [loop_id],
                |r| r.get(0),
            )
            .unwrap();
        db.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
             VALUES('answer','51:loop','generated',?1,?2,1,'rev',0,2,2)",
            params![loop_req_json, serde_json::to_string(&reuse_payload).unwrap()],
        )
        .unwrap();
        let reuse_id = db.last_insert_rowid();
        db.execute(
            "INSERT INTO operation_links(operation_id,retry_of,payload_reused) VALUES(?1,?2,1)",
            params![reuse_id, loop_id],
        )
        .unwrap();
        drop(db);
        let reuse_preview = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: reuse_id,
                pitch_count: None,
                max_sharpen_rounds: None,
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .unwrap();
        assert_eq!(reuse_preview["historical_was_answerloop"], true);
        assert_eq!(reuse_preview["historical_payload_status"], "prepared_only");
        assert_eq!(
            reuse_preview["source_provenance"]["origin_operation_id"],
            loop_id
        );
        // Medium #2: --start-from submitted MUST reject unsent `prepared_only` drafts.
        assert!(
            simulate_answer_with_runner(
                &config_path,
                &config,
                &SimulateAnswerOptions {
                    operation_id: reuse_id,
                    pitch_count: None,
                    max_sharpen_rounds: Some(1),
                    model: None,
                    pitch_model: None,
                    sharpen_model: None,
                    select_model: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Submitted,
                    output: None,
                    confirm: false,
                },
                |_, _, _| async { unreachable!() },
            )
            .await
            .is_err()
        );

        // Medium #3: Default simulation intersects preparation.max_attempts_per_work AND derives
        // the exact same run_timeout_seconds as live Config::effective_answer_loop().
        let mut work_capped_cfg = config.clone();
        work_capped_cfg.capabilities.answer.timeouts.model_seconds = 60;
        work_capped_cfg
            .capabilities
            .answer
            .preparation
            .max_attempts_per_work = 3.into();
        let al = work_capped_cfg
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_mut()
            .unwrap();
        al.run_timeout_seconds = None;
        al.max_calls_per_run = None;
        let work_capped_preview = simulate_answer_with_runner(
            &config_path,
            &work_capped_cfg,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: None,
                max_sharpen_rounds: None,
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .unwrap();
        assert_eq!(work_capped_preview["effective_limits"]["loop_max_calls"], 3);
        assert_eq!(work_capped_preview["budget_clamped"]["clamped"], true);
        assert_eq!(work_capped_preview["budget_clamped"]["derived_calls"], 5);
        assert_eq!(
            work_capped_preview["budget_clamped"]["effective_loop_max_calls"],
            3
        );
        assert!(
            work_capped_preview["budget_clamped"]["warning"]
                .as_str()
                .is_some_and(|w| w.contains("max_attempts_per_work"))
        );
        assert_eq!(
            work_capped_preview["effective_limits"]["run_timeout_seconds"],
            180
        );

        // Medium #1: Explicit max_calls_per_run = 9 with work_cap = 10 and slot = 60s
        // matches live Config::effective_answer_loop() (9 calls / 540s, NOT clamped to 5/300s).
        let mut explicit_cap_cfg = config.clone();
        explicit_cap_cfg.capabilities.answer.timeouts.model_seconds = 60;
        explicit_cap_cfg
            .capabilities
            .answer
            .preparation
            .max_attempts_per_work = 10.into();
        let al_exp = explicit_cap_cfg
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_mut()
            .unwrap();
        al_exp.run_timeout_seconds = None;
        al_exp.max_calls_per_run = Some(9);
        let live_eff = explicit_cap_cfg.effective_answer_loop().unwrap();
        let exp_preview = simulate_answer_with_runner(
            &config_path,
            &explicit_cap_cfg,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: None,
                max_sharpen_rounds: None,
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .unwrap();
        assert_eq!(
            exp_preview["effective_limits"]["loop_max_calls"],
            live_eff.max_calls_per_run
        );
        assert_eq!(
            exp_preview["effective_limits"]["run_timeout_seconds"],
            live_eff.run_timeout_seconds
        );
        assert_eq!(exp_preview["effective_limits"]["loop_max_calls"], 9);
        assert_eq!(exp_preview["effective_limits"]["run_timeout_seconds"], 540);

        // 13. M2: Configured max_calls_per_run is honored when CLI counts are not overridden,
        //     and explicit CLI override is disclosed in preview.
        let mut capped_cfg = config.clone();
        capped_cfg
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_mut()
            .unwrap()
            .max_calls_per_run = Some(3);
        let capped_preview = simulate_answer_with_runner(
            &config_path,
            &capped_cfg,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: None,
                max_sharpen_rounds: None,
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .unwrap();
        assert_eq!(capped_preview["loop_max_calls"], 3);
        assert!(capped_preview["budget_override"].is_null());

        let override_preview = simulate_answer_with_runner(
            &config_path,
            &capped_cfg,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .unwrap();
        assert_eq!(override_preview["loop_max_calls"], 5);
        assert!(override_preview["budget_clamped"].is_null());
        assert_eq!(
            override_preview["budget_override"]["configured_max_calls_per_run"],
            3
        );

        // --model shorthand overrides all 3 stages, lets stage-specific overrides win,
        // and remains legal with --start-from submitted (applying to sharpen + select only).
        let shorthand_preview = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: None,
                max_sharpen_rounds: None,
                model: Some("hermes:xai-oauth/grok-4.7@high".into()),
                pitch_model: None,
                sharpen_model: None,
                select_model: Some("hermes:gpt-6.1-terra@medium".into()),
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .unwrap();
        assert_eq!(
            shorthand_preview["stage_routes"]["pitch"]["provider"],
            "xai-oauth"
        );
        assert_eq!(
            shorthand_preview["stage_routes"]["pitch"]["model"],
            "grok-4.7"
        );
        assert_eq!(
            shorthand_preview["stage_routes"]["sharpen"]["provider"],
            "xai-oauth"
        );
        assert_eq!(
            shorthand_preview["stage_routes"]["sharpen"]["model"],
            "grok-4.7"
        );
        assert!(shorthand_preview["stage_routes"]["select"]["provider"].is_null());
        assert_eq!(
            shorthand_preview["stage_routes"]["select"]["model"],
            "gpt-6.1-terra"
        );
        assert_eq!(
            shorthand_preview["stage_routes"]["select"]["reasoning"],
            "medium"
        );

        let submitted_shorthand = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: loop_id,
                pitch_count: None,
                max_sharpen_rounds: Some(1),
                model: Some("hermes:xai-oauth/grok-4.7@high".into()),
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Submitted,
                output: None,
                confirm: false,
            },
            |_, _, _| async { unreachable!() },
        )
        .await
        .unwrap();
        assert!(submitted_shorthand["stage_routes"]["pitch"].is_null());
        assert_eq!(
            submitted_shorthand["stage_routes"]["sharpen"]["provider"],
            "xai-oauth"
        );
        assert_eq!(
            submitted_shorthand["stage_routes"]["sharpen"]["model"],
            "grok-4.7"
        );
        assert_eq!(
            submitted_shorthand["stage_routes"]["select"]["provider"],
            "xai-oauth"
        );
        assert_eq!(
            submitted_shorthand["stage_routes"]["select"]["model"],
            "grok-4.7"
        );
    }

    #[tokio::test]
    async fn simulate_comparison_emits_neither_eligible_when_both_violate_rules() {
        let (dir, config, native_id, _) = sim_fixture();
        let config_path = dir.path().join("config.toml");
        let report_dir = dir.path().join("sim-out");
        std::fs::create_dir(&report_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&report_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let report_path = report_dir.join("neither-eligible.json");
        let summary = simulate_answer_with_runner(
            &config_path,
            &config,
            &SimulateAnswerOptions {
                operation_id: native_id,
                pitch_count: Some(1),
                max_sharpen_rounds: Some(0),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                output: Some(report_path.clone()),
                confirm: true,
            },
            |req, _, _| async move {
                match req {
                    NativeRequest::Answer(_) => Ok(fake_ok_answer(
                        "Simulated state and journal answer that violates a subtle rule.",
                    )),
                    NativeRequest::Select(_) => Ok(NativeCompletion {
                        result: Ok(NativeArtifact::Select(SelectArtifact {
                            choice: SelectChoice::Tie,
                            reason_code: SelectReasonCode::TieEquivalent,
                            grade_a: 1,
                            grade_b: 1,
                            preserves_rules_a: false,
                            preserves_rules_b: false,
                            rationale: "Both candidates violate hard rules.".into(),
                            provider: "test".into(),
                            model: "openai/test".into(),
                            run_id: "sim-sel".into(),
                        })),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::ArtifactValidation,
                            execution: NativeExecution::Completed,
                            outcome: NativeOutcome::Captured,
                            reason_code: NativeReasonCode::Captured,
                            grade_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                    }),
                    _ => unreachable!("unexpected stage"),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            summary["simulated_local_comparison"]["preferred"],
            "neither_eligible"
        );
        assert_eq!(
            summary["simulated_local_comparison"]["decision"],
            "no_decision"
        );
        assert!(report_path.exists());
    }
}
