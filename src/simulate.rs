//! Private, read-only historical AnswerLoop simulator (`agmi simulate answer`).
//!
//! Strictly opens the production journal via `Store::read_only`, has zero
//! MinePOA submit transport, never writes to production `state.sqlite3` or
//! config, and writes private `0o600` reports only when `--confirm` is passed.

use crate::answerloop::{
    BUNDLED_RUBRIC, BUNDLED_SELECT_GUIDANCE, BUNDLED_SHARPEN_GUIDANCE, FrozenPlan, LoopDirective,
    ObservedSlot, PresentationOrder, SlotDecision, SlotExecution, SlotOutcome, Stage,
    deterministic_presentation_order, layer_stage_guidance, next_directive,
};
use crate::capability::LaneId;
use crate::config::{Config, Harness, MAX_ANSWERLOOP_GUIDANCE_BYTES, ModelConfig};
use crate::solver::contract::{
    AnswerTask, ModelSelection, NativeArtifact, NativeCompletion, NativeExecution, NativeOutcome,
    NativeRequest, SelectTask, SharpenTask,
};
use crate::solver::{
    InferenceStart, PreflightCompletion, PreflightStart, SelectRequest, SharpenRequest,
    SolverRequest, start_preflight,
};
use crate::store::{Store, now};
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

struct ReconstructedInputs {
    operation_id: i64,
    work_key: String,
    epoch: u64,
    words: Vec<String>,
    min_chars: usize,
    max_chars: usize,
    history: Vec<String>,
    submitted_answer: Option<String>,
    historical_was_answerloop: bool,
    core_guidance: String,
    user_guidance: String,
    rubric: String,
    sharpen_guidance: String,
    select_guidance: String,
    provenance: Value,
    pitch_count: u32,
    max_sharpen_rounds: u32,
    max_calls: u32,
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
    let resolved_target = crate::fs_util::canonicalize_existing_prefix(target);
    let resolved_config = crate::fs_util::canonicalize_existing_prefix(config_path);
    let resolved_state = crate::fs_util::canonicalize_existing_prefix(&config.state_dir);
    let resolved_cred = (!config.network.credential_file.as_os_str().is_empty()).then(|| {
        std::fs::canonicalize(&config.network.credential_file).unwrap_or_else(|_| {
            crate::fs_util::canonicalize_existing_prefix(&config.network.credential_file)
        })
    });
    resolved_target == resolved_config
        || resolved_cred.as_ref() == Some(&resolved_target)
        || resolved_target.starts_with(&resolved_state)
}

fn validate_private_dir(dir: &Path, create: bool) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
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
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(());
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
            validate_private_dir(dir, false)
        }
        Err(err) => Err(err).context("cannot inspect simulation directory"),
    }
}

/// Validate simulation report destination BEFORE dry-run returns or any model calls run.
/// Explicit `--output` may never target `config.toml`, `credential_file`, symlinks,
/// directories, or any path inside `state_dir`.
fn validate_report_destination(
    config_path: &Path,
    config: &Config,
    output: Option<&Path>,
    create_dir: bool,
) -> Result<()> {
    if let Some(target) = output {
        ensure!(
            !reserved_target(config_path, config, target),
            "simulation --output cannot target configuration, credentials, or production state_dir"
        );
        if let Ok(meta) = std::fs::symlink_metadata(target) {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "simulation --output cannot be a symlink or directory"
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
        validate_private_dir(parent, create_dir)?;
    } else {
        let dir = config.state_dir.join("simulations");
        validate_private_dir(&dir, create_dir)?;
    }
    Ok(())
}

fn read_cli_guidance_file(
    config_path: &Path,
    config: &Config,
    path: &Path,
    required_nonblank: bool,
) -> Result<String> {
    ensure!(
        !reserved_target(config_path, config, path),
        "simulation guidance file cannot target configuration, credentials, or state_dir"
    );
    let bytes = crate::fs_util::read_bounded_regular(path, MAX_ANSWERLOOP_GUIDANCE_BYTES, false)
        .map_err(|_| anyhow::anyhow!("cannot read bounded regular guidance file"))?;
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
    }
    if let Some((model, reasoning)) = rest.rsplit_once('@') {
        resolved.model = model.to_owned();
        resolved.reasoning = reasoning.to_owned();
    } else {
        resolved.model = rest.to_owned();
    }
    ModelSelection::new(&resolved).context("invalid simulation stage model override")?;
    Ok(resolved)
}

fn route_summary(model: &ModelConfig) -> Value {
    json!({
        "harness": model.harness,
        "model": model.model,
        "reasoning": model.reasoning,
    })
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
    if opts.start_from == StartFrom::Submitted {
        ensure!(
            submitted_answer.is_some(),
            "--start-from submitted requires a recorded operations.payload.answer"
        );
    }

    let historical_run = store.answerloop_run(opts.operation_id)?;
    let historical_was_answerloop = historical_run.is_some();

    let base_answer_model = &config.capabilities.answer.model;
    let configured_al = config.capabilities.answer.preparation.answer_loop.as_ref();

    let (core_guidance, user_guidance, rubric, sharpen_guidance, select_guidance, provenance) =
        if historical_was_answerloop {
            let mats = store.answerloop_materials_by_role(opts.operation_id)?;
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
                    "core_guidance": "historical_captured",
                    "user_guidance": "historical_captured",
                    "rubric": rubric_src,
                    "sharpen_guidance": sharpen_src,
                    "select_guidance": select_src,
                }),
            )
        } else {
            let core = solver_val
                .get("core_guidance")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .context("historical native operation missing non-empty solver.core_guidance")?
                .to_owned();
            let user = solver_val
                .get("guidance")
                .and_then(Value::as_str)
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
    let slot_timeout_seconds = configured_al
        .and_then(|al| al.slot_timeout_seconds)
        .unwrap_or(config.capabilities.answer.timeouts.model_seconds)
        .min(3600);
    let run_timeout_seconds = configured_al
        .and_then(|al| al.run_timeout_seconds)
        .unwrap_or_else(|| {
            slot_timeout_seconds
                .saturating_mul(u64::from(derived_calls.saturating_add(1)))
                .min(3600)
                .max(slot_timeout_seconds)
        });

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

    let pitch_model = resolve_override_model(&base_pitch, opts.pitch_model.as_deref())?;
    let sharpen_model = resolve_override_model(&base_sharpen, opts.sharpen_model.as_deref())?;
    let select_model = resolve_override_model(&base_select, opts.select_model.as_deref())?;

    Ok(ReconstructedInputs {
        operation_id: op.id,
        work_key: op.key,
        epoch,
        words,
        min_chars,
        max_chars,
        history,
        submitted_answer,
        historical_was_answerloop,
        core_guidance,
        user_guidance,
        rubric,
        sharpen_guidance,
        select_guidance,
        provenance,
        pitch_count,
        max_sharpen_rounds,
        max_calls: derived_calls,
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
        InferenceStart::Finished(done) => return Ok(done),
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
        "pitch_count": if opts.start_from == StartFrom::Submitted { 0 } else { inputs.pitch_count },
        "max_sharpen_rounds": inputs.max_sharpen_rounds,
        "planned_max_calls": planned_total_calls,
        "comparison_select_planned": comparison_planned,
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
    let run_id = format!(
        "sim-{}-{}-{}",
        inputs.operation_id,
        started_at,
        &sha256_hex(
            format!(
                "{}:{}:{}:{}",
                inputs.database_id,
                inputs.operation_id,
                started_at,
                opts.start_from.as_str()
            )
            .as_bytes()
        )[..12]
    );
    let run_deadline_at =
        started_at.saturating_add(inputs.run_timeout_seconds.min(i64::MAX as u64) as i64);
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
                let timeout = Duration::from_secs(inputs.slot_timeout_seconds);
                let comp = runner(req, inputs.pitch_model.clone(), timeout).await?;
                let exec = map_execution(comp.evidence.execution);
                let outcome = map_outcome(comp.evidence.outcome);
                if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                    calls_used = calls_used.saturating_add(1);
                }
                let mut reason = comp.evidence.reason_code.as_str().to_owned();
                let mut draft_text: Option<String> = None;
                let mut decision = None;
                if let Ok(NativeArtifact::Answer(ans)) = comp.result
                    && let Some(text) = ans.into_result().answer
                {
                    let inc_text = crate::answerloop::derive_incumbent(&observed_slots)
                        .and_then(|id| drafts.get(&id));
                    if inc_text.is_some_and(|inc| inc == &text) {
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
                });
                slot_reports.push(json!({
                    "slot_id": slot_id,
                    "slot_index": slot_index,
                    "stage": "pitch",
                    "round": pitch_index,
                    "requested_route": route_summary(&inputs.pitch_model),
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
                let timeout = Duration::from_secs(inputs.slot_timeout_seconds);
                let comp = runner(req, inputs.sharpen_model.clone(), timeout).await?;
                let exec = map_execution(comp.evidence.execution);
                let outcome = map_outcome(comp.evidence.outcome);
                if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                    calls_used = calls_used.saturating_add(1);
                }
                let mut reason = comp.evidence.reason_code.as_str().to_owned();
                let mut draft_text: Option<String> = None;
                let mut decision = None;
                if let Ok(NativeArtifact::Answer(ans)) = comp.result
                    && let Some(text) = ans.into_result().answer
                {
                    if text == incumbent_draft {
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
                });
                slot_reports.push(json!({
                    "slot_id": slot_id,
                    "slot_index": slot_index,
                    "stage": "sharpen",
                    "round": round,
                    "parent_slot_id": parent_slot_id,
                    "requested_route": route_summary(&inputs.sharpen_model),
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
                    candidate_a,
                    candidate_b,
                    rubric: inputs.rubric.clone(),
                    core_guidance: inputs.core_guidance.clone(),
                    select_guidance: inputs.select_guidance.clone(),
                })?);
                let timeout = Duration::from_secs(inputs.slot_timeout_seconds);
                let comp = runner(req, inputs.select_model.clone(), timeout).await?;
                let exec = map_execution(comp.evidence.execution);
                let outcome = map_outcome(comp.evidence.outcome);
                if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                    calls_used = calls_used.saturating_add(1);
                }
                let (decision, reason, rationale) = match comp.result {
                    Ok(NativeArtifact::Select(sel)) => {
                        let (dec, rsn) =
                            presentation_order.resolve_choice(sel.choice, sel.reason_code);
                        (Some(dec), rsn.to_owned(), Some(sel.rationale))
                    }
                    _ if exec == SlotExecution::NotStarted => (
                        Some(SlotDecision::KeepIncumbent),
                        "incumbent_kept_select_not_started".to_owned(),
                        None,
                    ),
                    _ if exec == SlotExecution::Completed => (
                        Some(SlotDecision::KeepIncumbent),
                        "incumbent_kept_select_invalid".to_owned(),
                        None,
                    ),
                    _ => (
                        Some(SlotDecision::NoDecision),
                        "select_unknown".to_owned(),
                        None,
                    ),
                };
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
                    "execution": exec.as_str(),
                    "outcome": outcome.as_str(),
                    "decision": decision.map(SlotDecision::as_str),
                    "reason_code": reason,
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
                "basis": "identical_to_historical_submitted",
                "decision": "keep_incumbent",
                "reason_code": "tie_equivalent",
            });
        } else if now() >= run_deadline_at {
            simulated_local_comparison = json!({
                "official_grade": false,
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
                candidate_a,
                candidate_b,
                rubric: inputs.rubric.clone(),
                core_guidance: inputs.core_guidance.clone(),
                select_guidance: inputs.select_guidance.clone(),
            })?);
            let remaining_secs = u64::try_from(run_deadline_at.saturating_sub(now())).unwrap_or(1);
            let timeout =
                Duration::from_secs(inputs.slot_timeout_seconds.min(remaining_secs).max(1));
            let comp = runner(req, inputs.select_model.clone(), timeout).await?;
            let exec = map_execution(comp.evidence.execution);
            if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
                calls_used = calls_used.saturating_add(1);
            }
            simulated_local_comparison = match comp.result {
                Ok(NativeArtifact::Select(sel)) => {
                    let (dec, rsn) = order.resolve_choice(sel.choice, sel.reason_code);
                    let preferred = match dec {
                        SlotDecision::PromoteChallenger => "simulated_winner",
                        SlotDecision::KeepIncumbent => "historical_submitted",
                        _ => "undecided",
                    };
                    json!({
                        "official_grade": false,
                        "presentation_order": order.as_str(),
                        "preferred": preferred,
                        "decision": dec.as_str(),
                        "reason_code": rsn,
                        "rationale": sel.rationale,
                    })
                }
                _ => json!({
                    "official_grade": false,
                    "presentation_order": order.as_str(),
                    "preferred": "undecided",
                    "execution": exec.as_str(),
                    "reason_code": comp.evidence.reason_code.as_str(),
                }),
            };
        }
    }

    validate_report_destination(config_path, config, opts.output.as_deref(), true)?;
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
    crate::fs_util::atomic_write(&report_path, &report_bytes, "agmi-sim")
        .context("cannot write private simulation report")?;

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
        "source_provenance": inputs.provenance,
        "stop_reason": stop_reason.as_str(),
        "calls_used": calls_used,
        "winner_slot_id": winner_slot_id,
        "winner_digest": winner_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "simulated_local_comparison": simulated_local_comparison,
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
                "history": [],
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
                "history": [],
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
                collected_at: Some(now()),
                preflight_started_at: Some(now()),
                inference_spawned_at: Some(now()),
                reported: Default::default(),
                cancellation: Default::default(),
            },
        }
    }

    fn fake_ok_select(choice: SelectChoice) -> NativeCompletion {
        NativeCompletion {
            result: Ok(NativeArtifact::Select(SelectArtifact {
                choice,
                reason_code: SelectReasonCode::StrongerMechanism,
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
                    NativeRequest::Select(_) => {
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
        let report_path = PathBuf::from(res["report_path"].as_str().unwrap());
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
}
