//! Read-only SQLite historical epoch, challenge, prior-history, guidance, and baseline
//! reconstruction plus upfront task validation for `agmi simulate answer`.

#[cfg(test)]
use super::SimulateAnswerOptions;
use super::{SimulateAnswerBatchOptions, SimulateRunConfig, StartFrom};
use crate::answerloop::{
    BUNDLED_RUBRIC, BUNDLED_SELECT_GUIDANCE, BUNDLED_SHARPEN_GUIDANCE, layer_stage_guidance,
};
use crate::capability::LaneId;
use crate::config::{
    Config, Harness, MAX_ANSWERLOOP_GUIDANCE_BYTES, MAX_GUIDANCE_BYTES, ModelConfig,
};
use crate::solver::contract::{AnswerTask, ModelSelection, SelectTask, SharpenTask};
use crate::solver::{SelectRequest, SharpenRequest, SolverRequest};
use crate::store::{HistoricalPayloadStatus, Store, classify_historical_answer_payload};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub(super) struct ReconstructedInputs {
    pub(super) operation_id: i64,
    pub(super) work_key: String,
    pub(super) epoch: u64,
    pub(super) words: Vec<String>,
    pub(super) min_chars: usize,
    pub(super) max_chars: usize,
    pub(super) history: Vec<String>,
    pub(super) submitted_answer: Option<String>,
    pub(super) payload_status: HistoricalPayloadStatus,
    pub(super) historical_was_answerloop: bool,
    pub(super) core_guidance: String,
    pub(super) user_guidance: String,
    pub(super) rubric: String,
    pub(super) sharpen_guidance: String,
    pub(super) select_guidance: String,
    pub(super) provenance: Value,
    pub(super) pitch_count: u32,
    pub(super) max_sharpen_rounds: u32,
    pub(super) derived_calls: u32,
    pub(super) max_calls: u32,
    pub(super) work_attempt_cap: Option<u32>,
    pub(super) configured_max_calls_per_run: Option<u32>,
    pub(super) budget_override: Option<Value>,
    pub(super) slot_timeout_seconds: u64,
    pub(super) run_timeout_seconds: u64,
    pub(super) pitch_model: ModelConfig,
    pub(super) sharpen_model: ModelConfig,
    pub(super) select_model: ModelConfig,
    pub(super) database_id: String,
}

#[derive(Clone, Debug, Default)]
pub(super) struct PreloadedSimulationGuidance {
    pub(super) user_guidance: Option<String>,
    pub(super) rubric: Option<String>,
    pub(super) sharpen_guidance: Option<String>,
    pub(super) select_guidance: Option<String>,
    pub(super) default_rubric: Option<String>,
    pub(super) default_sharpen_guidance: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) struct BatchSelectionPin {
    pub(super) database_id: String,
    pub(super) epoch: u64,
    pub(super) preloaded: Option<PreloadedSimulationGuidance>,
}

pub(super) struct BatchEpochSelection {
    pub(super) database_id: String,
    pub(super) matched: Vec<(u64, i64)>,
    pub(super) skipped_epochs: Vec<u64>,
    pub(super) preloaded_guidance: PreloadedSimulationGuidance,
}

pub(super) fn read_cli_guidance_file(
    config_path: &Path,
    config: &Config,
    path: &Path,
    required_nonblank: bool,
    max_bytes: usize,
) -> Result<String> {
    let reserved = crate::fs_util::ReservedContext {
        config_path,
        credential_file: &config.network.credential_file,
        state_dir: &config.state_dir,
    };
    let bytes = crate::fs_util::read_bounded_regular_checked(path, max_bytes, false, &reserved)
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
    } else if let Some(rest) = spec.strip_prefix("spool:") {
        (Some(Harness::Spool), rest)
    } else {
        (None, spec)
    };
    if let Some(harness) = harness_opt {
        if harness != resolved.harness {
            resolved.executable = match harness {
                Harness::Omp => PathBuf::from("omp"),
                Harness::Hermes => PathBuf::from("hermes"),
                Harness::Openclaw => PathBuf::from("openclaw"),
                Harness::Spool => PathBuf::new(),
            };
        }
        resolved.harness = harness;
        if harness != Harness::Omp {
            resolved.omp = None;
        }
        if harness != Harness::Spool {
            resolved.spool = None;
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
    match resolved.harness {
        Harness::Hermes => {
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
        }
        Harness::Openclaw | Harness::Omp | Harness::Spool => {
            resolved.provider = None;
            resolved.model = model_spec.to_owned();
        }
    }
    if resolved.harness != orig_harness || resolved.provider != orig_provider {
        resolved.hermes_api_url = crate::config::default_hermes_api_url();
    }
    ModelSelection::new(&resolved).context("invalid simulation stage model override")?;
    Ok(resolved)
}

#[cfg(test)]
pub(super) fn reconstruct_inputs(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
) -> Result<ReconstructedInputs> {
    reconstruct_inputs_pinned(
        config_path,
        config,
        opts.operation_id,
        opts.run_config(),
        None,
    )
}

pub(super) fn reconstruct_inputs_pinned(
    config_path: &Path,
    config: &Config,
    operation_id: i64,
    run_cfg: SimulateRunConfig<'_>,
    pin: Option<&BatchSelectionPin>,
) -> Result<ReconstructedInputs> {
    if run_cfg.start_from == StartFrom::Submitted {
        ensure!(
            run_cfg.pitch_count.is_none() && run_cfg.pitch_model.is_none(),
            "--start-from submitted cannot specify --pitch-count or --pitch-model"
        );
    }
    let store = Store::read_only(config)?.context("journal not initialized")?;
    let database_id = store.database_identity()?.0;
    if let Some(pin) = pin {
        ensure!(
            database_id == pin.database_id,
            "journal database identity changed since batch selection; refusing child execution"
        );
    }
    let op = store
        .operation(operation_id)?
        .context("historical operation not found")?;
    ensure!(
        op.kind == LaneId::Answer,
        "historical operation is not an answer operation"
    );

    let solver_val = &op.request["solver"];
    let epoch = op
        .strict_epoch
        .context("historical operation missing or ambiguous solver.epoch")?;
    if let Some(pin) = pin {
        ensure!(
            epoch == pin.epoch,
            "operation #{operation_id} epoch ({epoch}) changed since batch selection (expected {})",
            pin.epoch
        );
    }
    let min_chars = solver_val["min_chars"]
        .as_u64()
        .context("historical operation missing solver.min_chars")? as usize;
    let max_chars = solver_val["max_chars"]
        .as_u64()
        .context("historical operation missing solver.max_chars")? as usize;
    ensure!(
        min_chars > 0
            && min_chars <= max_chars
            && max_chars <= crate::protocol::MAX_CHALLENGE_ANSWER_CHARS,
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
        crate::solver::valid_challenge_words(&words),
        "historical operation has invalid challenge words (count, byte length, or control characters)"
    );
    let history: Vec<String> = match solver_val.get("history") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            ensure!(
                arr.len() <= 100,
                "historical operation exceeds solver history limit"
            );
            arr.iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .context("historical operation has non-string history item")
                })
                .collect::<Result<Vec<_>>>()?
        }
        Some(_) => bail!("historical operation has non-array solver.history"),
    };
    let submitted_answer = op
        .payload
        .as_ref()
        .and_then(|p| p.get("answer"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let payload_status = classify_historical_answer_payload(&op, submitted_answer.is_some());
    if run_cfg.start_from == StartFrom::Submitted {
        ensure!(
            submitted_answer.is_some()
                && payload_status == HistoricalPayloadStatus::ConfirmedSubmitted,
            "--start-from submitted requires a confirmed submitted operation (found {})",
            payload_status.as_str()
        );
    }

    let origin_operation_id = store.payload_origin_operation_id(operation_id)?;
    let origin_op = if origin_operation_id == operation_id {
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

    let preloaded = pin.and_then(|p| p.preloaded.as_ref());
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
            let (user, user_src) = if let Some(text) =
                preloaded.and_then(|g| g.user_guidance.as_ref())
            {
                (text.clone(), "cli_override")
            } else if let Some(path) = run_cfg.user_guidance_file {
                (
                    read_cli_guidance_file(config_path, config, path, false, MAX_GUIDANCE_BYTES)?,
                    "cli_override",
                )
            } else {
                (require_mat("guidance_user")?, "historical_captured")
            };
            let (rubric, rubric_src) = if let Some(text) = preloaded.and_then(|g| g.rubric.as_ref())
            {
                (text.clone(), "cli_override")
            } else if let Some(path) = run_cfg.rubric_file {
                (
                    read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        true,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?,
                    "cli_override",
                )
            } else {
                (require_mat("rubric")?, "historical_captured")
            };
            let (sharpen, sharpen_src) =
                if let Some(text) = preloaded.and_then(|g| g.sharpen_guidance.as_ref()) {
                    (text.clone(), "cli_override")
                } else if let Some(path) = run_cfg.sharpen_guidance_file {
                    let user = read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        false,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?;
                    (
                        layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &user),
                        "cli_override",
                    )
                } else {
                    (require_mat("guidance_sharpen")?, "historical_captured")
                };
            let (select, select_src) =
                if let Some(text) = preloaded.and_then(|g| g.select_guidance.as_ref()) {
                    (text.clone(), "cli_override")
                } else if let Some(path) = run_cfg.select_guidance_file {
                    let user = read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        false,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?;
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
                    "user_guidance": user_src,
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
            let (user, user_src) = if let Some(text) =
                preloaded.and_then(|g| g.user_guidance.as_ref())
            {
                (text.clone(), "cli_override")
            } else if let Some(path) = run_cfg.user_guidance_file {
                (
                    read_cli_guidance_file(config_path, config, path, false, MAX_GUIDANCE_BYTES)?,
                    "cli_override",
                )
            } else {
                (
                    origin_solver_val
                        .get("guidance")
                        .and_then(Value::as_str)
                        .or_else(|| solver_val.get("guidance").and_then(Value::as_str))
                        .unwrap_or("")
                        .to_owned(),
                    "historical_captured",
                )
            };
            let (rubric, rubric_src) = if let Some(text) = preloaded.and_then(|g| g.rubric.as_ref())
            {
                (text.clone(), "cli_override")
            } else if let Some(path) = run_cfg.rubric_file {
                (
                    read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        true,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?,
                    "cli_override",
                )
            } else if let Some(al) = configured_al
                && !al.rubric.trim().is_empty()
            {
                (al.rubric.to_string(), "simulation_supplied_config")
            } else if let Some(al) = configured_al
                && let Some(path) = &al.rubric_file
            {
                let text = if let Some(cached) = preloaded.and_then(|g| g.default_rubric.as_ref()) {
                    cached.clone()
                } else {
                    read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        true,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?
                };
                (text, "simulation_supplied_config")
            } else {
                (BUNDLED_RUBRIC.to_owned(), "simulation_supplied_bundled")
            };
            let (sharpen, sharpen_src) =
                if let Some(text) = preloaded.and_then(|g| g.sharpen_guidance.as_ref()) {
                    (text.clone(), "cli_override")
                } else if let Some(path) = run_cfg.sharpen_guidance_file {
                    let user = read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        false,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?;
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
                    let text = if let Some(cached) =
                        preloaded.and_then(|g| g.default_sharpen_guidance.as_ref())
                    {
                        cached.clone()
                    } else {
                        let user = read_cli_guidance_file(
                            config_path,
                            config,
                            path,
                            false,
                            MAX_ANSWERLOOP_GUIDANCE_BYTES,
                        )?;
                        layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &user)
                    };
                    (text, "simulation_supplied_config")
                } else {
                    (
                        BUNDLED_SHARPEN_GUIDANCE.to_owned(),
                        "simulation_supplied_bundled",
                    )
                };
            let (select, select_src) =
                if let Some(text) = preloaded.and_then(|g| g.select_guidance.as_ref()) {
                    (text.clone(), "cli_override")
                } else if let Some(path) = run_cfg.select_guidance_file {
                    let user = read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        false,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?;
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
                    let user = read_cli_guidance_file(
                        config_path,
                        config,
                        path,
                        false,
                        MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    )?;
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
                    "user_guidance": user_src,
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

    let pitch_count = if run_cfg.start_from == StartFrom::Submitted {
        1
    } else {
        run_cfg.pitch_count.unwrap_or(default_pitches)
    };
    let max_sharpen_rounds = run_cfg.max_sharpen_rounds.unwrap_or(default_sharpens);
    ensure!(
        (1..=8).contains(&pitch_count),
        "pitch_count must be between 1 and 8"
    );
    ensure!(
        max_sharpen_rounds <= 6,
        "max_sharpen_rounds must be between 0 and 6"
    );
    if run_cfg.start_from == StartFrom::Submitted {
        ensure!(
            max_sharpen_rounds >= 1,
            "--start-from submitted requires max_sharpen_rounds >= 1"
        );
    }

    let derived_calls = if run_cfg.start_from == StartFrom::Submitted {
        max_sharpen_rounds.saturating_mul(2).clamp(2, 32)
    } else {
        pitch_count
            .saturating_mul(2)
            .saturating_sub(1)
            .saturating_add(max_sharpen_rounds.saturating_mul(2))
            .clamp(1, 32)
    };
    let cli_count_override = run_cfg.pitch_count.is_some() || run_cfg.max_sharpen_rounds.is_some();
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

    let pitch_override = if run_cfg.start_from == StartFrom::Submitted {
        None
    } else {
        run_cfg.pitch_model.or(run_cfg.model)
    };
    let sharpen_override = run_cfg.sharpen_model.or(run_cfg.model);
    let select_override = run_cfg.select_model.or(run_cfg.model);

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

pub(super) fn validate_simulation_tasks(
    inputs: &ReconstructedInputs,
    start_from: StartFrom,
) -> Result<()> {
    if start_from == StartFrom::Fresh {
        let _ = AnswerTask::new_answerloop_pitch(SolverRequest {
            id: "x".repeat(256),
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
        })?;
        if inputs.max_sharpen_rounds > 0 {
            let _ = SharpenTask::new(SharpenRequest {
                id: "x".repeat(256),
                epoch: inputs.epoch,
                words: inputs.words.clone(),
                min_chars: inputs.min_chars,
                max_chars: inputs.max_chars,
                history: Vec::new(),
                incumbent_draft: "x".into(),
                round: 1,
                rubric: inputs.rubric.clone(),
                guidance: inputs.user_guidance.clone(),
                core_guidance: inputs.core_guidance.clone(),
                sharpen_guidance: inputs.sharpen_guidance.clone(),
                critique_context: String::new(),
            })?;
        }
        if inputs.pitch_count > 1 || inputs.max_sharpen_rounds > 0 {
            let _ = SelectTask::new(SelectRequest {
                id: "x".repeat(256),
                epoch: inputs.epoch,
                words: inputs.words.clone(),
                min_chars: inputs.min_chars,
                max_chars: inputs.max_chars,
                history: Vec::new(),
                candidate_a: "x".into(),
                candidate_b: "y".into(),
                rubric: inputs.rubric.clone(),
                guidance: inputs.user_guidance.clone(),
                core_guidance: inputs.core_guidance.clone(),
                select_guidance: inputs.select_guidance.clone(),
            })?;
        }
    } else {
        let incumbent = inputs
            .submitted_answer
            .as_deref()
            .context("submitted simulation requires a confirmed historical submitted answer")?;
        let _ = SharpenTask::new(SharpenRequest {
            id: "x".repeat(256),
            epoch: inputs.epoch,
            words: inputs.words.clone(),
            min_chars: inputs.min_chars,
            max_chars: inputs.max_chars,
            history: inputs.history.clone(),
            incumbent_draft: incumbent.to_owned(),
            round: 1,
            rubric: inputs.rubric.clone(),
            guidance: inputs.user_guidance.clone(),
            core_guidance: inputs.core_guidance.clone(),
            sharpen_guidance: inputs.sharpen_guidance.clone(),
            critique_context: String::new(),
        })?;
        if inputs.max_sharpen_rounds > 0 {
            let _ = SelectTask::new(SelectRequest {
                id: "x".repeat(256),
                epoch: inputs.epoch,
                words: inputs.words.clone(),
                min_chars: inputs.min_chars,
                max_chars: inputs.max_chars,
                history: Vec::new(),
                candidate_a: incumbent.to_owned(),
                candidate_b: "x".into(),
                rubric: inputs.rubric.clone(),
                guidance: inputs.user_guidance.clone(),
                core_guidance: inputs.core_guidance.clone(),
                select_guidance: inputs.select_guidance.clone(),
            })?;
        }
    }
    Ok(())
}

pub(super) fn select_batch_epochs(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
) -> Result<BatchEpochSelection> {
    let store = Store::read_only(config)?.context("journal not initialized")?;
    let database_id = store.database_identity()?.0;
    let mut matched: Vec<(u64, i64)> = Vec::new();
    let mut skipped_epochs: Vec<u64> = Vec::new();
    let run_cfg = opts.run_config();
    let resolved_user_override = run_cfg
        .user_guidance_file
        .map(|p| read_cli_guidance_file(config_path, config, p, false, MAX_GUIDANCE_BYTES))
        .transpose()?;
    let resolved_rubric_override = run_cfg
        .rubric_file
        .map(|p| {
            read_cli_guidance_file(config_path, config, p, true, MAX_ANSWERLOOP_GUIDANCE_BYTES)
        })
        .transpose()?;
    let resolved_sharpen_override = run_cfg
        .sharpen_guidance_file
        .map(|p| {
            let user = read_cli_guidance_file(
                config_path,
                config,
                p,
                false,
                MAX_ANSWERLOOP_GUIDANCE_BYTES,
            )?;
            Ok::<_, anyhow::Error>(layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &user))
        })
        .transpose()?;
    let resolved_select_override = run_cfg
        .select_guidance_file
        .map(|p| {
            let user = read_cli_guidance_file(
                config_path,
                config,
                p,
                false,
                MAX_ANSWERLOOP_GUIDANCE_BYTES,
            )?;
            Ok::<_, anyhow::Error>(layer_stage_guidance(BUNDLED_SELECT_GUIDANCE, &user))
        })
        .transpose()?;
    let configured_al = config.capabilities.answer.preparation.answer_loop.as_ref();
    let needs_native_fallback =
        store.epoch_range_has_native_answer_candidate(opts.start_epoch, opts.end_epoch)?;
    let (default_rubric, default_rubric_unavailable) =
        if resolved_rubric_override.is_some() || !needs_native_fallback {
            (None, false)
        } else if let Some(al) = configured_al
            && !al.rubric.trim().is_empty()
        {
            (Some(al.rubric.to_string()), false)
        } else if let Some(al) = configured_al
            && let Some(path) = &al.rubric_file
        {
            match read_cli_guidance_file(
                config_path,
                config,
                path,
                true,
                MAX_ANSWERLOOP_GUIDANCE_BYTES,
            ) {
                Ok(text) => (Some(text), false),
                Err(_) => (None, true),
            }
        } else {
            (Some(BUNDLED_RUBRIC.to_owned()), false)
        };
    let (default_sharpen, default_sharpen_unavailable) =
        if resolved_sharpen_override.is_some() || !needs_native_fallback {
            (None, false)
        } else if let Some(al) = configured_al
            && !al.sharpen_guidance.trim().is_empty()
        {
            (
                Some(layer_stage_guidance(
                    BUNDLED_SHARPEN_GUIDANCE,
                    &al.sharpen_guidance,
                )),
                false,
            )
        } else if let Some(al) = configured_al
            && let Some(path) = &al.sharpen_guidance_file
        {
            match read_cli_guidance_file(
                config_path,
                config,
                path,
                false,
                MAX_ANSWERLOOP_GUIDANCE_BYTES,
            ) {
                Ok(user) => (
                    Some(layer_stage_guidance(BUNDLED_SHARPEN_GUIDANCE, &user)),
                    false,
                ),
                Err(_) => (None, true),
            }
        } else {
            (Some(BUNDLED_SHARPEN_GUIDANCE.to_owned()), false)
        };
    let preloaded_guidance = PreloadedSimulationGuidance {
        user_guidance: resolved_user_override.clone(),
        rubric: resolved_rubric_override.clone(),
        sharpen_guidance: resolved_sharpen_override.clone(),
        select_guidance: resolved_select_override.clone(),
        default_rubric: default_rubric.clone(),
        default_sharpen_guidance: default_sharpen.clone(),
    };
    let selection_overrides = crate::store::SimulationSelectionOverrides {
        user_guidance: resolved_user_override.as_deref(),
        rubric: resolved_rubric_override.as_deref(),
        sharpen_guidance: resolved_sharpen_override.as_deref(),
        select_guidance: resolved_select_override.as_deref(),
        default_rubric: default_rubric.as_deref(),
        default_rubric_unavailable,
        default_sharpen_guidance: default_sharpen.as_deref(),
        default_sharpen_unavailable,
        require_submitted: run_cfg.start_from == StartFrom::Submitted,
    };
    for epoch in opts.start_epoch..=opts.end_epoch {
        if let Some(op_id) =
            store.canonical_answer_operation_for_epoch_with_overrides(epoch, selection_overrides)?
        {
            matched.push((epoch, op_id));
        } else {
            skipped_epochs.push(epoch);
        }
    }
    drop(store);
    ensure!(
        !matched.is_empty(),
        "no reconstructible historical answer operations found in epochs {}-{}",
        opts.start_epoch,
        opts.end_epoch
    );
    Ok(BatchEpochSelection {
        database_id,
        matched,
        skipped_epochs,
        preloaded_guidance,
    })
}
