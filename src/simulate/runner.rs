//! Single-epoch and sequential batch AnswerLoop simulation execution, upfront
//! `--max-total-calls` allowance budgeting, `StartFrom::Fresh`/`Submitted` orchestration,
//! slot execution, and conservation halt logic.

use super::reconstruct::{
    BatchSelectionPin, reconstruct_inputs_pinned, select_batch_epochs, validate_simulation_tasks,
};
use super::report::{
    BatchDryRunSummaryParams, BatchSummaryParams, ChildReportRef, NaturalnessSummary,
    ReportPublicationError, SingleReportParams, SlotTelemetry, build_batch_dry_run_summary,
    build_single_preview_bundle, extract_failed_slot, publish_batch_summary, publish_single_report,
    validate_report_destination, validate_utf8_path,
};
use super::{
    MAX_SIMULATE_BATCH_EPOCHS, SimulateAnswerBatchOptions, SimulateAnswerOptions,
    SimulateRunDisposition, StartFrom, route_summary, sha256_hex,
};
use crate::answerloop::{
    FrozenPlan, LoopDirective, ObservedSlot, PresentationOrder, SelectVerdict, SlotDecision,
    SlotExecution, SlotOutcome, Stage, deterministic_presentation_order, next_directive,
};
use crate::capability::LaneId;
use crate::config::{Config, ModelConfig};
use crate::solver::contract::{
    AnswerTask, ModelSelection, NativeArtifact, NativeAttemptCompletion, NativeCompletion,
    NativeExecution, NativeOutcome, NativePhase, NativeReasonCode, NativeRequest, SelectTask,
    SharpenTask,
};
use crate::solver::{
    ExecutionDeadline, InferenceStart, PreflightCompletion, PreflightStart, SelectRequest,
    SharpenRequest, SolverRequest, new_invocation_id, start_preflight,
};
use crate::store::now;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) const SIMULATE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
pub(super) struct SlotBudget {
    pub(super) slot_timeout: Duration,
    pub(super) run_deadline_at: i64,
    pub(super) run_deadline_instant: tokio::time::Instant,
}

impl SlotBudget {
    pub(super) fn launch_deadline(self) -> Option<ExecutionDeadline> {
        ExecutionDeadline::from_run_deadlines(
            self.slot_timeout,
            self.run_deadline_at,
            self.run_deadline_instant,
        )
    }

    fn remaining_budget(self) -> Option<Duration> {
        let deadline = self.launch_deadline()?;
        deadline
            .at
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
    }
}

fn not_started_deadline_completion(preflight_started_at: Option<i64>) -> NativeCompletion {
    NativeCompletion {
        result: Err(NativeReasonCode::ModelDeadlineExceeded),
        evidence: NativeAttemptCompletion {
            phase: NativePhase::Preflight,
            execution: NativeExecution::NotStarted,
            outcome: NativeOutcome::NotStarted,
            reason_code: NativeReasonCode::ModelDeadlineExceeded,
            grade_failure: None,
            select_failure: None,
            process_failure: None,
            collected_at: Some(now()),
            preflight_started_at,
            inference_spawned_at: None,
            reported: Default::default(),
            cancellation: Default::default(),
        },
    }
}

pub(super) async fn execute_native_slot_bounded(
    request: NativeRequest,
    model: ModelConfig,
    budget: SlotBudget,
) -> Result<NativeCompletion> {
    let Some(preflight_budget) = budget.remaining_budget() else {
        return Ok(not_started_deadline_completion(None));
    };
    let selection = match ModelSelection::new(&model) {
        Ok(selection) => selection,
        Err(err) => {
            if let Some(comp) = crate::solver::contract::not_started_completion_from_error(&err) {
                return Ok(comp);
            }
            return Err(err);
        }
    };
    let preflight = match start_preflight(request, selection, preflight_budget) {
        PreflightStart::Started(flight) => flight.collect().await,
        PreflightStart::Finished(done) => return Ok(done),
    };
    let pending = match preflight {
        PreflightCompletion::Pending(pending) => pending,
        PreflightCompletion::Finished(done) => return Ok(done),
    };
    let Some(deadline) = budget.launch_deadline() else {
        let started_at = pending.preflight_started_at();
        drop(pending);
        return Ok(not_started_deadline_completion(Some(started_at)));
    };
    let flight = match pending.start_with_launch_deadline(deadline) {
        InferenceStart::Started(flight) => flight,
        InferenceStart::Finished(done) => return Ok(*done),
    };
    Ok(flight.receive().await.finish())
}

async fn with_confirmed_cleanup<T, Fut>(
    confirm: bool,
    cleanup_timeout: Duration,
    body: Fut,
) -> Result<T>
where
    Fut: Future<Output = Result<T>>,
{
    let result = body.await;
    if !confirm {
        return result;
    }
    let deadline = tokio::time::Instant::now() + cleanup_timeout;
    let cleanup = crate::solver::drain_native_cleanup_until(deadline).await;
    match (result, cleanup) {
        (Ok(value), Ok(true)) => Ok(value),
        (Ok(_), Ok(false)) => bail!(
            "native solver cleanup timed out after {}ms",
            cleanup_timeout.as_millis()
        ),
        (Ok(_), Err(err)) => Err(err.context("native solver cleanup failed")),
        (Err(err), Ok(true)) => Err(err),
        (Err(err), Ok(false)) => Err(err.context(format!(
            "native solver cleanup timed out after {}ms",
            cleanup_timeout.as_millis()
        ))),
        (Err(err), Err(cleanup_err)) => {
            Err(err.context(format!("native solver cleanup failed: {cleanup_err}")))
        }
    }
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

struct SimulateSingleOutcome {
    data: Value,
    disposition: SimulateRunDisposition,
    calls_used: u64,
    saw_unknown: bool,
    published_report_path: Option<PathBuf>,
    #[cfg(unix)]
    published_file: Option<crate::fs_util::PublishedFile>,
}

pub(super) async fn run_counted_slot<F, Fut>(
    allowance: &mut Option<crate::decision::answer_loop::Allowance>,
    calls_used: &mut u32,
    runner: &mut F,
    req: NativeRequest,
    model: ModelConfig,
    budget: SlotBudget,
) -> Result<(NativeCompletion, SlotExecution, SlotOutcome)>
where
    F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    if budget.launch_deadline().is_none() {
        return Ok((
            not_started_deadline_completion(None),
            SlotExecution::NotStarted,
            SlotOutcome::NotStarted,
        ));
    }
    if let Some(cur) = *allowance {
        *allowance = Some(
            crate::decision::answer_loop::debit(cur)
                .context("approved simulation call allowance exhausted")?,
        );
    }
    let comp = runner(req, model, budget).await?;
    let exec = map_execution(comp.evidence.execution);
    let outcome = map_outcome(comp.evidence.outcome);
    if exec == SlotExecution::NotStarted {
        if let Some(cur) = allowance.as_mut() {
            cur.spent = cur.spent.saturating_sub(1);
        }
    } else if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
        *calls_used = calls_used.saturating_add(1);
    }
    Ok((comp, exec, outcome))
}

pub async fn simulate_answer(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
) -> Result<Value> {
    with_confirmed_cleanup(opts.confirm, SIMULATE_CLEANUP_TIMEOUT, async {
        Ok(simulate_answer_with_budget_runner_in_dir(
            config_path,
            config,
            opts,
            None,
            None,
            execute_native_slot_bounded,
        )
        .await?
        .data)
    })
    .await
}

#[cfg(test)]
pub(super) async fn simulate_answer_with_cleanup_timeout<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
    cleanup_timeout: Duration,
    mut runner: F,
) -> Result<Value>
where
    F: FnMut(NativeRequest, ModelConfig, Duration) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    with_confirmed_cleanup(opts.confirm, cleanup_timeout, async {
        Ok(simulate_answer_with_budget_runner_in_dir(
            config_path,
            config,
            opts,
            None,
            None,
            |req, model, budget| {
                let fut = budget
                    .remaining_budget()
                    .map(|timeout| runner(req, model, timeout));
                async move {
                    match fut {
                        Some(f) => f.await,
                        None => Ok(not_started_deadline_completion(None)),
                    }
                }
            },
        )
        .await?
        .data)
    })
    .await
}

#[cfg(test)]
pub(super) static CLEANUP_TEST_LOCK: std::sync::LazyLock<tokio::sync::RwLock<()>> =
    std::sync::LazyLock::new(|| tokio::sync::RwLock::new(()));

#[cfg(test)]
pub(super) async fn simulate_answer_with_runner<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
    runner: F,
) -> Result<Value>
where
    F: FnMut(NativeRequest, ModelConfig, Duration) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    let _cleanup_shared = CLEANUP_TEST_LOCK.read().await;
    simulate_answer_with_cleanup_timeout(config_path, config, opts, Duration::from_secs(10), runner)
        .await
}

async fn simulate_answer_with_budget_runner_in_dir<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
    pinned_dir_override: Option<&std::fs::File>,
    selection_pin: Option<&BatchSelectionPin>,
    mut runner: F,
) -> Result<SimulateSingleOutcome>
where
    F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    let owned_pinned_dir = if pinned_dir_override.is_some() {
        None
    } else {
        validate_report_destination(config_path, config, opts.output.as_deref(), opts.confirm)?
    };
    let inputs = reconstruct_inputs_pinned(config_path, config, opts, selection_pin)?;
    validate_simulation_tasks(&inputs, opts.start_from)?;
    let comparison_planned =
        opts.start_from == StartFrom::Fresh && inputs.submitted_answer.is_some();
    let planned_total_calls = u64::from(inputs.max_calls)
        .checked_add(u64::from(comparison_planned))
        .context("simulation planned call count overflow")?;
    if let Some(approved) = opts.max_total_calls {
        ensure!(approved >= 1, "--max-total-calls must be >= 1");
        let allowance = crate::decision::answer_loop::Allowance { approved, spent: 0 };
        ensure!(
            crate::decision::answer_loop::approve(
                allowance,
                u64::from(inputs.max_calls),
                comparison_planned,
            ),
            "planned simulation calls ({planned_total_calls}) exceed --max-total-calls ({approved})"
        );
    }

    let (effective_limits, budget_clamped, preview) =
        build_single_preview_bundle(&inputs, opts, comparison_planned, planned_total_calls);

    if !opts.confirm {
        let mut out = preview;
        out["next_action"] = json!(
            "rerun with --confirm to execute local simulation model calls (never submits to MinePOA)"
        );
        return Ok(SimulateSingleOutcome {
            data: out,
            disposition: SimulateRunDisposition::Completed,
            calls_used: 0,
            saw_unknown: false,
            published_report_path: None,
            #[cfg(unix)]
            published_file: None,
        });
    }

    let started_tokio = tokio::time::Instant::now();
    let wall_started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let started_at = i64::try_from(wall_started.as_secs()).unwrap_or(i64::MAX);
    let started_instant = Instant::now();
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
    let run_deadline_instant = started_tokio
        .checked_add(Duration::from_secs(inputs.run_timeout_seconds))
        .unwrap_or(started_tokio);
    let slot_budget = SlotBudget {
        slot_timeout: Duration::from_secs(inputs.slot_timeout_seconds),
        run_deadline_at,
        run_deadline_instant,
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
    let mut select_critiques: HashMap<i64, crate::answerloop::SelectCritiqueSnapshot> =
        HashMap::new();
    let mut slot_reports: Vec<Value> = Vec::new();
    let mut live_slot_telemetry: Vec<SlotTelemetry> = Vec::new();
    let mut next_slot_id: i64 = 1;
    let mut calls_used: u32 = 0;
    let mut allowance = opts
        .max_total_calls
        .map(|approved| crate::decision::answer_loop::Allowance { approved, spent: 0 });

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
        let effective_now = if tokio::time::Instant::now() >= run_deadline_instant {
            now().max(run_deadline_at)
        } else {
            now()
        };
        match next_directive(
            &plan,
            &observed_slots,
            u64::from(remaining_budget),
            effective_now,
        ) {
            LoopDirective::Wait => bail!("unexpected Wait in sequential simulator"),
            LoopDirective::CommitWinner {
                slot_id,
                stop_reason,
            } => break (Some(slot_id), stop_reason),
            LoopDirective::CloseNoWinner { stop_reason } => break (None, stop_reason),
            LoopDirective::RunPitch { slot_index, .. } => {
                let slot_id = next_slot_id;
                next_slot_id += 1;
                let (comp, exec, outcome) = match AnswerTask::new_answerloop_pitch(SolverRequest {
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
                }) {
                    Ok(task) => {
                        run_counted_slot(
                            &mut allowance,
                            &mut calls_used,
                            &mut runner,
                            NativeRequest::Answer(task),
                            inputs.pitch_model.clone(),
                            slot_budget,
                        )
                        .await?
                    }
                    Err(err) => {
                        let comp = crate::solver::contract::not_started_completion_from_error(&err)
                            .ok_or(err)?;
                        (comp, SlotExecution::NotStarted, SlotOutcome::NotStarted)
                    }
                };
                let mut reason = comp.evidence.reason_code.as_str().to_owned();
                let mut draft_text: Option<String> = None;
                let mut fallback_run_id: Option<String> = None;
                let mut decision = None;
                if let Ok(NativeArtifact::Answer(ans)) = comp.result {
                    let res = ans.into_result();
                    fallback_run_id = Some(res.run_id);
                    if let Some(text) = res.answer {
                        let digest = sha256_hex(text.as_bytes());
                        let inc_digest = crate::answerloop::derive_incumbent(&observed_slots)
                            .and_then(|id| drafts.get(&id))
                            .map(|inc| sha256_hex(inc.as_bytes()));
                        if let Some(rejection) = crate::answerloop::candidate_rejection_reason(
                            Stage::Pitch,
                            &digest,
                            inc_digest.as_deref(),
                            &observed_slots,
                        ) {
                            decision = Some(SlotDecision::CandidateInvalid);
                            reason = rejection.into();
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
                    round: 0,
                    parent_slot_id: None,
                    incumbent_slot_id: None,
                    challenger_slot_id: None,
                    launch_at: (exec != SlotExecution::NotStarted).then(now),
                    execution: exec,
                    outcome,
                    decision,
                    answer_digest: draft_text.as_deref().map(|s| sha256_hex(s.as_bytes())),
                    incumbent_disqualified: false,
                    challenger_disqualified: false,
                });
                live_slot_telemetry.push(SlotTelemetry {
                    slot_index,
                    stage: "pitch",
                    execution: exec,
                    outcome,
                    decision,
                    reason_code: Some(reason.clone()),
                });
                let draft_naturalness = draft_text.as_deref().map(|t| {
                    crate::answerloop::analyze_answer_naturalness(t, &inputs.words, &inputs.history)
                });
                slot_reports.push(json!({
                    "slot_id": slot_id,
                    "slot_index": slot_index,
                    "stage": "pitch",
                    "round": 0,
                    "requested_route": route_summary(&inputs.pitch_model),
                    "observed_route": observed_route,
                    "execution": exec.as_str(),
                    "outcome": outcome.as_str(),
                    "decision": decision.map(SlotDecision::as_str),
                    "reason_code": reason,
                    "draft_digest": draft_text.as_deref().map(|s| sha256_hex(s.as_bytes())),
                    "draft_answer": draft_text,
                    "naturalness": draft_naturalness,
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
                let incumbent_lint = crate::answerloop::analyze_answer_naturalness(
                    &incumbent_draft,
                    &inputs.words,
                    &inputs.history,
                );
                let (critique_context, critique_truncated) =
                    crate::answerloop::format_sharpen_critique_checked(
                        select_critiques.get(&parent_slot_id),
                        &incumbent_lint,
                    );
                let (comp, exec, outcome) = match SharpenTask::new(SharpenRequest {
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
                    critique_context,
                }) {
                    Ok(task) => {
                        run_counted_slot(
                            &mut allowance,
                            &mut calls_used,
                            &mut runner,
                            NativeRequest::Sharpen(task),
                            inputs.sharpen_model.clone(),
                            slot_budget,
                        )
                        .await?
                    }
                    Err(err) => {
                        let comp = crate::solver::contract::not_started_completion_from_error(&err)
                            .ok_or(err)?;
                        (comp, SlotExecution::NotStarted, SlotOutcome::NotStarted)
                    }
                };
                let mut reason = comp.evidence.reason_code.as_str().to_owned();
                let mut draft_text: Option<String> = None;
                let mut fallback_run_id: Option<String> = None;
                let mut decision = None;
                if let Ok(NativeArtifact::Answer(ans)) = comp.result {
                    let res = ans.into_result();
                    fallback_run_id = Some(res.run_id);
                    if let Some(text) = res.answer {
                        let digest = sha256_hex(text.as_bytes());
                        let inc_digest = sha256_hex(incumbent_draft.as_bytes());
                        if let Some(rejection) = crate::answerloop::candidate_rejection_reason(
                            Stage::Sharpen,
                            &digest,
                            Some(&inc_digest),
                            &observed_slots,
                        ) {
                            decision = Some(SlotDecision::CandidateInvalid);
                            reason = rejection.into();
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
                live_slot_telemetry.push(SlotTelemetry {
                    slot_index,
                    stage: "sharpen",
                    execution: exec,
                    outcome,
                    decision,
                    reason_code: Some(reason.clone()),
                });
                let draft_naturalness = draft_text.as_deref().map(|t| {
                    crate::answerloop::analyze_answer_naturalness(t, &inputs.words, &inputs.history)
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
                    "naturalness": draft_naturalness,
                    "critique_truncated": critique_truncated,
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
                let require_strict_upgrade = crate::answerloop::challenger_requires_strict_upgrade(
                    &observed_slots,
                    challenger_slot_id,
                );
                let (comp, exec, outcome) = match SelectTask::new(SelectRequest {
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
                }) {
                    Ok(task) => {
                        run_counted_slot(
                            &mut allowance,
                            &mut calls_used,
                            &mut runner,
                            NativeRequest::Select(task),
                            inputs.select_model.clone(),
                            slot_budget,
                        )
                        .await?
                    }
                    Err(err) => {
                        let comp = crate::solver::contract::not_started_completion_from_error(&err)
                            .ok_or(err)?;
                        (comp, SlotExecution::NotStarted, SlotOutcome::NotStarted)
                    }
                };
                let mut fallback_run_id: Option<String> = None;
                let (decision, reason, rationale, grades, inc_disq, chal_disq) = match comp.result {
                    Ok(NativeArtifact::Select(sel)) => {
                        fallback_run_id = Some(sel.run_id);
                        let verdict = SelectVerdict {
                            choice: sel.choice,
                            reason_code: sel.reason_code,
                            grade_a: sel.grade_a,
                            grade_b: sel.grade_b,
                            preserves_rules_a: sel.preserves_rules_a,
                            preserves_rules_b: sel.preserves_rules_b,
                        };
                        let (dec, rsn) =
                            presentation_order.resolve_verdict(verdict, require_strict_upgrade);
                        let (inc_disq, chal_disq) = presentation_order
                            .rule_disqualifications(sel.preserves_rules_a, sel.preserves_rules_b);
                        select_critiques.insert(
                            incumbent_slot_id,
                            crate::answerloop::SelectCritiqueSnapshot::from_verdict(
                                verdict,
                                &sel.rationale,
                                presentation_order,
                                true,
                            ),
                        );
                        select_critiques.insert(
                            challenger_slot_id,
                            crate::answerloop::SelectCritiqueSnapshot::from_verdict(
                                verdict,
                                &sel.rationale,
                                presentation_order,
                                false,
                            ),
                        );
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
                live_slot_telemetry.push(SlotTelemetry {
                    slot_index,
                    stage: "select",
                    execution: exec,
                    outcome,
                    decision,
                    reason_code: Some(reason.clone()),
                });
                let mut slot_report = json!({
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
                });
                if let Some(detail) = comp.evidence.select_failure {
                    slot_report["select_failure"] = json!(detail.as_str());
                }
                slot_reports.push(slot_report);
                // In `--start-from submitted`, an invalid completed Select makes the run's
                // refusal (`select_artifact_invalid`) irrevocable; stop immediately after
                // recording and charging this terminal slot instead of spending doomed calls
                // on subsequent rounds.
                if opts.start_from == StartFrom::Submitted
                    && exec == SlotExecution::Completed
                    && outcome == SlotOutcome::Invalid
                {
                    break (
                        crate::answerloop::derive_incumbent(&observed_slots),
                        crate::answerloop::StopReason::Invalidated,
                    );
                }
            }
        }
    };

    let winner_slot_id =
        winner_slot_id.filter(|id| crate::answerloop::winner_eligible(&observed_slots, *id));
    let winner_answer = winner_slot_id.and_then(|id| drafts.get(&id).cloned());
    let mut simulated_local_comparison = Value::Null;
    let mut comparison_native_execution: Option<NativeExecution> = None;
    let mut comparison_slot_telemetry: Option<SlotTelemetry> = None;
    let mut comparison_artifact_failed = false;
    if opts.start_from == StartFrom::Fresh
        && let (Some(submitted), Some(sim_winner)) =
            (inputs.submitted_answer.as_deref(), winner_answer.as_deref())
    {
        if submitted == sim_winner {
            simulated_local_comparison = json!({
                "official_grade": false,
                "eligibility_assessed": false,
                "historical_payload_status": inputs.payload_status.as_str(),
                "basis": "identical_to_historical_baseline",
                "note": "identical text; semantic rule eligibility was not independently assessed",
                "preferred": "tie",
                "decision": "keep_incumbent",
                "reason_code": "tie_equivalent",
            });
        } else if matches!(
            stop_reason,
            crate::answerloop::StopReason::IncumbentKeptAfterSlotUnknown
                | crate::answerloop::StopReason::AbortedUnknown
        ) || observed_slots
            .iter()
            .any(|s| s.execution == SlotExecution::Unknown)
        {
            simulated_local_comparison = json!({
                "official_grade": false,
                "eligibility_assessed": false,
                "historical_payload_status": inputs.payload_status.as_str(),
                "basis": "skipped_after_unknown_slot",
                "preferred": "undecided",
            });
        } else if tokio::time::Instant::now() >= run_deadline_instant || now() >= run_deadline_at {
            simulated_local_comparison = json!({
                "official_grade": false,
                "eligibility_assessed": false,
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
            let (comp, exec, outcome) = match SelectTask::new(SelectRequest {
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
            }) {
                Ok(task) => {
                    run_counted_slot(
                        &mut allowance,
                        &mut calls_used,
                        &mut runner,
                        NativeRequest::Select(task),
                        inputs.select_model.clone(),
                        slot_budget,
                    )
                    .await?
                }
                Err(err) => {
                    let comp = crate::solver::contract::not_started_completion_from_error(&err)
                        .ok_or(err)?;
                    (comp, SlotExecution::NotStarted, SlotOutcome::NotStarted)
                }
            };
            comparison_native_execution = Some(comp.evidence.execution);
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
                    comparison_slot_telemetry = Some(SlotTelemetry {
                        slot_index: cmp_slot_index,
                        stage: "comparison_select",
                        execution: exec,
                        outcome,
                        decision: Some(dec),
                        reason_code: Some(rsn.to_owned()),
                    });
                    let preferred = if !sel.preserves_rules_a && !sel.preserves_rules_b {
                        "neither_eligible"
                    } else {
                        match dec {
                            SlotDecision::PromoteChallenger => "simulated_winner",
                            SlotDecision::KeepIncumbent if rsn == "incumbent_kept_tie" => "tie",
                            SlotDecision::KeepIncumbent => inputs.payload_status.baseline_label(),
                            SlotDecision::NoDecision => "no_decision",
                            _ => "undecided",
                        }
                    };
                    json!({
                        "official_grade": false,
                        "eligibility_assessed": true,
                        "historical_payload_status": inputs.payload_status.as_str(),
                        "presentation_order": order.as_str(),
                        "requested_route": route_summary(&inputs.select_model),
                        "observed_route": observed_route,
                        "preferred": preferred,
                        "execution": exec.as_str(),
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
                    comparison_artifact_failed = true;
                    let cmp_reason = if comp.result.is_ok() {
                        NativeReasonCode::NativeArtifactInvalid.as_str()
                    } else {
                        comp.evidence.reason_code.as_str()
                    };
                    comparison_slot_telemetry = Some(SlotTelemetry {
                        slot_index: cmp_slot_index,
                        stage: "comparison_select",
                        execution: exec,
                        outcome,
                        decision: None,
                        reason_code: Some(cmp_reason.to_owned()),
                    });
                    let observed_route = crate::solver::contract::observed_route_value(
                        &comp.evidence.reported,
                        None,
                    );
                    let mut cmp_report = json!({
                        "official_grade": false,
                        "eligibility_assessed": false,
                        "historical_payload_status": inputs.payload_status.as_str(),
                        "presentation_order": order.as_str(),
                        "requested_route": route_summary(&inputs.select_model),
                        "observed_route": observed_route,
                        "preferred": "undecided",
                        "execution": exec.as_str(),
                        "reason_code": cmp_reason,
                    });
                    if let Some(detail) = comp.evidence.select_failure {
                        cmp_report["select_failure"] = json!(detail.as_str());
                    }
                    cmp_report
                }
            };
        }
    }

    // Inspect live native slots separately from any historical submitted seed (slot 0 in
    // `--start-from submitted` mode) so retained baselines from zero live attempts,
    // all-`NotStarted` refusals, unknown-only execution, invalid in-loop Select/Sharpen
    // artifacts, or uncompared aborts NEVER report `Completed` or count as a simulated
    // epoch, while preserving legitimate completed comparisons that chose to keep the
    // incumbent (`Stage::Select` with `Completed` + `Captured`).
    let live_slots = if opts.start_from == StartFrom::Submitted {
        observed_slots.get(1..).unwrap_or(&[])
    } else {
        &observed_slots[..]
    };
    let all_live_not_started = !live_slots.is_empty()
        && live_slots
            .iter()
            .all(|s| s.execution == SlotExecution::NotStarted);
    let submitted_seed_no_live_attempt =
        opts.start_from == StartFrom::Submitted && live_slots.is_empty();
    let submitted_seed_no_completed_live = opts.start_from == StartFrom::Submitted
        && !live_slots.is_empty()
        && !live_slots
            .iter()
            .any(|s| s.execution == SlotExecution::Completed);
    let submitted_seed_has_captured_select = live_slots.iter().any(|s| {
        s.stage == Stage::Select
            && s.execution == SlotExecution::Completed
            && s.outcome == SlotOutcome::Captured
    });
    // For `--start-from submitted`, ANY live Select prelaunch refusal, live Unknown execution,
    // or live Select invalid artifact across ANY round fails the simulation unconditionally
    // (never bypassed because an earlier round captured a Select). Uncompared incumbent fallbacks
    // (zero captured Select) additionally classify deadline exhaustion and invalid Sharpen.
    let submitted_seed_failure: Option<&'static str> = if opts.start_from == StartFrom::Submitted {
        if matches!(
            stop_reason,
            crate::answerloop::StopReason::PrelaunchStoppedSelect
        ) || live_slots
            .iter()
            .any(|s| s.stage == Stage::Select && s.execution == SlotExecution::NotStarted)
        {
            Some("select_prelaunch_refused")
        } else if matches!(
            stop_reason,
            crate::answerloop::StopReason::IncumbentKeptAfterSlotUnknown
        ) || live_slots
            .iter()
            .any(|s| s.execution == SlotExecution::Unknown)
        {
            Some("native_execution_unknown")
        } else if live_slots.iter().any(|s| {
            s.stage == Stage::Select
                && s.execution == SlotExecution::Completed
                && s.outcome == SlotOutcome::Invalid
        }) {
            Some("select_artifact_invalid")
        } else if winner_slot_id == Some(1) && !submitted_seed_has_captured_select {
            if matches!(
                stop_reason,
                crate::answerloop::StopReason::DeadlineReachedWithIncumbent
            ) {
                Some("run_deadline_reached_before_comparison")
            } else if live_slots.iter().any(|s| {
                s.stage == Stage::Sharpen
                    && s.execution == SlotExecution::Completed
                    && s.outcome == SlotOutcome::Invalid
            }) {
                Some("sharpen_artifact_invalid")
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let disposition = if submitted_seed_no_live_attempt {
        let failure_stage = match stop_reason {
            crate::answerloop::StopReason::BudgetHeadroomExhausted => {
                "insufficient_budget_for_sharpen"
            }
            crate::answerloop::StopReason::DeadlineReachedWithIncumbent
            | crate::answerloop::StopReason::AbortedDeadline => {
                "run_deadline_reached_before_live_execution"
            }
            _ => "no_live_execution_attempted",
        };
        SimulateRunDisposition::ExecutionRefused { failure_stage }
    } else if all_live_not_started {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: "native_prelaunch_refused",
        }
    } else if submitted_seed_no_completed_live {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: "native_execution_unknown",
        }
    } else if let Some(failure_stage) = submitted_seed_failure {
        SimulateRunDisposition::ExecutionRefused { failure_stage }
    } else if winner_slot_id.is_none() {
        let failure_stage =
            if matches!(stop_reason, crate::answerloop::StopReason::AbortedPrelaunch) {
                "native_prelaunch_refused"
            } else if matches!(stop_reason, crate::answerloop::StopReason::NoValidCandidate) {
                "no_valid_candidate"
            } else {
                "native_execution_aborted"
            };
        SimulateRunDisposition::ExecutionRefused { failure_stage }
    } else if matches!(
        comparison_native_execution,
        Some(NativeExecution::NotStarted)
    ) {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: "comparison_prelaunch_refused",
        }
    } else if matches!(comparison_native_execution, Some(NativeExecution::Unknown)) {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: "comparison_execution_unknown",
        }
    } else if comparison_artifact_failed {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: "comparison_artifact_invalid",
        }
    } else {
        SimulateRunDisposition::Completed
    };

    let saw_unknown = observed_slots
        .iter()
        .any(|s| s.execution == SlotExecution::Unknown)
        || comparison_native_execution == Some(NativeExecution::Unknown);
    let failed_slot = extract_failed_slot(
        &live_slot_telemetry,
        comparison_slot_telemetry.as_ref(),
        stop_reason,
        disposition,
        plan.slot_timeout_seconds,
    );
    let pinned_dir = pinned_dir_override
        .or(owned_pinned_dir.as_ref())
        .context("private simulation report directory descriptor unavailable")?;
    let duration_seconds = started_instant.elapsed().as_secs();
    let published = publish_single_report(SingleReportParams {
        config,
        opts,
        inputs: &inputs,
        run_id: &run_id,
        effective_limits,
        budget_clamped,
        disposition,
        stop_reason,
        planned_total_calls,
        calls_used,
        duration_seconds,
        winner_slot_id,
        winner_answer,
        simulated_local_comparison,
        slot_reports,
        failed_slot,
        saw_unknown,
        pinned_dir,
    })?;

    Ok(SimulateSingleOutcome {
        data: published.data,
        disposition: published.disposition,
        calls_used: u64::from(calls_used),
        saw_unknown,
        published_report_path: Some(published.published_report_path),
        #[cfg(unix)]
        published_file: Some(published.published_file),
    })
}

pub async fn simulate_answer_batch(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
) -> Result<Value> {
    with_confirmed_cleanup(opts.confirm, SIMULATE_CLEANUP_TIMEOUT, async {
        simulate_answer_batch_with_budget_runner_inner(
            config_path,
            config,
            opts,
            execute_native_slot_bounded,
        )
        .await
    })
    .await
}

#[cfg(test)]
pub(super) async fn simulate_answer_batch_with_cleanup_timeout<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
    cleanup_timeout: Duration,
    mut runner: F,
) -> Result<Value>
where
    F: FnMut(NativeRequest, ModelConfig, Duration) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    with_confirmed_cleanup(opts.confirm, cleanup_timeout, async {
        simulate_answer_batch_with_budget_runner_inner(
            config_path,
            config,
            opts,
            |req, model, budget| {
                let fut = budget
                    .remaining_budget()
                    .map(|timeout| runner(req, model, timeout));
                async move {
                    match fut {
                        Some(f) => f.await,
                        None => Ok(not_started_deadline_completion(None)),
                    }
                }
            },
        )
        .await
    })
    .await
}

#[cfg(test)]
pub(super) async fn simulate_answer_batch_with_runner<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
    runner: F,
) -> Result<Value>
where
    F: FnMut(NativeRequest, ModelConfig, Duration) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    let _cleanup_shared = CLEANUP_TEST_LOCK.read().await;
    simulate_answer_batch_with_cleanup_timeout(
        config_path,
        config,
        opts,
        Duration::from_secs(10),
        runner,
    )
    .await
}

async fn simulate_answer_batch_with_budget_runner_inner<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
    mut runner: F,
) -> Result<Value>
where
    F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    ensure!(
        opts.start_epoch <= opts.end_epoch,
        "invalid --epochs range: start ({}) must be <= end ({})",
        opts.start_epoch,
        opts.end_epoch
    );
    let requested_count = opts
        .end_epoch
        .checked_sub(opts.start_epoch)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| anyhow::anyhow!("invalid --epochs range"))?;
    ensure!(
        requested_count <= MAX_SIMULATE_BATCH_EPOCHS as u64,
        "invalid --epochs range: {requested_count} epochs exceeds maximum batch size of {MAX_SIMULATE_BATCH_EPOCHS}"
    );
    // Validate UTF-8 path representability AND pin BOTH child (`<state_dir>/simulations`)
    // and aggregate (`--output` or `<state_dir>/simulations`) directory descriptors UPFRONT
    // before any model calls run, retaining BOTH descriptors across all child epochs.
    let child_report_dir = config.state_dir.join("simulations");
    let child_report_dir_str =
        validate_utf8_path(&child_report_dir, "simulation report directory")?.to_owned();
    let aggregate_output_str = opts
        .output
        .as_deref()
        .map(|p| validate_utf8_path(p, "simulation --output").map(str::to_owned))
        .transpose()?;
    if opts.output.is_some() {
        let _ = validate_report_destination(config_path, config, opts.output.as_deref(), false)?;
    }
    let _ = validate_report_destination(config_path, config, None, false)?;
    let pinned_aggregate_dir = if opts.output.is_some() {
        validate_report_destination(config_path, config, opts.output.as_deref(), opts.confirm)?
    } else {
        None
    };
    let pinned_child_dir = validate_report_destination(config_path, config, None, opts.confirm)?;

    let selection = select_batch_epochs(config_path, config, opts)?;
    let database_id = selection.database_id;
    let matched = selection.matched;
    let skipped_epochs = selection.skipped_epochs;
    let preloaded_guidance = selection.preloaded_guidance;

    if let Some(approved) = opts.max_total_calls {
        ensure!(approved >= 1, "--max-total-calls must be >= 1");
    }
    let make_op_opts =
        |operation_id: i64, confirm: bool, max_total_calls: Option<u64>| SimulateAnswerOptions {
            operation_id,
            pitch_count: opts.pitch_count,
            max_sharpen_rounds: opts.max_sharpen_rounds,
            model: opts.model.clone(),
            pitch_model: opts.pitch_model.clone(),
            sharpen_model: opts.sharpen_model.clone(),
            select_model: opts.select_model.clone(),
            user_guidance_file: opts.user_guidance_file.clone(),
            rubric_file: opts.rubric_file.clone(),
            sharpen_guidance_file: opts.sharpen_guidance_file.clone(),
            select_guidance_file: opts.select_guidance_file.clone(),
            start_from: opts.start_from,
            max_total_calls,
            output: None,
            confirm,
        };

    if !opts.confirm {
        let mut planned_total_calls = 0u64;
        let mut stage_routes = Value::Null;
        let mut previews = Vec::with_capacity(matched.len());
        let mut errors = 0u64;
        let mut first_error: Option<anyhow::Error> = None;
        for (epoch, op_id) in &matched {
            let op_opts = make_op_opts(*op_id, false, None);
            let pin = BatchSelectionPin {
                database_id: database_id.clone(),
                epoch: *epoch,
                preloaded: Some(preloaded_guidance.clone()),
            };
            match simulate_answer_with_budget_runner_in_dir(
                config_path,
                config,
                &op_opts,
                pinned_child_dir.as_ref(),
                Some(&pin),
                &mut runner,
            )
            .await
            {
                Ok(outcome) => {
                    let preview = outcome.data;
                    let calls = preview["planned_max_calls"].as_u64().unwrap_or(0);
                    planned_total_calls = planned_total_calls.saturating_add(calls);
                    if stage_routes.is_null() {
                        stage_routes = preview["stage_routes"].clone();
                    }
                    previews.push(json!({
                        "epoch": epoch,
                        "operation_id": op_id,
                        "status": "ready",
                        "historical_payload_status": preview["historical_payload_status"],
                        "planned_max_calls": calls,
                        "budget_clamped": preview["budget_clamped"].is_object(),
                    }));
                }
                Err(err) => {
                    errors = errors.saturating_add(1);
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                    previews.push(json!({
                        "epoch": epoch,
                        "operation_id": op_id,
                        "status": "reconstruction_error",
                        "planned_max_calls": 0,
                    }));
                }
            }
        }
        if errors as usize == matched.len()
            && let Some(err) = first_error
        {
            return Err(err);
        }
        if let Some(approved) = opts.max_total_calls {
            let allowance = crate::decision::answer_loop::Allowance { approved, spent: 0 };
            ensure!(
                crate::decision::answer_loop::approve(allowance, planned_total_calls, false),
                "planned batch simulation calls ({planned_total_calls}) exceed --max-total-calls ({approved})"
            );
        }
        return Ok(build_batch_dry_run_summary(BatchDryRunSummaryParams {
            opts,
            requested_count,
            matched_count: matched.len(),
            skipped_epochs,
            errors,
            planned_total_calls,
            child_report_dir_str,
            aggregate_output_str,
            stage_routes,
            previews,
        }));
    }

    let child_dir_fd = pinned_child_dir
        .as_ref()
        .context("private simulation child directory descriptor unavailable")?;
    let aggregate_dir_fd = if opts.output.is_some() {
        pinned_aggregate_dir
            .as_ref()
            .context("private simulation aggregate directory descriptor unavailable")?
    } else {
        child_dir_fd
    };
    let started_at = now();
    let batch_started = Instant::now();
    let nonce = new_invocation_id()?;
    let batch_run_id = format!(
        "sim-batch-{}-{}-{}-{}",
        opts.start_epoch,
        opts.end_epoch,
        started_at,
        &sha256_hex(
            format!(
                "{}:{}:{}:{}:{}",
                database_id, opts.start_epoch, opts.end_epoch, started_at, nonce,
            )
            .as_bytes()
        )[..12]
    );

    let mut wins = 0u64;
    let mut losses = 0u64;
    let mut ties = 0u64;
    let mut identical_unassessed = 0u64;
    let mut assessed_comparisons = 0u64;
    let mut undecided = 0u64;
    let mut errors = 0u64;
    let mut naturalness = NaturalnessSummary::default();
    let mut total_calls_used_known = 0u64;
    let mut total_calls_attempted = 0u64;
    let mut epochs_with_unknown_calls_used = 0u64;
    let mut batch_planned_total = 0u64;
    let mut per_op_planned: Vec<u64> = Vec::with_capacity(matched.len());
    if let Some(approved) = opts.max_total_calls {
        for (epoch, op_id) in &matched {
            let preview_opts = make_op_opts(*op_id, false, None);
            let pin = BatchSelectionPin {
                database_id: database_id.clone(),
                epoch: *epoch,
                preloaded: Some(preloaded_guidance.clone()),
            };
            let op_inputs =
                reconstruct_inputs_pinned(config_path, config, &preview_opts, Some(&pin))?;
            let cmp_planned =
                opts.start_from == StartFrom::Fresh && op_inputs.submitted_answer.is_some();
            let op_planned = u64::from(op_inputs.max_calls)
                .checked_add(u64::from(cmp_planned))
                .context("simulation batch planned call count overflow")?;
            batch_planned_total = batch_planned_total
                .checked_add(op_planned)
                .context("simulation batch planned call sum overflow")?;
            per_op_planned.push(op_planned);
        }
        let allowance = crate::decision::answer_loop::Allowance { approved, spent: 0 };
        ensure!(
            crate::decision::answer_loop::approve(allowance, batch_planned_total, false),
            "planned batch simulation calls ({batch_planned_total}) exceed --max-total-calls ({approved})"
        );
    }
    let mut batch_allowance = opts
        .max_total_calls
        .map(|approved| crate::decision::answer_loop::Allowance { approved, spent: 0 });
    let mut runs = Vec::with_capacity(matched.len());
    let mut child_refs: Vec<ChildReportRef> = Vec::with_capacity(matched.len());
    let mut halted_after_unknown = false;
    let mut skipped_after_unknown: usize = 0;
    for (idx, (epoch, op_id)) in matched.iter().enumerate() {
        if halted_after_unknown {
            skipped_after_unknown = skipped_after_unknown.saturating_add(1);
            runs.push(json!({
                "epoch": epoch,
                "operation_id": op_id,
                "verdict": "skipped",
                "assessed_tie": false,
                "identical_unassessed": false,
                "failure_stage": "halted_after_unknown_slot",
                "failed_slot": Value::Null,
                "calls_used": 0,
                "calls_attempted": 0,
                "duration_seconds": 0,
            }));
            continue;
        }
        let op_cap = if let Some(cur) = batch_allowance {
            let planned = per_op_planned[idx];
            ensure!(
                crate::decision::answer_loop::approve(cur, planned, false),
                "remaining batch simulation allowance below operation plan ({planned})"
            );
            Some(planned)
        } else {
            None
        };
        let op_opts = make_op_opts(*op_id, true, op_cap);
        let pin = BatchSelectionPin {
            database_id: database_id.clone(),
            epoch: *epoch,
            preloaded: Some(preloaded_guidance.clone()),
        };
        let epoch_started = Instant::now();
        let attempted_calls = std::sync::atomic::AtomicU64::new(0);
        let res = simulate_answer_with_budget_runner_in_dir(
            config_path,
            config,
            &op_opts,
            Some(child_dir_fd),
            Some(&pin),
            |req, model, budget| {
                attempted_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                runner(req, model, budget)
            },
        )
        .await;
        let epoch_elapsed = epoch_started.elapsed().as_secs();
        let observed_attempts = attempted_calls.load(std::sync::atomic::Ordering::Relaxed);
        total_calls_attempted = total_calls_attempted.saturating_add(observed_attempts);
        let (charged_for_batch, child_unknown) = match &res {
            Ok(outcome) => (outcome.calls_used, outcome.saw_unknown),
            Err(err) => {
                if let Some(pub_err) = err.downcast_ref::<ReportPublicationError>() {
                    (pub_err.calls_used, pub_err.saw_unknown)
                } else {
                    (observed_attempts, observed_attempts > 0)
                }
            }
        };
        if let Some(cur) = batch_allowance.as_mut() {
            cur.spent = cur.spent.saturating_add(charged_for_batch);
        }
        if child_unknown {
            halted_after_unknown = true;
        }
        match res {
            Ok(outcome) => {
                let res = outcome.data;
                let calls = res["calls_used"].as_u64().unwrap_or(0);
                total_calls_used_known = total_calls_used_known.saturating_add(calls);
                let run_index = runs.len();
                #[cfg(unix)]
                if let (Some(report_path), Some(filename), Some(published_file)) = (
                    outcome.published_report_path,
                    res["published_filename"].as_str(),
                    outcome.published_file,
                ) {
                    child_refs.push(ChildReportRef {
                        run_index,
                        report_path,
                        filename: filename.to_owned(),
                        published_file,
                    });
                }
                #[cfg(not(unix))]
                if let (Some(report_path), Some(filename)) = (
                    outcome.published_report_path,
                    res["published_filename"].as_str(),
                ) {
                    child_refs.push(ChildReportRef {
                        run_index,
                        report_path,
                        filename: filename.to_owned(),
                    });
                }
                match outcome.disposition {
                    SimulateRunDisposition::ExecutionRefused { failure_stage } => {
                        errors = errors.saturating_add(1);
                        let mut run_entry = json!({
                            "epoch": epoch,
                            "operation_id": op_id,
                            "run_id": res["run_id"],
                            "report_path": res["report_path"],
                            "report_path_verified": res["report_path_verified"],
                            "report_locator_status": res["report_locator_status"],
                            "report_published": res["report_published"],
                            "report_durability_confirmed": res["report_durability_confirmed"],
                            "published_filename": res["published_filename"],
                            "verdict": "error",
                            "assessed_tie": false,
                            "identical_unassessed": false,
                            "failure_stage": failure_stage,
                            "failed_slot": res["failed_slot"],
                            "stop_reason": res["stop_reason"],
                            "calls_used": calls,
                            "calls_attempted": observed_attempts,
                            "duration_seconds": res["duration_seconds"],
                        });
                        if let Some(pub_err) = res.get("publication_error")
                            && pub_err.is_string()
                        {
                            run_entry["publication_error"] = pub_err.clone();
                        }
                        runs.push(run_entry);
                    }
                    SimulateRunDisposition::Completed => {
                        let preferred = res
                            .pointer("/simulated_local_comparison/preferred")
                            .and_then(Value::as_str);
                        let comparison_basis = res
                            .pointer("/simulated_local_comparison/basis")
                            .and_then(Value::as_str);
                        let eligibility_assessed = res
                            .pointer("/simulated_local_comparison/eligibility_assessed")
                            .and_then(Value::as_bool);
                        if eligibility_assessed == Some(true) {
                            assessed_comparisons = assessed_comparisons.saturating_add(1);
                        }
                        let is_identical_shortcut = eligibility_assessed == Some(false)
                            && comparison_basis == Some("identical_to_historical_baseline");
                        let mut run_assessed_tie = false;
                        let mut run_identical_unassessed = false;
                        let verdict = match preferred {
                            Some("simulated_winner") => {
                                wins = wins.saturating_add(1);
                                "win"
                            }
                            Some(
                                "historical_submitted"
                                | "historical_possibly_sent"
                                | "historical_prepared",
                            ) => {
                                losses = losses.saturating_add(1);
                                "loss"
                            }
                            Some("tie") => {
                                ties = ties.saturating_add(1);
                                if is_identical_shortcut {
                                    identical_unassessed = identical_unassessed.saturating_add(1);
                                    run_identical_unassessed = true;
                                } else if eligibility_assessed == Some(true) {
                                    run_assessed_tie = true;
                                }
                                "tie"
                            }
                            _ => {
                                undecided = undecided.saturating_add(1);
                                "undecided"
                            }
                        };
                        let generation_requested_route = if res["stage_routes"]["pitch"].is_object()
                        {
                            res["stage_routes"]["pitch"].clone()
                        } else {
                            res["stage_routes"]["sharpen"].clone()
                        };
                        let comparison_requested_route = res
                            .pointer("/simulated_local_comparison/requested_route")
                            .cloned()
                            .unwrap_or(Value::Null);
                        let comparison_observed_route = res
                            .pointer("/simulated_local_comparison/observed_route")
                            .cloned()
                            .unwrap_or(Value::Null);
                        let wn = &res["winner_naturalness"];
                        naturalness.record(wn);
                        runs.push(json!({
                            "epoch": epoch,
                            "operation_id": op_id,
                            "run_id": res["run_id"],
                            "report_path": res["report_path"],
                            "report_path_verified": res["report_path_verified"],
                            "report_locator_status": res["report_locator_status"],
                            "published_filename": res["published_filename"],
                            "verdict": verdict,
                            "assessed_tie": run_assessed_tie,
                            "identical_unassessed": run_identical_unassessed,
                            "preferred": preferred,
                            "comparison_basis": comparison_basis,
                            "eligibility_assessed": eligibility_assessed,
                            "failed_slot": res["failed_slot"],
                            "stop_reason": res["stop_reason"],
                            "calls_used": calls,
                            "calls_attempted": observed_attempts,
                            "duration_seconds": res["duration_seconds"],
                            "winner_slot_id": res["winner_slot_id"],
                            "winner_naturalness": wn,
                            "generation_requested_route": generation_requested_route,
                            "comparison_requested_route": comparison_requested_route,
                            "comparison_observed_route": comparison_observed_route,
                        }));
                    }
                }
            }
            Err(err) => {
                errors = errors.saturating_add(1);
                if let Some(pub_err) = err.downcast_ref::<ReportPublicationError>() {
                    total_calls_used_known =
                        total_calls_used_known.saturating_add(pub_err.calls_used);
                    runs.push(json!({
                        "epoch": epoch,
                        "operation_id": op_id,
                        "verdict": "error",
                        "assessed_tie": false,
                        "identical_unassessed": false,
                        "failure_stage": "report_publication_failed",
                        "failed_slot": pub_err.failed_slot,
                        "calls_used": pub_err.calls_used,
                        "calls_attempted": observed_attempts,
                        "duration_seconds": pub_err.duration_seconds,
                    }));
                } else {
                    let failure_stage = if observed_attempts == 0 {
                        "reconstruction_failed"
                    } else {
                        epochs_with_unknown_calls_used =
                            epochs_with_unknown_calls_used.saturating_add(1);
                        "execution_or_report_failed"
                    };
                    runs.push(json!({
                        "epoch": epoch,
                        "operation_id": op_id,
                        "verdict": "error",
                        "assessed_tie": false,
                        "identical_unassessed": false,
                        "failure_stage": failure_stage,
                        "failed_slot": Value::Null,
                        "calls_used": if observed_attempts == 0 { json!(0) } else { Value::Null },
                        "calls_attempted": observed_attempts,
                        "duration_seconds": epoch_elapsed,
                    }));
                }
            }
        }
    }

    let total_duration_seconds = batch_started.elapsed().as_secs();
    publish_batch_summary(BatchSummaryParams {
        opts,
        batch_run_id: &batch_run_id,
        child_report_dir: &child_report_dir,
        child_report_dir_str: &child_report_dir_str,
        child_dir_fd,
        aggregate_dir_fd,
        requested_count,
        matched_count: matched.len(),
        skipped_epochs,
        halted_after_unknown,
        skipped_after_unknown,
        wins,
        losses,
        ties,
        identical_unassessed,
        assessed_comparisons,
        undecided,
        errors,
        naturalness,
        batch_planned_total,
        total_calls_used_known,
        total_calls_attempted,
        epochs_with_unknown_calls_used,
        total_duration_seconds,
        runs,
        child_refs: &child_refs,
    })
}
