//! Single-epoch and sequential batch AnswerLoop simulation execution, upfront
//! `--max-total-calls` allowance budgeting, `StartFrom::Fresh`/`Submitted` orchestration,
//! slot execution, and conservation halt logic.

use super::reconstruct::{
    BatchEpochSelection, BatchSelectionPin, ReconstructedInputs, reconstruct_inputs_pinned,
    select_batch_epochs, validate_simulation_tasks,
};
use super::report::{
    BatchDryRunSummaryParams, BatchSummaryParams, ChildReportRef, ComparisonVerdict,
    NaturalnessSummary, ReportPublicationError, SingleReportParams, SlotTelemetry, TelemetryStage,
    build_batch_dry_run_summary, build_single_preview_bundle, classify_comparison,
    extract_failed_slot, publish_batch_summary, publish_single_report, validate_report_destination,
    validate_utf8_path,
};
use super::{
    MAX_SIMULATE_BATCH_EPOCHS, SimulateAnswerBatchOptions, SimulateAnswerOptions,
    SimulateFailureStage, SimulateRunConfig, SimulateRunDisposition, StartFrom, route_summary,
};
use crate::answerloop::{
    FrozenPlan, LoopDirective, ObservedSlot, PresentationOrder, SelectVerdict, SlotDecision,
    SlotExecution, SlotOutcome, Stage, StopReason, deterministic_presentation_order,
    next_directive,
};
use crate::capability::LaneId;
use crate::config::{Config, ModelConfig};
use crate::fs_util::sha256_hex;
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

    fn effective_deadline_seconds(self) -> Option<u64> {
        let remaining = self.remaining_budget()?;
        let max_secs = self
            .slot_timeout
            .as_secs()
            .saturating_add(u64::from(self.slot_timeout.subsec_nanos() != 0));
        let secs = remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() != 0));
        Some(secs.min(max_secs))
    }

    fn effective_deadline_for_completion(
        self,
        inference_spawned_at: Option<i64>,
        entry_budget_seconds: u64,
    ) -> u64 {
        let Some(spawned_at) = inference_spawned_at else {
            return entry_budget_seconds;
        };
        let max_secs = self
            .slot_timeout
            .as_secs()
            .saturating_add(u64::from(self.slot_timeout.subsec_nanos() != 0));
        let launch_secs = self.run_deadline_at.saturating_sub(spawned_at).max(0) as u64;
        launch_secs.min(max_secs)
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
        diagnostics: Default::default(),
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

pub(super) struct CountedSlotResult {
    pub(super) comp: NativeCompletion,
    pub(super) exec: SlotExecution,
    pub(super) outcome: SlotOutcome,
    pub(super) elapsed_seconds: Option<u64>,
    pub(super) effective_deadline_seconds: Option<u64>,
}

fn not_started_from_task_error(err: anyhow::Error) -> Result<CountedSlotResult> {
    let comp = crate::solver::contract::not_started_completion_from_error(&err).ok_or(err)?;
    Ok(CountedSlotResult {
        comp,
        exec: SlotExecution::NotStarted,
        outcome: SlotOutcome::NotStarted,
        elapsed_seconds: None,
        effective_deadline_seconds: None,
    })
}

pub(super) async fn run_counted_slot_timed<F, Fut>(
    allowance: &mut Option<crate::decision::answer_loop::Allowance>,
    calls_used: &mut u32,
    runner: &mut F,
    req: NativeRequest,
    model: ModelConfig,
    budget: SlotBudget,
) -> Result<CountedSlotResult>
where
    F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    let Some(entry_budget_seconds) = budget.effective_deadline_seconds() else {
        return Ok(CountedSlotResult {
            comp: not_started_deadline_completion(None),
            exec: SlotExecution::NotStarted,
            outcome: SlotOutcome::NotStarted,
            elapsed_seconds: Some(0),
            effective_deadline_seconds: Some(0),
        });
    };
    if let Some(cur) = *allowance {
        *allowance = Some(
            crate::decision::answer_loop::debit(cur)
                .context("approved simulation call allowance exhausted")?,
        );
    }
    let slot_started = Instant::now();
    let comp = runner(req, model, budget).await?;
    let elapsed_seconds = slot_started.elapsed().as_secs();
    let effective_deadline_seconds = budget.effective_deadline_for_completion(
        comp.evidence.inference_spawned_at,
        entry_budget_seconds,
    );
    let exec = map_execution(comp.evidence.execution);
    let outcome = map_outcome(comp.evidence.outcome);
    if exec == SlotExecution::NotStarted {
        if let Some(cur) = allowance.as_mut() {
            cur.spent = cur.spent.saturating_sub(1);
        }
    } else if matches!(exec, SlotExecution::Completed | SlotExecution::Unknown) {
        *calls_used = calls_used.saturating_add(1);
    }
    Ok(CountedSlotResult {
        comp,
        exec,
        outcome,
        elapsed_seconds: Some(elapsed_seconds),
        effective_deadline_seconds: Some(effective_deadline_seconds),
    })
}

#[cfg(test)]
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
    let res = run_counted_slot_timed(allowance, calls_used, runner, req, model, budget).await?;
    Ok((res.comp, res.exec, res.outcome))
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
            SingleRunTarget {
                operation_id: opts.operation_id,
                run_cfg: opts.run_config(),
                pinned_dir_override: None,
                selection_pin: None,
            },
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
            SingleRunTarget {
                operation_id: opts.operation_id,
                run_cfg: opts.run_config(),
                pinned_dir_override: None,
                selection_pin: None,
            },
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

struct SingleRunTarget<'a> {
    operation_id: i64,
    run_cfg: SimulateRunConfig<'a>,
    pinned_dir_override: Option<&'a std::fs::File>,
    selection_pin: Option<&'a BatchSelectionPin>,
}

struct PreparedSingleRun {
    owned_pinned_dir: Option<std::fs::File>,
    inputs: ReconstructedInputs,
    planned_total_calls: u64,
    effective_limits: Value,
    budget_clamped: Option<Value>,
    preview: Value,
}

fn prepare_single_run(
    config_path: &Path,
    config: &Config,
    target: &SingleRunTarget<'_>,
) -> Result<PreparedSingleRun> {
    let owned_pinned_dir = if target.pinned_dir_override.is_some() {
        None
    } else {
        validate_report_destination(
            config_path,
            config,
            target.run_cfg.output,
            target.run_cfg.confirm,
        )
        .context(super::ReportDestinationError)?
    };
    let inputs = reconstruct_inputs_pinned(
        config_path,
        config,
        target.operation_id,
        target.run_cfg,
        target.selection_pin,
    )?;
    validate_simulation_tasks(&inputs, target.run_cfg.start_from)?;
    let comparison_planned =
        target.run_cfg.start_from == StartFrom::Fresh && inputs.submitted_answer.is_some();
    let planned_total_calls = u64::from(inputs.max_calls)
        .checked_add(u64::from(comparison_planned))
        .context("simulation planned call count overflow")?;
    if let Some(approved) = target.run_cfg.max_total_calls {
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
    let (effective_limits, budget_clamped, preview) = build_single_preview_bundle(
        &inputs,
        target.run_cfg,
        comparison_planned,
        planned_total_calls,
    );
    Ok(PreparedSingleRun {
        owned_pinned_dir,
        inputs,
        planned_total_calls,
        effective_limits,
        budget_clamped,
        preview,
    })
}

struct EvaluatedDraft {
    reason: String,
    draft_text: Option<String>,
    decision: Option<SlotDecision>,
    observed_route: Option<Value>,
}

struct SelectSlotDirective {
    slot_index: u32,
    round: u32,
    incumbent_slot_id: i64,
    challenger_slot_id: i64,
    presentation_order: PresentationOrder,
}

struct ComparisonOutcome {
    comparison: Value,
    native_execution: Option<NativeExecution>,
    slot_telemetry: Option<SlotTelemetry>,
    artifact_failed: bool,
}

struct SingleRunState<'a> {
    inputs: &'a ReconstructedInputs,
    run_cfg: SimulateRunConfig<'a>,
    started_instant: Instant,
    run_id: String,
    slot_budget: SlotBudget,
    plan: FrozenPlan,
    observed_slots: Vec<ObservedSlot>,
    drafts: HashMap<i64, String>,
    select_critiques: HashMap<i64, crate::answerloop::SelectCritiqueSnapshot>,
    slot_reports: Vec<Value>,
    live_slot_telemetry: Vec<SlotTelemetry>,
    next_slot_id: i64,
    calls_used: u32,
    allowance: Option<crate::decision::answer_loop::Allowance>,
}

impl<'a> SingleRunState<'a> {
    fn new(inputs: &'a ReconstructedInputs, run_cfg: SimulateRunConfig<'a>) -> Result<Self> {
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
                    run_cfg.start_from.as_str(),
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
        let plan_max_calls = if run_cfg.start_from == StartFrom::Submitted {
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
        let allowance = run_cfg
            .max_total_calls
            .map(|approved| crate::decision::answer_loop::Allowance { approved, spent: 0 });
        let mut state = Self {
            inputs,
            run_cfg,
            started_instant,
            run_id,
            slot_budget,
            plan,
            observed_slots: Vec::new(),
            drafts: HashMap::new(),
            select_critiques: HashMap::new(),
            slot_reports: Vec::new(),
            live_slot_telemetry: Vec::new(),
            next_slot_id: 1,
            calls_used: 0,
            allowance,
        };
        if run_cfg.start_from == StartFrom::Submitted {
            state.seed_submitted_incumbent();
        }
        Ok(state)
    }

    fn seed_submitted_incumbent(&mut self) {
        let submitted = self
            .inputs
            .submitted_answer
            .clone()
            .expect("validated submitted answer");
        let slot_id = self.next_slot_id;
        let digest = sha256_hex(submitted.as_bytes());
        self.drafts.insert(slot_id, submitted.clone());
        self.observed_slots.push(ObservedSlot {
            id: slot_id,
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
            answer_digest: Some(digest.clone()),
            incumbent_disqualified: false,
            challenger_disqualified: false,
        });
        self.slot_reports.push(json!({
            "slot_id": slot_id,
            "slot_index": 0,
            "stage": "submitted_seed",
            "round": 0,
            "execution": "seeded",
            "outcome": "captured",
            "decision": "candidate_valid",
            "reason_code": "historical_submitted_seed",
            "observed_route": Value::Null,
            "draft_digest": digest,
            "draft_answer": submitted,
        }));
        self.next_slot_id += 1;
    }

    fn evaluate_draft_completion(
        &mut self,
        stage: Stage,
        slot_id: i64,
        comp: NativeCompletion,
        exec: SlotExecution,
        inc_digest: Option<&str>,
    ) -> EvaluatedDraft {
        let mut reason = comp.evidence.reason_code.as_str().to_owned();
        let mut draft_text: Option<String> = None;
        let mut fallback_run_id: Option<String> = None;
        let mut decision = None;
        if let Ok(NativeArtifact::Answer(ans)) = comp.result {
            let res = ans.into_result();
            fallback_run_id = Some(res.run_id);
            if let Some(text) = res.answer {
                let digest = sha256_hex(text.as_bytes());
                if let Some(rejection) = crate::answerloop::candidate_rejection_reason(
                    stage,
                    &digest,
                    inc_digest,
                    &self.observed_slots,
                ) {
                    decision = Some(SlotDecision::CandidateInvalid);
                    reason = rejection.into();
                } else {
                    decision = Some(SlotDecision::CandidateValid);
                    self.drafts.insert(slot_id, text.clone());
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
        EvaluatedDraft {
            reason,
            draft_text,
            decision,
            observed_route,
        }
    }

    async fn execute_pitch_slot<F, Fut>(&mut self, slot_index: u32, runner: &mut F) -> Result<()>
    where
        F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
        Fut: Future<Output = Result<NativeCompletion>>,
    {
        let slot_id = self.next_slot_id;
        self.next_slot_id += 1;
        let slot = match AnswerTask::new_answerloop_pitch(SolverRequest {
            id: format!("{}-s{slot_index}", self.run_id),
            kind: LaneId::Answer,
            epoch: self.inputs.epoch,
            words: self.inputs.words.clone(),
            min_chars: self.inputs.min_chars,
            max_chars: self.inputs.max_chars,
            assignment: None,
            candidate: None,
            history: self.inputs.history.clone(),
            guidance: self.inputs.user_guidance.clone(),
            core_guidance: self.inputs.core_guidance.clone(),
            candidate_author: None,
            author_history: None,
        }) {
            Ok(task) => {
                run_counted_slot_timed(
                    &mut self.allowance,
                    &mut self.calls_used,
                    runner,
                    NativeRequest::Answer(task),
                    self.inputs.pitch_model.clone(),
                    self.slot_budget,
                )
                .await?
            }
            Err(err) => not_started_from_task_error(err)?,
        };
        let inc_digest = crate::answerloop::derive_incumbent(&self.observed_slots)
            .and_then(|id| self.drafts.get(&id))
            .map(|inc| sha256_hex(inc.as_bytes()));
        let eval = self.evaluate_draft_completion(
            Stage::Pitch,
            slot_id,
            slot.comp,
            slot.exec,
            inc_digest.as_deref(),
        );
        let draft_digest = eval.draft_text.as_deref().map(|s| sha256_hex(s.as_bytes()));
        self.observed_slots.push(ObservedSlot {
            id: slot_id,
            slot_index,
            stage: Stage::Pitch,
            round: 0,
            parent_slot_id: None,
            incumbent_slot_id: None,
            challenger_slot_id: None,
            launch_at: (slot.exec != SlotExecution::NotStarted).then(now),
            execution: slot.exec,
            outcome: slot.outcome,
            decision: eval.decision,
            answer_digest: draft_digest.clone(),
            incumbent_disqualified: false,
            challenger_disqualified: false,
        });
        self.live_slot_telemetry.push(SlotTelemetry {
            slot_index,
            stage: TelemetryStage::Pitch,
            execution: slot.exec,
            outcome: slot.outcome,
            decision: eval.decision,
            reason_code: Some(eval.reason.clone()),
            elapsed_seconds: slot.elapsed_seconds,
            effective_deadline_seconds: slot.effective_deadline_seconds,
        });
        let draft_naturalness = eval.draft_text.as_deref().map(|t| {
            crate::answerloop::analyze_answer_naturalness(
                t,
                &self.inputs.words,
                &self.inputs.history,
            )
        });
        self.slot_reports.push(json!({
            "slot_id": slot_id,
            "slot_index": slot_index,
            "stage": "pitch",
            "round": 0,
            "requested_route": route_summary(&self.inputs.pitch_model),
            "observed_route": eval.observed_route,
            "execution": slot.exec.as_str(),
            "outcome": slot.outcome.as_str(),
            "decision": eval.decision.map(SlotDecision::as_str),
            "reason_code": eval.reason,
            "draft_digest": draft_digest,
            "draft_answer": eval.draft_text,
            "naturalness": draft_naturalness,
        }));
        Ok(())
    }

    async fn execute_sharpen_slot<F, Fut>(
        &mut self,
        slot_index: u32,
        round: u32,
        parent_slot_id: i64,
        runner: &mut F,
    ) -> Result<()>
    where
        F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
        Fut: Future<Output = Result<NativeCompletion>>,
    {
        let slot_id = self.next_slot_id;
        self.next_slot_id += 1;
        let incumbent_draft = self
            .drafts
            .get(&parent_slot_id)
            .context("missing incumbent draft for sharpen")?
            .clone();
        let incumbent_lint = crate::answerloop::analyze_answer_naturalness(
            &incumbent_draft,
            &self.inputs.words,
            &self.inputs.history,
        );
        let (critique_context, critique_truncated) =
            crate::answerloop::format_sharpen_critique_checked(
                self.select_critiques.get(&parent_slot_id),
                &incumbent_lint,
            );
        let slot = match SharpenTask::new(SharpenRequest {
            id: format!("{}-s{slot_index}", self.run_id),
            epoch: self.inputs.epoch,
            words: self.inputs.words.clone(),
            min_chars: self.inputs.min_chars,
            max_chars: self.inputs.max_chars,
            history: self.inputs.history.clone(),
            incumbent_draft: incumbent_draft.clone(),
            round,
            rubric: self.inputs.rubric.clone(),
            guidance: self.inputs.user_guidance.clone(),
            core_guidance: self.inputs.core_guidance.clone(),
            sharpen_guidance: self.inputs.sharpen_guidance.clone(),
            critique_context,
        }) {
            Ok(task) => {
                run_counted_slot_timed(
                    &mut self.allowance,
                    &mut self.calls_used,
                    runner,
                    NativeRequest::Sharpen(task),
                    self.inputs.sharpen_model.clone(),
                    self.slot_budget,
                )
                .await?
            }
            Err(err) => not_started_from_task_error(err)?,
        };
        let inc_digest = sha256_hex(incumbent_draft.as_bytes());
        let eval = self.evaluate_draft_completion(
            Stage::Sharpen,
            slot_id,
            slot.comp,
            slot.exec,
            Some(&inc_digest),
        );
        let draft_digest = eval.draft_text.as_deref().map(|s| sha256_hex(s.as_bytes()));
        self.observed_slots.push(ObservedSlot {
            id: slot_id,
            slot_index,
            stage: Stage::Sharpen,
            round,
            parent_slot_id: Some(parent_slot_id),
            incumbent_slot_id: Some(parent_slot_id),
            challenger_slot_id: None,
            launch_at: (slot.exec != SlotExecution::NotStarted).then(now),
            execution: slot.exec,
            outcome: slot.outcome,
            decision: eval.decision,
            answer_digest: draft_digest.clone(),
            incumbent_disqualified: false,
            challenger_disqualified: false,
        });
        self.live_slot_telemetry.push(SlotTelemetry {
            slot_index,
            stage: TelemetryStage::Sharpen,
            execution: slot.exec,
            outcome: slot.outcome,
            decision: eval.decision,
            reason_code: Some(eval.reason.clone()),
            elapsed_seconds: slot.elapsed_seconds,
            effective_deadline_seconds: slot.effective_deadline_seconds,
        });
        let draft_naturalness = eval.draft_text.as_deref().map(|t| {
            crate::answerloop::analyze_answer_naturalness(
                t,
                &self.inputs.words,
                &self.inputs.history,
            )
        });
        self.slot_reports.push(json!({
            "slot_id": slot_id,
            "slot_index": slot_index,
            "stage": "sharpen",
            "round": round,
            "parent_slot_id": parent_slot_id,
            "requested_route": route_summary(&self.inputs.sharpen_model),
            "observed_route": eval.observed_route,
            "execution": slot.exec.as_str(),
            "outcome": slot.outcome.as_str(),
            "decision": eval.decision.map(SlotDecision::as_str),
            "reason_code": eval.reason,
            "draft_digest": draft_digest,
            "draft_answer": eval.draft_text,
            "naturalness": draft_naturalness,
            "critique_truncated": critique_truncated,
        }));
        Ok(())
    }

    async fn execute_select_slot<F, Fut>(
        &mut self,
        directive: SelectSlotDirective,
        runner: &mut F,
    ) -> Result<Option<(Option<i64>, StopReason)>>
    where
        F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
        Fut: Future<Output = Result<NativeCompletion>>,
    {
        let SelectSlotDirective {
            slot_index,
            round,
            incumbent_slot_id,
            challenger_slot_id,
            presentation_order,
        } = directive;
        let slot_id = self.next_slot_id;
        self.next_slot_id += 1;
        let inc_text = self
            .drafts
            .get(&incumbent_slot_id)
            .context("missing incumbent draft for select")?
            .clone();
        let chal_text = self
            .drafts
            .get(&challenger_slot_id)
            .context("missing challenger draft for select")?
            .clone();
        let (candidate_a, candidate_b) = match presentation_order {
            PresentationOrder::IncumbentFirst => (inc_text, chal_text),
            PresentationOrder::ChallengerFirst => (chal_text, inc_text),
        };
        let require_strict_upgrade = crate::answerloop::challenger_requires_strict_upgrade(
            &self.observed_slots,
            challenger_slot_id,
        );
        let slot = match SelectTask::new(SelectRequest {
            id: format!("{}-s{slot_index}", self.run_id),
            epoch: self.inputs.epoch,
            words: self.inputs.words.clone(),
            min_chars: self.inputs.min_chars,
            max_chars: self.inputs.max_chars,
            history: self.inputs.history.clone(),
            candidate_a,
            candidate_b,
            rubric: self.inputs.rubric.clone(),
            guidance: self.inputs.user_guidance.clone(),
            core_guidance: self.inputs.core_guidance.clone(),
            select_guidance: self.inputs.select_guidance.clone(),
        }) {
            Ok(task) => {
                run_counted_slot_timed(
                    &mut self.allowance,
                    &mut self.calls_used,
                    runner,
                    NativeRequest::Select(task),
                    self.inputs.select_model.clone(),
                    self.slot_budget,
                )
                .await?
            }
            Err(err) => not_started_from_task_error(err)?,
        };
        let mut fallback_run_id: Option<String> = None;
        let (decision, reason, rationale, grades, inc_disq, chal_disq) = match slot.comp.result {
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
                self.select_critiques.insert(
                    incumbent_slot_id,
                    crate::answerloop::SelectCritiqueSnapshot::from_verdict(
                        verdict,
                        &sel.rationale,
                        presentation_order,
                        true,
                    ),
                );
                self.select_critiques.insert(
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
                let err_code = if slot.comp.result.is_ok() {
                    NativeReasonCode::NativeArtifactInvalid.as_str()
                } else {
                    slot.comp.evidence.reason_code.as_str()
                }
                .to_owned();
                let dec = if slot.exec == SlotExecution::NotStarted
                    || slot.exec == SlotExecution::Completed
                {
                    SlotDecision::KeepIncumbent
                } else {
                    SlotDecision::NoDecision
                };
                (Some(dec), err_code, None, None, false, false)
            }
        };
        let observed_route = crate::solver::contract::observed_route_value(
            &slot.comp.evidence.reported,
            fallback_run_id.as_deref(),
        );
        self.observed_slots.push(ObservedSlot {
            id: slot_id,
            slot_index,
            stage: Stage::Select,
            round,
            parent_slot_id: None,
            incumbent_slot_id: Some(incumbent_slot_id),
            challenger_slot_id: Some(challenger_slot_id),
            launch_at: (slot.exec != SlotExecution::NotStarted).then(now),
            execution: slot.exec,
            outcome: slot.outcome,
            decision,
            answer_digest: None,
            incumbent_disqualified: inc_disq,
            challenger_disqualified: chal_disq,
        });
        self.live_slot_telemetry.push(SlotTelemetry {
            slot_index,
            stage: TelemetryStage::Select,
            execution: slot.exec,
            outcome: slot.outcome,
            decision,
            reason_code: Some(reason.clone()),
            elapsed_seconds: slot.elapsed_seconds,
            effective_deadline_seconds: slot.effective_deadline_seconds,
        });
        let mut slot_report = json!({
            "slot_id": slot_id,
            "slot_index": slot_index,
            "stage": "select",
            "round": round,
            "incumbent_slot_id": incumbent_slot_id,
            "challenger_slot_id": challenger_slot_id,
            "presentation_order": presentation_order.as_str(),
            "requested_route": route_summary(&self.inputs.select_model),
            "observed_route": observed_route,
            "execution": slot.exec.as_str(),
            "outcome": slot.outcome.as_str(),
            "decision": decision.map(SlotDecision::as_str),
            "reason_code": reason,
            "rubric_verdict": grades,
            "select_rationale": rationale,
        });
        if let Some(detail) = slot.comp.evidence.select_failure {
            slot_report["select_failure"] = json!(detail.as_str());
        }
        self.slot_reports.push(slot_report);
        // In `--start-from submitted`, an invalid completed Select makes the run's
        // refusal (`select_artifact_invalid`) irrevocable; stop immediately after
        // recording and charging this terminal slot instead of spending doomed calls
        // on subsequent rounds.
        if self.run_cfg.start_from == StartFrom::Submitted
            && slot.exec == SlotExecution::Completed
            && slot.outcome == SlotOutcome::Invalid
        {
            return Ok(Some((
                crate::answerloop::derive_incumbent(&self.observed_slots),
                StopReason::Invalidated,
            )));
        }
        Ok(None)
    }

    async fn run_answer_loop<F, Fut>(&mut self, runner: &mut F) -> Result<(Option<i64>, StopReason)>
    where
        F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
        Fut: Future<Output = Result<NativeCompletion>>,
    {
        loop {
            let remaining_budget = self.inputs.max_calls.saturating_sub(self.calls_used);
            let effective_now =
                if tokio::time::Instant::now() >= self.slot_budget.run_deadline_instant {
                    now().max(self.slot_budget.run_deadline_at)
                } else {
                    now()
                };
            match next_directive(
                &self.plan,
                &self.observed_slots,
                u64::from(remaining_budget),
                effective_now,
            ) {
                LoopDirective::Wait => bail!("unexpected Wait in sequential simulator"),
                LoopDirective::CommitWinner {
                    slot_id,
                    stop_reason,
                } => return Ok((Some(slot_id), stop_reason)),
                LoopDirective::CloseNoWinner { stop_reason } => return Ok((None, stop_reason)),
                LoopDirective::RunPitch { slot_index, .. } => {
                    self.execute_pitch_slot(slot_index, runner).await?;
                }
                LoopDirective::RunSharpen {
                    slot_index,
                    round,
                    parent_slot_id,
                } => {
                    self.execute_sharpen_slot(slot_index, round, parent_slot_id, runner)
                        .await?;
                }
                LoopDirective::RunSelect {
                    slot_index,
                    round,
                    incumbent_slot_id,
                    challenger_slot_id,
                    presentation_order,
                } => {
                    if let Some(early_stop) = self
                        .execute_select_slot(
                            SelectSlotDirective {
                                slot_index,
                                round,
                                incumbent_slot_id,
                                challenger_slot_id,
                                presentation_order,
                            },
                            runner,
                        )
                        .await?
                    {
                        return Ok(early_stop);
                    }
                }
            }
        }
    }

    async fn run_local_comparison<F, Fut>(
        &mut self,
        stop_reason: StopReason,
        winner_answer: Option<&str>,
        runner: &mut F,
    ) -> Result<ComparisonOutcome>
    where
        F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
        Fut: Future<Output = Result<NativeCompletion>>,
    {
        if self.run_cfg.start_from != StartFrom::Fresh {
            return Ok(ComparisonOutcome {
                comparison: Value::Null,
                native_execution: None,
                slot_telemetry: None,
                artifact_failed: false,
            });
        }
        let (Some(submitted), Some(sim_winner)) =
            (self.inputs.submitted_answer.as_deref(), winner_answer)
        else {
            return Ok(ComparisonOutcome {
                comparison: Value::Null,
                native_execution: None,
                slot_telemetry: None,
                artifact_failed: false,
            });
        };
        if submitted == sim_winner {
            return Ok(ComparisonOutcome {
                comparison: json!({
                    "official_grade": false,
                    "eligibility_assessed": false,
                    "historical_payload_status": self.inputs.payload_status.as_str(),
                    "basis": "identical_to_historical_baseline",
                    "note": "identical text; semantic rule eligibility was not independently assessed",
                    "preferred": "tie",
                    "decision": "keep_incumbent",
                    "reason_code": "tie_equivalent",
                }),
                native_execution: None,
                slot_telemetry: None,
                artifact_failed: false,
            });
        }
        if matches!(
            stop_reason,
            StopReason::IncumbentKeptAfterSlotUnknown | StopReason::AbortedUnknown
        ) || self
            .observed_slots
            .iter()
            .any(|s| s.execution == SlotExecution::Unknown)
        {
            return Ok(ComparisonOutcome {
                comparison: json!({
                    "official_grade": false,
                    "eligibility_assessed": false,
                    "historical_payload_status": self.inputs.payload_status.as_str(),
                    "basis": "skipped_after_unknown_slot",
                    "preferred": "undecided",
                }),
                native_execution: None,
                slot_telemetry: None,
                artifact_failed: false,
            });
        }
        if tokio::time::Instant::now() >= self.slot_budget.run_deadline_instant
            || now() >= self.slot_budget.run_deadline_at
        {
            return Ok(ComparisonOutcome {
                comparison: json!({
                    "official_grade": false,
                    "eligibility_assessed": false,
                    "historical_payload_status": self.inputs.payload_status.as_str(),
                    "basis": "skipped_run_deadline_reached",
                    "preferred": "undecided",
                }),
                native_execution: None,
                slot_telemetry: None,
                artifact_failed: false,
            });
        }
        let cmp_slot_index = self.observed_slots.len() as u32;
        let order = deterministic_presentation_order(
            &self.inputs.database_id,
            self.inputs.operation_id,
            cmp_slot_index,
        );
        let (candidate_a, candidate_b) = match order {
            PresentationOrder::IncumbentFirst => (submitted.to_owned(), sim_winner.to_owned()),
            PresentationOrder::ChallengerFirst => (sim_winner.to_owned(), submitted.to_owned()),
        };
        let slot = match SelectTask::new(SelectRequest {
            id: format!("{}-cmp", self.run_id),
            epoch: self.inputs.epoch,
            words: self.inputs.words.clone(),
            min_chars: self.inputs.min_chars,
            max_chars: self.inputs.max_chars,
            history: self.inputs.history.clone(),
            candidate_a,
            candidate_b,
            rubric: self.inputs.rubric.clone(),
            guidance: self.inputs.user_guidance.clone(),
            core_guidance: self.inputs.core_guidance.clone(),
            select_guidance: self.inputs.select_guidance.clone(),
        }) {
            Ok(task) => {
                run_counted_slot_timed(
                    &mut self.allowance,
                    &mut self.calls_used,
                    runner,
                    NativeRequest::Select(task),
                    self.inputs.select_model.clone(),
                    self.slot_budget,
                )
                .await?
            }
            Err(err) => not_started_from_task_error(err)?,
        };
        let native_execution = Some(slot.comp.evidence.execution);
        match slot.comp.result {
            Ok(NativeArtifact::Select(sel)) => {
                let observed_route = crate::solver::contract::observed_route_value(
                    &slot.comp.evidence.reported,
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
                } else {
                    match dec {
                        SlotDecision::PromoteChallenger => "simulated_winner",
                        SlotDecision::KeepIncumbent if rsn == "incumbent_kept_tie" => "tie",
                        SlotDecision::KeepIncumbent => self.inputs.payload_status.baseline_label(),
                        SlotDecision::NoDecision => "no_decision",
                        _ => "undecided",
                    }
                };
                Ok(ComparisonOutcome {
                    comparison: json!({
                        "official_grade": false,
                        "eligibility_assessed": true,
                        "historical_payload_status": self.inputs.payload_status.as_str(),
                        "presentation_order": order.as_str(),
                        "requested_route": route_summary(&self.inputs.select_model),
                        "observed_route": observed_route,
                        "preferred": preferred,
                        "execution": slot.exec.as_str(),
                        "decision": dec.as_str(),
                        "reason_code": rsn,
                        "grade_a": sel.grade_a,
                        "grade_b": sel.grade_b,
                        "preserves_rules_a": sel.preserves_rules_a,
                        "preserves_rules_b": sel.preserves_rules_b,
                        "rationale": sel.rationale,
                    }),
                    native_execution,
                    slot_telemetry: Some(SlotTelemetry {
                        slot_index: cmp_slot_index,
                        stage: TelemetryStage::ComparisonSelect,
                        execution: slot.exec,
                        outcome: slot.outcome,
                        decision: Some(dec),
                        reason_code: Some(rsn.to_owned()),
                        elapsed_seconds: slot.elapsed_seconds,
                        effective_deadline_seconds: slot.effective_deadline_seconds,
                    }),
                    artifact_failed: false,
                })
            }
            _ => {
                let cmp_reason = if slot.comp.result.is_ok() {
                    NativeReasonCode::NativeArtifactInvalid.as_str()
                } else {
                    slot.comp.evidence.reason_code.as_str()
                };
                let observed_route = crate::solver::contract::observed_route_value(
                    &slot.comp.evidence.reported,
                    None,
                );
                let mut cmp_report = json!({
                    "official_grade": false,
                    "eligibility_assessed": false,
                    "historical_payload_status": self.inputs.payload_status.as_str(),
                    "presentation_order": order.as_str(),
                    "requested_route": route_summary(&self.inputs.select_model),
                    "observed_route": observed_route,
                    "preferred": "undecided",
                    "execution": slot.exec.as_str(),
                    "reason_code": cmp_reason,
                });
                if let Some(detail) = slot.comp.evidence.select_failure {
                    cmp_report["select_failure"] = json!(detail.as_str());
                }
                Ok(ComparisonOutcome {
                    comparison: cmp_report,
                    native_execution,
                    slot_telemetry: Some(SlotTelemetry {
                        slot_index: cmp_slot_index,
                        stage: TelemetryStage::ComparisonSelect,
                        execution: slot.exec,
                        outcome: slot.outcome,
                        decision: None,
                        reason_code: Some(cmp_reason.to_owned()),
                        elapsed_seconds: slot.elapsed_seconds,
                        effective_deadline_seconds: slot.effective_deadline_seconds,
                    }),
                    artifact_failed: true,
                })
            }
        }
    }
}

/// Inspect live native slots separately from any historical submitted seed (slot 0 in
/// `--start-from submitted` mode) so retained baselines from zero live attempts,
/// all-`NotStarted` refusals, unknown-only execution, invalid in-loop Select/Sharpen
/// artifacts, or uncompared aborts NEVER report `Completed` or count as a simulated
/// epoch, while preserving legitimate completed comparisons that chose to keep the
/// incumbent (`Stage::Select` with `Completed` + `Captured`).
fn classify_single_disposition(
    start_from: StartFrom,
    observed_slots: &[ObservedSlot],
    stop_reason: StopReason,
    winner_slot_id: Option<i64>,
    comparison: &ComparisonOutcome,
) -> SimulateRunDisposition {
    let live_slots = if start_from == StartFrom::Submitted {
        observed_slots.get(1..).unwrap_or(&[])
    } else {
        observed_slots
    };
    let all_live_not_started = !live_slots.is_empty()
        && live_slots
            .iter()
            .all(|s| s.execution == SlotExecution::NotStarted);
    let submitted_seed_no_live_attempt =
        start_from == StartFrom::Submitted && live_slots.is_empty();
    let submitted_seed_no_completed_live = start_from == StartFrom::Submitted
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
    let submitted_seed_failure = if start_from == StartFrom::Submitted {
        if matches!(stop_reason, StopReason::PrelaunchStoppedSelect)
            || live_slots
                .iter()
                .any(|s| s.stage == Stage::Select && s.execution == SlotExecution::NotStarted)
        {
            Some(SimulateFailureStage::SelectPrelaunchRefused)
        } else if matches!(stop_reason, StopReason::IncumbentKeptAfterSlotUnknown)
            || live_slots
                .iter()
                .any(|s| s.execution == SlotExecution::Unknown)
        {
            Some(SimulateFailureStage::NativeExecutionUnknown)
        } else if live_slots.iter().any(|s| {
            s.stage == Stage::Select
                && s.execution == SlotExecution::Completed
                && s.outcome == SlotOutcome::Invalid
        }) {
            Some(SimulateFailureStage::SelectArtifactInvalid)
        } else if winner_slot_id == Some(1) && !submitted_seed_has_captured_select {
            if matches!(stop_reason, StopReason::DeadlineReachedWithIncumbent) {
                Some(SimulateFailureStage::RunDeadlineReachedBeforeComparison)
            } else if live_slots.iter().any(|s| {
                s.stage == Stage::Sharpen
                    && s.execution == SlotExecution::Completed
                    && s.outcome == SlotOutcome::Invalid
            }) {
                Some(SimulateFailureStage::SharpenArtifactInvalid)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    if submitted_seed_no_live_attempt {
        let failure_stage = match stop_reason {
            StopReason::BudgetHeadroomExhausted => {
                SimulateFailureStage::InsufficientBudgetForSharpen
            }
            StopReason::DeadlineReachedWithIncumbent | StopReason::AbortedDeadline => {
                SimulateFailureStage::RunDeadlineReachedBeforeLiveExecution
            }
            _ => SimulateFailureStage::NoLiveExecutionAttempted,
        };
        SimulateRunDisposition::ExecutionRefused { failure_stage }
    } else if all_live_not_started {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::NativePrelaunchRefused,
        }
    } else if submitted_seed_no_completed_live {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::NativeExecutionUnknown,
        }
    } else if let Some(failure_stage) = submitted_seed_failure {
        SimulateRunDisposition::ExecutionRefused { failure_stage }
    } else if winner_slot_id.is_none() {
        let failure_stage = if matches!(stop_reason, StopReason::AbortedPrelaunch) {
            SimulateFailureStage::NativePrelaunchRefused
        } else if matches!(stop_reason, StopReason::NoValidCandidate) {
            SimulateFailureStage::NoValidCandidate
        } else {
            SimulateFailureStage::NativeExecutionAborted
        };
        SimulateRunDisposition::ExecutionRefused { failure_stage }
    } else if matches!(
        comparison.native_execution,
        Some(NativeExecution::NotStarted)
    ) {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::ComparisonPrelaunchRefused,
        }
    } else if matches!(comparison.native_execution, Some(NativeExecution::Unknown)) {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::ComparisonExecutionUnknown,
        }
    } else if comparison.artifact_failed {
        SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::ComparisonArtifactInvalid,
        }
    } else {
        SimulateRunDisposition::Completed
    }
}

async fn simulate_answer_with_budget_runner_in_dir<F, Fut>(
    config_path: &Path,
    config: &Config,
    target: SingleRunTarget<'_>,
    mut runner: F,
) -> Result<SimulateSingleOutcome>
where
    F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    let prepared = prepare_single_run(config_path, config, &target)?;

    if !target.run_cfg.confirm {
        let mut out = prepared.preview;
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

    let mut state = SingleRunState::new(&prepared.inputs, target.run_cfg)?;
    let (winner_slot_id, stop_reason) = state.run_answer_loop(&mut runner).await?;
    let winner_slot_id =
        winner_slot_id.filter(|id| crate::answerloop::winner_eligible(&state.observed_slots, *id));
    let winner_answer = winner_slot_id.and_then(|id| state.drafts.get(&id).cloned());
    let comparison = state
        .run_local_comparison(stop_reason, winner_answer.as_deref(), &mut runner)
        .await?;
    let disposition = classify_single_disposition(
        target.run_cfg.start_from,
        &state.observed_slots,
        stop_reason,
        winner_slot_id,
        &comparison,
    );
    let saw_unknown = state
        .observed_slots
        .iter()
        .any(|s| s.execution == SlotExecution::Unknown)
        || comparison.native_execution == Some(NativeExecution::Unknown);
    let failed_slot = extract_failed_slot(
        &state.live_slot_telemetry,
        comparison.slot_telemetry.as_ref(),
        stop_reason,
        disposition,
        state.plan.slot_timeout_seconds,
    );
    let pinned_dir = target
        .pinned_dir_override
        .or(prepared.owned_pinned_dir.as_ref())
        .context("private simulation report directory descriptor unavailable")?;
    let duration_seconds = state.started_instant.elapsed().as_secs();
    let published = publish_single_report(SingleReportParams {
        config,
        run_cfg: target.run_cfg,
        inputs: &prepared.inputs,
        run_id: &state.run_id,
        effective_limits: prepared.effective_limits,
        budget_clamped: prepared.budget_clamped,
        disposition,
        stop_reason,
        planned_total_calls: prepared.planned_total_calls,
        calls_used: state.calls_used,
        duration_seconds,
        winner_slot_id,
        winner_answer,
        simulated_local_comparison: comparison.comparison,
        slot_reports: state.slot_reports,
        failed_slot,
        saw_unknown,
        pinned_dir,
    })?;

    Ok(SimulateSingleOutcome {
        data: published.data,
        disposition: published.disposition,
        calls_used: u64::from(state.calls_used),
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

struct PinnedBatchDirs {
    requested_count: u64,
    child_report_dir: PathBuf,
    child_report_dir_str: String,
    aggregate_output_str: Option<String>,
    pinned_child_dir: Option<std::fs::File>,
    pinned_aggregate_dir: Option<std::fs::File>,
}

fn validate_and_pin_batch_dirs(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
) -> Result<PinnedBatchDirs> {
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
    pin_batch_dirs(config_path, config, opts, requested_count)
        .context(super::ReportDestinationError)
}

fn pin_batch_dirs(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
    requested_count: u64,
) -> Result<PinnedBatchDirs> {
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
    Ok(PinnedBatchDirs {
        requested_count,
        child_report_dir,
        child_report_dir_str,
        aggregate_output_str,
        pinned_child_dir,
        pinned_aggregate_dir,
    })
}

async fn run_batch_dry_run<F, Fut>(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
    dirs: PinnedBatchDirs,
    selection: BatchEpochSelection,
    runner: &mut F,
) -> Result<Value>
where
    F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    let child_cfg = opts.run_config().for_child(false, None);
    let mut planned_total_calls = 0u64;
    let mut stage_routes = Value::Null;
    let mut previews = Vec::with_capacity(selection.matched.len());
    let mut errors = 0u64;
    let mut first_error: Option<anyhow::Error> = None;
    for (epoch, op_id) in &selection.matched {
        let pin = BatchSelectionPin {
            database_id: selection.database_id.clone(),
            epoch: *epoch,
            preloaded: Some(selection.preloaded_guidance.clone()),
        };
        match simulate_answer_with_budget_runner_in_dir(
            config_path,
            config,
            SingleRunTarget {
                operation_id: *op_id,
                run_cfg: child_cfg,
                pinned_dir_override: dirs.pinned_child_dir.as_ref(),
                selection_pin: Some(&pin),
            },
            &mut *runner,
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
    if errors as usize == selection.matched.len()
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
    Ok(build_batch_dry_run_summary(BatchDryRunSummaryParams {
        opts,
        requested_count: dirs.requested_count,
        matched_count: selection.matched.len(),
        skipped_epochs: selection.skipped_epochs,
        errors,
        planned_total_calls,
        child_report_dir_str: dirs.child_report_dir_str,
        aggregate_output_str: dirs.aggregate_output_str,
        stage_routes,
        previews,
    }))
}

struct BatchAllowancePlan {
    planned_total: u64,
    per_op_planned: Vec<u64>,
    allowance: Option<crate::decision::answer_loop::Allowance>,
}

fn plan_batch_allowance(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerBatchOptions,
    selection: &BatchEpochSelection,
) -> Result<BatchAllowancePlan> {
    let Some(approved) = opts.max_total_calls else {
        return Ok(BatchAllowancePlan {
            planned_total: 0,
            per_op_planned: Vec::new(),
            allowance: None,
        });
    };
    let preview_cfg = opts.run_config().for_child(false, None);
    let mut planned_total = 0u64;
    let mut per_op_planned = Vec::with_capacity(selection.matched.len());
    for (epoch, op_id) in &selection.matched {
        let pin = BatchSelectionPin {
            database_id: selection.database_id.clone(),
            epoch: *epoch,
            preloaded: Some(selection.preloaded_guidance.clone()),
        };
        let op_inputs =
            reconstruct_inputs_pinned(config_path, config, *op_id, preview_cfg, Some(&pin))?;
        let cmp_planned =
            opts.start_from == StartFrom::Fresh && op_inputs.submitted_answer.is_some();
        let op_planned = u64::from(op_inputs.max_calls)
            .checked_add(u64::from(cmp_planned))
            .context("simulation batch planned call count overflow")?;
        planned_total = planned_total
            .checked_add(op_planned)
            .context("simulation batch planned call sum overflow")?;
        per_op_planned.push(op_planned);
    }
    let allowance = crate::decision::answer_loop::Allowance { approved, spent: 0 };
    ensure!(
        crate::decision::answer_loop::approve(allowance, planned_total, false),
        "planned batch simulation calls ({planned_total}) exceed --max-total-calls ({approved})"
    );
    Ok(BatchAllowancePlan {
        planned_total,
        per_op_planned,
        allowance: Some(allowance),
    })
}

struct BatchAccumulator {
    wins: u64,
    losses: u64,
    ties: u64,
    identical_unassessed: u64,
    assessed_comparisons: u64,
    undecided: u64,
    errors: u64,
    naturalness: NaturalnessSummary,
    total_calls_used_known: u64,
    total_calls_attempted: u64,
    epochs_with_unknown_calls_used: u64,
    runs: Vec<Value>,
    child_refs: Vec<ChildReportRef>,
    halted_after_unknown: bool,
    skipped_after_unknown: usize,
}

impl BatchAccumulator {
    fn with_capacity(matched_len: usize) -> Self {
        Self {
            wins: 0,
            losses: 0,
            ties: 0,
            identical_unassessed: 0,
            assessed_comparisons: 0,
            undecided: 0,
            errors: 0,
            naturalness: NaturalnessSummary::default(),
            total_calls_used_known: 0,
            total_calls_attempted: 0,
            epochs_with_unknown_calls_used: 0,
            runs: Vec::with_capacity(matched_len),
            child_refs: Vec::with_capacity(matched_len),
            halted_after_unknown: false,
            skipped_after_unknown: 0,
        }
    }

    fn record_skipped_after_unknown(&mut self, epoch: u64, op_id: i64) {
        self.skipped_after_unknown = self.skipped_after_unknown.saturating_add(1);
        self.runs.push(json!({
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
    }

    fn record_child_outcome(
        &mut self,
        epoch: u64,
        op_id: i64,
        outcome: SimulateSingleOutcome,
        observed_attempts: u64,
    ) {
        let res = outcome.data;
        let calls = res["calls_used"].as_u64().unwrap_or(0);
        self.total_calls_used_known = self.total_calls_used_known.saturating_add(calls);
        let run_index = self.runs.len();
        #[cfg(unix)]
        if let (Some(report_path), Some(filename), Some(published_file)) = (
            outcome.published_report_path,
            res["published_filename"].as_str(),
            outcome.published_file,
        ) {
            self.child_refs.push(ChildReportRef {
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
            self.child_refs.push(ChildReportRef {
                run_index,
                report_path,
                filename: filename.to_owned(),
            });
        }
        match outcome.disposition {
            SimulateRunDisposition::ExecutionRefused { failure_stage } => {
                self.errors = self.errors.saturating_add(1);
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
                    "failure_stage": failure_stage.as_str(),
                    "failed_slot": res["failed_slot"],
                    "stop_reason": res["stop_reason"],
                    "calls_used": calls,
                    "calls_attempted": observed_attempts,
                    "duration_seconds": res["duration_seconds"],
                });
                if let Some(qt) = res.get("quality_telemetry").filter(|v| v.is_object()) {
                    run_entry["quality_telemetry"] = qt.clone();
                }
                if let Some(pub_err) = res.get("publication_error")
                    && pub_err.is_string()
                {
                    run_entry["publication_error"] = pub_err.clone();
                }
                self.runs.push(run_entry);
            }
            SimulateRunDisposition::Completed => {
                let cmp = classify_comparison(&res["simulated_local_comparison"]);
                if cmp.eligibility_assessed == Some(true) {
                    self.assessed_comparisons = self.assessed_comparisons.saturating_add(1);
                }
                match cmp.verdict {
                    ComparisonVerdict::Win => {
                        self.wins = self.wins.saturating_add(1);
                    }
                    ComparisonVerdict::Loss => {
                        self.losses = self.losses.saturating_add(1);
                    }
                    ComparisonVerdict::Tie => {
                        self.ties = self.ties.saturating_add(1);
                        if cmp.identical_unassessed {
                            self.identical_unassessed = self.identical_unassessed.saturating_add(1);
                        }
                    }
                    ComparisonVerdict::Undecided => {
                        self.undecided = self.undecided.saturating_add(1);
                    }
                }
                let generation_requested_route = if res["stage_routes"]["pitch"].is_object() {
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
                self.naturalness.record(wn);
                let mut run_entry = json!({
                    "epoch": epoch,
                    "operation_id": op_id,
                    "run_id": res["run_id"],
                    "report_path": res["report_path"],
                    "report_path_verified": res["report_path_verified"],
                    "report_locator_status": res["report_locator_status"],
                    "published_filename": res["published_filename"],
                    "verdict": cmp.verdict.as_str(),
                    "assessed_tie": cmp.assessed_tie,
                    "identical_unassessed": cmp.identical_unassessed,
                    "preferred": cmp.preferred,
                    "comparison_basis": cmp.basis,
                    "eligibility_assessed": cmp.eligibility_assessed,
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
                });
                if let Some(qt) = res.get("quality_telemetry").filter(|v| v.is_object()) {
                    run_entry["quality_telemetry"] = qt.clone();
                }
                self.runs.push(run_entry);
            }
        }
    }

    fn record_child_error(
        &mut self,
        epoch: u64,
        op_id: i64,
        err: &anyhow::Error,
        observed_attempts: u64,
        epoch_elapsed: u64,
    ) {
        self.errors = self.errors.saturating_add(1);
        if let Some(pub_err) = err.downcast_ref::<ReportPublicationError>() {
            self.total_calls_used_known = self
                .total_calls_used_known
                .saturating_add(pub_err.calls_used);
            self.runs.push(json!({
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
                self.epochs_with_unknown_calls_used =
                    self.epochs_with_unknown_calls_used.saturating_add(1);
                "execution_or_report_failed"
            };
            self.runs.push(json!({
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

struct BatchExecEnv<'a> {
    config_path: &'a Path,
    config: &'a Config,
    opts: &'a SimulateAnswerBatchOptions,
    selection: &'a BatchEpochSelection,
    child_dir_fd: &'a std::fs::File,
}

async fn execute_batch_epochs<F, Fut>(
    env: &BatchExecEnv<'_>,
    allowance_plan: &mut BatchAllowancePlan,
    runner: &mut F,
) -> Result<BatchAccumulator>
where
    F: FnMut(NativeRequest, ModelConfig, SlotBudget) -> Fut,
    Fut: Future<Output = Result<NativeCompletion>>,
{
    let base_cfg = env.opts.run_config();
    let mut acc = BatchAccumulator::with_capacity(env.selection.matched.len());
    for (idx, (epoch, op_id)) in env.selection.matched.iter().enumerate() {
        if acc.halted_after_unknown {
            acc.record_skipped_after_unknown(*epoch, *op_id);
            continue;
        }
        let op_cap = if let Some(cur) = allowance_plan.allowance {
            let planned = allowance_plan.per_op_planned[idx];
            ensure!(
                crate::decision::answer_loop::approve(cur, planned, false),
                "remaining batch simulation allowance below operation plan ({planned})"
            );
            Some(planned)
        } else {
            None
        };
        let pin = BatchSelectionPin {
            database_id: env.selection.database_id.clone(),
            epoch: *epoch,
            preloaded: Some(env.selection.preloaded_guidance.clone()),
        };
        let epoch_started = Instant::now();
        let attempted_calls = std::sync::atomic::AtomicU64::new(0);
        let res = simulate_answer_with_budget_runner_in_dir(
            env.config_path,
            env.config,
            SingleRunTarget {
                operation_id: *op_id,
                run_cfg: base_cfg.for_child(true, op_cap),
                pinned_dir_override: Some(env.child_dir_fd),
                selection_pin: Some(&pin),
            },
            |req, model, budget| {
                attempted_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                runner(req, model, budget)
            },
        )
        .await;
        let epoch_elapsed = epoch_started.elapsed().as_secs();
        let observed_attempts = attempted_calls.load(std::sync::atomic::Ordering::Relaxed);
        acc.total_calls_attempted = acc.total_calls_attempted.saturating_add(observed_attempts);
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
        if let Some(cur) = allowance_plan.allowance.as_mut() {
            cur.spent = cur.spent.saturating_add(charged_for_batch);
        }
        if child_unknown {
            acc.halted_after_unknown = true;
        }
        match res {
            Ok(outcome) => acc.record_child_outcome(*epoch, *op_id, outcome, observed_attempts),
            Err(err) => {
                acc.record_child_error(*epoch, *op_id, &err, observed_attempts, epoch_elapsed)
            }
        }
    }
    Ok(acc)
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
    let dirs = validate_and_pin_batch_dirs(config_path, config, opts)?;
    let selection = select_batch_epochs(config_path, config, opts)?;
    if let Some(approved) = opts.max_total_calls {
        ensure!(approved >= 1, "--max-total-calls must be >= 1");
    }

    if !opts.confirm {
        return run_batch_dry_run(config_path, config, opts, dirs, selection, &mut runner).await;
    }

    let child_dir_fd = dirs
        .pinned_child_dir
        .as_ref()
        .context("private simulation child directory descriptor unavailable")?;
    let aggregate_dir_fd = if opts.output.is_some() {
        dirs.pinned_aggregate_dir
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
                selection.database_id, opts.start_epoch, opts.end_epoch, started_at, nonce,
            )
            .as_bytes()
        )[..12]
    );

    let mut allowance_plan = plan_batch_allowance(config_path, config, opts, &selection)?;
    let env = BatchExecEnv {
        config_path,
        config,
        opts,
        selection: &selection,
        child_dir_fd,
    };
    let acc = execute_batch_epochs(&env, &mut allowance_plan, &mut runner).await?;
    let total_duration_seconds = batch_started.elapsed().as_secs();

    publish_batch_summary(BatchSummaryParams {
        opts,
        batch_run_id: &batch_run_id,
        child_report_dir: &dirs.child_report_dir,
        child_report_dir_str: &dirs.child_report_dir_str,
        child_dir_fd,
        aggregate_dir_fd,
        requested_count: dirs.requested_count,
        matched_count: selection.matched.len(),
        skipped_epochs: selection.skipped_epochs,
        halted_after_unknown: acc.halted_after_unknown,
        skipped_after_unknown: acc.skipped_after_unknown,
        wins: acc.wins,
        losses: acc.losses,
        ties: acc.ties,
        identical_unassessed: acc.identical_unassessed,
        assessed_comparisons: acc.assessed_comparisons,
        undecided: acc.undecided,
        errors: acc.errors,
        naturalness: acc.naturalness,
        batch_planned_total: allowance_plan.planned_total,
        total_calls_used_known: acc.total_calls_used_known,
        total_calls_attempted: acc.total_calls_attempted,
        epochs_with_unknown_calls_used: acc.epochs_with_unknown_calls_used,
        total_duration_seconds,
        runs: acc.runs,
        child_refs: &acc.child_refs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_accumulator_carries_and_aggregates_quality_telemetry_across_completed_and_refused_children()
     {
        let mut acc = BatchAccumulator::with_capacity(2);
        acc.record_child_outcome(
            100,
            1001,
            SimulateSingleOutcome {
                data: json!({
                    "run_id": "run-100",
                    "report_path": Value::Null,
                    "report_path_verified": false,
                    "report_locator_status": "verified",
                    "published_filename": "run-100.json",
                    "failed_slot": Value::Null,
                    "stop_reason": "plan_completed",
                    "calls_used": 3,
                    "duration_seconds": 12,
                    "winner_slot_id": 1,
                    "winner_naturalness": Value::Null,
                    "stage_routes": { "pitch": {}, "sharpen": {} },
                    "simulated_local_comparison": { "preferred": "simulated", "eligibility_assessed": true },
                    "quality_telemetry": {
                        "select_tie_count": 2,
                        "invalid_slot_count": 1,
                        "lint_tags": ["crammed_all_words_single_sentence", "high_history_overlap"],
                    }
                }),
                disposition: SimulateRunDisposition::Completed,
                calls_used: 3,
                saw_unknown: false,
                published_report_path: None,
                #[cfg(unix)]
                published_file: None,
            },
            3,
        );
        acc.record_child_outcome(
            101,
            1002,
            SimulateSingleOutcome {
                data: json!({
                    "run_id": "run-101",
                    "report_path": Value::Null,
                    "report_path_verified": false,
                    "report_locator_status": "verified",
                    "report_published": true,
                    "report_durability_confirmed": true,
                    "published_filename": "run-101.json",
                    "failed_slot": { "stage": "sharpen", "slot_index": 2 },
                    "stop_reason": "no_valid_candidate",
                    "calls_used": 2,
                    "duration_seconds": 9,
                    "quality_telemetry": {
                        "select_tie_count": 1,
                        "invalid_slot_count": 2,
                        "lint_tags": ["high_history_overlap", "one_word_sentence_triplet"],
                    }
                }),
                disposition: SimulateRunDisposition::ExecutionRefused {
                    failure_stage: SimulateFailureStage::NoValidCandidate,
                },
                calls_used: 2,
                saw_unknown: false,
                published_report_path: None,
                #[cfg(unix)]
                published_file: None,
            },
            2,
        );

        assert_eq!(acc.runs.len(), 2);
        assert_eq!(acc.runs[0]["quality_telemetry"]["select_tie_count"], 2);
        assert_eq!(acc.runs[0]["quality_telemetry"]["invalid_slot_count"], 1);
        assert_eq!(acc.runs[1]["quality_telemetry"]["select_tie_count"], 1);
        assert_eq!(acc.runs[1]["quality_telemetry"]["invalid_slot_count"], 2);

        let agg = super::super::report::aggregate_batch_quality_telemetry(&acc.runs);
        assert_eq!(agg["select_tie_count"], 3);
        assert_eq!(agg["invalid_slot_count"], 3);
        assert_eq!(
            agg["lint_tags"],
            json!([
                "crammed_all_words_single_sentence",
                "high_history_overlap",
                "one_word_sentence_triplet"
            ])
        );
    }
}
