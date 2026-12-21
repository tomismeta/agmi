//! Private, read-only historical AnswerLoop simulator (`agmi simulate answer`).
//!
//! Strictly opens the production journal via `Store::read_only`, has zero
//! MinePOA submit transport, never writes to production `state.sqlite3` or
//! config, and writes private `0o600` reports only when `--confirm` is passed.

mod reconstruct;
mod report;
mod runner;
#[cfg(test)]
mod tests;

pub use report::ReportDestinationError;
pub use runner::{simulate_answer, simulate_answer_batch};

use crate::config::ModelConfig;
use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Hard ceiling on epochs simulated in one `agmi simulate answer --epochs` batch.
pub const MAX_SIMULATE_BATCH_EPOCHS: usize = 20;

/// Parse `--epochs` accepting either `START-END` (inclusive) or a single `EPOCH`,
/// bounded to at most `MAX_SIMULATE_BATCH_EPOCHS` epochs.
pub fn parse_epoch_range(raw: &str) -> Result<(u64, u64)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("invalid --epochs value; expected START-END (e.g. 150-160)");
    }
    let (start, end) = if let Some((a, b)) = trimmed.split_once('-') {
        ensure!(
            !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit()),
            "invalid --epochs range; expected non-negative integers START-END (e.g. 150-160)"
        );
        let start: u64 = a
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid --epochs start value"))?;
        let end: u64 = b
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid --epochs end value"))?;
        (start, end)
    } else {
        ensure!(
            trimmed.bytes().all(|c| c.is_ascii_digit()),
            "invalid --epochs value; expected START-END (e.g. 150-160)"
        );
        let ep: u64 = trimmed
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid --epochs value"))?;
        (ep, ep)
    };
    ensure!(
        start <= end,
        "invalid --epochs range: start ({start}) must be <= end ({end})"
    );
    ensure!(
        end <= i64::MAX as u64,
        "invalid --epochs range: end ({end}) exceeds supported range (max {})",
        i64::MAX
    );
    let count = end
        .checked_sub(start)
        .and_then(|diff| diff.checked_add(1))
        .ok_or_else(|| anyhow::anyhow!("invalid --epochs range: span overflow"))?;
    ensure!(
        count <= MAX_SIMULATE_BATCH_EPOCHS as u64,
        "invalid --epochs range: {count} epochs exceeds maximum batch size of {MAX_SIMULATE_BATCH_EPOCHS}"
    );
    Ok((start, end))
}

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

#[derive(Clone, Copy, Debug)]
pub(super) struct SimulateRunConfig<'a> {
    pub(super) pitch_count: Option<u32>,
    pub(super) max_sharpen_rounds: Option<u32>,
    pub(super) model: Option<&'a str>,
    pub(super) pitch_model: Option<&'a str>,
    pub(super) sharpen_model: Option<&'a str>,
    pub(super) select_model: Option<&'a str>,
    pub(super) user_guidance_file: Option<&'a Path>,
    pub(super) rubric_file: Option<&'a Path>,
    pub(super) sharpen_guidance_file: Option<&'a Path>,
    pub(super) select_guidance_file: Option<&'a Path>,
    pub(super) start_from: StartFrom,
    pub(super) max_total_calls: Option<u64>,
    pub(super) output: Option<&'a Path>,
    pub(super) confirm: bool,
}

impl SimulateRunConfig<'_> {
    pub(super) const fn for_child(self, confirm: bool, max_total_calls: Option<u64>) -> Self {
        Self {
            output: None,
            confirm,
            max_total_calls,
            ..self
        }
    }
}

macro_rules! define_simulate_options {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $(pub $head_field:ident: $head_ty:ty,)+
        }
    ) => {
        $(#[$meta])*
        pub struct $name {
            $(pub $head_field: $head_ty,)+
            pub pitch_count: Option<u32>,
            pub max_sharpen_rounds: Option<u32>,
            pub model: Option<String>,
            pub pitch_model: Option<String>,
            pub sharpen_model: Option<String>,
            pub select_model: Option<String>,
            pub user_guidance_file: Option<PathBuf>,
            pub rubric_file: Option<PathBuf>,
            pub sharpen_guidance_file: Option<PathBuf>,
            pub select_guidance_file: Option<PathBuf>,
            pub start_from: StartFrom,
            pub max_total_calls: Option<u64>,
            pub output: Option<PathBuf>,
            pub confirm: bool,
        }

        impl $name {
            pub(super) fn run_config(&self) -> SimulateRunConfig<'_> {
                SimulateRunConfig {
                    pitch_count: self.pitch_count,
                    max_sharpen_rounds: self.max_sharpen_rounds,
                    model: self.model.as_deref(),
                    pitch_model: self.pitch_model.as_deref(),
                    sharpen_model: self.sharpen_model.as_deref(),
                    select_model: self.select_model.as_deref(),
                    user_guidance_file: self.user_guidance_file.as_deref(),
                    rubric_file: self.rubric_file.as_deref(),
                    sharpen_guidance_file: self.sharpen_guidance_file.as_deref(),
                    select_guidance_file: self.select_guidance_file.as_deref(),
                    start_from: self.start_from,
                    max_total_calls: self.max_total_calls,
                    output: self.output.as_deref(),
                    confirm: self.confirm,
                }
            }
        }
    };
}

define_simulate_options! {
    #[derive(Clone, Debug)]
    pub struct SimulateAnswerOptions {
        pub operation_id: i64,
    }
}

define_simulate_options! {
    #[derive(Clone, Debug)]
    pub struct SimulateAnswerBatchOptions {
        pub start_epoch: u64,
        pub end_epoch: u64,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SimulateFailureStage {
    InsufficientBudgetForSharpen,
    RunDeadlineReachedBeforeLiveExecution,
    NoLiveExecutionAttempted,
    NativePrelaunchRefused,
    NativeExecutionUnknown,
    SelectPrelaunchRefused,
    SelectArtifactInvalid,
    RunDeadlineReachedBeforeComparison,
    SharpenArtifactInvalid,
    NoValidCandidate,
    NativeExecutionAborted,
    ComparisonPrelaunchRefused,
    ComparisonExecutionUnknown,
    ComparisonArtifactInvalid,
    ReportDurabilityUnconfirmed,
}

impl SimulateFailureStage {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::InsufficientBudgetForSharpen => "insufficient_budget_for_sharpen",
            Self::RunDeadlineReachedBeforeLiveExecution => {
                "run_deadline_reached_before_live_execution"
            }
            Self::NoLiveExecutionAttempted => "no_live_execution_attempted",
            Self::NativePrelaunchRefused => "native_prelaunch_refused",
            Self::NativeExecutionUnknown => "native_execution_unknown",
            Self::SelectPrelaunchRefused => "select_prelaunch_refused",
            Self::SelectArtifactInvalid => "select_artifact_invalid",
            Self::RunDeadlineReachedBeforeComparison => "run_deadline_reached_before_comparison",
            Self::SharpenArtifactInvalid => "sharpen_artifact_invalid",
            Self::NoValidCandidate => "no_valid_candidate",
            Self::NativeExecutionAborted => "native_execution_aborted",
            Self::ComparisonPrelaunchRefused => "comparison_prelaunch_refused",
            Self::ComparisonExecutionUnknown => "comparison_execution_unknown",
            Self::ComparisonArtifactInvalid => "comparison_artifact_invalid",
            Self::ReportDurabilityUnconfirmed => "report_durability_unconfirmed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SimulateRunDisposition {
    /// Native execution ran and produced a valid candidate (comparison may be win/loss/tie/undecided).
    Completed,
    /// Native execution refused or aborted before producing a valid candidate or comparison verdict.
    ExecutionRefused { failure_stage: SimulateFailureStage },
}

pub(super) fn route_summary(model: &ModelConfig) -> Value {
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
