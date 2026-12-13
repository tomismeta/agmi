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

pub use runner::{simulate_answer, simulate_answer_batch};

use crate::config::ModelConfig;
use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::path::PathBuf;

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

#[derive(Clone, Debug)]
pub struct SimulateAnswerOptions {
    pub operation_id: i64,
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

#[derive(Clone, Debug)]
pub struct SimulateAnswerBatchOptions {
    pub start_epoch: u64,
    pub end_epoch: u64,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SimulateRunDisposition {
    /// Native execution ran and produced a valid candidate (comparison may be win/loss/tie/undecided).
    Completed,
    /// Native execution refused or aborted before producing a valid candidate or comparison verdict.
    ExecutionRefused { failure_stage: &'static str },
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    crate::fs_util::sha256_hex(bytes)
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
