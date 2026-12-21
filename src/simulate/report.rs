//! Private report publication, pinned-directory verification, naturalness lint summary,
//! failed-slot telemetry extraction, and single/batch JSON summary assembly.

use super::reconstruct::ReconstructedInputs;
use super::{
    SimulateAnswerBatchOptions, SimulateFailureStage, SimulateRunConfig, SimulateRunDisposition,
    StartFrom, route_summary,
};
use crate::answerloop::{SlotDecision, SlotExecution, SlotOutcome, StopReason};
use crate::config::Config;
use crate::fs_util::sha256_hex;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct ReportDestinationError;

impl std::fmt::Display for ReportDestinationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cannot prepare the simulation report. Use a private, writable, non-symlink directory you own (0700). Choose a new --output file outside production state or omit --output.")
    }
}

impl std::error::Error for ReportDestinationError {}

fn reserved_target(config_path: &Path, config: &Config, target: &Path) -> bool {
    crate::fs_util::is_reserved_target(
        config_path,
        &config.network.credential_file,
        &config.state_dir,
        target,
    )
}

/// On Unix, open or create `dir` strictly pinned via `mkdirat`/`openat(..., O_NOFOLLOW)`
/// starting from the deepest pre-existing non-private ancestor (stepping up across private
/// user-owned directories left behind by any interrupted creation attempt) and unconditionally
/// `sync_all()` each pinned parent FD across both new creation and `AlreadyExists` retries.
#[cfg(unix)]
fn open_or_create_private_dir_pinned(dir: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let euid = crate::os::account::euid();
    let mut components: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = dir;
    loop {
        match std::fs::symlink_metadata(cur) {
            Ok(meta) => {
                // Always step above `dir` itself (when it has a normal leaf name) AND above
                // any private user-owned directory that an interrupted prior creation may have
                // left unsynced in its parent, so the pinned parent receives `sync_all()`.
                let step_above = cur == dir
                    || (meta.is_dir() && meta.uid() == euid && (meta.mode() & 0o077) == 0);
                if step_above && let Some(name) = cur.file_name() {
                    let parent = match cur.parent() {
                        Some(p) if !p.as_os_str().is_empty() => p,
                        _ => Path::new("."),
                    };
                    if cur != parent {
                        components.push(name.to_os_string());
                        cur = parent;
                        if components.len() < 64 {
                            // Step only above `dir` plus at most one private ancestor so we never
                            // climb across unrelated user home directories.
                            if cur != dir && components.len() >= 2 {
                                break;
                            }
                            continue;
                        }
                    }
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let name = cur.file_name().context(
                    "cannot create private simulation directory without normal path component",
                )?;
                components.push(name.to_os_string());
                cur = match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
            }
            Err(err) => {
                return Err(err).context("cannot inspect simulation parent directory");
            }
        }
    }
    components.reverse();
    let mut base_opts = std::fs::OpenOptions::new();
    base_opts.read(true);
    base_opts.custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC);
    let mut cur_fd = base_opts
        .open(cur)
        .context("cannot open simulation ancestor directory")?;
    for comp in &components {
        if let Err(err) = crate::os::files::mkdirat_mode(&cur_fd, comp, 0o700)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err).context("cannot create private simulation directory");
        }
        cur_fd
            .sync_all()
            .context("cannot sync parent directory for private simulation directory")?;
        cur_fd = crate::os::files::openat_dir_nofollow(&cur_fd, comp)
            .context("simulation directory must be a real non-symlink directory")?;
    }
    Ok(cur_fd)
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
    #[cfg(unix)]
    let file = if create {
        open_or_create_private_dir_pinned(dir)?
    } else {
        match open_checked(dir) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err)
                    .context("simulation directory must be a real non-symlink directory");
            }
        }
    };
    #[cfg(not(unix))]
    let file = match open_checked(dir) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            std::fs::DirBuilder::new()
                .recursive(true)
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
            meta.uid() == crate::os::account::euid() && meta.mode() & 0o077 == 0,
            "simulation directory must be owned by this user and private (0700)"
        );
        if create {
            probe_pinned_dir_writable(&file)?;
        }
    }
    Ok(Some(file))
}

/// Probe effective kernel write+search access on an already-pinned private directory FD
/// BEFORE any model calls run, catching `0500` permissions, `EROFS`, ACLs, and immutable
/// flags without racing pathname resolution.
#[cfg(unix)]
fn probe_pinned_dir_writable(dir_fd: &std::fs::File) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::unix::fs::MetadataExt;

    let meta = dir_fd
        .metadata()
        .context("cannot inspect simulation directory permissions")?;
    ensure!(
        meta.mode() & 0o700 == 0o700,
        "simulation directory must be private and owner-writable (0700)"
    );
    let nonce = crate::solver::new_invocation_id()?;
    let probe_name = format!(".agmi-sim-probe-{}-{}", std::process::id(), &nonce[..12]);
    let probe_file =
        crate::os::files::openat_create_new(dir_fd, OsStr::new(&probe_name), 0o600, false)
            .context("simulation directory is not writable by this user")?;
    drop(probe_file);
    crate::os::files::unlink_in_dir(dir_fd, OsStr::new(&probe_name), false)
        .context("cannot clean up simulation directory write probe")?;
    Ok(())
}

#[cfg(unix)]
fn published_path_matches_file(
    pinned_dir: &std::fs::File,
    report_name: &std::ffi::OsStr,
    report_path: &Path,
    published: &crate::fs_util::PublishedFile,
) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(live_identity) = published.live_identity() else {
        return false;
    };
    let Ok(entry_identity) = crate::os::files::fstatat_identity_nofollow(pinned_dir, report_name)
    else {
        return false;
    };
    if entry_identity != live_identity {
        return false;
    }
    let Ok(path_meta) = std::fs::symlink_metadata(report_path) else {
        return false;
    };
    (path_meta.dev(), path_meta.ino()) == live_identity
}

#[cfg(unix)]
fn pinned_dir_matches_path(pinned_dir: &std::fs::File, dir_path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(fd_meta), Ok(path_meta)) = (pinned_dir.metadata(), std::fs::symlink_metadata(dir_path))
    else {
        return false;
    };
    (fd_meta.dev(), fd_meta.ino()) == (path_meta.dev(), path_meta.ino())
}

/// Open `<state_dir>/simulations` strictly relative to a pinned `state_dir` FD via
/// `openat`/`mkdirat` with `O_NOFOLLOW`, closing any intermediate rename or symlink race.
#[cfg(unix)]
fn open_default_simulations_dir(state_dir: &Path, create: bool) -> Result<Option<std::fs::File>> {
    use std::ffi::OsStr;
    use std::os::unix::fs::MetadataExt;

    let state_fd = open_private_dir(state_dir, false)?
        .context("production state_dir must exist as a private directory (0700)")?;
    if create {
        if let Err(err) =
            crate::os::files::mkdirat_mode(&state_fd, OsStr::new("simulations"), 0o700)
            && err.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(err).context("cannot create private simulation directory");
        }
        state_fd
            .sync_all()
            .context("cannot sync state_dir for private simulation directory")?;
    }
    let file = match crate::os::files::openat_dir_nofollow(&state_fd, OsStr::new("simulations")) {
        Ok(file) => file,
        Err(err) if !create && err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .context("simulation directory must be a real non-symlink private directory");
        }
    };
    let meta = file
        .metadata()
        .context("cannot inspect simulation directory")?;
    ensure!(
        meta.is_dir(),
        "simulation directory must be a real non-symlink directory"
    );
    ensure!(
        meta.uid() == crate::os::account::euid() && meta.mode() & 0o077 == 0,
        "simulation directory must be owned by this user and private (0700)"
    );
    if create {
        probe_pinned_dir_writable(&file)?;
    }
    Ok(Some(file))
}

#[cfg(unix)]
fn verify_pinned_dir_outside_state_dir(dir_fd: &std::fs::File, state_dir: &Path) -> Result<()> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    let state_fd = open_private_dir(state_dir, false)?
        .context("cannot inspect production state_dir to verify simulation output ancestry")?;
    let state_meta = state_fd
        .metadata()
        .context("cannot inspect production state_dir metadata")?;
    let state_id = (state_meta.dev(), state_meta.ino());
    let mut cur_meta = dir_fd
        .metadata()
        .context("cannot inspect pinned simulation directory")?;
    let mut cur_id = (cur_meta.dev(), cur_meta.ino());
    if cur_id == state_id {
        bail!("simulation --output parent cannot reside inside production state_dir");
    }
    let mut cur_owned: Option<std::fs::File> = None;
    for _ in 0..128 {
        let cur = cur_owned
            .as_ref()
            .map_or(dir_fd.as_fd(), std::fs::File::as_fd);
        let parent_file = crate::os::files::openat_parent_dir(cur)
            .map_err(|_| anyhow::anyhow!("cannot verify pinned simulation directory ancestry"))?;
        cur_meta = parent_file
            .metadata()
            .context("cannot inspect ancestor of pinned simulation directory")?;
        let next_id = (cur_meta.dev(), cur_meta.ino());
        if next_id == state_id {
            bail!("simulation --output parent cannot reside inside production state_dir");
        }
        if next_id == cur_id {
            return Ok(());
        }
        cur_id = next_id;
        cur_owned = Some(parent_file);
    }
    bail!("simulation --output directory ancestry exceeded verification depth");
}

#[cfg(unix)]
fn verify_name_absent_in_dir(dir_fd: &std::fs::File, name: &std::ffi::OsStr) -> Result<()> {
    match crate::os::files::fstatat_identity_nofollow(dir_fd, name) {
        Ok(_) => bail!(
            "simulation --output already exists; refusing to replace an existing file or symlink"
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).context("cannot verify simulation --output target absence"),
    }
}

pub(super) fn validate_utf8_path<'a>(path: &'a Path, label: &str) -> Result<&'a str> {
    path.to_str()
        .with_context(|| format!("{label} path must be valid UTF-8"))
}

/// Validate simulation report destination BEFORE dry-run returns or any model calls run.
/// Explicit `--output` must be valid UTF-8, have a normal filename, and never target
/// `config.toml`, `credential_file`, symlinks, existing files, or any path inside `state_dir`.
/// When `create_dir` is true, returns the pinned private parent directory FD so report
/// publication cannot race intermediate directory renames during model execution.
pub(super) fn validate_report_destination(
    config_path: &Path,
    config: &Config,
    output: Option<&Path>,
    create_dir: bool,
) -> Result<Option<std::fs::File>> {
    if let Some(target) = output {
        let target_str = validate_utf8_path(target, "simulation --output")?;
        ensure!(
            !target_str.is_empty()
                && !target_str.ends_with('/')
                && !target_str.ends_with(std::path::MAIN_SEPARATOR),
            "simulation --output must be a regular report filename, not a directory path"
        );
        let raw_last = target_str
            .rsplit(['/', std::path::MAIN_SEPARATOR])
            .next()
            .unwrap_or("");
        ensure!(
            !raw_last.is_empty() && raw_last != "." && raw_last != "..",
            "simulation --output must end with a regular report filename"
        );
        let file_name = target
            .file_name()
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .context("simulation --output must include a regular report filename")?;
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
        let pinned = open_private_dir(parent, create_dir)?;
        #[cfg(unix)]
        if let Some(dir_fd) = pinned.as_ref() {
            verify_pinned_dir_outside_state_dir(dir_fd, &config.state_dir)?;
            verify_name_absent_in_dir(dir_fd, file_name)?;
        }
        let _ = file_name;
        Ok(pinned)
    } else {
        let dir = config.state_dir.join("simulations");
        let _ = validate_utf8_path(&dir, "simulation report directory")?;
        #[cfg(unix)]
        {
            open_default_simulations_dir(&config.state_dir, create_dir)
        }
        #[cfg(not(unix))]
        {
            open_private_dir(&dir, create_dir)
        }
    }
}

#[derive(Debug)]
pub(super) struct ReportPublicationError {
    pub(super) calls_used: u64,
    pub(super) saw_unknown: bool,
    pub(super) duration_seconds: u64,
    pub(super) failed_slot: Value,
    pub(super) detail: String,
}

impl std::fmt::Display for ReportPublicationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for ReportPublicationError {}

pub(super) struct ChildReportRef {
    pub(super) run_index: usize,
    pub(super) report_path: PathBuf,
    pub(super) filename: String,
    #[cfg(unix)]
    pub(super) published_file: crate::fs_util::PublishedFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TelemetryStage {
    Pitch,
    Sharpen,
    Select,
    ComparisonSelect,
}

impl TelemetryStage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pitch => "pitch",
            Self::Sharpen => "sharpen",
            Self::Select => "select",
            Self::ComparisonSelect => "comparison_select",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SlotTelemetry {
    pub(super) slot_index: u32,
    pub(super) stage: TelemetryStage,
    pub(super) execution: SlotExecution,
    pub(super) outcome: SlotOutcome,
    pub(super) decision: Option<SlotDecision>,
    pub(super) reason_code: Option<String>,
    pub(super) elapsed_seconds: Option<u64>,
    pub(super) effective_deadline_seconds: Option<u64>,
}

impl SlotTelemetry {
    fn is_failed(&self) -> bool {
        self.execution != SlotExecution::Completed
            || self.outcome != SlotOutcome::Captured
            || self.decision == Some(SlotDecision::CandidateInvalid)
    }

    fn to_json(&self, timeout_seconds: u64) -> Value {
        let reason = self.reason_code.as_deref().filter(|s| !s.is_empty());
        let mut out = json!({
            "slot_index": self.slot_index,
            "stage": self.stage.as_str(),
            "execution": self.execution.as_str(),
            "outcome": self.outcome.as_str(),
            "reason_code": reason,
            "timeout_seconds": timeout_seconds,
        });
        if let Some(elapsed) = self.elapsed_seconds {
            out["elapsed_seconds"] = json!(elapsed);
        }
        if let Some(effective) = self.effective_deadline_seconds {
            out["effective_deadline_seconds"] = json!(effective);
        }
        out
    }
}

/// Extract the exact triggering failed/timed-out/unknown slot telemetry for a confirmed run,
/// or `Value::Null` when no slot caused failure or early halt. Reports exact observed
/// `execution`/`outcome`/`reason_code` without inventing timeout attribution.
pub(super) fn extract_failed_slot(
    live_slots: &[SlotTelemetry],
    comparison_slot: Option<&SlotTelemetry>,
    stop_reason: StopReason,
    disposition: SimulateRunDisposition,
    slot_timeout_seconds: u64,
) -> Value {
    if let Some(slot) = live_slots
        .iter()
        .rev()
        .find(|s| s.execution == SlotExecution::Unknown)
    {
        return slot.to_json(slot_timeout_seconds);
    }
    if let Some(slot) = comparison_slot.filter(|s| s.execution == SlotExecution::Unknown) {
        return slot.to_json(slot_timeout_seconds);
    }
    let prelaunch_stopped = matches!(
        stop_reason,
        StopReason::PrelaunchStoppedSelect
            | StopReason::PrelaunchStoppedAdditionalPitches
            | StopReason::PrelaunchStoppedSharpen
            | StopReason::AbortedPrelaunch
    );
    let triggering = match disposition {
        SimulateRunDisposition::ExecutionRefused { failure_stage } => match failure_stage {
            SimulateFailureStage::ComparisonPrelaunchRefused
            | SimulateFailureStage::ComparisonExecutionUnknown
            | SimulateFailureStage::ComparisonArtifactInvalid => comparison_slot,
            SimulateFailureStage::SelectPrelaunchRefused
            | SimulateFailureStage::SelectArtifactInvalid => live_slots
                .iter()
                .rev()
                .find(|s| s.stage == TelemetryStage::Select && s.is_failed()),
            SimulateFailureStage::SharpenArtifactInvalid => live_slots
                .iter()
                .rev()
                .find(|s| s.stage == TelemetryStage::Sharpen && s.is_failed()),
            SimulateFailureStage::NativePrelaunchRefused => live_slots
                .iter()
                .rev()
                .find(|s| s.execution == SlotExecution::NotStarted),
            SimulateFailureStage::NativeExecutionUnknown => live_slots
                .iter()
                .rev()
                .find(|s| s.execution == SlotExecution::Unknown),
            SimulateFailureStage::NoValidCandidate
            | SimulateFailureStage::NativeExecutionAborted
            | SimulateFailureStage::RunDeadlineReachedBeforeComparison => {
                live_slots.iter().rev().find(|s| s.is_failed())
            }
            SimulateFailureStage::ReportDurabilityUnconfirmed if prelaunch_stopped => live_slots
                .iter()
                .rev()
                .find(|s| s.execution == SlotExecution::NotStarted),
            SimulateFailureStage::InsufficientBudgetForSharpen
            | SimulateFailureStage::RunDeadlineReachedBeforeLiveExecution
            | SimulateFailureStage::NoLiveExecutionAttempted
            | SimulateFailureStage::ReportDurabilityUnconfirmed => None,
        },
        SimulateRunDisposition::Completed if prelaunch_stopped => live_slots
            .iter()
            .rev()
            .find(|s| s.execution == SlotExecution::NotStarted),
        SimulateRunDisposition::Completed => None,
    };
    triggering.map_or(Value::Null, |slot| slot.to_json(slot_timeout_seconds))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ComparisonVerdict {
    Win,
    Loss,
    Tie,
    Undecided,
}

impl ComparisonVerdict {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Win => "win",
            Self::Loss => "loss",
            Self::Tie => "tie",
            Self::Undecided => "undecided",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ComparisonClassification<'a> {
    pub(super) preferred: Option<&'a str>,
    pub(super) basis: Option<&'a str>,
    pub(super) eligibility_assessed: Option<bool>,
    pub(super) verdict: ComparisonVerdict,
    pub(super) assessed_tie: bool,
    pub(super) identical_unassessed: bool,
}

pub(super) fn classify_comparison(comparison: &Value) -> ComparisonClassification<'_> {
    let preferred = comparison.get("preferred").and_then(Value::as_str);
    let basis = comparison.get("basis").and_then(Value::as_str);
    let eligibility_assessed = comparison
        .get("eligibility_assessed")
        .and_then(Value::as_bool);
    let verdict = match preferred {
        Some("simulated_winner") => ComparisonVerdict::Win,
        Some("historical_submitted" | "historical_possibly_sent" | "historical_prepared") => {
            ComparisonVerdict::Loss
        }
        Some("tie") => ComparisonVerdict::Tie,
        _ => ComparisonVerdict::Undecided,
    };
    let identical_unassessed = verdict == ComparisonVerdict::Tie
        && eligibility_assessed == Some(false)
        && basis == Some("identical_to_historical_baseline");
    let assessed_tie = verdict == ComparisonVerdict::Tie && eligibility_assessed == Some(true);
    ComparisonClassification {
        preferred,
        basis,
        eligibility_assessed,
        verdict,
        assessed_tie,
        identical_unassessed,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct NaturalnessSummary {
    one_word_sentence_triplet: u64,
    crammed_all_words_single_sentence: u64,
    high_history_overlap: u64,
}

impl NaturalnessSummary {
    pub(super) fn record(&mut self, winner_naturalness: &Value) {
        if winner_naturalness["one_word_sentence_triplet"] == true {
            self.one_word_sentence_triplet = self.one_word_sentence_triplet.saturating_add(1);
        }
        if winner_naturalness["crammed_all_words_single_sentence"] == true {
            self.crammed_all_words_single_sentence =
                self.crammed_all_words_single_sentence.saturating_add(1);
        }
        if winner_naturalness["high_history_overlap"] == true {
            self.high_history_overlap = self.high_history_overlap.saturating_add(1);
        }
    }

    fn to_json(self) -> Value {
        json!({
            "one_word_sentence_triplet": self.one_word_sentence_triplet,
            "crammed_all_words_single_sentence": self.crammed_all_words_single_sentence,
            "high_history_overlap": self.high_history_overlap,
        })
    }
}

pub(super) fn build_single_preview_bundle(
    inputs: &ReconstructedInputs,
    run_cfg: SimulateRunConfig<'_>,
    comparison_planned: bool,
    planned_total_calls: u64,
) -> (Value, Option<Value>, Value) {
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
        "approved_max_total_calls": run_cfg.max_total_calls,
        "slot_timeout_seconds": inputs.slot_timeout_seconds,
        "run_timeout_seconds": inputs.run_timeout_seconds,
        "work_attempt_cap": inputs.work_attempt_cap,
        "configured_max_calls_per_run": inputs.configured_max_calls_per_run,
    });
    let preview = json!({
        "mode": if run_cfg.confirm { "confirmed" } else { "dry_run" },
        "confirmed": run_cfg.confirm,
        "dry_run": !run_cfg.confirm,
        "private": true,
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "operation_id": inputs.operation_id,
        "work_key": inputs.work_key,
        "epoch": inputs.epoch,
        "start_from": run_cfg.start_from.as_str(),
        "historical_was_answerloop": inputs.historical_was_answerloop,
        "historical_submitted_present": inputs.submitted_answer.is_some(),
        "historical_payload_status": inputs.payload_status.as_str(),
        "pitch_count": if run_cfg.start_from == StartFrom::Submitted { 0 } else { inputs.pitch_count },
        "max_sharpen_rounds": inputs.max_sharpen_rounds,
        "loop_max_calls": inputs.max_calls,
        "planned_max_calls": planned_total_calls,
        "approved_max_total_calls": run_cfg.max_total_calls,
        "comparison_select_planned": comparison_planned,
        "effective_limits": effective_limits,
        "budget_clamped": budget_clamped,
        "budget_override": inputs.budget_override,
        "source_provenance": inputs.provenance,
        "stage_routes": {
            "pitch": if run_cfg.start_from == StartFrom::Submitted { Value::Null } else { route_summary(&inputs.pitch_model) },
            "sharpen": route_summary(&inputs.sharpen_model),
            "select": route_summary(&inputs.select_model),
        }
    });
    (effective_limits, budget_clamped, preview)
}

pub(super) struct SingleReportParams<'a> {
    pub(super) config: &'a Config,
    pub(super) run_cfg: SimulateRunConfig<'a>,
    pub(super) inputs: &'a ReconstructedInputs,
    pub(super) run_id: &'a str,
    pub(super) effective_limits: Value,
    pub(super) budget_clamped: Option<Value>,
    pub(super) disposition: SimulateRunDisposition,
    pub(super) stop_reason: StopReason,
    pub(super) planned_total_calls: u64,
    pub(super) calls_used: u32,
    pub(super) duration_seconds: u64,
    pub(super) winner_slot_id: Option<i64>,
    pub(super) winner_answer: Option<String>,
    pub(super) simulated_local_comparison: Value,
    pub(super) slot_reports: Vec<Value>,
    pub(super) failed_slot: Value,
    pub(super) saw_unknown: bool,
    pub(super) pinned_dir: &'a std::fs::File,
}

pub(super) struct PublishedSingleReport {
    pub(super) data: Value,
    pub(super) disposition: SimulateRunDisposition,
    pub(super) published_report_path: PathBuf,
    #[cfg(unix)]
    pub(super) published_file: crate::fs_util::PublishedFile,
}

pub(super) fn aggregate_batch_quality_telemetry(runs: &[Value]) -> Value {
    let mut batch_select_tie_count = 0u64;
    let mut batch_invalid_slot_count = 0u64;
    let mut batch_lint_tags = std::collections::BTreeSet::<String>::new();
    for run in runs {
        if let Some(qt) = run.get("quality_telemetry").filter(|v| v.is_object()) {
            batch_select_tie_count =
                batch_select_tie_count.saturating_add(qt["select_tie_count"].as_u64().unwrap_or(0));
            batch_invalid_slot_count = batch_invalid_slot_count
                .saturating_add(qt["invalid_slot_count"].as_u64().unwrap_or(0));
            if let Some(tags) = qt["lint_tags"].as_array() {
                for tag in tags.iter().filter_map(Value::as_str) {
                    batch_lint_tags.insert(tag.to_owned());
                }
            }
        }
    }
    json!({
        "select_tie_count": batch_select_tie_count,
        "invalid_slot_count": batch_invalid_slot_count,
        "lint_tags": batch_lint_tags.into_iter().collect::<Vec<_>>(),
    })
}

fn compute_quality_telemetry(
    slot_reports: &[Value],
    winner_naturalness: Option<&crate::answerloop::AnswerNaturalnessReport>,
) -> Value {
    let mut select_tie_count = 0u64;
    let mut invalid_slot_count = 0u64;
    for slot in slot_reports {
        let stage = slot.get("stage").and_then(Value::as_str);
        let outcome = slot.get("outcome").and_then(Value::as_str);
        let decision = slot.get("decision").and_then(Value::as_str);
        let reason_code = slot.get("reason_code").and_then(Value::as_str);
        if stage == Some("select") && reason_code == Some("incumbent_kept_tie") {
            select_tie_count = select_tie_count.saturating_add(1);
        }
        if outcome == Some("invalid") || decision == Some("candidate_invalid") {
            invalid_slot_count = invalid_slot_count.saturating_add(1);
        }
    }
    let mut lint_tags: Vec<&'static str> = Vec::new();
    if let Some(n) = winner_naturalness {
        if n.one_word_sentence_triplet {
            lint_tags.push("one_word_sentence_triplet");
        }
        if n.crammed_all_words_single_sentence {
            lint_tags.push("crammed_all_words_single_sentence");
        }
        if n.high_history_overlap {
            lint_tags.push("high_history_overlap");
        }
    }
    json!({
        "select_tie_count": select_tie_count,
        "invalid_slot_count": invalid_slot_count,
        "lint_tags": lint_tags,
    })
}

pub(super) fn publish_single_report(
    params: SingleReportParams<'_>,
) -> Result<PublishedSingleReport> {
    let mut disposition = params.disposition;
    let (mut disposition_label, mut failure_stage_opt) = match disposition {
        SimulateRunDisposition::Completed => ("completed", None),
        SimulateRunDisposition::ExecutionRefused { failure_stage } => {
            ("execution_refused", Some(failure_stage.as_str()))
        }
    };
    let report_path = if let Some(path) = params.run_cfg.output {
        path.to_path_buf()
    } else {
        params
            .config
            .state_dir
            .join("simulations")
            .join(format!("{}.json", params.run_id))
    };
    let report_path_str = validate_utf8_path(&report_path, "simulation report")?;
    let report_name = report_path
        .file_name()
        .context("simulation report path missing filename")?;
    let report_name_str = report_name
        .to_str()
        .context("simulation report filename must be valid UTF-8")?;

    let winner_naturalness = params.winner_answer.as_deref().map(|t| {
        crate::answerloop::analyze_answer_naturalness(
            t,
            &params.inputs.words,
            &params.inputs.history,
        )
    });
    let quality_telemetry =
        compute_quality_telemetry(&params.slot_reports, winner_naturalness.as_ref());
    let cmp = classify_comparison(&params.simulated_local_comparison);
    let identical_unassessed = cmp.identical_unassessed;
    let assessed_tie = cmp.assessed_tie;
    let report = json!({
        "private": true,
        "run_id": params.run_id,
        "operation_id": params.inputs.operation_id,
        "work_key": params.inputs.work_key,
        "epoch": params.inputs.epoch,
        "start_from": params.run_cfg.start_from.as_str(),
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "historical_payload_status": params.inputs.payload_status.as_str(),
        "effective_limits": params.effective_limits,
        "budget_clamped": params.budget_clamped,
        "source_provenance": params.inputs.provenance,
        "execution_disposition": disposition_label,
        "failure_stage": failure_stage_opt,
        "failed_slot": &params.failed_slot,
        "assessed_tie": assessed_tie,
        "identical_unassessed": identical_unassessed,
        "stop_reason": params.stop_reason.as_str(),
        "planned_max_calls": params.planned_total_calls,
        "approved_max_total_calls": params.run_cfg.max_total_calls,
        "calls_used": params.calls_used,
        "duration_seconds": params.duration_seconds,
        "winner_slot_id": params.winner_slot_id,
        "winner_digest": params.winner_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "winner_answer": params.winner_answer,
        "winner_naturalness": winner_naturalness,
        "quality_telemetry": &quality_telemetry,
        "historical_submitted_digest": params.inputs.submitted_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "simulated_local_comparison": params.simulated_local_comparison,
        "slots": params.slot_reports,
    });
    let report_bytes = serde_json::to_vec_pretty(&report)?;
    #[cfg(unix)]
    let (published_file, report_durability_confirmed, publication_error): (
        crate::fs_util::PublishedFile,
        bool,
        Option<String>,
    ) = match crate::fs_util::atomic_write_new_in_dir(
        params.pinned_dir,
        report_name,
        &report_bytes,
        "agmi-sim",
    ) {
        Ok(file) => (file, true, None),
        Err(crate::fs_util::AtomicWriteNewError::DirSyncFailed { published, source }) => (
            published,
            false,
            Some(format!(
                "private simulation report installed, but directory durability sync failed: {source}"
            )),
        ),
        Err(crate::fs_util::AtomicWriteNewError::NotCreated(err)) => {
            return Err(anyhow::Error::new(ReportPublicationError {
                calls_used: u64::from(params.calls_used),
                saw_unknown: params.saw_unknown,
                duration_seconds: params.duration_seconds,
                failed_slot: params.failed_slot,
                detail: format!(
                    "cannot publish private simulation report without replacement: {err}"
                ),
            }));
        }
    };
    #[cfg(not(unix))]
    let (report_durability_confirmed, publication_error): (bool, Option<String>) = {
        let _ = params.pinned_dir;
        if let Err(err) = crate::fs_util::atomic_write_new(&report_path, &report_bytes, "agmi-sim")
        {
            return Err(anyhow::Error::new(ReportPublicationError {
                calls_used: u64::from(params.calls_used),
                saw_unknown: params.saw_unknown,
                duration_seconds: params.duration_seconds,
                failed_slot: params.failed_slot,
                detail: format!(
                    "cannot publish private simulation report without replacement: {err}"
                ),
            }));
        }
        (true, None)
    };
    if !report_durability_confirmed && matches!(disposition, SimulateRunDisposition::Completed) {
        disposition = SimulateRunDisposition::ExecutionRefused {
            failure_stage: SimulateFailureStage::ReportDurabilityUnconfirmed,
        };
        disposition_label = "execution_refused";
        failure_stage_opt = Some(SimulateFailureStage::ReportDurabilityUnconfirmed.as_str());
    }
    #[cfg(unix)]
    let report_path_verified = published_path_matches_file(
        params.pinned_dir,
        report_name,
        &report_path,
        &published_file,
    );
    #[cfg(not(unix))]
    let report_path_verified = report_path.exists();
    let advertised_report_path = if report_path_verified {
        json!(report_path_str)
    } else {
        Value::Null
    };
    let report_locator_status = if !report_path_verified {
        "directory_moved_during_execution"
    } else if !report_durability_confirmed {
        "durability_unconfirmed"
    } else {
        "verified"
    };

    // Keep free-form model rationale prose strictly inside the private 0600 report file;
    // stdout carries only structured decisions, typed reason codes, and the report path.
    let mut stdout_comparison = params.simulated_local_comparison;
    if let Some(obj) = stdout_comparison.as_object_mut() {
        obj.remove("rationale");
    }

    let select_failure_detail: Option<String> = params
        .slot_reports
        .iter()
        .rev()
        .find_map(|s| s.get("select_failure").and_then(Value::as_str))
        .or_else(|| {
            stdout_comparison
                .get("select_failure")
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let mut outcome_data = json!({
        "private": true,
        "mode": "confirmed",
        "confirmed": true,
        "dry_run": false,
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "run_id": params.run_id,
        "report_path": advertised_report_path,
        "report_path_verified": report_path_verified,
        "report_locator_status": report_locator_status,
        "report_published": true,
        "report_durability_confirmed": report_durability_confirmed,
        "published_filename": report_name_str,
        "operation_id": params.inputs.operation_id,
        "epoch": params.inputs.epoch,
        "start_from": params.run_cfg.start_from.as_str(),
        "historical_payload_status": params.inputs.payload_status.as_str(),
        "budget_clamped": params.budget_clamped,
        "source_provenance": params.inputs.provenance,
        "execution_disposition": disposition_label,
        "failure_stage": failure_stage_opt,
        "failed_slot": params.failed_slot,
        "assessed_tie": assessed_tie,
        "identical_unassessed": identical_unassessed,
        "stop_reason": params.stop_reason.as_str(),
        "planned_max_calls": params.planned_total_calls,
        "approved_max_total_calls": params.run_cfg.max_total_calls,
        "calls_used": params.calls_used,
        "duration_seconds": params.duration_seconds,
        "winner_slot_id": params.winner_slot_id,
        "winner_digest": params.winner_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "winner_naturalness": winner_naturalness,
        "quality_telemetry": quality_telemetry,
        "stage_routes": {
            "pitch": if params.run_cfg.start_from == StartFrom::Submitted { Value::Null } else { route_summary(&params.inputs.pitch_model) },
            "sharpen": route_summary(&params.inputs.sharpen_model),
            "select": route_summary(&params.inputs.select_model),
        },
        "simulated_local_comparison": stdout_comparison,
    });
    if let Some(detail) = select_failure_detail {
        outcome_data["select_failure"] = json!(detail);
    }
    if let Some(pub_err) = publication_error {
        outcome_data["publication_error"] = json!(pub_err);
    }

    Ok(PublishedSingleReport {
        data: outcome_data,
        disposition,
        published_report_path: report_path,
        #[cfg(unix)]
        published_file,
    })
}

pub(super) struct BatchDryRunSummaryParams<'a> {
    pub(super) opts: &'a SimulateAnswerBatchOptions,
    pub(super) requested_count: u64,
    pub(super) matched_count: usize,
    pub(super) skipped_epochs: Vec<u64>,
    pub(super) errors: u64,
    pub(super) planned_total_calls: u64,
    pub(super) child_report_dir_str: String,
    pub(super) aggregate_output_str: Option<String>,
    pub(super) stage_routes: Value,
    pub(super) previews: Vec<Value>,
}

pub(super) fn build_batch_dry_run_summary(params: BatchDryRunSummaryParams<'_>) -> Value {
    let unmatched_skipped_epochs = params.skipped_epochs.len();
    json!({
        "batch": true,
        "private": true,
        "mode": "dry_run",
        "confirmed": false,
        "dry_run": true,
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "start_from": params.opts.start_from.as_str(),
        "epoch_range": {"start": params.opts.start_epoch, "end": params.opts.end_epoch},
        "epochs_requested": params.requested_count,
        "epochs_matched": params.matched_count,
        "skipped_epochs": params.skipped_epochs,
        "unmatched_skipped_epochs": unmatched_skipped_epochs,
        "errors": params.errors,
        "planned_total_calls": params.planned_total_calls,
        "approved_max_total_calls": params.opts.max_total_calls,
        "child_report_dir": params.child_report_dir_str,
        "aggregate_output": params.aggregate_output_str,
        "stage_routes": params.stage_routes,
        "runs": params.previews,
        "next_action": "rerun with --confirm to execute sequential local simulation calls across the matched epochs (never submits to MinePOA)",
    })
}

pub(super) struct BatchSummaryParams<'a> {
    pub(super) opts: &'a SimulateAnswerBatchOptions,
    pub(super) batch_run_id: &'a str,
    pub(super) child_report_dir: &'a Path,
    pub(super) child_report_dir_str: &'a str,
    pub(super) child_dir_fd: &'a std::fs::File,
    pub(super) aggregate_dir_fd: &'a std::fs::File,
    pub(super) requested_count: u64,
    pub(super) matched_count: usize,
    pub(super) skipped_epochs: Vec<u64>,
    pub(super) halted_after_unknown: bool,
    pub(super) skipped_after_unknown: usize,
    pub(super) wins: u64,
    pub(super) losses: u64,
    pub(super) ties: u64,
    pub(super) identical_unassessed: u64,
    pub(super) assessed_comparisons: u64,
    pub(super) undecided: u64,
    pub(super) errors: u64,
    pub(super) naturalness: NaturalnessSummary,
    pub(super) batch_planned_total: u64,
    pub(super) total_calls_used_known: u64,
    pub(super) total_calls_attempted: u64,
    pub(super) epochs_with_unknown_calls_used: u64,
    pub(super) total_duration_seconds: u64,
    pub(super) runs: Vec<Value>,
    pub(super) child_refs: &'a [ChildReportRef],
}

pub(super) fn publish_batch_summary(mut params: BatchSummaryParams<'_>) -> Result<Value> {
    let epochs_simulated = params
        .matched_count
        .saturating_sub(params.errors as usize)
        .saturating_sub(params.skipped_after_unknown);
    let partial =
        (params.errors > 0 || params.skipped_after_unknown > 0 || params.halted_after_unknown)
            && epochs_simulated > 0;
    let all_failed = epochs_simulated == 0;
    let report_path = if let Some(path) = &params.opts.output {
        path.clone()
    } else {
        params
            .child_report_dir
            .join(format!("{}.json", params.batch_run_id))
    };
    let report_path_str = validate_utf8_path(&report_path, "simulation report")?;
    let total_calls = if params.epochs_with_unknown_calls_used == 0 {
        json!(params.total_calls_used_known)
    } else {
        Value::Null
    };
    let report_name = report_path
        .file_name()
        .context("simulation report path missing filename")?;
    let report_name_str = report_name
        .to_str()
        .context("simulation report filename must be valid UTF-8")?;
    #[cfg(unix)]
    let child_dir_verified = pinned_dir_matches_path(params.child_dir_fd, params.child_report_dir);
    #[cfg(not(unix))]
    let child_dir_verified = params.child_report_dir.exists();
    let advertised_child_dir = if child_dir_verified {
        json!(params.child_report_dir_str)
    } else {
        Value::Null
    };
    // Re-qualify every child report locator at aggregate finalization against its retained
    // open `PublishedFile` descriptor (preventing unlink+inode reuse across the batch) so a
    // directory move or replacement during a later epoch invalidates earlier child paths too.
    for child in params.child_refs {
        #[cfg(unix)]
        let still_verified = published_path_matches_file(
            params.child_dir_fd,
            std::ffi::OsStr::new(&child.filename),
            &child.report_path,
            &child.published_file,
        );
        #[cfg(not(unix))]
        let still_verified = {
            let _ = &child.filename;
            child.report_path.exists()
        };
        if !still_verified && let Some(run) = params.runs.get_mut(child.run_index) {
            run["report_path"] = Value::Null;
            run["report_path_verified"] = json!(false);
            run["report_locator_status"] = json!("directory_moved_during_execution");
        }
    }
    let unmatched_skipped_epochs = params.skipped_epochs.len();
    let batch_quality_telemetry = aggregate_batch_quality_telemetry(&params.runs);
    // Persist relative `published_filename` on disk without pre-claiming an unverified
    // absolute self-locator; qualify `report_path` / `report_path_verified` /
    // `aggregate_report_published` / `aggregate_durability_confirmed` on the returned
    // runtime summary ONLY after publication.
    let mut summary = json!({
        "batch": true,
        "private": true,
        "mode": "confirmed",
        "confirmed": true,
        "dry_run": false,
        "submits_to_minepoa": false,
        "mutates_production_journal": false,
        "run_id": params.batch_run_id,
        "published_filename": report_name_str,
        "child_report_dir": advertised_child_dir,
        "child_report_dir_verified": child_dir_verified,
        "start_from": params.opts.start_from.as_str(),
        "epoch_range": {"start": params.opts.start_epoch, "end": params.opts.end_epoch},
        "epochs_requested": params.requested_count,
        "epochs_simulated": epochs_simulated,
        "halted_after_unknown": params.halted_after_unknown,
        "skipped_after_unknown": params.skipped_after_unknown,
        "skipped_epochs": params.skipped_epochs,
        "unmatched_skipped_epochs": unmatched_skipped_epochs,
        "partial": partial,
        "all_failed": all_failed,
        "wins": params.wins,
        "losses": params.losses,
        "ties": params.ties,
        "assessed_ties": params.ties.saturating_sub(params.identical_unassessed),
        "identical_unassessed": params.identical_unassessed,
        "assessed_comparisons": params.assessed_comparisons,
        "undecided": params.undecided,
        "errors": params.errors,
        "naturalness_flags": params.naturalness.to_json(),
        "quality_telemetry": batch_quality_telemetry,
        "planned_total_calls": if params.opts.max_total_calls.is_some() { json!(params.batch_planned_total) } else { Value::Null },
        "approved_max_total_calls": params.opts.max_total_calls,
        "total_calls": total_calls,
        "total_calls_used_known": params.total_calls_used_known,
        "total_calls_attempted": params.total_calls_attempted,
        "epochs_with_unknown_calls_used": params.epochs_with_unknown_calls_used,
        "total_duration_seconds": params.total_duration_seconds,
        "runs": params.runs,
    });
    let report_bytes = serde_json::to_vec_pretty(&summary)?;
    #[cfg(unix)]
    match crate::fs_util::atomic_write_new_in_dir(
        params.aggregate_dir_fd,
        report_name,
        &report_bytes,
        "agmi-sim-batch",
    ) {
        Ok(agg_published) => {
            let verified = published_path_matches_file(
                params.aggregate_dir_fd,
                report_name,
                &report_path,
                &agg_published,
            );
            summary["aggregate_report_published"] = json!(true);
            summary["aggregate_durability_confirmed"] = json!(true);
            summary["report_path"] = if verified {
                json!(report_path_str)
            } else {
                Value::Null
            };
            summary["report_path_verified"] = json!(verified);
            summary["report_locator_status"] = json!(if verified {
                "verified"
            } else {
                "directory_moved_during_execution"
            });
        }
        Err(crate::fs_util::AtomicWriteNewError::DirSyncFailed { published, source }) => {
            // File WAS renamed into place, only parent directory fsync failed:
            // distinguish installed-but-durability-unconfirmed from NotCreated.
            let verified = published_path_matches_file(
                params.aggregate_dir_fd,
                report_name,
                &report_path,
                &published,
            );
            summary["aggregate_report_published"] = json!(true);
            summary["aggregate_durability_confirmed"] = json!(false);
            summary["report_path"] = if verified {
                json!(report_path_str)
            } else {
                Value::Null
            };
            summary["report_path_verified"] = json!(verified);
            summary["report_locator_status"] = json!("durability_unconfirmed");
            summary["failure_stage"] = json!("aggregate_report_durability_unconfirmed");
            summary["publication_error"] = json!(format!(
                "private simulation batch report installed but parent directory sync failed: {source}"
            ));
        }
        Err(crate::fs_util::AtomicWriteNewError::NotCreated(err)) => {
            // File was NOT created at destination: preserve all computed accounting while
            // clearing `published_filename` so no uncreated filename is claimed as published.
            summary["aggregate_report_published"] = json!(false);
            summary["aggregate_durability_confirmed"] = json!(false);
            summary["published_filename"] = Value::Null;
            summary["report_path"] = Value::Null;
            summary["report_path_verified"] = json!(false);
            summary["report_locator_status"] = json!("aggregate_publication_failed");
            summary["failure_stage"] = json!("aggregate_report_publication_failed");
            summary["publication_error"] = json!(format!(
                "cannot publish private simulation batch report without replacement: {err}"
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (params.child_dir_fd, params.aggregate_dir_fd);
        match crate::fs_util::atomic_write_new(&report_path, &report_bytes, "agmi-sim-batch") {
            Ok(()) => {
                let verified = report_path.exists();
                summary["aggregate_report_published"] = json!(true);
                summary["aggregate_durability_confirmed"] = json!(true);
                summary["report_path"] = if verified {
                    json!(report_path_str)
                } else {
                    Value::Null
                };
                summary["report_path_verified"] = json!(verified);
                summary["report_locator_status"] = json!(if verified {
                    "verified"
                } else {
                    "directory_moved_during_execution"
                });
            }
            Err(err) => {
                summary["aggregate_report_published"] = json!(false);
                summary["aggregate_durability_confirmed"] = json!(false);
                summary["published_filename"] = Value::Null;
                summary["report_path"] = Value::Null;
                summary["report_path_verified"] = json!(false);
                summary["report_locator_status"] = json!("aggregate_publication_failed");
                summary["failure_stage"] = json!("aggregate_report_publication_failed");
                summary["publication_error"] = json!(format!(
                    "cannot publish private simulation batch report without replacement: {err}"
                ));
            }
        }
    }
    Ok(summary)
}
