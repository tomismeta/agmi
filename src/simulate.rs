//! Private, read-only historical AnswerLoop simulator (`agmi simulate answer`).
//!
//! Strictly opens the production journal via `Store::read_only`, has zero
//! MinePOA submit transport, never writes to production `state.sqlite3` or
//! config, and writes private `0o600` reports only when `--confirm` is passed.

use crate::answerloop::{
    BUNDLED_RUBRIC, BUNDLED_SELECT_GUIDANCE, BUNDLED_SHARPEN_GUIDANCE, FrozenPlan, LoopDirective,
    ObservedSlot, PresentationOrder, SelectVerdict, SlotDecision, SlotExecution, SlotOutcome,
    Stage, deterministic_presentation_order, layer_stage_guidance, next_directive,
};
use crate::capability::LaneId;
use crate::config::{
    Config, Harness, MAX_ANSWERLOOP_GUIDANCE_BYTES, MAX_GUIDANCE_BYTES, ModelConfig,
};
use crate::solver::contract::{
    AnswerTask, ModelSelection, NativeArtifact, NativeAttemptCompletion, NativeCompletion,
    NativeExecution, NativeOutcome, NativePhase, NativeReasonCode, NativeRequest, SelectTask,
    SharpenTask,
};
use crate::solver::{
    ExecutionDeadline, InferenceStart, PreflightCompletion, PreflightStart, SelectRequest,
    SharpenRequest, SolverRequest, new_invocation_id, start_preflight,
};
use crate::store::{HistoricalPayloadStatus, Store, classify_historical_answer_payload, now};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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

/// On Unix, open or create `dir` strictly pinned via `mkdirat`/`openat(..., O_NOFOLLOW)`
/// starting from the deepest pre-existing non-private ancestor (stepping up across private
/// user-owned directories left behind by any interrupted creation attempt) and unconditionally
/// `sync_all()` each pinned parent FD across both new creation and `AlreadyExists` retries.
#[cfg(unix)]
fn open_or_create_private_dir_pinned(dir: &Path) -> Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let euid = unsafe { libc::geteuid() };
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
        let cname = CString::new(comp.as_bytes())
            .context("simulation directory path contains interior NUL byte")?;
        let rc = unsafe { libc::mkdirat(cur_fd.as_raw_fd(), cname.as_ptr(), 0o700) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(err).context("cannot create private simulation directory");
            }
        }
        // Unconditionally sync the pinned parent FD (even on AlreadyExists) so a retry or
        // concurrent creator establishes directory-entry durability before publishing reports.
        cur_fd
            .sync_all()
            .context("cannot sync parent directory for private simulation directory")?;
        let raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error())
                .context("simulation directory must be a real non-symlink directory");
        }
        cur_fd = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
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
            meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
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
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    let meta = dir_fd
        .metadata()
        .context("cannot inspect simulation directory permissions")?;
    ensure!(
        meta.mode() & 0o700 == 0o700,
        "simulation directory must be private and owner-writable (0700)"
    );
    let nonce = new_invocation_id()?;
    let probe_name = format!(".agmi-sim-probe-{}-{}", std::process::id(), &nonce[..12]);
    let c_name = std::ffi::CString::new(probe_name.as_bytes()).context("invalid probe filename")?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("simulation directory is not writable by this user");
    }
    unsafe {
        libc::close(fd);
    }
    let unlink_rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
    if unlink_rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("cannot clean up simulation directory write probe");
    }
    Ok(())
}

/// Verify after FD-relative publication whether BOTH the pinned-directory entry AND
/// `report_path` still resolve to the exact live kernel object held open by `published`
/// (retaining the created file descriptor prevents unlink+inode reuse across the batch).
/// Never republishes through a moved or replaced path.
#[cfg(unix)]
fn published_path_matches_file(
    pinned_dir: &std::fs::File,
    report_name: &std::ffi::OsStr,
    report_path: &Path,
    published: &crate::fs_util::PublishedFile,
) -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let Ok(live_identity) = published.live_identity() else {
        return false;
    };
    let Ok(c_name) = std::ffi::CString::new(report_name.as_bytes()) else {
        return false;
    };
    let mut fd_stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            pinned_dir.as_raw_fd(),
            c_name.as_ptr(),
            &mut fd_stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 || (fd_stat.st_dev as u64, fd_stat.st_ino as u64) != live_identity {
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
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;

    let state_fd = open_private_dir(state_dir, false)?
        .context("production state_dir must exist as a private directory (0700)")?;
    if create {
        let rc = unsafe { libc::mkdirat(state_fd.as_raw_fd(), c"simulations".as_ptr(), 0o700) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(err).context("cannot create private simulation directory");
            }
        }
        // Unconditionally sync pinned `state_fd` (even on `AlreadyExists`) so a retry after an
        // interrupted directory creation still establishes parent-directory entry durability.
        state_fd
            .sync_all()
            .context("cannot sync state_dir for private simulation directory")?;
    }
    let raw = unsafe {
        libc::openat(
            state_fd.as_raw_fd(),
            c"simulations".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        if !create && err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err)
            .context("simulation directory must be a real non-symlink private directory");
    }
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    let meta = file
        .metadata()
        .context("cannot inspect simulation directory")?;
    ensure!(
        meta.is_dir(),
        "simulation directory must be a real non-symlink directory"
    );
    ensure!(
        meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "simulation directory must be owned by this user and private (0700)"
    );
    if create {
        probe_pinned_dir_writable(&file)?;
    }
    Ok(Some(file))
}

/// Walk an already-opened directory FD upward via `openat(fd, "..")` to verify by kernel
/// `(dev, ino)` identity that the pinned directory is neither `state_dir` nor any descendant
/// of `state_dir`, failing closed on any `state_dir` inspection error.
#[cfg(unix)]
fn verify_pinned_dir_outside_state_dir(dir_fd: &std::fs::File, state_dir: &Path) -> Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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
    let mut cur_owned: Option<OwnedFd> = None;
    for _ in 0..128 {
        let fd = cur_owned
            .as_ref()
            .map_or(dir_fd.as_raw_fd(), |owned| owned.as_raw_fd());
        let parent_raw = unsafe {
            libc::openat(
                fd,
                c"..".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if parent_raw < 0 {
            bail!("cannot verify pinned simulation directory ancestry");
        }
        let parent_fd = unsafe { OwnedFd::from_raw_fd(parent_raw) };
        let parent_file = std::fs::File::from(parent_fd);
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
        cur_owned = Some(OwnedFd::from(parent_file));
    }
    bail!("simulation --output directory ancestry exceeded verification depth");
}

#[cfg(unix)]
fn verify_name_absent_in_dir(dir_fd: &std::fs::File, name: &std::ffi::OsStr) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c_name = std::ffi::CString::new(name.as_bytes())
        .context("simulation --output filename contains invalid NUL byte")?;
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            &mut stat_buf,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        bail!(
            "simulation --output already exists; refusing to replace an existing file or symlink"
        );
    }
    let err = std::io::Error::last_os_error();
    if err.kind() != std::io::ErrorKind::NotFound {
        return Err(err).context("cannot verify simulation --output target absence");
    }
    Ok(())
}

fn validate_utf8_path<'a>(path: &'a Path, label: &str) -> Result<&'a str> {
    path.to_str()
        .with_context(|| format!("{label} path must be valid UTF-8"))
}

/// Validate simulation report destination BEFORE dry-run returns or any model calls run.
/// Explicit `--output` must be valid UTF-8, have a normal filename, and never target
/// `config.toml`, `credential_file`, symlinks, existing files, or any path inside `state_dir`.
/// When `create_dir` is true, returns the pinned private parent directory FD so report
/// publication cannot race intermediate directory renames during model execution.
fn validate_report_destination(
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

fn read_cli_guidance_file(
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

#[derive(Clone, Debug, Default)]
struct PreloadedSimulationGuidance {
    user_guidance: Option<String>,
    rubric: Option<String>,
    sharpen_guidance: Option<String>,
    select_guidance: Option<String>,
    default_rubric: Option<String>,
    default_sharpen_guidance: Option<String>,
}

#[derive(Clone, Debug)]
struct BatchSelectionPin {
    database_id: String,
    epoch: u64,
    preloaded: Option<PreloadedSimulationGuidance>,
}

#[cfg(test)]
fn reconstruct_inputs(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
) -> Result<ReconstructedInputs> {
    reconstruct_inputs_pinned(config_path, config, opts, None)
}

fn reconstruct_inputs_pinned(
    config_path: &Path,
    config: &Config,
    opts: &SimulateAnswerOptions,
    pin: Option<&BatchSelectionPin>,
) -> Result<ReconstructedInputs> {
    if opts.start_from == StartFrom::Submitted {
        ensure!(
            opts.pitch_count.is_none() && opts.pitch_model.is_none(),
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
        .operation(opts.operation_id)?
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
            "operation #{} epoch ({epoch}) changed since batch selection (expected {})",
            opts.operation_id,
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
            } else if let Some(path) = &opts.user_guidance_file {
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
            } else if let Some(path) = &opts.rubric_file {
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
                } else if let Some(path) = &opts.sharpen_guidance_file {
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
                } else if let Some(path) = &opts.select_guidance_file {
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
            } else if let Some(path) = &opts.user_guidance_file {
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
            } else if let Some(path) = &opts.rubric_file {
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
                } else if let Some(path) = &opts.sharpen_guidance_file {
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
                } else if let Some(path) = &opts.select_guidance_file {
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

const SIMULATE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
struct SlotBudget {
    slot_timeout: Duration,
    run_deadline_at: i64,
    run_deadline_instant: tokio::time::Instant,
}

impl SlotBudget {
    fn launch_deadline(self) -> Option<ExecutionDeadline> {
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

async fn execute_native_slot_bounded(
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

#[derive(Debug)]
struct ReportPublicationError {
    calls_used: u64,
    saw_unknown: bool,
    duration_seconds: u64,
    detail: String,
}
impl std::fmt::Display for ReportPublicationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}
impl std::error::Error for ReportPublicationError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimulateRunDisposition {
    /// Native execution ran and produced a valid candidate (comparison may be win/loss/tie/undecided).
    Completed,
    /// Native execution refused or aborted before producing a valid candidate or comparison verdict.
    ExecutionRefused { failure_stage: &'static str },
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

async fn run_counted_slot<F, Fut>(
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
async fn simulate_answer_with_cleanup_timeout<F, Fut>(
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
static CLEANUP_TEST_LOCK: std::sync::LazyLock<tokio::sync::RwLock<()>> =
    std::sync::LazyLock::new(|| tokio::sync::RwLock::new(()));

#[cfg(test)]
async fn simulate_answer_with_runner<F, Fut>(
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
    if opts.start_from == StartFrom::Fresh {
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
        "approved_max_total_calls": opts.max_total_calls,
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
        "approved_max_total_calls": opts.max_total_calls,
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
            let (comp, exec, _outcome) = match SelectTask::new(SelectRequest {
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
                        "reason_code": comp.evidence.reason_code.as_str(),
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
    let mut disposition = if submitted_seed_no_live_attempt {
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
    let (mut disposition_label, mut failure_stage_opt) = match disposition {
        SimulateRunDisposition::Completed => ("completed", None),
        SimulateRunDisposition::ExecutionRefused { failure_stage } => {
            ("execution_refused", Some(failure_stage))
        }
    };

    let pinned_dir = pinned_dir_override
        .or(owned_pinned_dir.as_ref())
        .context("private simulation report directory descriptor unavailable")?;
    let report_path = if let Some(path) = &opts.output {
        path.clone()
    } else {
        config
            .state_dir
            .join("simulations")
            .join(format!("{run_id}.json"))
    };
    let report_path_str = validate_utf8_path(&report_path, "simulation report")?;
    let report_name = report_path
        .file_name()
        .context("simulation report path missing filename")?;
    let report_name_str = report_name
        .to_str()
        .context("simulation report filename must be valid UTF-8")?;

    let duration_seconds = started_instant.elapsed().as_secs();
    let winner_naturalness = winner_answer
        .as_deref()
        .map(|t| crate::answerloop::analyze_answer_naturalness(t, &inputs.words, &inputs.history));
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
        "execution_disposition": disposition_label,
        "failure_stage": failure_stage_opt,
        "stop_reason": stop_reason.as_str(),
        "planned_max_calls": planned_total_calls,
        "approved_max_total_calls": opts.max_total_calls,
        "calls_used": calls_used,
        "duration_seconds": duration_seconds,
        "winner_slot_id": winner_slot_id,
        "winner_digest": winner_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "winner_answer": winner_answer,
        "winner_naturalness": winner_naturalness,
        "historical_submitted_digest": inputs.submitted_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "simulated_local_comparison": simulated_local_comparison,
        "slots": slot_reports,
    });
    let report_bytes = serde_json::to_vec_pretty(&report)?;
    #[cfg(unix)]
    let (published_file, report_durability_confirmed, publication_error): (
        crate::fs_util::PublishedFile,
        bool,
        Option<String>,
    ) = match crate::fs_util::atomic_write_new_in_dir(
        pinned_dir,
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
            let saw_unknown = observed_slots
                .iter()
                .any(|s| s.execution == SlotExecution::Unknown)
                || comparison_native_execution == Some(NativeExecution::Unknown);
            return Err(anyhow::Error::new(ReportPublicationError {
                calls_used: u64::from(calls_used),
                saw_unknown,
                duration_seconds,
                detail: format!(
                    "cannot publish private simulation report without replacement: {err}"
                ),
            }));
        }
    };
    #[cfg(not(unix))]
    let (report_durability_confirmed, publication_error): (bool, Option<String>) = {
        let _ = pinned_dir;
        if let Err(err) = crate::fs_util::atomic_write_new(&report_path, &report_bytes, "agmi-sim")
        {
            let saw_unknown = observed_slots
                .iter()
                .any(|s| s.execution == SlotExecution::Unknown)
                || comparison_native_execution == Some(NativeExecution::Unknown);
            return Err(anyhow::Error::new(ReportPublicationError {
                calls_used: u64::from(calls_used),
                saw_unknown,
                duration_seconds,
                detail: format!(
                    "cannot publish private simulation report without replacement: {err}"
                ),
            }));
        }
        (true, None)
    };
    if !report_durability_confirmed && matches!(disposition, SimulateRunDisposition::Completed) {
        disposition = SimulateRunDisposition::ExecutionRefused {
            failure_stage: "report_durability_unconfirmed",
        };
        disposition_label = "execution_refused";
        failure_stage_opt = Some("report_durability_unconfirmed");
    }
    #[cfg(unix)]
    let report_path_verified =
        published_path_matches_file(pinned_dir, report_name, &report_path, &published_file);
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
    let mut stdout_comparison = simulated_local_comparison;
    if let Some(obj) = stdout_comparison.as_object_mut() {
        obj.remove("rationale");
    }

    let select_failure_detail: Option<String> = slot_reports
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
        "run_id": run_id,
        "report_path": advertised_report_path,
        "report_path_verified": report_path_verified,
        "report_locator_status": report_locator_status,
        "report_published": true,
        "report_durability_confirmed": report_durability_confirmed,
        "published_filename": report_name_str,
        "operation_id": inputs.operation_id,
        "epoch": inputs.epoch,
        "start_from": opts.start_from.as_str(),
        "historical_payload_status": inputs.payload_status.as_str(),
        "budget_clamped": budget_clamped,
        "source_provenance": inputs.provenance,
        "execution_disposition": disposition_label,
        "failure_stage": failure_stage_opt,
        "stop_reason": stop_reason.as_str(),
        "planned_max_calls": planned_total_calls,
        "approved_max_total_calls": opts.max_total_calls,
        "calls_used": calls_used,
        "duration_seconds": duration_seconds,
        "winner_slot_id": winner_slot_id,
        "winner_digest": winner_answer.as_deref().map(|s| sha256_hex(s.as_bytes())),
        "winner_naturalness": winner_naturalness,
        "stage_routes": {
            "pitch": if opts.start_from == StartFrom::Submitted { Value::Null } else { route_summary(&inputs.pitch_model) },
            "sharpen": route_summary(&inputs.sharpen_model),
            "select": route_summary(&inputs.select_model),
        },
        "simulated_local_comparison": stdout_comparison,
    });
    if let Some(detail) = select_failure_detail {
        outcome_data["select_failure"] = json!(detail);
    }
    if let Some(pub_err) = publication_error {
        outcome_data["publication_error"] = json!(pub_err);
    }

    let saw_unknown = observed_slots
        .iter()
        .any(|s| s.execution == SlotExecution::Unknown)
        || comparison_native_execution == Some(NativeExecution::Unknown);
    Ok(SimulateSingleOutcome {
        data: outcome_data,
        disposition,
        calls_used: u64::from(calls_used),
        saw_unknown,
        published_report_path: Some(report_path),
        #[cfg(unix)]
        published_file: Some(published_file),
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
async fn simulate_answer_batch_with_cleanup_timeout<F, Fut>(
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
async fn simulate_answer_batch_with_runner<F, Fut>(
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

    let store = Store::read_only(config)?.context("journal not initialized")?;
    let database_id = store.database_identity()?.0;
    let mut matched: Vec<(u64, i64)> = Vec::new();
    let mut skipped_epochs: Vec<u64> = Vec::new();
    let resolved_user_override = opts
        .user_guidance_file
        .as_deref()
        .map(|p| read_cli_guidance_file(config_path, config, p, false, MAX_GUIDANCE_BYTES))
        .transpose()?;
    let resolved_rubric_override = opts
        .rubric_file
        .as_deref()
        .map(|p| {
            read_cli_guidance_file(config_path, config, p, true, MAX_ANSWERLOOP_GUIDANCE_BYTES)
        })
        .transpose()?;
    let resolved_sharpen_override = opts
        .sharpen_guidance_file
        .as_deref()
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
    let resolved_select_override = opts
        .select_guidance_file
        .as_deref()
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
        require_submitted: opts.start_from == StartFrom::Submitted,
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
        return Ok(json!({
            "batch": true,
            "private": true,
            "mode": "dry_run",
            "confirmed": false,
            "dry_run": true,
            "submits_to_minepoa": false,
            "mutates_production_journal": false,
            "start_from": opts.start_from.as_str(),
            "epoch_range": {"start": opts.start_epoch, "end": opts.end_epoch},
            "epochs_requested": requested_count,
            "epochs_matched": matched.len(),
            "skipped_epochs": skipped_epochs,
            "errors": errors,
            "planned_total_calls": planned_total_calls,
            "approved_max_total_calls": opts.max_total_calls,
            "child_report_dir": child_report_dir_str,
            "aggregate_output": aggregate_output_str,
            "stage_routes": stage_routes,
            "runs": previews,
            "next_action": "rerun with --confirm to execute sequential local simulation calls across the matched epochs (never submits to MinePOA)",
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
    let mut nat_triplets = 0u64;
    let mut nat_crammed = 0u64;
    let mut nat_overlap = 0u64;
    let mut total_calls_used_known = 0u64;
    let mut total_calls_attempted = 0u64;
    let mut epochs_with_unknown_calls_used = 0u64;
    struct ChildReportRef {
        run_index: usize,
        report_path: PathBuf,
        filename: String,
        #[cfg(unix)]
        published_file: crate::fs_util::PublishedFile,
    }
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
                "failure_stage": "halted_after_unknown_slot",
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
                            "failure_stage": failure_stage,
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
                        if wn["one_word_sentence_triplet"] == true {
                            nat_triplets = nat_triplets.saturating_add(1);
                        }
                        if wn["crammed_all_words_single_sentence"] == true {
                            nat_crammed = nat_crammed.saturating_add(1);
                        }
                        if wn["high_history_overlap"] == true {
                            nat_overlap = nat_overlap.saturating_add(1);
                        }
                        runs.push(json!({
                            "epoch": epoch,
                            "operation_id": op_id,
                            "run_id": res["run_id"],
                            "report_path": res["report_path"],
                            "report_path_verified": res["report_path_verified"],
                            "report_locator_status": res["report_locator_status"],
                            "published_filename": res["published_filename"],
                            "verdict": verdict,
                            "preferred": preferred,
                            "comparison_basis": comparison_basis,
                            "eligibility_assessed": eligibility_assessed,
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
                        "failure_stage": "report_publication_failed",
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
                        "failure_stage": failure_stage,
                        "calls_used": if observed_attempts == 0 { json!(0) } else { Value::Null },
                        "calls_attempted": observed_attempts,
                        "duration_seconds": epoch_elapsed,
                    }));
                }
            }
        }
    }

    let total_duration_seconds = batch_started.elapsed().as_secs();
    let epochs_simulated = matched
        .len()
        .saturating_sub(errors as usize)
        .saturating_sub(skipped_after_unknown);
    let partial = errors > 0 && epochs_simulated > 0;
    let all_failed = epochs_simulated == 0;
    let report_path = if let Some(path) = &opts.output {
        path.clone()
    } else {
        child_report_dir.join(format!("{batch_run_id}.json"))
    };
    let report_path_str = validate_utf8_path(&report_path, "simulation report")?;
    let total_calls = if epochs_with_unknown_calls_used == 0 {
        json!(total_calls_used_known)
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
    let child_dir_verified = pinned_dir_matches_path(child_dir_fd, &child_report_dir);
    #[cfg(not(unix))]
    let child_dir_verified = child_report_dir.exists();
    let advertised_child_dir = if child_dir_verified {
        json!(child_report_dir_str)
    } else {
        Value::Null
    };
    // Re-qualify every child report locator at aggregate finalization against its retained
    // open `PublishedFile` descriptor (preventing unlink+inode reuse across the batch) so a
    // directory move or replacement during a later epoch invalidates earlier child paths too.
    for child in &child_refs {
        #[cfg(unix)]
        let still_verified = published_path_matches_file(
            child_dir_fd,
            std::ffi::OsStr::new(&child.filename),
            &child.report_path,
            &child.published_file,
        );
        #[cfg(not(unix))]
        let still_verified = child.report_path.exists();
        if !still_verified && let Some(run) = runs.get_mut(child.run_index) {
            run["report_path"] = Value::Null;
            run["report_path_verified"] = json!(false);
            run["report_locator_status"] = json!("directory_moved_during_execution");
        }
    }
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
        "run_id": batch_run_id,
        "published_filename": report_name_str,
        "child_report_dir": advertised_child_dir,
        "child_report_dir_verified": child_dir_verified,
        "start_from": opts.start_from.as_str(),
        "epoch_range": {"start": opts.start_epoch, "end": opts.end_epoch},
        "epochs_requested": requested_count,
        "epochs_simulated": epochs_simulated,
        "halted_after_unknown": halted_after_unknown,
        "skipped_after_unknown": skipped_after_unknown,
        "skipped_epochs": skipped_epochs,
        "partial": partial,
        "all_failed": all_failed,
        "wins": wins,
        "losses": losses,
        "ties": ties,
        "assessed_ties": ties.saturating_sub(identical_unassessed),
        "identical_unassessed": identical_unassessed,
        "assessed_comparisons": assessed_comparisons,
        "undecided": undecided,
        "errors": errors,
        "naturalness_flags": {
            "one_word_sentence_triplet": nat_triplets,
            "crammed_all_words_single_sentence": nat_crammed,
            "high_history_overlap": nat_overlap,
        },
        "planned_total_calls": if opts.max_total_calls.is_some() { json!(batch_planned_total) } else { Value::Null },
        "approved_max_total_calls": opts.max_total_calls,
        "total_calls": total_calls,
        "total_calls_used_known": total_calls_used_known,
        "total_calls_attempted": total_calls_attempted,
        "epochs_with_unknown_calls_used": epochs_with_unknown_calls_used,
        "total_duration_seconds": total_duration_seconds,
        "runs": runs,
    });
    let report_bytes = serde_json::to_vec_pretty(&summary)?;
    #[cfg(unix)]
    match crate::fs_util::atomic_write_new_in_dir(
        aggregate_dir_fd,
        report_name,
        &report_bytes,
        "agmi-sim-batch",
    ) {
        Ok(agg_published) => {
            let verified = published_path_matches_file(
                aggregate_dir_fd,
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
                aggregate_dir_fd,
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
        let _ = aggregate_dir_fd;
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
                select_failure: None,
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
                select_failure: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                    user_guidance_file: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Submitted,
                    max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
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
                    user_guidance_file: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    max_total_calls: None,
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
                        user_guidance_file: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        max_total_calls: None,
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
                    user_guidance_file: None,
                    rubric_file: Some(config.network.credential_file.clone()),
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                        user_guidance_file: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        max_total_calls: None,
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
                    user_guidance_file: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Fresh,
                    max_total_calls: None,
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
                        user_guidance_file: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                    user_guidance_file: None,
                    rubric_file: None,
                    sharpen_guidance_file: None,
                    select_guidance_file: None,
                    start_from: StartFrom::Submitted,
                    max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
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
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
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
                            select_failure: None,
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
        assert!(
            summary["simulated_local_comparison"]["requested_route"].is_object(),
            "simulated_local_comparison must include requested_route"
        );
        assert!(report_path.exists());

        let (db_id, _) = Store::read_only(&config)
            .unwrap()
            .unwrap()
            .database_identity()
            .unwrap();
        let mut saw_incumbent_first = false;
        let mut saw_challenger_first = false;
        let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let base_op: (String, String, i64, String) = conn
            .query_row(
                "SELECT request, payload, generation, revision FROM operations WHERE id = ?1",
                params![native_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        let mut candidate_ops: Vec<(i64, u64, PresentationOrder)> = vec![(
            native_id,
            50,
            deterministic_presentation_order(&db_id, native_id, 1),
        )];
        let mut next_epoch = 53u64;
        while !(candidate_ops
            .iter()
            .any(|(_, _, o)| *o == PresentationOrder::IncumbentFirst)
            && candidate_ops
                .iter()
                .any(|(_, _, o)| *o == PresentationOrder::ChallengerFirst))
        {
            let mut req_val: Value = serde_json::from_str(&base_op.0).unwrap();
            req_val["epoch"] = json!(next_epoch);
            req_val["solver"]["epoch"] = json!(next_epoch);
            let work_key = format!("{next_epoch}:native-order");
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,generation,revision,next_at,created_at,updated_at)
                 VALUES('answer',?1,'final',?2,?3,?4,?5,0,1,1)",
                params![
                    work_key,
                    serde_json::to_string(&req_val).unwrap(),
                    base_op.1,
                    base_op.2,
                    base_op.3,
                ],
            )
            .unwrap();
            let op_id = conn.last_insert_rowid();
            let order = deterministic_presentation_order(&db_id, op_id, 1);
            candidate_ops.push((op_id, next_epoch, order));
            next_epoch += 1;
        }
        drop(conn);

        for target_order in [
            PresentationOrder::IncumbentFirst,
            PresentationOrder::ChallengerFirst,
        ] {
            let (op_id, epoch, order) = candidate_ops
                .iter()
                .copied()
                .find(|(_, _, o)| *o == target_order)
                .unwrap();
            let (preserves_rules_a, preserves_rules_b) = match order {
                PresentationOrder::IncumbentFirst => (false, true),
                PresentationOrder::ChallengerFirst => (true, false),
            };
            let single_report = report_dir.join(format!("one-sided-{}.json", order.as_str()));
            let one_sided =
                simulate_answer_with_runner(
                    &config_path,
                    &config,
                    &SimulateAnswerOptions {
                        operation_id: op_id,
                        pitch_count: Some(1),
                        max_sharpen_rounds: Some(0),
                        model: None,
                        pitch_model: None,
                        sharpen_model: None,
                        select_model: None,
                        user_guidance_file: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        max_total_calls: None,
                        output: Some(single_report),
                        confirm: true,
                    },
                    move |req, _, _| async move {
                        match req {
                            NativeRequest::Answer(_) => Ok(fake_ok_answer(
                                "Simulated state and journal answer preserving all hard rules.",
                            )),
                            NativeRequest::Select(_) => Ok(NativeCompletion {
                                result: Ok(NativeArtifact::Select(SelectArtifact {
                                    choice: SelectChoice::Tie,
                                    reason_code: SelectReasonCode::TieEquivalent,
                                    grade_a: 2,
                                    grade_b: 2,
                                    preserves_rules_a,
                                    preserves_rules_b,
                                    rationale:
                                        "Incumbent broke rules while challenger preserved rules."
                                            .into(),
                                    provider: "test".into(),
                                    model: "openai/test".into(),
                                    run_id: "sim-sel-one-sided".into(),
                                })),
                                evidence: NativeAttemptCompletion {
                                    phase: NativePhase::ArtifactValidation,
                                    execution: NativeExecution::Completed,
                                    outcome: NativeOutcome::Captured,
                                    reason_code: NativeReasonCode::Captured,
                                    grade_failure: None,
                                    select_failure: None,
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
                one_sided["simulated_local_comparison"]["presentation_order"],
                order.as_str()
            );
            assert_eq!(
                one_sided["simulated_local_comparison"]["preferred"],
                "no_decision"
            );
            assert_eq!(
                one_sided["simulated_local_comparison"]["decision"],
                "no_decision"
            );
            assert_eq!(
                one_sided["simulated_local_comparison"]["reason_code"],
                "incumbent_disqualified_rules_not_preserved"
            );

            let batch_report = report_dir.join(format!("one-sided-batch-{}.json", order.as_str()));
            let batch_one_sided =
                simulate_answer_batch_with_runner(
                    &config_path,
                    &config,
                    &SimulateAnswerBatchOptions {
                        start_epoch: epoch,
                        end_epoch: epoch,
                        pitch_count: Some(1),
                        max_sharpen_rounds: Some(0),
                        model: None,
                        pitch_model: None,
                        sharpen_model: None,
                        select_model: None,
                        user_guidance_file: None,
                        rubric_file: None,
                        sharpen_guidance_file: None,
                        select_guidance_file: None,
                        start_from: StartFrom::Fresh,
                        max_total_calls: None,
                        output: Some(batch_report),
                        confirm: true,
                    },
                    move |req, _, _| async move {
                        match req {
                            NativeRequest::Answer(_) => Ok(fake_ok_answer(
                                "Simulated state and journal answer preserving all hard rules.",
                            )),
                            NativeRequest::Select(_) => Ok(NativeCompletion {
                                result: Ok(NativeArtifact::Select(SelectArtifact {
                                    choice: SelectChoice::Tie,
                                    reason_code: SelectReasonCode::TieEquivalent,
                                    grade_a: 2,
                                    grade_b: 2,
                                    preserves_rules_a,
                                    preserves_rules_b,
                                    rationale:
                                        "Incumbent broke rules while challenger preserved rules."
                                            .into(),
                                    provider: "test".into(),
                                    model: "openai/test".into(),
                                    run_id: "sim-sel-one-sided-batch".into(),
                                })),
                                evidence: NativeAttemptCompletion {
                                    phase: NativePhase::ArtifactValidation,
                                    execution: NativeExecution::Completed,
                                    outcome: NativeOutcome::Captured,
                                    reason_code: NativeReasonCode::Captured,
                                    grade_failure: None,
                                    select_failure: None,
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
            assert_eq!(batch_one_sided["ties"], 0);
            assert_eq!(batch_one_sided["undecided"], 1);
            assert_eq!(batch_one_sided["runs"][0]["verdict"], "undecided");
            assert_eq!(batch_one_sided["runs"][0]["preferred"], "no_decision");
            match order {
                PresentationOrder::IncumbentFirst => saw_incumbent_first = true,
                PresentationOrder::ChallengerFirst => saw_challenger_first = true,
            }
        }
        assert!(saw_incumbent_first && saw_challenger_first);
    }

    #[tokio::test]
    async fn simulate_answer_supports_user_guidance_file_override_and_comparison_route() {
        let (dir, config, _al_id, native_id) = sim_fixture();
        let config_path = dir.path().join("config.toml");
        let override_path = dir.path().join("custom-user-guidance.md");
        std::fs::write(&override_path, "Custom CLI user guidance override.").unwrap();
        let reconstructed = reconstruct_inputs(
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
                user_guidance_file: Some(override_path),
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: None,
                output: None,
                confirm: false,
            },
        )
        .unwrap();
        assert_eq!(
            reconstructed.user_guidance,
            "Custom CLI user guidance override."
        );
        assert_eq!(reconstructed.provenance["user_guidance"], "cli_override");

        // User guidance supports up to 64 KiB (not capped at 16 KiB stage limit) and rejects 64 KiB + 1.
        let path_20k = dir.path().join("user-guidance-20k.md");
        std::fs::write(&path_20k, "a".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES + 1)).unwrap();
        let path_64k = dir.path().join("user-guidance-64k.md");
        std::fs::write(&path_64k, "b".repeat(MAX_GUIDANCE_BYTES)).unwrap();
        let path_64k_plus = dir.path().join("user-guidance-64k-plus.md");
        std::fs::write(&path_64k_plus, "c".repeat(MAX_GUIDANCE_BYTES + 1)).unwrap();
        assert!(
            read_cli_guidance_file(&config_path, &config, &path_20k, false, MAX_GUIDANCE_BYTES)
                .is_ok()
        );
        assert!(
            read_cli_guidance_file(&config_path, &config, &path_64k, false, MAX_GUIDANCE_BYTES)
                .is_ok()
        );
        assert!(
            read_cli_guidance_file(
                &config_path,
                &config,
                &path_64k_plus,
                false,
                MAX_GUIDANCE_BYTES
            )
            .is_err()
        );
    }

    #[test]
    fn parse_epoch_range_validates_bounds() {
        assert_eq!(parse_epoch_range("150").unwrap(), (150, 150));
        assert_eq!(parse_epoch_range("150-169").unwrap(), (150, 169));
        assert!(parse_epoch_range("").is_err());
        assert!(parse_epoch_range("160-150").is_err());
        assert!(
            parse_epoch_range("100-120").is_err(),
            "21 epochs exceeds cap of 20"
        );
        assert!(parse_epoch_range("-5-10").is_err());
        assert!(parse_epoch_range("abc-def").is_err());
    }

    #[tokio::test]
    async fn simulate_answer_batch_dry_run_and_confirmed_aggregates_verdicts_and_duration() {
        let (dir, config, _al_id, native_id) = sim_fixture();
        // Seed explicit epochs 52 and 54 (leaving epoch 53 missing -> skipped_epochs: [53]).
        {
            let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
            let req_52 = json!({
                "epoch": 52,
                "solver": {
                    "id": "native-52",
                    "kind": "answer",
                    "epoch": 52,
                    "min_chars": 10,
                    "max_chars": 500,
                    "words": ["state", "journal"],
                    "history": [],
                    "core_guidance": "Answer cleanly.",
                    "guidance": "Keep it tight."
                }
            });
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer','52:native','final',?1,?2,?3,0,1,0,1700000050,1700000050)",
                params![
                    serde_json::to_string(&req_52).unwrap(),
                    json!({"answer": "Older state journal baseline answer."}).to_string(),
                    config.lane_revision(LaneId::Answer).unwrap(),
                ],
            )
            .unwrap();
            let req_54 = json!({
                "epoch": 54,
                "solver": {
                    "id": "native-54",
                    "kind": "answer",
                    "epoch": 54,
                    "min_chars": 10,
                    "max_chars": 500,
                    "words": ["clarity", "ledger"],
                    "history": [],
                    "core_guidance": "Answer cleanly.",
                    "guidance": "Keep it tight."
                }
            });
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer','54:native','final',?1,?2,?3,0,1,0,1700000100,1700000100)",
                params![
                    serde_json::to_string(&req_54).unwrap(),
                    json!({"answer": "Historical clarity ledger baseline answer."}).to_string(),
                    config.lane_revision(LaneId::Answer).unwrap(),
                ],
            )
            .unwrap();
        }
        let _ = native_id;
        let config_path = dir.path().join("config.toml");
        let report_dir = dir.path().join("sim-batch-out");
        std::fs::create_dir(&report_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&report_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let batch_report_path = report_dir.join("batch-report.json");
        let base_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 54,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: Some(batch_report_path.clone()),
            confirm: false,
        };

        // 1. Dry-run preview invokes zero model calls and reports skipped epoch 53.
        let mut dry_calls = 0usize;
        let preview = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &base_opts,
            |_req, _model, _timeout| {
                dry_calls += 1;
                async { panic!("dry-run must never execute model calls") }
            },
        )
        .await
        .unwrap();
        assert_eq!(dry_calls, 0);
        assert_eq!(preview["batch"], true);
        assert_eq!(preview["dry_run"], true);
        assert_eq!(preview["epochs_requested"], 3);
        assert_eq!(preview["epochs_matched"], 2);
        assert_eq!(preview["skipped_epochs"], json!([53]));
        assert!(!batch_report_path.exists());

        // 2. Confirmed run executes epochs 52 & 54 sequentially, writes 0600 batch report,
        //    tallies win + tie, and records duration_seconds.
        let confirmed_opts = SimulateAnswerBatchOptions {
            confirm: true,
            ..base_opts
        };
        let summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &confirmed_opts,
            |req, _model, _timeout| async move {
                match req {
                    NativeRequest::Answer(task) => {
                        let ep = task.request().epoch;
                        let answer = if ep == 54 {
                            // Identical to historical baseline -> tie without extra select!
                            "Historical clarity ledger baseline answer.".to_owned()
                        } else {
                            format!(
                                "Simulated crisp winner including {} for epoch {}.",
                                task.request().words.join(" and "),
                                ep
                            )
                        };
                        Ok(fake_ok_answer(&answer))
                    }
                    NativeRequest::Select(task) => {
                        // Prefer whichever candidate starts with "Simulated" with consistent grades.
                        let (choice, grade_a, grade_b) =
                            if task.request().candidate_a.starts_with("Simulated") {
                                (SelectChoice::A, 9, 7)
                            } else {
                                (SelectChoice::B, 7, 9)
                            };
                        Ok(NativeCompletion {
                            result: Ok(NativeArtifact::Select(SelectArtifact {
                                choice,
                                reason_code: SelectReasonCode::StrongerMechanism,
                                grade_a,
                                grade_b,
                                preserves_rules_a: true,
                                preserves_rules_b: true,
                                rationale: "simulated stronger".into(),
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
                                select_failure: None,
                                process_failure: None,
                                collected_at: Some(now()),
                                preflight_started_at: Some(now()),
                                inference_spawned_at: Some(now()),
                                reported: Default::default(),
                                cancellation: Default::default(),
                            },
                        })
                    }
                    _ => unreachable!("unexpected stage in 1-pitch 0-sharpen batch"),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(summary["batch"], true);
        assert_eq!(summary["confirmed"], true);
        assert_eq!(summary["epochs_simulated"], 2);
        assert_eq!(summary["skipped_epochs"], json!([53]));
        assert_eq!(summary["wins"], 1);
        assert_eq!(summary["ties"], 1);
        assert_eq!(summary["identical_unassessed"], 1);
        assert_eq!(summary["assessed_ties"], 0);
        assert_eq!(summary["assessed_comparisons"], 1);
        assert_eq!(summary["losses"], 0);
        assert_eq!(summary["errors"], 0);
        assert!(summary["total_duration_seconds"].as_u64().is_some());
        assert_eq!(summary["runs"].as_array().unwrap().len(), 2);
        assert_eq!(summary["runs"][0]["eligibility_assessed"], true);
        assert_eq!(summary["runs"][1]["eligibility_assessed"], false);
        assert_eq!(
            summary["runs"][1]["comparison_basis"],
            "identical_to_historical_baseline"
        );
        assert_eq!(summary["partial"], false);
        assert_eq!(summary["all_failed"], false);
        assert!(summary["child_report_dir"].is_string());
        assert!(summary["runs"][0]["generation_requested_route"].is_object());
        assert!(summary["runs"][0]["comparison_requested_route"].is_object());
        assert!(batch_report_path.exists());

        // 2b. R1-05 regression: when Select marks both candidates ineligible (`neither_eligible`),
        //     batch must count undecided=1, ties=0, identical_unassessed=0, and assessed_comparisons=1.
        let ne_report = report_dir.join("batch-neither-eligible.json");
        let ne_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            output: Some(ne_report.clone()),
            ..confirmed_opts.clone()
        };
        let ne_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &ne_opts,
            |req, _model, _timeout| async move {
                match req {
                    NativeRequest::Answer(task) => Ok(fake_ok_answer(&format!(
                        "Simulated neither-eligible draft with {} for epoch {}.",
                        task.request().words.join(" and "),
                        task.request().epoch
                    ))),
                    NativeRequest::Select(_) => Ok(NativeCompletion {
                        result: Ok(NativeArtifact::Select(SelectArtifact {
                            choice: SelectChoice::Tie,
                            reason_code: SelectReasonCode::TieEquivalent,
                            grade_a: 0,
                            grade_b: 0,
                            preserves_rules_a: false,
                            preserves_rules_b: false,
                            rationale: "neither candidate satisfies rules".into(),
                            provider: "test".into(),
                            model: "openai/test".into(),
                            run_id: "sim-ne".into(),
                        })),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::ArtifactValidation,
                            execution: NativeExecution::Completed,
                            outcome: NativeOutcome::Captured,
                            reason_code: NativeReasonCode::Captured,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                    }),
                    _ => unreachable!(),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(ne_summary["wins"], 0);
        assert_eq!(ne_summary["losses"], 0);
        assert_eq!(ne_summary["ties"], 0);
        assert_eq!(ne_summary["undecided"], 1);
        assert_eq!(ne_summary["identical_unassessed"], 0);
        assert_eq!(ne_summary["assessed_comparisons"], 1);
        assert_eq!(ne_summary["runs"][0]["preferred"], "neither_eligible");
        assert_eq!(ne_summary["runs"][0]["eligibility_assessed"], true);

        // 3. Confirmed batch where every epoch fails with an outer Err after attempting a call sets
        //    all_failed=true, keeps total_calls=null (never mixing used + attempted), and tracks
        //    total_calls_used_known, total_calls_attempted, and epochs_with_unknown_calls_used.
        let fail_report = report_dir.join("batch-all-failed.json");
        let fail_opts = SimulateAnswerBatchOptions {
            output: Some(fail_report.clone()),
            ..confirmed_opts.clone()
        };
        let fail_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &fail_opts,
            |_req, _model, _timeout| async { anyhow::bail!("simulated provider transport error") },
        )
        .await
        .unwrap();
        assert_eq!(fail_summary["all_failed"], true);
        assert_eq!(fail_summary["partial"], false);
        assert_eq!(fail_summary["epochs_simulated"], 0);
        assert_eq!(fail_summary["errors"], 1);
        assert_eq!(fail_summary["halted_after_unknown"], true);
        assert_eq!(fail_summary["skipped_after_unknown"], 1);
        assert!(fail_summary["total_calls"].is_null());
        assert_eq!(fail_summary["total_calls_used_known"], 0);
        assert_eq!(fail_summary["total_calls_attempted"], 1);
        assert_eq!(fail_summary["epochs_with_unknown_calls_used"], 1);
        assert_eq!(
            fail_summary["runs"][0]["failure_stage"],
            "execution_or_report_failed"
        );
        assert!(fail_summary["runs"][0]["calls_used"].is_null());
        assert_eq!(fail_summary["runs"][0]["calls_attempted"], 1);
        assert_eq!(fail_summary["runs"][1]["verdict"], "skipped");
        assert_eq!(
            fail_summary["runs"][1]["failure_stage"],
            "halted_after_unknown_slot"
        );
        assert_eq!(fail_summary["runs"][1]["calls_attempted"], 0);
        assert!(fail_report.exists());

        // 3b. Confirmed batch where EVERY matched epoch returns a REAL native preflight refusal
        //     (`Ok(NativeCompletion { execution: NotStarted, ... })`) MUST classify as error /
        //     `all_failed=true` (NEVER `undecided`!), with exact known calls_used=0 and attempted=2.
        let not_started_report = report_dir.join("batch-native-not-started.json");
        let not_started_opts = SimulateAnswerBatchOptions {
            output: Some(not_started_report.clone()),
            ..confirmed_opts.clone()
        };
        let ns_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &not_started_opts,
            |_req, _model, _timeout| async {
                Ok(NativeCompletion {
                    result: Err(NativeReasonCode::NativeAuthUnavailable),
                    evidence: NativeAttemptCompletion {
                        phase: NativePhase::Preflight,
                        execution: NativeExecution::NotStarted,
                        outcome: NativeOutcome::NotStarted,
                        reason_code: NativeReasonCode::NativeAuthUnavailable,
                        grade_failure: None,
                        select_failure: None,
                        process_failure: None,
                        collected_at: Some(now()),
                        preflight_started_at: Some(now()),
                        inference_spawned_at: None,
                        reported: Default::default(),
                        cancellation: Default::default(),
                    },
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(ns_summary["all_failed"], true);
        assert_eq!(ns_summary["partial"], false);
        assert_eq!(ns_summary["epochs_simulated"], 0);
        assert_eq!(ns_summary["undecided"], 0);
        assert_eq!(ns_summary["errors"], 2);
        assert_eq!(ns_summary["total_calls"], 0);
        assert_eq!(ns_summary["total_calls_used_known"], 0);
        assert_eq!(ns_summary["total_calls_attempted"], 2);
        assert_eq!(ns_summary["epochs_with_unknown_calls_used"], 0);
        assert_eq!(ns_summary["runs"][0]["verdict"], "error");
        assert_eq!(
            ns_summary["runs"][0]["failure_stage"],
            "native_prelaunch_refused"
        );
        assert_eq!(ns_summary["runs"][0]["calls_used"], 0);
        assert_eq!(ns_summary["runs"][0]["calls_attempted"], 1);
        assert!(not_started_report.exists());

        // 3c. Unix retained child-directory FD proof + non-UTF-8 --output rejection without panic.
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;

            // Non-UTF-8 `--output` path MUST return Err cleanly before spending any calls (no panic).
            let mut non_utf8_bytes = report_dir.as_os_str().as_encoded_bytes().to_vec();
            non_utf8_bytes.extend_from_slice(b"/bad-\xff.json");
            let bad_output = PathBuf::from(OsString::from_vec(non_utf8_bytes));
            let bad_opts = SimulateAnswerBatchOptions {
                output: Some(bad_output),
                confirm: false,
                ..confirmed_opts.clone()
            };
            assert!(
                simulate_answer_batch_with_runner(
                    &config_path,
                    &config,
                    &bad_opts,
                    |_req, _model, _timeout| async {
                        panic!("non-UTF-8 output must fail before running any model calls")
                    },
                )
                .await
                .is_err(),
                "non-UTF-8 --output must fail cleanly instead of panicking"
            );

            // Rename `<state_dir>/simulations` mid-batch during epoch 1: child reports for ALL
            // epochs MUST still publish into the exact pre-validated original directory inode!
            let sim_dir = config.state_dir.join("simulations");
            let moved_dir = dir.path().join("simulations-moved-mid-batch");
            let moved_once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let moved_flag = moved_once.clone();
            let sim_dir_cb = sim_dir.clone();
            let moved_dir_cb = moved_dir.clone();
            let fd_pin_report = report_dir.join("batch-fd-pinned.json");
            let fd_pin_opts = SimulateAnswerBatchOptions {
                output: Some(fd_pin_report.clone()),
                ..confirmed_opts.clone()
            };
            let fd_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &fd_pin_opts,
                move |req, _model, _timeout| {
                    if !moved_flag.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        std::fs::rename(&sim_dir_cb, &moved_dir_cb).unwrap();
                    }
                    async move {
                        match req {
                            NativeRequest::Answer(_) => {
                                Ok(fake_ok_answer("Historical clarity ledger baseline answer."))
                            }
                            NativeRequest::Select(_) => Ok(NativeCompletion {
                                result: Ok(NativeArtifact::Select(SelectArtifact {
                                    choice: SelectChoice::Tie,
                                    reason_code: SelectReasonCode::TieEquivalent,
                                    grade_a: 8,
                                    grade_b: 8,
                                    preserves_rules_a: true,
                                    preserves_rules_b: true,
                                    rationale: "tie".into(),
                                    provider: "test".into(),
                                    model: "openai/test".into(),
                                    run_id: "sim-sel-fd".into(),
                                })),
                                evidence: NativeAttemptCompletion {
                                    phase: NativePhase::ArtifactValidation,
                                    execution: NativeExecution::Completed,
                                    outcome: NativeOutcome::Captured,
                                    reason_code: NativeReasonCode::Captured,
                                    grade_failure: None,
                                    select_failure: None,
                                    process_failure: None,
                                    collected_at: Some(now()),
                                    preflight_started_at: Some(now()),
                                    inference_spawned_at: Some(now()),
                                    reported: Default::default(),
                                    cancellation: Default::default(),
                                },
                            }),
                            _ => unreachable!(),
                        }
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(fd_summary["epochs_simulated"], 2);
            assert!(
                !sim_dir.exists(),
                "child runs must use retained pinned FD and never recreate moved simulations path"
            );
            assert_eq!(
                fd_summary["child_report_dir_verified"], false,
                "moved child report directory must not be advertised as verified"
            );
            assert!(fd_summary["child_report_dir"].is_null());
            for run in fd_summary["runs"].as_array().unwrap() {
                let run_id = run["run_id"].as_str().unwrap();
                assert!(
                    moved_dir.join(format!("{run_id}.json")).exists(),
                    "child report {run_id}.json must land in the original pinned directory inode"
                );
                assert!(
                    run["report_path"].is_null(),
                    "moved directory child report must qualify stale report_path as null"
                );
                assert_eq!(run["report_path_verified"], false);
                assert_eq!(
                    run["report_locator_status"],
                    "directory_moved_during_execution"
                );
            }
            // Restore directory so subsequent sub-checks see clean layout.
            std::fs::rename(&moved_dir, &sim_dir).unwrap();

            // Rename `<state_dir>/simulations` DURING EPOCH 2 (after epoch 1 was already
            // published with a verified path!): BOTH epoch 1 AND epoch 2 MUST be re-qualified
            // to `report_path: null` / `report_path_verified: false` in BOTH returned AND
            // persisted aggregate JSON, and persisted aggregate JSON MUST NOT pre-claim an
            // unverified absolute `report_path` or `report_path_verified: true`!
            let moved_dir_ep2 = dir.path().join("simulations-moved-during-ep2");
            let ep2_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let ep2_calls_cb = ep2_calls.clone();
            let sim_dir_cb2 = sim_dir.clone();
            let moved_dir_cb2 = moved_dir_ep2.clone();
            let ep2_move_report = report_dir.join("batch-ep2-move.json");
            let ep2_move_opts = SimulateAnswerBatchOptions {
                output: Some(ep2_move_report.clone()),
                ..confirmed_opts.clone()
            };
            let ep2_move_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &ep2_move_opts,
                move |req, _model, _timeout| {
                    let n = ep2_calls_cb.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    // Epoch 1 does Answer (n=0) + Select (n=1); Epoch 2 starts at n=2!
                    if n == 2 {
                        std::fs::rename(&sim_dir_cb2, &moved_dir_cb2).unwrap();
                    }
                    async move {
                        match req {
                            NativeRequest::Answer(_) => {
                                Ok(fake_ok_answer("Historical clarity ledger baseline answer."))
                            }
                            NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::Tie)),
                            _ => unreachable!(),
                        }
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(ep2_move_summary["aggregate_report_published"], true);
            assert_eq!(ep2_move_summary["report_path_verified"], true);
            assert_eq!(ep2_move_summary["child_report_dir_verified"], false);
            for (idx, run) in ep2_move_summary["runs"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                assert!(
                    run["report_path"].is_null(),
                    "epoch {idx} child report_path must be invalidated when simulations dir moves during epoch 2"
                );
                assert_eq!(run["report_path_verified"], false);
                assert_eq!(
                    run["report_locator_status"],
                    "directory_moved_during_execution"
                );
            }
            let persisted_agg: Value =
                serde_json::from_slice(&std::fs::read(&ep2_move_report).unwrap()).unwrap();
            assert!(
                persisted_agg.get("report_path").is_none()
                    && persisted_agg.get("report_path_verified").is_none(),
                "persisted aggregate JSON must store relative published_filename without pre-claiming verified self-locator"
            );
            assert_eq!(persisted_agg["published_filename"], "batch-ep2-move.json");
            assert!(persisted_agg["runs"][0]["report_path"].is_null());
            std::fs::rename(&moved_dir_ep2, &sim_dir).unwrap();

            // Aggregate publication failure AFTER successful children (create a colliding file at
            // `--output` during epoch 1 so `atomic_write_new_in_dir` fails with AlreadyExists):
            // MUST return the complete batch accounting envelope with `aggregate_report_published=false`,
            // `failure_stage="aggregate_report_publication_failed"`, and preserved child totals!
            let agg_fail_path = report_dir.join("batch-agg-publish-conflict.json");
            let agg_fail_cb = agg_fail_path.clone();
            let conflict_written = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let conflict_cb = conflict_written.clone();
            let agg_fail_opts = SimulateAnswerBatchOptions {
                start_epoch: 52,
                end_epoch: 52,
                output: Some(agg_fail_path.clone()),
                ..confirmed_opts.clone()
            };
            let agg_fail_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &agg_fail_opts,
                move |req, _model, _timeout| {
                    if !conflict_cb.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        std::fs::write(&agg_fail_cb, b"pre-existing collision").unwrap();
                    }
                    async move {
                        match req {
                            NativeRequest::Answer(_) => {
                                Ok(fake_ok_answer("Fresh state journal aggregate fail test."))
                            }
                            NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::Tie)),
                            _ => unreachable!(),
                        }
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(agg_fail_summary["aggregate_report_published"], false);
            assert_eq!(agg_fail_summary["aggregate_durability_confirmed"], false);
            assert!(
                agg_fail_summary["published_filename"].is_null(),
                "uncreated aggregate report must NOT claim a published_filename"
            );
            assert!(agg_fail_summary["report_path"].is_null());
            assert_eq!(agg_fail_summary["report_path_verified"], false);
            assert_eq!(
                agg_fail_summary["report_locator_status"],
                "aggregate_publication_failed"
            );
            assert_eq!(
                agg_fail_summary["failure_stage"],
                "aggregate_report_publication_failed"
            );
            assert_eq!(agg_fail_summary["epochs_simulated"], 1);
            assert_eq!(agg_fail_summary["total_calls"], 2);
            assert_eq!(agg_fail_summary["total_calls_used_known"], 2);
            assert_eq!(agg_fail_summary["runs"][0]["report_path_verified"], true);
            let _ = std::fs::remove_file(&agg_fail_path);

            // Read-only (0500) output parent directory MUST fail preflight BEFORE spending any calls.
            let ro_dir = dir.path().join("sim-ro-0500");
            std::fs::create_dir(&ro_dir).unwrap();
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
            let ro_opts = SimulateAnswerBatchOptions {
                output: Some(ro_dir.join("should-fail.json")),
                confirm: true,
                ..confirmed_opts.clone()
            };
            let ro_res = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &ro_opts,
                |_req, _model, _timeout| async {
                    panic!("read-only 0500 output dir must refuse BEFORE running model calls")
                },
            )
            .await;
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700));
            }
            assert!(
                ro_res.is_err(),
                "read-only 0500 output parent must fail preflight before spend"
            );
        }

        // 3d. Submitted-seed batch (`start_from=submitted`, 1 sharpen round) where EVERY live
        //     Sharpen slot returns native `NotStarted` MUST classify as `error` / `all_failed=true`
        //     (NEVER `undecided` / exit 0!).
        let sub_ns_report = report_dir.join("batch-submitted-not-started.json");
        let sub_ns_opts = SimulateAnswerBatchOptions {
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            pitch_count: None,
            max_sharpen_rounds: Some(1),
            output: Some(sub_ns_report.clone()),
            ..confirmed_opts.clone()
        };
        let sub_ns_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &sub_ns_opts,
            |_req, _model, _timeout| async {
                Ok(NativeCompletion {
                    result: Err(NativeReasonCode::NativeAuthUnavailable),
                    evidence: NativeAttemptCompletion {
                        phase: NativePhase::Preflight,
                        execution: NativeExecution::NotStarted,
                        outcome: NativeOutcome::NotStarted,
                        reason_code: NativeReasonCode::NativeAuthUnavailable,
                        grade_failure: None,
                        select_failure: None,
                        process_failure: None,
                        collected_at: Some(now()),
                        preflight_started_at: Some(now()),
                        inference_spawned_at: None,
                        reported: Default::default(),
                        cancellation: Default::default(),
                    },
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(sub_ns_summary["all_failed"], true);
        assert_eq!(sub_ns_summary["epochs_simulated"], 0);
        assert_eq!(sub_ns_summary["undecided"], 0);
        assert_eq!(sub_ns_summary["errors"], 2);
        assert_eq!(sub_ns_summary["total_calls"], 0);
        assert_eq!(sub_ns_summary["total_calls_used_known"], 0);
        assert_eq!(sub_ns_summary["total_calls_attempted"], 2);
        assert_eq!(sub_ns_summary["runs"][0]["verdict"], "error");
        assert_eq!(
            sub_ns_summary["runs"][0]["failure_stage"],
            "native_prelaunch_refused"
        );
        assert!(sub_ns_report.exists());

        // 3e. Comparison `Select` returning `Completed/Invalid` MUST classify as
        //     `execution_refused` / `comparison_artifact_invalid` (NOT `Completed`/`undecided`).
        let inv_cmp_report = report_dir.join("batch-invalid-comparison.json");
        let inv_cmp_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            output: Some(inv_cmp_report.clone()),
            ..confirmed_opts.clone()
        };
        let inv_cmp_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &inv_cmp_opts,
            |req, _model, _timeout| async move {
                match req {
                    NativeRequest::Answer(_) => {
                        Ok(fake_ok_answer("Fresh simulated state journal draft."))
                    }
                    NativeRequest::Select(_) => Ok(NativeCompletion {
                        result: Err(NativeReasonCode::NativeArtifactInvalid),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::ArtifactValidation,
                            execution: NativeExecution::Completed,
                            outcome: NativeOutcome::Invalid,
                            reason_code: NativeReasonCode::NativeArtifactInvalid,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                    }),
                    _ => unreachable!(),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(inv_cmp_summary["all_failed"], true);
        assert_eq!(inv_cmp_summary["undecided"], 0);
        assert_eq!(inv_cmp_summary["errors"], 1);
        assert_eq!(
            inv_cmp_summary["runs"][0]["failure_stage"],
            "comparison_artifact_invalid"
        );
        assert_eq!(inv_cmp_summary["total_calls"], 2);
        assert_eq!(inv_cmp_summary["total_calls_used_known"], 2);

        // 3f. Submitted-seed zero-attempt budget refusal (live AnswerLoop disabled,
        //     max_attempts_per_work=1, NO CLI `--max-sharpen-rounds` override -> 0 runner calls),
        //     submitted-seed first-Sharpen-`Unknown` refusal, AND legitimate submitted-seed
        //     Sharpen+Select `KeepIncumbent` (`Completed`).
        {
            let mut capped_cfg = config.clone();
            capped_cfg.capabilities.answer.preparation.answer_loop = None;
            capped_cfg
                .capabilities
                .answer
                .preparation
                .max_attempts_per_work = crate::config::CountLimit::Bounded(1);
            let zero_attempt_report = report_dir.join("batch-submitted-zero-attempt.json");
            let zero_attempt_opts = SimulateAnswerBatchOptions {
                start_epoch: 52,
                end_epoch: 52,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                pitch_count: None,
                max_sharpen_rounds: None,
                output: Some(zero_attempt_report.clone()),
                ..confirmed_opts.clone()
            };
            let zero_summary = simulate_answer_batch_with_runner(
                &config_path,
                &capped_cfg,
                &zero_attempt_opts,
                |_req, _model, _timeout| async {
                    panic!("zero-headroom budget cap must not invoke runner")
                },
            )
            .await
            .unwrap();
            assert_eq!(zero_summary["all_failed"], true);
            assert_eq!(zero_summary["epochs_simulated"], 0);
            assert_eq!(zero_summary["undecided"], 0);
            assert_eq!(zero_summary["errors"], 1);
            assert_eq!(zero_summary["total_calls_attempted"], 0);
            assert_eq!(
                zero_summary["runs"][0]["failure_stage"],
                "insufficient_budget_for_sharpen"
            );

            // First live Sharpen returns `Unknown` -> seed remains incumbent, MUST classify as
            // `ExecutionRefused` / `native_execution_unknown` (never `Completed`/`undecided`).
            let unk_report = report_dir.join("batch-submitted-unknown.json");
            let unk_opts = SimulateAnswerBatchOptions {
                start_epoch: 52,
                end_epoch: 52,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                pitch_count: None,
                max_sharpen_rounds: Some(1),
                output: Some(unk_report.clone()),
                ..confirmed_opts.clone()
            };
            let unk_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &unk_opts,
                |_req, _model, _timeout| async {
                    Ok(NativeCompletion {
                        result: Err(NativeReasonCode::HermesTimeout),
                        evidence: NativeAttemptCompletion {
                            phase: NativePhase::Inference,
                            execution: NativeExecution::Unknown,
                            outcome: NativeOutcome::Unknown,
                            reason_code: NativeReasonCode::HermesTimeout,
                            grade_failure: None,
                            select_failure: None,
                            process_failure: None,
                            collected_at: Some(now()),
                            preflight_started_at: Some(now()),
                            inference_spawned_at: Some(now()),
                            reported: Default::default(),
                            cancellation: Default::default(),
                        },
                    })
                },
            )
            .await
            .unwrap();
            assert_eq!(unk_summary["all_failed"], true);
            assert_eq!(unk_summary["epochs_simulated"], 0);
            assert_eq!(unk_summary["undecided"], 0);
            assert_eq!(unk_summary["errors"], 1);
            assert_eq!(unk_summary["total_calls"], 1);
            assert_eq!(
                unk_summary["runs"][0]["failure_stage"],
                "native_execution_unknown"
            );

            // Legitimate submitted-seed Sharpen + Select `KeepIncumbent` (`Completed`!)
            let kept_report = report_dir.join("batch-submitted-kept-incumbent.json");
            let kept_opts = SimulateAnswerBatchOptions {
                start_epoch: 52,
                end_epoch: 52,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                pitch_count: None,
                max_sharpen_rounds: Some(1),
                output: Some(kept_report.clone()),
                ..confirmed_opts.clone()
            };
            let kept_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &kept_opts,
                |req, _model, _timeout| async move {
                    match req {
                        NativeRequest::Sharpen(_) => {
                            Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                        }
                        NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::Tie)),
                        _ => unreachable!(),
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(kept_summary["all_failed"], false);
            assert_eq!(kept_summary["epochs_simulated"], 1);
            assert_eq!(kept_summary["errors"], 0);
            assert_eq!(kept_summary["total_calls"], 2);

            // Submitted-seed valid Sharpen followed by invalid in-loop Select (`Completed/Invalid`)
            // MUST classify as `ExecutionRefused` / `select_artifact_invalid` (NEVER `Completed` /
            // `undecided`!), preserving the 2 used calls.
            let invalid_sel_report = report_dir.join("batch-submitted-invalid-select.json");
            let invalid_sel_opts = SimulateAnswerBatchOptions {
                start_epoch: 52,
                end_epoch: 52,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                pitch_count: None,
                max_sharpen_rounds: Some(1),
                output: Some(invalid_sel_report.clone()),
                ..confirmed_opts.clone()
            };
            let invalid_sel_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &invalid_sel_opts,
                |req, _model, _timeout| async move {
                    match req {
                        NativeRequest::Sharpen(_) => {
                            Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                        }
                        NativeRequest::Select(_) => Ok(NativeCompletion {
                            result: Err(NativeReasonCode::NativeArtifactInvalid),
                            evidence: NativeAttemptCompletion {
                                phase: NativePhase::ArtifactValidation,
                                execution: NativeExecution::Completed,
                                outcome: NativeOutcome::Invalid,
                                reason_code: NativeReasonCode::NativeArtifactInvalid,
                                grade_failure: None,
                                select_failure: None,
                                process_failure: None,
                                collected_at: Some(now()),
                                preflight_started_at: Some(now()),
                                inference_spawned_at: Some(now()),
                                reported: Default::default(),
                                cancellation: Default::default(),
                            },
                        }),
                        _ => unreachable!(),
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(invalid_sel_summary["all_failed"], true);
            assert_eq!(invalid_sel_summary["epochs_simulated"], 0);
            assert_eq!(invalid_sel_summary["undecided"], 0);
            assert_eq!(invalid_sel_summary["errors"], 1);
            assert_eq!(invalid_sel_summary["total_calls"], 2);
            assert_eq!(
                invalid_sel_summary["runs"][0]["failure_stage"],
                "select_artifact_invalid"
            );

            // Multi-round submitted-seed: Round 1 captures valid `KeepIncumbent` (`Tie`), Round 2's
            // Select returns `Completed/Invalid`. Earlier captured Select MUST NOT mask Round 2's
            // invalid Select — MUST still classify as `select_artifact_invalid`, `epochs_simulated == 0`,
            // `errors == 1`, `total_calls == 4`!
            let multi_sel_report = report_dir.join("batch-submitted-round2-invalid-select.json");
            let multi_sel_opts = SimulateAnswerBatchOptions {
                start_epoch: 52,
                end_epoch: 52,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                pitch_count: None,
                max_sharpen_rounds: Some(2),
                output: Some(multi_sel_report.clone()),
                ..confirmed_opts.clone()
            };
            let select_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let select_calls_ref = select_calls.clone();
            let multi_sel_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &multi_sel_opts,
                move |req, _model, _timeout| {
                    let select_calls = select_calls_ref.clone();
                    async move {
                        match req {
                            NativeRequest::Sharpen(_) => {
                                Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                            }
                            NativeRequest::Select(_) => {
                                let n =
                                    select_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                if n == 0 {
                                    Ok(fake_ok_select(SelectChoice::Tie))
                                } else {
                                    Ok(NativeCompletion {
                                        result: Err(NativeReasonCode::NativeArtifactInvalid),
                                        evidence: NativeAttemptCompletion {
                                            phase: NativePhase::ArtifactValidation,
                                            execution: NativeExecution::Completed,
                                            outcome: NativeOutcome::Invalid,
                                            reason_code: NativeReasonCode::NativeArtifactInvalid,
                                            grade_failure: None,
                                            select_failure: None,
                                            process_failure: None,
                                            collected_at: Some(now()),
                                            preflight_started_at: Some(now()),
                                            inference_spawned_at: Some(now()),
                                            reported: Default::default(),
                                            cancellation: Default::default(),
                                        },
                                    })
                                }
                            }
                            _ => unreachable!(),
                        }
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(multi_sel_summary["all_failed"], true);
            assert_eq!(multi_sel_summary["epochs_simulated"], 0);
            assert_eq!(multi_sel_summary["undecided"], 0);
            assert_eq!(multi_sel_summary["errors"], 1);
            assert_eq!(multi_sel_summary["total_calls"], 4);
            assert_eq!(
                multi_sel_summary["runs"][0]["failure_stage"],
                "select_artifact_invalid"
            );

            // Multi-round submitted-seed early halt: Round 1 of 2 returns invalid Select ->
            // MUST halt immediately after recording & charging Round 1's terminal slot (2 calls,
            // NEVER spending doomed Round 2 Sharpen/Select calls!).
            let early_halt_report = report_dir.join("batch-submitted-round1-early-halt.json");
            let early_halt_opts = SimulateAnswerBatchOptions {
                start_epoch: 52,
                end_epoch: 52,
                start_from: StartFrom::Submitted,
                max_total_calls: None,
                pitch_count: None,
                max_sharpen_rounds: Some(2),
                output: Some(early_halt_report.clone()),
                ..confirmed_opts.clone()
            };
            let early_halt_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let early_halt_calls_ref = early_halt_calls.clone();
            let early_halt_summary = simulate_answer_batch_with_runner(
                &config_path,
                &config,
                &early_halt_opts,
                move |req, _model, _timeout| {
                    let count = early_halt_calls_ref.clone();
                    async move {
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        match req {
                            NativeRequest::Sharpen(_) => {
                                Ok(fake_ok_answer("Sharpened challenger state journal draft."))
                            }
                            NativeRequest::Select(_) => Ok(NativeCompletion {
                                result: Err(NativeReasonCode::NativeArtifactInvalid),
                                evidence: NativeAttemptCompletion {
                                    phase: NativePhase::ArtifactValidation,
                                    execution: NativeExecution::Completed,
                                    outcome: NativeOutcome::Invalid,
                                    reason_code: NativeReasonCode::NativeArtifactInvalid,
                                    grade_failure: None,
                                    select_failure: None,
                                    process_failure: None,
                                    collected_at: Some(now()),
                                    preflight_started_at: Some(now()),
                                    inference_spawned_at: Some(now()),
                                    reported: Default::default(),
                                    cancellation: Default::default(),
                                },
                            }),
                            _ => unreachable!(),
                        }
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(early_halt_summary["all_failed"], true);
            assert_eq!(early_halt_summary["epochs_simulated"], 0);
            assert_eq!(early_halt_summary["errors"], 1);
            assert_eq!(
                early_halt_summary["total_calls"], 2,
                "invalid Round 1 Select in 2-round submitted simulation must halt immediately without spending Round 2 calls"
            );
            assert_eq!(
                early_halt_calls.load(std::sync::atomic::Ordering::SeqCst),
                2
            );
            assert_eq!(
                early_halt_summary["runs"][0]["failure_stage"],
                "select_artifact_invalid"
            );
        }

        // 4. Canonical epoch selector ranks a bound rejected op ahead of a newer prepared-only row
        //    AND ignores a newer Unicode whitespace-only answer (matching Rust str::trim()).
        {
            let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
            let req_55 = json!({
                "epoch": 55,
                "solver": {
                    "id": "native-55",
                    "kind": "answer",
                    "epoch": 55,
                    "min_chars": 10,
                    "max_chars": 500,
                    "words": ["state", "journal"],
                    "history": [],
                    "core_guidance": "Answer cleanly.",
                    "guidance": ""
                }
            });
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,job_id,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer','55:bound-rej','rejected',?1,?2,'job-55',?3,0,1,0,1700000100,1700000100)",
                params![
                    serde_json::to_string(&req_55).unwrap(),
                    json!({"answer": "Bound rejected state journal answer."}).to_string(),
                    config.lane_revision(LaneId::Answer).unwrap(),
                ],
            )
            .unwrap();
            let bound_rej_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer','55:newer-prep','prepared',?1,?2,?3,0,1,0,1700000200,1700000200)",
                params![
                    serde_json::to_string(&req_55).unwrap(),
                    json!({"answer": "Newer prepared-only state journal answer."}).to_string(),
                    config.lane_revision(LaneId::Answer).unwrap(),
                ],
            )
            .unwrap();
            // Newer final row with Unicode NBSP/tab/newline whitespace-only answer MUST NOT mask bound_rej_id!
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer','55:newer-nbsp','final',?1,?2,?3,0,1,0,1700000300,1700000300)",
                params![
                    serde_json::to_string(&req_55).unwrap(),
                    json!({"answer": "\u{00A0}\t\n  "}).to_string(),
                    config.lane_revision(LaneId::Answer).unwrap(),
                ],
            )
            .unwrap();
            let ro = Store::read_only(&config).unwrap().unwrap();
            assert_eq!(
                ro.canonical_answer_operation_for_epoch_with_overrides(
                    55,
                    crate::store::SimulationSelectionOverrides::default()
                )
                .unwrap(),
                Some(bound_rej_id),
                "bound rejected valid answer must outrank newer prepared-only and Unicode-whitespace-only rows"
            );
        }
    }

    #[tokio::test]
    async fn batch_skips_overridden_or_unused_defaults_and_does_not_reopen_overrides() {
        let (tmp, mut config, _native_op_id, al_op_id) = sim_fixture();
        let config_path = tmp.path().join("config.toml");
        let missing_rubric = tmp.path().join("nonexistent-rubric.txt");
        let missing_sharpen = tmp.path().join("nonexistent-sharpen.txt");
        assert!(!missing_rubric.exists() && !missing_sharpen.exists());

        config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
            enabled: false,
            rubric: String::new().into(),
            rubric_file: Some(missing_rubric),
            sharpen_guidance: String::new().into(),
            sharpen_guidance_file: Some(missing_sharpen),
            ..AnswerLoopConfig::default()
        });

        let al_epoch = {
            let ro = Store::read_only(&config).unwrap().unwrap();
            ro.operation(al_op_id)
                .unwrap()
                .unwrap()
                .strict_epoch
                .unwrap()
        };
        let al_only_batch = SimulateAnswerBatchOptions {
            start_epoch: al_epoch,
            end_epoch: al_epoch,
            pitch_count: None,
            max_sharpen_rounds: None,
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        };
        let al_batch_out = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &al_only_batch,
            |_, _, _| async { unreachable!("dry-run must never invoke runner") },
        )
        .await
        .expect("batch on historical AnswerLoop epoch must skip unused nonexistent config fallback files");
        assert_eq!(al_batch_out["runs"][0]["operation_id"], json!(al_op_id));

        let conn = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let t_now = now();
        let ans_rev = config.lane_revision(LaneId::Answer).unwrap();
        let control_gen: i64 = conn
            .query_row(
                "SELECT generation FROM control WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for ep in [61u64, 62u64] {
            let req = json!({
                "solver": {
                    "id": format!("a{ep}-mc"),
                    "kind": "answer",
                    "epoch": ep,
                    "words": ["burn"],
                    "min_chars": 10,
                    "max_chars": 500,
                    "history": [],
                    "core_guidance": "Answer cleanly.",
                    "guidance": ""
                }
            });
            let pay = json!({"answer": format!("burn historical answer epoch {ep}")}).to_string();
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,request,payload,result,job_id,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer',?1,'final',?2,?3,'{}',?4,?5,?6,1,0,?7,?7)",
                rusqlite::params![
                    format!("{ep}:mc"),
                    req.to_string(),
                    pay,
                    format!("job-{ep}-mc"),
                    &ans_rev,
                    control_gen,
                    t_now
                ],
            )
            .unwrap();
        }
        let cli_rubric = tmp.path().join("cli-rubric.txt");
        let cli_sharpen = tmp.path().join("cli-sharpen.txt");
        let ranked_rubric_text = "RANKED_RUBRIC_SENTINEL";
        let ranked_sharpen_text = "RANKED_SHARPEN_SENTINEL";
        std::fs::write(&cli_rubric, ranked_rubric_text).unwrap();
        std::fs::write(&cli_sharpen, ranked_sharpen_text).unwrap();

        let confirmed_opts = SimulateAnswerBatchOptions {
            start_epoch: 61,
            end_epoch: 62,
            pitch_count: None,
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: Some(cli_rubric.clone()),
            sharpen_guidance_file: Some(cli_sharpen.clone()),
            select_guidance_file: None,
            start_from: StartFrom::Submitted,
            max_total_calls: None,
            output: None,
            confirm: true,
        };
        let seen_rubrics = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_rubrics_cb = std::sync::Arc::clone(&seen_rubrics);
        let cli_rubric_cb = cli_rubric.clone();
        let cli_sharpen_cb = cli_sharpen.clone();
        let out = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &confirmed_opts,
            move |req, _model, _timeout| {
                let seen = std::sync::Arc::clone(&seen_rubrics_cb);
                let r_path = cli_rubric_cb.clone();
                let s_path = cli_sharpen_cb.clone();
                async move {
                    let _ = std::fs::remove_file(&r_path);
                    let _ = std::fs::write(&s_path, "MUTATED_AFTER_RANKING");
                    match req {
                        NativeRequest::Sharpen(task) => {
                            let sr = task.request();
                            seen.lock().unwrap().push(sr.rubric.clone());
                            assert!(sr.sharpen_guidance.contains(ranked_sharpen_text));
                            Ok(fake_ok_answer("burn sharpened answer"))
                        }
                        NativeRequest::Select(task) => {
                            seen.lock().unwrap().push(task.request().rubric.clone());
                            Ok(fake_ok_select(SelectChoice::B))
                        }
                        NativeRequest::Answer(_) | NativeRequest::Grade(_) => {
                            unreachable!("submitted mode runs sharpen/select only")
                        }
                    }
                }
            },
        )
        .await
        .expect("batch with CLI overrides must skip nonexistent config fallbacks and use preloaded bytes");
        assert_eq!(out["errors"], json!(0));
        assert_eq!(out["epochs_simulated"], json!(2));
        let rubrics = seen_rubrics.lock().unwrap();
        assert!(rubrics.len() >= 2 && rubrics.iter().all(|r| r == ranked_rubric_text));
    }

    #[tokio::test]
    async fn simulate_delivers_select_critique_and_naturalness_lint_to_sharpen() {
        let (tmp, config, _native_op_id, al_op_id) = sim_fixture();
        let config_path = tmp.path().join("config.toml");
        // Update fixture operation words to 3 distinct words so triplet lint exercises cleanly.
        {
            let conn = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
            let raw: String = conn
                .query_row(
                    "SELECT request FROM operations WHERE id=?1",
                    [al_op_id],
                    |r| r.get(0),
                )
                .unwrap();
            let mut req: Value = serde_json::from_str(&raw).unwrap();
            req["solver"]["words"] = json!(["oasis", "prism", "yarrow"]);
            conn.execute(
                "UPDATE operations SET request=?2 WHERE id=?1",
                params![al_op_id, serde_json::to_string(&req).unwrap()],
            )
            .unwrap();
        }
        let opts = SimulateAnswerOptions {
            operation_id: al_op_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: true,
        };
        let seen_critique = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_cb = std::sync::Arc::clone(&seen_critique);
        let pitch_n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pitch_cb = std::sync::Arc::clone(&pitch_n);
        let res = simulate_answer_with_runner(
            &config_path,
            &config,
            &opts,
            move |req, _model, _timeout| {
                let seen = std::sync::Arc::clone(&seen_cb);
                let pn = std::sync::Arc::clone(&pitch_cb);
                async move {
                    match req {
                        NativeRequest::Answer(_) => {
                            let idx = pn.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if idx == 0 {
                                Ok(fake_ok_answer(
                                    "An oasis log opens one. A prism check opens one. A yarrow entry opens one.",
                                ))
                            } else {
                                Ok(fake_ok_answer(
                                    "Operators record oasis relays using prism checks and yarrow audits daily.",
                                ))
                            }
                        }
                        NativeRequest::Sharpen(task) => {
                            seen.lock()
                                .unwrap()
                                .push(task.request().critique_context.clone());
                            Ok(fake_ok_answer(
                                "Operators reconcile oasis relays and prism logs against each yarrow audit.",
                            ))
                        }
                        NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                        NativeRequest::Grade(_) => unreachable!(),
                    }
                }
            },
        )
        .await
        .expect("simulate must complete with critique_context wired into Sharpen");
        assert_eq!(res["execution_disposition"], json!("completed"));
        assert!(res["winner_naturalness"].is_object());
        let crits = seen_critique.lock().unwrap();
        assert_eq!(crits.len(), 1);
        assert!(
            crits[0].contains("Latest pairwise select note"),
            "Sharpen must receive resolved Select critique: {}",
            crits[0]
        );
        // Pitch metadata parity with live runtime/answerloop.rs: all Pitch slots record round=0.
        let report_path = PathBuf::from(res["report_path"].as_str().unwrap());
        let report_json: Value =
            serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
        let pitch_slots: Vec<&Value> = report_json["slots"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["stage"] == "pitch")
            .collect();
        assert_eq!(pitch_slots.len(), 2);
        assert!(
            pitch_slots.iter().all(|s| s["round"] == 0),
            "every simulated Pitch slot must match live reservation round=0: {pitch_slots:?}"
        );
    }

    #[tokio::test]
    async fn simulate_max_total_calls_rejects_before_launch_and_includes_comparison() {
        let (dir, cfg, op_loop, _op_native) = sim_fixture();
        let cfg_path = dir.path().join("config.toml");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let calls_ref = calls.clone();
        let err = simulate_answer_with_runner(
            &cfg_path,
            &cfg,
            &SimulateAnswerOptions {
                operation_id: op_loop,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: Some(5),
                output: None,
                confirm: true,
            },
            move |_, _, _| {
                calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(fake_ok_answer("unused")) }
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("--max-total-calls"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn simulate_max_total_calls_batch_rejects_whole_batch_before_any_launch() {
        let (dir, cfg, _op_native, _op_loop) = sim_fixture();
        let cfg_path = dir.path().join("config.toml");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let calls_ref = calls.clone();
        let err = simulate_answer_batch_with_runner(
            &cfg_path,
            &cfg,
            &SimulateAnswerBatchOptions {
                start_epoch: 50,
                end_epoch: 51,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: Some(10),
                output: None,
                confirm: true,
            },
            move |_, _, _| {
                calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(fake_ok_answer("unused")) }
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("--max-total-calls"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn simulate_max_total_calls_batch_halts_second_epoch_after_unknown() {
        let (dir, cfg, _op_native, _op_loop) = sim_fixture();
        let cfg_path = dir.path().join("config.toml");
        let seq = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seq_ref = seq.clone();
        let out = simulate_answer_batch_with_runner(
            &cfg_path,
            &cfg,
            &SimulateAnswerBatchOptions {
                start_epoch: 50,
                end_epoch: 51,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: Some(12),
                output: None,
                confirm: true,
            },
            move |_, _, _| {
                let n = seq_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Ok(fake_ok_answer(
                            "State machine journals preserve every commitment cleanly across restarts.",
                        ))
                    } else {
                        Ok(NativeCompletion {
                            result: Err(NativeReasonCode::HermesTimeout),
                            evidence: NativeAttemptCompletion {
                                phase: NativePhase::Inference,
                                execution: NativeExecution::Unknown,
                                outcome: NativeOutcome::Unknown,
                                reason_code: NativeReasonCode::HermesTimeout,
                                grade_failure: None,
                                select_failure: None,
                                process_failure: None,
                                collected_at: Some(now()),
                                preflight_started_at: Some(now()),
                                inference_spawned_at: Some(now()),
                                reported: Default::default(),
                                cancellation: Default::default(),
                            },
                        })
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(seq.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(out["halted_after_unknown"], json!(true));
        assert_eq!(out["skipped_after_unknown"], json!(1));
        assert_eq!(out["epochs_simulated"], json!(1));
        assert_eq!(out["runs"][1]["verdict"], json!("skipped"));
        assert_eq!(
            out["runs"][1]["failure_stage"],
            json!("halted_after_unknown_slot")
        );
    }

    #[tokio::test]
    async fn simulate_max_total_calls_not_started_not_charged_and_unknown_stops_spend() {
        let (dir, cfg, op_loop, _op_native) = sim_fixture();
        let cfg_path = dir.path().join("config.toml");
        let seq = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seq_ref = seq.clone();
        let out = simulate_answer_with_runner(
            &cfg_path,
            &cfg,
            &SimulateAnswerOptions {
                operation_id: op_loop,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(1),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: None,
                rubric_file: None,
                sharpen_guidance_file: None,
                select_guidance_file: None,
                start_from: StartFrom::Fresh,
                max_total_calls: Some(6),
                output: None,
                confirm: true,
            },
            move |_, _, _| {
                let n = seq_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Ok(fake_ok_answer(
                            "State machine journals preserve every commitment cleanly across restarts.",
                        ))
                    } else {
                        Ok(NativeCompletion {
                            result: Err(NativeReasonCode::HermesTimeout),
                            evidence: NativeAttemptCompletion {
                                phase: NativePhase::Inference,
                                execution: NativeExecution::Unknown,
                                outcome: NativeOutcome::Unknown,
                                reason_code: NativeReasonCode::HermesTimeout,
                                grade_failure: None,
                                select_failure: None,
                                process_failure: None,
                                collected_at: Some(now()),
                                preflight_started_at: Some(now()),
                                inference_spawned_at: Some(now()),
                                reported: Default::default(),
                                cancellation: Default::default(),
                            },
                        })
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(out["approved_max_total_calls"], json!(6));
        assert_eq!(out["calls_used"], json!(2));
        assert_eq!(
            out["stop_reason"],
            json!("incumbent_kept_after_slot_unknown")
        );
        assert_eq!(seq.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn qualification_delay_exhausting_run_deadline_returns_not_started_without_one_second_fallback()
     {
        use std::os::unix::fs::PermissionsExt;

        let expired_budget = SlotBudget {
            slot_timeout: Duration::from_secs(30),
            run_deadline_at: now() + 30,
            run_deadline_instant: tokio::time::Instant::now(),
        };
        assert!(expired_budget.launch_deadline().is_none());

        let mut allowance = Some(crate::decision::answer_loop::Allowance {
            approved: 2,
            spent: 0,
        });
        let mut calls_used = 0u32;
        let invoked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let invoked_ref = std::sync::Arc::clone(&invoked);
        let task = AnswerTask::new_answerloop_pitch(SolverRequest {
            id: "qual-expired-1".into(),
            kind: LaneId::Answer,
            epoch: 52,
            words: vec!["state".into()],
            min_chars: 10,
            max_chars: 200,
            assignment: None,
            candidate: None,
            history: Vec::new(),
            guidance: String::new(),
            core_guidance: "Write a clear answer.".into(),
            candidate_author: None,
            author_history: None,
        })
        .unwrap();
        let (comp, exec, outcome) = run_counted_slot(
            &mut allowance,
            &mut calls_used,
            &mut move |_, _, _| {
                invoked_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(fake_ok_answer("never called")) }
            },
            NativeRequest::Answer(task.clone()),
            ModelConfig::default(),
            expired_budget,
        )
        .await
        .unwrap();
        assert_eq!(exec, SlotExecution::NotStarted);
        assert_eq!(outcome, SlotOutcome::NotStarted);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::ModelDeadlineExceeded
        );
        assert_eq!(calls_used, 0);
        assert_eq!(allowance.unwrap().spent, 0);
        assert_eq!(invoked.load(std::sync::atomic::Ordering::SeqCst), 0);

        let tmp = tempfile::tempdir().unwrap();
        let launched_marker = tmp.path().join("inference-launched");
        let interpreter = tmp.path().join("fake-interp");
        std::fs::write(
            &interpreter,
            format!(
                "#!/bin/sh\nprintf launched > '{}'\nexit 0\n",
                launched_marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700)).unwrap();
        let command =
            serde_json::to_string(&vec![interpreter.to_str().unwrap(), "-I", "-c", "fixture"])
                .unwrap();
        let executable = tmp.path().join("slow-qual-hermes");
        std::fs::write(
            &executable,
            format!("#!/bin/sh\nsleep 0.25\nprintf '%s' '{command}'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();

        let model = ModelConfig {
            executable,
            ..ModelConfig::default()
        };
        let budget = SlotBudget {
            slot_timeout: Duration::from_secs(30),
            run_deadline_at: now() + 60,
            run_deadline_instant: tokio::time::Instant::now() + Duration::from_millis(120),
        };
        let comp = execute_native_slot_bounded(NativeRequest::Answer(task.clone()), model, budget)
            .await
            .unwrap();
        assert_eq!(comp.evidence.execution, NativeExecution::NotStarted);
        assert_eq!(comp.evidence.outcome, NativeOutcome::NotStarted);
        assert_eq!(
            comp.evidence.reason_code,
            NativeReasonCode::ModelDeadlineExceeded
        );
        assert!(!launched_marker.exists());

        let fast_executable = tmp.path().join("fast-qual-hermes");
        std::fs::write(
            &fast_executable,
            format!("#!/bin/sh\nprintf '%s' '{command}'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&fast_executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fast_model = ModelConfig {
            executable: fast_executable,
            ..ModelConfig::default()
        };
        let selection = ModelSelection::new(&fast_model).unwrap();
        let preflight = match start_preflight(
            NativeRequest::Answer(task.clone()),
            selection,
            Duration::from_secs(5),
        ) {
            PreflightStart::Started(flight) => flight.collect().await,
            PreflightStart::Finished(done) => panic!("unexpected preflight finish: {done:?}"),
        };
        let pending = match preflight {
            PreflightCompletion::Pending(pending) => pending,
            PreflightCompletion::Finished(done) => panic!("unexpected pending finish: {done:?}"),
        };
        let pre_spawn_deadline = ExecutionDeadline::from_run_deadlines(
            Duration::from_secs(30),
            now() + 60,
            tokio::time::Instant::now() + Duration::from_millis(80),
        )
        .unwrap();
        let _delay_guard =
            crate::solver::install_pre_spawn_delay_for_test(Duration::from_millis(160));
        let start = pending.start_with_launch_deadline(pre_spawn_deadline);
        drop(_delay_guard);
        match start {
            InferenceStart::Finished(done) => {
                assert_eq!(done.evidence.execution, NativeExecution::NotStarted);
                assert_eq!(done.evidence.outcome, NativeOutcome::NotStarted);
                assert_eq!(
                    done.evidence.reason_code,
                    NativeReasonCode::ModelDeadlineExceeded
                );
                assert!(done.evidence.inference_spawned_at.is_none());
            }
            InferenceStart::Started(_) => panic!("expired pre-spawn launch must not spawn"),
        }
        assert!(!launched_marker.exists());

        let wall_selection = ModelSelection::new(&fast_model).unwrap();
        let wall_preflight = match start_preflight(
            NativeRequest::Answer(task),
            wall_selection,
            Duration::from_secs(5),
        ) {
            PreflightStart::Started(flight) => flight.collect().await,
            PreflightStart::Finished(done) => panic!("unexpected preflight finish: {done:?}"),
        };
        let wall_pending = match wall_preflight {
            PreflightCompletion::Pending(pending) => pending,
            PreflightCompletion::Finished(done) => panic!("unexpected pending finish: {done:?}"),
        };
        let wall_expired = ExecutionDeadline {
            at: tokio::time::Instant::now() + Duration::from_secs(30),
            unix_seconds: now() - 1,
        };
        match wall_pending.start_with_launch_deadline(wall_expired) {
            InferenceStart::Finished(done) => {
                assert_eq!(done.evidence.execution, NativeExecution::NotStarted);
                assert_eq!(done.evidence.outcome, NativeOutcome::NotStarted);
                assert_eq!(
                    done.evidence.reason_code,
                    NativeReasonCode::ModelDeadlineExceeded
                );
                assert!(done.evidence.inference_spawned_at.is_none());
            }
            InferenceStart::Started(_) => panic!("wall-expired launch must not spawn"),
        }
        assert!(!launched_marker.exists());
    }

    #[tokio::test]
    async fn confirmed_simulate_single_and_batch_fail_when_cleanup_times_out() {
        struct ReleaseGuard(Option<std::sync::mpsc::Sender<()>>);
        impl Drop for ReleaseGuard {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        assert_eq!(SIMULATE_CLEANUP_TIMEOUT, Duration::from_secs(2));
        let (tmp, config, _native_op_id, al_op_id) = sim_fixture();
        let config_path = tmp.path().join("config.toml");

        let dry_opts = SimulateAnswerOptions {
            operation_id: al_op_id,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        };
        let confirmed_opts = SimulateAnswerOptions {
            confirm: true,
            output: Some(tmp.path().join("cleanup-timeout-single.json")),
            ..dry_opts.clone()
        };
        let batch_opts = SimulateAnswerBatchOptions {
            start_epoch: 52,
            end_epoch: 52,
            pitch_count: Some(1),
            max_sharpen_rounds: Some(0),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: StartFrom::Fresh,
            max_total_calls: None,
            output: Some(tmp.path().join("cleanup-timeout-batch.json")),
            confirm: true,
        };

        let _cleanup_exclusive = CLEANUP_TEST_LOCK.write().await;
        let guard = ReleaseGuard(Some(crate::solver::pause_native_cleanup_for_test().await));

        let dry_ok = simulate_answer_with_cleanup_timeout(
            &config_path,
            &config,
            &dry_opts,
            Duration::from_millis(40),
            |_, _, _| async { unreachable!() },
        )
        .await;
        assert!(dry_ok.is_ok());

        let single_err = simulate_answer_with_cleanup_timeout(
            &config_path,
            &config,
            &confirmed_opts,
            Duration::from_millis(40),
            |req, _, _| async move {
                match req {
                    NativeRequest::Answer(_) => Ok(fake_ok_answer(
                        "Durable state machine journals preserve proof.",
                    )),
                    NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                    _ => unreachable!(),
                }
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{single_err:#}").contains("cleanup timed out"));

        let batch_err = simulate_answer_batch_with_cleanup_timeout(
            &config_path,
            &config,
            &batch_opts,
            Duration::from_millis(40),
            |req, _, _| async move {
                match req {
                    NativeRequest::Answer(_) => Ok(fake_ok_answer(
                        "Durable state machine journals preserve proof.",
                    )),
                    NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                    _ => unreachable!(),
                }
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{batch_err:#}").contains("cleanup timed out"));
        drop(guard);
        assert!(
            crate::solver::drain_native_cleanup_until(
                tokio::time::Instant::now() + Duration::from_secs(10)
            )
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn late_cleanup_acknowledgement_after_deadline_returns_false_when_descheduled() {
        struct ReleaseGuard(Option<std::sync::mpsc::Sender<()>>);
        impl Drop for ReleaseGuard {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let _cleanup_exclusive = CLEANUP_TEST_LOCK.write().await;
        let mut guard = ReleaseGuard(Some(crate::solver::pause_native_cleanup_for_test().await));

        let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
        let mut drain = Box::pin(crate::solver::drain_native_cleanup_until(deadline));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(matches!(
            drain.as_mut().poll(&mut cx),
            std::task::Poll::Pending
        ));

        tokio::time::sleep_until(deadline + Duration::from_millis(40)).await;
        if let Some(tx) = guard.0.take() {
            let _ = tx.send(());
        }
        crate::solver::flush_native_cleanup_worker_for_test().await;

        let drained = drain.await.unwrap();
        assert!(!drained);
    }

    #[tokio::test]
    async fn oversized_comparison_select_preserves_paid_pitch_accounting_and_continues_batch() {
        let (dir, config, native_op_id, al_op_id) = sim_fixture();
        let config_path = dir.path().join("config.toml");
        let report_dir = dir.path().join("sim-out");
        std::fs::create_dir(&report_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&report_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let core_64k = format!("c{}", "\u{0001}".repeat(MAX_GUIDANCE_BYTES - 1));
        let conn = Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        let raw_req: String = conn
            .query_row(
                "SELECT request FROM operations WHERE id = ?1",
                params![native_op_id],
                |r| r.get(0),
            )
            .unwrap();
        let mut req_val: Value = serde_json::from_str(&raw_req).unwrap();
        req_val["solver"]["core_guidance"] = json!(core_64k);
        let updated = conn
            .execute(
                "UPDATE operations SET request = ?1 WHERE id = ?2",
                params![serde_json::to_string(&req_val).unwrap(), native_op_id],
            )
            .unwrap();
        assert_eq!(updated, 1);
        let updated_al = conn
            .execute(
                "UPDATE operations SET payload = ?1 WHERE id = ?2",
                params![
                    serde_json::to_string(&json!({
                        "answer": "Historical AnswerLoop state and journal winner."
                    }))
                    .unwrap(),
                    al_op_id
                ],
            )
            .unwrap();
        assert_eq!(updated_al, 1);
        drop(conn);

        let user_path = dir.path().join("user-64k.txt");
        let rubric_path = dir.path().join("rubric-16k.txt");
        let select_path = dir.path().join("select-16k.txt");
        std::fs::write(&user_path, "\u{0001}".repeat(MAX_GUIDANCE_BYTES)).unwrap();
        std::fs::write(
            &rubric_path,
            format!("r{}", "\u{0001}".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES - 1)),
        )
        .unwrap();
        std::fs::write(
            &select_path,
            "\u{0001}".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES),
        )
        .unwrap();

        let select_launches_ep50 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let select_launches_ep51 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sel50 = std::sync::Arc::clone(&select_launches_ep50);
        let sel51 = std::sync::Arc::clone(&select_launches_ep51);
        let batch_report = report_dir.join("batch-oversized-comparison-select.json");
        let summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &SimulateAnswerBatchOptions {
                start_epoch: 50,
                end_epoch: 51,
                pitch_count: Some(1),
                max_sharpen_rounds: Some(0),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: Some(user_path.clone()),
                rubric_file: Some(rubric_path.clone()),
                sharpen_guidance_file: None,
                select_guidance_file: Some(select_path.clone()),
                start_from: StartFrom::Fresh,
                max_total_calls: None,
                output: Some(batch_report.clone()),
                confirm: true,
            },
            move |req, _, _| {
                let sel50 = std::sync::Arc::clone(&sel50);
                let sel51 = std::sync::Arc::clone(&sel51);
                async move {
                    match req {
                        NativeRequest::Answer(task) => {
                            let ep = task.request().epoch;
                            Ok(fake_ok_answer(&format!(
                                "Distinct epoch {ep} simulated state and journal answer."
                            )))
                        }
                        NativeRequest::Select(task) => {
                            if task.request().epoch == 50 {
                                sel50.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            } else if task.request().epoch == 51 {
                                sel51.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            }
                            Ok(fake_ok_select(SelectChoice::A))
                        }
                        _ => unreachable!("unexpected stage"),
                    }
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(
            select_launches_ep50.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            select_launches_ep51.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(summary["halted_after_unknown"], false);
        assert_eq!(summary["skipped_after_unknown"], 0);
        assert_eq!(summary["epochs_with_unknown_calls_used"], 0);
        assert_eq!(summary["partial"], true);
        assert_eq!(summary["all_failed"], false);
        assert_eq!(summary["errors"], 1);
        assert_eq!(summary["epochs_simulated"], 1);
        assert_eq!(summary["total_calls"], 3);
        assert_eq!(summary["total_calls_used_known"], 3);
        assert_eq!(summary["total_calls_attempted"], 3);
        assert_eq!(summary["runs"][0]["epoch"], 50);
        assert_eq!(summary["runs"][0]["verdict"], "error");
        assert_eq!(
            summary["runs"][0]["failure_stage"],
            "comparison_prelaunch_refused"
        );
        assert_eq!(summary["runs"][0]["calls_used"], 1);
        assert_eq!(summary["runs"][0]["calls_attempted"], 1);
        assert_eq!(summary["runs"][1]["epoch"], 51);
        assert_ne!(summary["runs"][1]["verdict"], "error");
        assert_ne!(summary["runs"][1]["verdict"], "skipped");
        assert_eq!(summary["runs"][1]["calls_used"], 2);
        assert_eq!(summary["runs"][1]["calls_attempted"], 2);
        assert!(batch_report.exists());

        let precheck_report = report_dir.join("batch-required-select-baseline.json");
        let pitch_launches_ep50 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p50 = std::sync::Arc::clone(&pitch_launches_ep50);
        let precheck_summary = simulate_answer_batch_with_runner(
            &config_path,
            &config,
            &SimulateAnswerBatchOptions {
                start_epoch: 50,
                end_epoch: 51,
                pitch_count: Some(2),
                max_sharpen_rounds: Some(0),
                model: None,
                pitch_model: None,
                sharpen_model: None,
                select_model: None,
                user_guidance_file: Some(user_path),
                rubric_file: Some(rubric_path),
                sharpen_guidance_file: None,
                select_guidance_file: Some(select_path),
                start_from: StartFrom::Fresh,
                max_total_calls: None,
                output: Some(precheck_report),
                confirm: true,
            },
            move |req, _, _| {
                let p50 = std::sync::Arc::clone(&p50);
                async move {
                    match req {
                        NativeRequest::Answer(task) => {
                            let ep = task.request().epoch;
                            if ep == 50 {
                                p50.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            }
                            Ok(fake_ok_answer(&format!(
                                "Distinct epoch {ep} slot {} simulated state and journal answer.",
                                task.request().id
                            )))
                        }
                        NativeRequest::Select(_) => Ok(fake_ok_select(SelectChoice::A)),
                        _ => unreachable!("unexpected stage"),
                    }
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(
            pitch_launches_ep50.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(precheck_summary["halted_after_unknown"], false);
        assert_eq!(precheck_summary["skipped_after_unknown"], 0);
        assert_eq!(precheck_summary["epochs_with_unknown_calls_used"], 0);
        assert_eq!(precheck_summary["runs"][0]["epoch"], 50);
        assert_eq!(precheck_summary["runs"][0]["verdict"], "error");
        assert_eq!(
            precheck_summary["runs"][0]["failure_stage"],
            "reconstruction_failed"
        );
        assert_eq!(precheck_summary["runs"][0]["calls_used"], 0);
        assert_eq!(precheck_summary["runs"][0]["calls_attempted"], 0);
        assert_eq!(precheck_summary["runs"][1]["epoch"], 51);
        assert_ne!(precheck_summary["runs"][1]["verdict"], "error");
        assert_ne!(precheck_summary["runs"][1]["verdict"], "skipped");
    }
}
