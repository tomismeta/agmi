//! Explicit local lifecycle operations. Credentials never enter arguments or output.
//! Release checksums establish integrity, not publisher/source provenance.
use crate::{
    admin,
    config::Config,
    protocol::{HostedIdentityBody, Protocol, ReadFailure, RestrictionBasis, transport_failure},
    store::{AccountAdmissionGuard, AccountLock, Store, admin_identity_initialized},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    })
}

/// Public errors carry static diagnostic text, not credentials or provider output.
#[derive(Debug)]
pub struct LifecycleError {
    pub code: &'static str,
    pub message: &'static str,
}
impl std::fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}
impl std::error::Error for LifecycleError {}

fn answerloop_deferral_message(verified_current: bool, has_operation: bool) -> &'static str {
    if verified_current {
        "An AnswerLoop run is currently active. Rerun with --drain-seconds <SECONDS> to wait for it to finish cleanly, or pass --force to interrupt immediately."
    } else if has_operation {
        "An AnswerLoop run was last observed active (latest journal probe was busy; current run state unverified). Rerun with --drain-seconds <SECONDS> to wait for it to finish cleanly, or pass --force to interrupt immediately."
    } else {
        "Could not verify whether an AnswerLoop run is active (Answer admission gate busy). Rerun with --drain-seconds <SECONDS> to wait for it to finish cleanly, or pass --force to override."
    }
}

#[derive(Debug)]
struct ActiveAnswerLoopDeferral {
    operation_id: Option<i64>,
    epoch: Option<u64>,
    run_deadline_at: Option<i64>,
    verified_current: bool,
}
impl std::fmt::Display for ActiveAnswerLoopDeferral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(answerloop_deferral_message(
            self.verified_current,
            self.operation_id.is_some(),
        ))
    }
}
impl std::error::Error for ActiveAnswerLoopDeferral {}

/// Sanitized numeric metadata attached to `update_deferred_active_answerloop` errors.
pub fn update_deferral_details(error: &anyhow::Error) -> Option<Value> {
    let deferral = error
        .downcast_ref::<ActiveAnswerLoopDeferral>()
        .or_else(|| {
            error
                .chain()
                .find_map(|cause| cause.downcast_ref::<ActiveAnswerLoopDeferral>())
        })?;
    if deferral.verified_current {
        deferral.operation_id.map(|op_id| {
            json!({
                "active_operation_id": op_id,
                "active_epoch": deferral.epoch,
                "run_deadline_at": deferral.run_deadline_at,
                "active_info_verified_current": true,
            })
        })
    } else if let Some(op_id) = deferral.operation_id {
        Some(json!({
            "last_observed_operation_id": op_id,
            "last_observed_epoch": deferral.epoch,
            "last_observed_run_deadline_at": deferral.run_deadline_at,
            "active_info_verified_current": false,
        }))
    } else {
        Some(json!({
            "active_info_verified_current": false,
        }))
    }
}

pub(crate) fn update_deferred_error(
    active: Option<crate::store::answerloop::ActiveAnswerLoopSummary>,
) -> anyhow::Error {
    update_deferred_error_with_certainty(active, true)
}

pub(crate) fn update_deferred_error_with_certainty(
    active: Option<crate::store::answerloop::ActiveAnswerLoopSummary>,
    verified_current: bool,
) -> anyhow::Error {
    let inner = LifecycleError {
        code: "update_deferred_active_answerloop",
        message: answerloop_deferral_message(verified_current, active.is_some()),
    };
    if let Some(summary) = active {
        anyhow::Error::new(inner).context(ActiveAnswerLoopDeferral {
            operation_id: Some(summary.operation_id),
            epoch: summary.epoch,
            run_deadline_at: summary.run_deadline_at,
            verified_current,
        })
    } else if !verified_current {
        anyhow::Error::new(inner).context(ActiveAnswerLoopDeferral {
            operation_id: None,
            epoch: None,
            run_deadline_at: None,
            verified_current: false,
        })
    } else {
        inner.into()
    }
}

const UPDATE_DRAIN_LOCK: &str = ".update-drain.lock";

/// Kernel-enforced shared-`flock` admission fence held by `agmi update` while draining
/// active AnswerLoop runs and stopping the managed controller.
///
/// Using `LOCK_SH` gives exact multi-updater reference counting in the kernel:
/// - Concurrent updaters acquire `LOCK_SH` independently; dropping them in **any** order
///   keeps the fence active until the last live updater drops or exits.
/// - A live updater never loses its fence to a TTL while waiting or stopping.
/// - A killed updater releases its lock immediately on fd close (zero stale markers).
///
/// Checked inside `begin_answerloop_preparation_with_deadlines` (under `LaneAdmissionGuard`)
/// via nonblocking exclusive `try_lock()`.
pub(crate) struct UpdateDrainFence {
    _file: fs::File,
}

pub(crate) fn acquire_update_drain_fence(state_dir: &Path) -> Result<Option<UpdateDrainFence>> {
    if !state_dir.is_dir() {
        return Ok(None);
    }
    let path = state_dir.join(UPDATE_DRAIN_LOCK);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == crate::os::account::euid() && meta.nlink() == 1,
            "update drain lock is not a private account-owned regular file"
        );
        file
    };
    #[cfg(not(unix))]
    let file = {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&path)?;
        ensure!(
            file.metadata()?.is_file(),
            "update drain lock path must be a regular file"
        );
        file
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match file.try_lock_shared() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "could not acquire update drain shared lock within deadline: {err}"
                ));
            }
        }
    }
    fs::File::open(state_dir)?.sync_all()?;
    Ok(Some(UpdateDrainFence { _file: file }))
}

pub(crate) fn update_drain_active(state_dir: &Path) -> bool {
    let path = state_dir.join(UPDATE_DRAIN_LOCK);
    #[cfg(unix)]
    let open_res = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
    };
    #[cfg(not(unix))]
    let open_res = fs::OpenOptions::new().read(true).open(&path);
    let file = match open_res {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return true;
    }
    match file.try_lock() {
        Ok(()) => false,
        Err(_) => true,
    }
}

fn safe_lifecycle_error(
    error: anyhow::Error,
    code: &'static str,
    message: &'static str,
) -> anyhow::Error {
    if error.downcast_ref::<LifecycleError>().is_some()
        || error
            .downcast_ref::<crate::config::ConfigDiagnostic>()
            .is_some()
        || error
            .downcast_ref::<crate::store::StateDirError>()
            .is_some()
        || admin::error_code(&error).is_some()
    {
        error
    } else {
        LifecycleError { code, message }.into()
    }
}

fn read_existing_credential_scrubbed(path: &Path) -> Result<Option<crate::fs_util::ScrubBytes>> {
    match crate::fs_util::read_bounded_regular_scrubbed(path, 4096, true) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(crate::fs_util::RegularReadError::NotFound) => Ok(None),
        Err(crate::fs_util::RegularReadError::UnsafeFile) => {
            anyhow::bail!("existing credential must be a private regular file")
        }
        Err(crate::fs_util::RegularReadError::TooLarge) => {
            anyhow::bail!("existing credential exceeds 4096 bytes")
        }
        Err(
            crate::fs_util::RegularReadError::ReservedTarget | crate::fs_util::RegularReadError::Io,
        ) => {
            anyhow::bail!("cannot read existing credential file")
        }
    }
}

pub fn credential_input(path: Option<&Path>, stdin: bool) -> Result<crate::fs_util::ScrubBytes> {
    credential_input_inner(path, stdin).map_err(|error| safe_lifecycle_error(error,
        "credential_input_unavailable", "Cannot read a bounded private credential. Use a private file, stdin or a controlling terminal; never put a key in arguments."))
}

fn credential_input_inner(path: Option<&Path>, stdin: bool) -> Result<crate::fs_util::ScrubBytes> {
    if let Some(path) = path {
        let bytes = crate::fs_util::read_bounded_regular_scrubbed(path, 4096, true)
            .map_err(|_| anyhow::anyhow!("cannot read bounded private credential file"))?;
        return Ok(bytes);
    }
    if !stdin {
        return prompt_credential();
    }
    let mut bytes = crate::fs_util::ScrubBytes::with_capacity(4097);
    let mut limited = std::io::stdin().lock().take(4097);
    let mut chunk = [0u8; 256];
    loop {
        let n = limited
            .read(&mut chunk)
            .context("cannot read credential from stdin")?;
        if n == 0 {
            break;
        }
        let room = 4097usize.saturating_sub(bytes.0.len());
        let take = n.min(room);
        bytes.0.extend_from_slice(&chunk[..take]);
        crate::fs_util::wipe_bytes(&mut chunk[..n]);
        ensure!(bytes.0.len() <= 4096, "credential exceeds 4096 bytes");
    }
    Ok(bytes)
}

fn prompt_credential() -> Result<crate::fs_util::ScrubBytes> {
    hidden_line("Hosted API key: paste only the pk_… token and press Enter (nothing will echo): ")
}

#[cfg(unix)]
fn hidden_line(prompt: &str) -> Result<crate::fs_util::ScrubBytes> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    static INTERRUPTED: AtomicBool = AtomicBool::new(false);
    extern "C" fn interrupted(_: libc::c_int) {
        INTERRUPTED.store(true, Ordering::Relaxed);
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/tty")
        .context("hidden input requires a controlling terminal; use --key-stdin for automation")?;
    INTERRUPTED.store(false, Ordering::Relaxed);
    let _signals = crate::os::terminal::SignalGuard::install(
        &[
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGTSTP,
        ],
        interrupted,
    )
    .context("cannot protect hidden terminal input")?;
    let mut terminal = crate::os::terminal::NoEchoGuard::disable_echo(file)
        .context("cannot disable credential echo")?;
    terminal.file_mut().write_all(prompt.as_bytes())?;
    terminal.file_mut().flush()?;
    let mut bytes = crate::fs_util::ScrubBytes::with_capacity(4097);
    loop {
        if INTERRUPTED.load(Ordering::Relaxed) {
            return Err(LifecycleError {
                code: "credential_input_interrupted",
                message: "Credential entry was interrupted; no credential was saved.",
            }
            .into());
        }
        match terminal.wait_readable(std::time::Duration::from_millis(100)) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => anyhow::bail!("cannot read hidden credential"),
        }
        let mut byte = [0];
        let count = match terminal.file_mut().read(&mut byte) {
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error).context("cannot read hidden credential"),
        };
        ensure!(
            count != 0,
            "credential terminal disconnected or input ended"
        );
        if byte[0] == b'\n' {
            break;
        }
        bytes.0.push(byte[0]);
        ensure!(bytes.0.len() <= 4096, "credential exceeds 4096 bytes");
    }
    Ok(bytes)
}

#[cfg(not(unix))]
fn hidden_line(_prompt: &str) -> Result<crate::fs_util::ScrubBytes> {
    anyhow::bail!("hidden input requires Unix; use --key-stdin")
}

fn terminal_notice(message: &str) -> Result<()> {
    writeln!(
        fs::OpenOptions::new().write(true).open("/dev/tty")?,
        "{message}"
    )?;
    Ok(())
}

#[derive(Debug)]
struct VerificationEvidence {
    http_status: Option<u16>,
    reason: &'static str,
    retry_minimum: Option<(u64, RestrictionBasis)>,
    transient: bool,
    header_retry_after_invalid: bool,
}

impl std::fmt::Display for VerificationEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}
impl std::error::Error for VerificationEvidence {}

pub fn verification_details(error: &anyhow::Error) -> Option<Value> {
    let evidence = error.downcast_ref::<VerificationEvidence>()?;
    let (retry_after_seconds, local_cooldown_seconds) = match evidence.retry_minimum {
        Some((seconds, RestrictionBasis::ServerRetryAfter)) => (Some(seconds), None),
        Some((seconds, RestrictionBasis::LocalUnscoped429Cooldown)) => (None, Some(seconds)),
        None => (None, None),
    };
    Some(json!({
        "reason":evidence.reason,"http_status":evidence.http_status,
        "retry_after_seconds":retry_after_seconds,
        "local_cooldown_seconds":local_cooldown_seconds,
        "retry_basis":evidence.retry_minimum.map(|(_, basis)| basis),
        "transient":evidence.transient,
    }))
}

fn verification_error(
    code: &'static str,
    message: &'static str,
    evidence: VerificationEvidence,
) -> anyhow::Error {
    anyhow::Error::new(evidence).context(LifecycleError { code, message })
}

async fn verify_once(protocol: &Protocol, config: &Config) -> Result<String> {
    let hosted = protocol
        .get(
            crate::endpoints::Endpoint::Identity,
            None,
            crate::protocol::ReadDeadline::seconds(config.identity.read_http_seconds)?,
            crate::protocol::RequestMeta {
                request_id: format!(
                    "credential-verification-{}-{}",
                    std::process::id(),
                    protocol.credential_instance()
                ),
                // Administrative verification establishes no journal or dispatch permit.
                database_id: String::new(),
                authority_epoch: 0,
                owner: None,
                operation_id: None,
                read_key: None,
                binding_revision: None,
                dispatch_sequence: None,
            },
        )
        .await
        .map_err(|error| {
            verification_error(
                "identity_verification_unavailable",
                "Could not complete the MinePOA identity check; no credential was saved.",
                VerificationEvidence {
                    http_status: None,
                    reason: transport_failure(&error).as_str(),
                    retry_minimum: None,
                    transient: true,
                    header_retry_after_invalid: false,
                },
            )
        })?;
    let retry_minimum = hosted.authenticated_retry_minimum();
    let header_retry_after_invalid = hosted.header_retry_after_invalid;
    let response = &hosted.response;
    let evidence = |reason, transient| VerificationEvidence {
        http_status: Some(response.status),
        reason,
        retry_minimum,
        transient,
        header_retry_after_invalid,
    };
    let (code, message, facts) = match response.status {
        401 => (
            "credential_rejected",
            "MinePOA refused authentication. Check that this is the hosted API key for this network. No credential was saved.",
            evidence("authentication_refused", false),
        ),
        403 => (
            "credential_access_forbidden",
            "MinePOA denied access. Check key permissions, the selected network, and upstream access restrictions. A 403 alone does not prove the key is invalid. No credential was saved.",
            evidence("permission_denied", false),
        ),
        429 | 503 => (
            "identity_verification_backoff",
            "MinePOA is rate-limiting or temporarily unavailable; no credential was saved.",
            evidence("upstream_backoff", true),
        ),
        500..=599 => (
            "identity_verification_unavailable",
            "MinePOA returned a server error during verification; no credential was saved.",
            evidence("upstream_error", true),
        ),
        200..=299 => {
            if let Some(failure) = response.read_failure {
                return Err(verification_error(
                    "identity_verification_unavailable",
                    "MinePOA did not return a usable identity response; no credential was saved.",
                    evidence(
                        failure.as_str(),
                        matches!(failure, ReadFailure::Timeout | ReadFailure::BodyInterrupted),
                    ),
                ));
            }
            let expected_address = config.network.address.as_str();
            let identity = response.hosted_identity_body(
                (!expected_address.is_empty()).then_some(expected_address),
                &config.network.chain,
            );
            if let Some(settlement) = hosted.class_settlement {
                settlement.record_validation(matches!(identity, HostedIdentityBody::Verified(_)));
            }
            match identity {
                HostedIdentityBody::Verified(address) => return Ok(address.to_owned()),
                HostedIdentityBody::Mismatch => (
                    "credential_identity_unverified",
                    "The key belongs to a different account or chain. No credential was saved.",
                    evidence("account_or_chain_mismatch", false),
                ),
                HostedIdentityBody::Invalid => (
                    "identity_verification_unavailable",
                    "MinePOA did not return a usable identity response; no credential was saved.",
                    evidence("identity_response_invalid", false),
                ),
            }
        }
        _ => (
            "identity_verification_unavailable",
            "MinePOA returned an unexpected response during identity verification; no credential was saved.",
            evidence("unexpected_status", false),
        ),
    };
    Err(verification_error(code, message, facts))
}

async fn verify(
    config: &Config,
    bytes: &[u8],
    origin_plan: crate::net::origins::OriginPlan,
    interactive: bool,
) -> Result<String> {
    let protocol = Protocol::with_credential_and_plan(config, bytes, origin_plan).map_err(|error| {
        if error.downcast_ref::<crate::protocol::CredentialFormatError>().is_some() {
            LifecycleError {
                code: "credential_format_invalid",
                message: crate::protocol::CredentialFormatError::MESSAGE,
            }
        } else {
            LifecycleError {
                code: "identity_verification_prerequisite",
                message: "Cannot prepare identity verification; inspect the network configuration and private credential input.",
            }
        }
    })?;
    if interactive {
        terminal_notice(&format!(
            "Verifying the key with MinePOA (up to {} seconds)…",
            config.identity.read_http_seconds
        ))?;
    }
    let first = verify_once(&protocol, config).await;
    if let Err(error) = &first
        && interactive
        && let Some(facts) = error.downcast_ref::<VerificationEvidence>()
        && facts.transient
        && !facts.header_retry_after_invalid
    {
        // Keep the key in this process only. Never shorten either the server
        // minimum or the local bare-429 cooldown to fit the interactive budget.
        let wait = facts.retry_minimum.map_or(0, |(seconds, _)| seconds);
        if wait <= config.identity.read_http_seconds {
            let retry_at = tokio::time::Instant::now() + std::time::Duration::from_secs(wait);
            let message = error
                .downcast_ref::<LifecycleError>()
                .expect("typed verification error");
            terminal_notice(message.message)?;
            if let Some((seconds, basis)) = facts.retry_minimum {
                let source = match basis {
                    RestrictionBasis::ServerRetryAfter => "server Retry-After",
                    RestrictionBasis::LocalUnscoped429Cooldown => {
                        "local cooldown, not a server Retry-After"
                    }
                };
                terminal_notice(&format!("Earliest retry: {seconds}s ({source})."))?;
            }
            let reply = hidden_line(
                "Retry verification without re-entering the key? Type y and press Enter [y/N]: ",
            )?;
            if reply.eq_ignore_ascii_case(b"y") {
                let remaining = retry_at.saturating_duration_since(tokio::time::Instant::now());
                if !remaining.is_zero() {
                    let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0);
                    terminal_notice(&format!("Waiting {seconds} seconds before retrying…"))?;
                    tokio::time::sleep_until(retry_at).await;
                }
                terminal_notice("Retrying MinePOA identity verification…")?;
                return verify_once(&protocol, config).await;
            }
        }
    }
    first
}

pub struct InitOptions<'a> {
    pub account: Option<&'a str>,
    pub network: crate::config::NetworkConfig,
    pub credential_file: Option<&'a Path>,
    pub key_stdin: bool,
    pub state_dir: Option<&'a Path>,
    pub portable_root: bool,
    pub dry_run: bool,
    pub no_mirror: bool,
}

fn relativize_under(base: &Path, path: &Path) -> PathBuf {
    let (Some(norm_base), Some(norm_path)) = (
        crate::fs_util::canonicalize_existing_prefix(base),
        crate::fs_util::canonicalize_existing_prefix(path),
    ) else {
        return path.to_path_buf();
    };
    if norm_base
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || norm_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return path.to_path_buf();
    }
    if let Ok(rel) = norm_path.strip_prefix(&norm_base)
        && !rel.as_os_str().is_empty()
        && !rel.starts_with("~")
        && rel
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return rel.to_path_buf();
    }
    norm_path
}

pub async fn init(path: &Path, options: InitOptions<'_>) -> Result<Value> {
    init_with_guard(path, options, None).await
}

pub async fn init_with_guard(
    path: &Path,
    options: InitOptions<'_>,
    guard: Option<&mut ManagedMutationGuard>,
) -> Result<Value> {
    init_inner(path, options, guard).await.map_err(|error| safe_lifecycle_error(error,
        "initialization_failed", "Initialization did not complete. Private files may already exist; inspect configuration before retrying."))
}

fn inspect_existing_companion(
    companion_path: &Path,
    expected_policy: Option<&crate::config::OriginFallbackPolicy>,
    expected_bytes: Option<&[u8]>,
) -> Result<bool> {
    match fs::symlink_metadata(companion_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => {
            return Err(LifecycleError {
                code: "initialization_failed",
                message: "Cannot inspect existing origin fallback companion; initialization never overwrites it.",
            }
            .into());
        }
        Ok(_) => {}
    }
    let Some(expected) = expected_bytes else {
        return Err(LifecycleError {
            code: "initialization_failed",
            message: "An existing origin fallback companion conflicts with primary-only initialization; inspect or remove it before retrying.",
        }
        .into());
    };
    let existing = admin::read_optional(companion_path, false)?.ok_or(LifecycleError {
        code: "initialization_failed",
        message: "Origin fallback companion changed during initialization; inspect configuration before retrying.",
    })?;
    let matches = existing.as_slice() == expected
        || expected_policy.is_some_and(|policy| {
            crate::config::OriginFallbackPolicy::parse_bytes(&existing)
                .ok()
                .as_ref()
                == Some(policy)
        });
    if !matches {
        return Err(LifecycleError {
            code: "initialization_failed",
            message: "An existing origin fallback companion differs from the requested policy; initialization never overwrites it.",
        }
        .into());
    }
    Ok(true)
}

pub struct PreparedInit {
    pub path: PathBuf,
    pub parent: PathBuf,
    pub companion_path: PathBuf,
    pub config: Config,
    guidance: [(PathBuf, &'static str); 4],
    bytes: crate::fs_util::ScrubBytes,
    companion_policy: Option<crate::config::OriginFallbackPolicy>,
    companion_bytes: Option<Vec<u8>>,
    origin_policy: crate::config::LoadedOriginPolicy,
    credential_referenced: bool,
    portable_root: bool,
    dry_run: bool,
}

pub async fn prepare_init(path: &Path, options: InitOptions<'_>) -> Result<PreparedInit> {
    let path = absolute(path)?;
    if path.to_str().is_none() {
        return Err(LifecycleError {
            code: "initialization_invalid",
            message: "Configuration path must be valid UTF-8.",
        }
        .into());
    }
    let companion_path = crate::fs_util::origins_companion_path(&path);
    if crate::fs_util::is_reserved_system_namespace(&path)
        || crate::fs_util::is_reserved_system_namespace(&companion_path)
    {
        return Err(LifecycleError {
            code: "initialization_invalid",
            message: "Configuration cannot target reserved account-lock or managed release namespaces.",
        }
        .into());
    }
    if !fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Err(LifecycleError {
            code: "configuration_exists",
            message: "Configuration exists or cannot be inspected; initialization never overwrites it.",
        }.into());
    }
    let parent = path
        .parent()
        .context("configuration parent missing")?
        .to_path_buf();
    let mut config = Config {
        network: options.network,
        ..Config::for_onboarding_with_mirror(!options.no_mirror)
    };
    config.network.address = options.account.unwrap_or_default().into();
    config.network.credential_file = match options.credential_file {
        Some(file) => absolute(file)?,
        None => parent.join("credential"),
    };
    if let Some(state) = options.state_dir {
        config.state_dir = absolute(state)?;
    } else if options.portable_root {
        config.state_dir = parent.join("state");
    }
    let guidance = [
        (
            parent.join("answer/core-guidance.md"),
            include_str!("../examples/answer/core-guidance.md"),
        ),
        (
            parent.join("answer/user-guidance.md"),
            include_str!("../examples/answer/user-guidance.md"),
        ),
        (
            parent.join("judge/core-guidance.md"),
            include_str!("../examples/judge/core-guidance.md"),
        ),
        (
            parent.join("judge/user-guidance.md"),
            include_str!("../examples/judge/user-guidance.md"),
        ),
    ];
    if crate::fs_util::is_reserved_system_namespace(&config.network.credential_file)
        || crate::fs_util::is_reserved_system_namespace(&config.state_dir)
        || guidance
            .iter()
            .any(|(target, _)| crate::fs_util::is_reserved_system_namespace(target))
    {
        return Err(LifecycleError {
            code: "initialization_invalid",
            message: "Configuration, guidance, state and credentials cannot target reserved system namespaces.",
        }
        .into());
    }
    config.capabilities.answer.model.core_guidance_file = Some(guidance[0].0.clone());
    config.capabilities.answer.model.guidance_file = Some(guidance[1].0.clone());
    config.capabilities.judge.model.core_guidance_file = Some(guidance[2].0.clone());
    config.capabilities.judge.model.guidance_file = Some(guidance[3].0.clone());
    let norm_path = crate::fs_util::canonicalize_existing_prefix(&path)
        .context("cannot resolve configuration path unambiguously")?;
    let norm_companion = crate::fs_util::canonicalize_existing_prefix(&companion_path)
        .context("cannot resolve origins companion path unambiguously")?;
    let norm_cred = crate::fs_util::canonicalize_existing_prefix(&config.network.credential_file)
        .context("cannot resolve credential path unambiguously")?;
    let norm_state = crate::fs_util::canonicalize_existing_prefix(&config.state_dir)
        .context("cannot resolve state directory path unambiguously")?;
    let mut norm_targets = Vec::with_capacity(guidance.len());
    for (target, _) in &guidance {
        norm_targets.push(
            crate::fs_util::canonicalize_existing_prefix(target)
                .context("cannot resolve guidance path unambiguously")?,
        );
    }
    ensure!(
        norm_cred != norm_path
            && norm_cred != norm_companion
            && norm_companion != norm_path
            && !norm_cred.starts_with(&norm_state)
            && !norm_companion.starts_with(&norm_state)
            && norm_targets.iter().all(|norm_target| {
                norm_target != &norm_cred
                    && norm_target != &norm_companion
                    && !norm_target.starts_with(&norm_state)
            }),
        "configuration, guidance and credentials must be outside durable state and use distinct files"
    );
    for (target, contents) in &guidance {
        if let Some(existing) = admin::read_optional(target, true)? {
            ensure!(
                existing == contents.as_bytes(),
                "onboarding guidance already exists with different contents; existing files are never overwritten"
            );
        }
    }
    let interactive = options.credential_file.is_none() && !options.key_stdin;
    // Allow address auto-discovery for fresh `--api-key-file` onboarding on the official
    // MinePOA network only; keep `--account` mandatory for `--key-stdin`, custom networks,
    // and any existing config/journal state.
    let fresh_file_discovery = options.credential_file.is_some()
        && options.account.is_none()
        && config.network.is_shipped_minepoa()
        && !path.exists()
        && !config.state_dir.join("state.sqlite3").exists()
        && !config.state_dir.join(".binding").exists();
    let allow_discovery = interactive || fresh_file_discovery;
    ensure!(
        allow_discovery || options.account.is_some(),
        "noninteractive input requires an account (address auto-discovery for --api-key-file requires a fresh official MinePOA configuration)"
    );
    (if options.account == Some("") {
        Err(crate::config::ConfigDiagnostic::field("network.address", "Invalid account address.").into())
    } else {
        config.validate()
    })
    .context(LifecycleError {
        code: "initialization_invalid",
        message: "Initialization inputs are invalid; no identity verification was requested and no onboarding files were written.",
    })?;
    let companion_policy = if !options.no_mirror
        && config.network.is_shipped_minepoa()
        && config
            .network
            .trusts_origin(crate::net::MINEPOA_MIRROR_ORIGIN)
    {
        Some(crate::config::OriginFallbackPolicy::minepoa_default())
    } else {
        None
    };
    let companion_bytes = companion_policy
        .as_ref()
        .map(|policy| toml::to_string_pretty(policy).map(String::into_bytes))
        .transpose()?;
    let origin_policy = crate::config::LoadedOriginPolicy::from_optional_bytes(
        &config,
        &path,
        companion_bytes.as_deref(),
    )
    .context(LifecycleError {
        code: "initialization_invalid",
        message: "Initialization inputs are invalid; no identity verification was requested and no onboarding files were written.",
    })?;
    crate::config::ensure_companion_target_safe(&config, &path, &companion_path)?;
    let _ = inspect_existing_companion(
        &companion_path,
        companion_policy.as_ref(),
        companion_bytes.as_deref(),
    )?;
    ensure!(
        config.network.address.is_empty() || !admin_identity_initialized(&config)?,
        "existing account state requires its existing configuration; onboarding never replaces identity/history"
    );
    let bytes = credential_input(options.credential_file, options.key_stdin)?;
    if origin_policy.plan.has_fallbacks() {
        let origins: Vec<String> = origin_policy
            .plan
            .origins()
            .iter()
            .map(|url| url.origin().ascii_serialization())
            .collect();
        eprintln!(
            "MinePOA failover enabled. Your hosted credential may be sent to {}. Use --no-mirror for primary-only operation.",
            origins.join(" and ")
        );
    }
    // Keep discovery authorization strictly separate from terminal interactivity (W4-09):
    // headless `--api-key-file` discovery must never open `/dev/tty` or prompt.
    let verified_address =
        verify(&config, &bytes.0, origin_policy.plan.clone(), interactive).await?;
    config.network.address = verified_address;
    // Check the discovered account's writer marker before offering to save.
    if options.account.is_none() {
        ensure!(
            !admin_identity_initialized(&config)?,
            "existing account state requires its existing configuration; onboarding never replaces identity/history"
        );
    }
    if interactive && options.account.is_none() && !options.dry_run {
        terminal_notice(&format!(
            "Verified public account: {} on {}.",
            config.network.address, config.network.chain
        ))?;
        let reply = hidden_line(
            "Save paused configuration for this account? Type y and press Enter [y/N]: ",
        )?;
        if !reply.eq_ignore_ascii_case(b"y") {
            return Err(LifecycleError {
                code: "initialization_cancelled",
                message: "Setup cancelled; no credential or configuration was saved.",
            }
            .into());
        }
    }
    Ok(PreparedInit {
        path,
        parent,
        companion_path,
        config,
        guidance,
        bytes,
        companion_policy,
        companion_bytes,
        origin_policy,
        credential_referenced: options.credential_file.is_some(),
        portable_root: options.portable_root,
        dry_run: options.dry_run,
    })
}

pub fn commit_prepared_init(
    prepared: PreparedInit,
    override_guidance: Option<&[(PathBuf, Vec<u8>)]>,
    mut guard: Option<&mut ManagedMutationGuard>,
) -> Result<Value> {
    let PreparedInit {
        path,
        parent,
        companion_path,
        config,
        guidance,
        bytes,
        companion_policy,
        companion_bytes,
        origin_policy,
        credential_referenced,
        portable_root,
        dry_run,
    } = prepared;
    let parent = parent.as_path();
    if !dry_run {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .context("cannot create configuration directory")?;
        let _directory = admin::lock_config_directory(&path)?;
        let _credential_directory = _directory.additional(&config.network.credential_file)?;
        ensure!(
            admin::read_optional(&path, false)?.is_none(),
            "configuration already exists; it is never overwritten"
        );
        // Lock all guidance directories before publishing any file. Existing matching
        // templates can be reused after an interrupted init, but never overwritten.
        let mut required_dirs = vec![parent.to_path_buf()];
        if let Some(custom) = override_guidance {
            for (target, _) in custom {
                if let Some(p) = target.parent()
                    && !required_dirs.iter().any(|existing| existing == p)
                {
                    required_dirs.push(p.to_path_buf());
                }
            }
        } else {
            required_dirs.push(parent.join("answer"));
            required_dirs.push(parent.join("judge"));
        }
        for directory in &required_dirs {
            if let Ok(meta) = fs::symlink_metadata(directory) {
                ensure!(
                    meta.is_dir() && !meta.file_type().is_symlink(),
                    "configuration and guidance directories must be real directories"
                );
            } else {
                builder
                    .create(directory)
                    .context("cannot create private guidance directory")?;
            }
        }
        let credential_parent = fs::canonicalize(
            config
                .network
                .credential_file
                .parent()
                .context("credential parent missing")?,
        )?;
        let mut guidance_guards = Vec::new();
        let mut guarded_parents = vec![credential_parent];
        let guidance_targets: Vec<&Path> = match override_guidance {
            Some(custom) => custom.iter().map(|(p, _)| p.as_path()).collect(),
            None => guidance.iter().map(|(p, _)| p.as_path()).collect(),
        };
        for target in &guidance_targets {
            let gp = fs::canonicalize(target.parent().context("guidance parent missing")?)?;
            if !guarded_parents.contains(&gp) {
                guarded_parents.push(gp);
                if let Some(g) = _directory.additional(target)? {
                    guidance_guards.push(g);
                }
            }
        }
        let _admission = AccountAdmissionGuard::for_provisioning(&config)?;
        ensure!(
            !admin_identity_initialized(&config)?,
            "account became initialized; keep its existing configuration"
        );
        if override_guidance.is_none() {
            for (target, contents) in &guidance {
                if let Some(existing) = admin::read_optional(target, true)? {
                    ensure!(
                        existing == contents.as_bytes(),
                        "onboarding guidance changed; existing files are never overwritten"
                    );
                }
            }
        }
        let existing_credential =
            read_existing_credential_scrubbed(&config.network.credential_file)?;
        if !credential_referenced {
            ensure!(
                existing_credential
                    .as_ref()
                    .is_none_or(|existing| existing.0.as_slice() == bytes.0.as_slice()),
                "managed credential differs from verified input; existing credentials are never overwritten"
            );
        } else {
            ensure!(
                existing_credential
                    .as_ref()
                    .map(|existing| existing.0.as_slice())
                    == Some(bytes.0.as_slice()),
                "credential changed during verification; retry"
            );
        }
        let persist_locked = |target: &Path, content: &[u8]| -> Result<()> {
            for guard in std::iter::once(&_directory)
                .chain(_credential_directory.iter())
                .chain(guidance_guards.iter())
            {
                if guard.matches_parent(target) {
                    return guard.persist_file(target, content);
                }
            }
            anyhow::bail!("missing directory guard for onboarding publication")
        };
        crate::config::ensure_companion_target_safe(&config, &path, &companion_path)?;
        let existing_companion = inspect_existing_companion(
            &companion_path,
            companion_policy.as_ref(),
            companion_bytes.as_deref(),
        )?;
        let config_toml = if portable_root {
            let mut portable = config.clone();
            portable.state_dir = relativize_under(parent, &portable.state_dir);
            portable.network.credential_file =
                relativize_under(parent, &portable.network.credential_file);
            for model in [
                &mut portable.capabilities.answer.model,
                &mut portable.capabilities.judge.model,
            ] {
                if let Some(p) = &mut model.core_guidance_file {
                    *p = relativize_under(parent, p);
                }
                if let Some(p) = &mut model.guidance_file {
                    *p = relativize_under(parent, p);
                }
            }
            if let Some(loop_cfg) = portable
                .capabilities
                .answer
                .preparation
                .answer_loop
                .as_mut()
            {
                if let Some(p) = &mut loop_cfg.rubric_file {
                    *p = relativize_under(parent, p);
                }
                if let Some(p) = &mut loop_cfg.sharpen_guidance_file {
                    *p = relativize_under(parent, p);
                }
                if let Some(p) = &mut loop_cfg.select_guidance_file {
                    *p = relativize_under(parent, p);
                }
            }
            toml::to_string_pretty(&portable)?
        } else {
            toml::to_string_pretty(&config)?
        };
        Config::parse_bytes(&path, config_toml.as_bytes(), false).map_err(|_| LifecycleError {
            code: "initialization_invalid",
            message: "Generated configuration failed validation before publication.",
        })?;
        _directory.check_not_reserved(&path)?;
        if companion_bytes.is_some() && !existing_companion {
            _directory.check_not_reserved(&companion_path)?;
        }
        if !credential_referenced && existing_credential.is_none() {
            _credential_directory
                .as_ref()
                .unwrap_or(&_directory)
                .check_not_reserved(&config.network.credential_file)?;
        }
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        if let Some(custom) = override_guidance {
            for (target, contents) in custom {
                persist_locked(target, contents)?;
            }
        } else {
            for (target, contents) in &guidance {
                if admin::read_optional(target, true)?.is_none() {
                    persist_locked(target, contents.as_bytes())?;
                }
            }
        }
        if !credential_referenced && existing_credential.is_none() {
            persist_locked(&config.network.credential_file, &bytes.0)?;
        }
        if let Some(companion) = companion_bytes.as_deref()
            && !existing_companion
        {
            _directory.persist_file(&companion_path, companion)?;
        }
        _directory.persist_file(&path, config_toml.as_bytes())?;
    }
    Ok(
        json!({"path":path,"dry_run":dry_run,"identity_verified":true,"account":config.network.address,"paused":true,
        "journal_initialized":false,"credential_referenced":credential_referenced,
        "ready_for_participation":false,"capabilities":config.capabilities,
        "trusted_origins":config.network.trusted_origins,
        "origin_policy":origin_policy.read_summary_json(true),
        "service_state":"not_inspected",
        "note":"No account was registered. Configuration alone does not initialize the journal, configure native model authentication, start a controller or authorize participation."}),
    )
}

async fn init_inner(
    path: &Path,
    options: InitOptions<'_>,
    guard: Option<&mut ManagedMutationGuard>,
) -> Result<Value> {
    let prepared = prepare_init(path, options).await?;
    commit_prepared_init(prepared, None, guard)
}

pub async fn rotate(path: &Path, bytes: &[u8], dry_run: bool) -> Result<Value> {
    rotate_with_guard(path, bytes, dry_run, None).await
}

pub async fn rotate_with_guard(
    path: &Path,
    bytes: &[u8],
    dry_run: bool,
    guard: Option<&mut ManagedMutationGuard>,
) -> Result<Value> {
    rotate_inner(path, bytes, dry_run, guard).await.map_err(|error| safe_lifecycle_error(error,
        "credential_rotation_failed", "Credential rotation did not complete. Inspect current configuration and credential state before retrying; keep the controller stopped."))
}

async fn rotate_inner(
    path: &Path,
    bytes: &[u8],
    dry_run: bool,
    mut guard: Option<&mut ManagedMutationGuard>,
) -> Result<Value> {
    let check_rotation_preconditions = |config: &Config,
                                        path: &Path|
     -> Result<(PathBuf, crate::fs_util::ScrubBytes)> {
        crate::store::migration::ensure_no_pending(config)?;
        ensure!(
            !crate::fs_util::is_reserved_system_namespace(&config.network.credential_file),
            "credential target overlaps reserved system namespace"
        );
        let store = Store::read_only(config)?
            .context("initialize and pause the account before credential rotation")?;
        if !store.control()?.paused {
            return Err(LifecycleError {
                    code: "credential_rotation_requires_pause",
                    message: "Pause participation before rotating this credential; no replacement was saved.",
                }
                .into());
        }
        let old = read_existing_credential_scrubbed(&config.network.credential_file)?
            .context("existing credential is missing")?;
        let target = fs::canonicalize(&config.network.credential_file)
            .context("cannot resolve credential target")?;
        ensure!(
            !crate::fs_util::is_reserved_system_namespace(&target),
            "credential target overlaps reserved system namespace"
        );
        let config_target =
            fs::canonicalize(path).context("cannot resolve configuration target")?;
        let companion_path = crate::fs_util::origins_companion_path(path);
        let state =
            fs::canonicalize(&config.state_dir).context("cannot resolve state directory")?;
        ensure!(
            target != config_target
                && fs::canonicalize(&companion_path).ok().as_ref() != Some(&target)
                && !target.starts_with(state),
            "credential target overlaps configuration or durable state"
        );
        for model in [
            &config.capabilities.answer.model,
            &config.capabilities.judge.model,
        ] {
            for guidance in [&model.guidance_file, &model.core_guidance_file]
                .into_iter()
                .flatten()
            {
                ensure!(
                    fs::canonicalize(guidance).ok().as_ref() != Some(&target),
                    "credential target overlaps model guidance"
                );
            }
        }
        if let Some(loop_cfg) = &config.capabilities.answer.preparation.answer_loop {
            for file in [
                &loop_cfg.rubric_file,
                &loop_cfg.sharpen_guidance_file,
                &loop_cfg.select_guidance_file,
            ]
            .into_iter()
            .flatten()
            {
                ensure!(
                    fs::canonicalize(file).ok().as_ref() != Some(&target),
                    "credential target overlaps AnswerLoop guidance"
                );
            }
        }
        Ok((target, old))
    };
    let acquire_stopped = |config: &Config| -> Result<AccountLock> {
        AccountLock::stopped(config).map_err(|error| {
            if crate::store::is_account_lock_held(&error) {
                LifecycleError {
                    code: "credential_rotation_requires_stop",
                    message: "Stop the controller before rotating this credential; no replacement was saved.",
                }
                .into()
            } else {
                error
            }
        })
    };
    let load_rotation_config = |path: &Path| -> Result<Config> {
        let config = Config::load_metadata(path)?;
        ensure!(
            !config.network.address.is_empty(),
            "configuration has no account address"
        );
        ensure!(
            !config.network.credential_file.as_os_str().is_empty(),
            "configuration has no credential reference"
        );
        ensure!(
            !crate::fs_util::is_reserved_system_namespace(&config.network.credential_file),
            "credential target overlaps reserved system namespace"
        );
        Ok(config)
    };
    // Phase 1: fast-fail preconditions under locks, then release ALL locks before network I/O.
    let (config, initial_origin_policy, initial_target, old) = {
        let _directory = admin::lock_config_directory(path)?;
        let config = load_rotation_config(path)?;
        let initial_origin_policy = config.load_origin_policy(path)?;
        let _credential_directory = _directory.additional(&config.network.credential_file)?;
        let _admission = AccountLock::rotation_admission(&config)?;
        let _writer = acquire_stopped(&config)?;
        let (target, old) = check_rotation_preconditions(&config, path)?;
        (config, initial_origin_policy, target, old)
    };
    // Phase 2: perform remote identity verification without holding any filesystem or account locks.
    verify(&config, bytes, initial_origin_policy.plan.clone(), false).await?;
    // Phase 3: re-acquire exclusive locks, re-verify preconditions and unchanged identity/routing/credential, and persist.
    let _directory = admin::lock_config_directory(path)?;
    let rechecked_config = load_rotation_config(path)?;
    let rechecked_origin_policy = rechecked_config.load_origin_policy(path)?;
    let _credential_directory = _directory.additional(&rechecked_config.network.credential_file)?;
    let _admission = AccountLock::rotation_admission(&rechecked_config)?;
    let _writer = acquire_stopped(&rechecked_config)?;
    let (target, current_old) = check_rotation_preconditions(&rechecked_config, path)?;
    ensure!(
        rechecked_config.network.address == config.network.address
            && rechecked_config.network.chain == config.network.chain
            && rechecked_config.network.base_url == config.network.base_url
            && rechecked_config.network.api == config.network.api
            && rechecked_config.network.trusted_origins == config.network.trusted_origins
            && rechecked_origin_policy.effective_revision
                == initial_origin_policy.effective_revision
            && rechecked_config.state_dir == config.state_dir
            && target == initial_target
            && current_old.0.as_slice() == old.0.as_slice(),
        "credential or identity changed during verification; retry with the current file"
    );
    if dry_run {
        if let Some(g) = guard.as_deref() {
            ensure!(
                !g.inspect_preserves_restoration(),
                "inspection cannot cancel pending update"
            );
        }
    } else {
        let target_dir = _credential_directory.as_ref().unwrap_or(&_directory);
        target_dir.check_not_reserved(&target)?;
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        target_dir.persist_file(&target, bytes)?;
    }
    Ok(
        json!({"dry_run":dry_run,"identity_verified":true,"paused":true,"state_preserved":true,
        "note":"Only the local credential is replaced. Start the service and explicitly resume; remote key issuance/revocation is outside this command."}),
    )
}

#[cfg(unix)]
pub(crate) mod update_state;

pub struct ManagedMutationGuard {
    #[cfg(unix)]
    root: PathBuf,
    #[cfg(unix)]
    pending_nonce: Option<String>,
    #[cfg(unix)]
    cancelled_committed: bool,
    #[cfg(unix)]
    lease: update_state::Lease,
}

#[cfg(unix)]
struct ValidatedCancellation<'a> {
    guard: &'a ManagedMutationGuard,
    record: update_state::Record,
}

#[cfg(unix)]
impl<'a> ValidatedCancellation<'a> {
    fn check(guard: &'a ManagedMutationGuard) -> Result<Option<Self>> {
        let Some(expected) = guard.pending_nonce.as_deref() else {
            return Ok(None);
        };
        let record = update_state::read(&guard.root)?
            .context("pending update transaction disappeared under mutation lease")?;
        ensure!(
            !guard.lease.inherited && record.header.nonce == expected,
            "pending update transaction changed under mutation lease"
        );
        Ok(Some(Self { guard, record }))
    }

    fn commit(mut self) -> Result<()> {
        let cancelled = crate::decision::lifecycle::cancel(
            self.record.cancelled,
            crate::decision::lifecycle::Mutation::Validated,
            !self.guard.lease.inherited,
            self.guard.pending_nonce.as_deref() == Some(self.record.header.nonce.as_str()),
        );
        if cancelled && !self.record.cancelled {
            self.record.cancelled = true;
            update_state::save(&self.guard.root, &self.record)?;
        }
        Ok(())
    }
}

impl ManagedMutationGuard {
    pub(crate) fn has_pending_update(&self) -> bool {
        #[cfg(unix)]
        {
            self.pending_nonce.is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    pub fn inspect_preserves_restoration(&self) -> bool {
        #[cfg(unix)]
        {
            crate::decision::lifecycle::cancel(
                false,
                crate::decision::lifecycle::Mutation::Inspect,
                !self.lease.inherited,
                self.pending_nonce.is_some(),
            )
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    pub fn cancel_before_effect(&mut self) -> Result<()> {
        #[cfg(unix)]
        {
            if self.cancelled_committed {
                return Ok(());
            }
            if let Some(cancellation) = ValidatedCancellation::check(self)? {
                cancellation.commit()?;
            }
            self.cancelled_committed = !self.lease.inherited;
        }
        Ok(())
    }
}

impl Drop for ManagedMutationGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.cancelled_committed {
            let cancelled = crate::decision::lifecycle::cancel(
                false,
                if self.lease.inherited {
                    crate::decision::lifecycle::Mutation::Inherited
                } else {
                    crate::decision::lifecycle::Mutation::Rejected
                },
                !self.lease.inherited,
                self.pending_nonce.is_some(),
            );
            debug_assert!(!cancelled);
        }
    }
}

pub fn guard_managed_mutation(config_path: &Path) -> Result<Option<ManagedMutationGuard>> {
    guard_managed_mutation_inner(config_path, false)
}

pub fn guard_managed_recovery_mutation(config_path: &Path) -> Result<Option<ManagedMutationGuard>> {
    guard_managed_mutation_inner(config_path, true)
}

fn guard_managed_mutation_inner(
    config_path: &Path,
    require_selected_fence: bool,
) -> Result<Option<ManagedMutationGuard>> {
    #[cfg(unix)]
    {
        let Some(root) = crate::installer::managed_root(config_path)? else {
            return Ok(None);
        };
        if !require_selected_fence {
            crate::installer::pending_update_target(config_path)?;
        }
        let lease = update_state::Lease::acquire(&root)?;
        let pending = if require_selected_fence || !lease.inherited {
            update_state::read(&root)?
        } else {
            None
        };
        if require_selected_fence {
            crate::installer::guard_managed_recovery(config_path, &root, pending.as_ref())?;
        }
        let pending_nonce = if lease.inherited {
            None
        } else {
            pending.map(|record| record.header.nonce)
        };
        Ok(Some(ManagedMutationGuard {
            root,
            pending_nonce,
            cancelled_committed: false,
            lease,
        }))
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, require_selected_fence);
        Ok(None)
    }
}

/// The runtime never owns the updater lease: its parent waits for startup evidence.
pub(crate) fn guard_managed_run(config_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        crate::installer::guard_managed_run(config_path)?;
    }
    #[cfg(not(unix))]
    let _ = config_path;
    Ok(())
}

/// Authorized-restoration check for a canonical managed target snapshot (`W4-02` / `W4-14`).
/// Returns `Ok(())` only when either no update is active or `decision::lifecycle::startup`
/// affirmatively authorizes restoration of the pinned target's database/revision/inputs.
pub(crate) fn guard_managed_run_for_target(target: &crate::profile::ManagedTarget) -> Result<()> {
    #[cfg(unix)]
    {
        crate::installer::guard_managed_run_for_target(target)?;
    }
    #[cfg(not(unix))]
    let _ = target;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn selected_replay_fence_error() -> LifecycleError {
    LifecycleError {
        code: "selected_replay_fence_required",
        message: "Cannot verify bound-job replay protection in the selected managed release. No journal or service intent was changed.",
    }
}

/// Safe, bounded evidence from the canonical installer, never child output text.
#[derive(Debug)]
pub struct InstallerError {
    pub evidence: Value,
}
impl std::fmt::Display for InstallerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("installer did not complete; inspect installation before retrying")
    }
}
impl std::error::Error for InstallerError {}

pub(crate) fn installer_preflight_error(code: &'static str) -> anyhow::Error {
    InstallerError {
        evidence: installer_evidence(Some(&json!({
            "stage":"preflight","staging":"not_started","activation":"not_started",
            "service":"unknown","failure_code":code
        }))),
    }
    .into()
}

pub(crate) fn installer_evidence(value: Option<&Value>) -> Value {
    let mut result = json!({"stage":"unknown","staging":"unknown","activation":"unknown","service":"unknown",
        "failure_code":"unknown","evidence":"this_invocation_only","installation_state":"not_inspected",
        "bootstrap_recovery":null,"operation_mode":"unknown"});
    for (key, allowed) in [
        (
            "operation_mode",
            &["unknown", "standard", "maintenance"][..],
        ),
        (
            "failure_code",
            &[
                "unknown",
                "none",
                "interrupted",
                "unsupported_platform",
                "invalid_arguments",
                "missing_prerequisite",
                "candidate_unavailable",
                "candidate_execution_unavailable",
                "digest_mismatch",
                "installer_busy",
                "update_in_progress",
                "legacy_install_lock",
                "target_replay_fence_required",
                "selected_replay_fence_required",
                "decision_required",
                "recovery_required",
                "restoration_incomplete",
                "preparation_failed",
                "release_invalid",
                "configuration_invalid",
                "journal_incompatible",
                "manager_context_mismatch",
                "service_state_unavailable",
                "insufficient_space",
                "unit_invalid",
                "stop_failed",
                "bootstrap_recovery_failed",
                "switch_failed",
                "reload_failed",
                "start_failed",
                "service_failed",
                "migration_required",
                "migration_pending",
                "migration_conflict",
                "migration_failed",
                "migration_pause_failed",
            ][..],
        ),
        (
            "stage",
            &[
                "preflight",
                "staging",
                "activation_preflight",
                "stopping",
                "switching",
                "reloading",
                "starting",
                "migration",
                "restoring",
                "service",
                "status",
                "complete",
            ][..],
        ),
        (
            "staging",
            &[
                "not_started",
                "in_progress",
                "published",
                "complete",
                "unknown",
            ][..],
        ),
        (
            "activation",
            &[
                "not_started",
                "in_progress",
                "selected",
                "loaded_verified",
                "unknown",
            ][..],
        ),
        (
            "service",
            &[
                "unknown",
                "stopped",
                "command_completed",
                "unchanged",
                "previous_intent_restored",
                "cancelled_before_switch",
            ][..],
        ),
    ] {
        if let Some(text) = value
            .and_then(|value| value[key].as_str())
            .filter(|text| allowed.contains(text))
        {
            result[key] = json!(text);
        }
    }
    if let Some(recovery) = value.and_then(|value| value.get("bootstrap_recovery"))
        && let (Some(disable), Some(definitions), Some(reload)) = (
            recovery["disable_command_succeeded"].as_bool(),
            recovery["definitions_restored"].as_bool(),
            recovery["manager_reload_succeeded"].as_bool(),
        )
    {
        result["bootstrap_recovery"] = json!({
            "disable_command_succeeded": disable,
            "definitions_restored": definitions,
            "manager_reload_succeeded": reload
        });
    }
    if let Some(compatibility) = value.and_then(|value| value.get("compatibility"))
        && let Some(classification) = compatibility["classification"].as_str().filter(|value| {
            matches!(
                *value,
                "compatible" | "marker_only" | "conversion" | "pending" | "not_assessed"
            )
        })
    {
        result["compatibility"] = json!({
            "classification":classification,
            "migration_required":compatibility["migration_required"].as_bool(),
            "target_journal_format":compatibility["target_journal_format"].as_i64()
                .filter(|format| (1..=i64::from(u32::MAX)).contains(format))
        });
    }
    if let Some(migration) = value.and_then(|value| value.get("migration"))
        && let Some(phase) = migration["phase"].as_str().filter(|value| {
            matches!(
                *value,
                "not_required"
                    | "required"
                    | "prepared"
                    | "complete"
                    | "journal_ready"
                    | "recovery_required"
                    | "decision_required"
                    | "failed"
                    | "unknown"
            )
        })
    {
        let mut bounded = json!({"phase":phase,"participation_resumed":migration["participation_resumed"].as_bool()});
        for key in ["release_id", "token"] {
            if let Some(text) = migration[key].as_str()
                && match key {
                    "release_id" => text.strip_prefix("r-"),
                    _ => text.strip_prefix("agmi.atomic-migration.v1:"),
                }
                .is_some_and(|hash| {
                    hash.len() == 64
                        && hash
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
            {
                bounded[key] = json!(text);
            }
        }
        if let Some(reason) = migration["decision_reason"].as_str().filter(|reason| {
            matches!(
                *reason,
                "lane_limits_required" | "authority_adoption_required" | "risk_review_required"
            )
        }) {
            bounded["decision_reason"] = json!(reason);
        }
        for key in [
            "approval_required",
            "risk_change_required",
            "recovery_supported",
            "further_migration_required",
            "paused",
            "pending",
        ] {
            if let Some(value) = migration[key].as_bool() {
                bounded[key] = json!(value);
            }
        }
        if migration["recovery_prerequisite"] == "authority_adoption" {
            bounded["recovery_prerequisite"] = json!("authority_adoption");
        } else if migration
            .get("recovery_prerequisite")
            .is_some_and(Value::is_null)
        {
            bounded["recovery_prerequisite"] = Value::Null;
        }
        for key in ["target_journal_format", "generation"] {
            if let Some(value) = migration[key].as_i64().filter(|value| {
                if key == "target_journal_format" {
                    (1..=i64::from(u32::MAX)).contains(value)
                } else {
                    *value >= 0
                }
            }) {
                bounded[key] = json!(value);
            }
        }
        result["migration"] = bounded;
    }
    if let Some(restoration) = value.and_then(|v| v.get("restoration")) {
        let mut bounded = json!({"status":"pending","runtime":"unknown","timer":"unknown","pause_state":"unknown","verified":false});
        for (key, allowed) in [
            (
                "status",
                &["not_needed", "restored", "pending", "cancelled", "failed"][..],
            ),
            ("runtime", &["running", "stopped", "unknown"][..]),
            ("timer", &["active", "stopped", "unknown"][..]),
            (
                "pause_state",
                &["paused", "unpaused", "absent", "unknown"][..],
            ),
        ] {
            if let Some(text) = restoration[key]
                .as_str()
                .filter(|text| allowed.contains(text))
            {
                bounded[key] = json!(text);
            }
        }
        bounded["verified"] = json!(restoration["verified"].as_bool().unwrap_or(false));
        result["restoration"] = bounded;
    }
    result
}

/// Execute the incoming-release-owned native Rust installer.
pub fn installer(arguments: &[String], dry_run: bool) -> Result<Value> {
    crate::installer::run(arguments, dry_run).map_err(|error| {
        if error.downcast_ref::<InstallerError>().is_some()
            || error.downcast_ref::<LifecycleError>().is_some()
        {
            error
        } else {
            installer_preflight_error("preparation_failed")
        }
    })
}

pub fn releases_list() -> Result<Value> {
    crate::installer::releases_list()
}

pub fn releases_prune(keep: usize, dry_run: bool) -> Result<Value> {
    crate::installer::releases_prune(keep, dry_run)
}

/// Sanitized lifecycle evidence survives both a failed repair and a failed
/// restoration. The original callback error remains downcastable through the
/// anyhow context; `report` retains completed repair evidence on restore failure.
#[derive(Debug)]
pub(crate) struct RepairRuntimeError {
    pub(crate) code: &'static str,
    pub(crate) restoration: Value,
    pub(crate) report: Option<Value>,
}
impl std::fmt::Display for RepairRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("doctor repair did not complete; inspect runtime restoration evidence")
    }
}
impl std::error::Error for RepairRuntimeError {}

/// Stop only a validated canonical user-systemd runtime, run the locked repair,
/// then restore and verify its previous intent. No pause state or timer
/// enablement is changed. Other configurations remain caller-managed: the
/// callback must acquire the account/config/admission locks before mutating.
///
/// Result errors and handled HUP/INT/TERM restore intent before returning.
/// A hard kill, process abort, or host failure cannot guarantee restoration.
pub(crate) fn with_repair_runtime(
    config_path: &Path,
    repair: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    crate::installer::with_repair_runtime(config_path, repair)
}

#[cfg(test)]
mod repair_tests {
    use super::*;

    #[test]
    fn caller_managed_repair_retains_report_and_typed_failure() -> Result<()> {
        let config = std::env::temp_dir().join("agmi-caller-managed-repair/config.toml");
        let report = with_repair_runtime(&config, || {
            Ok(json!({"repairs":{"applied":2},"sentinel":"preserved"}))
        })?;
        assert_eq!(report["sentinel"], "preserved");
        assert_eq!(report["repairs"]["applied"], 2);
        assert_eq!(report["repairs"]["restoration"]["manager_action"], "none");
        assert_eq!(
            report["repairs"]["restoration"]["runtime"],
            "caller_managed"
        );

        let error = with_repair_runtime(&config, || {
            Err(LifecycleError {
                code: "repair_refused",
                message: "sanitized refusal",
            }
            .into())
        })
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<LifecycleError>().unwrap().code,
            "repair_refused"
        );
        let evidence = error.downcast_ref::<RepairRuntimeError>().unwrap();
        assert_eq!(evidence.code, "repair_action_failed");
        assert_eq!(evidence.restoration["manager_action"], "none");
        assert!(evidence.report.is_none());

        let error = with_repair_runtime(&config, || Ok(json!({"not_a_report":true}))).unwrap_err();
        assert_eq!(
            error.downcast_ref::<RepairRuntimeError>().unwrap().code,
            "repair_report_invalid"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn update_drain_active_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(UPDATE_DRAIN_LOCK);
        crate::os::files::mkfifo(&fifo, 0o600).expect("mkfifo failed");
        let start = std::time::Instant::now();
        assert!(
            update_drain_active(dir.path()),
            "B7: retained FIFO at update-drain.lock must fail closed as active"
        );
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "B7: update_drain_active must never block on a retained FIFO"
        );
        let acq_start = std::time::Instant::now();
        assert!(
            acquire_update_drain_fence(dir.path()).is_err(),
            "M5: acquire_update_drain_fence must reject a FIFO without blocking"
        );
        assert!(
            acq_start.elapsed() < std::time::Duration::from_millis(500),
            "M5: acquire_update_drain_fence must compile with O_NONBLOCK and never block on a FIFO"
        );
    }

    #[test]
    fn installer_evidence_preserves_cancelled_before_switch_service_status() {
        let ev = installer_evidence(Some(&json!({
            "stage": "complete",
            "staging": "complete",
            "activation": "not_started",
            "service": "cancelled_before_switch",
            "failure_code": "none",
            "restoration": {
                "status": "cancelled",
                "runtime": "stopped",
                "timer": "stopped",
                "pause_state": "paused",
                "verified": false
            }
        })));
        assert_eq!(ev["service"], "cancelled_before_switch");
        assert_eq!(ev["stage"], "complete");
        assert_eq!(ev["restoration"]["status"], "cancelled");
    }

    #[cfg(unix)]
    struct AccountLockCleanup(Vec<PathBuf>);
    #[cfg(unix)]
    impl Drop for AccountLockCleanup {
        fn drop(&mut self) {
            for path in &self.0 {
                let _ = fs::remove_file(path);
            }
        }
    }

    #[cfg(unix)]
    fn unique_test_account(tag: &str) -> (String, AccountLockCleanup) {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(format!(
            "{}:{}:{:?}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
        ));
        let digest_hex = format!("{:x}", h.finalize());
        let address = format!("0x{}", &digest_hex[..40]);
        let mut cleanup = Vec::new();
        if let Ok(home) = crate::store::account_home() {
            let mut key = Sha256::new();
            key.update(format!("test-chain\n{address}"));
            let key_hex = format!("{:x}", key.finalize());
            let dir = home.join(".agmi-account-locks");
            for suffix in ["admission", "writer", "binding"] {
                cleanup.push(dir.join(format!("{key_hex}.{suffix}")));
            }
        }
        (address, AccountLockCleanup(cleanup))
    }

    #[cfg(unix)]
    fn temp_pending_guard(
        config_path: &Path,
    ) -> (tempfile::TempDir, PathBuf, Vec<u8>, ManagedMutationGuard) {
        let root_dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(root_dir.path()).unwrap();
        let nonce = "a".repeat(64);
        let source_hex = "1".repeat(64);
        let target_hex = "2".repeat(64);
        let record = update_state::Record {
            header: update_state::Header {
                format: 1,
                protocol: 1,
                nonce: nonce.clone(),
                root: root.clone(),
                config: config_path.to_path_buf(),
                source: format!("r-{source_hex}"),
                target: format!("r-{target_hex}"),
                digest: target_hex.clone(),
                embedded_sha256: target_hex,
                payload_format: 1,
            },
            cancelled: false,
            payload: json!({"phase": "prepared"}),
        };
        update_state::save(&root, &record).unwrap();
        let state_path = root.join(".update-state.json");
        let original_bytes = fs::read(&state_path).unwrap();
        let lease = update_state::Lease::acquire(&root).unwrap();
        let guard = ManagedMutationGuard {
            root,
            pending_nonce: Some(nonce),
            cancelled_committed: false,
            lease,
        };
        (root_dir, state_path, original_bytes, guard)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rotate_rejects_reserved_admission_inode_without_mutating_it() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let (address, _cleanup) = unique_test_account("rotate-admission");
        let cred = dir.path().join("cred.txt");
        fs::write(&cred, "pk_old_credential_value").unwrap();
        fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();
        let mut config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        config.network.chain = "test-chain".into();
        config.network.address = address.clone();
        config.network.credential_file = cred;
        let cfg_path = dir.path().join("config.toml");
        fs::write(&cfg_path, toml::to_string_pretty(&config).unwrap()).unwrap();
        let _lane_cleanup = {
            let (_lock, store) = AccountLock::acquire(&config).unwrap();
            let id = store.database_identity().unwrap().0;
            let mut lane_paths = Vec::new();
            if let Ok(home) = crate::store::account_home() {
                let key_hex = format!(
                    "{:x}",
                    <sha2::Sha256 as sha2::Digest>::digest(
                        format!("test-chain\n{address}").as_bytes()
                    )
                );
                let dir = home.join(".agmi-account-locks");
                for lane in crate::capability::LaneId::ALL {
                    lane_paths.push(dir.join(format!("{key_hex}.lane-{id}-{}", lane.as_str())));
                }
            }
            AccountLockCleanup(lane_paths)
        };
        let home = crate::store::account_home().unwrap();
        let admission_path = home.join(".agmi-account-locks").join(format!(
            "{:x}.admission",
            <sha2::Sha256 as sha2::Digest>::digest(format!("test-chain\n{address}").as_bytes())
        ));
        let before_meta = fs::symlink_metadata(&admission_path).unwrap();
        config.network.credential_file = admission_path.clone();
        fs::write(&cfg_path, toml::to_string_pretty(&config).unwrap()).unwrap();
        let err = rotate(&cfg_path, b"pk_replacement_value", false)
            .await
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        let after_meta = fs::symlink_metadata(&admission_path).unwrap();
        assert_eq!(
            (before_meta.dev(), before_meta.ino()),
            (after_meta.dev(), after_meta.ino())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejected_mutations_preserve_pending_update_record_byte_for_byte() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let (address, _cleanup) = unique_test_account("cli12-fence");
        let cred = dir.path().join("cred.txt");
        fs::write(&cred, "pk_cli12_fixture_secret").unwrap();
        fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();
        let mut config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        config.network.chain = "test-chain".into();
        config.network.address = address.clone();
        config.network.credential_file = cred;
        let cfg_path = dir.path().join("config.toml");
        fs::write(&cfg_path, toml::to_string_pretty(&config).unwrap()).unwrap();
        let (database_id, _lane_cleanup) = {
            let (_lock, store) = AccountLock::acquire(&config).unwrap();
            let id = store.database_identity().unwrap().0;
            let mut lane_paths = Vec::new();
            if let Ok(home) = crate::store::account_home() {
                let key_hex = format!(
                    "{:x}",
                    <sha2::Sha256 as sha2::Digest>::digest(
                        format!("test-chain\n{address}").as_bytes()
                    )
                );
                let dir = home.join(".agmi-account-locks");
                for lane in crate::capability::LaneId::ALL {
                    lane_paths.push(dir.join(format!("{key_hex}.lane-{id}-{}", lane.as_str())));
                }
            }
            (id, AccountLockCleanup(lane_paths))
        };
        let home = crate::store::account_home().unwrap();
        let binding_path = home.join(".agmi-account-locks").join(format!(
            "{:x}.binding",
            <sha2::Sha256 as sha2::Digest>::digest(format!("test-chain\n{address}").as_bytes())
        ));
        let binding_before = fs::symlink_metadata(&binding_path).unwrap();

        let (_root_dir, state_path, original_bytes, mut guard) = temp_pending_guard(&cfg_path);

        assert!(
            init_with_guard(
                &cfg_path,
                InitOptions {
                    account: Some(&address),
                    network: config.network.clone(),
                    credential_file: None,
                    key_stdin: false,
                    state_dir: Some(&config.state_dir),
                    portable_root: false,
                    dry_run: false,
                    no_mirror: false,
                },
                Some(&mut guard),
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);

        assert!(crate::registration::resume_with_guard(&cfg_path, true, Some(&mut guard)).is_err());
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);

        let stale_token = format!("agmi.atomic-migration.v1:{}", "0".repeat(64));
        assert!(
            crate::store::migration::resume_with_guard(
                &cfg_path,
                &config.state_dir,
                &stale_token,
                Some(&mut guard),
            )
            .is_err()
        );
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);

        assert!(crate::runtime::recovery_ack(&config, 999_999_999, Some(&mut guard)).is_err());
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);

        assert!(
            crate::store::recovery_refusal_with_guard(
                &cfg_path,
                999_999_999,
                Some("stale-preview-token"),
                Some(&mut guard),
            )
            .is_err()
        );
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);
        let binding_after = fs::symlink_metadata(&binding_path).unwrap();
        assert_eq!(
            (binding_before.dev(), binding_before.ino()),
            (binding_after.dev(), binding_after.ino())
        );

        let lane_before =
            crate::store::lane_control_status(&config, crate::capability::LaneId::Judge).unwrap();
        let valid_token = lane_before["desired"]["control_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let held_gate = crate::store::LaneAdmissionGuard::lock_existing_for_test(
            &config,
            &database_id,
            crate::capability::LaneId::Judge,
        )
        .unwrap();
        let lane_err = crate::store::set_lane_paused_with_guard(
            &config,
            crate::capability::LaneId::Judge,
            true,
            &valid_token,
            Instant::now() + Duration::from_millis(120),
            Some(&mut guard),
        )
        .unwrap_err();
        drop(held_gate);
        assert!(
            lane_err
                .downcast_ref::<crate::store::LaneControlError>()
                .is_some_and(|e| matches!(e, crate::store::LaneControlError::Busy))
        );
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);
        let lane_after =
            crate::store::lane_control_status(&config, crate::capability::LaneId::Judge).unwrap();
        assert_eq!(lane_before["desired"], lane_after["desired"]);

        config.network.api.chain_path = "/changed-chain".into();
        config.capabilities.answer.mode = crate::config::Mode::Active;
        config.capabilities.answer.participation.mode = crate::config::ParticipationMode::Manual;
        let error = crate::runtime::recovery_authorize(
            &config,
            1,
            crate::capability::LaneId::Answer,
            Some(&mut guard),
        )
        .unwrap_err();
        assert!(error.to_string().contains("routing does not match"));
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);

        let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at)
             VALUES('answer','pending','generating','{}',0,'original',1,1)",
            [],
        )
        .unwrap();
        drop(db);
        let error = crate::runtime::recover_model(&config, Some(&mut guard)).unwrap_err();
        assert!(error.is::<crate::store::RoutingProfileError>());
        assert_eq!(fs::read(&state_path).unwrap(), original_bytes);
    }

    #[tokio::test]
    async fn init_refuses_orphaned_companion_under_no_mirror_and_resumes_matching_companion() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let companion = crate::fs_util::origins_companion_path(&cfg_path);
        let state_dir = dir.path().join("state");
        let cred = dir.path().join("credential");
        fs::write(&cred, "pk_fixture_secret_key").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cred, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let address = format!("poa1{}", "1".repeat(32));

        let default_policy = crate::config::OriginFallbackPolicy::minepoa_default();
        let default_bytes = toml::to_string_pretty(&default_policy)
            .unwrap()
            .into_bytes();

        // Simulate interrupted default initialization: companion published, config.toml absent.
        fs::write(&companion, &default_bytes).unwrap();

        // Retrying init with --no-mirror MUST fail cleanly in both dry-run and real mode,
        // including when a dual-trust network profile is supplied, without modifying files.
        for (dry_run, network) in [
            (true, Config::for_onboarding_with_mirror(false).network),
            (false, Config::for_onboarding_with_mirror(false).network),
            (true, Config::for_onboarding().network),
            (false, Config::for_onboarding().network),
        ] {
            let err = init(
                &cfg_path,
                InitOptions {
                    account: Some(&address),
                    network,
                    credential_file: Some(&cred),
                    key_stdin: false,
                    state_dir: Some(&state_dir),
                    portable_root: false,
                    dry_run,
                    no_mirror: true,
                },
            )
            .await
            .unwrap_err();
            assert_eq!(
                err.downcast_ref::<LifecycleError>().unwrap().code,
                "initialization_failed"
            );
            assert_eq!(fs::read(&companion).unwrap(), default_bytes);
            assert!(!cfg_path.exists());
        }

        // Direct companion-inspection contract:
        // - Exact matching companion is cleanly resumable.
        assert!(
            inspect_existing_companion(&companion, Some(&default_policy), Some(&default_bytes))
                .unwrap()
        );
        // - Equivalent canonical companion TOML is also cleanly resumable.
        let commented = format!(
            "# interrupted init\n{}",
            String::from_utf8_lossy(&default_bytes)
        );
        fs::write(&companion, commented.as_bytes()).unwrap();
        assert!(
            inspect_existing_companion(&companion, Some(&default_policy), Some(&default_bytes))
                .unwrap()
        );
        // - Absent companion returns Ok(false) in both modes.
        fs::remove_file(&companion).unwrap();
        assert!(!inspect_existing_companion(&companion, None, None).unwrap());
        assert!(
            !inspect_existing_companion(&companion, Some(&default_policy), Some(&default_bytes))
                .unwrap()
        );
        // - Different companion contents are rejected cleanly (and init fails preflight).
        let mismatched = b"base_url = \"https://minepoa.com\"\nchain = \"poa-mainnet-1\"\nfallback_origins = []\n";
        fs::write(&companion, mismatched).unwrap();
        assert!(
            inspect_existing_companion(&companion, Some(&default_policy), Some(&default_bytes))
                .is_err()
        );
        let mismatch_err = init(
            &cfg_path,
            InitOptions {
                account: Some(&address),
                network: Config::for_onboarding().network,
                credential_file: Some(&cred),
                key_stdin: false,
                state_dir: Some(&state_dir),
                portable_root: false,
                dry_run: true,
                no_mirror: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            mismatch_err.downcast_ref::<LifecycleError>().unwrap().code,
            "initialization_failed"
        );
        assert_eq!(fs::read(&companion).unwrap(), mismatched);
        assert!(!cfg_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Hardlinked companion is refused as unsafe.
            fs::write(&companion, &default_bytes).unwrap();
            let hard = dir.path().join("hard-companion.toml");
            fs::hard_link(&companion, &hard).unwrap();
            assert!(
                inspect_existing_companion(
                    &companion,
                    Some(&default_policy),
                    Some(&default_bytes),
                )
                .is_err()
            );
            fs::remove_file(&hard).unwrap();
            fs::remove_file(&companion).unwrap();

            // Symlinked companion is refused in both mirror and --no-mirror modes.
            let target = dir.path().join("target.toml");
            fs::write(&target, &default_bytes).unwrap();
            symlink(&target, &companion).unwrap();
            assert!(inspect_existing_companion(&companion, None, None).is_err());
            assert!(
                inspect_existing_companion(
                    &companion,
                    Some(&default_policy),
                    Some(&default_bytes),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn w4_06_safe_lifecycle_error_preserves_state_dir_error() {
        let preserved = safe_lifecycle_error(
            anyhow::Error::new(crate::store::StateDirError::NotPrivate),
            "initialization_failed",
            "fallback",
        );
        assert_eq!(
            preserved.downcast_ref::<crate::store::StateDirError>(),
            Some(&crate::store::StateDirError::NotPrivate)
        );
    }

    #[tokio::test]
    async fn w5e_init_portable_root_writes_relative_paths_and_preserves_external_key() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let address = format!("poa1{}", "1".repeat(32));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr_clone = address.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = format!(r#"{{"address":"{addr_clone}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let base_url = format!("http://127.0.0.1:{port}");
        let network = crate::config::NetworkConfig {
            base_url: base_url.clone(),
            trusted_origins: vec![base_url],
            chain: format!(
                "w5e-init-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ),
            ..Default::default()
        };

        // Case 1: Key file INSIDE root -> written as relative `api.key`, `state_dir = "state"`, relative guidance.
        let dir1 = tempfile::tempdir().unwrap();
        let root1 = dir1.path().join("box1");
        fs::create_dir_all(&root1).unwrap();
        let cfg1 = root1.join("config.toml");
        let cred1 = root1.join("api.key");
        fs::write(&cred1, "pk_w5e_portable_1234567890abcdef12345678\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cred1, fs::Permissions::from_mode(0o600)).unwrap();
        }
        init(
            &cfg1,
            InitOptions {
                account: Some(&address),
                network: network.clone(),
                credential_file: Some(&cred1),
                key_stdin: false,
                state_dir: None,
                portable_root: true,
                dry_run: false,
                no_mirror: true,
            },
        )
        .await
        .unwrap();
        let raw1 = fs::read_to_string(&cfg1).unwrap();
        assert!(raw1.contains("state_dir = \"state\""), "{raw1}");
        assert!(raw1.contains("credential_file = \"api.key\""), "{raw1}");
        assert!(
            raw1.contains("core_guidance_file = \"answer/core-guidance.md\""),
            "{raw1}"
        );
        assert!(
            raw1.contains("guidance_file = \"answer/user-guidance.md\""),
            "{raw1}"
        );
        assert!(
            raw1.contains("core_guidance_file = \"judge/core-guidance.md\""),
            "{raw1}"
        );
        let loaded1 = Config::load_metadata(&cfg1).unwrap();
        assert_eq!(loaded1.state_dir, absolute(&root1.join("state")).unwrap());
        assert_eq!(loaded1.network.credential_file, absolute(&cred1).unwrap());

        // Case 2: External key file OUTSIDE root -> stays absolute while state/guidance stay relative!
        let dir2 = tempfile::tempdir().unwrap();
        let root2 = dir2.path().join("box2");
        let ext_cred = dir2.path().join("external.key");
        fs::write(&ext_cred, "pk_w5e_external_1234567890abcdef12345678\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ext_cred, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cfg2 = root2.join("config.toml");
        let mut net2 = network;
        net2.chain = format!("{}-2", net2.chain);
        init(
            &cfg2,
            InitOptions {
                account: Some(&address),
                network: net2,
                credential_file: Some(&ext_cred),
                key_stdin: false,
                state_dir: None,
                portable_root: true,
                dry_run: false,
                no_mirror: true,
            },
        )
        .await
        .unwrap();
        let raw2 = fs::read_to_string(&cfg2).unwrap();
        assert!(raw2.contains("state_dir = \"state\""), "{raw2}");
        let canon_ext = crate::fs_util::canonicalize_existing_prefix(&ext_cred).unwrap();
        assert!(
            raw2.contains(&format!("credential_file = \"{}\"", canon_ext.display())),
            "{raw2}"
        );
        assert!(
            raw2.contains("core_guidance_file = \"answer/core-guidance.md\""),
            "{raw2}"
        );
        let _ = server.await;
    }

    #[test]
    fn w5e_r1_relativize_under_enforces_containment_and_forbids_tilde_or_escape() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("box");
        fs::create_dir_all(&root).unwrap();
        let canon_root = crate::fs_util::canonicalize_existing_prefix(&root).unwrap();

        // External sibling passed via `..` under root stays canonical absolute (never `../external.key`).
        let ext = root.join("../external.key");
        let rel_ext = relativize_under(&root, &ext);
        assert!(rel_ext.is_absolute(), "{}", rel_ext.display());
        assert_eq!(rel_ext, canon_root.parent().unwrap().join("external.key"));

        // Leading literal `~` child under root stays absolute (never invalid `~/state`).
        let tilde_state = root.join("~/state");
        let rel_tilde = relativize_under(&root, &tilde_state);
        assert!(rel_tilde.is_absolute(), "{}", rel_tilde.display());
        assert!(!rel_tilde.starts_with("~"));
        assert_eq!(rel_tilde, canon_root.join("~/state"));

        // Non-canonical internal path (`./sub/api.key`) cleanly relativizes to `sub/api.key`.
        let inner = root.join("./sub/api.key");
        assert_eq!(
            relativize_under(&root, &inner),
            PathBuf::from("sub/api.key")
        );
    }

    #[tokio::test]
    async fn w4_09_noninteractive_verify_discovers_address_without_controlling_tty() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let addr = format!("poa1{}9", "1".repeat(31));
        let chain = "minepoa-mainnet";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_addr = addr.clone();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let body = format!("{{\"address\":\"{expected_addr}\",\"chain\":\"{chain}\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let mut cfg = Config::default();
        cfg.network.chain = chain.into();
        cfg.network.address = String::new();
        cfg.network.base_url = format!("http://127.0.0.1:{port}");
        cfg.network.trusted_origins = vec![format!("http://127.0.0.1:{port}")];
        let plan = crate::net::origins::OriginPlan::primary_only(
            reqwest::Url::parse(&cfg.network.base_url).unwrap(),
        );
        // `interactive = false` must discover the address cleanly without ever opening `/dev/tty`.
        let discovered = verify(
            &cfg,
            b"pk_test_noninteractive_0123456789abcdef",
            plan,
            false,
        )
        .await
        .unwrap();
        assert_eq!(discovered, addr);
        let _ = server.await;
    }
}
