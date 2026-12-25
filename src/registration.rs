//! Explicit hosted registration. Immutable intent fences replay, not key loss:
//! remote creation can precede durable local capture and permanently lose access.
use crate::fs_util::Sha256;
use crate::{
    admin,
    config::{Config, NetworkConfig, safe_segment, valid_address, validate_origin_with_trust},
    endpoints::{ApiEndpoints, Endpoint},
    protocol,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(not(unix))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_BODY: usize = 1024 * 1024;
const MAX_CAPTURE: usize = MAX_BODY * 5 + 65536;
const MAX_ATTEMPTS: u32 = 10000;
#[cfg(not(unix))]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
const RISK: &str = "Remote creation can succeed before its one-time API key is durable locally. A crash or lost response in that interval can permanently lose access. A retained intent prevents another POST, but cannot recover a lost key. This creates a hosted identity, not a self-custody key.";

pub struct CreateOptions {
    pub label: String,
    pub chain: String,
    pub base_url: String,
    pub invited_by: Option<String>,
    pub pow_seconds: u64,
    pub http_seconds: u64,
    pub max_pow_bits: u32,
    pub max_pow_hashes: u64,
    pub expected_pow_algo: Option<String>,
    pub retry_rejected: bool,
    pub api: ApiEndpoints,
    pub trusted_origins: Vec<String>,
    pub fallback_origins: Vec<String>,
    pub default_minepoa_mirror: bool,
    pub emit_failover_notice: bool,
    pub connect_timeout_seconds: Option<u64>,
    pub read_attempt_seconds: Option<u64>,
    pub portable_root: bool,
}

#[derive(Debug)]
struct RegistrationError {
    code: &'static str,
    message: &'static str,
    details: Value,
}
impl std::fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}
impl std::error::Error for RegistrationError {}
pub fn error_details(error: &anyhow::Error) -> Option<(&'static str, &'static str, Value)> {
    error
        .downcast_ref::<RegistrationError>()
        .map(|error| (error.code, error.message, error.details.clone()))
}
fn error(code: &'static str, message: &'static str, details: Value) -> anyhow::Error {
    RegistrationError {
        code,
        message,
        details,
    }
    .into()
}
fn unsafe_file() -> anyhow::Error {
    error(
        "registration_unsafe_file",
        "Registration requires owned private directories and regular single-link files without symlinks; nothing is overwritten.",
        json!({}),
    )
}
fn io_error() -> anyhow::Error {
    error(
        "registration_io",
        "Registration storage is unavailable. Files may already be retained; inspect identity status locally before taking further action.",
        json!({}),
    )
}
fn conflict(cause: &'static str) -> anyhow::Error {
    error(
        "registration_conflict",
        if cause == "existing_install_without_attempt" {
            "Existing configuration or state found without a retained registration attempt. Registration history is separate from verification of the current participation identity. Keep all files."
        } else {
            "Registration conflicts with the request or local evidence. Retained registration history does not verify the current participation identity. Keep all files."
        },
        json!({"cause":cause}),
    )
}
fn unknown() -> anyhow::Error {
    error(
        "registration_outcome_unknown",
        "Registration outcome is unknown. Another POST is forbidden; retain all evidence. A remote identity may exist with an unrecoverable key.",
        json!({"stage":"outcome_unknown","retry_allowed":false}),
    )
}
fn unknown_rollback_hold() -> anyhow::Error {
    error(
        "registration_rollback_hold",
        "Downgrade/rollback hold active: an existing canonical registration capture failed strict unique or non-contradictory decoding. Do not downgrade or retry; retain all evidence unmodified.",
        json!({
            "stage": "outcome_unknown",
            "retry_allowed": false,
            "rollback_hold": true,
            "rollback_hold_reason": "ambiguous_canonical_registration_capture"
        }),
    )
}
fn sanitize(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<RegistrationError>().is_some() {
        error
    } else {
        io_error()
    }
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| io_error())
}
fn digest(bytes: &[u8]) -> String {
    crate::fs_util::sha256_hex(bytes)
}

struct Paths {
    config: PathBuf,
    parent: PathBuf,
    credential: PathBuf,
    metadata: PathBuf,
    network: PathBuf,
}
impl Paths {
    fn new(config: &Path) -> Result<Self> {
        let config = if config.is_absolute() {
            config.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|_| io_error())?
                .join(config)
        };
        let parent = config.parent().ok_or_else(unsafe_file)?;
        let parent =
            crate::fs_util::canonicalize_existing_prefix(parent).ok_or_else(unsafe_file)?;
        let name = config
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(unsafe_file)?;
        let config = parent.join(name);
        if name == "credential"
            || name == "state"
            || name == "network.toml"
            || name.starts_with("registration")
            || name.ends_with(".origins.toml")
        {
            return Err(conflict("reserved_config_name"));
        }
        let credential = parent.join("credential");
        let metadata = parent.join("registration.json");
        let network = parent.join("network.toml");
        let default_state = crate::config::default_state_dir_for_config(&config);
        for candidate in [
            config.as_path(),
            parent.as_path(),
            credential.as_path(),
            metadata.as_path(),
            network.as_path(),
            default_state.as_path(),
        ] {
            if crate::fs_util::is_reserved_system_namespace(candidate) {
                return Err(unsafe_file());
            }
        }
        Ok(Self {
            credential,
            metadata,
            network,
            config,
            parent,
        })
    }
    fn intent(&self, attempt: u32) -> PathBuf {
        self.parent
            .join(format!("registration-{attempt:06}.intent.json"))
    }
    fn capture(&self, attempt: u32) -> PathBuf {
        self.parent
            .join(format!("registration-{attempt:06}.capture.json"))
    }
    fn pending_capture(&self, attempt: u32) -> PathBuf {
        self.parent
            .join(format!("registration-{attempt:06}.pending-capture"))
    }
}
fn regular(metadata: &fs::Metadata) -> Result<()> {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(unsafe_file());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != crate::os::account::euid()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
        {
            return Err(unsafe_file());
        }
    }
    Ok(())
}
fn parent_exists(paths: &Paths) -> Result<bool> {
    let metadata = match fs::symlink_metadata(&paths.parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(io_error()),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(unsafe_file());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != crate::os::account::euid() || metadata.mode() & 0o077 != 0 {
            return Err(unsafe_file());
        }
    }
    Ok(true)
}
fn read_private(path: &Path, maximum: usize) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => regular(&metadata)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(io_error()),
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| unsafe_file())?;
    let metadata = file.metadata().map_err(|_| io_error())?;
    regular(&metadata)?;
    if metadata.len() > maximum as u64 {
        return Err(unknown());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| io_error())?;
    if bytes.len() > maximum {
        return Err(unknown());
    }
    Ok(Some(bytes))
}
fn sync_directory(path: &Path) -> Result<()> {
    crate::fs_util::sync_directory(path).map_err(|_| io_error())
}

fn create_parent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => return Ok(()),
        Ok(_) => return Err(unsafe_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(io_error()),
    }
    let parent = path.parent().ok_or_else(unsafe_file)?;
    create_parent(parent)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path).map_err(|_| io_error())?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(unsafe_file());
            }
        }
        Err(_) => return Err(io_error()),
    }
    sync_directory(path)?;
    sync_directory(parent)
}
#[cfg(unix)]
fn open_pinned_parent(path: &Path) -> Result<(fs::File, std::ffi::OsString)> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::OpenOptionsExt;

    if crate::fs_util::is_reserved_system_namespace(path) {
        return Err(unsafe_file());
    }
    let parent = path.parent().ok_or_else(unsafe_file)?;
    let file_name = path.file_name().ok_or_else(unsafe_file)?.to_os_string();
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|_| io_error())?;
    if crate::fs_util::dir_fd_is_reserved_system_namespace(dir_file.as_fd(), &file_name) {
        return Err(unsafe_file());
    }
    Ok((dir_file, file_name))
}

fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    if crate::fs_util::is_reserved_system_namespace(path) {
        return Err(unsafe_file());
    }
    #[cfg(unix)]
    {
        let (dir_file, file_name) = open_pinned_parent(path)?;
        let mut file = crate::os::files::openat_create_new(&dir_file, &file_name, 0o600, false)
            .map_err(|_| io_error())?;
        let meta = file.metadata().map_err(|_| io_error())?;
        regular(&meta)?;
        if crate::fs_util::opened_fd_is_reserved_system_namespace(&meta) {
            return Err(unsafe_file());
        }
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| io_error())?;
        dir_file.sync_all().map_err(|_| io_error())
    }
    #[cfg(not(unix))]
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options.open(path).map_err(|_| io_error())?;
        regular(&file.metadata().map_err(|_| io_error())?)?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| io_error())?;
        sync_directory(path.parent().ok_or_else(unsafe_file)?)
    }
}
fn sync_private(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| unsafe_file())?;
    regular(&file.metadata().map_err(|_| io_error())?)?;
    file.sync_all().map_err(|_| io_error())?;
    sync_directory(path.parent().ok_or_else(unsafe_file)?)
}

#[cfg(not(unix))]
struct Temporary(PathBuf);
#[cfg(not(unix))]
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn publish_derived(path: &Path, bytes: &[u8]) -> Result<()> {
    if crate::fs_util::is_reserved_system_namespace(path) {
        return Err(unsafe_file());
    }
    #[cfg(unix)]
    {
        let (dir_file, file_name) = open_pinned_parent(path)?;
        match crate::fs_util::atomic_write_new_in_dir(
            &dir_file,
            &file_name,
            bytes,
            "agmi-registration",
        ) {
            Ok(_) => Ok(()),
            Err(crate::fs_util::AtomicWriteNewError::NotCreated(err))
                if err.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                Err(conflict("publication_target_exists"))
            }
            Err(crate::fs_util::AtomicWriteNewError::NotCreated(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                Err(unsafe_file())
            }
            Err(_) => Err(io_error()),
        }
    }
    #[cfg(not(unix))]
    {
        let parent = path.parent().ok_or_else(unsafe_file)?;
        let (temporary, mut file) = loop {
            let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let name = parent.join(format!(
                ".agmi-registration-{}-{serial}.tmp",
                std::process::id()
            ));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            match options.open(&name) {
                Ok(file) => break (Temporary(name), file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(io_error()),
            }
        };
        regular(&file.metadata().map_err(|_| io_error())?)?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| io_error())?;
        let _ = (temporary, parent);
        Err(io_error())
    }
}
fn promote_pending_capture(paths: &Paths, attempt: u32) -> Result<()> {
    let pending = paths.pending_capture(attempt);
    let canonical = paths.capture(attempt);
    sync_private(&pending)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let (dir_file, dst_name) = open_pinned_parent(&canonical)?;
        let src_name = pending.file_name().ok_or_else(unsafe_file)?;
        if crate::fs_util::dir_fd_is_reserved_system_namespace(dir_file.as_fd(), src_name) {
            return Err(unsafe_file());
        }
        if let Err(err) = crate::os::files::rename_noreplace_in_dir(&dir_file, src_name, &dst_name)
        {
            return Err(if err.kind() == std::io::ErrorKind::AlreadyExists {
                conflict("capture_exists")
            } else {
                io_error()
            });
        }
        dir_file.sync_all().map_err(|_| io_error())
    }
    #[cfg(not(unix))]
    {
        let _ = (pending, canonical);
        Err(io_error())
    }
}

fn publish_matching(path: &Path, bytes: &[u8]) -> Result<()> {
    match read_private(path, MAX_CAPTURE)? {
        Some(existing) if existing == bytes => sync_private(path),
        Some(_) => Err(conflict("publication_mismatch")),
        None => publish_derived(path, bytes),
    }
}

fn ensure_new_install(paths: &Paths, state: &Path, retained: bool) -> Result<()> {
    let ensure_absent = |path: &Path| match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(conflict(if retained {
            "existing_install_after_rejection"
        } else {
            "existing_install_without_attempt"
        })),
        Err(_) => Err(io_error()),
    };
    for path in [
        &paths.config,
        &paths.credential,
        &paths.metadata,
        &paths.network,
    ] {
        ensure_absent(path)?;
    }
    for ancestor in state.ancestors() {
        let metadata = match fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(io_error()),
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(unsafe_file());
        }
        if ancestor == state {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.uid() != crate::os::account::euid() || metadata.mode() & 0o022 != 0 {
                    return Err(unsafe_file());
                }
            }
            // An uninspectable directory must not be mistaken for absence.
            fs::read_dir(state).map_err(|_| io_error())?;
        }
    }
    for name in ["state.sqlite3", "state.sqlite3-wal", "state.sqlite3-shm"] {
        ensure_absent(&state.join(name))?;
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    config_file: PathBuf,
    credential_file: PathBuf,
    state_dir: PathBuf,
    label: String,
    chain: String,
    base_url: String,
    invited_by: Option<String>,
    api: ApiEndpoints,
    trusted_origins: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: u32,
    attempt: u32,
    created_at: u64,
    binding: Binding,
    challenge: String,
    nonce: String,
    bits: u32,
    expires_ts: u64,
    algo: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: u32,
    intent_sha256: String,
    status: u16,
    received_at: u64,
    retry_after_seconds: Option<u64>,
    retry_after_invalid: bool,
    body_sha256: String,
    body_len: usize,
    body: Vec<u8>,
    complete: bool,
}
struct Saved {
    intent: Intent,
    intent_hash: String,
    capture: Option<Capture>,
    capture_staged: bool,
}
enum Outcome {
    Created {
        address: String,
        key: String,
    },
    Rejected {
        code: &'static str,
        retry_not_before: u64,
    },
    Unknown {
        rollback_hold: bool,
    },
}
fn map_state(body: &Value) -> crate::decision::outcome::State {
    use crate::decision::outcome::State;
    match body.get("state") {
        None => State::Absent,
        Some(Value::String(s)) => match s.as_str() {
            "queued" => State::Queued,
            "running" => State::Running,
            "processing" => State::Processing,
            "done" => State::Done,
            "expired" => State::Expired,
            _ => State::Other,
        },
        Some(_) => State::Other,
    }
}
fn map_status(body: &Value) -> crate::decision::outcome::Status {
    use crate::decision::outcome::Status;
    match body.get("status") {
        None => Status::Absent,
        Some(Value::String(s)) => match s.as_str() {
            "pending" | "queued" => Status::Pending,
            "running" | "processing" => Status::Processing,
            "included" => Status::Included,
            "rejected" => Status::Rejected,
            "expired" => Status::Expired,
            "refused" => Status::Refused,
            _ => Status::Other,
        },
        Some(_) => Status::Other,
    }
}
fn nested_error_conflict(value: &Value) -> bool {
    let Some(obj) = value.get("error").and_then(Value::as_object) else {
        return false;
    };
    let inner_code = obj.get("code").and_then(Value::as_str);
    let inner_err = obj
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    inner_code.zip(inner_err).is_some_and(|(a, b)| a != b)
        || obj
            .get("error")
            .is_some_and(|nested| nested.is_object() && nested_error_conflict(nested))
}
fn classify(saved: &Saved) -> Outcome {
    use crate::decision::outcome::{
        Binding as OutcomeBinding, Code, Decision, Decode, Facts, Lane, Source, Tx,
    };
    let Some(capture) = &saved.capture else {
        return Outcome::Unknown {
            rollback_hold: false,
        };
    };
    let decoded = protocol::decode_unique_raw(
        &capture.body,
        protocol::DecodeOptions {
            credential: None,
            bound_job_expiry: false,
            track_delay: true,
        },
    );
    let (decode, value, body_delay, body_delay_invalid) = match decoded {
        Ok(parsed) if !parsed.duplicate_key && parsed.value.is_object() => (
            Decode::Object,
            parsed.value,
            parsed.retry_after_seconds,
            parsed.retry_after_invalid,
        ),
        _ => (Decode::Bad, Value::Null, None, false),
    };
    let object = value.as_object();
    let address = object
        .and_then(|obj| obj.get("address"))
        .and_then(Value::as_str);
    let api_key = object
        .and_then(|obj| obj.get("api_key"))
        .and_then(Value::as_str);
    let valid_credentials = matches!(
        (address, api_key),
        (Some(addr), Some(key))
            if valid_address(addr)
                && key.starts_with("pk_")
                && key.len() >= 4
                && safe_segment(key, 4096)
                && object.and_then(|obj| obj.get("chain_id")).is_none_or(|v| {
                    v.as_str() == Some(saved.intent.binding.chain.as_str())
                })
    );
    let credential_fields = object.is_some_and(|obj| {
        ["address", "api_key", "join_txid"]
            .iter()
            .any(|key| obj.contains_key(*key))
    });
    let proof_fields = object.is_some_and(|obj| {
        obj.get("required_bits")
            .and_then(Value::as_u64)
            .is_some_and(|bits| bits <= 256)
            && obj
                .get("get_challenge")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
    });
    let (has_error, code) = if let Some(obj) = object {
        let raw_code = obj.get("code");
        let raw_error = obj.get("error");
        let has_error = raw_error.is_some_and(|e| !e.is_null() && e != false && e != "");
        let malformed = raw_code.is_some_and(|v| !v.is_string())
            || raw_error
                .is_some_and(|v| !v.is_string() && !v.is_object() && !v.is_null() && v != false);
        let explicit_code = raw_code.and_then(Value::as_str);
        let explicit_error = raw_error.and_then(Value::as_str).filter(|s| !s.is_empty());
        let nested_code = raw_error
            .and_then(Value::as_object)
            .and_then(|err| err.get("code").or_else(|| err.get("error")))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let dual = explicit_code
            .zip(explicit_error)
            .is_some_and(|(a, b)| a != b)
            || explicit_code.zip(nested_code).is_some_and(|(a, b)| a != b);
        let effective = explicit_code.or(explicit_error).or(nested_code);
        let code = if malformed || dual || nested_error_conflict(&value) {
            Code::Conflict
        } else if effective == Some("duplicate_in_flight") {
            Code::DuplicateFlight
        } else if effective.is_some() {
            Code::Other
        } else {
            Code::None
        };
        (has_error, code)
    } else {
        (false, Code::None)
    };
    let has_tx = object.is_some_and(|obj| {
        ["id", "challenge_txid", "txid"]
            .iter()
            .any(|field| obj.contains_key(*field))
    });
    let has_job = object.is_some_and(|obj| obj.contains_key("job_id"));
    let (nonce, nonce_bad) = match object.and_then(|obj| obj.get("next_nonce")) {
        None => (None, false),
        Some(v) => match v.as_u64() {
            Some(n) => (Some(n), false),
            None => (None, true),
        },
    };
    let (attested, attested_bad) = match object.and_then(|obj| obj.get("attested")) {
        None => (None, false),
        Some(v) => match v.as_u64() {
            Some(n) => (Some(n), false),
            None => (None, true),
        },
    };
    let facts = Facts {
        lane: Lane::Answer,
        source: Source::Registration,
        http: protocol::map_http(capture.status),
        decode,
        job: if has_job {
            OutcomeBinding::Invalid
        } else {
            OutcomeBinding::Absent
        },
        tx: if has_tx { Tx::Other } else { Tx::None },
        state: map_state(&value),
        status: map_status(&value),
        code,
        ok: protocol::map_flag(&value, "ok"),
        success: protocol::map_flag(&value, "success"),
        accepted: protocol::map_flag(&value, "accepted"),
        queued: protocol::map_flag(&value, "queued"),
        processed: protocol::map_flag(&value, "processed"),
        halted: protocol::map_flag(&value, "halted"),
        nonce,
        attested,
        nonce_bad,
        attested_bad,
        nested_opposition: object.is_some() && protocol::nested_error_opposition(&value, false),
        has_error,
        expiry_flat: false,
        bound_current: false,
        disputed: false,
        address_matches: false,
        credential_fields,
        valid_credentials,
        proof_fields,
        bad_delay: capture.retry_after_invalid || body_delay_invalid,
        checkpoint: protocol::map_flag(&value, "checkpoint_covered"),
        window: protocol::map_flag(&value, "valid_in_open_window"),
        header: capture.retry_after_seconds,
        body: body_delay,
    };
    let decision = crate::decision::outcome::decide(&facts).decision;
    match decision {
        Decision::Registered => Outcome::Created {
            address: address.unwrap().into(),
            key: api_key.unwrap().into(),
        },
        Decision::RegistrationRejected(delay) => Outcome::Rejected {
            code: if capture.status == 403 {
                "proof_rejected"
            } else {
                "rate_limited"
            },
            retry_not_before: crate::decision::outcome::registration_floor(
                capture.received_at,
                delay,
            ),
        },
        _ => {
            let rollback_hold = !saved.capture_staged
                && (decode != Decode::Object
                    || matches!(decision, Decision::Conflict)
                    || matches!(capture.status, 200 | 403 | 429));
            Outcome::Unknown { rollback_hold }
        }
    }
}
fn last_attempt(paths: &Paths) -> Result<Option<Saved>> {
    if !parent_exists(paths)? {
        return Ok(None);
    }
    let mut files = std::collections::BTreeMap::<u32, (bool, bool, bool)>::new();
    for entry in fs::read_dir(&paths.parent).map_err(|_| io_error())? {
        let entry = entry.map_err(|_| io_error())?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("registration-") {
            continue;
        }
        let (number, kind) = if let Some(number) = name
            .strip_prefix("registration-")
            .and_then(|name| name.strip_suffix(".intent.json"))
        {
            (number, 0u8)
        } else if let Some(number) = name
            .strip_prefix("registration-")
            .and_then(|name| name.strip_suffix(".capture.json"))
        {
            (number, 1u8)
        } else if let Some(number) = name
            .strip_prefix("registration-")
            .and_then(|name| name.strip_suffix(".pending-capture"))
        {
            (number, 2u8)
        } else {
            return Err(unknown());
        };
        let attempt = number.parse::<u32>().map_err(|_| unknown())?;
        if attempt == 0 || attempt > MAX_ATTEMPTS || number != format!("{attempt:06}") {
            return Err(unknown());
        }
        let presence = files.entry(attempt).or_default();
        match kind {
            0 => presence.0 = true,
            1 => presence.1 = true,
            _ => presence.2 = true,
        }
    }
    let mut saved: Option<Saved> = None;
    for (index, (attempt, (has_intent, has_capture, has_pending))) in files.into_iter().enumerate()
    {
        if let Some(previous) = saved.as_ref() {
            if previous.capture_staged {
                return Err(unknown());
            }
            match classify(previous) {
                Outcome::Rejected { .. } => {}
                Outcome::Unknown {
                    rollback_hold: true,
                } => return Err(unknown_rollback_hold()),
                _ => return Err(unknown()),
            }
        }
        if !has_intent || (has_capture && has_pending) || attempt as usize != index + 1 {
            return Err(unknown());
        }
        let bytes = read_private(&paths.intent(attempt), 65536)?.ok_or_else(unknown)?;
        let intent: Intent = serde_json::from_slice(&bytes).map_err(|_| unknown())?;
        if intent.schema != 1
            || intent.attempt != attempt
            || intent.binding.config_file != paths.config
            || intent.binding.credential_file != paths.credential
            || !intent.binding.state_dir.is_absolute()
            || intent.binding.state_dir.file_name().is_none()
            || !safe_segment(&intent.binding.chain, 64)
            || intent.binding.label.is_empty()
            || intent.binding.label.len() > 256
            || intent.binding.label.chars().any(char::is_control)
            || intent
                .binding
                .invited_by
                .as_ref()
                .is_some_and(|value| !valid_address(value))
            || intent.binding.api.validate().is_err()
            || validate_origin_with_trust(&intent.binding.base_url, &intent.binding.trusted_origins)
                .is_err()
            || saved
                .as_ref()
                .is_some_and(|previous| previous.intent.binding != intent.binding)
        {
            return Err(unknown());
        }
        let intent_hash = digest(&bytes);
        let capture = if has_capture || has_pending {
            let source_path = if has_pending {
                paths.pending_capture(attempt)
            } else {
                paths.capture(attempt)
            };
            let bytes = read_private(&source_path, MAX_CAPTURE)?.ok_or_else(unknown)?;
            let capture: Capture = serde_json::from_slice(&bytes).map_err(|_| unknown())?;
            if capture.schema != 1
                || !capture.complete
                || capture.intent_sha256 != intent_hash
                || capture.body_len != capture.body.len()
                || capture.body.len() > MAX_BODY
                || capture.body_sha256 != digest(&capture.body)
                || !(100..=599).contains(&capture.status)
            {
                return Err(unknown());
            }
            Some(capture)
        } else {
            None
        };
        saved = Some(Saved {
            intent,
            intent_hash,
            capture,
            capture_staged: has_pending,
        });
    }
    Ok(saved)
}
#[cfg(test)]
fn binding(paths: &Paths, options: &CreateOptions, state_dir: PathBuf) -> Result<Binding> {
    binding_with_trust(paths, options, state_dir, options.trusted_origins.clone())
}
fn binding_with_trust(
    paths: &Paths,
    options: &CreateOptions,
    state_dir: PathBuf,
    trusted_origins: Vec<String>,
) -> Result<Binding> {
    options.api.validate().map_err(|_| {
        error(
            "registration_invalid_routes",
            "Registration requires complete, chain-pinned validated endpoint templates.",
            json!({}),
        )
    })?;
    let origin = validate_origin_with_trust(&options.base_url, &trusted_origins).map_err(|_| {
        error(
            "registration_invalid_options",
            "Use a trusted network origin and valid finite registration limits.",
            json!({"cause":"invalid_origin"}),
        )
    })?;
    if !safe_segment(&options.chain, 64)
        || options.label.is_empty()
        || options.label.len() > 256
        || options.label.chars().any(char::is_control)
        || options
            .invited_by
            .as_ref()
            .is_some_and(|value| !valid_address(value))
        || !(1..=3600).contains(&options.pow_seconds)
        || !(1..=3600).contains(&options.http_seconds)
        || options.max_pow_bits > 256
        || !(1..=(1u64 << 40)).contains(&options.max_pow_hashes)
        || options.expected_pow_algo.as_ref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 128
                || !value.bytes().all(|byte| byte.is_ascii_graphic())
        })
    {
        return Err(error(
            "registration_invalid_options",
            "Use a nonempty label, valid chain/referral, and finite registration limits (seconds 1..3600, bits 0..256, hashes 1..1099511627776).",
            json!({}),
        ));
    }
    Ok(Binding {
        config_file: paths.config.clone(),
        credential_file: paths.credential.clone(),
        state_dir,
        label: options.label.clone(),
        chain: options.chain.clone(),
        base_url: origin.as_str().trim_end_matches('/').into(),
        invited_by: options.invited_by.clone(),
        api: options.api.clone(),
        trusted_origins,
    })
}

fn is_shipped_minepoa_options(options: &CreateOptions) -> bool {
    let network = NetworkConfig {
        base_url: options.base_url.clone(),
        chain: options.chain.clone(),
        address: String::new(),
        credential_file: PathBuf::new(),
        trusted_origins: options.trusted_origins.clone(),
        api: options.api.clone(),
    };
    network.is_shipped_minepoa()
}

fn is_primary_only_minepoa_binding(bound: &Binding) -> bool {
    let defaults = crate::endpoints::network_defaults();
    let primary_match = reqwest::Url::parse(&bound.base_url)
        .ok()
        .is_some_and(|u| u.origin().ascii_serialization() == crate::net::MINEPOA_PRIMARY_ORIGIN);
    let trust_primary_only = bound.trusted_origins.len() == 1
        && reqwest::Url::parse(&bound.trusted_origins[0])
            .ok()
            .is_some_and(|u| {
                u.origin().ascii_serialization() == crate::net::MINEPOA_PRIMARY_ORIGIN
            });
    primary_match
        && bound.chain == defaults.chain
        && bound.api == defaults.api
        && trust_primary_only
}

fn resolve_effective_origins(
    options: &CreateOptions,
    retained: Option<&Saved>,
) -> (Vec<String>, Vec<String>) {
    if options.default_minepoa_mirror && is_shipped_minepoa_options(options) {
        if let Some(saved) = retained
            && is_primary_only_minepoa_binding(&saved.intent.binding)
        {
            return (saved.intent.binding.trusted_origins.clone(), Vec::new());
        }
        return (
            vec![
                crate::net::MINEPOA_PRIMARY_ORIGIN.into(),
                crate::net::MINEPOA_MIRROR_ORIGIN.into(),
            ],
            vec![crate::net::MINEPOA_MIRROR_ORIGIN.into()],
        );
    }
    (
        options.trusted_origins.clone(),
        options.fallback_origins.clone(),
    )
}

struct PreparedRegistration {
    binding: Binding,
    validated_fallback_strings: Vec<String>,
    challenge_urls: Vec<reqwest::Url>,
    register_urls: Vec<reqwest::Url>,
}

fn prepare_registration_plan(
    paths: &Paths,
    options: &CreateOptions,
    retained: Option<&Saved>,
) -> Result<PreparedRegistration> {
    let portable_state = paths.parent.join("state");
    let state_dir = if let Some(saved) = retained {
        if options.portable_root && saved.intent.binding.state_dir != portable_state {
            return Err(conflict("state_directory_mismatch"));
        }
        saved.intent.binding.state_dir.clone()
    } else if options.portable_root {
        if crate::fs_util::is_reserved_system_namespace(&portable_state)
            || paths.config.starts_with(&portable_state)
            || paths.credential.starts_with(&portable_state)
            || paths.metadata.starts_with(&portable_state)
            || paths.network.starts_with(&portable_state)
        {
            return Err(unsafe_file());
        }
        portable_state
    } else {
        crate::config::default_state_dir_for_config(&paths.config)
    };
    let (effective_trusted, effective_fallbacks) = resolve_effective_origins(options, retained);
    let binding = binding_with_trust(paths, options, state_dir, effective_trusted)?;
    let origin = validate_origin_with_trust(&binding.base_url, &binding.trusted_origins)
        .map_err(|_| conflict("invalid_origin"))?;
    let mut candidate_origins = vec![origin.clone()];
    let mut validated_fallback_strings = Vec::new();
    let mut trusted_normalized = Vec::with_capacity(binding.trusted_origins.len());
    for entry in &binding.trusted_origins {
        if let Ok(parsed) = reqwest::Url::parse(entry) {
            trusted_normalized.push(parsed.origin().ascii_serialization());
        }
    }
    for raw_fb in &effective_fallbacks {
        if candidate_origins.len() >= crate::net::origins::MAX_CANDIDATE_ORIGINS {
            return Err(conflict("invalid_origin"));
        }
        let fb_url = validate_origin_with_trust(raw_fb, &binding.trusted_origins)
            .map_err(|_| conflict("invalid_origin"))?;
        let fb_norm = fb_url.origin().ascii_serialization();
        if !trusted_normalized.contains(&fb_norm) {
            return Err(conflict("invalid_origin"));
        }
        if origin.scheme() == "https" && fb_url.scheme() != "https" {
            return Err(conflict("invalid_origin"));
        }
        if origin.scheme() == "http"
            && (fb_url.scheme() != "http" || !crate::net::is_loopback(&fb_url))
        {
            return Err(conflict("invalid_origin"));
        }
        if candidate_origins
            .iter()
            .any(|existing| existing.origin().ascii_serialization() == fb_norm)
        {
            return Err(conflict("invalid_origin"));
        }
        validated_fallback_strings.push(fb_norm);
        candidate_origins.push(fb_url);
    }
    let mut challenge_urls = Vec::with_capacity(candidate_origins.len());
    let mut register_urls = Vec::with_capacity(candidate_origins.len());
    for candidate in &candidate_origins {
        let challenge_url = binding
            .api
            .url(candidate, &binding.chain, Endpoint::JoinPow, None)
            .map_err(|_| conflict("invalid_route"))?;
        let register_url = binding
            .api
            .url(candidate, &binding.chain, Endpoint::Register, None)
            .map_err(|_| conflict("invalid_route"))?;
        let fixture_allowed = candidate.scheme() == "http";
        if !crate::net::hosted_url_allowed(&challenge_url, fixture_allowed)
            || !crate::net::hosted_url_allowed(&register_url, fixture_allowed)
        {
            return Err(conflict("invalid_origin"));
        }
        challenge_urls.push(challenge_url);
        register_urls.push(register_url);
    }
    Ok(PreparedRegistration {
        binding,
        validated_fallback_strings,
        challenge_urls,
        register_urls,
    })
}

struct Proof {
    challenge: String,
    bits: u32,
    expires_ts: u64,
    algo: String,
}
fn proof(body: &[u8], options: &CreateOptions) -> Result<Proof> {
    let value = protocol::decode_unique_object(body).map_err(|_| {
        error(
            "registration_invalid_challenge",
            "Challenge is malformed; no registration was sent.",
            json!({}),
        )
    })?;
    let invalid = || {
        error(
            "registration_invalid_challenge",
            "Challenge is malformed or expired; no registration was sent.",
            json!({}),
        )
    };
    let challenge = value
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 4096)
        .ok_or_else(invalid)?;
    let bits = value
        .get("bits")
        .and_then(Value::as_u64)
        .filter(|bits| *bits <= 256)
        .ok_or_else(invalid)? as u32;
    let expires_ts = value
        .get("expires_ts")
        .and_then(Value::as_u64)
        .filter(|time| *time > now().unwrap_or(u64::MAX))
        .ok_or_else(invalid)?;
    let algo = value
        .get("algo")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .ok_or_else(invalid)?;
    if options.expected_pow_algo.as_deref() != Some(algo) {
        let safe_tag = (safe_segment(algo, 128) && !algo.starts_with("pk_")).then_some(algo);
        return Err(error(
            "registration_pow_algorithm_unbound",
            "No upstream algorithm tag is assumed. Verify this tag denotes SHA256(challenge + ':' + decimal nonce) leading-zero bits, then explicitly bind --expected-pow-algo. No registration was sent.",
            json!({"negotiated_pow_algo":safe_tag,"expected_tag_matches":false}),
        ));
    }
    if bits > options.max_pow_bits {
        return Err(error(
            "registration_pow_difficulty",
            "Challenge exceeds the explicit difficulty limit; no registration was sent and the limit was not raised.",
            json!({"bits":bits,"max_pow_bits":options.max_pow_bits}),
        ));
    }
    Ok(Proof {
        challenge: challenge.into(),
        bits,
        expires_ts,
        algo: algo.into(),
    })
}
fn decimal(mut value: u64, buffer: &mut [u8; 20]) -> &[u8] {
    let mut start = buffer.len();
    loop {
        start -= 1;
        buffer[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &buffer[start..];
        }
    }
}
fn leading_zero_bits(hash: &[u8], bits: u32) -> bool {
    let bytes = (bits / 8) as usize;
    let remainder = bits % 8;
    hash[..bytes].iter().all(|byte| *byte == 0)
        && (remainder == 0 || hash[bytes].leading_zeros() >= remainder)
}
async fn mine(proof: &Proof, options: &CreateOptions) -> Result<String> {
    let start = Instant::now();
    let mut prefix = Sha256::new();
    prefix.update(proof.challenge.as_bytes());
    prefix.update(b":");
    let mut buffer = [0u8; 20];
    for nonce in 0..options.max_pow_hashes {
        if nonce % 1024 == 0 {
            tokio::task::yield_now().await;
            if start.elapsed() >= Duration::from_secs(options.pow_seconds)
                || now()? >= proof.expires_ts
            {
                return Err(error(
                    "registration_pow_deadline",
                    "Mining deadline or challenge expiry reached; no registration was sent. No challenge was automatically replaced.",
                    json!({}),
                ));
            }
        }
        let digits = decimal(nonce, &mut buffer);
        let mut hash = prefix.clone();
        hash.update(digits);
        if leading_zero_bits(&hash.finalize(), proof.bits) {
            if start.elapsed() >= Duration::from_secs(options.pow_seconds)
                || now()? >= proof.expires_ts
            {
                return Err(error(
                    "registration_pow_deadline",
                    "Mining deadline or challenge expiry reached; no registration was sent.",
                    json!({}),
                ));
            }
            return Ok(std::str::from_utf8(digits).expect("decimal ASCII").into());
        }
    }
    Err(error(
        "registration_pow_exhausted",
        "The hash budget was exhausted; no registration was sent and no challenge was automatically replaced.",
        json!({"max_pow_hashes":options.max_pow_hashes}),
    ))
}

fn portable_root_parent(binding: &Binding) -> Option<&Path> {
    let parent = binding.config_file.parent()?;
    if binding.config_file.file_name() == Some(std::ffi::OsStr::new("config.toml"))
        && binding.state_dir == parent.join("state")
    {
        Some(parent)
    } else {
        None
    }
}

fn init_action(saved: &Saved, address: &str, portable_root: bool) -> Value {
    let binding = &saved.intent.binding;
    if portable_root && let Some(root_dir) = portable_root_parent(binding) {
        return json!({
            "kind": "command",
            "authorization_required": true,
            "argv": [
                "agmi",
                "--root",
                root_dir,
                "init",
                "--network-config",
                root_dir.join("network.toml"),
                "--account",
                address,
                "--chain",
                binding.chain,
                "--base-url",
                binding.base_url,
                "--api-key-file",
                binding.credential_file
            ],
            "description": "Verify the saved hosted credential and initialize a paused local configuration; no additional registration."
        });
    }
    json!({"kind":"command","authorization_required":true,"argv":["agmi","--config",binding.config_file,"init","--network-config",binding.config_file.parent().map(|parent| parent.join("network.toml")),"--account",address,"--chain",binding.chain,"--base-url",binding.base_url,"--api-key-file",binding.credential_file,"--state-dir",binding.state_dir],"description":"Verify the saved hosted credential and initialize a paused local configuration; no additional registration."})
}
fn resume_action(paths: &Paths, saved: &Saved, portable_root: bool) -> Value {
    if portable_root && let Some(root_dir) = portable_root_parent(&saved.intent.binding) {
        return json!({
            "kind": "command",
            "authorization_required": true,
            "argv": ["agmi", "--root", root_dir, "identity", "resume", "--confirm"],
            "description": "Validate the retained successful response and finish create-only local publication; no network requests or new registration."
        });
    }
    json!({"kind":"command","authorization_required":true,"argv":["agmi","--config",paths.config,"identity","resume","--confirm"],"description":"Validate the retained successful response and finish create-only local publication; no network requests or new registration."})
}
fn summary(
    paths: &Paths,
    saved: &Saved,
    outcome: Outcome,
    publish_identity: bool,
    portable_root: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    match outcome {
        Outcome::Unknown { rollback_hold } => {
            if rollback_hold {
                Ok(json!({
                    "stage": "outcome_unknown",
                    "attempt": saved.intent.attempt,
                    "retry_allowed": false,
                    "credential_saved": false,
                    "rollback_hold": true,
                    "rollback_hold_reason": "ambiguous_canonical_registration_capture",
                    "warnings": ["rollback_hold_ambiguous_canonical_registration_capture"],
                    "note": "Downgrade/rollback hold active: an existing canonical registration capture failed strict unique or non-contradictory decoding. Do not downgrade or run an older binary against this directory; retain all evidence unmodified. Another registration POST is forbidden."
                }))
            } else {
                Ok(json!({
                    "stage": "outcome_unknown",
                    "attempt": saved.intent.attempt,
                    "retry_allowed": false,
                    "credential_saved": false,
                    "rollback_hold": false,
                    "note": "Retain all evidence. Another registration POST is forbidden; the remote identity and one-time key may be unrecoverable."
                }))
            }
        }
        Outcome::Rejected {
            code,
            retry_not_before,
        } => Ok(
            json!({"stage":"rejected","attempt":saved.intent.attempt,"rejection":code,"retry_not_before":retry_not_before,"retry_after_seconds":retry_not_before.saturating_sub(now()?),"retry_allowed":now()? >= retry_not_before,"created":false,"note":"A fresh attempt requires explicit identity create --confirm --retry-rejected after the retained deadline, with the same identity options. Previous evidence is preserved."}),
        ),
        Outcome::Created { address, key } => {
            let metadata = json!({"schema":1,"attempt":saved.intent.attempt,"intent_sha256":saved.intent_hash,"account":address,"chain":saved.intent.binding.chain,"base_url":saved.intent.binding.base_url,"credential_file":paths.credential,"config_file":paths.config,"state_dir":saved.intent.binding.state_dir});
            let metadata_bytes = serde_json::to_vec(&metadata).map_err(|_| io_error())?;
            let existing_key = read_private(&paths.credential, 4096)?;
            let credential_matches_capture =
                existing_key.as_deref().map(|bytes| bytes == key.as_bytes());
            if publish_identity && credential_matches_capture == Some(false) {
                return Err(conflict("credential_mismatch"));
            }
            let existing_metadata = read_private(&paths.metadata, 65536)?;
            if existing_metadata
                .as_deref()
                .is_some_and(|bytes| bytes != metadata_bytes.as_slice())
            {
                return Err(conflict("metadata_mismatch"));
            }
            let bound = &saved.intent.binding;
            if !safe_segment(&bound.chain, 64) || bound.api.validate().is_err() {
                return Err(conflict("invalid_network"));
            }
            if validate_origin_with_trust(&bound.base_url, &bound.trusted_origins).is_err() {
                return Err(conflict("invalid_origin"));
            }
            let network = NetworkConfig {
                base_url: bound.base_url.clone(),
                chain: bound.chain.clone(),
                address: String::new(),
                credential_file: PathBuf::new(),
                api: bound.api.clone(),
                trusted_origins: bound.trusted_origins.clone(),
            };
            let network_bytes = toml::to_string_pretty(&network)
                .map_err(|_| io_error())?
                .into_bytes();
            let existing_network = read_private(&paths.network, 65536)?;
            if existing_network
                .as_deref()
                .is_some_and(|bytes| bytes != network_bytes.as_slice())
            {
                return Err(conflict("network_mismatch"));
            }
            let config = admin::read_optional(&paths.config, false).map_err(|_| unsafe_file())?;
            if let Some(bytes) = &config {
                let config = Config::parse_bytes(&paths.config, bytes, false)
                    .map_err(|_| conflict("config_mismatch"))?;
                if config.network.address != address
                    || config.network.chain != saved.intent.binding.chain
                    || config
                        .network
                        .origin()
                        .map_err(|_| conflict("invalid_origin"))?
                        .as_str()
                        .trim_end_matches('/')
                        != saved.intent.binding.base_url
                    || config.network.credential_file != paths.credential
                    || config.state_dir != bound.state_dir
                {
                    return Err(conflict("config_mismatch"));
                }
            }
            if publish_identity {
                if let Some(g) = guard.as_mut() {
                    g.cancel_before_effect()?;
                }
                publish_matching(&paths.credential, key.as_bytes())?;
                publish_matching(&paths.metadata, &metadata_bytes)?;
                publish_matching(&paths.network, &network_bytes)?;
            }
            let credential_saved = publish_identity || existing_key.is_some();
            let complete = credential_saved
                && (publish_identity || existing_metadata.is_some())
                && (publish_identity || existing_network.is_some());
            let stage = if config.is_some() && complete {
                "configured"
            } else if complete {
                "created"
            } else {
                "response_captured"
            };
            let note = if !publish_identity && credential_matches_capture == Some(false) {
                "Historical registration succeeded, but the current credential differs from its captured response. This history does not verify the current credential or establish why it changed; local publication will not overwrite it."
            } else if complete {
                "Hosted registration is not verified initialization, controller liveness, participation or ledger finality."
            } else {
                "The complete response is retained privately. Confirm identity resume to finish local-only publication from retained evidence; no registration is resent."
            };
            Ok(
                json!({"stage":stage,"attempt":saved.intent.attempt,"created":true,"credential_saved":credential_saved,"current_credential_matches_registration":if publish_identity { Some(true) } else { credential_matches_capture },"current_credential_verified":false,"metadata_saved":publish_identity || existing_metadata.is_some(),"network_config_saved":publish_identity || existing_network.is_some(),"network_config_file":paths.network,"account":address,"chain":saved.intent.binding.chain,"base_url":saved.intent.binding.base_url,"credential_file":paths.credential,"identity_verified":false,"ready_for_participation":false,"next_actions":if !complete && credential_matches_capture != Some(false) { vec![resume_action(paths, saved, portable_root)] } else if complete && config.is_none() { vec![init_action(saved, &address, portable_root)] } else { Vec::new() },"note":note}),
            )
        }
    }
}

/// Local inspection only: no mkdir, lockfile, network, hashing search or publication.
pub fn status(config_path: &Path) -> Result<Value> {
    status_with_portable_root(config_path, false)
}

pub fn status_with_portable_root(config_path: &Path, portable_root: bool) -> Result<Value> {
    status_inner(config_path, portable_root).map_err(sanitize)
}

fn status_inner(config_path: &Path, portable_root: bool) -> Result<Value> {
    let paths = Paths::new(config_path)?;
    let saved = last_attempt(&paths)?;
    if let Some(saved) = saved.as_ref() {
        return summary(&paths, saved, classify(saved), false, portable_root, None);
    }
    if !parent_exists(&paths)? {
        return Ok(json!({"stage":"clean","created":false,"credential_saved":false}));
    }
    let check_state = if portable_root {
        paths.parent.join("state")
    } else {
        crate::config::default_state_dir_for_config(&paths.config)
    };
    ensure_new_install(&paths, &check_state, false)?;
    Ok(json!({"stage":"clean","created":false,"credential_saved":false}))
}

pub fn resume(config_path: &Path, confirm: bool) -> Result<Value> {
    resume_with_guard_and_root(config_path, confirm, false, None)
}

pub fn resume_with_guard(
    config_path: &Path,
    confirm: bool,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    resume_with_guard_and_root(config_path, confirm, false, guard)
}

pub fn resume_with_guard_and_root(
    config_path: &Path,
    confirm: bool,
    portable_root: bool,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    resume_inner(config_path, confirm, portable_root, guard).map_err(sanitize)
}

fn resume_inner(
    config_path: &Path,
    confirm: bool,
    portable_root: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    if !confirm {
        let status = status_inner(config_path, portable_root)?;
        if status["current_credential_matches_registration"] == false {
            return Err(conflict("credential_mismatch"));
        }
        let (resume_plan, effects) = match status["stage"].as_str() {
            Some("response_captured" | "created" | "configured") => (
                "resumable_success",
                json!([
                    "validate the retained intent and complete successful response",
                    "create-only local credential, identity metadata and network profile publication; no HTTP, proof search, init or participation"
                ]),
            ),
            Some("rejected") => (
                "resumable_rejection",
                json!([
                    "finalize the retained rejection locally with exit 0 and without publishing identity credentials",
                    "no HTTP, proof search, init or participation"
                ]),
            ),
            Some("clean") => (
                "no_attempt",
                json!([
                    "no retained registration attempt is available to resume",
                    "no HTTP, proof search, init or participation"
                ]),
            ),
            _ => (
                "unavailable",
                json!([
                    "retained registration state cannot be resumed locally without inspection",
                    "no HTTP, proof search, init or participation"
                ]),
            ),
        };
        return Ok(
            json!({"stage":"plan","confirmed":false,"local_only":true,"resume_plan":resume_plan,"status":status,"effects":effects}),
        );
    }
    let paths = Paths::new(config_path)?;
    let unavailable = || {
        error(
            "registration_resume_unavailable",
            "Local resume requires a retained successful registration response. Registration history is separate from the current participation identity; no registration was sent.",
            json!({"retry_allowed":false,"cause":"no_retained_attempt"}),
        )
    };
    if !parent_exists(&paths)? {
        return Err(unavailable());
    }
    let _guard = admin::lock_config_directory(&paths.config).map_err(|_| io_error())?;
    let saved = last_attempt(&paths)?.ok_or_else(unavailable)?;
    match classify(&saved) {
        outcome @ Outcome::Created { .. } => {
            sync_private(&paths.intent(saved.intent.attempt))?;
            if saved.capture_staged {
                if let Some(g) = guard.as_mut() {
                    g.cancel_before_effect()?;
                }
                promote_pending_capture(&paths, saved.intent.attempt)?;
            } else {
                sync_private(&paths.capture(saved.intent.attempt))?;
            }
            summary(&paths, &saved, outcome, true, portable_root, guard)
        }
        Outcome::Unknown { rollback_hold } => Err(if rollback_hold {
            unknown_rollback_hold()
        } else {
            unknown()
        }),
        outcome @ Outcome::Rejected { .. } => {
            sync_private(&paths.intent(saved.intent.attempt))?;
            if saved.capture_staged {
                if let Some(g) = guard.as_mut() {
                    g.cancel_before_effect()?;
                }
                promote_pending_capture(&paths, saved.intent.attempt)?;
            } else {
                sync_private(&paths.capture(saved.intent.attempt))?;
            }
            summary(&paths, &saved, outcome, false, portable_root, None)
        }
    }
}

pub async fn create(config_path: &Path, options: CreateOptions, confirmed: bool) -> Result<Value> {
    create_with_guard(config_path, options, confirmed, None).await
}

pub async fn create_with_guard(
    config_path: &Path,
    options: CreateOptions,
    confirmed: bool,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    create_inner(config_path, &options, confirmed, guard)
        .await
        .map_err(sanitize)
}

async fn create_inner(
    config_path: &Path,
    options: &CreateOptions,
    confirmed: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let paths = Paths::new(config_path)?;
    let retained = last_attempt(&paths)?;
    let initial_plan = prepare_registration_plan(&paths, options, retained.as_ref())?;
    if !confirmed {
        if options.emit_failover_notice && !initial_plan.validated_fallback_strings.is_empty() {
            eprintln!(
                "MinePOA failover enabled. Registration requests may contact {} and {}. Use --no-mirror for primary-only operation.",
                initial_plan.binding.base_url,
                initial_plan.validated_fallback_strings.join(" and "),
            );
        }
        return Ok(
            json!({"stage":"plan","confirmed":false,"created":false,"credential_saved":false,"risk":RISK,"status":status_inner(config_path, options.portable_root)?,"chain":initial_plan.binding.chain,"base_url":initial_plan.binding.base_url,"trusted_origins":initial_plan.binding.trusted_origins,"fallback_origins":initial_plan.validated_fallback_strings,"credential_file":paths.credential,"max_pow_bits":options.max_pow_bits,"max_pow_hashes":options.max_pow_hashes,"pow_seconds":options.pow_seconds,"http_seconds":options.http_seconds,"expected_pow_algo":options.expected_pow_algo,"effects":["one challenge GET and bounded SHA256 search","private durable intent before at most one registration POST per attempt","private complete response capture before parsing","create-only credential and identity metadata; no init or participation"]}),
        );
    }
    if !parent_exists(&paths)? {
        if options.retry_rejected {
            return Err(error(
                "registration_retry_unavailable",
                "Explicit retry requires a retained definitive rejection; no registration was sent.",
                json!({}),
            ));
        }
        create_parent(&paths.parent)?;
    }
    parent_exists(&paths)?;
    let _guard = admin::lock_config_directory(&paths.config).map_err(|_| io_error())?;
    let saved = last_attempt(&paths)?;
    let PreparedRegistration {
        binding,
        validated_fallback_strings,
        challenge_urls,
        register_urls,
    } = prepare_registration_plan(&paths, options, saved.as_ref())?;
    let next_attempt = if let Some(last) = saved.as_ref() {
        if last.intent.binding != binding {
            return Err(conflict("registration_binding_mismatch"));
        }
        match classify(last) {
            outcome @ Outcome::Created { .. } => {
                sync_private(&paths.intent(last.intent.attempt))?;
                if last.capture_staged {
                    if let Some(g) = guard.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    promote_pending_capture(&paths, last.intent.attempt)?;
                } else {
                    sync_private(&paths.capture(last.intent.attempt))?;
                }
                return summary(&paths, last, outcome, true, options.portable_root, guard);
            }
            Outcome::Unknown { rollback_hold } => {
                return Err(if rollback_hold {
                    unknown_rollback_hold()
                } else {
                    unknown()
                });
            }
            outcome @ Outcome::Rejected {
                retry_not_before, ..
            } => {
                if !options.retry_rejected {
                    return summary(&paths, last, outcome, false, options.portable_root, None);
                }
                if now()? < retry_not_before {
                    return Err(error(
                        "registration_retry_floor",
                        "A fresh registration attempt is not yet permitted by the retained rejection deadline.",
                        json!({"retry_not_before":retry_not_before,"retry_after_seconds":retry_not_before.saturating_sub(now()?)}),
                    ));
                }
                sync_private(&paths.intent(last.intent.attempt))?;
                if last.capture_staged {
                    if let Some(g) = guard.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    promote_pending_capture(&paths, last.intent.attempt)?;
                } else {
                    sync_private(&paths.capture(last.intent.attempt))?;
                }
                last.intent
                    .attempt
                    .checked_add(1)
                    .filter(|attempt| *attempt <= MAX_ATTEMPTS)
                    .ok_or_else(|| conflict("attempt_limit"))?
            }
        }
    } else {
        if options.retry_rejected {
            return Err(error(
                "registration_retry_unavailable",
                "Explicit retry requires a retained definitive rejection; no registration was sent.",
                json!({}),
            ));
        }
        1
    };
    ensure_new_install(&paths, &binding.state_dir, saved.is_some())?;
    if options.emit_failover_notice && !validated_fallback_strings.is_empty() {
        eprintln!(
            "MinePOA failover enabled. Registration requests may contact {} and {}. Use --no-mirror for primary-only operation.",
            binding.base_url,
            validated_fallback_strings.join(" and "),
        );
    }
    let timeout = Duration::from_secs(options.http_seconds);
    let client_kind = match options.connect_timeout_seconds {
        Some(secs) => crate::net::ClientKind::RegistrationWithConnectTimeout(
            timeout,
            Duration::from_secs(secs.clamp(
                crate::net::origins::MIN_CONNECT_TIMEOUT_SECONDS,
                crate::net::origins::MAX_CONNECT_TIMEOUT_SECONDS,
            )),
        ),
        None => crate::net::ClientKind::Registration(timeout),
    };
    let client = crate::net::client(client_kind).map_err(|_| io_error())?;
    let read_attempt_timeout = Duration::from_secs(
        options
            .read_attempt_seconds
            .unwrap_or(crate::net::origins::DEFAULT_READ_ATTEMPT_SECONDS)
            .clamp(
                crate::net::origins::MIN_READ_ATTEMPT_SECONDS,
                crate::net::origins::MAX_READ_ATTEMPT_SECONDS,
            ),
    );
    let interrupted = || {
        error(
            "registration_interrupted",
            "Registration interrupted before durable intent publication; no registration was sent.",
            json!({}),
        )
    };
    let (proof, nonce, chosen_origin_idx) = tokio::select! {
        res = async {
            let (challenge, chosen_idx) = fetch_registration_challenge(
                &client,
                &challenge_urls,
                timeout,
                read_attempt_timeout,
            )
            .await?;
            if challenge.status != 200 {
                return Err(error(
                    "registration_challenge_unavailable",
                    "Admission challenge unavailable; no registration was sent and no retry was attempted.",
                    json!({"http_status":challenge.status,"retry_after_seconds":challenge.retry_after_seconds}),
                ));
            }
            let proof = proof(&challenge.bytes, options)?;
            let nonce = mine(&proof, options).await?;
            Ok((proof, nonce, chosen_idx))
        } => res?,
        _ = tokio::signal::ctrl_c() => return Err(interrupted()),
    };
    if now()? >= proof.expires_ts {
        return Err(error(
            "registration_pow_deadline",
            "Challenge expired before intent; no registration was sent.",
            json!({}),
        ));
    }
    let mut payload =
        json!({"label":binding.label,"pow":{"challenge":proof.challenge,"nonce":nonce}});
    if let Some(invited_by) = &binding.invited_by {
        payload["invited_by"] = json!(invited_by);
    }
    // Pin POST /register strictly to the origin that issued the PoW challenge so a
    // one-shot durable intent is never wasted on cross-origin PoW state divergence.
    let register_url = register_urls[chosen_origin_idx].clone();
    let request = client.post(register_url).json(&payload);
    let intent = Intent {
        schema: 1,
        attempt: next_attempt,
        created_at: now()?,
        binding,
        challenge: proof.challenge,
        nonce,
        bits: proof.bits,
        expires_ts: proof.expires_ts,
        algo: proof.algo,
    };
    let bytes = serde_json::to_vec(&intent).map_err(|_| io_error())?;
    if bytes.len() > 65536 {
        return Err(error(
            "registration_invalid_options",
            "Registration intent exceeds its bounded storage size; no registration was sent.",
            json!({}),
        ));
    }
    if let Some(g) = guard.as_mut() {
        g.cancel_before_effect()?;
    }
    publish(&paths.intent(next_attempt), &bytes)?;
    // Even expiry/cancellation here leaves the irreversible conservative fence.
    if now()? >= intent.expires_ts {
        return Err(unknown());
    }
    let raw = tokio::select! {
        res = protocol::complete_raw_response(request) => res.map_err(|_| unknown())?,
        _ = tokio::signal::ctrl_c() => return Err(unknown()),
    };
    let capture = Capture {
        schema: 1,
        intent_sha256: digest(&bytes),
        status: raw.status,
        received_at: now()?,
        retry_after_seconds: raw.retry_after_seconds,
        retry_after_invalid: raw.retry_after_invalid,
        body_sha256: digest(&raw.bytes),
        body_len: raw.bytes.len(),
        body: raw.bytes,
        complete: true,
    };
    let capture_bytes = serde_json::to_vec(&capture).map_err(|_| io_error())?;
    publish_derived(&paths.pending_capture(next_attempt), &capture_bytes)?;
    let mut saved = Saved {
        intent,
        intent_hash: capture.intent_sha256.clone(),
        capture: Some(capture),
        capture_staged: true,
    };
    let outcome = classify(&saved);
    if matches!(&outcome, Outcome::Unknown { .. }) {
        return Err(unknown());
    }
    promote_pending_capture(&paths, next_attempt)?;
    saved.capture_staged = false;
    summary(&paths, &saved, outcome, true, options.portable_root, None)
}

async fn fetch_registration_challenge(
    client: &reqwest::Client,
    urls: &[reqwest::Url],
    timeout: Duration,
    read_attempt_timeout: Duration,
) -> Result<(protocol::RawResponse, usize)> {
    let unavailable = || {
        error(
            "registration_challenge_unavailable",
            "Admission challenge unavailable; no registration was sent and no retry was attempted.",
            json!({}),
        )
    };
    let deadline_at = Instant::now() + timeout;
    for (idx, url) in urls.iter().enumerate() {
        let remaining = deadline_at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(unavailable());
        }
        let k = urls.len() - idx;
        let header_budget = if k > 1 {
            (remaining / u32::try_from(k).unwrap_or(u32::MAX))
                .min(read_attempt_timeout)
                .max(Duration::from_millis(1).min(remaining))
        } else {
            remaining
        };
        let req = client.get(url.clone()).timeout(remaining);
        // Apply the per-origin header budget ONLY to `send()` (headers receipt).
        let send_res = if k > 1 && header_budget < remaining {
            match tokio::time::timeout(header_budget, req.send()).await {
                Ok(res) => res,
                Err(_) => {
                    continue;
                }
            }
        } else {
            req.send().await
        };
        let response = match send_res {
            Ok(response) => response,
            Err(err) => {
                let failure = protocol::request_failure(&err);
                let transport_eligible = k > 1
                    && !crate::net::is_destination_policy_error(&err)
                    && matches!(
                        failure,
                        protocol::ReadFailure::Connect | protocol::ReadFailure::Timeout
                    );
                if transport_eligible {
                    continue;
                }
                return Err(unavailable());
            }
        };
        // Headers arrived: capture authoritative status and Retry-After immediately, then
        // consume the body under the original logical deadline. Body timeout, interruption,
        // truncation, or oversize is strictly terminal and NEVER advances to another origin.
        let status = response.status().as_u16();
        let (header_retry_after, _) =
            protocol::parse_retry_after_headers_at(response.headers(), SystemTime::now());
        let terminal_header_error = || {
            if status != 200 || header_retry_after.is_some() {
                error(
                    "registration_challenge_unavailable",
                    "Admission challenge unavailable; no registration was sent and no retry was attempted.",
                    json!({
                        "http_status": status,
                        "retry_after_seconds": header_retry_after
                    }),
                )
            } else {
                unavailable()
            }
        };
        let body_remaining = deadline_at.saturating_duration_since(Instant::now());
        if body_remaining.is_zero() {
            return Err(terminal_header_error());
        }
        let raw =
            match tokio::time::timeout(body_remaining, protocol::finish_raw_response(response))
                .await
            {
                Ok(Ok(raw)) => raw,
                Ok(Err(_)) | Err(_) => return Err(terminal_header_error()),
            };
        let edge_failover = k > 1
            && crate::net::is_mirror_failover_status(raw.status)
            && raw.retry_after_seconds.is_none()
            && !raw.retry_after_invalid
            && protocol::is_edge_failover_response_safe(
                raw.content_type.as_deref(),
                &raw.bytes,
                None,
            );
        if edge_failover {
            continue;
        }
        return Ok((raw, idx));
    }
    Err(unavailable())
}

#[cfg(test)]
#[path = "registration_tests.rs"]
mod tests;
