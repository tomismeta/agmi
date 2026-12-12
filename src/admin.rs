//! Local, private administration. No journal initialization, provider or network calls.
use crate::capability::LaneId;
use crate::config::{Config, resolve_path, validate_guidance_bytes};
use crate::store::{AccountAdmissionGuard, AccountLock, Store, admin_identity_initialized};
use anyhow::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

pub const MAX_INPUT_BYTES: usize = 65536;
const MAX_DEPTH: usize = 32;

#[derive(Debug)]
struct AdminError(&'static str, &'static str);
impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.1)
    }
}
impl std::error::Error for AdminError {}
fn error(code: &'static str, message: &'static str) -> anyhow::Error {
    AdminError(code, message).into()
}
fn invalid() -> anyhow::Error {
    error(
        "admin_validation",
        "Invalid configuration, patch or guidance; check schema, types, bounds and file references.",
    )
}
fn unsafe_file() -> anyhow::Error {
    error(
        "admin_unsafe_file",
        "Administration requires owned regular files without symlinks or hardlinks; guidance files must be private.",
    )
}
fn io_error() -> anyhow::Error {
    error(
        "admin_io",
        "Cannot read or persist administration files; a save may have completed. Reread config and guidance revisions before retrying.",
    )
}

#[derive(Debug)]
enum RevisionField {
    ConfigFile,
    GuidanceConfigFile,
    GuidanceContent,
}

#[derive(Debug)]
struct RevisionConflict {
    field: RevisionField,
    current_revision: String,
    guidance: Option<(LaneId, &'static str)>,
}

impl std::fmt::Display for RevisionConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Revision conflict; read the current revision before retrying.")
    }
}

impl std::error::Error for RevisionConflict {}

pub(crate) fn error_code(error: &anyhow::Error) -> Option<&'static str> {
    error_details(error).map(|(code, _)| code)
}

/// Canonical typed code and static public message for all administration errors.
pub fn error_details(error: &anyhow::Error) -> Option<(&'static str, &'static str)> {
    if error.is::<RevisionConflict>() {
        Some((
            "admin_revision_conflict",
            "Revision conflict; review the current saved state before deciding whether to retry.",
        ))
    } else {
        error
            .downcast_ref::<AdminError>()
            .map(|error| (error.0, error.1))
    }
}

/// Report only the revision observed during comparison and source-defined selectors.
pub fn revision_conflict_details(error: &anyhow::Error) -> Option<Value> {
    let conflict = error.downcast_ref::<RevisionConflict>()?;
    let (flag, revision_field, refresh) = match conflict.field {
        RevisionField::ConfigFile => ("--expected-revision", "file_revision", "config"),
        RevisionField::GuidanceConfigFile => (
            "--expected-config-revision",
            "config_file_revision",
            "guidance",
        ),
        RevisionField::GuidanceContent => ("--expected-revision", "guidance_revision", "guidance"),
    };
    let mut details = json!({
        "flag": flag,
        "revision_field": revision_field,
        "current_revision": conflict.current_revision,
        "refresh": refresh,
    });
    if let Some((kind, layer)) = conflict.guidance {
        details["kind"] = json!(kind);
        details["layer"] = json!(layer);
    }
    Some(details)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn check_revision(
    expected: &str,
    actual: String,
    field: RevisionField,
    guidance: Option<(&str, &str)>,
) -> Result<String> {
    if expected == actual.as_str() {
        return Ok(actual);
    }
    // Direct admin callers need not have passed the CLI's selector validation.
    let guidance = guidance.and_then(|(kind, layer)| {
        let kind = match kind {
            "answer" => LaneId::Answer,
            "judge" => LaneId::Judge,
            _ => return None,
        };
        let layer = match layer {
            "core" => "core",
            "user" => "user",
            _ => return None,
        };
        Some((kind, layer))
    });
    Err(RevisionConflict {
        field,
        current_revision: actual,
        guidance,
    }
    .into())
}

fn check_input(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(error(
            "admin_input_too_large",
            "Administration input exceeds 64 KiB.",
        ));
    }
    Ok(())
}

// Canonicalize only the parent: the target itself must never follow a symlink.
fn absolute_target(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or_else(unsafe_file)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).map_err(|_| io_error())?;
    Ok(parent.join(name))
}
struct DirectoryLock {
    path: PathBuf,
    _file: File,
}
impl DirectoryLock {
    fn acquire(path: &Path, blocking: bool) -> Result<Self> {
        Self::acquire_mode(path, blocking, false)
    }
    fn acquire_shared(path: &Path, blocking: bool) -> Result<Self> {
        Self::acquire_mode(path, blocking, true)
    }
    fn acquire_mode(path: &Path, blocking: bool, shared: bool) -> Result<Self> {
        let parent = path.parent().ok_or_else(unsafe_file)?;
        let file = File::open(parent).map_err(|_| io_error())?;
        let metadata = file.metadata().map_err(|_| io_error())?;
        if !metadata.is_dir() {
            return Err(unsafe_file());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
                return Err(unsafe_file());
            }
        }
        if blocking {
            if shared {
                file.lock_shared().map_err(|_| io_error())?;
            } else {
                file.lock().map_err(|_| io_error())?;
            }
        } else {
            let attempt = if shared {
                file.try_lock_shared()
            } else {
                file.try_lock()
            };
            attempt.map_err(|failure| match failure {
                std::fs::TryLockError::WouldBlock => error(
                    "admin_busy",
                    "Another administration command owns the target directory; retry.",
                ),
                std::fs::TryLockError::Error(_) => io_error(),
            })?;
        }
        Ok(Self {
            path: parent.to_path_buf(),
            _file: file,
        })
    }
    fn additional(&self, target: &Path) -> Result<Option<Self>> {
        if target.parent() == Some(self.path.as_path()) {
            Ok(None)
        } else {
            // Never wait while holding a different directory: cross-referenced
            // guidance files must not introduce an administration deadlock.
            Self::acquire(target, false).map(Some)
        }
    }
    fn additional_shared(&self, target: &Path) -> Result<Option<Self>> {
        if target.parent() == Some(self.path.as_path()) {
            Ok(None)
        } else {
            Self::acquire_shared(target, false).map(Some)
        }
    }
    fn check_not_reserved(&self, target: &Path) -> Result<()> {
        let target = absolute_target(target)?;
        if target.parent() != Some(self.path.as_path()) {
            return Err(unsafe_file());
        }
        if crate::fs_util::is_reserved_system_namespace(&target) {
            return Err(error(
                "admin_unsafe_target",
                "Administration cannot target reserved account-lock or managed release namespaces.",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let file_name = target.file_name().ok_or_else(unsafe_file)?;
            if crate::fs_util::dir_fd_is_reserved_system_namespace(
                self._file.as_raw_fd(),
                file_name,
            ) {
                return Err(error(
                    "admin_unsafe_target",
                    "Administration cannot target reserved account-lock or managed release namespaces.",
                ));
            }
        }
        Ok(())
    }
    fn persist_file(&self, target: &Path, bytes: &[u8]) -> Result<()> {
        self.check_not_reserved(target)?;
        let target = absolute_target(target)?;
        #[cfg(unix)]
        {
            let file_name = target.file_name().ok_or_else(unsafe_file)?;
            crate::fs_util::atomic_write_in_dir(&self._file, file_name, bytes, "agmi-admin")
                .map_err(|_| io_error())
        }
        #[cfg(not(unix))]
        {
            persist(&target, bytes)
        }
    }
}

pub struct ConfigDirectoryGuard {
    _lock: DirectoryLock,
}
impl ConfigDirectoryGuard {
    pub(crate) fn additional(&self, path: &Path) -> Result<Option<Self>> {
        let target = absolute_target(path)?;
        self._lock
            .additional(&target)
            .map(|lock| lock.map(|lock| Self { _lock: lock }))
    }
    pub(crate) fn matches_parent(&self, target: &Path) -> bool {
        absolute_target(target).is_ok_and(|abs| abs.parent() == Some(self._lock.path.as_path()))
    }
    pub(crate) fn check_not_reserved(&self, target: &Path) -> Result<()> {
        self._lock.check_not_reserved(target)
    }
    pub(crate) fn persist_file(&self, target: &Path, bytes: &[u8]) -> Result<()> {
        self._lock.persist_file(target, bytes)
    }
}
pub fn lock_config_directory(path: &Path) -> Result<ConfigDirectoryGuard> {
    let path = absolute_target(path)?;
    Ok(ConfigDirectoryGuard {
        _lock: DirectoryLock::acquire(&path, true)?,
    })
}

/// Acquire the source directory before lane admission, sharing its finite deadline.
pub fn lock_config_directory_until(
    path: &Path,
    deadline: std::time::Instant,
) -> Result<ConfigDirectoryGuard> {
    let path = absolute_target(path)?;
    loop {
        match DirectoryLock::acquire(&path, false) {
            Ok(lock) => return Ok(ConfigDirectoryGuard { _lock: lock }),
            Err(error) if error_code(&error) == Some("admin_busy") => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(error);
                }
                std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
            }
            Err(error) => return Err(error),
        }
    }
}
pub(crate) fn read_optional(path: &Path, private: bool) -> Result<Option<Vec<u8>>> {
    match crate::fs_util::read_bounded_regular(path, MAX_INPUT_BYTES, private) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(crate::fs_util::RegularReadError::NotFound) => Ok(None),
        Err(crate::fs_util::RegularReadError::UnsafeFile) => Err(unsafe_file()),
        Err(crate::fs_util::RegularReadError::ReservedTarget) => Err(error(
            "admin_unsafe_target",
            "Guidance cannot target configuration, credentials or durable state files.",
        )),
        Err(crate::fs_util::RegularReadError::TooLarge) => Err(invalid()),
        Err(crate::fs_util::RegularReadError::Io) => Err(io_error()),
    }
}
fn read_optional_guidance(
    config_path: &Path,
    config: &Config,
    path: &Path,
    private: bool,
) -> Result<Option<Vec<u8>>> {
    let reserved = crate::fs_util::ReservedContext {
        config_path,
        credential_file: &config.network.credential_file,
        state_dir: &config.state_dir,
    };
    match crate::fs_util::read_bounded_regular_checked(path, MAX_INPUT_BYTES, private, &reserved) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(crate::fs_util::RegularReadError::NotFound) => Ok(None),
        Err(crate::fs_util::RegularReadError::UnsafeFile) => Err(unsafe_file()),
        Err(crate::fs_util::RegularReadError::ReservedTarget) => Err(error(
            "admin_unsafe_target",
            "Guidance cannot target configuration, credentials or durable state files.",
        )),
        Err(crate::fs_util::RegularReadError::TooLarge) => Err(invalid()),
        Err(crate::fs_util::RegularReadError::Io) => Err(io_error()),
    }
}
fn config_bytes(path: &Path) -> Result<Vec<u8>> {
    read_optional(path, false)?.ok_or_else(|| {
        error(
            "admin_config_missing",
            "Configuration does not exist; initialize it first.",
        )
    })
}
fn parse(path: &Path, bytes: &[u8]) -> Result<Config> {
    Config::parse_bytes(path, bytes, false).map_err(|_| invalid())
}
fn raw_config(bytes: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let value: toml::Value = toml::from_str(text).map_err(|_| invalid())?;
    serde_json::to_value(value).map_err(|_| invalid())
}
fn encode(value: Value) -> Result<Vec<u8>> {
    let value: toml::Value = serde_json::from_value(value).map_err(|_| invalid())?;
    let bytes = toml::to_string_pretty(&value)
        .map_err(|_| invalid())?
        .into_bytes();
    check_input(&bytes)?;
    Ok(bytes)
}
fn immutable_changed(old: &Config, new: &Config) -> bool {
    old.network.base_url != new.network.base_url
        || old.network.chain != new.network.chain
        || old.network.address != new.network.address
        || old.network.credential_file != new.network.credential_file
        || old.state_dir != new.state_dir
}
fn check_identity_change(old: &Config, new: &Config) -> Result<()> {
    if !immutable_changed(old, new) {
        return Ok(());
    }
    if admin_identity_initialized(old).map_err(|_| {
        error(
            "admin_identity_unavailable",
            "Cannot verify existing account identity; no changes saved.",
        )
    })? || admin_identity_initialized(new).map_err(|_| {
        error(
            "admin_identity_unavailable",
            "Cannot verify candidate account identity; no changes saved.",
        )
    })? {
        return Err(error(
            "admin_identity_immutable",
            "Initialized account, origin, chain, credential reference and state directory cannot be changed.",
        ));
    }
    Ok(())
}

fn identity_guard(
    old: &Config,
    new: &Config,
    dry_run: bool,
) -> Result<(Vec<AccountAdmissionGuard>, Option<AccountLock>)> {
    // Reject an initialized identity change before opening a candidate account gate.
    // Recheck under the ordered guards: an initially fresh identity may become bound.
    check_identity_change(old, new)?;
    let mut guards = Vec::new();
    if !dry_run {
        let key = |config: &Config| {
            digest(format!("{}\n{}", config.network.chain, config.network.address).as_bytes())
        };
        let old_key = key(old);
        let new_key = key(new);
        let (first, second) = if old_key <= new_key {
            (old, new)
        } else {
            (new, old)
        };
        for (index, config) in [first, second].into_iter().enumerate() {
            // An empty account cannot initialize a writer. Do not create a
            // shared default-account gate while populating a fresh template.
            if config.network.address.is_empty() || (index == 1 && old_key == new_key) {
                continue;
            }
            guards.push(
                AccountAdmissionGuard::for_provisioning(config).map_err(|_| {
                    error(
                        "admin_identity_unavailable",
                        "Cannot establish the account identity boundary.",
                    )
                })?,
            );
        }
    }
    let mut writer = None;
    if old.network.api != new.network.api && admin_identity_initialized(old)? {
        writer = Some(AccountLock::stopped(old).map_err(|failure| {
            if failure
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
            {
                error(
                    "admin_routing_runtime_active",
                    "Stop the controller before changing API routing.",
                )
            } else {
                error(
                    "admin_identity_unavailable",
                    "Cannot verify controller stop state before changing API routing.",
                )
            }
        })?);
        if let Some(store) = Store::read_only(old)? {
            store.routing_change_allowed(new)?;
        }
    }
    check_identity_change(old, new)?;
    Ok((guards, writer))
}
fn guidance_target(config_path: &Path, config: &Config, target: &Path) -> Result<PathBuf> {
    let target = absolute_target(target)?;
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(unsafe_file());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.is_file() && meta.nlink() != 1 {
                return Err(unsafe_file());
            }
        }
    }
    if crate::fs_util::is_reserved_target(
        config_path,
        &config.network.credential_file,
        &config.state_dir,
        &target,
    ) {
        return Err(error(
            "admin_unsafe_target",
            "Guidance cannot target configuration, credentials or durable state files.",
        ));
    }
    Ok(target)
}
pub(crate) fn validate_complete(path: &Path, config: &mut Config) -> Result<()> {
    config.validate().map_err(|_| invalid())?;
    let path = absolute_target(path)?;
    if crate::fs_util::is_reserved_system_namespace(&path) {
        return Err(error(
            "admin_unsafe_target",
            "Configuration cannot target reserved account-lock or managed release namespaces.",
        ));
    }
    if !config.network.credential_file.as_os_str().is_empty()
        && crate::fs_util::is_reserved_system_namespace(&config.network.credential_file)
    {
        return Err(error(
            "admin_unsafe_target",
            "Credential file cannot target reserved account-lock or managed release namespaces.",
        ));
    }
    if crate::fs_util::is_reserved_system_namespace(&config.state_dir) {
        return Err(error(
            "admin_unsafe_target",
            "State directory cannot target reserved account-lock or managed release namespaces.",
        ));
    }
    let mut cached: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut load_role = |target: &Option<PathBuf>,
                         role: crate::config::GuidanceRoleSpec|
     -> Result<std::sync::Arc<str>> {
        if let Some(target) = target {
            let resolved = guidance_target(&path, config, target)?;
            if let Some((_, bytes)) = cached
                .iter()
                .find(|(existing, _)| same_canonical_target(existing, &resolved))
            {
                return crate::config::validate_guidance_bytes_for_role(bytes, role)
                    .map_err(|_| invalid());
            }
            let bytes =
                read_optional_guidance(&path, config, &resolved, true)?.ok_or_else(|| {
                    error(
                        "admin_guidance_missing",
                        "A configured guidance file is missing.",
                    )
                })?;
            let text = crate::config::validate_guidance_bytes_for_role(&bytes, role)
                .map_err(|_| invalid())?;
            cached.push((resolved, bytes));
            Ok(text)
        } else {
            Ok(std::sync::Arc::from(""))
        }
    };
    let answer = load_role(
        &config.capabilities.answer.model.guidance_file,
        crate::config::GuidanceRoleSpec {
            kind: LaneId::Answer,
            layer: "user",
            max_bytes: crate::config::MAX_GUIDANCE_BYTES,
            require_nonblank: false,
        },
    )?;
    let judge = load_role(
        &config.capabilities.judge.model.guidance_file,
        crate::config::GuidanceRoleSpec {
            kind: LaneId::Judge,
            layer: "user",
            max_bytes: crate::config::MAX_GUIDANCE_BYTES,
            require_nonblank: false,
        },
    )?;
    let answer_core = load_role(
        &config.capabilities.answer.model.core_guidance_file,
        crate::config::GuidanceRoleSpec {
            kind: LaneId::Answer,
            layer: "core",
            max_bytes: crate::config::MAX_GUIDANCE_BYTES,
            require_nonblank: true,
        },
    )?;
    let judge_core = load_role(
        &config.capabilities.judge.model.core_guidance_file,
        crate::config::GuidanceRoleSpec {
            kind: LaneId::Judge,
            layer: "core",
            max_bytes: crate::config::MAX_GUIDANCE_BYTES,
            require_nonblank: true,
        },
    )?;
    let answer_loop_texts = if let Some(loop_cfg) =
        &config.capabilities.answer.preparation.answer_loop
        && loop_cfg.is_effective()
    {
        Some((
            load_role(
                &loop_cfg.rubric_file,
                crate::config::GuidanceRoleSpec {
                    kind: LaneId::Answer,
                    layer: "rubric",
                    max_bytes: crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    require_nonblank: true,
                },
            )?,
            load_role(
                &loop_cfg.sharpen_guidance_file,
                crate::config::GuidanceRoleSpec {
                    kind: LaneId::Answer,
                    layer: "sharpen",
                    max_bytes: crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    require_nonblank: false,
                },
            )?,
            load_role(
                &loop_cfg.select_guidance_file,
                crate::config::GuidanceRoleSpec {
                    kind: LaneId::Answer,
                    layer: "select",
                    max_bytes: crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES,
                    require_nonblank: false,
                },
            )?,
        ))
    } else {
        None
    };
    config.capabilities.answer.model.guidance = answer;
    config.capabilities.judge.model.guidance = judge;
    config.capabilities.answer.model.core_guidance = answer_core;
    config.capabilities.judge.model.core_guidance = judge_core;
    if let Some(loop_cfg) = &mut config.capabilities.answer.preparation.answer_loop {
        if let Some((rubric, sharpen, select)) = answer_loop_texts {
            loop_cfg.rubric = rubric;
            loop_cfg.sharpen_guidance = sharpen;
            loop_cfg.select_guidance = select;
        } else {
            loop_cfg.rubric = std::sync::Arc::from("");
            loop_cfg.sharpen_guidance = std::sync::Arc::from("");
            loop_cfg.select_guidance = std::sync::Arc::from("");
        }
    }
    config.validate_core_guidance().map_err(|_| invalid())?;
    config.guidance_loaded = true;
    Ok(())
}

fn mutation_fence(config: &Config) -> Result<()> {
    crate::store::migration::ensure_no_pending(config).map_err(|_| error(
        "admin_migration_blocked",
        "Cannot mutate configuration or guidance while migration is incomplete or its state cannot be verified.",
    ))
}
#[cfg(any(test, not(unix)))]
pub(crate) fn persist(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.parent().is_none() {
        return Err(unsafe_file());
    }
    crate::fs_util::atomic_write(path, bytes, "agmi-admin").map_err(|_| io_error())
}
fn defaults() -> Value {
    let mut value =
        serde_json::to_value(Config::default()).expect("Config serialization is infallible");
    for lane in LaneId::ALL.map(LaneId::as_str) {
        let schedule = &mut value["capabilities"][lane]["schedule"];
        schedule["discovery_retry_seconds"] = Value::Null;
        schedule["discovery_backoff_max_seconds"] = Value::Null;
        schedule["queued_job_polling"] = Value::Null;
    }
    for lane in crate::capability::DESCRIPTORS
        .iter()
        .filter(|descriptor| descriptor.model_task.is_some())
        .map(|descriptor| descriptor.id.as_str())
    {
        let model = &mut value["capabilities"][lane]["model"];
        model["provider"] = Value::Null;
        model["guidance_file"] = Value::Null;
        model["core_guidance_file"] = Value::Null;
        model["omp"] = Value::Null;
        value["capabilities"][lane]["preparation"]["max_uncertain_replacements_per_work"] =
            json!(1);
    }
    value["identity"]["permit_ttl_seconds"] = Value::Null;
    value["capabilities"]["answer"]["preparation"]["answer_loop"] = Value::Null;
    value
}
fn patch_shape() -> Value {
    let mut shape = defaults();
    // Optional objects have no enabled default, but their fields still belong
    // to the patch allowlist. Config validation owns types and bounds.
    for lane in LaneId::ALL.map(LaneId::as_str) {
        shape["capabilities"][lane]["schedule"]["queued_job_polling"] =
            json!({"initial_seconds":1,"max_seconds":1});
    }
    let omp_shape = json!({"profile":null,"agent_dir":null,"provider_discovery_cwd":null,"env":[]});
    for lane in crate::capability::DESCRIPTORS
        .iter()
        .filter(|descriptor| descriptor.model_task.is_some())
        .map(|descriptor| descriptor.id.as_str())
    {
        shape["capabilities"][lane]["model"]["omp"] = omp_shape.clone();
    }
    let stage_model_shape = json!({
        "harness":"hermes",
        "executable":"hermes",
        "provider": null,
        "model":"",
        "reasoning":"",
        "hermes_api_url":"",
        "omp": omp_shape
    });
    shape["capabilities"]["answer"]["preparation"]["answer_loop"] = json!({
        "enabled": false,
        "pitch_count": 1,
        "max_sharpen_rounds": 0,
        "max_calls_per_run": null,
        "slot_timeout_seconds": null,
        "run_timeout_seconds": null,
        "pitch_model": stage_model_shape,
        "sharpen_model": stage_model_shape,
        "select_model": stage_model_shape,
        "rubric_file": null,
        "sharpen_guidance_file": null,
        "select_guidance_file": null,
        "material_retention_days": 30,
        "material_max_runs": 500
    });
    shape
}
fn describe(path: &str, value: &Value, onboarding: Option<&Value>, settings: &mut Vec<Value>) {
    if let Some(object) = value.as_object() {
        for (name, value) in object {
            let child = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            describe(
                &child,
                value,
                onboarding.and_then(|v| v.get(name)),
                settings,
            );
        }
        return;
    }
    let kind = match value {
        Value::Bool(_) => "boolean",
        Value::Number(_) => "integer",
        Value::Array(_) => "array<string>",
        Value::Null
            if path.ends_with(".schedule.queued_job_polling")
                || path.ends_with(".model.omp")
                || path == "capabilities.answer.preparation.answer_loop" =>
        {
            "object|null"
        }
        Value::Null
            if path.ends_with(".schedule.discovery_retry_seconds")
                || path.ends_with(".schedule.discovery_backoff_max_seconds")
                || path == "identity.permit_ttl_seconds" =>
        {
            "integer|null"
        }
        Value::Null => "string|null",
        _ => "string",
    };
    let choices = if matches!(
        path,
        "capabilities.answer.mode" | "capabilities.judge.mode" | "capabilities.mine.mode"
    ) {
        json!(["active", "read_only", "off"])
    } else if path.ends_with(".harness") {
        json!(["hermes", "openclaw", "omp"])
    } else if path.ends_with(".participation.mode") {
        json!(["strict", "participation_first", "manual"])
    } else if path == "capabilities.answer.participation.historical_unknown_answer_capacity" {
        json!(["bounded", "accepted_linked"])
    } else {
        Value::Null
    };
    let mut setting = json!({"path":path,"type":kind,"default":value,"enum":choices,
            "immutable_when_initialized":matches!(path,
                "network.base_url" | "network.chain" | "network.address"
                | "network.credential_file" | "state_dir")});
    if let Some(onboarding) = onboarding.filter(|default| *default != value) {
        setting["onboarding_default"] = onboarding.clone();
    }
    if path.ends_with(".max_unresolved_operations") || path.ends_with(".max_attempts_per_work") {
        setting["type"] = json!("integer|string");
        let max_attempts = if path.starts_with("capabilities.answer.") {
            32
        } else {
            8
        };
        setting["one_of"] = json!([
            {"type":"integer","minimum":1,"maximum":if path.ends_with(".max_attempts_per_work"){max_attempts}else{u32::MAX}},
            {"const":"unbounded"}
        ]);
    }
    if path.ends_with(".max_uncertain_replacements_per_work") {
        setting["minimum"] = json!(0);
        setting["maximum"] = json!(8);
    }
    if path == "identity.permit_ttl_seconds" {
        setting["minimum"] = json!(1);
        setting["description"] = json!(
            "Maximum age in seconds of an in-memory verified identity permit (defaults to 300 when omitted), independent of identity.read_http_seconds HTTP read timeout."
        );
    }
    if path.ends_with(".schedule.observation_max_age_seconds") {
        setting["minimum"] = json!(1);
        setting["description"] = json!(
            "Maximum discovery evidence age from original read completion, independent of HTTP deadlines. Successful polling is clamped to half this age; retry floors still apply."
        );
    }
    if path.starts_with("network.api.") {
        setting["change_conditions"] = json!({
            "when_initialized": ["controller_stopped", "journal_drained"],
            "constraint": "Changed routing must pass the journal routing-change guard before saving."
        });
    }
    if path == "network.trusted_origins" {
        setting["change_conditions"] = json!({
            "bound_origin_must_remain_authorized": true,
            "credential_delivery_authorization_required": true,
            "constraint": "Trust edits authorize credential delivery to the configured origin; the bound origin must remain trusted, except explicit HTTP loopback development origins."
        });
    }
    if path.ends_with(".schedule.queued_job_polling") {
        setting["properties"] = json!({
            "initial_seconds":{"type":"integer","minimum":1},
            "max_seconds":{"type":"integer","minimum":1}
        });
        setting["required"] = json!(["initial_seconds", "max_seconds"]);
        setting["constraint"] = json!("initial_seconds <= max_seconds; null disables the policy");
    }
    if path.ends_with(".model.omp") {
        setting["properties"] = json!({
            "profile":{"type":["string","null"],"maxLength":64,
                "pattern":"^(?!(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\\.|$))[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9_-])?$"},
            "agent_dir":{"type":["string","null"]},
            "provider_discovery_cwd":{"type":["string","null"]},
            "env":{"type":"array","maxItems":64,"items":{"type":"string","maxLength":128,
                "pattern":"^[A-Za-z_][A-Za-z0-9_]*$"},
                "constraint":"Case-insensitively blocks HOME, PATH, LANG, TMPDIR/TMP/TEMP, SSL_CERT_FILE, SSL_CERT_DIR, CURL_CA_BUNDLE, SSLKEYLOGFILE, REQUESTS_CA_BUNDLE, LD_*, DYLD_*, NODE_*, BUN_*, XDG_*, AGMI_*, *_PROXY, and all PI_*/OMP_* except exact case-sensitive OMP_AUTH_BROKER_URL, OMP_AUTH_BROKER_TOKEN, OMP_AUTH_BROKER_ACCOUNT_POOL_FILE (OMP_AUTH_BROKER_ACCOUNT is rejected because omp ignores it). Every listed variable must be set and non-empty at launch; OMP_AUTH_BROKER_ACCOUNT_POOL_FILE must name a private, owner-trusted, non-symlink JSON file."}
        });
        setting["not"] = json!({"type":"object","required":["profile","agent_dir"],
            "properties":{"profile":{"type":"string"},"agent_dir":{"type":"string"}}});
        setting["constraint"] = json!(
            "profile and agent_dir are mutually exclusive; use canonical native profile names or an explicit native directory."
        );
        setting["description"] = json!(
            "Omp-only native profile, config-relative agent/discovery paths, and explicitly inherited environment variable names; never credential values. Omitted settings use the native default profile and an isolated private scratch directory as working directory (setting provider_discovery_cwd explicitly authorizes OMP project config/extension/dotenv loading from that directory)."
        );
    }
    if path == "capabilities.answer.preparation.answer_loop" {
        setting["properties"] = json!({
            "enabled":{"type":"boolean","default":false},
            "pitch_count":{"type":"integer","minimum":1,"maximum":8,"default":1},
            "max_sharpen_rounds":{"type":"integer","minimum":0,"maximum":6,"default":0},
            "max_calls_per_run":{"type":["integer","null"],"minimum":1,"maximum":32},
            "slot_timeout_seconds":{"type":["integer","null"],"minimum":1,"maximum":3600},
            "run_timeout_seconds":{"type":["integer","null"],"minimum":1,"maximum":3600},
            "pitch_model":{"type":["object","null"]},
            "sharpen_model":{"type":["object","null"]},
            "select_model":{"type":["object","null"]},
            "rubric_file":{"type":["string","null"]},
            "sharpen_guidance_file":{"type":["string","null"]},
            "select_guidance_file":{"type":["string","null"]},
            "material_retention_days":{"type":"integer","minimum":1,"maximum":365,"default":30},
            "material_max_runs":{"type":"integer","minimum":10,"maximum":10000,"default":500}
        });
        setting["constraint"] = json!(
            "Optional multi-step Answer preparation (Pitch -> Sharpen -> pairwise Select). Default off; enabled runs require effective max_calls_per_run >= 3 (raise capabilities.answer.preparation.max_attempts_per_work up to 32) and run_timeout_seconds >= slot_timeout_seconds. Stage guidance files are bounded at 16 KiB each."
        );
        setting["description"] = json!(
            "Multi-step Answer preparation policy. Intermediate drafts stay non-dispatchable until a single atomic winner commit; null or enabled=false preserves exact native single-shot preparation."
        );
    }
    settings.push(setting);
}
pub fn schema() -> Value {
    let defaults = defaults();
    let mut settings = Vec::new();
    let onboarding =
        serde_json::to_value(Config::for_onboarding()).expect("Config serialization is infallible");
    describe("", &defaults, Some(&onboarding), &mut settings);
    json!({"schema":"agmi.config","settings":settings,"defaults":defaults,
        "capabilities":crate::capability::DESCRIPTORS,
        "control":{"configuration":"desired_saved_only","fence_acknowledged":false,
            "inspection":"lane show <lane>","pause":"lane pause <lane> --expected-control <control-token>",
            "resume":"lane resume <lane> --expected-control <control-token>",
            "token_source":"desired.control_token","token_is_file_revision":false,
            "mine_model_route":false},
        "guidance":{"layers":["core","user"],"default_layer":"user",
            "core":"Required nonempty core_guidance_file for active answer/judge routes; no embedded fallback.",
            "user":"Optional guidance_file; voice and preferences subordinate to core guidance.",
            "reload":"Both files reload with configuration; each model attempt captures both layers privately."},
        "max_input_bytes":MAX_INPUT_BYTES,"patch":"nested JSON merge patch; null removes a field; the resulting TOML must pass Config validation",
        "persistence":"canonical TOML; comments and formatting are not preserved",
        "runtime_applied":null,"runtime_application":"unverified","note":"Defaults describe omitted fields; onboarding_default shows differences saved into new files. Status reports the runtime's effective revision."})
}
fn validate_patch(patch: &Value, shape: &Value, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(invalid());
    }
    if let Some(object) = patch.as_object() {
        let fields = shape.as_object().ok_or_else(invalid)?;
        for (key, value) in object {
            let field = fields.get(key).ok_or_else(invalid)?;
            validate_patch(value, field, depth + 1)?;
        }
    } else if let Some(array) = patch.as_array()
        && (!shape.is_array() || array.iter().any(|v| !v.is_string()))
    {
        return Err(invalid());
    }
    Ok(())
}
fn merge(target: &mut Value, patch: Value) {
    if let Value::Object(patch) = patch {
        if !target.is_object() {
            *target = json!({});
        }
        let object = target.as_object_mut().expect("object initialized");
        for (key, value) in patch {
            if value.is_null() {
                object.remove(&key);
            } else {
                merge(object.entry(key).or_insert(Value::Null), value);
            }
        }
    } else {
        *target = patch;
    }
}
pub fn file_revision(path: &Path) -> Result<String> {
    let path = absolute_target(path)?;
    let _lock = DirectoryLock::acquire_shared(&path, true)?;
    Ok(digest(&config_bytes(&path)?))
}
pub fn show(path: &Path) -> Result<Value> {
    let source_path = path;
    let path = absolute_target(path)?;
    let _lock = DirectoryLock::acquire_shared(&path, true)?;
    let bytes = config_bytes(&path)?;
    let config = parse(source_path, &bytes)?;
    let revision = config.optional_revision().map_err(|_| invalid())?;
    Ok(json!({"config":config,"file_revision":digest(&bytes),
        "revision":revision,"effective_revision":revision,"guidance_validation":"not_loaded",
        "guidance_assessment":"not_checked_by_config_show",
        "guidance_note":"Guidance was not read by config show. Use config check to validate saved guidance; runtime application is unverified.",
        "configuration_state":"desired_saved","runtime_application":"unverified","fence_acknowledged":false}))
}
pub fn apply(
    path: &Path,
    expected_revision: &str,
    patch_bytes: &[u8],
    dry_run: bool,
) -> Result<Value> {
    apply_with_guard(path, expected_revision, patch_bytes, dry_run, None)
}

pub fn apply_with_guard(
    path: &Path,
    expected_revision: &str,
    patch_bytes: &[u8],
    dry_run: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    check_input(patch_bytes)?;
    let patch: Value = serde_json::from_slice(patch_bytes).map_err(|_| invalid())?;
    if !patch.is_object() {
        return Err(invalid());
    }
    validate_patch(&patch, &patch_shape(), 0)?;
    let source_path = path;
    let path = absolute_target(path)?;
    let lock = DirectoryLock::acquire(&path, true)?;
    let old_bytes = config_bytes(&path)?;
    let old_revision = check_revision(
        expected_revision,
        digest(&old_bytes),
        RevisionField::ConfigFile,
        None,
    )?;
    let old = parse(source_path, &old_bytes)?;
    mutation_fence(&old)?;
    let mut value = raw_config(&old_bytes)?;
    merge(&mut value, patch);
    let bytes = encode(value)?;
    let mut candidate = parse(source_path, &bytes)?;
    validate_complete(&path, &mut candidate)?;
    let revision = candidate.revision().map_err(|_| invalid())?;
    let _identity = identity_guard(&old, &candidate, dry_run)?;
    mutation_fence(&old)?;
    mutation_fence(&candidate)?;
    if !dry_run {
        lock.check_not_reserved(&path)?;
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        lock.persist_file(&path, &bytes)?;
    }
    let candidate_file_revision = digest(&bytes);
    Ok(
        json!({"saved":!dry_run,"dry_run":dry_run,"file_revision":if dry_run { &old_revision } else { &candidate_file_revision },
        "previous_file_revision":old_revision,"candidate_file_revision":candidate_file_revision,
        "revision":revision,"effective_revision":revision,
        "runtime_applied":null,"runtime_application":"unverified",
        "fence_acknowledged":false,
        "note":"Saved desired configuration only, not a lane admission fence. Runtime status reports the effective loaded revision; dry-run validates a snapshot only."}),
    )
}
fn model<'a>(config: &'a Config, kind: &str) -> Result<&'a crate::config::ModelConfig> {
    match kind {
        "answer" => Ok(&config.capabilities.answer.model),
        "judge" => Ok(&config.capabilities.judge.model),
        _ => Err(invalid()),
    }
}
fn guidance_field(layer: &str) -> Result<&'static str> {
    match layer {
        "core" => Ok("core_guidance_file"),
        "user" => Ok("guidance_file"),
        _ => Err(invalid()),
    }
}
fn conventional_guidance(kind: &str, layer: &str) -> String {
    if layer == "core" {
        format!("{kind}-core-guidance.md")
    } else {
        format!("{kind}-guidance.md")
    }
}
fn same_canonical_target(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::symlink_metadata(a), fs::symlink_metadata(b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    if a.parent() == b.parent()
        && let (Some(na), Some(nb)) = (a.file_name(), b.file_name())
        && na.to_string_lossy().to_lowercase() == nb.to_string_lossy().to_lowercase()
    {
        return true;
    }
    false
}

fn role_path_aliases_target(
    config_path: &Path,
    config: &Config,
    role_path: &Path,
    target: &Path,
) -> Result<bool> {
    if let Ok(meta) = fs::symlink_metadata(role_path) {
        if meta.file_type().is_symlink() {
            let link_target = fs::canonicalize(role_path).ok().or_else(|| {
                fs::read_link(role_path).ok().and_then(|link| {
                    let joined = if link.is_absolute() {
                        link
                    } else {
                        role_path.parent()?.join(link)
                    };
                    absolute_target(&joined).ok()
                })
            });
            if link_target.is_some_and(|canon| same_canonical_target(&canon, target)) {
                return Err(unsafe_file());
            }
            return Ok(false);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.is_file() && meta.nlink() != 1 {
                if let Ok(target_meta) = fs::symlink_metadata(target)
                    && meta.dev() == target_meta.dev()
                    && meta.ino() == target_meta.ino()
                {
                    return Err(unsafe_file());
                }
                return Ok(false);
            }
        }
    }
    let Ok(resolved) = absolute_target(role_path) else {
        return Ok(false);
    };
    if !same_canonical_target(&resolved, target) {
        return Ok(false);
    }
    guidance_target(config_path, config, role_path)?;
    Ok(true)
}

fn validate_prospective_guidance_write(
    config_path: &Path,
    config: &Config,
    target: &Path,
    content_bytes: &[u8],
) -> Result<()> {
    let mut aliased_answer_loop = false;
    for (role, role_path) in config.configured_guidance_roles(true) {
        if role_path_aliases_target(config_path, config, role_path, target)? {
            crate::config::validate_guidance_bytes_for_role(content_bytes, role)
                .map_err(|_| invalid())?;
            if role.kind == LaneId::Answer {
                aliased_answer_loop = true;
            }
        }
    }
    if aliased_answer_loop
        && let Some(loop_cfg) = &config.capabilities.answer.preparation.answer_loop
        && loop_cfg.is_effective()
    {
        let prospective_text: std::sync::Arc<str> = std::str::from_utf8(content_bytes)
            .map_err(|_| invalid())?
            .into();
        let mut cached: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        let mut load_layer = |path: &Option<PathBuf>,
                              role: crate::config::GuidanceRoleSpec|
         -> Result<std::sync::Arc<str>> {
            let Some(role_path) = path.as_deref() else {
                return Ok(std::sync::Arc::from(""));
            };
            if role_path_aliases_target(config_path, config, role_path, target)? {
                return Ok(std::sync::Arc::clone(&prospective_text));
            }
            let resolved = guidance_target(config_path, config, role_path)?;
            if let Some((_, bytes)) = cached
                .iter()
                .find(|(existing, _)| same_canonical_target(existing, &resolved))
            {
                return crate::config::validate_guidance_bytes_for_role(bytes, role)
                    .map_err(|_| invalid());
            }
            let bytes =
                read_optional_guidance(config_path, config, &resolved, true)?.ok_or_else(|| {
                    error(
                        "admin_guidance_missing",
                        "A configured guidance file is missing.",
                    )
                })?;
            let text = crate::config::validate_guidance_bytes_for_role(&bytes, role)
                .map_err(|_| invalid())?;
            cached.push((resolved, bytes));
            Ok(text)
        };
        let core = load_layer(
            &config.capabilities.answer.model.core_guidance_file,
            crate::config::GuidanceRoleSpec {
                kind: LaneId::Answer,
                layer: "core",
                max_bytes: crate::config::MAX_GUIDANCE_BYTES,
                require_nonblank: true,
            },
        )?;
        let user = load_layer(
            &config.capabilities.answer.model.guidance_file,
            crate::config::GuidanceRoleSpec {
                kind: LaneId::Answer,
                layer: "user",
                max_bytes: crate::config::MAX_GUIDANCE_BYTES,
                require_nonblank: false,
            },
        )?;
        let rubric = load_layer(
            &loop_cfg.rubric_file,
            crate::config::GuidanceRoleSpec {
                kind: LaneId::Answer,
                layer: "rubric",
                max_bytes: crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES,
                require_nonblank: true,
            },
        )?;
        let sharpen = load_layer(
            &loop_cfg.sharpen_guidance_file,
            crate::config::GuidanceRoleSpec {
                kind: LaneId::Answer,
                layer: "sharpen",
                max_bytes: crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES,
                require_nonblank: false,
            },
        )?;
        let select = load_layer(
            &loop_cfg.select_guidance_file,
            crate::config::GuidanceRoleSpec {
                kind: LaneId::Answer,
                layer: "select",
                max_bytes: crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES,
                require_nonblank: false,
            },
        )?;
        crate::config::validate_answer_loop_escaped_budget(
            &core,
            &user,
            loop_cfg.rubric_file.is_some(),
            rubric,
            &sharpen,
            &select,
        )
        .map_err(|_| invalid())?;
    }
    Ok(())
}

fn selected_target(
    path: &Path,
    config: &Config,
    kind: &str,
    layer: &str,
) -> Result<(PathBuf, bool)> {
    guidance_field(layer)?;
    let selected = model(config, kind)?;
    let reference = if layer == "core" {
        &selected.core_guidance_file
    } else {
        &selected.guidance_file
    };
    let configured = reference.is_some();
    let target = reference.clone().unwrap_or_else(|| {
        resolve_path(
            path.parent().expect("absolute parent"),
            Path::new(&conventional_guidance(kind, layer)),
        )
    });
    Ok((guidance_target(path, config, &target)?, configured))
}
pub fn guidance_show(path: &Path, kind: &str, layer: &str) -> Result<Value> {
    let source_path = path;
    let path = absolute_target(path)?;
    let lock = DirectoryLock::acquire_shared(&path, true)?;
    let bytes = config_bytes(&path)?;
    let config = parse(source_path, &bytes)?;
    let (target, configured) = selected_target(&path, &config, kind, layer)?;
    let _guidance_lock = lock.additional_shared(&target)?;
    let guidance = read_optional_guidance(&path, &config, &target, true)?;
    let content = guidance
        .as_ref()
        .map(|b| validate_guidance_bytes(b).map(|s| s.to_string()))
        .transpose()
        .map_err(|_| invalid())?;
    Ok(
        json!({"private":true,"kind":kind,"layer":layer,"configured":configured,
        "status":if !configured { "unconfigured" } else if guidance.is_none() { "missing" } else { "present" },
        "guidance_revision":guidance.as_ref().map(|b| digest(b)).unwrap_or_else(|| "missing".into()),
        "config_file_revision":digest(&bytes),"content":content,
        "configuration_state":"desired_saved","runtime_application":"unverified","fence_acknowledged":false,
        "note":"Private guidance content; never forward to public events. Unconfigured content, if present, is an inactive conventional file."}),
    )
}
pub fn guidance_set(
    path: &Path,
    kind: &str,
    layer: &str,
    expected_config_revision: &str,
    expected_guidance_revision: &str,
    content_bytes: &[u8],
    dry_run: bool,
) -> Result<Value> {
    guidance_set_with_guard(
        path,
        kind,
        layer,
        expected_config_revision,
        expected_guidance_revision,
        content_bytes,
        dry_run,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn guidance_set_with_guard(
    path: &Path,
    kind: &str,
    layer: &str,
    expected_config_revision: &str,
    expected_guidance_revision: &str,
    content_bytes: &[u8],
    dry_run: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    check_input(content_bytes)?;
    let content = validate_guidance_bytes(content_bytes).map_err(|_| invalid())?;
    let field = guidance_field(layer)?;
    if layer == "core" && content.trim().is_empty() {
        return Err(invalid());
    }
    let source_path = path;
    let path = absolute_target(path)?;
    let lock = DirectoryLock::acquire(&path, true)?;
    let bytes = config_bytes(&path)?;
    let old_config_revision = check_revision(
        expected_config_revision,
        digest(&bytes),
        RevisionField::GuidanceConfigFile,
        Some((kind, layer)),
    )?;
    let config = parse(source_path, &bytes)?;
    let _identity = identity_guard(&config, &config, dry_run)?;
    mutation_fence(&config)?;
    config.validate().map_err(|_| invalid())?;
    if !config.network.credential_file.as_os_str().is_empty()
        && crate::fs_util::is_reserved_system_namespace(&config.network.credential_file)
    {
        return Err(error(
            "admin_unsafe_target",
            "Credential file cannot target reserved account-lock or managed release namespaces.",
        ));
    }
    let (target, configured) = selected_target(&path, &config, kind, layer)?;
    let _guidance_lock = lock.additional(&target)?;
    let old = read_optional_guidance(&path, &config, &target, true)?;
    let old_revision = old
        .as_ref()
        .map(|b| digest(b))
        .unwrap_or_else(|| "missing".into());
    let old_revision = check_revision(
        expected_guidance_revision,
        old_revision,
        RevisionField::GuidanceContent,
        Some((kind, layer)),
    )?;
    let (next_config, prospective_config) = if configured {
        (None, config)
    } else {
        let mut value = raw_config(&bytes)?;
        let mut patch = json!({"capabilities":{}});
        patch["capabilities"][kind] = json!({"model":{(field):conventional_guidance(kind, layer)}});
        merge(&mut value, patch);
        let next = encode(value)?;
        let parsed = parse(source_path, &next)?;
        parsed.validate().map_err(|_| invalid())?;
        (Some(next), parsed)
    };
    validate_prospective_guidance_write(&path, &prospective_config, &target, content_bytes)?;
    if !dry_run {
        let target_dir = _guidance_lock.as_ref().unwrap_or(&lock);
        target_dir.check_not_reserved(&target)?;
        if next_config.is_some() {
            lock.check_not_reserved(&path)?;
        }
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        #[cfg(unix)]
        {
            let target_name = target.file_name().ok_or_else(unsafe_file)?;
            crate::fs_util::atomic_write_in_dir(
                &target_dir._file,
                target_name,
                content_bytes,
                "agmi-admin",
            )
            .map_err(|_| io_error())?;
            if let Some(next) = &next_config {
                let config_name = path.file_name().ok_or_else(unsafe_file)?;
                crate::fs_util::atomic_write_in_dir(&lock._file, config_name, next, "agmi-admin")
                    .map_err(|_| io_error())?;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = target_dir;
            persist(&target, content_bytes)?;
            if let Some(next) = &next_config {
                persist(&path, next)?;
            }
        }
    }
    let next_config_revision = next_config.as_deref().map(digest);
    let candidate_config_revision = next_config_revision
        .as_deref()
        .unwrap_or(&old_config_revision);
    let current_config_revision = if dry_run {
        old_config_revision.as_str()
    } else {
        candidate_config_revision
    };
    let candidate_guidance_revision = digest(content_bytes);
    Ok(
        json!({"private":true,"kind":kind,"layer":layer,"saved":!dry_run,"dry_run":dry_run,
        "guidance_revision":if dry_run { &old_revision } else { &candidate_guidance_revision },
        "candidate_guidance_revision":candidate_guidance_revision,"config_file_revision":current_config_revision,
        "candidate_config_file_revision":candidate_config_revision,
        "configured":configured || !dry_run,"runtime_applied":null,"runtime_application":"unverified",
        "fence_acknowledged":false,
        "note":"Private guidance saved locally only; runtime status reports the effective loaded revision."}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_exposes_only_typed_lane_fields() {
        let schema = schema();
        assert_eq!(schema["schema"], "agmi.config");
        let defaults = &schema["defaults"];
        assert!(defaults.get("schema_version").is_none());
        for old in [
            "solver",
            "timeouts",
            "schedule",
            "preparation",
            "participation",
            "excluded_judging_assignments",
        ] {
            assert!(defaults.get(old).is_none());
        }
        assert!(defaults["capabilities"]["mine"].get("model").is_none());
        assert!(
            defaults["capabilities"]["mine"]
                .get("preparation")
                .is_none()
        );
        let settings = schema["settings"].as_array().unwrap();
        let setting = |path: &str| settings.iter().find(|s| s["path"] == path).unwrap();
        assert!(
            !settings
                .iter()
                .any(|setting| setting["path"] == "schema_version")
        );
        assert_eq!(
            setting("capabilities.judge.mode")["enum"],
            json!(["active", "read_only", "off"])
        );
        assert_eq!(
            setting("capabilities.judge.participation.mode")["enum"],
            json!(["strict", "participation_first", "manual"])
        );
        assert!(setting("capabilities.judge.model.model")["enum"].is_null());
        assert_eq!(
            setting("capabilities.answer.participation.max_unresolved_operations")["type"],
            "integer|string"
        );
        assert_eq!(
            setting("capabilities.judge.preparation.max_attempts_per_work")["one_of"][1]["const"],
            "unbounded"
        );
        assert_eq!(
            setting("capabilities.judge.preparation.max_uncertain_replacements_per_work")["default"],
            1
        );
        assert_eq!(
            setting("capabilities.judge.preparation.max_uncertain_replacements_per_work")["maximum"],
            8
        );
        for lane in ["answer", "judge", "mine"] {
            assert_eq!(
                setting(&format!("capabilities.{lane}.timeouts.read_http_seconds"))["type"],
                "integer"
            );
            assert_eq!(
                setting(&format!(
                    "capabilities.{lane}.schedule.discovery_retry_seconds"
                ))["type"],
                "integer|null"
            );
            assert_eq!(
                setting(&format!("capabilities.{lane}.schedule.queued_job_polling"))["type"],
                "object|null"
            );
        }
    }

    #[test]
    fn omp_patch_selects_an_independent_native_route() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        let config = Config {
            state_dir: directory.path().join("state"),
            ..Config::default()
        };
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let revision = file_revision(&path).unwrap();
        apply(&path, &revision, br#"{"capabilities":{"answer":{"model":{"harness":"omp","executable":"omp","model":"fixture/model","omp":{"profile":"work","provider_discovery_cwd":"project","env":["OPENAI_API_KEY"]}}}}}"#, false).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(
            loaded.capabilities.answer.model.harness,
            crate::config::Harness::Omp
        );
        let route = loaded.capabilities.answer.model.omp.as_ref().unwrap();
        assert_eq!(route.profile.as_deref(), Some("work"));
        assert_eq!(
            route.provider_discovery_cwd.as_deref(),
            Some(directory.path().join("project").as_path())
        );
        assert_eq!(route.env, ["OPENAI_API_KEY"]);
        assert_eq!(
            loaded.capabilities.judge.model.harness,
            crate::config::Harness::Hermes
        );
        assert!(loaded.capabilities.judge.model.omp.is_none());
    }

    #[test]
    fn nested_patch_is_lane_local_and_null_preserves_required_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let revision = file_revision(&path).unwrap();
        apply(&path, &revision, br#"{"capabilities":{"answer":{"schedule":{"retry_seconds":17,"discovery_retry_seconds":5,"queued_job_polling":{"initial_seconds":2,"max_seconds":9}}}}}"#, false).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.capabilities.answer.schedule.retry_seconds, 17);
        assert_eq!(loaded.capabilities.judge.schedule.retry_seconds, 180);
        assert_eq!(loaded.capabilities.mine.schedule.retry_seconds, 180);
        assert_eq!(
            loaded.capabilities.answer.schedule.discovery_retry_seconds,
            Some(5)
        );
        let revision = file_revision(&path).unwrap();
        apply(&path, &revision, br#"{"capabilities":{"answer":{"schedule":{"discovery_retry_seconds":null,"queued_job_polling":null}}}}"#, false).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(
            loaded.capabilities.answer.schedule.discovery_retry_seconds,
            None
        );
        assert_eq!(loaded.capabilities.answer.schedule.queued_job_polling, None);
        assert_eq!(loaded.capabilities.answer.schedule.retry_seconds, 17);
        let revision = file_revision(&path).unwrap();
        for patch in [
            br#"{"schema_version":null}"#.as_slice(),
            br#"{"schema_version":1}"#.as_slice(),
            br#"{"capabilities":{"mine":{"model":{}}}}"#.as_slice(),
            br#"{"capabilities":{"judge":{"participation":{"retry_uncertain_answers":true}}}}"#.as_slice(),
            br#"{"schedule":{"retry_seconds":1}}"#.as_slice(),
            br#"{"capabilities":{"answer":{"schedule":{"queued_job_polling":{"initial_seconds":2}}}}}"#.as_slice(),
        ] {
            assert!(apply(&path, &revision, patch, false).is_err());
            assert_eq!(file_revision(&path).unwrap(), revision);
        }
        assert!(guidance_show(&path, "mine", "user").is_err());
    }

    #[test]
    fn pending_migration_blocks_mutations_but_not_private_reads() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let journal = state.join("state.sqlite3");
        let db = rusqlite::Connection::open(&journal).unwrap();
        db.execute_batch("CREATE TABLE capability_migration(singleton INTEGER PRIMARY KEY, phase TEXT NOT NULL,token TEXT NOT NULL,sealed TEXT NOT NULL); INSERT INTO capability_migration VALUES(1,'journal_ready','private-token-canary','{}');").unwrap();
        fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
        let config = Config {
            state_dir: state,
            ..Config::default()
        };
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let revision = file_revision(&path).unwrap();
        assert!(show(&path).is_ok());
        assert!(guidance_show(&path, "answer", "user").is_ok());
        for dry_run in [false, true] {
            let error = apply(
                &path,
                &revision,
                br#"{"runtime":{"shutdown_seconds":20}}"#,
                dry_run,
            )
            .unwrap_err();
            assert_eq!(error_code(&error), Some("admin_migration_blocked"));
            assert!(!error.to_string().contains("private-token-canary"));
            assert!(
                guidance_set(
                    &path,
                    "answer",
                    "user",
                    &revision,
                    "missing",
                    b"private guidance",
                    dry_run
                )
                .is_err()
            );
        }
        assert_eq!(file_revision(&path).unwrap(), revision);
        assert!(!dir.path().join("answer-guidance.md").exists());
    }

    #[test]
    fn schema_distinguishes_identity_routing_and_trust_changes() {
        let schema = schema();
        let settings = schema["settings"].as_array().unwrap();
        let immutable: Vec<_> = settings
            .iter()
            .filter(|setting| setting["immutable_when_initialized"] == true)
            .map(|setting| setting["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            immutable,
            vec![
                "network.address",
                "network.base_url",
                "network.chain",
                "network.credential_file",
                "state_dir"
            ]
        );
        let routes: Vec<_> = settings
            .iter()
            .filter(|setting| {
                setting["path"]
                    .as_str()
                    .unwrap()
                    .starts_with("network.api.")
            })
            .collect();
        assert!(!routes.is_empty());
        for route in routes {
            assert_eq!(route["immutable_when_initialized"], false);
            assert_eq!(
                route["change_conditions"]["when_initialized"],
                json!(["controller_stopped", "journal_drained"])
            );
        }
        let trust = settings
            .iter()
            .find(|setting| setting["path"] == "network.trusted_origins")
            .unwrap();
        assert_eq!(trust["immutable_when_initialized"], false);
        assert_eq!(
            trust["change_conditions"]["bound_origin_must_remain_authorized"],
            true
        );
        assert_eq!(
            trust["change_conditions"]["credential_delivery_authorization_required"],
            true
        );
    }

    #[test]
    fn guidance_layers_are_discoverable_and_updated_independently() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(schema()["guidance"]["layers"], json!(["core", "user"]));
        for kind in ["answer", "judge"] {
            for layer in ["core", "user"] {
                let before = guidance_show(&path, kind, layer).unwrap();
                assert_eq!(before["status"], "unconfigured");
                let config_revision = before["config_file_revision"].as_str().unwrap();
                let content = format!("{kind} {layer} private instructions");
                let preview = guidance_set(
                    &path,
                    kind,
                    layer,
                    config_revision,
                    "missing",
                    content.as_bytes(),
                    true,
                )
                .unwrap();
                assert_eq!(preview["saved"], false);
                assert!(!dir.path().join(conventional_guidance(kind, layer)).exists());
                guidance_set(
                    &path,
                    kind,
                    layer,
                    config_revision,
                    "missing",
                    content.as_bytes(),
                    false,
                )
                .unwrap();
                let after = guidance_show(&path, kind, layer).unwrap();
                assert_eq!(after["status"], "present");
                assert_eq!(after["layer"], layer);
                assert_eq!(after["content"], content);
                assert!(
                    guidance_set(
                        &path,
                        kind,
                        layer,
                        config_revision,
                        "missing",
                        b"stale",
                        false,
                    )
                    .is_err()
                );
            }
        }
        let loaded = Config::load(&path).unwrap();
        assert_eq!(
            &*loaded.capabilities.answer.model.core_guidance,
            "answer core private instructions"
        );
        assert_eq!(
            &*loaded.capabilities.answer.model.guidance,
            "answer user private instructions"
        );
        assert_eq!(
            &*loaded.capabilities.judge.model.core_guidance,
            "judge core private instructions"
        );
        assert_eq!(
            &*loaded.capabilities.judge.model.guidance,
            "judge user private instructions"
        );
        let current = guidance_show(&path, "answer", "core").unwrap();
        assert!(
            guidance_set(
                &path,
                "answer",
                "core",
                current["config_file_revision"].as_str().unwrap(),
                current["guidance_revision"].as_str().unwrap(),
                b" \n",
                false,
            )
            .is_err()
        );
        assert!(guidance_show(&path, "answer", "unknown").is_err());
    }

    #[test]
    fn answerloop_patch_and_schema_expose_optional_stage_fields_and_validate_guidance() {
        let schema = schema();
        let settings = schema["settings"].as_array().unwrap();
        let al = settings
            .iter()
            .find(|s| s["path"] == "capabilities.answer.preparation.answer_loop")
            .unwrap();
        assert_eq!(al["type"], "object|null");
        assert!(al["default"].is_null());
        assert_eq!(al["properties"]["pitch_count"]["maximum"], 8);
        let max_att = settings
            .iter()
            .find(|s| s["path"] == "capabilities.answer.preparation.max_attempts_per_work")
            .unwrap();
        assert_eq!(max_att["one_of"][0]["maximum"], 32);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let rubric = dir.path().join("rubric.md");
        fs::write(&rubric, "Compare mechanism, rigor, and constraint fit.").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&rubric, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let rev = file_revision(&path).unwrap();

        // Unknown field inside answer_loop fails closed.
        assert!(
            apply(
                &path,
                &rev,
                br#"{"capabilities":{"answer":{"preparation":{"answer_loop":{"bogus":true}}}}}"#,
                false,
            )
            .is_err()
        );
        // Valid enabled AnswerLoop patch with private rubric succeeds.
        apply(
            &path,
            &rev,
            br#"{"capabilities":{"answer":{"preparation":{"max_attempts_per_work":12,"answer_loop":{"enabled":true,"pitch_count":2,"max_sharpen_rounds":1,"rubric_file":"rubric.md"}}}}}"#,
            false,
        )
        .unwrap();
        let loaded = Config::load(&path).unwrap();
        assert!(loaded.effective_answer_loop().is_some());

        // Anti-exfiltration: rubric_file cannot target config.toml.
        let rev2 = file_revision(&path).unwrap();
        let err = apply(
            &path,
            &rev2,
            br#"{"capabilities":{"answer":{"preparation":{"answer_loop":{"rubric_file":"config.toml"}}}}}"#,
            false,
        )
        .unwrap_err();
        assert_eq!(error_code(&err), Some("admin_unsafe_target"));

        apply(
            &path,
            &rev2,
            br#"{"capabilities":{"answer":{"preparation":{"answer_loop":null}}}}"#,
            false,
        )
        .unwrap();
        let disabled = Config::load(&path).unwrap();
        assert!(disabled.effective_answer_loop().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn apply_rejects_reserved_admission_credential_target() {
        let Ok(home) = crate::store::account_home() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let rev = file_revision(&path).unwrap();
        let forbidden = home.join(".agmi-account-locks").join("deadbeef.admission");
        let patch = serde_json::to_vec(&json!({
            "network": {
                "credential_file": forbidden
            }
        }))
        .unwrap();
        let err = apply(&path, &rev, &patch, false).unwrap_err();
        assert_eq!(error_code(&err), Some("admin_unsafe_target"));
    }

    #[test]
    fn guidance_set_validates_all_aliased_roles_escapes_hardlinks_and_cas_atomicity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let shared = dir.path().join("shared.md");
        let initial = b"Shared guidance content for all aliased roles.";
        fs::write(&shared, initial).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        config.capabilities.answer.model.guidance_file = Some(PathBuf::from("shared.md"));
        config.capabilities.judge.model.core_guidance_file =
            Some(PathBuf::from("sub/../shared.md"));
        config.capabilities.answer.preparation.max_attempts_per_work =
            crate::config::CountLimit::Bounded(12);
        config.capabilities.answer.preparation.answer_loop =
            Some(crate::config::AnswerLoopConfig {
                enabled: true,
                pitch_count: 2,
                max_sharpen_rounds: 1,
                rubric_file: Some(PathBuf::from("shared.md")),
                ..crate::config::AnswerLoopConfig::default()
            });
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

        let show = guidance_show(&path, "answer", "user").unwrap();
        let cfg_rev = show["config_file_revision"].as_str().unwrap();
        let guid_rev = show["guidance_revision"].as_str().unwrap();

        assert!(
            guidance_set(&path, "answer", "user", cfg_rev, guid_rev, b" \n\t ", false).is_err()
        );
        assert_eq!(fs::read(&shared).unwrap(), initial);

        let oversized_stage = vec![b'a'; crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES + 1];
        assert!(
            guidance_set(
                &path,
                "answer",
                "user",
                cfg_rev,
                guid_rev,
                &oversized_stage,
                false
            )
            .is_err()
        );
        assert_eq!(fs::read(&shared).unwrap(), initial);

        let within_stage = vec![b'b'; crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES];
        assert!(
            guidance_set(
                &path,
                "answer",
                "user",
                cfg_rev,
                "wrong-revision",
                &within_stage,
                false
            )
            .is_err()
        );
        assert_eq!(fs::read(&shared).unwrap(), initial);

        guidance_set(
            &path,
            "answer",
            "user",
            cfg_rev,
            guid_rev,
            &within_stage,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&shared).unwrap(), within_stage);

        let show2 = guidance_show(&path, "answer", "user").unwrap();
        let cfg_rev2 = show2["config_file_revision"].as_str().unwrap();
        let guid_rev2 = show2["guidance_revision"].as_str().unwrap();
        let hardlink = dir.path().join("hardlink.md");
        fs::hard_link(&shared, &hardlink).unwrap();
        let err = guidance_set(
            &path, "answer", "user", cfg_rev2, guid_rev2, b"valid", false,
        )
        .unwrap_err();
        assert_eq!(error_code(&err), Some("admin_unsafe_file"));
        assert_eq!(fs::read(&shared).unwrap(), within_stage);
        fs::remove_file(&hardlink).unwrap();

        #[cfg(unix)]
        {
            let sym = dir.path().join("sym-rubric.md");
            std::os::unix::fs::symlink(&shared, &sym).unwrap();
            let mut sym_cfg = Config::parse_bytes(&path, &fs::read(&path).unwrap(), false).unwrap();
            sym_cfg
                .capabilities
                .answer
                .preparation
                .answer_loop
                .as_mut()
                .unwrap()
                .rubric_file = Some(PathBuf::from("sym-rubric.md"));
            fs::write(&path, toml::to_string(&sym_cfg).unwrap()).unwrap();
            let show3 = guidance_show(&path, "answer", "user").unwrap();
            let err = guidance_set(
                &path,
                "answer",
                "user",
                show3["config_file_revision"].as_str().unwrap(),
                show3["guidance_revision"].as_str().unwrap(),
                b"valid update",
                false,
            )
            .unwrap_err();
            assert_eq!(error_code(&err), Some("admin_unsafe_file"));
            assert_eq!(fs::read(&shared).unwrap(), within_stage);
        }
    }

    #[test]
    fn guidance_set_includes_bundled_answerloop_layers_and_propagates_sibling_read_failures() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let shared = dir.path().join("shared.md");
        let initial = b"Initial aliased answer guidance.";
        fs::write(&shared, initial).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut config = Config {
            state_dir: dir.path().join("state"),
            ..Config::default()
        };
        config.capabilities.answer.model.guidance_file = Some(PathBuf::from("shared.md"));
        config.capabilities.answer.model.core_guidance_file =
            Some(PathBuf::from("sub/../shared.md"));
        config.capabilities.answer.preparation.max_attempts_per_work =
            crate::config::CountLimit::Bounded(12);
        config.capabilities.answer.preparation.answer_loop =
            Some(crate::config::AnswerLoopConfig {
                enabled: true,
                pitch_count: 2,
                max_sharpen_rounds: 1,
                rubric_file: None,
                ..crate::config::AnswerLoopConfig::default()
            });
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

        let show = guidance_show(&path, "answer", "user").unwrap();
        let cfg_rev = show["config_file_revision"].as_str().unwrap();
        let guid_rev = show["guidance_revision"].as_str().unwrap();

        let payload = vec![1u8; 43_689];
        let err =
            guidance_set(&path, "answer", "user", cfg_rev, guid_rev, &payload, false).unwrap_err();
        assert_eq!(error_code(&err), Some("admin_validation"));
        assert_eq!(fs::read(&shared).unwrap(), initial);

        config
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_mut()
            .unwrap()
            .sharpen_guidance_file = Some(PathBuf::from("missing-sharpen.md"));
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let show2 = guidance_show(&path, "answer", "user").unwrap();
        let err_missing = guidance_set(
            &path,
            "answer",
            "user",
            show2["config_file_revision"].as_str().unwrap(),
            show2["guidance_revision"].as_str().unwrap(),
            b"Small valid update.",
            false,
        )
        .unwrap_err();
        assert_eq!(error_code(&err_missing), Some("admin_guidance_missing"));
        assert_eq!(fs::read(&shared).unwrap(), initial);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bad_sibling = dir.path().join("missing-sharpen.md");
            fs::write(&bad_sibling, b"world-readable sibling").unwrap();
            fs::set_permissions(&bad_sibling, fs::Permissions::from_mode(0o644)).unwrap();
            let err_perm = guidance_set(
                &path,
                "answer",
                "user",
                show2["config_file_revision"].as_str().unwrap(),
                show2["guidance_revision"].as_str().unwrap(),
                b"Small valid update.",
                false,
            )
            .unwrap_err();
            assert_eq!(error_code(&err_perm), Some("admin_unsafe_file"));
            assert_eq!(fs::read(&shared).unwrap(), initial);
        }
    }
}
