use crate::capability::LaneId;
use crate::config::{
    Config, LoadedOriginPolicy, OriginFallbackPolicy, resolve_path, validate_guidance_bytes,
};
pub use crate::net::{MINEPOA_MIRROR_ORIGIN, MINEPOA_PRIMARY_ORIGIN};
use crate::store::{AccountAdmissionGuard, AccountLock, Store, admin_identity_initialized};
use anyhow::Result;
use serde_json::{Value, json};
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
    OriginsFile,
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

pub fn revision_conflict_details(error: &anyhow::Error) -> Option<Value> {
    let conflict = error.downcast_ref::<RevisionConflict>()?;
    let (flag, revision_field, refresh) = match conflict.field {
        RevisionField::ConfigFile => ("--expected-revision", "file_revision", "config"),
        RevisionField::OriginsFile => (
            "--expected-origins-revision",
            "origins_file_revision",
            "config",
        ),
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
    crate::fs_util::sha256_hex(bytes)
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
            if metadata.uid() != crate::os::account::euid() || metadata.mode() & 0o022 != 0 {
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
            use std::os::fd::AsFd;
            let file_name = target.file_name().ok_or_else(unsafe_file)?;
            if crate::fs_util::dir_fd_is_reserved_system_namespace(self._file.as_fd(), file_name) {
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
    fn unlink_file(&self, target: &Path) -> Result<bool> {
        self.check_not_reserved(target)?;
        let target = absolute_target(target)?;
        #[cfg(unix)]
        {
            let file_name = target.file_name().ok_or_else(unsafe_file)?;
            match crate::os::files::unlink_in_dir(&self._file, file_name, false) {
                Ok(()) => {
                    self._file.sync_all().map_err(|_| io_error())?;
                    Ok(true)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(_) => Err(io_error()),
            }
        }
        #[cfg(not(unix))]
        {
            match fs::remove_file(&target) {
                Ok(()) => {
                    if let Some(parent) = target.parent() {
                        let _ = crate::fs_util::sync_directory(parent);
                    }
                    Ok(true)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(_) => Err(io_error()),
            }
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
            if crate::store::is_account_lock_held(&failure) {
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
    // Enforce symmetric cross-profile disjointness on every registered profile mutation (`W4-12`).
    if let Ok(home) = crate::profile::account_home() {
        crate::profile::verify_registered_config_disjoint_in_home(&home, &path, config)?;
    }
    if let Some(env_home) = dirs::home_dir()
        && crate::profile::account_home().ok().as_ref() != Some(&env_home)
    {
        crate::profile::verify_registered_config_disjoint_in_home(&env_home, &path, config)?;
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
        schedule["idle_extension_seconds"] = Value::Null;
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
        model["spool"] = Value::Null;
        value["capabilities"][lane]["preparation"]["max_uncertain_replacements_per_work"] =
            json!(1);
    }
    value["runtime"]["coalesce_discovery"] = Value::Null;
    value["identity"]["permit_ttl_seconds"] = Value::Null;
    value["capabilities"]["answer"]["preparation"]["answer_loop"] = Value::Null;
    value
}
fn patch_shape() -> Value {
    let mut shape = defaults();
    for lane in LaneId::ALL.map(LaneId::as_str) {
        shape["capabilities"][lane]["schedule"]["queued_job_polling"] =
            json!({"initial_seconds":1,"max_seconds":1});
    }
    let omp_shape = json!({"profile":null,"agent_dir":null,"provider_discovery_cwd":null,"env":[]});
    let spool_shape = json!({
        "dir": "~/.local/share/agmi/spool",
        "webhook_url": null,
        "webhook_secret_file": null,
        "webhook_retry_seconds": 75,
        "webhook_max_attempts": 2,
        "context_isolation": "isolated",
        "tool_isolation": "disabled",
        "credential_separation": "os_enforced"
    });
    for lane in crate::capability::DESCRIPTORS
        .iter()
        .filter(|descriptor| descriptor.model_task.is_some())
        .map(|descriptor| descriptor.id.as_str())
    {
        shape["capabilities"][lane]["model"]["omp"] = omp_shape.clone();
        shape["capabilities"][lane]["model"]["spool"] = spool_shape.clone();
    }
    let stage_model_shape = json!({
        "harness":"hermes",
        "executable":"hermes",
        "provider": null,
        "model":"",
        "reasoning":"",
        "hermes_api_url":"",
        "omp": omp_shape,
        "spool": spool_shape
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
                || path.ends_with(".model.spool")
                || path == "capabilities.answer.preparation.answer_loop" =>
        {
            "object|null"
        }
        Value::Null if path == "runtime.coalesce_discovery" => "boolean|null",
        Value::Null
            if path.ends_with(".schedule.discovery_retry_seconds")
                || path.ends_with(".schedule.discovery_backoff_max_seconds")
                || path.ends_with(".schedule.idle_extension_seconds")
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
        json!(["hermes", "openclaw", "omp", "spool"])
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
    if path == "runtime.coalesce_discovery" {
        setting["description"] = json!(
            "Coalesce simultaneous ordinary background /challenge discovery across eligible Answer and Mine lanes into one physical GET when their identity, origin, authority, and read_http_seconds contracts match, with phase-locked cadence when poll/max_age/jitter and effective idle_extension_seconds also match (defaults to true when omitted; hot-reloaded on next planning turn)."
        );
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
            "Maximum discovery evidence age from original read completion, independent of HTTP deadlines. Targeted revalidation clamps to half this age; ordinary background discovery starts at up to half this age plus bounded deterministic spread within nominal freshness headroom; retry floors still apply."
        );
    }
    if path.ends_with(".schedule.idle_extension_seconds") {
        setting["minimum"] = json!(0);
        setting["maximum"] = json!(crate::decision::pacing::MAX_IDLE_EXTENSION_SECONDS);
        setting["description"] = json!(
            "Optional bounded idle extension (0..=15s, defaults to 15 when omitted) added to ordinary background discovery only after positive completion proof and within nominal freshness headroom; set to 0 to disable live via hot-reload."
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
    if path.ends_with(".model.spool") {
        setting["properties"] = json!({
            "dir":{"type":"string","default":"~/.local/share/agmi/spool"},
            "webhook_url":{"type":["string","null"]},
            "webhook_secret_file":{"type":["string","null"]},
            "webhook_retry_seconds":{"type":"integer","minimum":1,"maximum":3600,"default":75},
            "webhook_max_attempts":{"type":"integer","minimum":1,"maximum":10,"default":2},
            "context_isolation":{"type":"string","enum":["isolated","procedural"],"default":"isolated"},
            "tool_isolation":{"type":"string","enum":["disabled","transport_only","none"],"default":"disabled"},
            "credential_separation":{"type":"string","enum":["os_enforced","none"],"default":"os_enforced"}
        });
        setting["constraint"] = json!(
            "dir must reside on persistent local storage (never /tmp, /var/tmp, /dev/shm, tmpfs, or network FS). Setting webhook_url requires HTTPS and a private 0600 webhook_secret_file (32..=4096 bytes)."
        );
        setting["description"] = json!(
            "Spool-only configuration for async/hosted agents bridged through a persistent local POSIX spool directory and optional signed HTTPS webhook notification."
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
        "origin_policy":{
            "companion_path":"<config>.origins.toml",
            "companion_path_rule":"Append `.origins.toml` to the selected configuration file path (never inline in config.toml).",
            "fields":{
                "base_url":{"type":"string","required":true,"constraint":"Must canonically equal network.base_url."},
                "chain":{"type":"string","required":true,"constraint":"Must exactly match network.chain."},
                "fallback_origins":{"type":"array<string>","default":[],"min_items":0,"max_items":crate::net::origins::MAX_FALLBACK_ORIGINS,"constraint":"0..=3 distinct, explicitly trusted alternate origins without paths, credentials, query, or fragment."},
                "max_attempts":{"type":"integer|null","default":null,"derived_default":"min(N + 1, 5) where N = 1 + fallback_origins.len()","constraint":"N..=min(N + 1, 5); extra attempt is reserved exclusively for eligible stale pooled socket recovery."},
                "connect_timeout_seconds":{"type":"integer","default":crate::net::origins::DEFAULT_CONNECT_TIMEOUT_SECONDS,"minimum":crate::net::origins::MIN_CONNECT_TIMEOUT_SECONDS,"maximum":crate::net::origins::MAX_CONNECT_TIMEOUT_SECONDS},
                "read_attempt_seconds":{"type":"integer","default":crate::net::origins::DEFAULT_READ_ATTEMPT_SECONDS,"minimum":crate::net::origins::MIN_READ_ATTEMPT_SECONDS,"maximum":crate::net::origins::MAX_READ_ATTEMPT_SECONDS},
                "sticky_seconds":{"type":"integer","default":crate::net::origins::DEFAULT_STICKY_SECONDS,"minimum":0,"maximum":crate::net::origins::MAX_STICKY_SECONDS,"constraint":"0 disables sticky alternate preference."}
            },
            "trust_requirement":"Every fallback origin must already be explicitly authorized in network.trusted_origins. HTTPS plans cannot downgrade to HTTP; loopback HTTP is permitted only within an entirely loopback test fixture.",
            "backend_equivalence_warning":"Configuring a fallback origin asserts that it serves the same canonical backend, account, job, receipt, and rate-limit authority. Authorizing an origin in network.trusted_origins alone does not assert equivalence or activate failover.",
            "missing_file_semantics":"A missing <config>.origins.toml companion or an empty fallback_origins list selects legacy primary-only transport behavior.",
            "rollback_behavior":"Omit runtime.coalesce_discovery and capabilities.<lane>.schedule.idle_extension_seconds for N-1 config compatibility; clear explicit overrides via JSON null before downgrading. N-1 supports the origins companion. Releases predating companion support use network.base_url only.",
            "patch_command":"agmi config apply --origins --expected-revision <file_revision> --expected-origins-revision <origins_file_revision|missing> (JSON null removes the companion)",
            "minepoa_mirror_command":"agmi config apply --minepoa-mirror enable|disable --expected-revision <file_revision> --expected-origins-revision <origins_file_revision|missing> (shipped MinePOA profile only)"
        },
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
fn check_companion_target_safe(
    config: &Config,
    config_path: &Path,
    companion_path: &Path,
) -> Result<()> {
    crate::config::ensure_companion_target_safe(config, config_path, companion_path).map_err(|_| {
        error(
            "admin_unsafe_target",
            "Origin fallback companion cannot target configuration, credentials, guidance, registration evidence, durable state, symlinks, or reserved system namespaces.",
        )
    })
}

pub fn show(path: &Path) -> Result<Value> {
    let source_path = path;
    let path = absolute_target(path)?;
    let _lock = DirectoryLock::acquire_shared(&path, true)?;
    let bytes = config_bytes(&path)?;
    let config = parse(source_path, &bytes)?;
    let revision = config.optional_revision().map_err(|_| invalid())?;
    let companion = crate::fs_util::origins_companion_path(&path);
    check_companion_target_safe(&config, &path, &companion)?;
    let loaded = config.load_origin_policy(&path)?;
    let mut out = json!({"config":config,"file_revision":digest(&bytes),
        "revision":revision,"effective_revision":revision,
        "origins_file_revision":loaded.file_revision,
        "origin_policy":loaded.read_summary_json(true),
        "guidance_validation":"not_loaded",
        "guidance_assessment":"not_checked_by_config_show",
        "guidance_note":"Guidance was not read by config show. Use config check to validate saved guidance; runtime application is unverified.",
        "configuration_state":"desired_saved","runtime_application":"unverified","fence_acknowledged":false});
    if loaded.multi_origin_trust_without_companion {
        out["warnings"] = json!(["multi_origin_trust_without_companion"]);
    }
    Ok(out)
}
pub fn check(path: &Path) -> Result<Value> {
    let (config, file_revision) = Config::load_with_file_revision(path)?;
    let effective_revision = config.revision()?;
    let loaded = config.load_origin_policy(path)?;
    let mut out = json!({
        "valid": true,
        "file_revision": file_revision,
        "revision": effective_revision,
        "effective_revision": effective_revision,
        "origins_file_revision": loaded.file_revision,
        "origin_policy": loaded.read_summary_json(true),
        "network_verified": false,
        "auth_verified": false,
    });
    if loaded.multi_origin_trust_without_companion {
        out["warnings"] = json!(["multi_origin_trust_without_companion"]);
    }
    Ok(out)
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
    // Serialize concurrent registered-profile mutations so disjointness cannot race (`W4-12`).
    let mut _profile_ns_lock = None;
    if !dry_run {
        if let Ok(acct_home) = crate::profile::account_home()
            && crate::profile::registered_profile_for_config_in_home(&acct_home, &path)
                .ok()
                .flatten()
                .is_some()
        {
            _profile_ns_lock = Some(crate::profile::ProfileNamespaceLock::acquire(&acct_home)?);
        } else if let Some(env_home) = dirs::home_dir()
            && crate::profile::registered_profile_for_config_in_home(&env_home, &path)
                .ok()
                .flatten()
                .is_some()
        {
            _profile_ns_lock = Some(crate::profile::ProfileNamespaceLock::acquire(&env_home)?);
        }
    }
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
    let companion = crate::fs_util::origins_companion_path(&path);
    check_companion_target_safe(&old, &path, &companion)?;
    check_companion_target_safe(&candidate, &path, &companion)?;
    lock.check_not_reserved(&companion)?;
    if let Some(companion_bytes) = read_optional(&companion, false)? {
        let companion_invalid = || {
            error(
                "admin_validation",
                "Existing .origins.toml companion is invalid or incompatible with this configuration; update or remove it with `agmi config apply --origins` first.",
            )
        };
        let policy =
            OriginFallbackPolicy::parse_bytes(&companion_bytes).map_err(|_| companion_invalid())?;
        policy
            .validate_against(&candidate.network)
            .map_err(|_| companion_invalid())?;
    }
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
        "note":if dry_run { "Validated a configuration snapshot only; no changes or lane fence applied." }
            else { "Saved desired configuration only, not a lane admission fence. Runtime status reports the effective loaded revision." }}),
    )
}

fn origins_patch_shape() -> Value {
    json!({
        "base_url": "",
        "chain": "",
        "fallback_origins": [],
        "max_attempts": null,
        "connect_timeout_seconds": crate::net::origins::DEFAULT_CONNECT_TIMEOUT_SECONDS,
        "read_attempt_seconds": crate::net::origins::DEFAULT_READ_ATTEMPT_SECONDS,
        "sticky_seconds": crate::net::origins::DEFAULT_STICKY_SECONDS,
    })
}

fn same_origin(raw: &str, canonical: &str) -> bool {
    reqwest::Url::parse(raw)
        .ok()
        .is_some_and(|url| url.origin().ascii_serialization() == canonical)
}

fn serialize_origin_policy(
    policy: &OriginFallbackPolicy,
    network: &crate::config::NetworkConfig,
) -> Result<Vec<u8>> {
    policy.validate_against(network).map_err(|_| invalid())?;
    let bytes = toml::to_string_pretty(policy)
        .map_err(|_| invalid())?
        .into_bytes();
    check_input(&bytes)?;
    let roundtrip = OriginFallbackPolicy::parse_bytes(&bytes).map_err(|_| invalid())?;
    roundtrip.validate_against(network).map_err(|_| invalid())?;
    Ok(bytes)
}

pub fn apply_origins(
    config_path: &Path,
    patch_bytes: &[u8],
    expected_config_revision: &str,
    expected_origins_revision: &str,
    dry_run: bool,
) -> Result<Value> {
    apply_origins_with_guard(
        config_path,
        patch_bytes,
        expected_config_revision,
        expected_origins_revision,
        dry_run,
        None,
    )
}

pub fn apply_origins_with_guard(
    config_path: &Path,
    patch_bytes: &[u8],
    expected_config_revision: &str,
    expected_origins_revision: &str,
    dry_run: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    check_input(patch_bytes)?;
    let patch: Value = serde_json::from_slice(patch_bytes).map_err(|_| invalid())?;
    if !patch.is_null() {
        if !patch.is_object() {
            return Err(invalid());
        }
        validate_patch(&patch, &origins_patch_shape(), 0)?;
    }
    let source_path = config_path;
    let path = absolute_target(config_path)?;
    let companion = crate::fs_util::origins_companion_path(&path);
    let lock = DirectoryLock::acquire(&path, true)?;
    let config_raw = config_bytes(&path)?;
    let current_config_rev = check_revision(
        expected_config_revision,
        digest(&config_raw),
        RevisionField::ConfigFile,
        None,
    )?;
    let config = parse(source_path, &config_raw)?;
    mutation_fence(&config)?;
    check_companion_target_safe(&config, &path, &companion)?;
    lock.check_not_reserved(&companion)?;
    let old_companion_bytes = read_optional(&companion, false)?;
    let old_origins_rev = old_companion_bytes
        .as_deref()
        .map(digest)
        .unwrap_or_else(|| "missing".into());
    let old_origins_rev = check_revision(
        expected_origins_revision,
        old_origins_rev,
        RevisionField::OriginsFile,
        None,
    )?;
    let _identity = identity_guard(&config, &config, dry_run)?;
    mutation_fence(&config)?;
    lock.check_not_reserved(&companion)?;

    let (next_bytes, changed) = if patch.is_null() {
        let existed = old_companion_bytes.is_some();
        (None, existed)
    } else {
        let mut base = match &old_companion_bytes {
            Some(bytes) => raw_config(bytes)?,
            None => json!({}),
        };
        merge(&mut base, patch);
        let policy: OriginFallbackPolicy = serde_json::from_value(base).map_err(|_| invalid())?;
        let encoded = serialize_origin_policy(&policy, &config.network)?;
        let changed = old_companion_bytes.as_deref() != Some(encoded.as_slice());
        (Some(encoded), changed)
    };

    let candidate_loaded =
        LoadedOriginPolicy::from_optional_bytes(&config, &path, next_bytes.as_deref())
            .map_err(|_| invalid())?;
    let candidate_origins_rev = candidate_loaded.file_revision.clone();

    if !dry_run && changed {
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        match &next_bytes {
            Some(bytes) => lock.persist_file(&companion, bytes)?,
            None => {
                lock.unlink_file(&companion)?;
            }
        }
    }

    Ok(json!({
        "saved": !dry_run,
        "dry_run": dry_run,
        "changed": changed,
        "file_revision": current_config_rev,
        "origins_file_revision": if dry_run { &old_origins_rev } else { &candidate_origins_rev },
        "previous_origins_file_revision": old_origins_rev,
        "candidate_origins_file_revision": candidate_origins_rev,
        "origin_policy": candidate_loaded.read_summary_json(true),
        "runtime_applied": Value::Null,
        "runtime_application": "unverified",
        "fence_acknowledged": false,
        "note": if dry_run { "Validated an origin fallback policy snapshot only; no changes or lane fence applied." }
            else { "Saved desired origin fallback policy only, not a lane admission fence. Runtime status reports the effective loaded policy revision." },
    }))
}

pub fn apply_minepoa_mirror(
    config_path: &Path,
    enable: bool,
    expected_config_revision: &str,
    expected_origins_revision: &str,
    dry_run: bool,
) -> Result<Value> {
    apply_minepoa_mirror_with_guard(
        config_path,
        enable,
        expected_config_revision,
        expected_origins_revision,
        dry_run,
        None,
    )
}

pub fn apply_minepoa_mirror_with_guard(
    config_path: &Path,
    enable: bool,
    expected_config_revision: &str,
    expected_origins_revision: &str,
    dry_run: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let source_path = config_path;
    let path = absolute_target(config_path)?;
    let companion = crate::fs_util::origins_companion_path(&path);
    let lock = DirectoryLock::acquire(&path, true)?;
    let old_config_bytes = config_bytes(&path)?;
    let old_config_rev = check_revision(
        expected_config_revision,
        digest(&old_config_bytes),
        RevisionField::ConfigFile,
        None,
    )?;
    let old_config = parse(source_path, &old_config_bytes)?;
    mutation_fence(&old_config)?;
    if !old_config.network.is_shipped_minepoa() {
        return Err(error(
            "admin_validation",
            "MinePOA mirror toggle requires the shipped MinePOA network profile (https://minepoa.com, poa-mainnet-1, default API routes); use `agmi config apply --origins` for custom profiles.",
        ));
    }
    check_companion_target_safe(&old_config, &path, &companion)?;
    lock.check_not_reserved(&companion)?;
    let old_companion_bytes = read_optional(&companion, false)?;
    let old_origins_rev = old_companion_bytes
        .as_deref()
        .map(digest)
        .unwrap_or_else(|| "missing".into());
    let old_origins_rev = check_revision(
        expected_origins_revision,
        old_origins_rev,
        RevisionField::OriginsFile,
        None,
    )?;

    let (
        next_config_bytes,
        candidate_config,
        config_changed,
        next_companion_bytes,
        companion_changed,
    ) = if enable {
        let (next_cfg_bytes, mut candidate_cfg, cfg_changed) =
            if old_config.network.trusts_origin(MINEPOA_MIRROR_ORIGIN) {
                (None, old_config.clone(), false)
            } else {
                let mut trusted = old_config.network.trusted_origins.clone();
                if !trusted
                    .iter()
                    .any(|o| same_origin(o, MINEPOA_PRIMARY_ORIGIN))
                {
                    trusted.insert(0, MINEPOA_PRIMARY_ORIGIN.into());
                }
                trusted.push(MINEPOA_MIRROR_ORIGIN.into());
                let mut raw = raw_config(&old_config_bytes)?;
                merge(&mut raw, json!({"network": {"trusted_origins": trusted}}));
                let encoded = encode(raw)?;
                let parsed = parse(source_path, &encoded)?;
                let changed = encoded != old_config_bytes;
                (Some(encoded), parsed, changed)
            };
        if cfg_changed {
            validate_complete(&path, &mut candidate_cfg)?;
        }
        let policy = match &old_companion_bytes {
            Some(bytes) => {
                let mut existing =
                    OriginFallbackPolicy::parse_bytes(bytes).map_err(|_| invalid())?;
                if !existing
                    .fallback_origins
                    .iter()
                    .any(|o| same_origin(o, MINEPOA_MIRROR_ORIGIN))
                {
                    existing.fallback_origins.push(MINEPOA_MIRROR_ORIGIN.into());
                    let n = u8::try_from(1 + existing.fallback_origins.len()).unwrap_or(1);
                    if let Some(attempts) = existing.max_attempts
                        && attempts < n
                    {
                        existing.max_attempts = Some(n);
                    }
                }
                existing
            }
            None => OriginFallbackPolicy::minepoa_default(),
        };
        let encoded_companion = serialize_origin_policy(&policy, &candidate_cfg.network)?;
        let comp_changed = old_companion_bytes.as_deref() != Some(encoded_companion.as_slice());
        (
            next_cfg_bytes,
            candidate_cfg,
            cfg_changed,
            Some(encoded_companion),
            comp_changed,
        )
    } else {
        let (next_cfg_bytes, mut candidate_cfg, cfg_changed) =
            if old_config.network.trusts_origin(MINEPOA_MIRROR_ORIGIN) {
                let trusted: Vec<String> = old_config
                    .network
                    .trusted_origins
                    .iter()
                    .filter(|o| !same_origin(o, MINEPOA_MIRROR_ORIGIN))
                    .cloned()
                    .collect();
                let mut raw = raw_config(&old_config_bytes)?;
                merge(&mut raw, json!({"network": {"trusted_origins": trusted}}));
                let encoded = encode(raw)?;
                let parsed = parse(source_path, &encoded)?;
                let changed = encoded != old_config_bytes;
                (Some(encoded), parsed, changed)
            } else {
                (None, old_config.clone(), false)
            };
        if cfg_changed {
            validate_complete(&path, &mut candidate_cfg)?;
        }
        let (next_comp, comp_changed) = match &old_companion_bytes {
            Some(bytes) => {
                let mut existing =
                    OriginFallbackPolicy::parse_bytes(bytes).map_err(|_| invalid())?;
                let before_len = existing.fallback_origins.len();
                existing
                    .fallback_origins
                    .retain(|o| !same_origin(o, MINEPOA_MIRROR_ORIGIN));
                if existing.fallback_origins.len() != before_len {
                    if existing.fallback_origins.is_empty() {
                        (None, true)
                    } else {
                        let n = u8::try_from(1 + existing.fallback_origins.len()).unwrap_or(1);
                        let max_allowed = n
                            .saturating_add(1)
                            .min(crate::net::origins::MAX_ATTEMPTS_CAP);
                        if let Some(attempts) = existing.max_attempts
                            && attempts > max_allowed
                        {
                            existing.max_attempts = Some(max_allowed);
                        }
                        let encoded = serialize_origin_policy(&existing, &candidate_cfg.network)?;
                        let changed = encoded.as_slice() != bytes.as_slice();
                        (Some(encoded), changed)
                    }
                } else {
                    existing
                        .validate_against(&candidate_cfg.network)
                        .map_err(|_| invalid())?;
                    (Some(bytes.clone()), false)
                }
            }
            None => (None, false),
        };
        (
            next_cfg_bytes,
            candidate_cfg,
            cfg_changed,
            next_comp,
            comp_changed,
        )
    };

    let _identity = identity_guard(&old_config, &candidate_config, dry_run)?;
    mutation_fence(&old_config)?;
    mutation_fence(&candidate_config)?;
    lock.check_not_reserved(&path)?;
    check_companion_target_safe(&candidate_config, &path, &companion)?;
    lock.check_not_reserved(&companion)?;

    let candidate_loaded = LoadedOriginPolicy::from_optional_bytes(
        &candidate_config,
        &path,
        next_companion_bytes.as_deref(),
    )
    .map_err(|_| invalid())?;
    let candidate_config_rev = next_config_bytes
        .as_deref()
        .map(digest)
        .unwrap_or_else(|| old_config_rev.clone());
    let candidate_origins_rev = candidate_loaded.file_revision.clone();
    let changed = config_changed || companion_changed;

    if !dry_run && changed {
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        if enable {
            if config_changed && let Some(bytes) = &next_config_bytes {
                lock.persist_file(&path, bytes)?;
            }
            if companion_changed && let Some(bytes) = &next_companion_bytes {
                lock.persist_file(&companion, bytes)?;
            }
        } else {
            if companion_changed {
                match &next_companion_bytes {
                    Some(bytes) => lock.persist_file(&companion, bytes)?,
                    None => {
                        lock.unlink_file(&companion)?;
                    }
                }
            }
            if config_changed && let Some(bytes) = &next_config_bytes {
                lock.persist_file(&path, bytes)?;
            }
        }
    }

    Ok(json!({
        "action": if enable { "enable" } else { "disable" },
        "saved": !dry_run,
        "dry_run": dry_run,
        "changed": changed,
        "config_changed": config_changed,
        "origins_changed": companion_changed,
        "file_revision": if dry_run { &old_config_rev } else { &candidate_config_rev },
        "previous_file_revision": old_config_rev,
        "candidate_file_revision": candidate_config_rev,
        "origins_file_revision": if dry_run { &old_origins_rev } else { &candidate_origins_rev },
        "previous_origins_file_revision": old_origins_rev,
        "candidate_origins_file_revision": candidate_origins_rev,
        "origin_policy": candidate_loaded.read_summary_json(true),
        "runtime_applied": Value::Null,
        "runtime_application": "unverified",
        "fence_acknowledged": false,
        "note": if dry_run { "Validated a MinePOA mirror policy snapshot only; no changes or lane fence applied." }
            else { "Saved desired MinePOA mirror policy only, not a lane admission fence. Runtime status reports the effective loaded policy revision." },
    }))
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
pub struct GuidanceSetRequest<'a> {
    pub path: &'a Path,
    pub kind: &'a str,
    pub layer: &'a str,
    pub expected_config_revision: &'a str,
    pub expected_guidance_revision: &'a str,
    pub content_bytes: &'a [u8],
    pub dry_run: bool,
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
        GuidanceSetRequest {
            path,
            kind,
            layer,
            expected_config_revision,
            expected_guidance_revision,
            content_bytes,
            dry_run,
        },
        None,
    )
}

pub fn guidance_set_with_guard(
    request: GuidanceSetRequest<'_>,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let GuidanceSetRequest {
        path,
        kind,
        layer,
        expected_config_revision,
        expected_guidance_revision,
        content_bytes,
        dry_run,
    } = request;
    check_input(content_bytes)?;
    let content = validate_guidance_bytes(content_bytes).map_err(|_| invalid())?;
    let field = guidance_field(layer)?;
    if layer == "core" && content.trim().is_empty() {
        return Err(invalid());
    }
    let source_path = path;
    let path = absolute_target(path)?;
    // Serialize concurrent registered-profile mutations so disjointness cannot race (`W4-12`).
    let mut _profile_ns_lock = None;
    if !dry_run {
        if let Ok(acct_home) = crate::profile::account_home()
            && crate::profile::registered_profile_for_config_in_home(&acct_home, &path)
                .ok()
                .flatten()
                .is_some()
        {
            _profile_ns_lock = Some(crate::profile::ProfileNamespaceLock::acquire(&acct_home)?);
        } else if let Some(env_home) = dirs::home_dir()
            && crate::profile::registered_profile_for_config_in_home(&env_home, &path)
                .ok()
                .flatten()
                .is_some()
        {
            _profile_ns_lock = Some(crate::profile::ProfileNamespaceLock::acquire(&env_home)?);
        }
    }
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
        "note":if dry_run { "Validated a private guidance snapshot only; no changes applied." }
            else { "Private guidance saved locally only; runtime status reports the effective loaded revision." }}),
    )
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
