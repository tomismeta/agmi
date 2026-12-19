use super::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

const SUBDIRS: [&str; 8] = [
    ".tmp",
    "slots",
    "waiters",
    "index",
    "requests",
    "claims",
    "responses",
    "tombstones",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimSelector {
    Id(String),
    Next { task: Option<SpoolTask> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListItem {
    pub request_id: String,
    pub task: SpoolTask,
    pub state: String,
    pub expires_unix_ms: u64,
    pub claim_deadline_unix_ms: u64,
    pub remaining_ms: u64,
    pub payload_bytes: u32,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReport {
    pub active_claimed: usize,
    pub slots: u32,
    pub requests: Vec<ListItem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollReport {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<SpoolTask>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_ms: Option<u64>,
    pub stuck_claims: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimReport {
    pub request_id: String,
    pub task: SpoolTask,
    pub expires_unix_ms: u64,
    pub remaining_ms: u64,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    pub terminalized_responses: usize,
    pub terminalized_voids: usize,
    pub voided_unclaimed: usize,
    pub expired_abandoned: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub pruned_ids: usize,
    pub pruned_tmp: usize,
    pub retained_tombstones: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpoolDrainProbe {
    pub active_requests: usize,
    pub held_slots: usize,
    pub corrupt_entries: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub spool_id: String,
    pub format_version: u32,
    pub profile_digest: String,
    pub slots: u32,
    pub slot_on_timeout: SlotOnTimeout,
    pub context_isolation: ContextIsolation,
    pub tool_isolation: ToolIsolation,
    pub credential_separation: CredentialSeparation,
    pub min_budget_seconds: u64,
    pub min_claim_seconds: u64,
    pub active_requests: usize,
    pub active_claims: usize,
    pub stuck_claims: usize,
    pub corrupt_entries: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub oldest_unclaimed_age_s: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_webhook_status: Option<Value>,
}

/// Held from preflight continuously across Pending and SQLite launch commit
/// until `requests/<id>.json` is durably published and `fsync`'d (or drop/abort).
#[derive(Debug)]
pub struct PreflightSlotGuard {
    _file: File,
}

/// Held by the waiting `agmi` process from `publish_request` until completion or exit.
/// Released immediately by the kernel on `SIGKILL`, OOM, crash, or reboot.
#[derive(Debug)]
pub struct WaiterGuard {
    request_id: String,
    _file: File,
}

impl WaiterGuard {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}

#[derive(Debug)]
enum PublishError {
    AlreadyExists,
    NotCreated(io::Error),
    DirSyncFailed(io::Error),
}

struct MetaLockGuard {
    _file: File,
}

pub struct SpoolDir {
    path: PathBuf,
    root: File,
    lock_identity: (u64, u64),
    dev: u64,
    tmp: File,
    slots: File,
    waiters: File,
    index: File,
    requests: File,
    claims: File,
    responses: File,
    tombstones: File,
    meta: SpoolMeta,
}

pub fn is_protected_worker_path(path: &Path, spool_root: Option<&Path>) -> bool {
    let resolved = crate::fs_util::canonicalize_existing_prefix(path);
    if crate::fs_util::is_reserved_system_namespace(path)
        || crate::fs_util::is_reserved_system_namespace(&resolved)
    {
        return true;
    }
    if let Some(root) = spool_root {
        let canon_root = crate::fs_util::canonicalize_existing_prefix(root);
        if resolved == canon_root || resolved.starts_with(&canon_root) {
            return true;
        }
    }
    for candidate in [path, resolved.as_path()] {
        let Some(name) = candidate.file_name() else {
            continue;
        };
        let lower = name.to_string_lossy().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "config.toml"
                | "credential"
                | "registration.json"
                | "network.toml"
                | "spool.json"
                | "webhook.secret"
                | "state.sqlite3"
                | "state.sqlite3-wal"
                | "state.sqlite3-shm"
                | "state.sqlite3-journal"
                | "core-guidance.md"
                | "user-guidance.md"
        ) || lower.ends_with(".origins.toml")
            || lower.ends_with(".binding")
            || lower.ends_with(".sqlite3")
            || lower.ends_with(".sqlite3-wal")
            || lower.ends_with(".sqlite3-shm")
            || lower.ends_with(".sqlite3-journal")
            || lower.ends_with(".rebind-intent")
            || lower.ends_with(".lock")
        {
            return true;
        }
    }
    false
}

pub fn reject_ephemeral_path(path: &Path, check_tmpdir_env: bool) -> SpoolResult<()> {
    let abs = expand_spool_dir(path)?;
    let resolved = crate::fs_util::canonicalize_existing_prefix(&abs);
    if resolved
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(SpoolError::invalid(
            "spool_invalid_path",
            format!(
                "spool directory '{}' could not be safely resolved",
                abs.display()
            ),
        ));
    }
    let candidates = [&abs, &resolved];
    for forbidden in [
        Path::new("/tmp"),
        Path::new("/private/tmp"),
        Path::new("/var/tmp"),
        Path::new("/private/var/tmp"),
        Path::new("/dev/shm"),
    ] {
        for candidate in candidates {
            if candidate == forbidden || candidate.starts_with(forbidden) {
                return Err(SpoolError::invalid(
                    "spool_ephemeral_path",
                    format!(
                        "spool directory '{}' must be on persistent local storage (never {})",
                        abs.display(),
                        forbidden.display()
                    ),
                ));
            }
        }
    }
    if check_tmpdir_env
        && let Some(tmpdir) = std::env::var_os("TMPDIR")
        && !tmpdir.is_empty()
    {
        let td = PathBuf::from(tmpdir);
        let td_abs = std::path::absolute(&td).unwrap_or(td);
        let td_resolved = crate::fs_util::canonicalize_existing_prefix(&td_abs);
        for candidate in candidates {
            if candidate == &td_abs
                || candidate.starts_with(&td_abs)
                || candidate == &td_resolved
                || candidate.starts_with(&td_resolved)
            {
                return Err(SpoolError::invalid(
                    "spool_ephemeral_path",
                    format!(
                        "spool directory '{}' must not reside inside TMPDIR ({})",
                        abs.display(),
                        td_abs.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Passive, lock-free lookup of `(spool_id, profile_digest)` from an initialized
/// `spool.json`, used to bind spool identity into `producer_revision` without
/// failing when a spool directory has not yet been initialized.
#[cfg(unix)]
pub fn read_spool_identity_if_present(path: &Path) -> Option<(String, String)> {
    let abs = expand_spool_dir(path).ok()?;
    let root = crate::os::files::open_dir_nofollow(&abs).ok()?;
    let bytes = read_bounded_in_dir(&root, "spool.json", 64 * 1024).ok()?;
    let meta: SpoolMeta = decode_unique_json(&bytes).ok()?;
    meta.validate().ok()?;
    Some((meta.spool_id, meta.profile_digest))
}

#[cfg(not(unix))]
pub fn read_spool_identity_if_present(_path: &Path) -> Option<(String, String)> {
    None
}

#[cfg(unix)]
pub fn init_spool(path: &Path, settings: InitSettings) -> SpoolResult<SpoolMeta> {
    init_spool_inner(path, settings, true)
}

#[cfg(all(unix, test))]
pub(crate) fn init_spool_for_test(path: &Path, settings: InitSettings) -> SpoolResult<SpoolMeta> {
    init_spool_inner(path, settings, false)
}

#[cfg(unix)]
fn init_spool_inner(
    path: &Path,
    settings: InitSettings,
    enforce_env_and_fs: bool,
) -> SpoolResult<SpoolMeta> {
    let abs = expand_spool_dir(path)?;
    reject_ephemeral_path(&abs, enforce_env_and_fs)?;
    settings.validate()?;

    if let Some(parent) = abs.parent()
        && !parent.as_os_str().is_empty()
    {
        create_missing_parents_private(parent).map_err(|e| {
            SpoolError::internal(
                "spool_init_failed",
                format!("cannot create parent directory: {e}"),
            )
        })?;
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(&abs) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(SpoolError::internal(
                "spool_init_failed",
                format!("cannot create spool dir '{}': {e}", abs.display()),
            ));
        }
    }

    let root = crate::os::files::open_dir_nofollow(&abs).map_err(|e| {
        SpoolError::internal(
            "spool_open_failed",
            format!("cannot open spool dir '{}' safely: {e}", abs.display()),
        )
    })?;
    crate::os::files::fchmod_fd(&root, 0o700).map_err(|e| {
        SpoolError::internal("spool_init_failed", format!("fchmod spool root: {e}"))
    })?;
    if enforce_env_and_fs && !check_local_persistent_fs(&root)? {
        return Err(SpoolError::invalid(
            "spool_unsupported_fs",
            "spool directory must reside on a local persistent filesystem (ext4/xfs/btrfs/apfs)",
        ));
    }

    let (root_dev, _) = crate::os::files::fstat_identity(root.as_fd())
        .map_err(|e| SpoolError::internal("spool_init_failed", format!("fstat root: {e}")))?;

    for sub in SUBDIRS {
        match crate::os::files::mkdirat_mode(&root, OsStr::new(sub), 0o700) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(SpoolError::internal(
                    "spool_init_failed",
                    format!("mkdirat {sub}: {e}"),
                ));
            }
        }
        let sub_fd = crate::os::files::openat_dir_nofollow(&root, OsStr::new(sub))
            .map_err(|e| SpoolError::internal("spool_init_failed", format!("openat {sub}: {e}")))?;
        crate::os::files::fchmod_fd(&sub_fd, 0o700)
            .map_err(|e| SpoolError::internal("spool_init_failed", format!("fchmod {sub}: {e}")))?;
        let (sub_dev, _) = crate::os::files::fstat_identity(sub_fd.as_fd())
            .map_err(|e| SpoolError::internal("spool_init_failed", format!("fstat {sub}: {e}")))?;
        if sub_dev != root_dev {
            return Err(SpoolError::invalid(
                "spool_cross_device",
                format!("spool subdirectory '{sub}' is on a different filesystem"),
            ));
        }
    }

    let lock_file = crate::os::files::openat_rdwr_nofollow(&root, OsStr::new(".lock"), Some(0o600))
        .map_err(|e| SpoolError::internal("spool_init_failed", format!("open .lock: {e}")))?;
    crate::os::files::fchmod_fd(&lock_file, 0o600)
        .map_err(|e| SpoolError::internal("spool_init_failed", format!("fchmod .lock: {e}")))?;
    crate::os::files::lock_exclusive_blocking(&lock_file)
        .map_err(|e| SpoolError::internal("spool_lock_failed", format!("lock .lock: {e}")))?;

    let tmp_dir = crate::os::files::openat_dir_nofollow(&root, OsStr::new(".tmp"))
        .map_err(|e| SpoolError::internal("spool_init_failed", format!("open .tmp: {e}")))?;
    let slots_dir = crate::os::files::openat_dir_nofollow(&root, OsStr::new("slots"))
        .map_err(|e| SpoolError::internal("spool_init_failed", format!("open slots: {e}")))?;

    let expected_digest = SpoolMeta::compute_profile_digest(&settings);

    // Check if spool.json already exists (idempotent on exact match; refuse mismatch).
    match read_bounded_in_dir(&root, "spool.json", 64 * 1024) {
        Ok(bytes) => {
            let existing: SpoolMeta = decode_unique_json(&bytes).map_err(|e| {
                SpoolError::invalid("spool_meta_invalid", format!("corrupt spool.json: {e}"))
            })?;
            existing.validate()?;
            if existing.profile_digest != expected_digest || existing.settings() != settings {
                return Err(SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_meta_mismatch",
                    "existing spool.json settings differ from requested init settings",
                ));
            }
            ensure_slot_files(&slots_dir, existing.slots.get())?;
            root.sync_all().map_err(|e| {
                SpoolError::internal("spool_sync_failed", format!("fsync spool root: {e}"))
            })?;
            return Ok(existing);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(SpoolError::internal(
                "spool_init_failed",
                format!("read spool.json: {e}"),
            ));
        }
    }

    // Ensure no preexisting entries exist before writing fresh spool.json.
    for sub in ["requests", "claims", "responses", "tombstones"] {
        let entries = list_dir_names(&abs.join(sub))?;
        if !entries.is_empty() {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_non_empty",
                format!("cannot initialize fresh spool.json: '{sub}' is non-empty"),
            ));
        }
    }

    ensure_slot_files(&slots_dir, settings.slots.get())?;

    let meta = SpoolMeta {
        spool_id: new_uuid_v4()?,
        format_version: SPOOL_FORMAT_VERSION,
        slots: settings.slots,
        min_budget_seconds: settings.min_budget_seconds,
        min_claim_seconds: settings.min_claim_seconds,
        context_isolation: settings.context_isolation,
        tool_isolation: settings.tool_isolation,
        credential_separation: settings.credential_separation,
        slot_on_timeout: settings.slot_on_timeout,
        profile_digest: expected_digest,
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
    let staged = stage_tmp_file(&tmp_dir, "spool-meta", &meta_bytes)?;
    match publish_staged_noreplace(&tmp_dir, &staged, &root, "spool.json") {
        Ok(()) => {}
        Err(PublishError::AlreadyExists) => {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_meta_race",
                "concurrent spool.json initialization detected",
            ));
        }
        Err(PublishError::NotCreated(e) | PublishError::DirSyncFailed(e)) => {
            return Err(SpoolError::internal(
                "spool_init_failed",
                format!("publish spool.json: {e}"),
            ));
        }
    }
    root.sync_all()
        .map_err(|e| SpoolError::internal("spool_sync_failed", format!("fsync root: {e}")))?;
    Ok(meta)
}

#[cfg(unix)]
fn ensure_slot_files(slots_dir: &File, slots: u32) -> SpoolResult<()> {
    for idx in 0..slots {
        let name = idx.to_string();
        let f = crate::os::files::openat_rdwr_nofollow(slots_dir, OsStr::new(&name), Some(0o600))
            .map_err(|e| {
            SpoolError::internal("spool_init_failed", format!("create slot {idx}: {e}"))
        })?;
        crate::os::files::fchmod_fd(&f, 0o600)
            .map_err(|e| SpoolError::internal("spool_init_failed", format!("fchmod slot: {e}")))?;
        f.sync_all()
            .map_err(|e| SpoolError::internal("spool_sync_failed", format!("fsync slot: {e}")))?;
    }
    slots_dir
        .sync_all()
        .map_err(|e| SpoolError::internal("spool_sync_failed", format!("fsync slots dir: {e}")))?;
    Ok(())
}

#[cfg(unix)]
fn check_local_persistent_fs(dir: &File) -> SpoolResult<bool> {
    crate::os::files::is_local_persistent_fs(dir)
        .map_err(|e| SpoolError::internal("spool_fs_check_failed", format!("fstatfs failed: {e}")))
}

#[cfg(unix)]
impl SpoolDir {
    pub fn open(path: &Path) -> SpoolResult<Self> {
        Self::open_inner(path, true)
    }

    #[cfg(test)]
    pub(crate) fn open_for_test(path: &Path) -> SpoolResult<Self> {
        Self::open_inner(path, false)
    }

    fn open_inner(path: &Path, enforce_env_and_fs: bool) -> SpoolResult<Self> {
        let abs = expand_spool_dir(path)?;
        reject_ephemeral_path(&abs, enforce_env_and_fs)?;
        let root = crate::os::files::open_dir_nofollow(&abs).map_err(|e| {
            SpoolError::invalid(
                "spool_unavailable",
                format!("cannot open spool directory '{}': {e}", abs.display()),
            )
        })?;
        if enforce_env_and_fs && !check_local_persistent_fs(&root)? {
            return Err(SpoolError::invalid(
                "spool_unsupported_fs",
                "spool directory is not on a supported local persistent filesystem",
            ));
        }
        let root_meta = root
            .metadata()
            .map_err(|e| SpoolError::internal("spool_stat_failed", format!("stat root: {e}")))?;
        if root_meta.uid() != crate::os::account::euid() {
            return Err(SpoolError::invalid(
                "spool_wrong_owner",
                "spool directory must be owned by the current effective UID",
            ));
        }
        if (root_meta.mode() & 0o077) != 0 {
            return Err(SpoolError::invalid(
                "spool_insecure_permissions",
                "spool directory must have 0700 permissions (no group/other access)",
            ));
        }
        let (root_dev, _) = crate::os::files::fstat_identity(root.as_fd())
            .map_err(|e| SpoolError::internal("spool_stat_failed", format!("fstat root: {e}")))?;

        let open_sub = |name: &str| -> SpoolResult<File> {
            let f =
                crate::os::files::openat_dir_nofollow(&root, OsStr::new(name)).map_err(|e| {
                    SpoolError::invalid(
                        "spool_layout_invalid",
                        format!("missing subdir '{name}': {e}"),
                    )
                })?;
            let (dev, _) = crate::os::files::fstat_identity(f.as_fd()).map_err(|e| {
                SpoolError::internal("spool_stat_failed", format!("fstat '{name}': {e}"))
            })?;
            if dev != root_dev {
                return Err(SpoolError::invalid(
                    "spool_cross_device",
                    format!("subdir '{name}' resides on a different filesystem"),
                ));
            }
            Ok(f)
        };

        let tmp = open_sub(".tmp")?;
        let slots = open_sub("slots")?;
        let waiters = open_sub("waiters")?;
        let index = open_sub("index")?;
        let requests = open_sub("requests")?;
        let claims = open_sub("claims")?;
        let responses = open_sub("responses")?;
        let tombstones = open_sub("tombstones")?;

        let lock_file = crate::os::files::openat_rdwr_nofollow(&root, OsStr::new(".lock"), None)
            .map_err(|e| {
                SpoolError::invalid(
                    "spool_layout_invalid",
                    format!("missing pre-created .lock: {e}"),
                )
            })?;
        let lock_identity = crate::os::files::fstat_identity(lock_file.as_fd())
            .map_err(|e| SpoolError::internal("spool_stat_failed", format!("fstat .lock: {e}")))?;
        if lock_identity.0 != root_dev {
            return Err(SpoolError::invalid(
                "spool_cross_device",
                ".lock resides on a different filesystem",
            ));
        }
        drop(lock_file);

        let meta_bytes = read_bounded_in_dir(&root, "spool.json", 64 * 1024).map_err(|e| {
            SpoolError::invalid("spool_meta_missing", format!("cannot read spool.json: {e}"))
        })?;
        let meta: SpoolMeta = decode_unique_json(&meta_bytes).map_err(|e| {
            SpoolError::invalid("spool_meta_invalid", format!("invalid spool.json: {e}"))
        })?;
        meta.validate()?;

        Ok(Self {
            path: abs,
            root,
            lock_identity,
            dev: root_dev,
            tmp,
            slots,
            waiters,
            index,
            requests,
            claims,
            responses,
            tombstones,
            meta,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn meta(&self) -> &SpoolMeta {
        &self.meta
    }

    fn lock_meta(&self) -> SpoolResult<MetaLockGuard> {
        let file = crate::os::files::openat_rdwr_nofollow(&self.root, OsStr::new(".lock"), None)
            .map_err(|e| SpoolError::internal("spool_lock_failed", format!("open .lock: {e}")))?;
        let id = crate::os::files::fstat_identity(file.as_fd())
            .map_err(|e| SpoolError::internal("spool_lock_failed", format!("fstat .lock: {e}")))?;
        if id != self.lock_identity {
            return Err(SpoolError::internal(
                "spool_lock_replaced",
                ".lock inode changed unexpectedly",
            ));
        }
        crate::os::files::lock_exclusive_blocking(&file)
            .map_err(|e| SpoolError::internal("spool_lock_failed", format!("flock .lock: {e}")))?;
        // Re-check inode after acquiring flock to guarantee lock stability.
        let path_id = crate::os::files::fstatat_identity_nofollow(&self.root, OsStr::new(".lock"))
            .map_err(|e| {
                SpoolError::internal("spool_lock_failed", format!("fstatat .lock: {e}"))
            })?;
        if path_id != self.lock_identity {
            return Err(SpoolError::internal(
                "spool_lock_replaced",
                ".lock was replaced while acquiring lock",
            ));
        }
        Ok(MetaLockGuard { _file: file })
    }

    /// Probes whether the waiter `flock(LOCK_EX)` on `waiters/<id>.lock` is currently held.
    /// Returns `Ok(true)` if the waiter is alive, `Ok(false)` if the waiter is dead or absent.
    pub fn is_waiter_alive(&self, id: &str) -> SpoolResult<bool> {
        validate_uuid_v4(id)?;
        let fname = format!("{id}.lock");
        let file =
            match crate::os::files::openat_nofollow_rdonly(&self.waiters, OsStr::new(&fname), true)
            {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(e) => {
                    return Err(SpoolError::internal(
                        "spool_waiter_probe_failed",
                        format!("open waiter lock: {e}"),
                    ));
                }
            };
        let acquired = crate::os::files::try_lock_shared(&file).map_err(|e| {
            SpoolError::internal(
                "spool_waiter_probe_failed",
                format!("probe waiter lock: {e}"),
            )
        })?;
        drop(file);
        Ok(!acquired)
    }

    fn count_held_slots(&self, exclude_slot: Option<u32>) -> SpoolResult<usize> {
        let mut held = 0usize;
        for idx in 0..self.meta.slots.get() {
            if exclude_slot == Some(idx) {
                continue;
            }
            let name = idx.to_string();
            let file = match crate::os::files::openat_rdwr_nofollow(
                &self.slots,
                OsStr::new(&name),
                None,
            ) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(SpoolError::internal(
                        "spool_slot_probe_failed",
                        format!("open slot {idx}: {e}"),
                    ));
                }
            };
            let free = crate::os::files::try_lock_exclusive(&file).map_err(|e| {
                SpoolError::internal("spool_slot_probe_failed", format!("probe slot {idx}: {e}"))
            })?;
            drop(file);
            if !free {
                held = held.saturating_add(1);
            }
        }
        Ok(held)
    }

    fn list_live_request_ids(&self) -> SpoolResult<Vec<String>> {
        let mut ids = Vec::new();
        for name in list_dir_names(&self.path.join("requests"))? {
            if let Some(stem) = name.strip_suffix(".json")
                && is_strict_uuid_v4(stem)
            {
                ids.push(stem.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Normative startup / preflight / repair sweep under `.lock`.
    /// Under BOTH `free` and `hold` policies:
    /// 1. Orphan responses and `Void`s with dead waiters ALWAYS terminalize.
    /// 2. Unclaimed requests with dead waiters or past expiry ALWAYS void and terminalize.
    /// 3. Expired claims with dead waiters terminalize (`abandoned`) under `free`, and stay
    ///    held (surfaced as `stuck_claims`) under `hold`.
    fn sweep_locked(&self, _lock: &MetaLockGuard, now_ms: u64) -> SpoolResult<SweepReport> {
        let mut report = SweepReport::default();
        let ids = self.list_live_request_ids()?;
        for id in ids {
            if self.is_waiter_alive(&id)? {
                continue;
            }
            let idx = self.read_index_entry(&id).ok();
            let task = idx.as_ref().map_or(SpoolTask::Answer, |i| i.task);
            let payload_sha = idx
                .as_ref()
                .map(|i| i.payload_sha256.clone())
                .unwrap_or_default();
            let created_at_ms = idx.as_ref().map_or(now_ms, |i| i.created_at_ms);

            // 1. Existing tombstone already written before a crash? Sync tombstone dir before unlinking request/index.
            if self.entry_exists(&self.tombstones, &id)? {
                self.tombstones.sync_all().map_err(|e| {
                    SpoolError::internal("spool_sync_failed", format!("fsync tombstones: {e}"))
                })?;
                self.unlink_live_request_locked(&id)?;
                continue;
            }

            // 2. Orphan response exists with dead waiter -> ALWAYS terminalize as Late (both policies).
            if let Some(resp_bytes) = self.read_optional_in_dir(
                &self.responses,
                &format!("{id}.json"),
                MAX_RESPONSE_FILE_BYTES,
            )? {
                let resp_sha = decode_unique_json::<ResponseRecord>(&resp_bytes)
                    .ok()
                    .map(|r| r.response_sha256);
                let _ = self.terminalize_locked(
                    &id,
                    TombstoneRecord {
                        status: TombstoneStatus::Late,
                        task,
                        payload_sha256: payload_sha,
                        response_sha256: resp_sha,
                        created_at_ms,
                        terminalized_at_ms: now_ms,
                    },
                )?;
                report.terminalized_responses += 1;
                continue;
            }

            // 3. Inspect claims/<id>.
            match self.read_arbiter(&id)? {
                ArbiterState::Void => {
                    let _ = self.terminalize_locked(
                        &id,
                        TombstoneRecord {
                            status: TombstoneStatus::Void,
                            task,
                            payload_sha256: payload_sha,
                            response_sha256: None,
                            created_at_ms,
                            terminalized_at_ms: now_ms,
                        },
                    )?;
                    report.terminalized_voids += 1;
                }
                ArbiterState::Missing => {
                    let expired = idx.as_ref().is_some_and(|i| now_ms >= i.expires_unix_ms);
                    let void_reason = if expired {
                        VoidReason::ExpiredUnclaimed
                    } else {
                        VoidReason::CallerGone
                    };
                    let void_rec = ArbiterRecord::Void {
                        reason: void_reason,
                        voided_at_ms: now_ms,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&void_rec)
                        && let Ok(staged) = stage_tmp_file(&self.tmp, "void", &bytes)
                    {
                        match publish_staged_noreplace(&self.tmp, &staged, &self.claims, &id) {
                            Ok(()) => {
                                let _ = self.terminalize_locked(
                                    &id,
                                    TombstoneRecord {
                                        status: TombstoneStatus::Void,
                                        task,
                                        payload_sha256: payload_sha,
                                        response_sha256: None,
                                        created_at_ms,
                                        terminalized_at_ms: now_ms,
                                    },
                                )?;
                                report.voided_unclaimed += 1;
                            }
                            Err(PublishError::AlreadyExists) => {
                                self.claims.sync_all().map_err(|e| {
                                    SpoolError::internal(
                                        "spool_sync_failed",
                                        format!("fsync claims: {e}"),
                                    )
                                })?;
                            }
                            Err(_) => {}
                        }
                    }
                }
                ArbiterState::Claim(_) => {
                    let expired = idx.as_ref().is_some_and(|i| now_ms >= i.expires_unix_ms);
                    if expired && self.meta.slot_on_timeout == SlotOnTimeout::Free {
                        let _ = self.terminalize_locked(
                            &id,
                            TombstoneRecord {
                                status: TombstoneStatus::Abandoned,
                                task,
                                payload_sha256: payload_sha,
                                response_sha256: None,
                                created_at_ms,
                                terminalized_at_ms: now_ms,
                            },
                        )?;
                        report.expired_abandoned += 1;
                    }
                }
                ArbiterState::Corrupt => {
                    // Treated conservatively as occupied until operator `abandon --confirm`.
                }
            }
        }
        Ok(report)
    }

    /// Preflight slot reservation: runs normative sweep under `.lock`, checks
    /// `active_requests + held_other_slots < slots` (excluding self), and acquires
    /// a kernel `flock(LOCK_EX|LOCK_NB)` on one free `slots/<i>` file.
    pub fn preflight_reserve(&self) -> SpoolResult<PreflightSlotGuard> {
        let lock = self.lock_meta()?;
        let _ = self.sweep_locked(&lock, now_unix_ms())?;
        let active_requests = self.list_live_request_ids()?.len();
        let max_slots = self.meta.slots.get() as usize;
        for idx in 0..self.meta.slots.get() {
            let name = idx.to_string();
            let file =
                crate::os::files::openat_rdwr_nofollow(&self.slots, OsStr::new(&name), Some(0o600))
                    .map_err(|e| {
                        SpoolError::internal("spool_slot_failed", format!("open slot {idx}: {e}"))
                    })?;
            let acquired = crate::os::files::try_lock_exclusive(&file).map_err(|e| {
                SpoolError::internal("spool_slot_failed", format!("flock slot {idx}: {e}"))
            })?;
            if !acquired {
                drop(file);
                continue;
            }
            let held_other_slots = self.count_held_slots(Some(idx))?;
            if active_requests.saturating_add(held_other_slots) >= max_slots {
                drop(file);
                return Err(SpoolError::new(
                    SpoolExit::Lost,
                    "spool_busy",
                    "all spool slots are currently occupied",
                ));
            }
            return Ok(PreflightSlotGuard { _file: file });
        }
        Err(SpoolError::new(
            SpoolExit::Lost,
            "spool_busy",
            "all spool slots are currently reserved",
        ))
    }

    /// Publishes an immutable request strictly AFTER SQLite launch commitment.
    /// Acquires and inode-pins `waiters/<id>.lock`, stages payload & index outside `.lock`,
    /// publishes atomically under `.lock`, and drops `slot_guard` ONLY AFTER `requests/`
    /// and `index/` are durably `fsync`'d.
    pub fn publish_request(
        &self,
        slot_guard: PreflightSlotGuard,
        payload: &RequestPayload,
    ) -> SpoolResult<(WaiterGuard, IndexEntry)> {
        validate_uuid_v4(&payload.request_id)?;
        let now_ms = now_unix_ms();
        if payload.expires_unix_ms <= now_ms {
            return Err(SpoolError::invalid(
                "spool_request_expired",
                "cannot publish already-expired request",
            ));
        }
        let payload_bytes = serde_json::to_vec(payload)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        if payload_bytes.len() > MAX_REQUEST_BYTES {
            return Err(SpoolError::invalid(
                "spool_request_too_large",
                "request payload exceeds 2 MiB limit",
            ));
        }
        let payload_sha256 = sha256_hex(&payload_bytes);
        let index_entry = IndexEntry {
            request_id: payload.request_id.clone(),
            task: payload.task,
            expires_unix_ms: payload.expires_unix_ms,
            claim_deadline_unix_ms: payload.claim_deadline_unix_ms,
            created_at_ms: now_ms,
            payload_bytes: payload_bytes.len() as u32,
            payload_sha256,
        };
        let index_bytes = serde_json::to_vec(&index_entry)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;

        // Stage both files in .tmp/ OUTSIDE .lock so large payloads never stall workers.
        let staged_req = stage_tmp_file(&self.tmp, "req", &payload_bytes)?;
        let staged_idx = stage_tmp_file(&self.tmp, "idx", &index_bytes)?;

        // Acquire waiter lock BEFORE making the request visible so any immediate claim sees
        // a live waiter lock.
        let waiter_name = format!("{}.lock", payload.request_id);
        let waiter_file = crate::os::files::openat_rdwr_nofollow(
            &self.waiters,
            OsStr::new(&waiter_name),
            Some(0o600),
        )
        .map_err(|e| {
            cleanup_tmp(&self.tmp, &staged_req);
            cleanup_tmp(&self.tmp, &staged_idx);
            SpoolError::internal("spool_waiter_failed", format!("create waiter lock: {e}"))
        })?;
        crate::os::files::lock_exclusive_blocking(&waiter_file).map_err(|e| {
            cleanup_tmp(&self.tmp, &staged_req);
            cleanup_tmp(&self.tmp, &staged_idx);
            SpoolError::internal("spool_waiter_failed", format!("flock waiter lock: {e}"))
        })?;
        self.waiters.sync_all().map_err(|e| {
            cleanup_tmp(&self.tmp, &staged_req);
            cleanup_tmp(&self.tmp, &staged_idx);
            SpoolError::internal("spool_sync_failed", format!("fsync waiters dir: {e}"))
        })?;

        let lock = self.lock_meta()?;
        let id = &payload.request_id;
        let json_name = format!("{id}.json");
        if self.entry_exists(&self.requests, &json_name)?
            || self.entry_exists(&self.claims, id)?
            || self.entry_exists(&self.tombstones, id)?
        {
            cleanup_tmp(&self.tmp, &staged_req);
            cleanup_tmp(&self.tmp, &staged_idx);
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_request_id_reused",
                "request_id already exists in spool",
            ));
        }

        // Publish index first, then requests/<id>.json (which is the active-visibility point).
        if let Err(err) = publish_staged_noreplace(&self.tmp, &staged_idx, &self.index, &json_name)
        {
            cleanup_tmp(&self.tmp, &staged_req);
            return Err(match err {
                PublishError::AlreadyExists => SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_request_id_reused",
                    "index entry already exists",
                ),
                PublishError::NotCreated(e) | PublishError::DirSyncFailed(e) => {
                    SpoolError::internal("spool_publish_failed", format!("publish index: {e}"))
                }
            });
        }

        match publish_staged_noreplace(&self.tmp, &staged_req, &self.requests, &json_name) {
            Ok(()) => {}
            Err(PublishError::AlreadyExists) => {
                let _ = crate::os::files::unlink_in_dir(&self.index, OsStr::new(&json_name), false);
                return Err(SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_request_id_reused",
                    "request file already exists",
                ));
            }
            Err(PublishError::NotCreated(e)) => {
                let _ = crate::os::files::unlink_in_dir(&self.index, OsStr::new(&json_name), false);
                return Err(SpoolError::internal(
                    "spool_publish_not_started",
                    format!("publish request before visibility: {e}"),
                ));
            }
            Err(PublishError::DirSyncFailed(e)) => {
                // Request file is already visible on disk -> conservative post-visibility fault.
                drop(slot_guard);
                drop(lock);
                return Err(SpoolError::internal(
                    "spool_publish_post_visibility_fault",
                    format!("request visible but dir fsync failed: {e}"),
                ));
            }
        }

        // Only release the preflight slot lock AFTER requests/<id>.json is durably fsync'd!
        drop(slot_guard);
        drop(lock);

        Ok((
            WaiterGuard {
                request_id: payload.request_id.clone(),
                _file: waiter_file,
            },
            index_entry,
        ))
    }

    /// Waiter-side poll for an incoming response while `WaiterGuard` is held.
    /// If a response exists, terminalizes `done` (preserving `response_sha256`) under `.lock`.
    pub fn waiter_try_collect_response(
        &self,
        waiter: &WaiterGuard,
        index: &IndexEntry,
    ) -> SpoolResult<Option<ResponseRecord>> {
        let id = waiter.request_id();
        let json_name = format!("{id}.json");
        let Some(bytes) =
            self.read_optional_in_dir(&self.responses, &json_name, MAX_RESPONSE_FILE_BYTES)?
        else {
            return Ok(None);
        };
        let record: ResponseRecord = decode_unique_json(&bytes).map_err(|e| {
            SpoolError::internal("spool_response_corrupt", format!("corrupt response: {e}"))
        })?;
        let lock = self.lock_meta()?;
        let status = if record.responded_at_ms >= index.expires_unix_ms {
            TombstoneStatus::Late
        } else {
            TombstoneStatus::Done
        };
        let actual = self.terminalize_locked(
            id,
            TombstoneRecord {
                status,
                task: index.task,
                payload_sha256: index.payload_sha256.clone(),
                response_sha256: Some(record.response_sha256.clone()),
                created_at_ms: index.created_at_ms,
                terminalized_at_ms: now_unix_ms(),
            },
        )?;
        drop(lock);
        if actual.status != TombstoneStatus::Done {
            return Err(SpoolError::new(
                SpoolExit::TooLate,
                "spool_response_late",
                "response arrived after expiry or was already terminalized as late/abandoned",
            ));
        }
        Ok(Some(record))
    }

    /// Waiter-side check: returns true if a worker has won `claims/<id>`.
    pub fn is_claimed(&self, id: &str) -> SpoolResult<bool> {
        validate_uuid_v4(id)?;
        Ok(matches!(self.read_arbiter(id)?, ArbiterState::Claim(_)))
    }

    /// Waiter-side atomic `Void` attempt on `claims/<id>`.
    /// Returns `Ok(true)` iff `Void` won (proving zero workers claimed this request);
    /// returns `Ok(false)` if a worker already won `claims/<id>` (`EEXIST`).
    pub fn waiter_try_void(
        &self,
        waiter: &WaiterGuard,
        index: &IndexEntry,
        reason: VoidReason,
    ) -> SpoolResult<bool> {
        let id = waiter.request_id();
        let now_ms = now_unix_ms();
        let void_rec = ArbiterRecord::Void {
            reason,
            voided_at_ms: now_ms,
        };
        let bytes = serde_json::to_vec(&void_rec)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        let staged = stage_tmp_file(&self.tmp, "void", &bytes)?;

        let lock = self.lock_meta()?;
        match publish_staged_noreplace(&self.tmp, &staged, &self.claims, id) {
            Ok(()) => {
                let _ = self.terminalize_locked(
                    id,
                    TombstoneRecord {
                        status: TombstoneStatus::Void,
                        task: index.task,
                        payload_sha256: index.payload_sha256.clone(),
                        response_sha256: None,
                        created_at_ms: index.created_at_ms,
                        terminalized_at_ms: now_ms,
                    },
                )?;
                drop(lock);
                Ok(true)
            }
            Err(PublishError::AlreadyExists) => {
                self.claims.sync_all().map_err(|e| {
                    SpoolError::internal("spool_sync_failed", format!("fsync claims: {e}"))
                })?;
                let won = matches!(self.read_arbiter(id)?, ArbiterState::Void);
                drop(lock);
                Ok(won)
            }
            Err(PublishError::NotCreated(e) | PublishError::DirSyncFailed(e)) => {
                drop(lock);
                Err(SpoolError::internal(
                    "spool_void_failed",
                    format!("void publish failed: {e}"),
                ))
            }
        }
    }

    pub fn record_webhook_status(&self, status: Value) {
        if let Ok(bytes) = serde_json::to_vec(&status)
            && let Ok(staged) = stage_tmp_file(&self.tmp, "wh", &bytes)
        {
            let _ = crate::os::files::rename_in_dir(
                &self.root,
                OsStr::new(&format!(".tmp/{staged}")),
                OsStr::new(".last-webhook.json"),
            );
            cleanup_tmp(&self.tmp, &staged);
        }
    }

    // -------------------------------------------------------------------------
    // Worker & operator CLI operations (zero SQLite / Protocol / MinePOA keys)
    // -------------------------------------------------------------------------

    /// Body-free listing from `index/` only — never opens `requests/<id>.json`.
    pub fn list(&self) -> SpoolResult<ListReport> {
        let now_ms = now_unix_ms();
        let ids = self.list_live_request_ids()?;
        let mut active_claimed = 0usize;
        let mut requests = Vec::with_capacity(ids.len());
        for id in ids {
            let Ok(idx) = self.read_index_entry(&id) else {
                continue;
            };
            let arbiter = self.read_arbiter(&id)?;
            let state = match arbiter {
                ArbiterState::Missing => {
                    if now_ms >= idx.expires_unix_ms {
                        "expired"
                    } else if now_ms >= idx.claim_deadline_unix_ms {
                        "past_claim_cutoff"
                    } else {
                        "unclaimed"
                    }
                }
                ArbiterState::Claim(_) => {
                    active_claimed += 1;
                    if now_ms >= idx.expires_unix_ms {
                        "stuck_claim"
                    } else {
                        "claimed"
                    }
                }
                ArbiterState::Void => "void",
                ArbiterState::Corrupt => {
                    active_claimed += 1;
                    "corrupt"
                }
            };
            requests.push(ListItem {
                request_id: idx.request_id,
                task: idx.task,
                state: state.to_owned(),
                expires_unix_ms: idx.expires_unix_ms,
                claim_deadline_unix_ms: idx.claim_deadline_unix_ms,
                remaining_ms: idx.expires_unix_ms.saturating_sub(now_ms),
                payload_bytes: idx.payload_bytes,
                payload_sha256: idx.payload_sha256,
            });
        }
        requests.sort_by_key(|r| (r.claim_deadline_unix_ms, r.request_id.clone()));
        Ok(ListReport {
            active_claimed,
            slots: self.meta.slots.get(),
            requests,
        })
    }

    /// Single non-looping poll check. Returns `(SpoolExit::Ok, Wake|WakeStuck)` when
    /// work is claimable (or stuck with `wake_on_stuck`), else `(SpoolExit::Idle, Silent)`.
    pub fn poll(&self, wake_on_stuck: bool) -> SpoolResult<(SpoolExit, PollReport)> {
        let now_ms = now_unix_ms();
        let ids = self.list_live_request_ids()?;
        let mut active_claimed = 0usize;
        let mut stuck_claims = 0usize;
        let mut saw_expired = false;
        let mut best: Option<((u8, u64), IndexEntry)> = None;
        let min_claim_ms = self.meta.min_claim_seconds.saturating_mul(1000);

        for id in ids {
            let Ok(idx) = self.read_index_entry(&id) else {
                continue;
            };
            match self.read_arbiter(&id)? {
                ArbiterState::Claim(_) => {
                    active_claimed += 1;
                    if now_ms >= idx.expires_unix_ms && !self.is_waiter_alive(&id)? {
                        stuck_claims += 1;
                    }
                }
                ArbiterState::Corrupt => {
                    active_claimed += 1;
                    stuck_claims += 1;
                }
                ArbiterState::Void => {
                    saw_expired = true;
                }
                ArbiterState::Missing => {
                    let rem = idx.expires_unix_ms.saturating_sub(now_ms);
                    if now_ms >= idx.claim_deadline_unix_ms || rem < min_claim_ms {
                        saw_expired = true;
                        continue;
                    }
                    if !self.is_waiter_alive(&id)? {
                        saw_expired = true;
                        continue;
                    }
                    let key = (idx.task.priority_rank(), idx.claim_deadline_unix_ms);
                    match &best {
                        Some((best_key, best_idx))
                            if (*best_key, best_idx.request_id.as_str())
                                <= (key, idx.request_id.as_str()) => {}
                        _ => best = Some((key, idx)),
                    }
                }
            }
        }

        if active_claimed < self.meta.slots.get() as usize
            && let Some((_, idx)) = best
        {
            return Ok((
                SpoolExit::Ok,
                PollReport {
                    action: "wake".to_owned(),
                    reason: None,
                    request_id: Some(idx.request_id),
                    task: Some(idx.task),
                    remaining_ms: Some(idx.expires_unix_ms.saturating_sub(now_ms)),
                    stuck_claims,
                },
            ));
        }

        if wake_on_stuck && stuck_claims > 0 {
            return Ok((
                SpoolExit::Ok,
                PollReport {
                    action: "wake_stuck".to_owned(),
                    reason: Some("stuck_claim".to_owned()),
                    request_id: None,
                    task: None,
                    remaining_ms: None,
                    stuck_claims,
                },
            ));
        }

        let reason = if stuck_claims > 0 {
            "stuck_claim"
        } else if active_claimed >= self.meta.slots.get() as usize {
            "claimed_active"
        } else if saw_expired {
            "expired_only"
        } else {
            "idle"
        };
        Ok((
            SpoolExit::Idle,
            PollReport {
                action: "silent".to_owned(),
                reason: Some(reason.to_owned()),
                request_id: None,
                task: None,
                remaining_ms: None,
                stuck_claims,
            },
        ))
    }

    /// Atomically claim a request, staging and `fsync`ing the private `0600`
    /// `--claim-file` BEFORE publishing `claims/<id>` so a crash/`ENOSPC` can never
    /// strand a committed claim without its proof file.
    pub fn claim(
        &self,
        selector: ClaimSelector,
        claim_file: &Path,
        worker: &str,
    ) -> SpoolResult<ClaimReport> {
        let worker = worker.trim();
        if worker.is_empty() || worker.len() > 128 || worker.chars().any(char::is_control) {
            return Err(SpoolError::invalid(
                "spool_invalid_worker",
                "worker identifier must be 1..=128 non-control characters",
            ));
        }
        let claim_path = expand_spool_dir(claim_file)?;
        if is_protected_worker_path(&claim_path, Some(&self.path)) {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_claim_file_protected",
                "refusing to use a protected controller, spool, or lock artifact path as --claim-file",
            ));
        }

        let lock = self.lock_meta()?;
        let now_ms = now_unix_ms();
        let min_claim_ms = self.meta.min_claim_seconds.saturating_mul(1000);

        let target_id = match selector {
            ClaimSelector::Id(id) => {
                validate_uuid_v4(&id)?;
                id
            }
            ClaimSelector::Next { task } => {
                // Enforce max slots across active claims first.
                let ids = self.list_live_request_ids()?;
                let mut active_claimed = 0usize;
                let mut candidates: Vec<IndexEntry> = Vec::new();
                for id in ids {
                    let Ok(idx) = self.read_index_entry(&id) else {
                        continue;
                    };
                    match self.read_arbiter(&id)? {
                        ArbiterState::Claim(_) | ArbiterState::Corrupt => {
                            active_claimed += 1;
                        }
                        ArbiterState::Void => {}
                        ArbiterState::Missing => {
                            if task.is_some_and(|t| t != idx.task) {
                                continue;
                            }
                            if !self.is_waiter_alive(&id)? {
                                let _ = self.void_dead_waiter_locked(&id, &idx, now_ms);
                                continue;
                            }
                            let rem = idx.expires_unix_ms.saturating_sub(now_ms);
                            if now_ms >= idx.claim_deadline_unix_ms || rem < min_claim_ms {
                                continue;
                            }
                            candidates.push(idx);
                        }
                    }
                }
                if active_claimed >= self.meta.slots.get() as usize {
                    return Err(SpoolError::new(
                        SpoolExit::Idle,
                        "spool_claimed_active",
                        "all spool slots already have an active claim",
                    ));
                }
                candidates.sort_by_key(|c| {
                    (
                        c.task.priority_rank(),
                        c.claim_deadline_unix_ms,
                        c.request_id.clone(),
                    )
                });
                match candidates.into_iter().next() {
                    Some(first) => first.request_id,
                    None => {
                        return Err(SpoolError::new(
                            SpoolExit::Idle,
                            "spool_idle",
                            "no claimable requests available",
                        ));
                    }
                }
            }
        };

        // Check tombstone / existing arbiter first for exact exit code semantics.
        if self.entry_exists(&self.tombstones, &target_id)? {
            return Err(SpoolError::new(
                SpoolExit::Void,
                "spool_already_terminal",
                "request is already terminal",
            ));
        }
        match self.read_arbiter(&target_id)? {
            ArbiterState::Claim(info) => {
                // Idempotent claim retry: if the caller already holds `--claim-file`
                // proving `info.claim_hash` (for example after a crash between publishing
                // `claims/<id>` and syncing/printing stdout), succeed cleanly.
                if let Ok(existing) = read_private_claim_file(&claim_path) {
                    let existing_hash = sha256_hex(existing.trim().as_bytes());
                    if ct_eq(existing_hash.as_bytes(), info.claim_hash.as_bytes())
                        && let Ok(idx) = self.read_index_entry(&target_id)
                        && self.entry_exists(&self.requests, &format!("{target_id}.json"))?
                    {
                        self.claims.sync_all().map_err(|e| {
                            SpoolError::internal("spool_sync_failed", format!("fsync claims: {e}"))
                        })?;
                        let remaining_ms = idx.expires_unix_ms.saturating_sub(now_ms);
                        drop(lock);
                        return Ok(ClaimReport {
                            request_id: idx.request_id,
                            task: idx.task,
                            expires_unix_ms: idx.expires_unix_ms,
                            remaining_ms,
                            payload_sha256: idx.payload_sha256,
                        });
                    }
                }
                return Err(SpoolError::new(
                    SpoolExit::Lost,
                    "spool_claim_lost",
                    "request was already claimed by another worker",
                ));
            }
            ArbiterState::Void => {
                return Err(SpoolError::new(
                    SpoolExit::Void,
                    "spool_already_void",
                    "request was already voided",
                ));
            }
            ArbiterState::Corrupt => {
                return Err(SpoolError::internal(
                    "spool_claim_corrupt",
                    "claim arbiter file is corrupt",
                ));
            }
            ArbiterState::Missing => {}
        }

        let idx = self.read_index_entry(&target_id).map_err(|_| {
            SpoolError::new(
                SpoolExit::Void,
                "spool_request_missing",
                "request not found or already retired",
            )
        })?;

        // Probe waiter liveness BEFORE claiming; dead waiter -> Void{CallerGone} + exit 13.
        if !self.is_waiter_alive(&target_id)? {
            let _ = self.void_dead_waiter_locked(&target_id, &idx, now_ms);
            return Err(SpoolError::new(
                SpoolExit::Gone,
                "spool_waiter_gone",
                "waiter process is gone; request voided without starting inference",
            ));
        }

        // Enforce BOTH stored claim cutoff AND profile min_claim_seconds under .lock.
        let remaining_ms = idx.expires_unix_ms.saturating_sub(now_ms);
        if now_ms >= idx.claim_deadline_unix_ms || remaining_ms < min_claim_ms {
            return Err(SpoolError::new(
                SpoolExit::TooLate,
                "spool_claim_too_late",
                "remaining time is below claim cutoff",
            ));
        }

        // Verify live request payload digest BEFORE committing claim (never trap a worker on a corrupt request).
        let req_bytes = read_bounded_in_dir(
            &self.requests,
            &format!("{target_id}.json"),
            MAX_REQUEST_BYTES,
        )
        .map_err(|_| {
            SpoolError::new(
                SpoolExit::Void,
                "spool_request_missing",
                "request payload disappeared before claim",
            )
        })?;
        if sha256_hex(&req_bytes) != idx.payload_sha256 {
            return Err(SpoolError::internal(
                "spool_request_corrupt",
                "request payload digest mismatch",
            ));
        }

        // Never overwrite an existing non-claim file or a `--claim-file` proving another active claim.
        // Only a brand-new path (published create-only via `rename_noreplace_in_dir`) or a verified
        // stale 64-hex `0600` prior claim file (checked by inode identity before replace) may be used.
        let replace_stale_identity = match fs::symlink_metadata(&claim_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(SpoolError::internal(
                    "spool_claim_file_failed",
                    format!("inspect claim file '{}': {e}", claim_path.display()),
                ));
            }
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(SpoolError::new(
                        SpoolExit::Conflict,
                        "spool_claim_file_exists",
                        "refusing to overwrite existing non-regular entry at --claim-file",
                    ));
                }
                let existing = read_private_claim_file(&claim_path).map_err(|_| {
                    SpoolError::new(
                        SpoolExit::Conflict,
                        "spool_claim_file_exists",
                        "refusing to overwrite existing non-claim file at --claim-file",
                    )
                })?;
                let trimmed = existing.trim_end_matches('\n');
                if !crate::fs_util::is_lower_hex(trimmed, 64)
                    || (existing.len() != 64 && existing.len() != 65)
                {
                    return Err(SpoolError::new(
                        SpoolExit::Conflict,
                        "spool_claim_file_exists",
                        "existing --claim-file does not contain a valid spool claim token; refusing to overwrite",
                    ));
                }
                let existing_hash = sha256_hex(trimmed.as_bytes());
                for other_id in self.list_live_request_ids()? {
                    if other_id == target_id {
                        continue;
                    }
                    if let ArbiterState::Claim(info) = self.read_arbiter(&other_id)?
                        && ct_eq(existing_hash.as_bytes(), info.claim_hash.as_bytes())
                    {
                        return Err(SpoolError::new(
                            SpoolExit::Conflict,
                            "spool_claim_file_in_use",
                            "claim file already proves another active claim; pass a distinct --claim-file",
                        ));
                    }
                }
                Some((meta.dev(), meta.ino()))
            }
        };

        // Generate 32-byte random secret and durably write + fsync `--claim-file` BEFORE
        // publishing `claims/<id>` so a crash or ENOSPC never strands an un-provable claim.
        let mut raw_secret = Zeroizing::new([0u8; 32]);
        crate::os::account::fill_entropy(&mut *raw_secret)
            .map_err(|e| SpoolError::internal("entropy_failed", format!("entropy failed: {e}")))?;
        let secret_hex = Zeroizing::new(hex_lower(&*raw_secret));
        let claim_hash = sha256_hex(secret_hex.as_bytes());

        write_private_claim_file(&claim_path, secret_hex.as_bytes(), replace_stale_identity)?;

        let claim_rec = ArbiterRecord::Claim {
            worker: worker.to_owned(),
            claim_hash,
            payload_sha256: idx.payload_sha256.clone(),
            claimed_at_ms: now_ms,
        };
        let claim_bytes = serde_json::to_vec(&claim_rec)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        let staged = match stage_tmp_file(&self.tmp, "claim", &claim_bytes) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_file(&claim_path);
                return Err(e);
            }
        };

        match publish_staged_noreplace(&self.tmp, &staged, &self.claims, &target_id) {
            Ok(()) => {}
            Err(PublishError::AlreadyExists) => {
                let _ = fs::remove_file(&claim_path);
                self.claims.sync_all().map_err(|e| {
                    SpoolError::internal("spool_sync_failed", format!("fsync claims: {e}"))
                })?;
                return match self.read_arbiter(&target_id)? {
                    ArbiterState::Void => Err(SpoolError::new(
                        SpoolExit::Void,
                        "spool_already_void",
                        "request was voided concurrently",
                    )),
                    _ => Err(SpoolError::new(
                        SpoolExit::Lost,
                        "spool_claim_lost",
                        "lost claim race to another worker",
                    )),
                };
            }
            Err(PublishError::NotCreated(e)) => {
                let _ = fs::remove_file(&claim_path);
                return Err(SpoolError::internal(
                    "spool_claim_failed",
                    format!("claim publish failed: {e}"),
                ));
            }
            Err(PublishError::DirSyncFailed(e)) => {
                // Keep claim file intact since claims/<id> is already visible!
                return Err(SpoolError::internal(
                    "spool_sync_failed",
                    format!("claim dir fsync failed: {e}"),
                ));
            }
        }
        drop(lock);

        Ok(ClaimReport {
            request_id: idx.request_id,
            task: idx.task,
            expires_unix_ms: idx.expires_unix_ms,
            remaining_ms,
            payload_sha256: idx.payload_sha256,
        })
    }

    /// Discloses `requests/<id>.json` ONLY after validating `--claim-file` against `claims/<id>`.
    pub fn show(&self, id: &str, claim_file: &Path) -> SpoolResult<Vec<u8>> {
        validate_uuid_v4(id)?;
        let claim = self.verify_claim_ownership(id, claim_file)?;
        let req_bytes =
            read_bounded_in_dir(&self.requests, &format!("{id}.json"), MAX_REQUEST_BYTES).map_err(
                |e| match e.kind() {
                    io::ErrorKind::NotFound => SpoolError::new(
                        SpoolExit::Void,
                        "spool_request_missing",
                        "request payload is no longer present",
                    ),
                    _ => SpoolError::internal("spool_read_failed", format!("read request: {e}")),
                },
            )?;
        if sha256_hex(&req_bytes) != claim.payload_sha256 {
            return Err(SpoolError::internal(
                "spool_request_corrupt",
                "request payload SHA-256 does not match claim",
            ));
        }
        Ok(req_bytes)
    }

    /// Fast pre-step liveness check: exits 0 iff unvoided, untombstoned, unexpired,
    /// and `waiters/<id>.lock` is still held.
    pub fn needed(&self, id: &str) -> SpoolResult<()> {
        validate_uuid_v4(id)?;
        if self.entry_exists(&self.tombstones, id)? {
            return Err(SpoolError::new(
                SpoolExit::Void,
                "spool_already_terminal",
                "request is already terminal",
            ));
        }
        if matches!(self.read_arbiter(id)?, ArbiterState::Void) {
            return Err(SpoolError::new(
                SpoolExit::Void,
                "spool_already_void",
                "request was voided",
            ));
        }
        let idx = self.read_index_entry(id).map_err(|_| {
            SpoolError::new(
                SpoolExit::Void,
                "spool_request_missing",
                "request is no longer active",
            )
        })?;
        if now_unix_ms() >= idx.expires_unix_ms {
            return Err(SpoolError::new(
                SpoolExit::TooLate,
                "spool_expired",
                "request deadline has passed",
            ));
        }
        if !self.is_waiter_alive(id)? {
            return Err(SpoolError::new(
                SpoolExit::Gone,
                "spool_waiter_gone",
                "waiter process is no longer alive",
            ));
        }
        Ok(())
    }

    /// Validate UUID + `--claim-file` ownership before reading caller-supplied response data.
    pub fn verify_claim(&self, id: &str, claim_file: &Path) -> SpoolResult<()> {
        validate_uuid_v4(id)?;
        let _ = self.verify_claim_ownership(id, claim_file)?;
        Ok(())
    }

    pub fn respond(
        &self,
        id: &str,
        claim_file: &Path,
        artifact: String,
        tools_used: bool,
        run_id: Option<String>,
    ) -> SpoolResult<ResponseRecord> {
        if artifact.len() > MAX_ARTIFACT_BYTES {
            return Err(SpoolError::invalid(
                "spool_artifact_too_large",
                format!("response artifact exceeds {MAX_ARTIFACT_BYTES} bytes"),
            ));
        }
        if let Some(ref rid) = run_id
            && (rid.is_empty()
                || rid.len() > 128
                || !rid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')))
        {
            return Err(SpoolError::invalid(
                "spool_invalid_run_id",
                "run_id contains invalid characters",
            ));
        }
        self.write_response(WriteResponseArgs {
            id,
            claim_file,
            kind: ResponseKind::Ok,
            artifact: Some(artifact),
            fail_reason: None,
            tools_used,
            fallback_used: false,
            run_id,
        })
    }

    pub fn fail(&self, id: &str, claim_file: &Path, reason: String) -> SpoolResult<ResponseRecord> {
        let reason = reason.trim().to_owned();
        if reason.is_empty() || reason.len() > 128 || reason.chars().any(char::is_control) {
            return Err(SpoolError::invalid(
                "spool_invalid_fail_reason",
                "fail reason must be 1..=128 non-control characters",
            ));
        }
        self.write_response(WriteResponseArgs {
            id,
            claim_file,
            kind: ResponseKind::Fail,
            artifact: None,
            fail_reason: Some(reason),
            tools_used: false,
            fallback_used: false,
            run_id: None,
        })
    }

    fn write_response(&self, args: WriteResponseArgs<'_>) -> SpoolResult<ResponseRecord> {
        let WriteResponseArgs {
            id,
            claim_file,
            kind,
            artifact,
            fail_reason,
            tools_used,
            fallback_used,
            run_id,
        } = args;
        validate_uuid_v4(id)?;
        let claim = self.verify_claim_ownership(id, claim_file)?;
        let response_sha256 = compute_response_sha256(&ResponseDigestInput {
            request_id: id,
            payload_sha256: &claim.payload_sha256,
            kind,
            artifact: artifact.as_deref(),
            fail_reason: fail_reason.as_deref(),
            tools_used,
            fallback_used,
            run_id: run_id.as_deref(),
        });

        let now_ms = now_unix_ms();
        let record = ResponseRecord {
            request_id: id.to_owned(),
            payload_sha256: claim.payload_sha256.clone(),
            response_sha256: response_sha256.clone(),
            kind,
            artifact,
            fail_reason,
            tools_used,
            fallback_used,
            run_id,
            responded_at_ms: now_ms,
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        if bytes.len() > MAX_RESPONSE_FILE_BYTES {
            return Err(SpoolError::invalid(
                "spool_response_too_large",
                "serialized response exceeds limit",
            ));
        }
        let staged = stage_tmp_file(&self.tmp, "resp", &bytes)?;

        let lock = self.lock_meta()?;

        // Check tombstones/<id> FIRST for true post-terminalization idempotency.
        if let Some(tomb_bytes) = self.read_optional_in_dir(&self.tombstones, id, 64 * 1024)? {
            cleanup_tmp(&self.tmp, &staged);
            let tomb: TombstoneRecord = decode_unique_json(&tomb_bytes).map_err(|e| {
                SpoolError::internal("spool_tombstone_corrupt", format!("corrupt tombstone: {e}"))
            })?;
            return match tomb.response_sha256.as_deref() {
                Some(existing_sha) if existing_sha == response_sha256 => Ok(record),
                Some(_) => Err(SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_response_conflict",
                    "different response was already terminalized for this request",
                )),
                None => Err(SpoolError::new(
                    SpoolExit::Void,
                    "spool_already_terminal",
                    "request was already voided or abandoned",
                )),
            };
        }

        // Check existing responses/<id>.json for idempotent replay before publish.
        let json_name = format!("{id}.json");
        if let Some(existing_bytes) =
            self.read_optional_in_dir(&self.responses, &json_name, MAX_RESPONSE_FILE_BYTES)?
        {
            cleanup_tmp(&self.tmp, &staged);
            let existing: ResponseRecord = decode_unique_json(&existing_bytes).map_err(|e| {
                SpoolError::internal("spool_response_corrupt", format!("corrupt response: {e}"))
            })?;
            return if existing.response_sha256 == response_sha256 {
                // Ensure the existing response directory entry is durable before acknowledging replay.
                self.responses.sync_all().map_err(|e| {
                    SpoolError::internal("spool_sync_failed", format!("fsync responses: {e}"))
                })?;
                // If waiter died before terminalizing, complete Late terminalization now.
                if !self.is_waiter_alive(id)? {
                    let idx = self.read_index_entry(id).ok();
                    let _ = self.terminalize_locked(
                        id,
                        TombstoneRecord {
                            status: TombstoneStatus::Late,
                            task: idx.as_ref().map_or(SpoolTask::Answer, |i| i.task),
                            payload_sha256: claim.payload_sha256,
                            response_sha256: Some(response_sha256),
                            created_at_ms: idx.as_ref().map_or(now_ms, |i| i.created_at_ms),
                            terminalized_at_ms: now_ms,
                        },
                    )?;
                }
                Ok(existing)
            } else {
                Err(SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_response_conflict",
                    "different response was already published for this request",
                ))
            };
        }

        match publish_staged_noreplace(&self.tmp, &staged, &self.responses, &json_name) {
            Ok(()) => {}
            Err(PublishError::AlreadyExists) => {
                self.responses.sync_all().map_err(|e| {
                    SpoolError::internal("spool_sync_failed", format!("fsync responses: {e}"))
                })?;
                let existing_bytes =
                    read_bounded_in_dir(&self.responses, &json_name, MAX_RESPONSE_FILE_BYTES)
                        .map_err(|e| {
                            SpoolError::internal("spool_read_failed", format!("read response: {e}"))
                        })?;
                let existing: ResponseRecord =
                    decode_unique_json(&existing_bytes).map_err(|e| {
                        SpoolError::internal(
                            "spool_response_corrupt",
                            format!("corrupt response: {e}"),
                        )
                    })?;
                return if existing.response_sha256 == response_sha256 {
                    Ok(existing)
                } else {
                    Err(SpoolError::new(
                        SpoolExit::Conflict,
                        "spool_response_conflict",
                        "concurrent conflicting response published",
                    ))
                };
            }
            Err(PublishError::NotCreated(e) | PublishError::DirSyncFailed(e)) => {
                return Err(SpoolError::internal(
                    "spool_respond_failed",
                    format!("publish response: {e}"),
                ));
            }
        }

        // Waiter liveness check: if waiter is dead (or already past deadline), respond owns Late
        // terminalization immediately so capacity never leaks!
        let idx = self.read_index_entry(id).ok();
        let waiter_alive = self.is_waiter_alive(id)?;
        let expired = idx.as_ref().is_some_and(|i| now_ms >= i.expires_unix_ms);
        if !waiter_alive || expired {
            let _ = self.terminalize_locked(
                id,
                TombstoneRecord {
                    status: TombstoneStatus::Late,
                    task: idx.as_ref().map_or(SpoolTask::Answer, |i| i.task),
                    payload_sha256: claim.payload_sha256,
                    response_sha256: Some(response_sha256),
                    created_at_ms: idx.as_ref().map_or(now_ms, |i| i.created_at_ms),
                    terminalized_at_ms: now_ms,
                },
            )?;
        }
        drop(lock);
        Ok(record)
    }

    /// Operator abandonment of a stuck or corrupt claim. Requires explicit `confirm == true`.
    pub fn abandon(&self, id: &str, confirm: bool) -> SpoolResult<TombstoneRecord> {
        validate_uuid_v4(id)?;
        if !confirm {
            return Err(SpoolError::invalid(
                "spool_confirm_required",
                "abandon requires --confirm",
            ));
        }
        let lock = self.lock_meta()?;
        let now_ms = now_unix_ms();
        let idx = self.read_index_entry(id).ok();
        let existing_resp_sha = self
            .read_optional_in_dir(
                &self.responses,
                &format!("{id}.json"),
                MAX_RESPONSE_FILE_BYTES,
            )?
            .and_then(|b| decode_unique_json::<ResponseRecord>(&b).ok())
            .map(|r| r.response_sha256);
        let (status, response_sha256) = match existing_resp_sha {
            Some(sha) => (TombstoneStatus::Late, Some(sha)),
            None => (TombstoneStatus::Abandoned, None),
        };
        let tomb = TombstoneRecord {
            status,
            task: idx.as_ref().map_or(SpoolTask::Answer, |i| i.task),
            payload_sha256: idx
                .as_ref()
                .map(|i| i.payload_sha256.clone())
                .unwrap_or_default(),
            response_sha256,
            created_at_ms: idx.as_ref().map_or(now_ms, |i| i.created_at_ms),
            terminalized_at_ms: now_ms,
        };
        let actual = self.terminalize_locked(id, tomb)?;
        drop(lock);
        Ok(actual)
    }

    pub fn repair(&self) -> SpoolResult<SweepReport> {
        let lock = self.lock_meta()?;
        self.sweep_locked(&lock, now_unix_ms())
    }

    /// Reverse-order GC under `.lock`:
    /// 1. Removes stray `.tmp/*` older than `tmp_min_age_seconds` (1h in prod).
    /// 2. Retains tombstones while `age < retention_days OR rank <= max_retained`.
    /// 3. Never prunes any ID that still has a live `requests/<id>.json`.
    /// 4. Deletes per pruned ID in strict order: `responses/<id>.json` -> `claims/<id>`
    ///    -> `waiters/<id>.lock` -> `fsync(responses/, claims/, waiters/)` -> `tombstones/<id>`
    ///    -> `fsync(tombstones/)`.
    pub fn gc(
        &self,
        retention_days: u64,
        max_retained: usize,
        tmp_min_age_seconds: u64,
    ) -> SpoolResult<GcReport> {
        let lock = self.lock_meta()?;
        let now_ms = now_unix_ms();
        let mut report = GcReport::default();

        // 1. Clean stray .tmp/* older than age threshold.
        let tmp_dir_path = self.path.join(".tmp");
        let tmp_cutoff = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(tmp_min_age_seconds));
        for name in list_dir_names(&tmp_dir_path)? {
            let meta = fs::symlink_metadata(tmp_dir_path.join(&name));
            if let Ok(m) = meta
                && let (Ok(modified), Some(cutoff)) = (m.modified(), tmp_cutoff)
                && modified <= cutoff
                && crate::os::files::unlink_in_dir(&self.tmp, OsStr::new(&name), false).is_ok()
            {
                report.pruned_tmp += 1;
            }
        }
        if report.pruned_tmp > 0 {
            let _ = self.tmp.sync_all();
        }

        // 2. Collect all tombstones sorted newest-first.
        let mut entries: Vec<(u64, String)> = Vec::new();
        for name in list_dir_names(&self.path.join("tombstones"))? {
            if !is_strict_uuid_v4(&name) {
                continue;
            }
            let ts = self
                .read_optional_in_dir(&self.tombstones, &name, 64 * 1024)?
                .and_then(|b| decode_unique_json::<TombstoneRecord>(&b).ok())
                .map_or(0, |t| t.terminalized_at_ms);
            entries.push((ts, name));
        }
        entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let retention_ms = retention_days.saturating_mul(86_400_000);
        let mut to_prune = Vec::new();
        for (rank, (ts, id)) in entries.iter().enumerate() {
            let age_ms = now_ms.saturating_sub(*ts);
            let within_age = age_ms < retention_ms;
            let within_rank = rank < max_retained;
            if within_age || within_rank {
                report.retained_tombstones += 1;
                continue;
            }
            // Never prune an ID whose request file is still live or waiter is alive.
            if self.entry_exists(&self.requests, &format!("{id}.json"))?
                || self.is_waiter_alive(id)?
            {
                report.retained_tombstones += 1;
                continue;
            }
            to_prune.push(id.clone());
        }

        if !to_prune.is_empty() {
            // Phase 1: unlink responses, claims, waiters FIRST.
            for id in &to_prune {
                let _ = crate::os::files::unlink_in_dir(
                    &self.responses,
                    OsStr::new(&format!("{id}.json")),
                    false,
                );
                let _ = crate::os::files::unlink_in_dir(&self.claims, OsStr::new(id), false);
                let _ = crate::os::files::unlink_in_dir(
                    &self.waiters,
                    OsStr::new(&format!("{id}.lock")),
                    false,
                );
            }
            // Phase 2: fsync prior deletion directories BEFORE deleting tombstones!
            self.responses.sync_all().map_err(|e| {
                SpoolError::internal("spool_sync_failed", format!("fsync responses: {e}"))
            })?;
            self.claims.sync_all().map_err(|e| {
                SpoolError::internal("spool_sync_failed", format!("fsync claims: {e}"))
            })?;
            self.waiters.sync_all().map_err(|e| {
                SpoolError::internal("spool_sync_failed", format!("fsync waiters: {e}"))
            })?;

            // Phase 3: unlink tombstones LAST + fsync(tombstones/).
            for id in &to_prune {
                if crate::os::files::unlink_in_dir(&self.tombstones, OsStr::new(id), false).is_ok()
                {
                    report.pruned_ids += 1;
                }
            }
            self.tombstones.sync_all().map_err(|e| {
                SpoolError::internal("spool_sync_failed", format!("fsync tombstones: {e}"))
            })?;
        }
        drop(lock);
        Ok(report)
    }

    /// Passive read-only health inspection (never mutates spool state).
    pub fn health(&self) -> SpoolResult<HealthReport> {
        let now_ms = now_unix_ms();
        let ids = self.list_live_request_ids()?;
        let mut active_claims = 0usize;
        let mut stuck_claims = 0usize;
        let mut corrupt_entries = 0usize;
        let mut oldest_unclaimed_age_s: BTreeMap<String, u64> = BTreeMap::new();
        let min_claim_ms = self.meta.min_claim_seconds.saturating_mul(1000);

        for id in &ids {
            let idx = self.read_index_entry(id).ok();
            match self.read_arbiter(id)? {
                ArbiterState::Claim(_) => {
                    active_claims += 1;
                    if idx.as_ref().is_some_and(|i| now_ms >= i.expires_unix_ms)
                        && !self.is_waiter_alive(id)?
                    {
                        stuck_claims += 1;
                    }
                }
                ArbiterState::Corrupt => {
                    active_claims += 1;
                    corrupt_entries += 1;
                }
                ArbiterState::Missing => {
                    if let Some(i) = idx.as_ref()
                        && now_ms < i.claim_deadline_unix_ms
                        && i.expires_unix_ms.saturating_sub(now_ms) >= min_claim_ms
                        && self.is_waiter_alive(id)?
                    {
                        let age_s = now_ms.saturating_sub(i.created_at_ms) / 1000;
                        let entry = oldest_unclaimed_age_s
                            .entry(i.task.as_str().to_owned())
                            .or_insert(0);
                        if age_s > *entry {
                            *entry = age_s;
                        }
                    }
                }
                ArbiterState::Void => {}
            }
        }

        let last_webhook_status = self
            .read_optional_in_dir(&self.root, ".last-webhook.json", 16 * 1024)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok());

        Ok(HealthReport {
            spool_id: self.meta.spool_id.clone(),
            format_version: self.meta.format_version,
            profile_digest: self.meta.profile_digest.clone(),
            slots: self.meta.slots.get(),
            slot_on_timeout: self.meta.slot_on_timeout,
            context_isolation: self.meta.context_isolation,
            tool_isolation: self.meta.tool_isolation,
            credential_separation: self.meta.credential_separation,
            min_budget_seconds: self.meta.min_budget_seconds,
            min_claim_seconds: self.meta.min_claim_seconds,
            active_requests: ids.len(),
            active_claims,
            stuck_claims,
            corrupt_entries,
            oldest_unclaimed_age_s,
            last_webhook_status,
        })
    }

    /// Strictly read-only drain probe (never sweeps, repairs, creates, or abandons files).
    /// Counts live requests without double-counting claims, flags corrupt arbiters, and
    /// checks whether any `slots/<i>` preflight reservation lock is currently held.
    pub fn drain_probe(&self) -> SpoolResult<SpoolDrainProbe> {
        let ids = self.list_live_request_ids()?;
        let mut corrupt_entries = 0usize;
        for id in &ids {
            if matches!(self.read_arbiter(id)?, ArbiterState::Corrupt) {
                corrupt_entries += 1;
            }
        }
        let mut held_slots = 0usize;
        for idx in 0..self.meta.slots.get() {
            let name = idx.to_string();
            let file = crate::os::files::openat_rdwr_nofollow(&self.slots, OsStr::new(&name), None)
                .map_err(|e| {
                    SpoolError::internal("spool_slot_failed", format!("open slot {idx}: {e}"))
                })?;
            let acquired = crate::os::files::try_lock_exclusive(&file).map_err(|e| {
                SpoolError::internal("spool_slot_failed", format!("flock slot {idx}: {e}"))
            })?;
            if !acquired {
                held_slots += 1;
            }
            drop(file);
        }
        Ok(SpoolDrainProbe {
            active_requests: ids.len(),
            held_slots,
            corrupt_entries,
        })
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    fn void_dead_waiter_locked(&self, id: &str, idx: &IndexEntry, now_ms: u64) -> SpoolResult<()> {
        let void_rec = ArbiterRecord::Void {
            reason: VoidReason::CallerGone,
            voided_at_ms: now_ms,
        };
        let bytes = serde_json::to_vec(&void_rec)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        let staged = stage_tmp_file(&self.tmp, "void", &bytes)?;
        match publish_staged_noreplace(&self.tmp, &staged, &self.claims, id) {
            Ok(()) => {
                let _ = self.terminalize_locked(
                    id,
                    TombstoneRecord {
                        status: TombstoneStatus::Void,
                        task: idx.task,
                        payload_sha256: idx.payload_sha256.clone(),
                        response_sha256: None,
                        created_at_ms: idx.created_at_ms,
                        terminalized_at_ms: now_ms,
                    },
                )?;
                Ok(())
            }
            Err(PublishError::AlreadyExists) => Err(SpoolError::new(
                SpoolExit::Lost,
                "spool_claim_exists",
                "arbiter already exists while voiding dead waiter",
            )),
            Err(PublishError::NotCreated(e) | PublishError::DirSyncFailed(e)) => Err(
                SpoolError::internal("spool_void_failed", format!("void caller_gone: {e}")),
            ),
        }
    }

    /// Single ordered terminalization under `.lock`:
    /// 1. Publish `tombstones/<id>` + `fsync(tombstones/)`
    /// 2. Unlink `requests/<id>.json` & `index/<id>.json` + `fsync(requests/, index/)`
    fn terminalize_locked(
        &self,
        id: &str,
        tombstone: TombstoneRecord,
    ) -> SpoolResult<TombstoneRecord> {
        let bytes = serde_json::to_vec(&tombstone)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        let staged = stage_tmp_file(&self.tmp, "tomb", &bytes)?;
        let final_record = match publish_staged_noreplace(&self.tmp, &staged, &self.tombstones, id)
        {
            Ok(()) => tombstone,
            Err(PublishError::AlreadyExists) => {
                self.tombstones.sync_all().map_err(|e| {
                    SpoolError::internal("spool_sync_failed", format!("fsync tombstones: {e}"))
                })?;
                self.read_optional_in_dir(&self.tombstones, id, 64 * 1024)?
                    .and_then(|b| decode_unique_json::<TombstoneRecord>(&b).ok())
                    .unwrap_or(tombstone)
            }
            Err(PublishError::NotCreated(e) | PublishError::DirSyncFailed(e)) => {
                return Err(SpoolError::internal(
                    "spool_tombstone_failed",
                    format!("publish tombstone: {e}"),
                ));
            }
        };
        self.unlink_live_request_locked(id)?;
        Ok(final_record)
    }

    fn unlink_live_request_locked(&self, id: &str) -> SpoolResult<()> {
        let json_name = format!("{id}.json");
        match crate::os::files::unlink_in_dir(&self.requests, OsStr::new(&json_name), false) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SpoolError::internal(
                    "spool_unlink_failed",
                    format!("unlink request: {e}"),
                ));
            }
        }
        match crate::os::files::unlink_in_dir(&self.index, OsStr::new(&json_name), false) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SpoolError::internal(
                    "spool_unlink_failed",
                    format!("unlink index: {e}"),
                ));
            }
        }
        self.requests.sync_all().map_err(|e| {
            SpoolError::internal("spool_sync_failed", format!("fsync requests: {e}"))
        })?;
        self.index
            .sync_all()
            .map_err(|e| SpoolError::internal("spool_sync_failed", format!("fsync index: {e}")))?;
        Ok(())
    }

    fn verify_claim_ownership(&self, id: &str, claim_file: &Path) -> SpoolResult<ClaimInfo> {
        let secret = read_private_claim_file(claim_file)?;
        let presented_hash = sha256_hex(secret.trim().as_bytes());
        match self.read_arbiter(id)? {
            ArbiterState::Claim(info) => {
                let matches = ct_eq(presented_hash.as_bytes(), info.claim_hash.as_bytes());
                if !matches {
                    return Err(SpoolError::new(
                        SpoolExit::Conflict,
                        "spool_claim_unauthorized",
                        "claim file does not match committed claim",
                    ));
                }
                Ok(info)
            }
            ArbiterState::Void => Err(SpoolError::new(
                SpoolExit::Void,
                "spool_already_void",
                "request was voided",
            )),
            ArbiterState::Missing => Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_not_claimed",
                "request has not been claimed",
            )),
            ArbiterState::Corrupt => Err(SpoolError::internal(
                "spool_claim_corrupt",
                "claim arbiter file is corrupt",
            )),
        }
    }

    fn read_index_entry(&self, id: &str) -> SpoolResult<IndexEntry> {
        let bytes =
            read_bounded_in_dir(&self.index, &format!("{id}.json"), 64 * 1024).map_err(|e| {
                SpoolError::internal("spool_index_read_failed", format!("read index: {e}"))
            })?;
        decode_unique_json(&bytes).map_err(|e| {
            SpoolError::internal("spool_index_corrupt", format!("corrupt index entry: {e}"))
        })
    }

    fn read_arbiter(&self, id: &str) -> SpoolResult<ArbiterState> {
        let Some(bytes) = self.read_optional_in_dir(&self.claims, id, 64 * 1024)? else {
            return Ok(ArbiterState::Missing);
        };
        match decode_unique_json::<ArbiterRecord>(&bytes) {
            Ok(ArbiterRecord::Claim {
                claim_hash,
                payload_sha256,
                ..
            }) => Ok(ArbiterState::Claim(ClaimInfo {
                claim_hash,
                payload_sha256,
            })),
            Ok(ArbiterRecord::Void { .. }) => Ok(ArbiterState::Void),
            Err(_) => Ok(ArbiterState::Corrupt),
        }
    }

    fn entry_exists(&self, dir: &File, name: &str) -> SpoolResult<bool> {
        match crate::os::files::fstatat_identity_nofollow(dir, OsStr::new(name)) {
            Ok((dev, _)) => {
                if dev != self.dev {
                    return Err(SpoolError::invalid(
                        "spool_cross_device",
                        "spool entry resides on unexpected device",
                    ));
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(SpoolError::internal(
                "spool_stat_failed",
                format!("fstatat '{name}': {e}"),
            )),
        }
    }

    fn read_optional_in_dir(
        &self,
        dir: &File,
        name: &str,
        max_bytes: usize,
    ) -> SpoolResult<Option<Vec<u8>>> {
        match read_bounded_in_dir(dir, name, max_bytes) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SpoolError::internal(
                "spool_read_failed",
                format!("read '{name}': {e}"),
            )),
        }
    }
}

struct WriteResponseArgs<'a> {
    id: &'a str,
    claim_file: &'a Path,
    kind: ResponseKind,
    artifact: Option<String>,
    fail_reason: Option<String>,
    tools_used: bool,
    fallback_used: bool,
    run_id: Option<String>,
}

struct ClaimInfo {
    claim_hash: String,
    payload_sha256: String,
}

enum ArbiterState {
    Missing,
    Claim(ClaimInfo),
    Void,
    Corrupt,
}

#[cfg(unix)]
fn create_missing_parents_private(dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(cur);
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() && p != cur => cur = p,
                    _ => break,
                }
            }
            Err(e) => return Err(e),
        }
    }
    for p in missing.into_iter().rev() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn stage_tmp_file(tmp_dir: &File, role: &str, bytes: &[u8]) -> SpoolResult<String> {
    let mut rnd = [0u8; 8];
    crate::os::account::fill_entropy(&mut rnd)
        .map_err(|e| SpoolError::internal("entropy_failed", format!("entropy failed: {e}")))?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!(
        ".{role}-{}-{seq}-{}.tmp",
        std::process::id(),
        hex_lower(&rnd)
    );
    let mut file = crate::os::files::openat_create_new(tmp_dir, OsStr::new(&name), 0o600, false)
        .map_err(|e| SpoolError::internal("spool_stage_failed", format!("create tmp file: {e}")))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        cleanup_tmp(tmp_dir, &name);
        return Err(SpoolError::internal(
            "spool_stage_failed",
            format!("write/fsync tmp file: {e}"),
        ));
    }
    Ok(name)
}

#[cfg(unix)]
fn publish_staged_noreplace(
    tmp_dir: &File,
    tmp_name: &str,
    target_dir: &File,
    target_name: &str,
) -> Result<(), PublishError> {
    match crate::os::files::rename_noreplace_across_dirs(
        tmp_dir,
        OsStr::new(tmp_name),
        target_dir,
        OsStr::new(target_name),
    ) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            cleanup_tmp(tmp_dir, tmp_name);
            return Err(PublishError::AlreadyExists);
        }
        Err(e) => {
            cleanup_tmp(tmp_dir, tmp_name);
            return Err(PublishError::NotCreated(e));
        }
    }
    if let Err(e) = target_dir.sync_all() {
        return Err(PublishError::DirSyncFailed(e));
    }
    Ok(())
}

#[cfg(unix)]
fn cleanup_tmp(tmp_dir: &File, tmp_name: &str) {
    let _ = crate::os::files::unlink_in_dir(tmp_dir, OsStr::new(tmp_name), false);
}

#[cfg(unix)]
fn read_bounded_in_dir(dir: &File, name: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
    let file = crate::os::files::openat_nofollow_rdonly(dir, OsStr::new(name), true)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "spool entry is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "spool entry exceeds size limit",
        ));
    }
    Ok(buf)
}

fn list_dir_names(dir: &Path) -> SpoolResult<Vec<String>> {
    let mut out = Vec::new();
    let rd = fs::read_dir(dir)
        .map_err(|e| SpoolError::internal("spool_readdir_failed", format!("read_dir: {e}")))?;
    for entry in rd {
        let entry = entry
            .map_err(|e| SpoolError::internal("spool_readdir_failed", format!("dir entry: {e}")))?;
        if let Some(s) = entry.file_name().to_str() {
            out.push(s.to_owned());
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn write_private_claim_file(
    path: &Path,
    secret: &[u8],
    replace_stale_identity: Option<(u64, u64)>,
) -> SpoolResult<()> {
    let abs = expand_spool_dir(path)?;
    let parent = abs.parent().ok_or_else(|| {
        SpoolError::invalid("spool_claim_file_invalid", "claim file needs a parent dir")
    })?;
    let name = abs.file_name().ok_or_else(|| {
        SpoolError::invalid("spool_claim_file_invalid", "claim file needs a filename")
    })?;
    if !parent.as_os_str().is_empty() {
        create_missing_parents_private(parent).map_err(|e| {
            SpoolError::internal(
                "spool_claim_file_failed",
                format!("create claim dir '{}': {e}", parent.display()),
            )
        })?;
    }
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        SpoolError::internal(
            "spool_claim_file_failed",
            format!("canonicalize claim dir '{}': {e}", parent.display()),
        )
    })?;
    let parent_fd = crate::os::files::open_dir_nofollow(&canon_parent).map_err(|e| {
        SpoolError::internal("spool_claim_file_failed", format!("open claim dir: {e}"))
    })?;
    let mut rnd = [0u8; 8];
    crate::os::account::fill_entropy(&mut rnd)
        .map_err(|e| SpoolError::internal("entropy_failed", format!("entropy failed: {e}")))?;
    let tmp_name = format!(".claim-{}-{}.tmp", std::process::id(), hex_lower(&rnd));
    let mut f =
        crate::os::files::openat_create_new(&parent_fd, OsStr::new(&tmp_name), 0o600, false)
            .map_err(|e| {
                SpoolError::internal("spool_claim_file_failed", format!("create claim tmp: {e}"))
            })?;
    if let Err(e) = f
        .write_all(secret)
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
    {
        drop(f);
        let _ = crate::os::files::unlink_in_dir(&parent_fd, OsStr::new(&tmp_name), false);
        return Err(SpoolError::internal(
            "spool_claim_file_failed",
            format!("write claim file: {e}"),
        ));
    }
    drop(f);
    let publish_res = if let Some(expected_id) = replace_stale_identity {
        match crate::os::files::fstatat_identity_nofollow(&parent_fd, name) {
            Ok(actual_id) if actual_id == expected_id => {
                crate::os::files::rename_in_dir(&parent_fd, OsStr::new(&tmp_name), name)
            }
            _ => {
                let _ = crate::os::files::unlink_in_dir(&parent_fd, OsStr::new(&tmp_name), false);
                return Err(SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_claim_file_exists",
                    "claim file changed before publication; pass a fresh --claim-file",
                ));
            }
        }
    } else {
        crate::os::files::rename_noreplace_in_dir(&parent_fd, OsStr::new(&tmp_name), name)
    };
    if let Err(e) = publish_res {
        let _ = crate::os::files::unlink_in_dir(&parent_fd, OsStr::new(&tmp_name), false);
        if e.kind() == io::ErrorKind::AlreadyExists {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_claim_file_exists",
                "claim file already exists; pass a fresh --claim-file",
            ));
        }
        return Err(SpoolError::internal(
            "spool_claim_file_failed",
            format!("publish claim file: {e}"),
        ));
    }
    parent_fd.sync_all().map_err(|e| {
        SpoolError::internal("spool_claim_file_failed", format!("fsync claim dir: {e}"))
    })?;
    Ok(())
}

#[cfg(unix)]
fn read_private_claim_file(path: &Path) -> SpoolResult<Zeroizing<String>> {
    let abs = expand_spool_dir(path)?;
    let parent = abs.parent().ok_or_else(|| {
        SpoolError::invalid("spool_claim_file_invalid", "invalid claim file path")
    })?;
    let name = abs.file_name().ok_or_else(|| {
        SpoolError::invalid("spool_claim_file_invalid", "invalid claim file name")
    })?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_unreadable",
            format!("cannot resolve claim file directory: {e}"),
        )
    })?;
    let parent_fd = crate::os::files::open_dir_nofollow(&canon_parent).map_err(|e| {
        SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_unreadable",
            format!("cannot open claim file directory: {e}"),
        )
    })?;
    let file = crate::os::files::openat_nofollow_rdonly(&parent_fd, name, true).map_err(|e| {
        SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_unreadable",
            format!("cannot open claim file: {e}"),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        SpoolError::internal("spool_claim_file_failed", format!("stat claim file: {e}"))
    })?;
    if !meta.file_type().is_file() {
        return Err(SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_invalid",
            "claim file is not a regular file",
        ));
    }
    let current_uid = crate::os::account::euid();
    if meta.uid() != current_uid {
        return Err(SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_owner",
            "claim file is owned by a different UID",
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_permissions",
            "claim file must have 0600 permissions (no group/other access)",
        ));
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(1025).read_to_end(&mut raw).map_err(|e| {
        SpoolError::internal("spool_claim_file_failed", format!("read claim file: {e}"))
    })?;
    if raw.len() > 1024 || raw.is_empty() {
        return Err(SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_invalid",
            "claim file is empty or oversized",
        ));
    }
    let s = String::from_utf8(raw.to_vec()).map_err(|_| {
        SpoolError::new(
            SpoolExit::Conflict,
            "spool_claim_file_invalid",
            "claim file is not valid UTF-8",
        )
    })?;
    Ok(Zeroizing::new(s))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_unique_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}
