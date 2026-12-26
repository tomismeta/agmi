use super::*;
#[cfg(unix)]
use crate::decision::spool_arbiter::{
    self as arbiter, Arbiter, ClaimAction, ClaimBinding, CleanupAction, CleanupOutcome,
    CleanupPhase, CollectAction, IoOutcome, Observation, Publication, PublishAction,
    RecoveryAction, ReplayAction, ReplayRelation, ResponseObs, Terminal, TimeBand, TimeoutPolicy,
    Waiter, WithdrawAction,
};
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
    pub corrupt_entries: usize,
    pub active_claimed: usize,
    pub slots: u32,
    pub requests: Vec<ListItem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollReport {
    pub corrupt_entries: usize,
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
    pub corrupt_entries: usize,
    pub repaired_orphans: usize,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RootIdentity {
    root: (u64, u64),
    lock: (u64, u64),
}

#[derive(Debug)]
pub struct PreflightSlotGuard {
    identity: RootIdentity,
    _file: File,
}

#[derive(Debug)]
pub struct WaiterGuard {
    identity: RootIdentity,
    index: IndexEntry,
    _file: File,
}

impl WaiterGuard {
    pub fn request_id(&self) -> &str {
        &self.index.request_id
    }
}

#[derive(Debug)]
enum PublishError {
    AlreadyExists,
    NotCreated(io::Error),
    DirSyncFailed(io::Error),
    Indeterminate(io::Error),
}

struct MetaLockGuard {
    _file: File,
}

pub struct SpoolDir {
    path: PathBuf,
    root: File,
    identity: RootIdentity,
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
    let Some(resolved) = crate::fs_util::canonicalize_existing_prefix(path) else {
        return true;
    };
    if crate::fs_util::is_reserved_system_namespace(path)
        || crate::fs_util::is_reserved_system_namespace(&resolved)
    {
        return true;
    }
    if let Some(root) = spool_root {
        let Some(canon_root) = crate::fs_util::canonicalize_existing_prefix(root) else {
            return true;
        };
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
                | "spool-webhook.secret"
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
    let Some(resolved) = crate::fs_util::canonicalize_existing_prefix(&abs) else {
        return Err(SpoolError::invalid(
            "spool_invalid_path",
            format!(
                "spool directory '{}' could not be safely resolved",
                abs.display()
            ),
        ));
    };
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
        let Some(td_resolved) = crate::fs_util::canonicalize_existing_prefix(&td_abs) else {
            return Err(SpoolError::invalid(
                "spool_invalid_path",
                "TMPDIR could not be safely resolved",
            ));
        };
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

#[cfg(unix)]
pub fn read_spool_identity_if_present(path: &Path) -> SpoolResult<Option<(String, String)>> {
    let abs = expand_spool_dir(path)?;
    let root = match crate::os::files::open_dir_nofollow(&abs) {
        Ok(root) => root,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SpoolError::invalid("spool_unavailable", e.to_string())),
    };
    Ok(read_meta(&root)?.map(|meta| (meta.spool_id, meta.profile_digest)))
}

#[cfg(unix)]
fn read_meta(root: &File) -> SpoolResult<Option<SpoolMeta>> {
    let bytes = match read_bounded_in_dir(root, "spool.json", 64 * 1024) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SpoolError::invalid("spool_meta_invalid", e.to_string())),
    };
    let meta: SpoolMeta = decode_unique_json(&bytes).map_err(|e| {
        SpoolError::invalid("spool_meta_invalid", format!("invalid spool.json: {e}"))
    })?;
    meta.validate()?;
    Ok(Some(meta))
}

#[cfg(not(unix))]
pub fn read_spool_identity_if_present(_path: &Path) -> SpoolResult<Option<(String, String)>> {
    Ok(None)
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

    create_missing_parents_private(&abs).map_err(|e| {
        SpoolError::internal("spool_init_failed", format!("cannot create spool dir: {e}"))
    })?;

    let root = crate::os::files::open_dir_nofollow(&abs).map_err(|e| {
        SpoolError::internal(
            "spool_open_failed",
            format!("cannot open spool dir '{}' safely: {e}", abs.display()),
        )
    })?;
    if root
        .metadata()
        .map_err(|e| SpoolError::internal("spool_stat_failed", e.to_string()))?
        .uid()
        != crate::os::account::euid()
    {
        return Err(SpoolError::invalid(
            "spool_wrong_owner",
            "spool root has a different owner",
        ));
    }
    if let Some(existing) = read_meta(&root)? {
        if existing.settings() != settings {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_meta_mismatch",
                "existing spool.json settings differ from requested init settings",
            ));
        }
        let spool = SpoolDir::open_inner(&abs, enforce_env_and_fs)?;
        let _lock = spool.lock_meta()?;
        ensure_slot_files(&spool.slots, existing.slots.get())?;
        sync_dir(&spool.root)?;
        return Ok(existing);
    }
    if fs::read_dir(&abs)
        .map_err(|e| SpoolError::internal("spool_readdir_failed", e.to_string()))?
        .next()
        .is_some()
    {
        return Err(SpoolError::new(
            SpoolExit::Conflict,
            "spool_non_empty",
            "refusing to initialize a nonempty directory without valid spool metadata",
        ));
    }
    if enforce_env_and_fs && !check_local_persistent_fs(&root)? {
        return Err(SpoolError::invalid(
            "spool_unsupported_fs",
            "spool directory must reside on a local persistent filesystem (ext4/xfs/btrfs/apfs)",
        ));
    }

    crate::os::files::fchmod_fd(&root, 0o700).map_err(|e| {
        SpoolError::internal("spool_init_failed", format!("fchmod spool root: {e}"))
    })?;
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
        Err(
            PublishError::NotCreated(e)
            | PublishError::DirSyncFailed(e)
            | PublishError::Indeterminate(e),
        ) => {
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

        let meta = read_meta(&root)?
            .ok_or_else(|| SpoolError::invalid("spool_meta_missing", "cannot find spool.json"))?;

        Ok(Self {
            path: abs,
            root,
            identity: RootIdentity {
                root: (root_dev, root_meta.ino()),
                lock: lock_identity,
            },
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
        self.acquire_meta(false)
    }

    fn acquire_meta(&self, nonblocking: bool) -> SpoolResult<MetaLockGuard> {
        let file = crate::os::files::openat_rdwr_nofollow(&self.root, OsStr::new(".lock"), None)
            .map_err(|e| SpoolError::internal("spool_lock_failed", format!("open .lock: {e}")))?;
        let id = crate::os::files::fstat_identity(file.as_fd())
            .map_err(|e| SpoolError::internal("spool_lock_failed", format!("fstat .lock: {e}")))?;
        if id != self.identity.lock {
            return Err(SpoolError::internal(
                "spool_lock_replaced",
                ".lock inode changed unexpectedly",
            ));
        }
        let acquired = if nonblocking {
            crate::os::files::try_lock_exclusive(&file)
        } else {
            crate::os::files::lock_exclusive_blocking(&file).map(|()| true)
        }
        .map_err(|e| SpoolError::internal("spool_lock_failed", format!("flock .lock: {e}")))?;
        if !acquired {
            return Err(SpoolError::new(
                SpoolExit::Lost,
                "spool_busy",
                "spool metadata lock is busy",
            ));
        }
        let path_id = crate::os::files::fstatat_identity_nofollow(&self.root, OsStr::new(".lock"))
            .map_err(|e| {
                SpoolError::internal("spool_lock_failed", format!("fstatat .lock: {e}"))
            })?;
        if path_id != self.identity.lock {
            return Err(SpoolError::internal(
                "spool_lock_replaced",
                ".lock was replaced while acquiring lock",
            ));
        }
        Ok(MetaLockGuard { _file: file })
    }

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

    fn observe(&self, idx: &IndexEntry, state: &ArbiterState, now: u64) -> Observation {
        let mut obs = self.evidence(&idx.payload_sha256, state);
        obs.time = arbiter::time_band(
            now,
            idx.claim_deadline_unix_ms,
            idx.expires_unix_ms,
            self.meta.min_claim_seconds.saturating_mul(1000),
            u64::MAX,
        );
        obs
    }

    fn evidence(&self, payload: &str, state: &ArbiterState) -> Observation {
        let (arbiter, binding) = match state {
            ArbiterState::Claim(info) if info.payload_sha256 == payload => {
                (Arbiter::Claim, ClaimBinding::Matching)
            }
            ArbiterState::Claim(_) => (Arbiter::Claim, ClaimBinding::Foreign),
            ArbiterState::Void => (Arbiter::Void, ClaimBinding::Matching),
            ArbiterState::Missing => (Arbiter::Missing, ClaimBinding::Matching),
            ArbiterState::Corrupt => (Arbiter::Corrupt, ClaimBinding::Unknown),
        };
        Observation {
            publication: Publication::VisibleDurable,
            arbiter,
            binding,
            waiter: Waiter::Unknown,
            response: ResponseObs::Missing,
            terminal: Terminal::None,
            replay: ReplayRelation::Unknown,
            time: TimeBand::Expired,
            policy: match self.meta.slot_on_timeout {
                SlotOnTimeout::Free => TimeoutPolicy::Free,
                SlotOnTimeout::Hold => TimeoutPolicy::Hold,
            },
            root_matches: true,
            request_matches: true,
            index_readable: true,
        }
    }

    fn response_evidence(&self, idx: &IndexEntry, obs: &mut Observation) -> Option<ResponseRecord> {
        let name = format!("{}.json", idx.request_id);
        let bytes = match self.read_optional_in_dir(&self.responses, &name, MAX_RESPONSE_FILE_BYTES)
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(_) => {
                obs.response = ResponseObs::Unreadable;
                return None;
            }
        };
        let Ok(record) = decode_unique_json::<ResponseRecord>(&bytes) else {
            obs.response = ResponseObs::Malformed;
            return None;
        };
        obs.response = if obs.arbiter != Arbiter::Claim
            || obs.binding != ClaimBinding::Matching
            || !record.is_bound(&idx.request_id, &idx.payload_sha256)
        {
            ResponseObs::Unbound
        } else if record.responded_at_ms >= idx.expires_unix_ms {
            ResponseObs::BoundLate
        } else {
            ResponseObs::BoundOnTime
        };
        Some(record)
    }

    fn sweep_locked(&self, _lock: &MetaLockGuard, now_ms: u64) -> SpoolResult<SweepReport> {
        let mut report = SweepReport::default();
        for id in self.list_live_request_ids()? {
            if self.is_waiter_alive(&id)? {
                continue;
            }
            let Ok(idx) = self.read_index_entry(&id) else {
                report.corrupt_entries += 1;
                continue;
            };
            let state = self.read_arbiter(&id)?;
            let mut obs = self.observe(&idx, &state, now_ms);
            obs.waiter = Waiter::Dead;
            let response = self.response_evidence(&idx, &mut obs);
            if let Some(tomb) = self.read_tombstone(&id)? {
                if check_receipt(&idx, &tomb, obs, response.as_ref()).is_err() {
                    report.corrupt_entries += 1;
                    continue;
                }
                sync_dir(&self.tombstones)?;
                self.unlink_live_request_locked(&id)?;
                continue;
            }
            match arbiter::recovery_action(obs, false) {
                RecoveryAction::VoidDead => {
                    if obs.arbiter == Arbiter::Void {
                        sync_dir(&self.claims)?;
                        self.retire(&idx, TombstoneStatus::Void, None)?;
                        report.terminalized_voids += 1;
                    } else {
                        self.void_dead_waiter_locked(&idx, now_ms)?;
                        report.voided_unclaimed += 1;
                    }
                }
                RecoveryAction::TerminalizeLate => {
                    sync_dir(&self.responses)?;
                    self.retire(&idx, TombstoneStatus::Late, response.as_ref())?;
                    report.terminalized_responses += 1;
                }
                RecoveryAction::AbandonExpired => {
                    self.retire(&idx, TombstoneStatus::Abandoned, None)?;
                    report.expired_abandoned += 1;
                }
                RecoveryAction::Quarantine => report.corrupt_entries += 1,
                RecoveryAction::Retain | RecoveryAction::Refuse => {}
            }
        }
        Ok(report)
    }

    pub fn preflight_reserve(&self) -> SpoolResult<PreflightSlotGuard> {
        let lock = self.acquire_meta(true)?;
        self.sweep_locked(&lock, now_unix_ms())?;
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
            return Ok(PreflightSlotGuard {
                identity: self.identity,
                _file: file,
            });
        }
        Err(SpoolError::new(
            SpoolExit::Lost,
            "spool_busy",
            "all spool slots are currently reserved",
        ))
    }

    pub fn publish_request(
        &self,
        slot_guard: PreflightSlotGuard,
        payload: &RequestPayload,
    ) -> SpoolResult<(WaiterGuard, IndexEntry)> {
        self.publish_request_before(slot_guard, payload, None, None)
    }

    pub(crate) fn publish_request_before(
        &self,
        slot_guard: PreflightSlotGuard,
        payload: &RequestPayload,
        claim_before: Option<std::time::Instant>,
        admit_before: Option<std::time::Instant>,
    ) -> SpoolResult<(WaiterGuard, IndexEntry)> {
        if slot_guard.identity != self.identity {
            return Err(guard_mismatch());
        }
        validate_uuid_v4(&payload.request_id)?;
        let started = std::time::Instant::now();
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

        let id = &payload.request_id;
        let json_name = format!("{id}.json");
        let waiter_name = format!("{id}.lock");
        let _lock = self.acquire_meta(true)?;
        if self.entry_exists(&self.requests, &json_name)?
            || self.entry_exists(&self.index, &json_name)?
            || self.entry_exists(&self.responses, &json_name)?
            || self.entry_exists(&self.claims, id)?
            || self.entry_exists(&self.tombstones, id)?
        {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_request_id_reused",
                "request_id already exists in spool",
            ));
        }
        let waiter_file = crate::os::files::openat_create_new(
            &self.waiters,
            OsStr::new(&waiter_name),
            0o600,
            false,
        )
        .map_err(|e| SpoolError::internal("spool_waiter_failed", format!("create waiter: {e}")))?;
        let publish = || -> SpoolResult<()> {
            if !crate::os::files::try_lock_exclusive(&waiter_file)
                .map_err(|e| SpoolError::internal("spool_waiter_failed", e.to_string()))?
            {
                return Err(SpoolError::internal(
                    "spool_waiter_failed",
                    "waiter lock is busy",
                ));
            }
            sync_dir(&self.waiters)?;
            let staged_idx = stage_tmp_file(&self.tmp, "idx", &index_bytes)?;
            publish_staged_noreplace(&self.tmp, &staged_idx, &self.index, &json_name)
                .map_err(|e| publish_error("spool_index_publish_failed", e))?;
            let staged_req = stage_tmp_file(&self.tmp, "req", &payload_bytes)?;
            let now = std::time::Instant::now();
            let wall = now_unix_ms();
            let stale = admit_before.is_some_and(|at| now >= at);
            if stale
                || claim_before.is_some_and(|at| now >= at)
                || wall >= payload.expires_unix_ms
                || wall >= payload.claim_deadline_unix_ms
                || now.duration_since(started).as_millis()
                    >= u128::from(payload.claim_deadline_unix_ms.saturating_sub(now_ms))
            {
                cleanup_tmp(&self.tmp, &staged_req)?;
                sync_dir(&self.tmp)?;
                return Err(SpoolError::new(
                    SpoolExit::TooLate,
                    if stale {
                        "model_launch_no_longer_current"
                    } else {
                        "spool_request_expired"
                    },
                    "request launch or claim window closed before publication",
                ));
            }
            let result =
                publish_staged_noreplace(&self.tmp, &staged_req, &self.requests, &json_name);
            let action = arbiter::classify_publish(publish_outcome(&result));
            result.map_err(|e| {
                publish_error(
                    if action == PublishAction::NotStarted {
                        "spool_publish_not_started"
                    } else {
                        "spool_publish_post_visibility_fault"
                    },
                    e,
                )
            })
        };
        if let Err(error) = publish() {
            if error.reason != "spool_publish_post_visibility_fault" {
                if error.reason != "spool_index_publish_failed" || error.exit != SpoolExit::Conflict
                {
                    unlink_entry(&self.index, &json_name)?;
                    sync_dir(&self.index)?;
                }
                unlink_entry(&self.waiters, &waiter_name)?;
                sync_dir(&self.waiters)?;
            }
            return Err(error);
        }
        drop(slot_guard);
        Ok((
            WaiterGuard {
                identity: self.identity,
                index: index_entry.clone(),
                _file: waiter_file,
            },
            index_entry,
        ))
    }

    fn check_waiter(&self, waiter: &WaiterGuard, index: &IndexEntry) -> SpoolResult<()> {
        if waiter.identity != self.identity || waiter.index != *index {
            return Err(guard_mismatch());
        }
        Ok(())
    }

    pub fn waiter_try_collect_response(
        &self,
        waiter: &WaiterGuard,
        index: &IndexEntry,
    ) -> SpoolResult<Option<ResponseRecord>> {
        self.check_waiter(waiter, index)?;
        let id = waiter.request_id();
        let name = format!("{id}.json");
        if !self.entry_exists(&self.responses, &name)? {
            return Ok(None);
        }
        let _lock = match self.acquire_meta(true) {
            Err(e) if e.reason == "spool_busy" => return Ok(None),
            result => result?,
        };
        let state = self.read_arbiter(id)?;
        let mut obs = self.observe(index, &state, now_unix_ms());
        obs.waiter = Waiter::Alive;
        let record = self.response_evidence(index, &mut obs);
        if let Some(tomb) = self.read_tombstone(id)? {
            check_receipt(index, &tomb, obs, record.as_ref())?;
            sync_dir(&self.tombstones)?;
            return match tomb.status {
                TombstoneStatus::Done => Ok(record),
                TombstoneStatus::Late => Err(response_late()),
                _ => Err(corrupt_evidence()),
            };
        }
        obs.request_matches =
            self.entry_exists(&self.requests, &name)? && self.read_index_entry(id)? == *index;
        let status = match arbiter::collect_action(obs) {
            CollectAction::Wait => return Ok(None),
            CollectAction::RejectUnknown => return Err(corrupt_evidence()),
            CollectAction::RecordDone => TombstoneStatus::Done,
            CollectAction::RecordLate => TombstoneStatus::Late,
        };
        self.verify_payload(index)?;
        sync_dir(&self.responses)?;
        self.retire(index, status, record.as_ref())?;
        if status == TombstoneStatus::Late {
            return Err(response_late());
        }
        Ok(record)
    }

    pub fn is_claimed(&self, id: &str) -> SpoolResult<bool> {
        validate_uuid_v4(id)?;
        match self.read_arbiter(id)? {
            ArbiterState::Claim(_) => Ok(true),
            ArbiterState::Corrupt => Err(corrupt_evidence()),
            ArbiterState::Void | ArbiterState::Missing => Ok(false),
        }
    }

    pub fn waiter_try_void(
        &self,
        waiter: &WaiterGuard,
        index: &IndexEntry,
        reason: VoidReason,
    ) -> SpoolResult<bool> {
        self.check_waiter(waiter, index)?;
        let _lock = self.acquire_meta(true)?;
        let id = waiter.request_id();
        let state = self.read_arbiter(id)?;
        let mut obs = self.observe(index, &state, now_unix_ms());
        obs.waiter = Waiter::Alive;
        let response = self.response_evidence(index, &mut obs);
        if let Some(tomb) = self.read_tombstone(id)? {
            check_receipt(index, &tomb, obs, response.as_ref())?;
            sync_dir(&self.tombstones)?;
            return Ok(tomb.status == TombstoneStatus::Void);
        }
        obs.request_matches = self.entry_exists(&self.requests, &format!("{id}.json"))?
            && self.read_index_entry(id)? == *index;
        match arbiter::withdraw_action(obs, IoOutcome::Durable) {
            WithdrawAction::Fault => return Err(corrupt_evidence()),
            WithdrawAction::ClaimedOrUncertain => return Ok(false),
            WithdrawAction::ProvenVoid => {}
        }
        if obs.arbiter == Arbiter::Missing {
            self.publish_void(id, reason, now_unix_ms())?;
        } else {
            sync_dir(&self.claims)?;
        }
        self.retire(index, TombstoneStatus::Void, None)?;
        Ok(true)
    }

    pub fn record_webhook_status(&self, status: Value) -> SpoolResult<()> {
        let bytes = serde_json::to_vec(&webhook_status(status))
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        let staged = stage_tmp_file(&self.tmp, "wh", &bytes)?;
        if let Err(e) = crate::os::files::rename_in_dir(
            &self.root,
            OsStr::new(&format!(".tmp/{staged}")),
            OsStr::new(".last-webhook.json"),
        ) {
            cleanup_tmp(&self.tmp, &staged)?;
            return Err(SpoolError::internal(
                "spool_webhook_status_failed",
                e.to_string(),
            ));
        }
        sync_dir(&self.root)
    }

    pub fn list(&self) -> SpoolResult<ListReport> {
        let now_ms = now_unix_ms();
        let ids = self.list_live_request_ids()?;
        let mut active_claimed = 0usize;
        let mut requests = Vec::with_capacity(ids.len());
        let mut corrupt_entries = 0;
        for id in ids {
            let Ok(idx) = self.read_index_entry(&id) else {
                corrupt_entries += 1;
                continue;
            };
            let state = match self.inspect_arbiter(&idx)? {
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
                    corrupt_entries += 1;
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
        requests.sort_by(|a, b| {
            a.claim_deadline_unix_ms
                .cmp(&b.claim_deadline_unix_ms)
                .then_with(|| a.request_id.cmp(&b.request_id))
        });
        Ok(ListReport {
            corrupt_entries,
            active_claimed,
            slots: self.meta.slots.get(),
            requests,
        })
    }

    pub fn poll(&self, wake_on_stuck: bool) -> SpoolResult<(SpoolExit, PollReport)> {
        let now_ms = now_unix_ms();
        let ids = self.list_live_request_ids()?;
        let mut active_claimed = 0usize;
        let mut stuck_claims = 0usize;
        let mut saw_expired = false;
        let mut corrupt_entries = 0;
        let mut best: Option<((u8, u64), IndexEntry)> = None;
        let min_claim_ms = self.meta.min_claim_seconds.saturating_mul(1000);

        for id in ids {
            let Ok(idx) = self.read_index_entry(&id) else {
                corrupt_entries += 1;
                continue;
            };
            match self.inspect_arbiter(&idx)? {
                ArbiterState::Claim(_) => {
                    active_claimed += 1;
                    if now_ms >= idx.expires_unix_ms && !self.is_waiter_alive(&id)? {
                        stuck_claims += 1;
                    }
                }
                ArbiterState::Corrupt => {
                    corrupt_entries += 1;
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
                    corrupt_entries,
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
                    corrupt_entries,
                    action: "wake_stuck".to_owned(),
                    reason: Some("stuck_claim".to_owned()),
                    request_id: None,
                    task: None,
                    remaining_ms: None,
                    stuck_claims,
                },
            ));
        }

        let reason = if corrupt_entries > 0 {
            "corrupt_entries"
        } else if stuck_claims > 0 {
            "stuck_claim"
        } else if active_claimed >= self.meta.slots.get() as usize {
            "claimed_active"
        } else if saw_expired {
            "expired_only"
        } else {
            "idle"
        };
        let (exit, action) = if corrupt_entries == 0 {
            (SpoolExit::Idle, "silent")
        } else {
            (SpoolExit::Internal, "corrupt")
        };
        Ok((
            exit,
            PollReport {
                corrupt_entries,
                action: action.to_owned(),
                reason: Some(reason.to_owned()),
                request_id: None,
                task: None,
                remaining_ms: None,
                stuck_claims,
            },
        ))
    }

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

        let _lock = self.lock_meta()?;
        let started = std::time::Instant::now();
        let now_ms = now_unix_ms();
        let existing = self.claim_destination(&claim_path, &selector)?;
        let target_id = match selector {
            ClaimSelector::Id(id) => {
                validate_uuid_v4(&id)?;
                id
            }
            ClaimSelector::Next { task } => {
                let mut best: Option<IndexEntry> = None;
                let mut active = 0;
                for id in self.list_live_request_ids()? {
                    let idx = self.read_index_entry(&id)?;
                    let state = self.inspect_arbiter(&idx)?;
                    match state {
                        ArbiterState::Claim(_) | ArbiterState::Corrupt => active += 1,
                        ArbiterState::Void => {}
                        ArbiterState::Missing => {
                            if task.is_some_and(|t| t != idx.task)
                                || self.entry_exists(&self.tombstones, &id)?
                            {
                                continue;
                            }
                            if !self.is_waiter_alive(&id)? {
                                self.void_dead_waiter_locked(&idx, now_ms)?;
                                continue;
                            }
                            if self.observe(&idx, &state, now_ms).time != TimeBand::Claimable {
                                continue;
                            }
                            if best
                                .as_ref()
                                .is_none_or(|candidate| claim_order(&idx) < claim_order(candidate))
                            {
                                best = Some(idx);
                            }
                        }
                    }
                }
                if active >= self.meta.slots.get() {
                    return Err(SpoolError::new(
                        SpoolExit::Idle,
                        "spool_claimed_active",
                        "all spool slots already have an active claim",
                    ));
                }
                best.ok_or_else(|| {
                    SpoolError::new(
                        SpoolExit::Idle,
                        "spool_idle",
                        "no claimable requests available",
                    )
                })?
                .request_id
            }
        };
        let name = format!("{target_id}.json");
        if self.entry_exists(&self.tombstones, &target_id)?
            || !self.entry_exists(&self.requests, &name)?
        {
            return Err(SpoolError::new(
                SpoolExit::Void,
                "spool_already_terminal",
                "request is not active",
            ));
        }
        let idx = self.read_index_entry(&target_id)?;
        let state = self.read_arbiter(&target_id)?;
        let mut obs = self.observe(&idx, &state, now_ms);
        if let ArbiterState::Claim(_) = &state
            && obs.binding != ClaimBinding::Matching
        {
            return Err(corrupt_evidence());
        }
        // Validate any published response against stored claim-to-payload integrity BEFORE
        // marking claimant-relative ownership as Foreign so a competing claim after `respond`
        // or `fail` classifies as Lost (exit 10), not corrupt evidence (exit 1).
        drop(self.response_evidence(&idx, &mut obs));
        if let ArbiterState::Claim(info) = &state
            && !existing
                .as_ref()
                .is_some_and(|proof| ct_eq(proof.hash.as_bytes(), info.claim_hash.as_bytes()))
        {
            obs.binding = ClaimBinding::Foreign;
        }
        let remaining = || {
            idx.expires_unix_ms
                .saturating_sub(now_ms)
                .saturating_sub(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
                .min(idx.expires_unix_ms.saturating_sub(now_unix_ms()))
        };
        let check = || -> SpoolResult<ClaimAction> {
            let mut fresh = obs;
            fresh.waiter = if self.is_waiter_alive(&target_id)? {
                Waiter::Alive
            } else {
                Waiter::Dead
            };
            fresh.time = arbiter::time_band(
                now_unix_ms(),
                idx.claim_deadline_unix_ms,
                idx.expires_unix_ms,
                self.meta.min_claim_seconds.saturating_mul(1000),
                remaining(),
            );
            let action = arbiter::claim_action(fresh);
            match action {
                ClaimAction::Publish | ClaimAction::ConfirmOwner => Ok(action),
                ClaimAction::Gone if fresh.arbiter == Arbiter::Void => Err(SpoolError::new(
                    SpoolExit::Void,
                    "spool_already_void",
                    "request was already voided",
                )),
                ClaimAction::Gone => {
                    self.void_dead_waiter_locked(&idx, now_unix_ms())?;
                    Err(SpoolError::new(
                        SpoolExit::Gone,
                        "spool_waiter_gone",
                        "waiter is gone; request voided",
                    ))
                }
                ClaimAction::TooLate => Err(SpoolError::new(
                    SpoolExit::TooLate,
                    "spool_claim_too_late",
                    "remaining time is below claim cutoff",
                )),
                ClaimAction::Lost => Err(SpoolError::new(
                    SpoolExit::Lost,
                    "spool_claim_lost",
                    "request already claimed by another worker",
                )),
                ClaimAction::Conflict | ClaimAction::Fault => Err(corrupt_evidence()),
            }
        };
        if check()? == ClaimAction::ConfirmOwner {
            sync_dir(&self.claims)?;
            self.needed_locked(&target_id)?;
        } else {
            self.verify_payload(&idx)?;
            let mut raw_secret = Zeroizing::new([0u8; 32]);
            crate::os::account::fill_entropy(&mut *raw_secret).map_err(|e| {
                SpoolError::internal("entropy_failed", format!("entropy failed: {e}"))
            })?;
            let secret = Zeroizing::new(hex_lower(&*raw_secret));
            let claim = ArbiterRecord::Claim {
                worker: worker.to_owned(),
                claim_hash: sha256_hex(secret.as_bytes()),
                payload_sha256: idx.payload_sha256.clone(),
                claimed_at_ms: now_unix_ms(),
            };
            let bytes = serde_json::to_vec(&claim)
                .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
            let staged = stage_tmp_file(&self.tmp, "claim", &bytes)?;
            let proof = match write_private_claim_file(
                &claim_path,
                secret.as_bytes(),
                existing.map(|p| p.identity),
            ) {
                Ok(proof) => proof,
                Err(e) => {
                    cleanup_tmp(&self.tmp, &staged)?;
                    return Err(e);
                }
            };
            if let Err(e) = check() {
                proof.remove_if_owned()?;
                cleanup_tmp(&self.tmp, &staged)?;
                return Err(e);
            }
            if let Err(err) = publish_staged_noreplace(&self.tmp, &staged, &self.claims, &target_id)
            {
                if matches!(
                    err,
                    PublishError::AlreadyExists | PublishError::NotCreated(_)
                ) {
                    proof.remove_if_owned()?;
                }
                if matches!(err, PublishError::AlreadyExists) {
                    sync_dir(&self.claims)?;
                    return Err(SpoolError::new(
                        SpoolExit::Lost,
                        "spool_claim_lost",
                        "another arbiter already won",
                    ));
                }
                return Err(publish_error("spool_claim_failed", err));
            }
        }
        let remaining_ms = remaining();
        Ok(ClaimReport {
            request_id: idx.request_id,
            task: idx.task,
            expires_unix_ms: idx.expires_unix_ms,
            remaining_ms,
            payload_sha256: idx.payload_sha256,
        })
    }

    fn verify_payload(&self, idx: &IndexEntry) -> SpoolResult<()> {
        let bytes = read_bounded_in_dir(
            &self.requests,
            &format!("{}.json", idx.request_id),
            MAX_REQUEST_BYTES,
        )
        .map_err(|e| SpoolError::internal("spool_read_failed", format!("read request: {e}")))?;
        if idx.payload_bytes as usize != bytes.len() || sha256_hex(&bytes) != idx.payload_sha256 {
            return Err(SpoolError::internal(
                "spool_request_corrupt",
                "request payload digest mismatch",
            ));
        }
        Ok(())
    }

    fn claim_destination(
        &self,
        path: &Path,
        selector: &ClaimSelector,
    ) -> SpoolResult<Option<ExistingProof>> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if matches!(selector, ClaimSelector::Next { .. }) {
                    let parent = path.parent().ok_or_else(claim_file_conflict)?;
                    create_missing_parents_private(parent).map_err(claim_io)?;
                    let dir = crate::os::files::open_dir_nofollow(
                        &fs::canonicalize(parent).map_err(claim_io)?,
                    )
                    .map_err(claim_io)?;
                    let tmp = stage_tmp_file(&dir, "claim", &[])?;
                    cleanup_tmp(&dir, &tmp)?;
                }
                return Ok(None);
            }
            Err(e) => return Err(claim_io(e)),
        };
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(claim_file_conflict());
        }
        let existing = read_private_claim_file(path).map_err(|_| claim_file_conflict())?;
        let token = existing.strip_suffix('\n').unwrap_or(&existing);
        if !crate::fs_util::is_lower_hex(token, 64) {
            return Err(claim_file_conflict());
        }
        let proof = ExistingProof {
            hash: sha256_hex(token.as_bytes()),
            identity: (meta.dev(), meta.ino()),
        };
        let matches_claim = |id: &str| -> SpoolResult<Option<ClaimInfo>> {
            if let ArbiterState::Claim(info) = self.read_arbiter(id)?
                && ct_eq(proof.hash.as_bytes(), info.claim_hash.as_bytes())
            {
                return Ok(Some(info));
            }
            Ok(None)
        };
        if let ClaimSelector::Id(id) = selector {
            validate_uuid_v4(id)?;
            if matches_claim(id)?.is_some() {
                return Ok(Some(proof));
            }
        }
        for id in self.list_live_request_ids()? {
            if matches_claim(&id)?.is_some() {
                return Err(SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_claim_file_in_use",
                    "claim file already proves another active claim; pass a distinct --claim-file",
                ));
            }
        }
        for id in list_dir_names(&self.path.join("tombstones"))? {
            if is_strict_uuid_v4(&id)
                && let Some(info) = matches_claim(&id)?
                && let Some(tomb) = self.read_tombstone(&id)?
                && tomb.payload_sha256 == info.payload_sha256
                && tomb.status != TombstoneStatus::Void
            {
                return Ok(Some(proof));
            }
        }
        Err(claim_file_conflict())
    }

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

    pub fn needed(&self, id: &str) -> SpoolResult<()> {
        validate_uuid_v4(id)?;
        let _lock = self.lock_meta()?;
        self.needed_locked(id)
    }

    fn needed_locked(&self, id: &str) -> SpoolResult<()> {
        let name = format!("{id}.json");
        if self.entry_exists(&self.tombstones, id)?
            || self.entry_exists(&self.responses, &name)?
            || !self.entry_exists(&self.requests, &name)?
        {
            return Err(SpoolError::new(
                SpoolExit::Void,
                "spool_already_terminal",
                "request is no longer needed",
            ));
        }
        let idx = self.read_index_entry(id)?;
        match self.read_arbiter(id)? {
            ArbiterState::Claim(info) if info.payload_sha256 == idx.payload_sha256 => {}
            ArbiterState::Claim(_) | ArbiterState::Corrupt => return Err(corrupt_evidence()),
            _ => {
                return Err(SpoolError::new(
                    SpoolExit::Void,
                    "spool_not_claimed",
                    "request has no committed claim",
                ));
            }
        }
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
        if run_id.as_deref().is_some_and(|rid| !valid_run_id(rid)) {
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
        if !valid_fail_reason(&reason) {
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

        self.commit_response(
            ResponseRecord {
                request_id: id.to_owned(),
                payload_sha256: claim.payload_sha256,
                response_sha256,
                kind,
                artifact,
                fail_reason,
                tools_used,
                fallback_used,
                run_id,
                responded_at_ms: 0,
            },
            &claim.claim_hash,
        )
    }

    pub(super) fn commit_response(
        &self,
        mut record: ResponseRecord,
        claim_hash: &str,
    ) -> SpoolResult<ResponseRecord> {
        let _lock = self.lock_meta()?;
        let id = validate_uuid_v4(&record.request_id)?;
        let state = self.read_arbiter(id)?;
        let mut obs = self.evidence(&record.payload_sha256, &state);
        if !matches!(&state, ArbiterState::Claim(info)
            if ct_eq(info.claim_hash.as_bytes(), claim_hash.as_bytes())
                && info.payload_sha256 == record.payload_sha256)
        {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_claim_unauthorized",
                "committed claim changed before response",
            ));
        }
        let json_name = format!("{id}.json");
        let mut existing = None;
        let idx = if let Some(tomb) = self.read_tombstone(id)? {
            if tomb.payload_sha256 != record.payload_sha256 {
                return Err(corrupt_evidence());
            }
            obs.publication = Publication::Retired;
            obs.terminal = match tomb.status {
                TombstoneStatus::Void => Terminal::Void,
                TombstoneStatus::Abandoned => Terminal::Abandoned,
                TombstoneStatus::Done => Terminal::Done,
                TombstoneStatus::Late => Terminal::Late,
            };
            obs.replay = replay_relation(tomb.response_sha256.as_deref(), &record.response_sha256);
            None
        } else {
            let idx = self.read_index_entry(id)?;
            if idx.payload_sha256 != record.payload_sha256 {
                return Err(corrupt_evidence());
            }
            self.verify_payload(&idx)?;
            existing = self.response_evidence(&idx, &mut obs);
            obs.replay = replay_relation(
                existing.as_ref().map(|r| r.response_sha256.as_str()),
                &record.response_sha256,
            );
            Some(idx)
        };
        match arbiter::replay_action(obs) {
            ReplayAction::Conflict => {
                return Err(SpoolError::new(
                    SpoolExit::Conflict,
                    "spool_response_conflict",
                    "different response already committed",
                ));
            }
            ReplayAction::Void => {
                return Err(SpoolError::new(
                    SpoolExit::Void,
                    "spool_already_terminal",
                    "request was voided or abandoned",
                ));
            }
            ReplayAction::Fault => return Err(corrupt_evidence()),
            ReplayAction::Acknowledge => {
                if let Some(existing) = existing {
                    sync_dir(&self.responses)?;
                    if !self.is_waiter_alive(id)? {
                        self.retire(
                            idx.as_ref().ok_or_else(corrupt_evidence)?,
                            TombstoneStatus::Late,
                            Some(&existing),
                        )?;
                    }
                    return Ok(existing);
                }
                sync_dir(&self.tombstones)?;
            }
            ReplayAction::Publish => {}
        }
        record.responded_at_ms = now_unix_ms();
        let Some(idx) = idx else {
            return Ok(record);
        };
        let stage = |record: &ResponseRecord| {
            let bytes = serde_json::to_vec(record)
                .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
            if bytes.len() > MAX_RESPONSE_FILE_BYTES {
                return Err(SpoolError::invalid(
                    "spool_response_too_large",
                    "serialized response exceeds limit",
                ));
            }
            stage_tmp_file(&self.tmp, "resp", &bytes)
        };
        let mut staged = stage(&record)?;
        let now = now_unix_ms();
        if record.responded_at_ms < idx.expires_unix_ms && now >= idx.expires_unix_ms {
            cleanup_tmp(&self.tmp, &staged)?;
            record.responded_at_ms = now;
            staged = stage(&record)?;
        }
        publish_staged_noreplace(&self.tmp, &staged, &self.responses, &json_name)
            .map_err(|e| publish_error("spool_respond_failed", e))?;
        if record.responded_at_ms >= idx.expires_unix_ms
            || now_unix_ms() >= idx.expires_unix_ms
            || !self.is_waiter_alive(id)?
        {
            self.retire(&idx, TombstoneStatus::Late, Some(&record))?;
        }
        Ok(record)
    }

    pub fn abandon(&self, id: &str, confirm: bool) -> SpoolResult<TombstoneRecord> {
        validate_uuid_v4(id)?;
        if !confirm {
            return Err(SpoolError::invalid(
                "spool_confirm_required",
                "abandon requires --confirm",
            ));
        }
        let _lock = self.lock_meta()?;
        if let Some(tomb) = self.read_tombstone(id)? {
            if self.entry_exists(&self.requests, &format!("{id}.json"))? {
                let idx = self.read_index_entry(id)?;
                let mut obs = self.observe(&idx, &self.read_arbiter(id)?, now_unix_ms());
                let response = self.response_evidence(&idx, &mut obs);
                check_receipt(&idx, &tomb, obs, response.as_ref())?;
            }
            sync_dir(&self.tombstones)?;
            return Ok(tomb);
        }
        if !self.entry_exists(&self.requests, &format!("{id}.json"))? {
            return Err(SpoolError::new(
                SpoolExit::Gone,
                "spool_request_missing",
                "no such active request",
            ));
        }
        let idx = self.read_index_entry(id)?;
        let state = self.read_arbiter(id)?;
        let mut obs = self.observe(&idx, &state, now_unix_ms());
        obs.waiter = if self.is_waiter_alive(id)? {
            Waiter::Alive
        } else {
            Waiter::Dead
        };
        if obs.waiter != Waiter::Dead || obs.time != TimeBand::Expired {
            return Err(abandon_refused());
        }
        self.verify_payload(&idx)?;
        let response = self.response_evidence(&idx, &mut obs);
        match arbiter::recovery_action(obs, true) {
            RecoveryAction::AbandonExpired => self.retire(&idx, TombstoneStatus::Abandoned, None),
            RecoveryAction::TerminalizeLate => {
                sync_dir(&self.responses)?;
                self.retire(&idx, TombstoneStatus::Late, response.as_ref())
            }
            RecoveryAction::Quarantine => Err(corrupt_evidence()),
            _ => Err(abandon_refused()),
        }
    }

    pub fn repair(&self) -> SpoolResult<SweepReport> {
        let lock = self.lock_meta()?;
        let mut report = self.sweep_locked(&lock, now_unix_ms())?;
        'scan: for (dir, suffix) in [("index", ".json"), ("waiters", ".lock")] {
            let entries = fs::read_dir(self.path.join(dir)).map_err(readdir_error)?;
            for entry in entries {
                let name = entry.map_err(readdir_error)?.file_name();
                let Some(id) = name
                    .to_str()
                    .and_then(|s| s.strip_suffix(suffix))
                    .filter(|id| is_strict_uuid_v4(id))
                else {
                    continue;
                };
                let json = format!("{id}.json");
                if self.entry_exists(&self.requests, &json)?
                    || self.is_waiter_alive(id)?
                    || self.entry_exists(&self.claims, id)?
                    || self.entry_exists(&self.responses, &json)?
                    || self.entry_exists(&self.tombstones, id)?
                {
                    continue;
                }
                unlink_entry(&self.index, &json)?;
                unlink_entry(&self.waiters, &format!("{id}.lock"))?;
                report.repaired_orphans += 1;
                if report.repaired_orphans >= DEFAULT_TOMBSTONE_MAX_RETAINED {
                    break 'scan;
                }
            }
        }
        if report.repaired_orphans > 0 {
            sync_dir(&self.index)?;
            sync_dir(&self.waiters)?;
        }
        Ok(report)
    }

    pub fn gc(
        &self,
        retention_days: u64,
        max_retained: usize,
        tmp_min_age_seconds: u64,
    ) -> SpoolResult<GcReport> {
        let lock = self.lock_meta()?;
        let now_ms = now_unix_ms();
        let mut report = GcReport::default();

        let tmp_dir_path = self.path.join(".tmp");
        let tmp_cutoff = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(tmp_min_age_seconds));
        for name in list_dir_names(&tmp_dir_path)? {
            if !is_staging_name(&name) {
                continue;
            }
            let meta = match fs::symlink_metadata(tmp_dir_path.join(&name)) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SpoolError::internal("spool_stat_failed", e.to_string())),
            };
            if meta.is_file()
                && let Some(cutoff) = tmp_cutoff
                && meta
                    .modified()
                    .map_err(|e| SpoolError::internal("spool_stat_failed", e.to_string()))?
                    <= cutoff
                && unlink_entry(&self.tmp, &name)? == CleanupOutcome::Unlinked
            {
                report.pruned_tmp += 1;
            }
        }
        if report.pruned_tmp > 0 {
            sync_dir(&self.tmp)?;
        }

        let mut entries: Vec<(u64, String)> = Vec::new();
        for name in list_dir_names(&self.path.join("tombstones"))? {
            if is_strict_uuid_v4(&name)
                && let Some(tomb) = self.read_tombstone(&name)?
            {
                entries.push((tomb.terminalized_at_ms, name));
            }
        }
        entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let retention_ms = retention_days.saturating_mul(86_400_000);
        let mut to_prune = Vec::new();
        for (rank, (ts, id)) in entries.into_iter().enumerate() {
            let age_ms = now_ms.saturating_sub(ts);
            let within_age = age_ms < retention_ms;
            let within_rank = rank < max_retained;
            if within_age || within_rank {
                report.retained_tombstones += 1;
                continue;
            }
            if self.entry_exists(&self.requests, &format!("{id}.json"))?
                || self.is_waiter_alive(&id)?
            {
                report.retained_tombstones += 1;
                continue;
            }
            to_prune.push(id);
        }

        if !to_prune.is_empty() {
            let mut outcome = CleanupOutcome::AlreadyAbsent;
            for id in &to_prune {
                let json = format!("{id}.json");
                for removed in [
                    unlink_entry(&self.index, &json)?,
                    unlink_entry(&self.responses, &json)?,
                    unlink_entry(&self.claims, id)?,
                    unlink_entry(&self.waiters, &format!("{id}.lock"))?,
                ] {
                    if removed == CleanupOutcome::Unlinked {
                        outcome = removed;
                    }
                }
            }
            let mut phase = advance_cleanup(CleanupPhase::LiveEntriesRemoved, outcome)?;
            for dir in [
                &self.requests,
                &self.index,
                &self.responses,
                &self.claims,
                &self.waiters,
            ] {
                sync_dir(dir)?;
            }
            phase = advance_cleanup(phase, CleanupOutcome::Synced)?;
            for id in &to_prune {
                let outcome = unlink_entry(&self.tombstones, id)?;
                advance_cleanup(phase, outcome)?;
                if outcome == CleanupOutcome::Unlinked {
                    report.pruned_ids += 1;
                }
            }
            sync_dir(&self.tombstones)?;
        }
        drop(lock);
        Ok(report)
    }

    pub fn health(&self) -> SpoolResult<HealthReport> {
        let now_ms = now_unix_ms();
        let ids = self.list_live_request_ids()?;
        let mut active_claims = 0usize;
        let mut stuck_claims = 0usize;
        let mut corrupt_entries = 0usize;
        let mut oldest_unclaimed_age_s: BTreeMap<String, u64> = BTreeMap::new();
        let min_claim_ms = self.meta.min_claim_seconds.saturating_mul(1000);

        for id in &ids {
            let Ok(i) = self.read_index_entry(id) else {
                corrupt_entries += 1;
                continue;
            };
            match self.inspect_arbiter(&i)? {
                ArbiterState::Claim(_) => {
                    active_claims += 1;
                    if now_ms >= i.expires_unix_ms && !self.is_waiter_alive(id)? {
                        stuck_claims += 1;
                    }
                }
                ArbiterState::Corrupt => {
                    active_claims += 1;
                    corrupt_entries += 1;
                }
                ArbiterState::Missing => {
                    if now_ms < i.claim_deadline_unix_ms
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

        let last_webhook_status =
            match self.read_optional_in_dir(&self.root, ".last-webhook.json", 16 * 1024) {
                Ok(None) => None,
                Ok(Some(bytes)) => Some(webhook_status(
                    serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                )),
                Err(_) => Some(webhook_status(Value::Null)),
            };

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

    pub fn drain_probe(&self) -> SpoolResult<SpoolDrainProbe> {
        let ids = self.list_live_request_ids()?;
        let mut corrupt_entries = 0usize;
        for id in &ids {
            match self.read_index_entry(id) {
                Ok(idx) if !matches!(self.inspect_arbiter(&idx)?, ArbiterState::Corrupt) => {}
                _ => corrupt_entries += 1,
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

    fn void_dead_waiter_locked(&self, idx: &IndexEntry, now_ms: u64) -> SpoolResult<()> {
        let reason = if now_ms >= idx.expires_unix_ms {
            VoidReason::ExpiredUnclaimed
        } else {
            VoidReason::CallerGone
        };
        self.publish_void(&idx.request_id, reason, now_ms)?;
        self.retire(idx, TombstoneStatus::Void, None)?;
        Ok(())
    }

    fn publish_void(&self, id: &str, reason: VoidReason, now_ms: u64) -> SpoolResult<()> {
        let bytes = serde_json::to_vec(&ArbiterRecord::Void {
            reason,
            voided_at_ms: now_ms,
        })
        .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        let staged = stage_tmp_file(&self.tmp, "void", &bytes)?;
        match publish_staged_noreplace(&self.tmp, &staged, &self.claims, id) {
            Ok(()) => Ok(()),
            Err(PublishError::AlreadyExists) => Err(SpoolError::new(
                SpoolExit::Lost,
                "spool_claim_exists",
                "another arbiter already won",
            )),
            Err(e) => Err(publish_error("spool_void_failed", e)),
        }
    }

    fn read_tombstone(&self, id: &str) -> SpoolResult<Option<TombstoneRecord>> {
        let Some(bytes) = self.read_optional_in_dir(&self.tombstones, id, 64 * 1024)? else {
            return Ok(None);
        };
        let tomb: TombstoneRecord = decode_unique_json(&bytes)
            .map_err(|e| SpoolError::internal("spool_tombstone_corrupt", e))?;
        if !crate::fs_util::is_lower_hex(&tomb.payload_sha256, 64)
            || match tomb.status {
                TombstoneStatus::Done | TombstoneStatus::Late => !tomb
                    .response_sha256
                    .as_deref()
                    .is_some_and(|s| crate::fs_util::is_lower_hex(s, 64)),
                TombstoneStatus::Void | TombstoneStatus::Abandoned => {
                    tomb.response_sha256.is_some()
                }
            }
        {
            return Err(corrupt_evidence());
        }
        Ok(Some(tomb))
    }

    fn retire(
        &self,
        idx: &IndexEntry,
        status: TombstoneStatus,
        response: Option<&ResponseRecord>,
    ) -> SpoolResult<TombstoneRecord> {
        let id = &idx.request_id;
        let mut tomb = TombstoneRecord {
            status,
            task: idx.task,
            payload_sha256: idx.payload_sha256.clone(),
            response_sha256: response.map(|r| r.response_sha256.clone()),
            created_at_ms: idx.created_at_ms,
            terminalized_at_ms: now_unix_ms(),
        };
        let bytes = serde_json::to_vec(&tomb)
            .map_err(|e| SpoolError::internal("spool_serialize_failed", e.to_string()))?;
        let staged = stage_tmp_file(&self.tmp, "tomb", &bytes)?;
        match publish_staged_noreplace(&self.tmp, &staged, &self.tombstones, id) {
            Ok(()) => {}
            Err(PublishError::AlreadyExists) => {
                sync_dir(&self.tombstones)?;
                let existing = self.read_tombstone(id)?.ok_or_else(corrupt_evidence)?;
                tomb.terminalized_at_ms = existing.terminalized_at_ms;
                if existing != tomb {
                    return Err(corrupt_evidence());
                }
            }
            Err(e) => return Err(publish_error("spool_tombstone_failed", e)),
        }
        self.unlink_live_request_locked(id)?;
        Ok(tomb)
    }

    fn unlink_live_request_locked(&self, id: &str) -> SpoolResult<()> {
        let name = format!("{id}.json");
        let outcome = unlink_entry(&self.requests, &name)?;
        sync_dir(&self.requests)?;
        unlink_entry(&self.index, &name)?;
        sync_dir(&self.index)?;
        advance_cleanup(CleanupPhase::TombstoneDurable, outcome)?;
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
        let idx: IndexEntry = decode_unique_json(&bytes).map_err(|e| {
            SpoolError::internal("spool_index_corrupt", format!("corrupt index entry: {e}"))
        })?;
        if idx.request_id != id
            || !crate::fs_util::is_lower_hex(&idx.payload_sha256, 64)
            || idx.expires_unix_ms == 0
            || idx.payload_bytes as usize > MAX_REQUEST_BYTES
        {
            return Err(SpoolError::internal(
                "spool_index_corrupt",
                "invalid request index binding",
            ));
        }
        Ok(idx)
    }

    fn inspect_arbiter(&self, idx: &IndexEntry) -> SpoolResult<ArbiterState> {
        let state = self.read_arbiter(&idx.request_id)?;
        let mut obs = self.observe(idx, &state, now_unix_ms());
        drop(self.response_evidence(idx, &mut obs));
        if obs.binding != ClaimBinding::Matching
            || matches!(
                obs.response,
                ResponseObs::Malformed | ResponseObs::Unbound | ResponseObs::Unreadable
            )
        {
            return Ok(ArbiterState::Corrupt);
        }
        Ok(state)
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
            }) if crate::fs_util::is_lower_hex(&claim_hash, 64)
                && crate::fs_util::is_lower_hex(&payload_sha256, 64) =>
            {
                Ok(ArbiterState::Claim(ClaimInfo {
                    claim_hash,
                    payload_sha256,
                }))
            }
            Ok(ArbiterRecord::Void { .. }) => Ok(ArbiterState::Void),
            _ => Ok(ArbiterState::Corrupt),
        }
    }

    fn entry_exists(&self, dir: &File, name: &str) -> SpoolResult<bool> {
        match crate::os::files::fstatat_identity_nofollow(dir, OsStr::new(name)) {
            Ok((dev, _)) => {
                if dev != self.identity.root.0 {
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

#[cfg(unix)]
fn check_receipt(
    idx: &IndexEntry,
    tomb: &TombstoneRecord,
    obs: Observation,
    record: Option<&ResponseRecord>,
) -> SpoolResult<()> {
    let bound = match tomb.status {
        TombstoneStatus::Done | TombstoneStatus::Late => {
            (obs.response == ResponseObs::BoundOnTime
                || (obs.response == ResponseObs::BoundLate && tomb.status == TombstoneStatus::Late))
                && record.map(|r| r.response_sha256.as_str()) == tomb.response_sha256.as_deref()
        }
        TombstoneStatus::Void => {
            obs.arbiter == Arbiter::Void && obs.response == ResponseObs::Missing
        }
        TombstoneStatus::Abandoned => matches!(obs.arbiter, Arbiter::Corrupt | Arbiter::Claim),
    };
    if !bound
        || tomb.task != idx.task
        || tomb.payload_sha256 != idx.payload_sha256
        || tomb.created_at_ms != idx.created_at_ms
    {
        return Err(corrupt_evidence());
    }
    Ok(())
}

#[cfg(unix)]
fn claim_order(idx: &IndexEntry) -> (u8, u64, &str) {
    (
        idx.task.priority_rank(),
        idx.claim_deadline_unix_ms,
        &idx.request_id,
    )
}

#[cfg(unix)]
fn replay_relation(existing: Option<&str>, proposed: &str) -> ReplayRelation {
    match existing {
        Some(value) if value == proposed => ReplayRelation::Identical,
        Some(_) => ReplayRelation::Different,
        None => ReplayRelation::Unknown,
    }
}

fn guard_mismatch() -> SpoolError {
    SpoolError::invalid(
        "spool_guard_mismatch",
        "spool guard does not match this root and request",
    )
}

fn corrupt_evidence() -> SpoolError {
    SpoolError::internal(
        "spool_evidence_corrupt",
        "spool evidence is unreadable, malformed or unbound",
    )
}

fn response_late() -> SpoolError {
    SpoolError::new(
        SpoolExit::TooLate,
        "spool_response_late",
        "response arrived too late",
    )
}

fn abandon_refused() -> SpoolError {
    SpoolError::new(
        SpoolExit::Conflict,
        "spool_abandon_refused",
        "abandon requires an expired claim with no live waiter",
    )
}

fn webhook_status(mut status: Value) -> Value {
    let corrupt = || serde_json::json!({"error": "corrupt"});
    let Some(fields) = status.as_object_mut() else {
        return corrupt();
    };
    if !fields
        .get("request_id")
        .and_then(Value::as_str)
        .is_some_and(is_strict_uuid_v4)
        || !fields.get("attempt").is_some_and(Value::is_u64)
        || !fields.get("at_ms").is_some_and(Value::is_u64)
        || !fields.get("ok").is_some_and(Value::is_boolean)
    {
        return corrupt();
    }
    fields.retain(|key, _| {
        matches!(
            key.as_str(),
            "request_id" | "attempt" | "at_ms" | "ok" | "http_status" | "error"
        )
    });
    if let Some(error) = fields.get_mut("error") {
        if !matches!(
            error.as_str(),
            Some("timeout" | "connect_failed" | "request_failed" | "http_non_2xx")
        ) {
            *error = Value::from("request_failed");
        }
    } else if !fields.contains_key("http_status") {
        return corrupt();
    }
    if fields
        .get("http_status")
        .is_some_and(|code| !code.as_u64().is_some_and(|n| (100..=599).contains(&n)))
    {
        return corrupt();
    }
    status
}

fn is_staging_name(name: &str) -> bool {
    let Some(stem) = name.strip_prefix('.').and_then(|s| s.strip_suffix(".tmp")) else {
        return false;
    };
    let mut parts = stem.rsplitn(4, '-');
    let (Some(random), Some(seq), Some(pid), Some(role)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    matches!(
        role,
        "req" | "idx" | "resp" | "claim" | "tomb" | "void" | "wh" | "spool-meta"
    ) && crate::fs_util::is_lower_hex(random, 16)
        && !pid.starts_with(['0', '+'])
        && pid.parse::<u32>().is_ok()
        && !seq.starts_with(['0', '+'])
        && seq.parse::<u64>().is_ok()
}

#[cfg(unix)]
fn sync_dir(dir: &File) -> SpoolResult<()> {
    dir.sync_all()
        .map_err(|e| SpoolError::internal("spool_sync_failed", format!("fsync directory: {e}")))
}

#[cfg(unix)]
fn unlink_entry(dir: &File, name: &str) -> SpoolResult<CleanupOutcome> {
    match crate::os::files::unlink_in_dir(dir, OsStr::new(name), false) {
        Ok(()) => Ok(CleanupOutcome::Unlinked),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(CleanupOutcome::AlreadyAbsent),
        Err(e) => Err(SpoolError::internal(
            "spool_unlink_failed",
            format!("unlink {name}: {e}"),
        )),
    }
}

#[cfg(unix)]
fn advance_cleanup(phase: CleanupPhase, outcome: CleanupOutcome) -> SpoolResult<CleanupPhase> {
    match arbiter::cleanup_step(phase, outcome) {
        CleanupAction::Advance(next)
            if arbiter::progress_rank(next) < arbiter::progress_rank(phase) =>
        {
            Ok(next)
        }
        _ => Err(SpoolError::internal(
            "spool_cleanup_failed",
            "cleanup did not advance",
        )),
    }
}

#[cfg(unix)]
fn publish_outcome(result: &Result<(), PublishError>) -> IoOutcome {
    match result {
        Ok(()) => IoOutcome::Durable,
        Err(PublishError::AlreadyExists) => IoOutcome::AlreadyExists,
        Err(PublishError::NotCreated(_)) => IoOutcome::NotCreated,
        Err(PublishError::DirSyncFailed(_)) => IoOutcome::VisibleUncertain,
        Err(PublishError::Indeterminate(_)) => IoOutcome::FailedUnknown,
    }
}

fn publish_error(reason: &'static str, err: PublishError) -> SpoolError {
    match err {
        PublishError::AlreadyExists => {
            SpoolError::new(SpoolExit::Conflict, reason, "target already exists")
        }
        PublishError::NotCreated(e)
        | PublishError::DirSyncFailed(e)
        | PublishError::Indeterminate(e) => {
            SpoolError::internal(reason, format!("spool publication failed: {e}"))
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
        if let Some(parent) = p.parent() {
            crate::fs_util::sync_directory(parent)?;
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
        cleanup_tmp(tmp_dir, &name)?;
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
        Err(e) => {
            if crate::os::files::rename_target_linked(&e) {
                target_dir.sync_all().map_err(PublishError::DirSyncFailed)?;
                return Err(PublishError::DirSyncFailed(e));
            }
            let outcome = if e.kind() == io::ErrorKind::AlreadyExists {
                PublishError::AlreadyExists
            } else {
                match crate::os::files::fstatat_identity_nofollow(
                    target_dir,
                    OsStr::new(target_name),
                ) {
                    Err(stat) if stat.kind() == io::ErrorKind::NotFound => {
                        PublishError::NotCreated(e)
                    }
                    _ => PublishError::Indeterminate(e),
                }
            };
            cleanup_tmp(tmp_dir, tmp_name)
                .map_err(|e| PublishError::Indeterminate(io::Error::other(e)))?;
            return Err(outcome);
        }
    }
    if let Err(e) = target_dir.sync_all() {
        return Err(PublishError::DirSyncFailed(e));
    }
    Ok(())
}

#[cfg(unix)]
fn cleanup_tmp(tmp_dir: &File, tmp_name: &str) -> SpoolResult<()> {
    unlink_entry(tmp_dir, tmp_name)?;
    Ok(())
}

#[cfg(unix)]
fn read_bounded_in_dir(dir: &File, name: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
    let file = crate::os::files::openat_nofollow_rdonly(dir, OsStr::new(name), true)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "spool entry is nonregular or oversized",
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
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

fn readdir_error(e: io::Error) -> SpoolError {
    SpoolError::internal("spool_readdir_failed", e.to_string())
}

fn list_dir_names(dir: &Path) -> SpoolResult<Vec<String>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(readdir_error)? {
        let entry = entry.map_err(readdir_error)?;
        if let Some(s) = entry.file_name().to_str() {
            out.push(s.to_owned());
        }
    }
    Ok(out)
}

struct ExistingProof {
    hash: String,
    identity: (u64, u64),
}

#[cfg(unix)]
struct WrittenProof<'a> {
    parent: File,
    name: &'a OsStr,
    identity: (u64, u64),
}

#[cfg(unix)]
impl WrittenProof<'_> {
    fn remove_if_owned(self) -> SpoolResult<()> {
        match crate::os::files::fstatat_identity_nofollow(&self.parent, self.name) {
            Ok(actual) if actual == self.identity => {
                crate::os::files::unlink_in_dir(&self.parent, self.name, false)
                    .map_err(claim_io)?;
                sync_dir(&self.parent)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(claim_io(e)),
            _ => Err(claim_file_conflict()),
        }
    }
}

fn claim_file_conflict() -> SpoolError {
    SpoolError::new(
        SpoolExit::Conflict,
        "spool_claim_file_exists",
        "claim file is not a verified terminal proof for this spool; pass a fresh --claim-file",
    )
}

fn claim_io(e: io::Error) -> SpoolError {
    SpoolError::internal("spool_claim_file_failed", format!("claim file: {e}"))
}

#[cfg(unix)]
fn write_private_claim_file<'a>(
    path: &'a Path,
    secret: &[u8],
    replace_stale_identity: Option<(u64, u64)>,
) -> SpoolResult<WrittenProof<'a>> {
    let parent = path.parent().ok_or_else(|| {
        SpoolError::invalid("spool_claim_file_invalid", "claim file needs a parent dir")
    })?;
    let name = path.file_name().ok_or_else(|| {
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
        cleanup_tmp(&parent_fd, &tmp_name)?;
        return Err(SpoolError::internal(
            "spool_claim_file_failed",
            format!("write claim file: {e}"),
        ));
    }
    let identity = crate::os::files::fstat_identity(f.as_fd()).map_err(claim_io)?;
    drop(f);
    let publish_res = if let Some(expected_id) = replace_stale_identity {
        match crate::os::files::fstatat_identity_nofollow(&parent_fd, name) {
            Ok(actual_id) if actual_id == expected_id => {
                crate::os::files::rename_in_dir(&parent_fd, OsStr::new(&tmp_name), name)
            }
            _ => {
                cleanup_tmp(&parent_fd, &tmp_name)?;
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
        cleanup_tmp(&parent_fd, &tmp_name)?;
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
    let proof = WrittenProof {
        parent: parent_fd,
        name,
        identity,
    };
    if let Err(e) = proof.parent.sync_all() {
        proof.remove_if_owned()?;
        return Err(claim_io(e));
    }
    Ok(proof)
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
