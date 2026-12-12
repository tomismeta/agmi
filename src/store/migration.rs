//! Explicit, local-only schema cutover. Ordinary opens never call this module's writer.
use super::*;
use crate::{capability::LaneId, journal::CURRENT_JOURNAL_FORMAT};
use anyhow::ensure;
use rusqlite::types::ValueRef;
mod conversion;
mod legacy;
mod seals;
const MAX_BYTES: usize = 65536;
const FORMAT: &str = "agmi.atomic-migration.v1";
const PREDECESSOR_SOURCE: &str = "completed_capability_migration";
const DEVICE_SHIFT_ADOPT_MESSAGE: &str = "account authority underwent a block-device major shift; keep the runtime stopped, run explicit recover adopt to refresh lane gates and binding, then obtain a new migration preview";
const RECORD_DDL: &str = "CREATE TABLE capability_migration (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), phase TEXT NOT NULL,
 token TEXT NOT NULL, sealed TEXT NOT NULL);
 CREATE TABLE capability_migration_evidence (id INTEGER PRIMARY KEY, source TEXT NOT NULL, row_json TEXT NOT NULL);";

#[derive(Debug)]
pub enum MigrationError {
    Pending,
    LimitsRequired,
    ApprovalConflict,
    TokenMismatch,
    RiskApprovalRequired,
    AdoptionApprovalRequired,
    Conflict,
    UnsupportedRecovery,
}
impl MigrationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Pending => "migration_pending",
            Self::LimitsRequired => "migration_limits_required",
            Self::ApprovalConflict => "migration_approval_conflict",
            Self::TokenMismatch => "migration_token_mismatch",
            Self::RiskApprovalRequired => "migration_risk_approval_required",
            Self::AdoptionApprovalRequired => "migration_adoption_approval_required",
            Self::Conflict => "migration_conflict",
            Self::UnsupportedRecovery => "migration_recovery_unsupported",
        }
    }
    pub fn message(&self) -> &'static str {
        match self {
            Self::Pending => {
                "A sealed migration is pending. Inspect migration status and finish that migration before ordinary mutations; participation remains paused."
            }
            Self::LimitsRequired => {
                "Supply explicit positive answer, judge and mine caps, or a complete per-lane candidate, in the migration proposal. No conversion was approved."
            }
            Self::ApprovalConflict => {
                "The migration approval does not match the current snapshot. Obtain a fresh preview and use its request and token; do not reuse stale approval."
            }
            Self::TokenMismatch => {
                "The token does not identify this sealed migration. Inspect migration status for its token; do not start another migration or overwrite state."
            }
            Self::RiskApprovalRequired => {
                "The proposed participation exposure is changed or unproven. Review the preview and explicitly supply --accept-risk-change with that same token to authorize it."
            }
            Self::AdoptionApprovalRequired => {
                "Initial legacy authority adoption requires explicit adopt_legacy approval in the migration proposal; existing bound authority is never recreated."
            }
            Self::Conflict => {
                "Sealed migration inputs or authority conflict with current state. Keep participation stopped; inspect migration status and privately export the sealed inputs before explicit recovery."
            }
            Self::UnsupportedRecovery => {
                "This seal is not a supported exact historical target3/target4 or explicit current-target approval. Keep the journal stopped and export its unchanged seal; recovery requires the matching verified migration implementation. Missing target metadata never authorizes retargeting."
            }
        }
    }
}
impl std::fmt::Display for MigrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for MigrationError {}

pub(crate) fn ensure_complete(db: &Connection) -> Result<()> {
    if table_exists(db, "capability_migration")? {
        let pending: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM capability_migration WHERE phase<>'complete')",
            [],
            |r| r.get(0),
        )?;
        ensure!(!pending, MigrationError::Pending);
    }
    Ok(())
}
pub(crate) fn ensure_no_pending(config: &Config) -> Result<()> {
    if let Some(db) = open_existing(&config.state_dir, false)? {
        ensure_complete(&db)?;
    } else {
        ensure!(read_binding(config)?.is_none(), "bound journal missing");
        ensure!(marker(config)?.is_empty(), "bound journal missing");
    }
    Ok(())
}
fn table_exists(db: &Connection, table: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [table],
        |r| r.get(0),
    )?)
}
fn open_existing(state: &Path, writable: bool) -> Result<Option<Connection>> {
    open_existing_with_timeout(state, writable, std::time::Duration::from_secs(5))
}
fn open_existing_with_timeout(
    state: &Path,
    writable: bool,
    timeout: std::time::Duration,
) -> Result<Option<Connection>> {
    let path = state.join("state.sqlite3");
    let metadata = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(metadata) => {
            validate_private_dir(state)?;
            validate_private_file(&metadata)?;
            ensure!(
                !metadata.file_type().is_symlink(),
                "journal symlink rejected"
            );
            metadata
        }
    };
    // SQLite opens the live inode and handles WAL; never copy its files.
    let path = fs::canonicalize(state)?.join("state.sqlite3");
    let flags = if writable {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let db = {
        let _opening = DATABASE_OPEN
            .lock()
            .map_err(|_| anyhow::anyhow!("database opening lock poisoned"))?;
        Connection::open_with_flags(&path, flags | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW)?
    };
    db.busy_timeout(timeout)?;
    let reopened = fs::symlink_metadata(&path)?;
    ensure!(
        same_journal_file(&metadata, &reopened),
        "journal replaced during migration open"
    );
    check_sqlite_has_moved(&db)?;
    if writable {
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
    }
    Ok(Some(db))
}
/// Read-only installer inspection; metadata compatibility never authorizes data conversion.
pub(crate) fn activation_journal_format(state: &Path) -> Result<Option<(i64, bool)>> {
    let Some(db) = open_existing(state, false)? else {
        return Ok(None);
    };
    let format = db.query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
        r.get(0)
    })?;
    Ok(Some((format, ensure_complete(&db).is_ok())))
}
fn bytes(path: &Path) -> Result<Vec<u8>> {
    crate::admin::read_optional(path, true)?
        .context("migration configuration missing; restore exact sealed source or candidate")
}
fn absolute(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(fs::canonicalize(parent)?.join(
        path.file_name()
            .context("configuration file name missing")?,
    ))
}
fn marker(config: &Config) -> Result<Vec<u8>> {
    Ok(read_private_bytes(&lock_path(config, "writer")?, 64)?.unwrap_or_default())
}
fn file_identity(path: &Path) -> Result<Value> {
    metadata_identity(&fs::symlink_metadata(path)?)
}

fn metadata_parts(m: &fs::Metadata) -> Result<(u64, u64, u32, u32)> {
    validate_private_file(m)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((m.dev(), m.ino(), m.uid(), m.mode()))
    }
    #[cfg(not(unix))]
    {
        bail!("migration requires stable operating-system file identities")
    }
}

fn parse_file_identity(value: &Value) -> Result<(u64, u64, u32, u32)> {
    ensure!(
        value.as_object().is_some_and(|object| object.len() == 4)
            && ["device", "inode", "uid", "mode"]
                .iter()
                .all(|key| value[*key].as_u64().is_some()),
        "sealed file identity malformed"
    );
    let device = value["device"].as_u64().context("sealed device missing")?;
    let inode = value["inode"].as_u64().context("sealed inode missing")?;
    let uid = u32::try_from(value["uid"].as_u64().context("sealed uid missing")?)
        .context("sealed uid out of range")?;
    let mode = u32::try_from(value["mode"].as_u64().context("sealed mode missing")?)
        .context("sealed mode out of range")?;
    ensure!(
        inode != 0 && mode & 0o170000 == 0o100000 && mode & 0o077 == 0,
        "sealed file identity malformed"
    );
    Ok((device, inode, uid, mode))
}

fn metadata_identity(m: &fs::Metadata) -> Result<Value> {
    let (device, inode, uid, mode) = metadata_parts(m)?;
    Ok(json!({"device":device,"inode":inode,"uid":uid,"mode":mode}))
}
struct Locks {
    lanes: Option<LaneGateSet>,
    writer: AccountLock,
    admission: AccountAdmissionGuard,
    writer_identity: Value,
    admission_identity: Value,
}
impl Locks {
    fn acquire(config: &Config) -> Result<Self> {
        let source = open_existing(&config.state_dir, false)?;
        let format = source
            .as_ref()
            .map(|db| {
                db.query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
                    r.get::<_, i64>(0)
                })
            })
            .transpose()?;
        let pending = if let Some(db) = &source {
            table_exists(db, "capability_migration")?
                && db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM capability_migration WHERE phase<>'complete')",
                    [],
                    |row| row.get::<_, bool>(0),
                )?
        } else {
            false
        };
        let admission = AccountAdmissionGuard::for_migration(
            config,
            !pending && format.is_none_or(|format| format < 3),
        )?;
        let writer = if source.is_some() {
            AccountLock::stopped_for_migration(config)?
        } else {
            let file = private_file(&lock_path(config, "writer")?)?;
            file.try_lock()
                .map_err(std::io::Error::from)
                .context("stop the runtime before migration")?;
            AccountLock(file)
        };
        lane_control::check_opened_path(&lock_path(config, "writer")?, &writer.0)?;
        let writer_identity = metadata_identity(&writer.0.metadata()?)?;
        lane_control::check_opened_path(&lock_path(config, "admission")?, &admission.0)?;
        let admission_identity = metadata_identity(&admission.0.metadata()?)?;
        Ok(Self {
            admission,
            writer,
            lanes: None,
            writer_identity,
            admission_identity,
        })
    }
    fn check(&self, config: &Config) -> Result<()> {
        lane_control::check_opened_path(&lock_path(config, "writer")?, &self.writer.0)?;
        ensure!(
            metadata_identity(&self.writer.0.metadata()?)? == self.writer_identity,
            "locked writer inode changed"
        );
        let admission_path = lock_path(config, "admission")?;
        lane_control::check_opened_path(&admission_path, &self.admission.0)?;
        let metadata = self.admission.0.metadata()?;
        ensure!(
            metadata_identity(&metadata)? == self.admission_identity,
            "locked admission inode changed"
        );
        if let Some(binding) = read_binding(config)?
            && binding.admission_inode.is_some()
        {
            binding.check_admission(&admission_path, &metadata)?;
        }
        Ok(())
    }

    fn check_approved_admission(&self, snapshot: &Value) -> Result<()> {
        if approved_admission_inode(snapshot)?.is_some() {
            ensure!(
                snapshot["admission_inode"] == self.admission_identity,
                "approved admission inode changed"
            );
        }
        Ok(())
    }

    fn sync_admission(&self, config: &Config) -> Result<()> {
        self.check(config)?;
        self.admission.0.sync_all()?;
        File::open(
            lock_path(config, "admission")?
                .parent()
                .context("admission parent missing")?,
        )?
        .sync_all()?;
        self.check(config)
    }
}

fn validated(path: &Path, source: &str) -> Result<Config> {
    ensure!(source.len() <= MAX_BYTES, "candidate exceeds 64 KiB");
    let mut config = Config::parse_bytes(path, source.as_bytes(), false)?;
    crate::admin::validate_complete(path, &mut config)?;
    Ok(config)
}
// Retired markers are accepted only at this explicit boundary, never by Config.
fn unversioned(source: &str) -> Result<String> {
    let mut value: toml::Value = toml::from_str(source)?;
    if let Some(marker) = value
        .as_table_mut()
        .context("configuration must be a table")?
        .remove("schema_version")
    {
        ensure!(
            marker.as_integer() == Some(2),
            "unsupported retired config marker"
        );
        return Ok(toml::to_string_pretty(&value)?);
    }
    Ok(source.to_owned())
}

fn sealed_config(path: &Path, source: &str) -> Result<Config> {
    validated(path, &unversioned(source)?)
}

fn sealed_revision(config: &Config, source: &str) -> Result<String> {
    let value: toml::Value = toml::from_str(source)?;
    if value.get("schema_version").is_none() {
        return config.revision();
    }
    ensure!(
        value["schema_version"].as_integer() == Some(2),
        "unsupported retired config marker"
    );
    // Reproduce the old struct serialization exactly, only to verify old approval.
    // Never rewrite its seal, candidate bytes, or captured producer evidence.
    let serialized = serde_json::to_vec(config)?;
    let mut hash = Sha256::new();
    hash.update(b"{\"schema_version\":2,");
    hash.update(&serialized[1..]);
    for model in [
        &config.capabilities.answer.model,
        &config.capabilities.judge.model,
    ] {
        for guidance in [&model.guidance, &model.core_guidance] {
            hash.update((guidance.len() as u64).to_le_bytes());
            hash.update(guidance.as_bytes());
        }
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn global_shape(parsed: &toml::Value) -> Result<bool> {
    let root = parsed.as_table().context("configuration must be a table")?;
    let global = [
        "solver",
        "timeouts",
        "schedule",
        "preparation",
        "participation",
        "excluded_judging_assignments",
    ]
    .iter()
    .any(|key| root.contains_key(*key))
        || root
            .get("capabilities")
            .and_then(toml::Value::as_table)
            .is_some_and(|lanes| lanes.values().any(toml::Value::is_str));
    let lane = root.contains_key("schema_version")
        || root.contains_key("runtime")
        || root.contains_key("identity")
        || root
            .get("capabilities")
            .and_then(toml::Value::as_table)
            .is_some_and(|lanes| lanes.values().any(toml::Value::is_table));
    ensure!(
        global != lane,
        "empty, mixed or ambiguous configuration shape"
    );
    Ok(global)
}
fn guidance(config: &Config) -> Result<Value> {
    let mut result = serde_json::Map::new();
    for kind in [LaneId::Answer, LaneId::Judge] {
        let model = config.model(kind).context("model configuration missing")?;
        result.insert(kind.as_str().into(), json!({
            "user_path":model.guidance_file,"core_path":model.core_guidance_file,
            "user_sha256":digest(model.guidance.as_bytes()),"core_sha256":digest(model.core_guidance.as_bytes()),
            "user_bytes":model.guidance.as_ref(),"core_bytes":model.core_guidance.as_ref()}));
    }
    if let Some(loop_cfg) = &config.capabilities.answer.preparation.answer_loop
        && loop_cfg.is_effective()
    {
        result.insert(
            "answer_loop".into(),
            json!({
                "rubric_path": loop_cfg.rubric_file,
                "sharpen_path": loop_cfg.sharpen_guidance_file,
                "select_path": loop_cfg.select_guidance_file,
                "rubric_sha256": digest(loop_cfg.rubric.as_bytes()),
                "sharpen_sha256": digest(loop_cfg.sharpen_guidance.as_bytes()),
                "select_sha256": digest(loop_cfg.select_guidance.as_bytes()),
                "rubric_bytes": loop_cfg.rubric.as_ref(),
                "sharpen_bytes": loop_cfg.sharpen_guidance.as_ref(),
                "select_bytes": loop_cfg.select_guidance.as_ref(),
            }),
        );
    }
    Ok(Value::Object(result))
}
fn validate_request(input: &Value) -> Result<()> {
    ensure!(
        serde_json::to_vec(input)?.len() <= MAX_BYTES,
        "migration input exceeds 64 KiB"
    );
    let object = input
        .as_object()
        .context("migration input must be an object")?;
    for key in object.keys() {
        ensure!(
            [
                "caps",
                "candidate_toml",
                "adopt_legacy",
                "initial_database_id"
            ]
            .contains(&key.as_str()),
            "unknown migration option"
        );
    }
    if let Some(v) = object.get("adopt_legacy") {
        ensure!(v.is_boolean(), "adopt_legacy must be boolean");
    }
    Ok(())
}
struct Prepared {
    source: Vec<u8>,
    candidate: String,
    config: Config,
    legacy: Option<legacy::Legacy>,
    has_retired_marker: bool,
}
fn prepare(path: &Path, input: &Value) -> Result<Prepared> {
    validate_request(input)?;
    let source = bytes(path)?;
    let parsed: toml::Value = toml::from_str(std::str::from_utf8(&source)?)?;
    let has_retired_marker = parsed.get("schema_version").is_some();
    let legacy = if global_shape(&parsed)? {
        Some(legacy::Legacy::parse(&source)?)
    } else {
        None
    };
    // A per-lane cutover removes only the retired marker; it cannot edit policy.
    let (old, candidate) = if let Some(legacy) = &legacy {
        let baseline = legacy.candidate(Some(&json!({"answer":1,"judge":1,"mine":1})))?;
        let old = validated(path, &baseline)?;
        let candidate = if let Some(candidate) = input.get("candidate_toml") {
            unversioned(
                candidate
                    .as_str()
                    .context("candidate_toml must be a string")?,
            )?
        } else {
            legacy.candidate(input.get("caps"))?
        };
        (old, candidate)
    } else {
        ensure!(
            input.get("caps").is_none()
                && input.get("initial_database_id").is_none()
                && input.get("adopt_legacy").is_none(),
            "per-lane conversion does not adopt authority or change caps"
        );
        let text = std::str::from_utf8(&source)?;
        let candidate = unversioned(text)?;
        ensure!(
            input
                .get("candidate_toml")
                .is_none_or(|v| v.as_str() == Some(candidate.as_str())),
            "per-lane conversion must preserve configuration except its retired marker"
        );
        (validated(path, &candidate)?, candidate)
    };
    let config = validated(path, &candidate)?;
    ensure!(
        identity(&old)? == identity(&config)?
            && old.state_dir == config.state_dir
            && old.network == config.network,
        "migration cannot change account, routing, credentials or state location"
    );
    if let Some(caps) = input.get("caps") {
        ensure!(
            caps.as_object().is_some_and(|o| o.len() == 3),
            "caps requires answer, judge and mine"
        );
        for kind in LaneId::ALL {
            ensure!(
                caps[kind.as_str()]
                    == serde_json::to_value(config.participation(kind).max_unresolved_operations)?,
                "explicit caps and candidate caps differ"
            );
        }
    }
    Ok(Prepared {
        source,
        candidate,
        config,
        legacy,
        has_retired_marker,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpgradeKind {
    Compatible,
    MarkerOnly,
    Conversion,
    Pending,
}

pub(crate) struct UpgradeInspection {
    pub kind: UpgradeKind,
    pub state_dir: PathBuf,
    pub source_sha256: String,
    pub journal_format: Option<i64>,
    pub paused: Option<bool>,
    pub generation: Option<i64>,
    pub database_id: Option<String>,
    pub dispatch_sequence: Option<i64>,
    pub pending: Option<Value>,
}

/// Timeout-bounded config resolution for pinned recovery drain probes: inspects
/// `control.version` first so non-current (older `< CURRENT_JOURNAL_FORMAT` or newer
/// `> CURRENT_JOURNAL_FORMAT`, even with future TOML keys) journals skip local draining
/// before `Config::parse_bytes`, while `MarkerOnly` current-format configs parse cleanly.
pub(crate) fn inspect_current_format_config_for_handoff_with_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<Option<Config>> {
    if matches!(
        fs::symlink_metadata(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(None);
    }
    let abs_path = absolute(path)?;
    let source = bytes(&abs_path)?;
    let text = std::str::from_utf8(&source)?;
    let parsed: toml::Value = toml::from_str(text)?;
    let root = abs_path
        .parent()
        .context("config has no parent directory")?;
    let raw_state_dir = parsed
        .get("state_dir")
        .and_then(toml::Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| Config::default().state_dir);
    let state_dir = crate::config::resolve_path(root, &raw_state_dir);
    let Some(db) = open_existing_with_timeout(&state_dir, false, timeout)? else {
        return Ok(None);
    };
    let version: i64 = db.query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
        r.get(0)
    })?;
    drop(db);
    if version != CURRENT_JOURNAL_FORMAT {
        return Ok(None);
    }
    let global = global_shape(&parsed)?;
    let marked = parsed.get("schema_version").is_some();
    let config = if global {
        let legacy = legacy::Legacy::parse(&source)?;
        let baseline = legacy.candidate(Some(&json!({"answer":1,"judge":1,"mine":1})))?;
        Config::parse_bytes(&abs_path, baseline.as_bytes(), false)?
    } else if marked {
        Config::parse_bytes(&abs_path, unversioned(text)?.as_bytes(), false)?
    } else {
        Config::parse_bytes(&abs_path, &source, false)?
    };
    Ok(Some(config))
}

/// Classify an installed source without provisioning locks, policy or authority.
pub(crate) fn inspect_upgrade(path: &Path) -> Result<UpgradeInspection> {
    inspect_upgrade_with_timeout(path, std::time::Duration::from_secs(5))
}

/// Classify an installed source with an explicit SQLite busy-wait ceiling so callers
/// (such as drain probes and stop-exclusion barriers) share one end-to-end deadline.
pub(crate) fn inspect_upgrade_with_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<UpgradeInspection> {
    Ok(inspect_upgrade_with_config_timeout(path, timeout)?.0)
}

/// Same as `inspect_upgrade_with_timeout`, also returning the parsed `Config` (already
/// handling `Legacy` and `MarkerOnly` `schema_version` configs without re-parsing via
/// strict `Config::load_metadata`).
pub(crate) fn inspect_upgrade_with_config_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<(UpgradeInspection, Config)> {
    let path = absolute(path)?;
    let source = bytes(&path)?;
    let text = std::str::from_utf8(&source)?;
    let parsed: toml::Value = toml::from_str(text)?;
    let global = global_shape(&parsed)?;
    let marked = parsed.get("schema_version").is_some();
    let config = if global {
        // This baseline is metadata only, never a proposal or chosen lane policy.
        let legacy = legacy::Legacy::parse(&source)?;
        let baseline = legacy.candidate(Some(&json!({"answer":1,"judge":1,"mine":1})))?;
        Config::parse_bytes(&path, baseline.as_bytes(), false)?
    } else if marked {
        Config::parse_bytes(&path, unversioned(text)?.as_bytes(), false)?
    } else {
        Config::parse_bytes(&path, &source, false)?
    };
    let mut result = UpgradeInspection {
        kind: if global {
            UpgradeKind::Conversion
        } else if marked {
            UpgradeKind::MarkerOnly
        } else {
            UpgradeKind::Compatible
        },
        state_dir: config.state_dir.clone(),
        source_sha256: digest(&source),
        journal_format: None,
        paused: None,
        generation: None,
        database_id: None,
        dispatch_sequence: None,
        pending: None,
    };
    let Some(db) = open_existing_with_timeout(&config.state_dir, false, timeout)? else {
        ensure!(
            read_binding(&config)?.is_none() && marker(&config)?.is_empty(),
            "bound journal missing; not an uninitialized configuration"
        );
        return Ok((result, config));
    };
    let tx = db.unchecked_transaction()?;
    let (version, paused, generation): (i64, bool, i64) = tx.query_row(
        "SELECT version,paused,generation FROM control WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    ensure!(
        matches!(version, 1..=CURRENT_JOURNAL_FORMAT),
        "unsupported source journal format"
    );
    result.journal_format = Some(version);
    result.paused = Some(paused);
    ensure!(generation >= 0, "invalid control generation");
    result.generation = Some(generation);
    if version >= 2 {
        let (id, sequence) = authority(&tx)?;
        result.database_id = Some(id);
        result.dispatch_sequence = Some(sequence);
    }
    if table_exists(&tx, "capability_migration")? {
        let (phase, token, sealed) = record(&tx, None)?;
        let target = seals::target(&token, &sealed).context(MigrationError::UnsupportedRecovery)?;
        ensure!(
            matches!(phase.as_str(), "journal_ready" | "complete"),
            MigrationError::UnsupportedRecovery
        );
        if phase != "complete" {
            inspect_pending(&path, &source, &config, &tx, target, &sealed)
                .context(MigrationError::Conflict)?;
            result.kind = UpgradeKind::Pending;
            result.pending = Some(status_value(&tx)?);
            return Ok((result, config));
        }
    } else {
        ensure!(
            !table_exists(&tx, "capability_migration_evidence")?,
            "migration evidence exists without its active seal; explicit recovery required"
        );
    }
    ensure!(
        if global {
            matches!(version, 1 | 2)
        } else {
            matches!(version, 3 | 4 | CURRENT_JOURNAL_FORMAT)
        },
        "configuration shape does not match the supported source journal format"
    );
    inspect_source_authority(&config, &tx, version)?;
    if version != CURRENT_JOURNAL_FORMAT {
        result.kind = UpgradeKind::Conversion;
    }
    Ok((result, config))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutomaticUpgrade {
    Preserving,
    DecisionRequired(&'static str),
}

/// Read-only preflight. Inspection rejects unsafe authority before missing policy
/// can be classified as an operator choice; metadata baselines never become input.
pub(crate) fn automatic_upgrade(path: &Path) -> Result<AutomaticUpgrade> {
    let inspected = inspect_upgrade(path)?;
    ensure!(
        inspected.kind != UpgradeKind::Pending,
        MigrationError::Pending
    );
    let p = match prepare(&absolute(path)?, &json!({})) {
        Ok(p) => p,
        Err(error)
            if matches!(
                error.downcast_ref::<MigrationError>(),
                Some(MigrationError::LimitsRequired)
            ) =>
        {
            return Ok(AutomaticUpgrade::DecisionRequired("lane_limits_required"));
        }
        Err(error) => return Err(error),
    };
    if inspected.journal_format.is_some() && read_binding(&p.config)?.is_none() {
        return Ok(AutomaticUpgrade::DecisionRequired(
            "authority_adoption_required",
        ));
    }
    let unresolved = match open_existing(&p.config.state_dir, false)? {
        Some(db) => unresolved_counts(&db)?,
        None => [0; 3],
    };
    Ok(if preservation_proven(&preservation_risk(&p, unresolved)) {
        AutomaticUpgrade::Preserving
    } else {
        AutomaticUpgrade::DecisionRequired("risk_review_required")
    })
}

/// An internal approval is always a fresh canonical exact-{} preview, never a
/// retargeted seal or an operator candidate with inferred risk acknowledgment.
pub(crate) fn automatic_preview(path: &Path) -> Result<Value> {
    ensure!(
        automatic_upgrade(path)? == AutomaticUpgrade::Preserving,
        MigrationError::RiskApprovalRequired
    );
    let result = preview(path, &json!({}))?;
    ensure!(
        matches!(
            result["snapshot"]["branch"].as_str(),
            Some("config_only" | "established_authority")
        ) && preservation_proven(&result["risk"])
            && result["risk_change_required"] == false
            && result["request"].get("adopt_legacy").is_none()
            && result["request"].get("caps").is_none()
            && result["request"].get("initial_database_id").is_none(),
        MigrationError::RiskApprovalRequired
    );
    Ok(result)
}

fn unresolved_counts(db: &Connection) -> Result<[u64; 3]> {
    let mut unresolved = [0; 3];
    for (i, kind) in ["answer", "judge", "mine"].iter().enumerate() {
        unresolved[i] = db.query_row("SELECT count(*) FROM operations WHERE kind=?1 AND state IN ('dispatching','queued','unknown','included_pending')",[kind],|r| r.get(0))?;
    }
    Ok(unresolved)
}

fn preservation_risk(p: &Prepared, unresolved: [u64; 3]) -> Value {
    p.legacy.as_ref().map_or_else(
        || {
            json!({"preservation_proven":true,"risk_change_required":false,
            "unresolved_by_kind":unresolved,"configuration_preserved":true})
        },
        |legacy| legacy.risk(&p.config, unresolved),
    )
}

fn preservation_proven(risk: &Value) -> bool {
    // Require the canonical positive proof, not merely absent risk diagnostics.
    risk["preservation_proven"] == true && risk["risk_change_required"] == false
}

/// Check the canonical proposal and existing eligibility before maintenance.
/// Pause, exact-token approval and risk acknowledgment remain preview/apply concerns.
pub(crate) fn validate_upgrade_proposal(path: &Path, input: &Value) -> Result<()> {
    let inspected = inspect_upgrade(path)?;
    ensure!(
        inspected.kind != UpgradeKind::Pending,
        MigrationError::Pending
    );
    let p = prepare(&absolute(path)?, input)?;
    if let Some(version) = inspected.journal_format {
        if version == 1 {
            ensure!(
                input["adopt_legacy"] == true,
                MigrationError::AdoptionApprovalRequired
            );
            if let Some(id) = input.get("initial_database_id") {
                ensure!(
                    id.as_str().is_some_and(valid_id),
                    "initial_database_id must be 32 hexadecimal digits"
                );
            }
        } else if read_binding(&p.config)?.is_none() {
            ensure!(
                version == 2 && input["adopt_legacy"] == true,
                "unbound authority requires eligible legacy marker and explicit adoption"
            );
        }
    }
    Ok(())
}

pub(super) fn validate_format4_source(db: &Connection) -> Result<()> {
    conversion::validate_source(db, 4)
}

struct MigrationObservation {
    conversion: crate::decision::lifecycle::Conversion,
    shift: crate::decision::lifecycle::Shift,
    authority: bool,
    approved: bool,
    stopped: bool,
    no_seal: bool,
    exact_destination: bool,
    shift_proven: bool,
    explicit_resume: bool,
}

fn evaluate_migration_step(obs: MigrationObservation) -> crate::decision::lifecycle::Step {
    let state = crate::decision::lifecycle::State {
        phase: crate::decision::lifecycle::Phase::None,
        selected: crate::decision::lifecycle::Selection::Same,
        conversion: obs.conversion,
        shift: obs.shift,
        init: crate::decision::lifecycle::Init::Established,
        cancelled: false,
        pause_pending: false,
        decision: false,
    };
    let evidence = crate::decision::lifecycle::Evidence {
        lease: false,
        nonce: false,
        pins: true,
        compatible: obs.conversion == crate::decision::lifecycle::Conversion::Compatible,
        authority: obs.authority,
        approved: obs.approved,
        stopped: obs.stopped,
        inputs: true,
        definitions: false,
        loaded: false,
        ready: false,
        owned_pause: false,
        source_unchanged: false,
        no_seal: obs.no_seal,
        exact_destination: obs.exact_destination,
        shift_proven: obs.shift_proven,
        explicit_resume: obs.explicit_resume,
        absent_binding: false,
        empty_marker: false,
        absent_final: false,
        active_intent_current: false,
    };
    crate::decision::lifecycle::migration(state, &evidence)
}

fn enforce_preseal_transition(
    conversion: crate::decision::lifecycle::Conversion,
    shift: crate::decision::lifecycle::Shift,
    approved: bool,
) -> Result<crate::decision::lifecycle::Step> {
    let exact = shift == crate::decision::lifecycle::Shift::Exact;
    let step = evaluate_migration_step(MigrationObservation {
        conversion,
        shift,
        authority: exact,
        approved,
        stopped: true,
        no_seal: true,
        exact_destination: exact,
        shift_proven: matches!(
            shift,
            crate::decision::lifecycle::Shift::Uniform
                | crate::decision::lifecycle::Shift::PartialRefresh
        ),
        explicit_resume: false,
    });
    match step {
        crate::decision::lifecycle::Step::AdoptAndRepreview => bail!(DEVICE_SHIFT_ADOPT_MESSAGE),
        crate::decision::lifecycle::Step::Hold => {
            bail!("migration destination or authority state cannot proceed")
        }
        other => Ok(other),
    }
}

fn observe_source_lane_shift(
    db: &Connection,
    version: i64,
) -> Result<crate::decision::lifecycle::Shift> {
    if version >= 4 {
        match classify_required_lane_state(db)? {
            LaneStateMatch::Exact => Ok(crate::decision::lifecycle::Shift::Exact),
            LaneStateMatch::UniformShift { .. } => Ok(crate::decision::lifecycle::Shift::Uniform),
        }
    } else {
        Ok(crate::decision::lifecycle::Shift::Exact)
    }
}

fn observe_binding_anchor_shift(
    config: &Config,
    binding: &Binding,
    version: i64,
    writer_metadata: Option<&fs::Metadata>,
    admission_metadata: Option<&fs::Metadata>,
) -> Result<crate::decision::lifecycle::Shift> {
    let mut writer_shifted = false;
    let mut admission_shifted = false;
    let mut checked_writer = false;
    let mut checked_admission = false;
    let writer = lock_path(config, "writer")?;
    if version >= 4 || binding.writer_inode.is_some() {
        let fetched;
        let meta = match writer_metadata {
            Some(meta) => meta,
            None => {
                fetched = fs::symlink_metadata(&writer)?;
                &fetched
            }
        };
        binding.check_writer(&writer, meta)?;
        let live_writer = WriterInode::from_metadata(meta)?;
        checked_writer = true;
        writer_shifted = binding.writer_inode.is_some_and(|w| w != live_writer);
    }
    let admission = lock_path(config, "admission")?;
    if version >= 4 || binding.admission_inode.is_some() {
        let fetched;
        let meta = match admission_metadata {
            Some(meta) => meta,
            None => {
                fetched = fs::symlink_metadata(&admission)?;
                &fetched
            }
        };
        binding.check_admission(&admission, meta)?;
        let live_admission = WriterInode::from_metadata(meta)?;
        checked_admission = true;
        admission_shifted = binding.admission_inode.is_some_and(|a| a != live_admission);
    } else if version == 3 && admission_metadata.is_none() {
        lane_control::opened_file(&admission, false, false)?;
    }
    if !writer_shifted && !admission_shifted {
        Ok(crate::decision::lifecycle::Shift::Exact)
    } else if (!checked_writer || writer_shifted) && (!checked_admission || admission_shifted) {
        Ok(crate::decision::lifecycle::Shift::Uniform)
    } else {
        Ok(crate::decision::lifecycle::Shift::PartialRefresh)
    }
}

fn combine_source_shifts(
    lane_shift: crate::decision::lifecycle::Shift,
    anchor_shift: crate::decision::lifecycle::Shift,
    version: i64,
) -> crate::decision::lifecycle::Shift {
    use crate::decision::lifecycle::Shift;
    if version < 4 {
        return anchor_shift;
    }
    match (lane_shift, anchor_shift) {
        (Shift::Exact, Shift::Exact) => Shift::Exact,
        (Shift::Uniform, Shift::Uniform) => Shift::Uniform,
        (Shift::Exact, Shift::Uniform)
        | (Shift::Uniform, Shift::Exact)
        | (Shift::Exact | Shift::Uniform, Shift::PartialRefresh)
        | (Shift::PartialRefresh, Shift::Exact | Shift::Uniform | Shift::PartialRefresh) => {
            Shift::PartialRefresh
        }
        _ => Shift::Unsupported,
    }
}

fn check_exact_source_lane_state(db: &Connection, version: i64) -> Result<()> {
    let shift = observe_source_lane_shift(db, version)?;
    let step =
        enforce_preseal_transition(crate::decision::lifecycle::Conversion::Needed, shift, false)?;
    ensure!(
        step == crate::decision::lifecycle::Step::AwaitDecision,
        "source lane state requires exact authority"
    );
    Ok(())
}

fn check_source_binding_anchors(
    config: &Config,
    binding: &Binding,
    version: i64,
    writer_metadata: Option<&fs::Metadata>,
    admission_metadata: Option<&fs::Metadata>,
) -> Result<()> {
    let shift = observe_binding_anchor_shift(
        config,
        binding,
        version,
        writer_metadata,
        admission_metadata,
    )?;
    let step =
        enforce_preseal_transition(crate::decision::lifecycle::Conversion::Needed, shift, false)?;
    ensure!(
        step == crate::decision::lifecycle::Step::AwaitDecision,
        "source authority anchors require exact match"
    );
    Ok(())
}

fn inspect_source_authority(config: &Config, db: &Connection, version: i64) -> Result<()> {
    conversion::validate_source(db, version)?;
    check_exact_source_lane_state(db, version)?;
    let stored: String =
        db.query_row("SELECT identity FROM control WHERE singleton=1", [], |r| {
            r.get(0)
        })?;
    ensure!(stored == identity(config)?, "journal identity mismatch");
    let binding = read_binding(config)?;
    let witness = marker(config)?;
    let legacy_marker = digest(config.state_dir.as_os_str().as_encoded_bytes());
    if version == 1 {
        ensure!(
            binding.is_none()
                && witness == legacy_marker.as_bytes()
                && !table_exists(db, "authority")?,
            "schema1 initial adoption proof missing"
        );
    } else {
        let (id, sequence) = authority(db)?;
        if let Some(binding) = binding {
            binding.check_context(config)?;
            ensure!(
                witness == WRITER_MARKER
                    && binding.database_id == id
                    && binding.dispatch_sequence <= sequence,
                "journal binding continuity mismatch"
            );
            check_source_binding_anchors(config, &binding, version, None, None)?;
        } else {
            ensure!(
                version == 2 && witness == legacy_marker.as_bytes(),
                "unbound authority requires eligible legacy marker and explicit adoption"
            );
        }
    }
    let profile: Option<String> = if table_exists(db, "routing_profile")? {
        db.query_row(
            "SELECT profile FROM routing_profile WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let expected = serde_json::to_string(&config.network.api)?;
    ensure!(
        profile.as_deref().map_or(
            digest(&expected) == crate::endpoints::LEGACY_API_FINGERPRINT,
            |profile| profile == expected
        ),
        "migration cannot rotate API routing"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VerifiedPendingShift {
    old_dev: u64,
    new_dev: u64,
    mixed_sc01: bool,
}

fn verify_pending_shift(
    config: &Config,
    db: &Connection,
    target: i64,
    sealed: &Value,
    writer_meta: &fs::Metadata,
    admission_meta: &fs::Metadata,
) -> Result<Option<VerifiedPendingShift>> {
    if target < 4 {
        return Ok(None);
    }
    let s = &sealed["snapshot"];
    if approved_admission_inode(s)?.is_none() || s["branch"] != "established_authority" {
        return Ok(None);
    }
    let snap_writer = parse_file_identity(&s["writer_inode"])?;
    let snap_admission = parse_file_identity(&s["admission_inode"])?;
    let snap_db = parse_file_identity(&s["database_inode"])?;
    let live_writer = metadata_parts(writer_meta)?;
    let live_admission = metadata_parts(admission_meta)?;
    let source_binding_bytes: Option<Vec<u8>> = serde_json::from_value(s["binding_bytes"].clone())?;
    let Some(source_binding_bytes) = source_binding_bytes else {
        return Ok(None);
    };
    let source_binding: Binding = serde_json::from_slice(&source_binding_bytes)?;
    source_binding.validate()?;
    let (Some(b_writer), Some(b_admission)) =
        (source_binding.writer_inode, source_binding.admission_inode)
    else {
        return Ok(None);
    };
    if live_writer == snap_writer
        && live_admission == snap_admission
        && b_writer.device == snap_writer.0
        && b_admission.device == snap_admission.0
    {
        return Ok(None);
    }
    if b_writer.device != b_admission.device || live_writer.0 != live_admission.0 {
        return Ok(None);
    }
    let old_dev = b_writer.device;
    let new_dev = live_writer.0;
    if !device_shift_permitted(old_dev, new_dev) {
        return Ok(None);
    }
    if live_writer.1 != snap_writer.1
        || live_writer.1 != b_writer.inode
        || live_writer.2 != snap_writer.2
        || live_writer.3 != snap_writer.3
        || live_admission.1 != snap_admission.1
        || live_admission.1 != b_admission.inode
        || live_admission.2 != snap_admission.2
        || live_admission.3 != snap_admission.3
    {
        return Ok(None);
    }
    let mixed_sc01 = if snap_writer.0 == old_dev && snap_admission.0 == old_dev {
        false
    } else if snap_writer.0 == new_dev && snap_admission.0 == new_dev {
        true
    } else {
        return Ok(None);
    };
    let writer_path = lock_path(config, "writer")?;
    let lock_parent = writer_path.parent().context("lock directory missing")?;
    if dir_device(lock_parent)? != new_dev {
        return Ok(None);
    }
    match classify_required_lane_state(db)? {
        LaneStateMatch::UniformShift {
            old_dev: lane_old,
            new_dev: lane_new,
        } if lane_old == old_dev && lane_new == new_dev => {}
        _ => return Ok(None),
    }
    validate_private_dir(&config.state_dir)?;
    let db_path = fs::canonicalize(&config.state_dir)?.join("state.sqlite3");
    let live_db = metadata_parts(&fs::symlink_metadata(&db_path)?)?;
    if live_db.1 != snap_db.1 || live_db.2 != snap_db.2 || live_db.3 != snap_db.3 {
        return Ok(None);
    }
    let db_dev_ok = if mixed_sc01 {
        live_db.0 == snap_db.0
    } else {
        live_db.0 == snap_db.0 || (snap_db.0 == old_dev && live_db.0 == new_dev)
    };
    if !db_dev_ok {
        return Ok(None);
    }
    let expected_location = s["location"].as_str().context("location missing")?;
    let expected_id = s["database_id"].as_str().context("ID missing")?;
    let expected_seq = s["dispatch_sequence"]
        .as_i64()
        .context("sequence missing")?;
    if source_binding.location != expected_location
        || source_binding.identity != digest(identity(config)?)
        || source_binding.database_id != expected_id
        || source_binding.dispatch_sequence > expected_seq
    {
        return Ok(None);
    }
    let current_binding = read_private_bytes(&lock_path(config, "binding")?, 4096)?;
    let current_marker = marker(config)?;
    let original_marker: Vec<u8> = serde_json::from_value(s["marker"].clone())?;
    if current_binding.as_deref() != Some(source_binding_bytes.as_slice())
        || current_marker != original_marker
        || current_marker != WRITER_MARKER
    {
        return Ok(None);
    }
    Ok(Some(VerifiedPendingShift {
        old_dev,
        new_dev,
        mixed_sc01,
    }))
}

fn inspect_pending(
    path: &Path,
    source: &[u8],
    config: &Config,
    db: &Connection,
    target: i64,
    sealed: &Value,
) -> Result<()> {
    ensure!(
        sealed["config_path"] == json!(path),
        "sealed configuration path mismatch"
    );
    ensure!(
        sealed["snapshot"]["state_dir"] == json!(config.state_dir)
            && (sealed["source_toml"].as_str().map(str::as_bytes) == Some(source)
                || sealed["candidate_toml"].as_str().map(str::as_bytes) == Some(source)),
        "installed configuration conflicts with sealed migration"
    );
    let candidate = sealed_config(
        path,
        sealed["candidate_toml"]
            .as_str()
            .context("sealed candidate missing")?,
    )?;
    let writer_path = lock_path(&candidate, "writer")?;
    let writer = lane_control::opened_file(&writer_path, false, false)?;
    let admission_path = lock_path(&candidate, "admission")?;
    let admission = lane_control::opened_file(&admission_path, false, false)?;
    let writer_meta = writer.metadata()?;
    let admission_meta = admission.metadata()?;
    let snapshot = &sealed["snapshot"];
    let shift = verify_pending_shift(
        &candidate,
        db,
        target,
        sealed,
        &writer_meta,
        &admission_meta,
    )?;
    if shift.is_none() {
        ensure!(
            metadata_identity(&writer_meta)? == snapshot["writer_inode"]
                && (approved_admission_inode(snapshot)?.is_none()
                    || metadata_identity(&admission_meta)? == snapshot["admission_inode"]),
            "sealed authority inode changed"
        );
    }
    check_sealed_contents(db, &candidate, sealed, target, shift)?;
    if target >= 4 {
        check_current_binding_with_shift(&candidate, snapshot, shift)?;
    } else {
        let binding = read_private_bytes(&lock_path(&candidate, "binding")?, 4096)?;
        let original: Option<Vec<u8>> = serde_json::from_value(snapshot["binding_bytes"].clone())?;
        let witness = marker(&candidate)?;
        let old_witness: Vec<u8> = serde_json::from_value(snapshot["marker"].clone())?;
        if snapshot["branch"] == "established_authority" {
            ensure!(
                binding == original && witness == old_witness,
                "sealed binding changed"
            );
        } else {
            let expected = Binding {
                location: snapshot["location"]
                    .as_str()
                    .context("location missing")?
                    .into(),
                identity: digest(identity(&candidate)?),
                database_id: snapshot["database_id"]
                    .as_str()
                    .context("ID missing")?
                    .into(),
                dispatch_sequence: snapshot["dispatch_sequence"]
                    .as_i64()
                    .context("sequence missing")?,
                writer_inode: None,
                admission_inode: None,
            };
            ensure!(
                (binding.is_none() && witness == old_witness)
                    || (binding
                        .as_ref()
                        .map(|raw| serde_json::from_slice::<Value>(raw))
                        .transpose()?
                        == Some(serde_json::to_value(expected)?)
                        && (witness == old_witness || witness == WRITER_MARKER)),
                "sealed historical adoption conflicts"
            );
        }
    }
    let conversion = if sealed["candidate_toml"].as_str().map(str::as_bytes) == Some(source) {
        crate::decision::lifecycle::Conversion::ConfigCommitted
    } else if sealed["source_toml"].as_str().map(str::as_bytes) == Some(source) {
        crate::decision::lifecycle::Conversion::JournalReady
    } else {
        crate::decision::lifecycle::Conversion::Conflict
    };
    let kernel_shift = if shift.is_some() {
        crate::decision::lifecycle::Shift::Uniform
    } else {
        crate::decision::lifecycle::Shift::Exact
    };
    let step = evaluate_migration_step(MigrationObservation {
        conversion,
        shift: kernel_shift,
        authority: true,
        approved: true,
        stopped: false,
        no_seal: false,
        exact_destination: shift.is_none(),
        shift_proven: shift.is_some(),
        explicit_resume: false,
    });
    ensure!(
        step == crate::decision::lifecycle::Step::Hold,
        "read-only pending inspection must not authorize resume without stopped explicit command"
    );
    Ok(())
}
fn rows(db: &Connection, table: &str, mut visit: impl FnMut(Value) -> Result<()>) -> Result<()> {
    // Names come exclusively from sqlite_schema; quoted identifiers cannot become SQL.
    let quoted = table.replace('"', "\"\"");
    let mut statement = db.prepare(&format!("SELECT * FROM \"{quoted}\" ORDER BY rowid"))?;
    let columns = statement.column_count();
    let mut cursor = statement.query([])?;
    while let Some(row) = cursor.next()? {
        let mut values = Vec::with_capacity(columns);
        for column in 0..columns {
            values.push(match row.get_ref(column)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(["integer", n]),
                ValueRef::Real(n) => json!(["real", n.to_bits()]),
                ValueRef::Text(s) => json!(["text", s]),
                ValueRef::Blob(s) => json!(["blob", s]),
            });
        }
        visit(Value::Array(values))?;
    }
    Ok(())
}
fn evidence_digest(db: &Connection) -> Result<String> {
    let mut hash = Sha256::new();
    let mut tables = db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'capability_migration' ORDER BY name")?;
    let entries = tables.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for entry in entries {
        let (name, sql) = entry?;
        hash.update(serde_json::to_vec(&json!([name, sql]))?);
        rows(db, &name, |row| {
            hash.update(serde_json::to_vec(&row)?);
            Ok(())
        })?;
    }
    Ok(format!("{:x}", hash.finalize()))
}
fn authority(db: &Connection) -> Result<(String, i64)> {
    let (id, sequence): (String, i64) = db
        .query_row(
            "SELECT database_id,dispatch_sequence FROM authority WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .context("existing authority missing or malformed; authority cannot be recreated")?;
    ensure!(valid_id(&id) && sequence >= 0, "invalid journal authority");
    Ok((id, sequence))
}
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn snapshot(
    config: &Config,
    db: Option<&Connection>,
    input: &Value,
    locks: &Locks,
) -> Result<Value> {
    locks.check(config)?;
    let marker = writer_marker(&locks.writer.0)?;
    let binding_bytes = read_private_bytes(&lock_path(config, "binding")?, 4096)?;
    let binding: Option<Binding> = binding_bytes
        .as_ref()
        .map(|bytes| serde_json::from_slice(bytes))
        .transpose()?;
    if let Some(binding) = &binding {
        binding.validate()?;
        if binding.writer_inode.is_some() {
            binding.check_writer(&lock_path(config, "writer")?, &locks.writer.0.metadata()?)?;
        }
    }
    let mut result = json!({"identity":identity(config)?,"network":config.network,
        "state_dir":config.state_dir,"writer_inode":locks.writer_identity,
        "admission_inode":locks.admission_identity,
        "marker":marker,"binding_bytes":binding_bytes,"branch":"config_only","unresolved":[0,0,0]});
    let Some(db) = db else {
        ensure!(
            binding.is_none() && marker.is_empty(),
            "bound journal missing; not an uninitialized configuration"
        );
        return Ok(result);
    };
    ensure_complete(db)?;
    if table_exists(db, "capability_migration")? {
        let (phase, token, raw) = seals::raw_record(db, None)?;
        let sealed: Value = serde_json::from_str(&raw)?;
        ensure!(
            phase == "complete",
            "only a completed supported predecessor may be superseded"
        );
        let _ = seals::target(&token, &sealed)?;
        result["predecessor"] = json!({"phase":phase,"token":token,"sealed_raw":raw});
    } else {
        ensure!(
            !table_exists(db, "capability_migration_evidence")?,
            "migration evidence exists without its active seal; explicit recovery required"
        );
    }
    let (version, stored, paused, generation): (i64, String, bool, i64) = db.query_row(
        "SELECT version,identity,paused,generation FROM control WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(
        matches!(version, 1..=CURRENT_JOURNAL_FORMAT),
        "unsupported source journal format"
    );
    if version >= 3 {
        ensure!(
            paused,
            "per-lane conversion requires an explicit durable global pause before preview"
        );
    }
    conversion::validate_source(db, version)?;
    check_exact_source_lane_state(db, version)?;
    ensure!(stored == identity(config)?, "journal identity mismatch");
    let location = fs::canonicalize(&config.state_dir)?
        .to_string_lossy()
        .into_owned();
    let legacy_marker = digest(config.state_dir.as_os_str().as_encoded_bytes());
    let legacy = marker == legacy_marker.as_bytes();
    let (id, sequence, branch) = if version == 1 {
        ensure!(
            binding.is_none() && legacy && !table_exists(db, "authority")?,
            "schema1 initial adoption proof missing"
        );
        ensure!(
            input["adopt_legacy"] == true,
            MigrationError::AdoptionApprovalRequired
        );
        let id = input["initial_database_id"]
            .as_str()
            .context("preview request must contain initial_database_id")?;
        ensure!(
            valid_id(id),
            "initial_database_id must be 32 hexadecimal digits"
        );
        (id.to_owned(), 0, "initial_adoption")
    } else {
        let (id, sequence) = authority(db)?;
        match &binding {
            Some(b) => {
                ensure!(
                    marker == WRITER_MARKER
                        && b.database_id == id
                        && b.dispatch_sequence <= sequence
                        && b.identity == digest(identity(config)?)
                        && b.location == location,
                    "journal binding continuity mismatch"
                );
                let writer_meta = locks.writer.0.metadata()?;
                let admission_meta = locks.admission.0.metadata()?;
                check_source_binding_anchors(
                    config,
                    b,
                    version,
                    Some(&writer_meta),
                    Some(&admission_meta),
                )?;
                (id, sequence, "established_authority")
            }
            None => {
                ensure!(
                    version == 2 && legacy && input["adopt_legacy"] == true,
                    "unbound authority requires eligible legacy marker and explicit adoption"
                );
                (id, sequence, "legacy_adoption")
            }
        }
    };
    let profile: Option<String> = if table_exists(db, "routing_profile")? {
        db.query_row(
            "SELECT profile FROM routing_profile WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let expected_profile = serde_json::to_string(&config.network.api)?;
    ensure!(
        profile.as_deref().map_or(
            digest(&expected_profile) == crate::endpoints::LEGACY_API_FINGERPRINT,
            |p| p == expected_profile
        ),
        "migration cannot rotate API routing"
    );
    let unresolved = unresolved_counts(db)?;
    result["branch"] = json!(branch);
    result["source_schema"] = json!(version);
    result["database_inode"] = file_identity(&config.state_dir.join("state.sqlite3"))?;
    result["database_id"] = json!(id);
    result["dispatch_sequence"] = json!(sequence);
    result["location"] = json!(location);
    result["paused"] = json!(paused);
    result["generation"] = json!(generation);
    result["routing_profile"] = json!(profile);
    result["unresolved"] = json!(unresolved);
    result["evidence_digest"] = json!(evidence_digest(db)?);
    result["identifierless_unknowns"] = json!(db.query_row(
        "SELECT count(*) FROM operations WHERE state='unknown' AND job_id IS NULL AND txid IS NULL",
        [],
        |r| r.get::<_, i64>(0)
    )?);
    result["bound_unknowns"] = json!(db.query_row("SELECT count(*) FROM operations WHERE state='unknown' AND (job_id IS NOT NULL OR txid IS NOT NULL)",[],|r| r.get::<_,i64>(0))?);
    result["pending_grants_to_revoke"] = if version >= 3 {
        json!(0)
    } else if table_exists(db, "manual_grants")? {
        let query = if table_exists(db, "manual_grant_revocations")? {
            "SELECT count(*) FROM manual_grants WHERE consumed_by IS NULL AND id NOT IN (SELECT grant_id FROM manual_grant_revocations)"
        } else {
            "SELECT count(*) FROM manual_grants WHERE consumed_by IS NULL"
        };
        json!(db.query_row(query, [], |r| r.get::<_, i64>(0))?)
    } else {
        json!(0)
    };
    result["retained_effect_floor"] = if table_exists(db, "operation_timing")? {
        json!(db.query_row(
            "SELECT COALESCE(MAX(retry_not_before),0) FROM operation_timing",
            [],
            |r| r.get::<_, i64>(0)
        )?)
    } else {
        json!(db.query_row("SELECT COALESCE(MAX(next_at),0) FROM operations WHERE state IN ('dispatching','queued','unknown','included_pending')",[],|r|r.get::<_,i64>(0))?)
    };
    Ok(result)
}
fn preview_value(
    path: &Path,
    p: &Prepared,
    input: &Value,
    db: Option<&Connection>,
    locks: &Locks,
) -> Result<Value> {
    let state = snapshot(&p.config, db, input, locks)?;
    locks.check(&p.config)?;
    if let Some(db) = db {
        validate_preseal_destination(&p.config, db, &state, locks)?;
    }
    let unresolved: [u64; 3] = serde_json::from_value(state["unresolved"].clone())?;
    ensure!(
        if p.legacy.is_some() {
            state.get("source_schema").is_none()
                || matches!(state["source_schema"].as_i64(), Some(1 | 2))
        } else {
            state.get("source_schema").is_none()
                || matches!(
                    state["source_schema"].as_i64(),
                    Some(3 | 4 | CURRENT_JOURNAL_FORMAT)
                )
        },
        "configuration shape does not match the supported source journal format"
    );
    let risk = preservation_risk(p, unresolved);
    let conversion = if risk["risk_change_required"] == true
        || matches!(
            state["branch"].as_str(),
            Some("initial_adoption" | "legacy_adoption")
        ) {
        crate::decision::lifecycle::Conversion::Decision
    } else {
        crate::decision::lifecycle::Conversion::Needed
    };
    let preview_step =
        enforce_preseal_transition(conversion, crate::decision::lifecycle::Shift::Exact, false)?;
    ensure!(
        preview_step == crate::decision::lifecycle::Step::AwaitDecision,
        "migration preview transition refused"
    );
    let seal = json!({"format":FORMAT,"target_journal_format":CURRENT_JOURNAL_FORMAT,
        "config_path":path,"source_sha256":digest(&p.source),
        "candidate_sha256":digest(p.candidate.as_bytes()),"effective_revision":p.config.revision()?,
        "guidance":guidance(&p.config)?,"snapshot":state,"request":input,"risk":risk});
    let token = format!("{FORMAT}:{}", digest(serde_json::to_vec(&seal)?));
    let mut result = json!({"target_journal_format":CURRENT_JOURNAL_FORMAT,"token":token,"request":input,"candidate_toml":p.candidate,"risk_change_required":risk["risk_change_required"],
        "risk":risk,"snapshot":state,"seal":seal,"legacy_effective":p.legacy,"candidate_effective":p.config,
        "field_moves":{
            "solver.answer":"capabilities.answer.model","solver.judge":"capabilities.judge.model",
            "capabilities.<lane>":"capabilities.<lane>.mode",
            "timeouts.http_seconds":"capabilities.<lane>.timeouts.http_seconds",
            "timeouts.read_http_seconds_or_http_seconds":"capabilities.<lane>.timeouts.read_http_seconds and identity.read_http_seconds",
            "timeouts.model_seconds":"capabilities.answer.timeouts.model_seconds and capabilities.judge.timeouts.model_seconds",
            "timeouts.shutdown_seconds":"runtime.shutdown_seconds",
            "schedule.common":"capabilities.<lane>.schedule and identity retry/backoff/jitter",
            "schedule.challenge_overrides":"capabilities.answer.schedule.discovery_* and capabilities.mine.schedule.discovery_*",
            "schedule.assignments_overrides":"capabilities.judge.schedule.discovery_*",
            "schedule.mine_seconds_and_mine_each_epoch":"capabilities.mine.schedule.interval_seconds and each_epoch",
            "preparation":"capabilities.answer.preparation and capabilities.judge.preparation with effective while_blocked",
            "participation":"capabilities.<lane>.participation with explicit caps and allow=false mapped to strict",
            "participation.answer_retry_and_history":"capabilities.answer.participation",
            "excluded_judging_assignments":"capabilities.judge.excluded_assignments"},
        "network_actions":false,"participation_resumed":false});
    if p.legacy.is_none() {
        result["field_moves"] = json!({});
    }
    Ok(result)
}
fn validate_preseal_destination(
    config: &Config,
    db: &Connection,
    state: &Value,
    locks: &Locks,
) -> Result<()> {
    locks.check(config)?;
    locks.check_approved_admission(state)?;
    ensure!(
        locks.writer_identity == state["writer_inode"],
        "approved writer inode changed"
    );
    let version = state["source_schema"]
        .as_i64()
        .context("source journal format missing")?;
    check_exact_source_lane_state(db, version)?;
    current_destination(config, state)?;
    check_current_binding(config, state)?;
    Ok(())
}

fn is_already_current_noop(p: &Prepared, db: &Connection, locks: &Locks) -> Result<bool> {
    if p.legacy.is_some() || p.has_retired_marker || p.source != p.candidate.as_bytes() {
        return Ok(false);
    }
    ensure_complete(db)?;
    if table_exists(db, "capability_migration")? {
        let (phase, token, raw) = seals::raw_record(db, None)?;
        let sealed: Value = serde_json::from_str(&raw)?;
        ensure!(phase == "complete", MigrationError::Pending);
        let _ = seals::target(&token, &sealed)?;
    } else {
        ensure!(
            !table_exists(db, "capability_migration_evidence")?,
            "migration evidence exists without its active seal; explicit recovery required"
        );
    }
    let (version, stored, paused, generation): (i64, String, bool, i64) = db.query_row(
        "SELECT version,identity,paused,generation FROM control WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    if version != CURRENT_JOURNAL_FORMAT {
        return Ok(false);
    }
    ensure!(
        paused,
        "per-lane conversion requires an explicit durable global pause before preview"
    );
    ensure!(generation >= 0, "invalid control generation");
    ensure!(stored == identity(&p.config)?, "journal identity mismatch");
    conversion::validate_source(db, version)?;
    let lane_shift = observe_source_lane_shift(db, version)?;
    let (id, sequence) = authority(db)?;
    locks.check(&p.config)?;
    let witness = writer_marker(&locks.writer.0)?;
    let binding = read_binding(&p.config)?.context("independent account binding missing")?;
    binding.validate()?;
    let location = fs::canonicalize(&p.config.state_dir)?
        .to_string_lossy()
        .into_owned();
    ensure!(
        witness == WRITER_MARKER
            && binding.database_id == id
            && binding.dispatch_sequence <= sequence
            && binding.identity == digest(identity(&p.config)?)
            && binding.location == location,
        "journal binding continuity mismatch"
    );
    let writer_meta = locks.writer.0.metadata()?;
    let admission_meta = locks.admission.0.metadata()?;
    let anchor_shift = observe_binding_anchor_shift(
        &p.config,
        &binding,
        version,
        Some(&writer_meta),
        Some(&admission_meta),
    )?;
    let combined_shift = combine_source_shifts(lane_shift, anchor_shift, version);
    let profile: Option<String> = if table_exists(db, "routing_profile")? {
        db.query_row(
            "SELECT profile FROM routing_profile WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let expected_profile = serde_json::to_string(&p.config.network.api)?;
    ensure!(
        profile.as_deref().map_or(
            digest(&expected_profile) == crate::endpoints::LEGACY_API_FINGERPRINT,
            |profile| profile == expected_profile
        ),
        "migration cannot rotate API routing"
    );
    let step = enforce_preseal_transition(
        crate::decision::lifecycle::Conversion::Compatible,
        combined_shift,
        false,
    )?;
    ensure!(
        step == crate::decision::lifecycle::Step::Ready,
        "current configuration and journal are not ready"
    );
    Ok(true)
}

pub fn preview(path: &Path, input: &Value) -> Result<Value> {
    let path = absolute(path)?;
    let _directory = crate::admin::lock_config_directory(&path)?;
    let p = prepare(&path, input)?;
    let locks = Locks::acquire(&p.config)?;
    let db = open_existing(&p.config.state_dir, false)?;
    let mut request = input.clone();
    request["candidate_toml"] = json!(p.candidate);
    if request["adopt_legacy"] == true
        && request.get("initial_database_id").is_none()
        && let Some(db) = &db
    {
        let version: i64 =
            db.query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
                r.get(0)
            })?;
        if version == 1 {
            request["initial_database_id"] =
                json!(db.query_row("SELECT lower(hex(randomblob(16)))", [], |r| {
                    r.get::<_, String>(0)
                })?);
        }
    }
    validate_request(&request)?;
    if let Some(db) = &db {
        let tx = db.unchecked_transaction()?;
        if is_already_current_noop(&p, &tx, &locks)? {
            tx.commit()?;
            return Ok(json!({
                "already_current": true,
                "target_journal_format": CURRENT_JOURNAL_FORMAT,
                "token": Value::Null,
                "approval_required": false,
                "risk_change_required": false,
                "candidate_toml": p.candidate,
                "network_actions": false,
                "participation_resumed": false,
            }));
        }
        let result = preview_value(&path, &p, &request, Some(&tx), &locks)?;
        tx.commit()?;
        Ok(result)
    } else {
        preview_value(&path, &p, &request, None, &locks)
    }
}

pub fn apply(
    path: &Path,
    input: &Value,
    expected_token: &str,
    accept_risk_change: Option<&str>,
) -> Result<Value> {
    apply_with_guard(path, input, expected_token, accept_risk_change, None)
}

pub fn apply_with_guard(
    path: &Path,
    input: &Value,
    expected_token: &str,
    accept_risk_change: Option<&str>,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let path = absolute(path)?;
    let directory = crate::admin::lock_config_directory(&path)?;
    let p = prepare(&path, input)?;
    let mut locks = Locks::acquire(&p.config)?;
    let mut db = open_existing(&p.config.state_dir, true)?;
    if let Some(db) = db.as_mut() {
        if is_already_current_noop(&p, db, &locks)? {
            return Err(anyhow::Error::new(MigrationError::ApprovalConflict).context(
                "configuration and journal are already at the current format; no migration is required",
            ));
        }
        let initial = preview_value(&path, &p, input, Some(db), &locks)?;
        approved(&initial, expected_token, accept_risk_change)?;
        let initial_step = enforce_preseal_transition(
            crate::decision::lifecycle::Conversion::Approved,
            crate::decision::lifecycle::Shift::Exact,
            true,
        )?;
        ensure!(
            initial_step == crate::decision::lifecycle::Step::Convert,
            "approved migration conversion transition refused"
        );
        locks.lanes = Some(
            if initial["snapshot"]["source_schema"]
                .as_i64()
                .is_some_and(|v| v >= 4)
            {
                open_required_lane_gates(&p.config, db, &locks.admission, &locks.writer)?
            } else {
                locks.check(&p.config)?;
                ensure!(bytes(&path)? == p.source, "source configuration changed");
                if let Some(g) = guard.as_mut() {
                    g.cancel_before_effect()?;
                }
                provision_lane_gates(
                    &p.config,
                    initial["snapshot"]["database_id"]
                        .as_str()
                        .context("approved database ID missing")?,
                    &locks.admission,
                    &locks.writer,
                )?
            },
        );
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let preview = preview_value(&path, &p, input, Some(&tx), &locks)?;
        approved(&preview, expected_token, accept_risk_change)?;
        locks.sync_admission(&p.config)?;
        locks.check(&p.config)?;
        ensure!(bytes(&path)? == p.source, "source configuration changed");
        let convert_step = enforce_preseal_transition(
            crate::decision::lifecycle::Conversion::Approved,
            crate::decision::lifecycle::Shift::Exact,
            true,
        )?;
        ensure!(
            convert_step == crate::decision::lifecycle::Step::Convert,
            "approved migration conversion transition refused"
        );
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        seal_conversion(
            &tx,
            &p,
            &preview,
            expected_token,
            accept_risk_change,
            locks.lanes.as_ref().context("destination gates missing")?,
        )?;
        locks.check(&p.config)?;
        locks.check_approved_admission(&preview["snapshot"])?;
        ensure!(
            locks.writer_identity == preview["snapshot"]["writer_inode"],
            "approved writer inode changed"
        );
        check_exact_source_lane_state(&tx, CURRENT_JOURNAL_FORMAT)?;
        current_destination(&p.config, &preview["snapshot"])?;
        check_current_binding(&p.config, &preview["snapshot"])?;
        tx.commit()?;
        finish(
            &path,
            &directory,
            &p.config,
            db,
            &mut locks,
            expected_token,
            guard,
        )
    } else {
        let preview = preview_value(&path, &p, input, None, &locks)?;
        approved(&preview, expected_token, accept_risk_change)?;
        locks.check(&p.config)?;
        ensure!(
            open_existing(&p.config.state_dir, false)?.is_none(),
            "authority appeared; obtain a new preview"
        );
        ensure!(bytes(&path)? == p.source, "source configuration changed");
        let convert_step = enforce_preseal_transition(
            crate::decision::lifecycle::Conversion::Approved,
            crate::decision::lifecycle::Shift::Exact,
            true,
        )?;
        ensure!(
            convert_step == crate::decision::lifecycle::Step::Convert,
            "approved config-only migration transition refused"
        );
        directory.check_not_reserved(&path)?;
        if let Some(g) = guard.as_mut() {
            g.cancel_before_effect()?;
        }
        directory.persist_file(&path, p.candidate.as_bytes())?;
        Ok(
            json!({"phase":"complete","branch":"config_only","token":expected_token,"participation_resumed":false}),
        )
    }
}
fn seal_conversion(
    db: &Connection,
    p: &Prepared,
    preview: &Value,
    token: &str,
    acknowledgment: Option<&str>,
    gates: &LaneGateSet,
) -> Result<()> {
    seals::prepare_storage(db)?;
    let source = preview["snapshot"]["source_schema"]
        .as_i64()
        .context("source journal format missing")?;
    if source < 3 {
        conversion::convert(db, &p.config, &preview["snapshot"])?;
    }
    if source < CURRENT_JOURNAL_FORMAT {
        conversion::add_current_state(db, source, gates)?;
        db.execute(
            "UPDATE control SET version=?1 WHERE singleton=1",
            [CURRENT_JOURNAL_FORMAT],
        )?;
    }
    let mut sealed = preview["seal"].clone();
    sealed["source_toml"] = json!(std::str::from_utf8(&p.source)?);
    sealed["candidate_toml"] = json!(p.candidate);
    sealed["risk_acknowledged"] = json!(acknowledgment == Some(token));
    sealed["initial_adoption_pending"] = json!(preview["snapshot"]["branch"] == "initial_adoption");
    sealed["post_evidence_digest"] = json!(evidence_digest(db)?);
    sealed["sealed_generation"] = json!(db.query_row(
        "SELECT generation FROM control WHERE singleton=1",
        [],
        |r| r.get::<_, i64>(0)
    )?);
    db.execute(
        "INSERT INTO capability_migration VALUES(1,'journal_ready',?1,?2)",
        params![token, serde_json::to_string(&sealed)?],
    )?;
    Ok(())
}
fn approved(preview: &Value, expected: &str, acknowledgment: Option<&str>) -> Result<()> {
    ensure!(
        preview["token"].as_str() == Some(expected),
        MigrationError::ApprovalConflict
    );
    ensure!(
        preview["risk_change_required"] != true || acknowledgment == Some(expected),
        MigrationError::RiskApprovalRequired
    );
    ensure!(
        acknowledgment.is_none() || acknowledgment == Some(expected),
        MigrationError::ApprovalConflict
    );
    Ok(())
}
fn record(db: &Connection, token: Option<&str>) -> Result<(String, String, Value)> {
    let (phase, stored, raw) = seals::raw_record(db, None)?;
    ensure!(
        token.is_none_or(|token| token == stored),
        MigrationError::TokenMismatch
    );
    Ok((phase, stored, serde_json::from_str(&raw)?))
}
fn check_sealed(
    db: &Connection,
    config: &Config,
    sealed: &Value,
    locks: &Locks,
    target: i64,
) -> Result<Option<VerifiedPendingShift>> {
    locks.check(config)?;
    if target >= 4 {
        ensure!(locks.lanes.is_some(), "required lane gates are not fenced");
    }
    let s = &sealed["snapshot"];
    let writer_meta = locks.writer.0.metadata()?;
    let admission_meta = locks.admission.0.metadata()?;
    let shift = verify_pending_shift(config, db, target, sealed, &writer_meta, &admission_meta)?;
    if shift.is_none() {
        locks.check_approved_admission(s)?;
        ensure!(
            locks.writer_identity == s["writer_inode"],
            "sealed authority inode changed"
        );
    }
    check_sealed_contents(db, config, sealed, target, shift)?;
    Ok(shift)
}

fn check_sealed_contents(
    db: &Connection,
    config: &Config,
    sealed: &Value,
    target: i64,
    shift: Option<VerifiedPendingShift>,
) -> Result<()> {
    let s = &sealed["snapshot"];
    if target >= 4 {
        match shift {
            Some(shift) => match classify_required_lane_state(db)? {
                LaneStateMatch::UniformShift { old_dev, new_dev }
                    if old_dev == shift.old_dev && new_dev == shift.new_dev => {}
                _ => bail!("sealed lane gate continuity changed"),
            },
            None => {
                ensure!(
                    classify_required_lane_state(db)? == LaneStateMatch::Exact,
                    "sealed lane gate continuity changed"
                );
            }
        }
    }
    if let Some(shift) = shift {
        validate_private_dir(&config.state_dir)?;
        let db_path = fs::canonicalize(&config.state_dir)?.join("state.sqlite3");
        let live_db = metadata_parts(&fs::symlink_metadata(&db_path)?)?;
        let snap_db = parse_file_identity(&s["database_inode"])?;
        let db_dev_ok = if shift.mixed_sc01 {
            live_db.0 == snap_db.0
        } else {
            live_db.0 == snap_db.0 || (snap_db.0 == shift.old_dev && live_db.0 == shift.new_dev)
        };
        ensure!(
            live_db.1 == snap_db.1 && live_db.2 == snap_db.2 && live_db.3 == snap_db.3 && db_dev_ok,
            "sealed authority inode changed"
        );
    } else {
        ensure!(
            file_identity(&config.state_dir.join("state.sqlite3"))? == s["database_inode"],
            "sealed authority inode changed"
        );
    }
    let (id, sequence) = authority(db)?;
    ensure!(
        json!(id) == s["database_id"] && json!(sequence) == s["dispatch_sequence"],
        "sealed authority changed"
    );
    let (paused, generation, version, stored): (bool, i64, i64, String) = db.query_row(
        "SELECT paused,generation,version,identity FROM control WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(
        paused
            && version == target
            && json!(generation) == sealed["sealed_generation"]
            && stored == identity(config)?,
        "sealed paused control changed"
    );
    let profile: Option<String> = if table_exists(db, "routing_profile")? {
        db.query_row(
            "SELECT profile FROM routing_profile WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    ensure!(
        json!(profile) == s["routing_profile"],
        "sealed routing profile changed"
    );
    let expected_profile = serde_json::to_string(&config.network.api)?;
    ensure!(
        profile.as_deref().map_or(
            digest(&expected_profile) == crate::endpoints::LEGACY_API_FINGERPRINT,
            |p| p == expected_profile
        ),
        "sealed routing profile disagrees with candidate configuration"
    );
    ensure!(
        json!(evidence_digest(db)?) == sealed["post_evidence_digest"],
        "post-conversion journal evidence changed"
    );
    ensure!(
        guidance(config)? == sealed["guidance"]
            && json!(sealed_revision(
                config,
                sealed["candidate_toml"]
                    .as_str()
                    .context("sealed candidate missing")?
            )?) == sealed["effective_revision"],
        "approved guidance changed; restore sealed inputs"
    );
    Ok(())
}
fn authority_prerequisite(target: i64, sealed: &Value) -> Option<&'static str> {
    (target >= 4 && sealed["snapshot"].get("admission_inode").is_none())
        .then_some(
            "This pre-gate approval establishes only writer authority. Inspect current admission authority; if unanchored, stop all controllers and native work and explicitly recover adopt before ordinary current-format use.",
        )
}

// Absence alone selects the authentic pre-gate explicit4 destination. A present
// member must have the complete metadata shape emitted from the approved FD.
fn approved_admission_inode(snapshot: &Value) -> Result<Option<WriterInode>> {
    let Some(metadata) = snapshot.get("admission_inode") else {
        return Ok(None);
    };
    ensure!(
        metadata.as_object().is_some_and(|object| object.len() == 4)
            && ["device", "inode", "uid", "mode"]
                .iter()
                .all(|key| metadata[*key].as_u64().is_some())
            && metadata["inode"].as_u64().is_some_and(|inode| inode != 0)
            && metadata["uid"]
                .as_u64()
                .is_some_and(|uid| u32::try_from(uid).is_ok())
            && metadata["mode"].as_u64().is_some_and(|mode| {
                u32::try_from(mode).is_ok() && mode & 0o170000 == 0o100000 && mode & 0o077 == 0
            }),
        "approved admission metadata malformed"
    );
    Ok(Some(WriterInode {
        device: metadata["device"]
            .as_u64()
            .context("approved admission device missing")?,
        inode: metadata["inode"]
            .as_u64()
            .context("approved admission inode missing")?,
    }))
}

/// Target4 installs only bytes deterministically derived from the approved source.
/// The seal and its database evidence digest remain untouched.
fn current_destination(config: &Config, snapshot: &Value) -> Result<Vec<u8>> {
    let anchor = WriterInode {
        device: snapshot["writer_inode"]["device"]
            .as_u64()
            .context("approved writer device missing")?,
        inode: snapshot["writer_inode"]["inode"]
            .as_u64()
            .context("approved writer inode missing")?,
    };
    let admission_anchor = approved_admission_inode(snapshot)?;
    let established = snapshot["branch"] == "established_authority";
    let source: Option<Vec<u8>> = serde_json::from_value(snapshot["binding_bytes"].clone())?;
    let mut binding = if established {
        serde_json::from_slice::<Binding>(
            source
                .as_deref()
                .context("approved source binding missing")?,
        )?
    } else {
        ensure!(
            matches!(
                snapshot["branch"].as_str(),
                Some("initial_adoption" | "legacy_adoption")
            ) && source.is_none(),
            "unsupported binding installation branch"
        );
        Binding {
            location: snapshot["location"]
                .as_str()
                .context("location missing")?
                .into(),
            identity: digest(identity(config)?),
            database_id: snapshot["database_id"]
                .as_str()
                .context("ID missing")?
                .into(),
            dispatch_sequence: snapshot["dispatch_sequence"]
                .as_i64()
                .context("sequence missing")?,
            writer_inode: None,
            admission_inode: None,
        }
    };
    binding.validate()?;
    ensure!(
        json!(binding.location) == snapshot["location"]
            && binding.identity == digest(identity(config)?)
            && json!(binding.database_id) == snapshot["database_id"]
            && binding.dispatch_sequence
                <= snapshot["dispatch_sequence"]
                    .as_i64()
                    .context("sequence missing")?,
        "approved source binding disagrees with authority"
    );
    if let Some(existing) = binding.writer_inode {
        ensure!(existing == anchor, "approved source writer anchor mismatch");
    }
    if let Some(admission_anchor) = admission_anchor {
        if let Some(existing) = binding.admission_inode {
            ensure!(
                existing == admission_anchor,
                "approved source admission anchor mismatch"
            );
        }
        if binding.writer_inode.is_some() && binding.admission_inode.is_some() {
            return source.context("anchored source binding missing");
        }
        binding.admission_inode = Some(admission_anchor);
    } else {
        ensure!(
            binding.admission_inode.is_none(),
            "pre-gate approval contains an unsupported admission anchor"
        );
        if binding.writer_inode.is_some() {
            // The pre-gate destination preserves every byte of an anchored source.
            return source.context("anchored source binding missing");
        }
    }
    binding.writer_inode = Some(anchor);
    binding.validate()?;
    Ok(serde_json::to_vec(&binding)?)
}

// Read-only eligibility is shared by installer inspection and exact sealed recovery.
fn check_current_binding(config: &Config, snapshot: &Value) -> Result<Vec<u8>> {
    let destination = current_destination(config, snapshot)?;
    let path = lock_path(config, "binding")?;
    let current = read_private_bytes(&path, 4096)?;
    let current_marker = marker(config)?;
    let original_marker: Vec<u8> = serde_json::from_value(snapshot["marker"].clone())?;
    if snapshot["branch"] == "established_authority" {
        let source: Vec<u8> = serde_json::from_value(snapshot["binding_bytes"].clone())?;
        ensure!(
            current
                .as_deref()
                .is_some_and(|bytes| bytes == source || bytes == destination)
                && current_marker == original_marker
                && current_marker == WRITER_MARKER,
            "established binding changed"
        );
    } else {
        let historical = if snapshot.get("admission_inode").is_none() {
            let mut historical: Binding = serde_json::from_slice(&destination)?;
            historical.writer_inode = None;
            historical.admission_inode = None;
            Some(serde_json::to_vec(&historical)?)
        } else {
            None
        };
        ensure!(
            (current.as_deref().is_some_and(|bytes| {
                bytes == destination || historical.as_deref() == Some(bytes)
            }) || (current.is_none() && current_marker == original_marker))
                && (current_marker == original_marker || current_marker == WRITER_MARKER),
            "adoption binding conflict"
        );
    }
    Ok(destination)
}

fn current_destination_with_shift(
    config: &Config,
    snapshot: &Value,
    shift: Option<VerifiedPendingShift>,
) -> Result<Vec<u8>> {
    let Some(shift) = shift else {
        return current_destination(config, snapshot);
    };
    if !shift.mixed_sc01 {
        return current_destination(config, snapshot);
    }
    let snap_writer = parse_file_identity(&snapshot["writer_inode"])?;
    let snap_admission = parse_file_identity(&snapshot["admission_inode"])?;
    ensure!(
        snapshot["branch"] == "established_authority"
            && snap_writer.0 == shift.new_dev
            && snap_admission.0 == shift.new_dev,
        "mixed shift snapshot mismatch"
    );
    let source: Option<Vec<u8>> = serde_json::from_value(snapshot["binding_bytes"].clone())?;
    let source = source.context("approved source binding missing")?;
    let binding: Binding = serde_json::from_slice(&source)?;
    binding.validate()?;
    ensure!(
        json!(binding.location) == snapshot["location"]
            && binding.identity == digest(identity(config)?)
            && json!(binding.database_id) == snapshot["database_id"]
            && binding.dispatch_sequence
                <= snapshot["dispatch_sequence"]
                    .as_i64()
                    .context("sequence missing")?
            && binding.writer_inode
                == Some(WriterInode {
                    device: shift.old_dev,
                    inode: snap_writer.1,
                })
            && binding.admission_inode
                == Some(WriterInode {
                    device: shift.old_dev,
                    inode: snap_admission.1,
                }),
        "approved mixed shift source binding disagrees with authority"
    );
    Ok(source)
}

fn check_current_binding_with_shift(
    config: &Config,
    snapshot: &Value,
    shift: Option<VerifiedPendingShift>,
) -> Result<Vec<u8>> {
    if shift.is_none() {
        return check_current_binding(config, snapshot);
    }
    let destination = current_destination_with_shift(config, snapshot, shift)?;
    let path = lock_path(config, "binding")?;
    let current = read_private_bytes(&path, 4096)?;
    let current_marker = marker(config)?;
    let original_marker: Vec<u8> = serde_json::from_value(snapshot["marker"].clone())?;
    ensure!(
        current.as_deref() == Some(destination.as_slice())
            && current_marker == original_marker
            && current_marker == WRITER_MARKER,
        "established binding changed"
    );
    Ok(destination)
}

fn install_current_binding_with_shift(
    config: &Config,
    snapshot: &Value,
    locks: &mut Locks,
    shift: Option<VerifiedPendingShift>,
) -> Result<()> {
    locks.check(config)?;
    if shift.is_none() {
        ensure!(
            locks.writer_identity == snapshot["writer_inode"],
            "approved writer inode changed"
        );
        locks.check_approved_admission(snapshot)?;
    }
    let destination = check_current_binding_with_shift(config, snapshot, shift)?;
    let path = lock_path(config, "binding")?;
    locks.check(config)?;
    if shift.is_none() {
        locks.check_approved_admission(snapshot)?;
    }
    write_binding_bytes(&path, &destination)?;
    locks.check(config)?;
    if snapshot["branch"] != "established_authority" {
        AccountLock::mark_writer(&mut locks.writer.0, &lock_path(config, "writer")?)?;
    }
    locks.check(config)?;
    if shift.is_none() {
        locks.check_approved_admission(snapshot)?;
    }
    Ok(())
}

fn observe_complete_shift(
    config: &Config,
    db: &Connection,
    locks: &Locks,
    target: i64,
) -> Result<crate::decision::lifecycle::Shift> {
    if target < 4 {
        return Ok(crate::decision::lifecycle::Shift::Exact);
    }
    let Some(binding) = read_binding(config)? else {
        return Ok(crate::decision::lifecycle::Shift::Exact);
    };
    if binding.writer_inode.is_none() || binding.admission_inode.is_none() {
        return Ok(crate::decision::lifecycle::Shift::Exact);
    }
    let writer_meta = locks.writer.0.metadata()?;
    let admission_meta = locks.admission.0.metadata()?;
    let anchor_shift = observe_binding_anchor_shift(
        config,
        &binding,
        target,
        Some(&writer_meta),
        Some(&admission_meta),
    )?;
    let lane_shift = observe_source_lane_shift(db, target)?;
    Ok(combine_source_shifts(lane_shift, anchor_shift, target))
}

fn finish(
    path: &Path,
    directory: &crate::admin::ConfigDirectoryGuard,
    config: &Config,
    db: &mut Connection,
    locks: &mut Locks,
    token: &str,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let (phase, _, sealed) = record(db, Some(token))?;
    ensure!(
        matches!(phase.as_str(), "journal_ready" | "complete"),
        MigrationError::UnsupportedRecovery
    );
    let target = seals::target(token, &sealed).context(MigrationError::UnsupportedRecovery)?;
    ensure!(
        sealed["config_path"] == json!(path),
        "sealed configuration path mismatch"
    );
    let old = sealed["source_toml"]
        .as_str()
        .context("sealed source missing")?;
    let new = sealed["candidate_toml"]
        .as_str()
        .context("sealed candidate missing")?;
    ensure!(
        json!(digest(old.as_bytes())) == sealed["source_sha256"]
            && json!(digest(new.as_bytes())) == sealed["candidate_sha256"],
        "sealed bytes corrupt"
    );
    if phase == "complete" {
        let installed = bytes(path)?;
        let conversion = if installed == new.as_bytes() {
            crate::decision::lifecycle::Conversion::SealedComplete
        } else {
            crate::decision::lifecycle::Conversion::Conflict
        };
        let complete_shift = observe_complete_shift(config, db, locks, target)
            .unwrap_or(crate::decision::lifecycle::Shift::Unsupported);
        let complete_step = evaluate_migration_step(MigrationObservation {
            conversion,
            shift: complete_shift,
            authority: complete_shift != crate::decision::lifecycle::Shift::Unsupported,
            approved: true,
            stopped: true,
            no_seal: false,
            exact_destination: complete_shift == crate::decision::lifecycle::Shift::Exact,
            shift_proven: matches!(
                complete_shift,
                crate::decision::lifecycle::Shift::Uniform
                    | crate::decision::lifecycle::Shift::PartialRefresh
            ),
            explicit_resume: true,
        });
        match complete_step {
            crate::decision::lifecycle::Step::Ready => {}
            crate::decision::lifecycle::Step::FinishShift => {
                if let Some(g) = guard.as_mut() {
                    g.cancel_before_effect()?;
                }
            }
            _ => bail!("completed migration config differs"),
        }
        return Ok(
            json!({"phase":"complete","token":token,"target_journal_format":target,
            "recovery_prerequisite":authority_prerequisite(target, &sealed),
            "further_migration_required":target != CURRENT_JOURNAL_FORMAT || toml::from_str::<toml::Value>(new)?.get("schema_version").is_some(),"participation_resumed":false}),
        );
    }
    let shift =
        check_sealed(db, config, &sealed, locks, target).context(MigrationError::Conflict)?;
    let s = &sealed["snapshot"];
    let branch = s["branch"].as_str().context("sealed branch missing")?;
    let kernel_shift = if shift.is_some() {
        crate::decision::lifecycle::Shift::Uniform
    } else {
        crate::decision::lifecycle::Shift::Exact
    };
    let sealed_resume_step = evaluate_migration_step(MigrationObservation {
        conversion: crate::decision::lifecycle::Conversion::JournalReady,
        shift: kernel_shift,
        authority: true,
        approved: true,
        stopped: true,
        no_seal: false,
        exact_destination: shift.is_none(),
        shift_proven: shift.is_some(),
        explicit_resume: true,
    });
    ensure!(
        sealed_resume_step == crate::decision::lifecycle::Step::Resume,
        MigrationError::Conflict
    );
    if target >= 4 {
        if shift.is_none() {
            ensure!(
                locks.writer_identity == s["writer_inode"],
                MigrationError::Conflict
            );
            locks
                .check_approved_admission(s)
                .context(MigrationError::Conflict)?;
        }
        check_current_binding_with_shift(config, s, shift).context(MigrationError::Conflict)?;
    } else if branch != "established_authority" {
        let expected = Binding {
            location: s["location"].as_str().context("location missing")?.into(),
            identity: digest(identity(config)?),
            database_id: s["database_id"].as_str().context("ID missing")?.into(),
            dispatch_sequence: s["dispatch_sequence"]
                .as_i64()
                .context("sequence missing")?,
            writer_inode: None,
            admission_inode: None,
        };
        let current_marker = marker(config)?;
        let legacy: Vec<u8> = serde_json::from_value(s["marker"].clone())?;
        ensure!(
            current_marker == legacy || current_marker == WRITER_MARKER,
            "adoption writer marker changed"
        );
        match read_binding(config)? {
            Some(binding) => ensure!(
                serde_json::to_value(binding)? == serde_json::to_value(&expected)?,
                "adoption binding conflict"
            ),
            None => {
                ensure!(current_marker == legacy, "stable marker lost binding");
            }
        }
    } else {
        ensure!(
            json!(read_private_bytes(&lock_path(config, "binding")?, 4096)?) == s["binding_bytes"]
                && json!(marker(config)?) == s["marker"],
            "established binding changed"
        );
    }
    let installed = bytes(path).context(MigrationError::Conflict)?;
    let config_conversion = if installed == new.as_bytes() {
        crate::decision::lifecycle::Conversion::ConfigCommitted
    } else if installed == old.as_bytes() {
        crate::decision::lifecycle::Conversion::JournalReady
    } else {
        crate::decision::lifecycle::Conversion::Conflict
    };
    let config_resume_step = evaluate_migration_step(MigrationObservation {
        conversion: config_conversion,
        shift: kernel_shift,
        authority: true,
        approved: true,
        stopped: true,
        no_seal: false,
        exact_destination: shift.is_none(),
        shift_proven: shift.is_some(),
        explicit_resume: true,
    });
    ensure!(
        config_resume_step == crate::decision::lifecycle::Step::Resume,
        MigrationError::Conflict
    );
    directory
        .check_not_reserved(path)
        .context(MigrationError::Conflict)?;
    if let Some(g) = guard.as_mut() {
        g.cancel_before_effect()?;
    }
    if target >= 4 {
        install_current_binding_with_shift(config, s, locks, shift)
            .context(MigrationError::Conflict)?;
    } else if branch != "established_authority" {
        let expected = Binding {
            location: s["location"].as_str().context("location missing")?.into(),
            identity: digest(identity(config)?),
            database_id: s["database_id"].as_str().context("ID missing")?.into(),
            dispatch_sequence: s["dispatch_sequence"]
                .as_i64()
                .context("sequence missing")?,
            writer_inode: None,
            admission_inode: None,
        };
        if read_binding(config)?.is_none() {
            write_binding(&lock_path(config, "binding")?, &expected)?;
        }
        locks.check(config)?;
        locks.writer.0.rewind()?;
        locks.writer.0.write_all(WRITER_MARKER)?;
        locks.writer.0.set_len(WRITER_MARKER.len() as u64)?;
        locks.writer.0.sync_all()?;
        File::open(
            lock_path(config, "writer")?
                .parent()
                .context("writer parent missing")?,
        )?
        .sync_all()?;
    }
    directory.persist_file(path, new.as_bytes())?;
    let installed_config = sealed_config(path, new).context(MigrationError::Conflict)?;
    ensure!(
        bytes(path)? == new.as_bytes(),
        "configuration installation changed"
    );
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let final_shift = check_sealed(&tx, &installed_config, &sealed, locks, target)
        .context(MigrationError::Conflict)?;
    let binding = read_binding(config)?.context("binding missing after installation")?;
    ensure!(
        json!(binding.database_id) == s["database_id"]
            && binding.dispatch_sequence
                <= s["dispatch_sequence"]
                    .as_i64()
                    .context("sequence missing")?
            && binding.location == s["location"].as_str().context("location missing")?
            && binding.identity == digest(identity(config)?)
            && marker(config)? == WRITER_MARKER,
        "final binding conflict"
    );
    if target >= 4 {
        ensure!(
            read_private_bytes(&lock_path(config, "binding")?, 4096)?.as_deref()
                == Some(current_destination_with_shift(config, s, final_shift)?.as_slice()),
            "anchored destination binding changed during installation"
        );
        binding.check_writer(&lock_path(config, "writer")?, &locks.writer.0.metadata()?)?;
        if s.get("admission_inode").is_some() {
            binding.check_admission(
                &lock_path(config, "admission")?,
                &locks.admission.0.metadata()?,
            )?;
        }
    } else if branch == "established_authority" {
        ensure!(
            json!(read_private_bytes(&lock_path(config, "binding")?, 4096)?) == s["binding_bytes"],
            "established binding changed during installation"
        );
    } else {
        ensure!(
            json!(binding.dispatch_sequence) == s["dispatch_sequence"],
            "adoption witness sequence changed"
        );
    }
    if table_exists(&tx, "request_restrictions")? {
        materialize_bare_origin_restrictions(&tx, &installed_config)?;
    }
    tx.execute(
        "UPDATE capability_migration SET phase='complete' WHERE singleton=1 AND token=?1",
        [token],
    )?;
    tx.commit()?;

    Ok(
        json!({"phase":"complete","token":token,"target_journal_format":target,
        "further_migration_required":target != CURRENT_JOURNAL_FORMAT || toml::from_str::<toml::Value>(new)?.get("schema_version").is_some(),
        "recovery_prerequisite":authority_prerequisite(target, &sealed),
        "paused":if s["source_schema"].as_i64().is_some_and(|v| v >= 4) { s["paused"].clone() } else { json!(true) },"generation":sealed["sealed_generation"],"participation_resumed":false}),
    )
}

pub fn resume(path: &Path, state_dir: &Path, expected_token: &str) -> Result<Value> {
    resume_with_guard(path, state_dir, expected_token, None)
}

pub fn resume_with_guard(
    path: &Path,
    state_dir: &Path,
    expected_token: &str,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    let path = absolute(path)?;
    let directory = crate::admin::lock_config_directory(&path)?;
    let initial = open_existing(state_dir, false)?.context("migration journal missing")?;
    let (_, _, sealed) = record(&initial, Some(expected_token))?;
    seals::target(expected_token, &sealed).context(MigrationError::UnsupportedRecovery)?;
    let config = sealed_config(
        &path,
        sealed["candidate_toml"]
            .as_str()
            .context("candidate missing")?,
    )?;
    ensure!(
        fs::canonicalize(state_dir)? == fs::canonicalize(&config.state_dir)?,
        "migration state location mismatch"
    );
    drop(initial);
    let mut locks = Locks::acquire(&config)?;
    let mut db = open_existing(state_dir, true)?.context("migration journal disappeared")?;
    let (_, _, sealed) = record(&db, Some(expected_token))?;
    let target =
        seals::target(expected_token, &sealed).context(MigrationError::UnsupportedRecovery)?;
    if target >= 4 {
        locks.lanes = Some(open_required_lane_gates(
            &config,
            &db,
            &locks.admission,
            &locks.writer,
        )?);
    }
    let result = finish(
        &path,
        &directory,
        &config,
        &mut db,
        &mut locks,
        expected_token,
        guard,
    )?;
    drop(db);
    drop(locks);
    AccountLock::refresh_shifted_device_after_migration(&config, target)?;
    Ok(result)
}
pub fn status(state_dir: &Path) -> Result<Value> {
    let Some(db) = open_existing(state_dir, false)? else {
        return Ok(json!({"phase":"absent","journal_present":false}));
    };
    status_value(&db)
}

fn status_value(db: &Connection) -> Result<Value> {
    if !table_exists(db, "capability_migration")? {
        return Ok(json!({"phase":"not_started","journal_present":true}));
    }
    let (phase, token, sealed) = record(db, None)?;
    let target = seals::target(&token, &sealed).ok();
    let marked_candidate = target.is_some()
        && toml::from_str::<toml::Value>(
            sealed["candidate_toml"]
                .as_str()
                .context("sealed candidate missing")?,
        )?
        .get("schema_version")
        .is_some();
    Ok(
        json!({"phase":phase,"pending":phase != "complete","token":token,"target_journal_format":target,
        "recovery_supported":target.is_some(),
        "recovery_prerequisite":match target {
            None => Some(MigrationError::UnsupportedRecovery.message()),
            Some(target) => authority_prerequisite(target, &sealed),
        },
        "further_migration_required":target.is_some_and(|target| target != CURRENT_JOURNAL_FORMAT) || marked_candidate,
        "history":seals::history(db)?,
        "branch":sealed["snapshot"]["branch"],"paused_generation":sealed["sealed_generation"],
        "source_sha256":sealed["source_sha256"],"candidate_sha256":sealed["candidate_sha256"],"risk_acknowledged":sealed["risk_acknowledged"],
        "private_export_available":true,"participation_resumed":false}),
    )
}
/// Contains private configuration/guidance bytes; caller must opt into exporting it.
pub fn export(state_dir: &Path, expected_token: &str) -> Result<Value> {
    let db = open_existing(state_dir, false)?.context("migration journal missing")?;
    let (phase, token, raw) = seals::raw_record(&db, Some(expected_token))?;
    let sealed: Value = serde_json::from_str(&raw)?;
    Ok(
        json!({"private":true,"phase":phase,"token":token,"sealed_raw":raw,"sealed":sealed,
        "source_toml":sealed["source_toml"],"candidate_toml":sealed["candidate_toml"],"guidance":sealed["guidance"],"request":sealed["request"]}),
    )
}

#[cfg(test)]
mod tests;
