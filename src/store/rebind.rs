//! Formally driven stopped authority rebinding (`agmi recover rebind`).
//!
//! All classification and crash-recovery transition decisions are delegated to the
//! verified Kernel 8 (`crate::decision::rebind`, mirrored 1-to-1 in
//! `formal/lean/Agmi/Rebind.lean` and checked by Kani).
//!
//! Hard invariants:
//! - Private recovery-only SQLite inspector: never weakens `Store::read_only`.
//! - Never modifies `.binding` schema (`deny_unknown_fields` in N-1), `WRITER_MARKER`,
//!   gate file names, or SQLite DDL (format `5`).
//! - Never performs work recovery or clears `lane_observations`, `operations`,
//!   `answerloop_run`, `answerloop_slot`, or uncertainty/grant history.
//! - Preview acquires no managed lease, creates no account-lock artifacts, and never
//!   mutates SQLite data or schema (SQLite read-only WAL open may touch `-shm` per SQLite WAL §5).
//! - Lost-witness recovery requires explicit `--acknowledge-lost-witness`.

use super::*;
use crate::decision::rebind::{
    AnchorState, BindingState, Classification, IntentState, LocationRelation, MAX_BINDING_BYTES,
    MAX_REBIND_BINDING_BYTES, ProtocolOutcome, ProtocolPhase, ProtocolState, RebindObservation,
    RebindStep, RefuseReason, classify, decide_step, ordinary_unpaused_writer_can_dispatch,
    progress_rank, protocol_step, requires_lost_witness_ack, supported_state,
};
use anyhow::ensure;
use rusqlite::types::ValueRef;
use std::ffi::OsStr;
use std::path::Component;

const INTENT_FORMAT_VERSION: u8 = 1;
const MAX_INTENT_BYTES: u64 = 8192;
const APPROVAL_DOMAIN: &str = "agmi-rebind-v1";

#[derive(Debug)]
pub struct RebindError {
    pub code: &'static str,
    pub message: &'static str,
    pub details: Value,
}

impl RebindError {
    fn new(code: &'static str, message: &'static str, details: Value) -> Self {
        Self {
            code,
            message,
            details,
        }
    }

    fn from_refuse(reason: RefuseReason, details: Value) -> Self {
        match reason {
            RefuseReason::JournalInvalidOrUnsupported => Self::new(
                "rebind_invalid_journal",
                "Target journal is missing, unsupported, structurally invalid, or does not match the configured immutable identity and API routing.",
                details,
            ),
            RefuseReason::ControllerActiveOrPendingUpdate => Self::new(
                "rebind_controller_active",
                "Stop all controllers, timers, and pending managed updates before running authority rebind.",
                details,
            ),
            RefuseReason::WitnessAheadOfJournal => Self::new(
                "rebind_witness_ahead",
                "Existing account binding dispatch sequence is ahead of the target journal; refusing to legitimize a stale or rolled-back journal.",
                details,
            ),
            RefuseReason::IdentityOrDatabaseMismatch => Self::new(
                "rebind_identity_mismatch",
                "Existing account binding belongs to a different journal database_id or immutable network identity.",
                details,
            ),
            RefuseReason::OldLocationNotAbsent => Self::new(
                "rebind_old_location_not_absent",
                "Prior bound state_dir still contains database or sidecar files, or its absence cannot be safely verified without symlinks.",
                details,
            ),
            RefuseReason::UnsafeOrCorruptAuthority => Self::new(
                "rebind_unsafe_authority",
                "Existing authority metadata or lock files are malformed, unsafe, or contradictory.",
                details,
            ),
            RefuseReason::IntentDiverged => Self::new(
                "rebind_intent_diverged",
                "Existing interrupted rebind intent is corrupt or contradicts current journal, lock, or configuration state.",
                details,
            ),
            RefuseReason::ApprovalMismatch => Self::new(
                "rebind_approval_mismatch",
                "Approval token does not match the current local state; rerun `agmi recover rebind` to preview before applying.",
                details,
            ),
            RefuseReason::LostWitnessUnacknowledged => Self::new(
                "rebind_lost_witness_ack_required",
                "Independent dispatch witness (.binding) is absent; establishing replacement authority requires explicit `--acknowledge-lost-witness`.",
                details,
            ),
            RefuseReason::IntegerOverflow => Self::new(
                "rebind_integer_overflow",
                "Control generation or lane control revision reached i64::MAX and cannot be incremented safely.",
                details,
            ),
            RefuseReason::BindingSizeExceeded => Self::new(
                "rebind_binding_too_large",
                "Serialized account binding exceeds safe size limit for N-1 and current readers.",
                details,
            ),
        }
    }
}

impl std::fmt::Display for RebindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for RebindError {}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RebindCrashPoint {
    AfterAnchorCreate,
    StageIntent,
    CommitJournal,
    PublishBinding,
    MarkWriter,
}

#[cfg(test)]
std::thread_local! {
    static TEST_FORCE_INODE_COLLISION_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn take_test_forced_collision() -> bool {
    TEST_FORCE_INODE_COLLISION_ONCE.with(|c| c.replace(false))
}

#[cfg(test)]
pub(crate) fn arm_test_forced_inode_collision() {
    TEST_FORCE_INODE_COLLISION_ONCE.with(|c| c.set(true));
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LaneRecord {
    lane: String,
    paused: bool,
    control_revision: i64,
    gate_device: i64,
    gate_inode: i64,
    served_in_round: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LanePostImage {
    lane: String,
    paused: bool,
    pre_revision: i64,
    post_revision: i64,
    pre_device: i64,
    pre_inode: i64,
    post_device: i64,
    post_inode: i64,
    served_in_round: bool,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RebindIntent {
    version: u8,
    scenario: String,
    lost_witness: bool,
    original_approval_token: String,
    config_revision: String,
    origins_revision: String,
    account_uid: u32,
    account_home: String,
    lock_dir_device: u64,
    lock_dir_inode: u64,
    target_state_dir: String,
    database_device: u64,
    database_inode: u64,
    database_id: String,
    identity_digest: String,
    dispatch_sequence: i64,
    pre_paused: bool,
    pre_generation: i64,
    post_generation: i64,
    pre_evidence_digest: String,
    lanes: Vec<LanePostImage>,
    post_binding: Binding,
    post_binding_bytes_digest: String,
}

struct JournalSnapshot {
    canonical_state_dir_str: String,
    db_path: PathBuf,
    db_metadata: fs::Metadata,
    db_device: u64,
    db_inode: u64,
    format: i64,
    database_id: String,
    dispatch_sequence: i64,
    paused: bool,
    generation: i64,
    identity_digest: String,
    stored_chain: String,
    stored_address: String,
    routing_profile: Option<String>,
    lanes: Vec<LaneRecord>,
    evidence_digest: String,
    work_summary: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Debug)]
enum AnchorFileState {
    Absent,
    Present {
        id: FileIdentity,
        bytes_digest: Option<String>,
        marker_kind: MarkerKind,
    },
    Unsafe(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MarkerKind {
    Empty,
    Prefix,
    Established,
    Unexpected,
    NotChecked,
}

#[derive(Clone)]
enum RawBindingObservation {
    Absent,
    Present {
        binding: Binding,
        raw_digest: String,
    },
    Malformed(String),
}

#[derive(Clone, Debug)]
enum OldLocationOutcome {
    Same,
    VerifiedAbsent {
        old_location: String,
    },
    Present {
        old_location: String,
        entry: String,
    },
    Uncertain {
        old_location: String,
        reason: String,
    },
}

struct LockSnapshot {
    uid: u32,
    account_home: String,
    lock_root: PathBuf,
    lock_dir_id: Option<FileIdentity>,
    lock_dir_unsafe: bool,
    binding_path: PathBuf,
    writer_path: PathBuf,
    admission_path: PathBuf,
    intent_path: PathBuf,
    lane_paths: Vec<(LaneId, PathBuf)>,
    raw_binding: RawBindingObservation,
    writer: AnchorFileState,
    admission: AnchorFileState,
    lanes: Vec<(LaneId, AnchorFileState)>,
    intent_raw_digest: Option<String>,
    intent_parsed: Option<Result<RebindIntent, String>>,
    any_anchor_busy: bool,
}

struct InspectionBundle {
    config_revision: String,
    origins_revision: String,
    managed: crate::installer::ManagedStopEvidence,
    journal: Result<JournalSnapshot, String>,
    locks: Option<LockSnapshot>,
    old_location: OldLocationOutcome,
    obs: RebindObservation,
    classification: Classification,
    binding_matches_target: bool,
    writer_marked_target: bool,
    anchors_match_intent: bool,
    preview_token: Option<String>,
    preview_reason_detail: Option<String>,
}

fn classification_name(c: Classification) -> &'static str {
    match c {
        Classification::AlreadyBound => "already_bound",
        Classification::UseExistingAdopt => "use_existing_adopt",
        Classification::UseExistingDeviceRefresh => "use_existing_device_refresh",
        Classification::Relocation => "relocation",
        Classification::InodeRepair => "inode_repair",
        Classification::CombinedRelocationAndRepair => "combined_relocation_and_repair",
        Classification::LaneRepair => "lane_repair",
        Classification::LostWitness => "lost_witness",
        Classification::InterruptedRebind => "interrupted_rebind",
        Classification::Refuse(_) => "refused",
    }
}

fn refuse_name(r: RefuseReason) -> &'static str {
    match r {
        RefuseReason::JournalInvalidOrUnsupported => "journal_invalid_or_unsupported",
        RefuseReason::ControllerActiveOrPendingUpdate => "controller_active_or_pending_update",
        RefuseReason::WitnessAheadOfJournal => "witness_ahead_of_journal",
        RefuseReason::IdentityOrDatabaseMismatch => "identity_or_database_mismatch",
        RefuseReason::OldLocationNotAbsent => "old_location_not_absent",
        RefuseReason::UnsafeOrCorruptAuthority => "unsafe_or_corrupt_authority",
        RefuseReason::IntentDiverged => "intent_diverged",
        RefuseReason::ApprovalMismatch => "approval_mismatch",
        RefuseReason::LostWitnessUnacknowledged => "lost_witness_unacknowledged",
        RefuseReason::IntegerOverflow => "integer_overflow",
        RefuseReason::BindingSizeExceeded => "binding_size_exceeded",
    }
}

fn anchor_state_json(a: &AnchorFileState) -> Value {
    match a {
        AnchorFileState::Absent => json!({"state": "absent"}),
        AnchorFileState::Present {
            id,
            bytes_digest,
            marker_kind,
        } => json!({
            "state": "present",
            "device": id.device,
            "inode": id.inode,
            "bytes_digest": bytes_digest,
            "marker": match marker_kind {
                MarkerKind::Empty => "empty",
                MarkerKind::Prefix => "prefix",
                MarkerKind::Established => "established",
                MarkerKind::Unexpected => "unexpected",
                MarkerKind::NotChecked => "not_checked",
            }
        }),
        AnchorFileState::Unsafe(reason) => json!({"state": "unsafe", "reason": reason}),
    }
}

fn compute_evidence_digest(db: &Connection) -> Result<String> {
    let mut hash = Sha256::new();
    let mut tables = db.prepare(
        "SELECT name,sql FROM sqlite_schema \
         WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'capability_migration' \
         ORDER BY name",
    )?;
    let entries = tables.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for entry in entries {
        let (name, sql) = entry?;
        hash.update(serde_json::to_vec(&json!([name, sql]))?);
        let quoted = name.replace('"', "\"\"");
        let mut stmt = db.prepare(&format!("SELECT * FROM \"{quoted}\" ORDER BY rowid"))?;
        let columns = stmt.column_count();
        let mut cursor = stmt.query([])?;
        while let Some(row) = cursor.next()? {
            let mut values = Vec::with_capacity(columns);
            for col in 0..columns {
                values.push(match row.get_ref(col)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => json!(["integer", n]),
                    ValueRef::Real(n) => json!(["real", n.to_bits()]),
                    ValueRef::Text(s) => json!(["text", s]),
                    ValueRef::Blob(s) => json!(["blob", s]),
                });
            }
            hash.update(serde_json::to_vec(&Value::Array(values))?);
        }
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn inspect_work_summary(db: &Connection) -> Result<Value> {
    // W5C-10: single GROUP BY snapshot folded through canonical OperationState & UncertaintySummary.
    let mut stmt = db.prepare("SELECT state, COUNT(*) FROM operations GROUP BY state")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut uncertainty = crate::store::state::UncertaintySummary::default();
    let mut active_preparation: u64 = 0;
    let mut sealed_candidates: u64 = 0;
    let mut loop_active: u64 = 0;
    let mut raw_dispatching: u64 = 0;
    for row in rows {
        let (state_str, count_i64) = row?;
        let count = u64::try_from(count_i64).unwrap_or(0);
        let Some(state) = OperationState::parse(&state_str) else {
            continue;
        };
        uncertainty.add_state(state, count);
        if state.is_preparing() {
            active_preparation = active_preparation.saturating_add(count);
        }
        if matches!(
            state,
            OperationState::Generated | OperationState::Prepared | OperationState::Retry
        ) {
            sealed_candidates = sealed_candidates.saturating_add(count);
        }
        if state == OperationState::LoopActive {
            loop_active = loop_active.saturating_add(count);
        }
        if state == OperationState::Dispatching {
            raw_dispatching = raw_dispatching.saturating_add(count);
        }
    }
    Ok(json!({
        "unresolved_effects": uncertainty.unresolved_effects,
        "unresolved_model_attempts": uncertainty.unresolved_model_attempts,
        "awaiting_checkpoint_finality": uncertainty.awaiting_checkpoint_finality,
        "total_tracked": uncertainty.total_tracked,
        "active_preparation": active_preparation,
        "sealed_candidates": sealed_candidates,
        "loop_active": loop_active,
        "raw_dispatching": raw_dispatching,
        "dispatch_liveness": "not_assessed_controller_stopped",
        "work_recovery_performed": false,
        "note": "Rebind leaves operations, AnswerLoop slots, lane_observations, and uncertainty untouched; the next normal startup performs existing interruption recovery once."
    }))
}

/// Private recovery-only read-only SQLite inspector (Blocker C).
/// Creates no account-lock artifacts, never weakens `Store::read_only`, verifies exact
/// WAL mode, format 5, completed migration, structural lane rows, identity, routing,
/// and account namespace (SQLite read-only WAL open may touch `-shm` per SQLite WAL §5).
fn inspect_journal_recovery_only(config: &Config) -> Result<JournalSnapshot, String> {
    let state_dir = &config.state_dir;
    validate_private_dir(state_dir).map_err(|_| "state_dir_invalid".to_owned())?;
    // W5C-06: refuse hot rollback journals upfront before read-only open.
    match fs::symlink_metadata(state_dir.join("state.sqlite3-journal")) {
        Ok(_) => return Err("hot_rollback_journal_present".to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("journal_sidecar_stat_failed".to_owned()),
    }
    let raw_db_path = state_dir.join("state.sqlite3");
    let pre_meta = match fs::symlink_metadata(&raw_db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("journal_missing".to_owned());
        }
        Err(_) => return Err("journal_stat_failed".to_owned()),
    };
    if pre_meta.file_type().is_symlink() {
        return Err("journal_symlink_rejected".to_owned());
    }
    validate_private_file(&pre_meta).map_err(|_| "journal_not_private".to_owned())?;

    let canonical_state_dir =
        fs::canonicalize(state_dir).map_err(|_| "state_dir_canonicalize_failed".to_owned())?;
    let canonical_state_dir_str = canonical_state_dir
        .to_str()
        .ok_or_else(|| "state_dir_non_utf8".to_owned())?
        .to_owned();
    let db_path = canonical_state_dir.join("state.sqlite3");
    let db = {
        let _opening = DATABASE_OPEN
            .lock()
            .map_err(|_| "database_opening_lock_poisoned".to_owned())?;
        Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| "journal_open_failed".to_owned())?
    };
    db.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|_| "journal_timeout_failed".to_owned())?;

    let reopened =
        fs::symlink_metadata(&db_path).map_err(|_| "journal_reopen_stat_failed".to_owned())?;
    if !same_journal_file(&pre_meta, &reopened) {
        return Err("journal_replaced_during_open".to_owned());
    }
    check_sqlite_has_moved(&db).map_err(|_| "journal_moved".to_owned())?;

    // W5C-06: require WAL journal mode; distinguish SQLITE_READONLY_ROLLBACK explicitly.
    let journal_mode: String = db
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK =>
            {
                "hot_rollback_journal_present".to_owned()
            }
            _ => "journal_mode_unreadable".to_owned(),
        })?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err("journal_mode_not_wal".to_owned());
    }

    let format: i64 = db
        .query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK =>
            {
                "hot_rollback_journal_present".to_owned()
            }
            _ => "control_row_missing".to_owned(),
        })?;
    if format != CURRENT_JOURNAL_FORMAT {
        return Err(format!("unsupported_journal_format_{format}"));
    }
    migration::ensure_complete(&db).map_err(|_| "pending_migration".to_owned())?;

    let (paused_int, generation, stored_identity): (i64, i64, String) = db
        .query_row(
            "SELECT paused,generation,identity FROM control WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| "control_row_invalid".to_owned())?;
    if !matches!(paused_int, 0 | 1) || generation < 0 {
        return Err("control_values_invalid".to_owned());
    }
    let expected_identity = identity(config).map_err(|_| "config_identity_invalid".to_owned())?;
    if stored_identity != expected_identity {
        return Err("stored_identity_mismatch".to_owned());
    }
    let parsed_id: Value =
        serde_json::from_str(&stored_identity).map_err(|_| "stored_identity_json_invalid")?;
    let stored_chain = parsed_id["chain"]
        .as_str()
        .ok_or_else(|| "stored_chain_missing".to_owned())?
        .to_owned();
    let stored_address = parsed_id["address"]
        .as_str()
        .ok_or_else(|| "stored_address_missing".to_owned())?
        .to_owned();
    if stored_chain != config.network.chain || stored_address != config.network.address {
        return Err("account_namespace_mismatch".to_owned());
    }

    let (database_id, dispatch_sequence): (String, i64) = db
        .query_row(
            "SELECT database_id,dispatch_sequence FROM authority WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| "authority_row_missing".to_owned())?;
    if database_id.len() != 32
        || !database_id.bytes().all(|b| b.is_ascii_hexdigit())
        || dispatch_sequence < 0
    {
        return Err("authority_values_invalid".to_owned());
    }

    let routing_profile: Option<String> = db
        .query_row(
            "SELECT profile FROM routing_profile WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| "routing_profile_read_failed".to_owned())?;
    let configured_profile = serde_json::to_string(&config.network.api)
        .map_err(|_| "configured_routing_invalid".to_owned())?;
    let routing_matches = routing_profile.as_deref().map_or(
        digest(&configured_profile) == crate::endpoints::LEGACY_API_FINGERPRINT,
        |stored| stored == configured_profile,
    );
    if !routing_matches {
        return Err("routing_profile_mismatch".to_owned());
    }

    let lane_count: usize = db
        .query_row("SELECT COUNT(*) FROM lane_control", [], |r| r.get(0))
        .map_err(|_| "lane_control_missing".to_owned())?;
    if lane_count != LaneId::COUNT {
        return Err("lane_control_count_invalid".to_owned());
    }
    let mut lanes = Vec::with_capacity(LaneId::COUNT);
    for lane in LaneId::ALL {
        let (lp, rev, dev, ino, served): (i64, i64, i64, i64, i64) = db
            .query_row(
                "SELECT c.paused,c.control_revision,c.gate_device,c.gate_inode,s.served_in_round \
                 FROM lane_control c JOIN schedule s ON s.kind=c.lane WHERE c.lane=?1",
                [lane.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(|_| format!("lane_row_missing_{}", lane.as_str()))?;
        if !matches!(lp, 0 | 1) || rev < 0 || !matches!(served, 0 | 1) {
            return Err(format!("lane_row_invalid_{}", lane.as_str()));
        }
        lanes.push(LaneRecord {
            lane: lane.as_str().to_owned(),
            paused: lp == 1,
            control_revision: rev,
            gate_device: dev,
            gate_inode: ino,
            served_in_round: served == 1,
        });
    }

    let evidence_digest =
        compute_evidence_digest(&db).map_err(|_| "evidence_digest_failed".to_owned())?;
    let work_summary = inspect_work_summary(&db).map_err(|_| "work_summary_failed".to_owned())?;

    #[cfg(unix)]
    let (db_device, db_inode) = {
        use std::os::unix::fs::MetadataExt;
        (reopened.dev(), reopened.ino())
    };
    #[cfg(not(unix))]
    let (db_device, db_inode) = (0_u64, 0_u64);

    let identity_digest = digest(&stored_identity);
    Ok(JournalSnapshot {
        canonical_state_dir_str,
        db_path,
        db_metadata: reopened,
        db_device,
        db_inode,
        format,
        database_id,
        dispatch_sequence,
        paused: paused_int == 1,
        generation,
        identity_digest,
        stored_chain,
        stored_address,
        routing_profile,
        lanes,
        evidence_digest,
        work_summary,
    })
}

fn inspect_anchor_file(
    path: &Path,
    check_writer_marker: bool,
    probe_busy: bool,
) -> (AnchorFileState, bool) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (AnchorFileState::Absent, false);
        }
        Err(_) => return (AnchorFileState::Unsafe("stat_error".to_owned()), false),
    };
    if meta.file_type().is_symlink() {
        return (
            AnchorFileState::Unsafe("symlink_rejected".to_owned()),
            false,
        );
    }
    if validate_private_file(&meta).is_err() {
        return (AnchorFileState::Unsafe("not_private".to_owned()), false);
    }
    let file = match lane_control::opened_file(path, false, false) {
        Ok(f) => f,
        Err(_) => return (AnchorFileState::Unsafe("open_failed".to_owned()), false),
    };
    let fmeta = match file.metadata() {
        Ok(m) => m,
        Err(_) => return (AnchorFileState::Unsafe("fstat_failed".to_owned()), false),
    };
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            device: fmeta.dev(),
            inode: fmeta.ino(),
        }
    };
    #[cfg(not(unix))]
    let id = FileIdentity {
        device: 0,
        inode: 0,
    };

    let mut busy = false;
    #[cfg(unix)]
    if probe_busy {
        match crate::os::files::try_lock_exclusive(&file) {
            Ok(true) => {
                let _ = file.unlock();
            }
            Ok(false) => {
                busy = true;
            }
            Err(_) => {
                return (
                    AnchorFileState::Unsafe("lock_probe_failed".to_owned()),
                    true,
                );
            }
        }
    }

    let (bytes_digest, marker_kind) = if check_writer_marker {
        match writer_marker(&file) {
            Ok(bytes) => {
                let mk = if bytes.is_empty() {
                    MarkerKind::Empty
                } else if bytes == WRITER_MARKER {
                    MarkerKind::Established
                } else if WRITER_MARKER.starts_with(&bytes) {
                    MarkerKind::Prefix
                } else {
                    MarkerKind::Unexpected
                };
                (Some(digest(&bytes)), mk)
            }
            Err(_) => (None, MarkerKind::Unexpected),
        }
    } else {
        (None, MarkerKind::NotChecked)
    };
    (
        AnchorFileState::Present {
            id,
            bytes_digest,
            marker_kind,
        },
        busy,
    )
}

fn inspect_raw_binding(path: &Path) -> RawBindingObservation {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return RawBindingObservation::Absent;
        }
        Err(_) => return RawBindingObservation::Malformed("binding_stat_failed".to_owned()),
    };
    if meta.file_type().is_symlink() {
        return RawBindingObservation::Malformed("binding_symlink_rejected".to_owned());
    }
    let bytes = match read_private_bytes(path, 4096) {
        Ok(Some(b)) => b,
        Ok(None) => return RawBindingObservation::Absent,
        Err(_) => return RawBindingObservation::Malformed("binding_read_failed".to_owned()),
    };
    let raw_digest = digest(&bytes);
    match serde_json::from_slice::<Binding>(&bytes) {
        Ok(binding) => match binding.validate() {
            Ok(()) => RawBindingObservation::Present {
                binding,
                raw_digest,
            },
            Err(_) => RawBindingObservation::Malformed("binding_invalid".to_owned()),
        },
        Err(_) => RawBindingObservation::Malformed("binding_json_invalid".to_owned()),
    }
}

fn inspect_intent_file(path: &Path) -> (Option<String>, Option<Result<RebindIntent, String>>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, None),
        Err(_) => return (None, Some(Err("intent_stat_failed".to_owned()))),
    };
    if meta.file_type().is_symlink() {
        return (None, Some(Err("intent_symlink_rejected".to_owned())));
    }
    let bytes = match read_private_bytes(path, MAX_INTENT_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return (None, None),
        Err(_) => return (None, Some(Err("intent_read_failed".to_owned()))),
    };
    let raw_digest = digest(&bytes);
    match serde_json::from_slice::<RebindIntent>(&bytes) {
        Ok(intent) if intent.version == INTENT_FORMAT_VERSION => {
            (Some(raw_digest), Some(Ok(intent)))
        }
        Ok(_) => (
            Some(raw_digest),
            Some(Err("intent_version_unsupported".to_owned())),
        ),
        Err(_) => (
            Some(raw_digest),
            Some(Err("intent_json_invalid".to_owned())),
        ),
    }
}

/// Blocker G: Descriptor-pinned `O_NOFOLLOW` verification that an old bound `state_dir`
/// has no surviving database or WAL/SHM/rollback sidecars.
fn verify_old_location_absent(old_location: &str, target_canonical: &str) -> OldLocationOutcome {
    if old_location == target_canonical {
        return OldLocationOutcome::Same;
    }
    let old_path = Path::new(old_location);
    if !old_path.is_absolute() {
        return OldLocationOutcome::Uncertain {
            old_location: old_location.to_owned(),
            reason: "old_location_not_absolute".to_owned(),
        };
    }
    let mut normals: Vec<&OsStr> = Vec::new();
    for comp in old_path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => normals.push(seg),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return OldLocationOutcome::Uncertain {
                    old_location: old_location.to_owned(),
                    reason: "old_location_ambiguous_components".to_owned(),
                };
            }
        }
    }
    let Some((leaf, parents)) = normals.split_last() else {
        return OldLocationOutcome::Uncertain {
            old_location: old_location.to_owned(),
            reason: "old_location_root_rejected".to_owned(),
        };
    };

    #[cfg(unix)]
    {
        let mut cur_dir = match crate::os::files::open_dir_nofollow(Path::new("/")) {
            Ok(d) => d,
            Err(_) => {
                return OldLocationOutcome::Uncertain {
                    old_location: old_location.to_owned(),
                    reason: "root_open_failed".to_owned(),
                };
            }
        };
        for seg in parents {
            cur_dir = match crate::os::files::openat_dir_nofollow(&cur_dir, seg) {
                Ok(d) => d,
                Err(e) => {
                    let reason = match e.raw_os_error() {
                        Some(libc::ELOOP | libc::ENOTDIR) => {
                            "old_parent_symlink_or_not_dir".to_owned()
                        }
                        Some(libc::ENOENT) => "old_parent_missing_or_unmounted".to_owned(),
                        Some(libc::EACCES | libc::EPERM) => {
                            "old_parent_permission_denied".to_owned()
                        }
                        _ => "old_parent_unverifiable".to_owned(),
                    };
                    return OldLocationOutcome::Uncertain {
                        old_location: old_location.to_owned(),
                        reason,
                    };
                }
            };
        }
        match crate::os::files::openat_dir_nofollow(&cur_dir, leaf) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match crate::os::files::fstatat_identity_nofollow(&cur_dir, leaf) {
                    Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => {
                        OldLocationOutcome::VerifiedAbsent {
                            old_location: old_location.to_owned(),
                        }
                    }
                    Ok(_) => OldLocationOutcome::Uncertain {
                        old_location: old_location.to_owned(),
                        reason: "old_leaf_dangling_or_non_dir".to_owned(),
                    },
                    Err(_) => OldLocationOutcome::Uncertain {
                        old_location: old_location.to_owned(),
                        reason: "old_leaf_stat_failed".to_owned(),
                    },
                }
            }
            Ok(old_dir_fd) => {
                for name in [
                    "state.sqlite3",
                    "state.sqlite3-wal",
                    "state.sqlite3-shm",
                    "state.sqlite3-journal",
                ] {
                    match crate::os::files::fstatat_identity_nofollow(&old_dir_fd, OsStr::new(name))
                    {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Ok(_) => {
                            return OldLocationOutcome::Present {
                                old_location: old_location.to_owned(),
                                entry: name.to_owned(),
                            };
                        }
                        Err(_) => {
                            return OldLocationOutcome::Uncertain {
                                old_location: old_location.to_owned(),
                                reason: "old_artifact_stat_failed".to_owned(),
                            };
                        }
                    }
                }
                OldLocationOutcome::VerifiedAbsent {
                    old_location: old_location.to_owned(),
                }
            }
            Err(e) => {
                let reason = match e.raw_os_error() {
                    Some(libc::ELOOP) => "old_leaf_symlink".to_owned(),
                    Some(libc::ENOTDIR) => "old_leaf_not_directory".to_owned(),
                    Some(libc::EACCES | libc::EPERM) => "old_leaf_permission_denied".to_owned(),
                    _ => "old_leaf_unverifiable".to_owned(),
                };
                OldLocationOutcome::Uncertain {
                    old_location: old_location.to_owned(),
                    reason,
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (leaf, parents);
        OldLocationOutcome::Uncertain {
            old_location: old_location.to_owned(),
            reason: "unsupported_platform".to_owned(),
        }
    }
}

fn inspect_locks(
    journal: &JournalSnapshot,
    config: &Config,
    probe_busy: bool,
) -> Result<LockSnapshot> {
    #[cfg(unix)]
    let uid = crate::os::account::euid();
    #[cfg(not(unix))]
    let uid = 0_u32;

    #[cfg(unix)]
    let home = account_home()?;
    #[cfg(not(unix))]
    let home = dirs::home_dir().context("home directory unavailable")?;
    let home_str = home
        .to_str()
        .context("OS account home is not valid UTF-8")?
        .to_owned();

    // Blocker F: derive account lock paths independently from stored identity AND config,
    // and assert exact agreement before inspecting or creating anything.
    let binding_from_journal =
        account_lock_path(&journal.stored_chain, &journal.stored_address, "binding")?;
    let binding_from_config = lock_path(config, "binding")?;
    ensure!(
        binding_from_journal == binding_from_config,
        "account lock namespace derived from stored identity disagrees with config"
    );

    let lock_root = binding_from_journal
        .parent()
        .context("account lock root missing")?
        .to_path_buf();

    let (lock_dir_id, lock_dir_unsafe) = match fs::symlink_metadata(&lock_root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, false),
        Err(_) => (None, true),
        Ok(m) => {
            if validate_private_dir(&lock_root).is_err() {
                (None, true)
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    (
                        Some(FileIdentity {
                            device: m.dev(),
                            inode: m.ino(),
                        }),
                        false,
                    )
                }
                #[cfg(not(unix))]
                {
                    let _ = m;
                    (
                        Some(FileIdentity {
                            device: 0,
                            inode: 0,
                        }),
                        false,
                    )
                }
            }
        }
    };

    let writer_path = binding_from_journal.with_extension("writer");
    let admission_path = binding_from_journal.with_extension("admission");
    let intent_path = binding_from_journal.with_extension("rebind-intent");
    let mut lane_paths = Vec::with_capacity(LaneId::COUNT);
    for lane in LaneId::ALL {
        let p = account_lock_path(
            &journal.stored_chain,
            &journal.stored_address,
            &format!("lane-{}-{}", journal.database_id, lane.as_str()),
        )?;
        lane_paths.push((lane, p));
    }

    if lock_dir_unsafe {
        return Ok(LockSnapshot {
            uid,
            account_home: home_str,
            lock_root,
            lock_dir_id: None,
            lock_dir_unsafe: true,
            binding_path: binding_from_journal,
            writer_path,
            admission_path,
            intent_path,
            lane_paths,
            raw_binding: RawBindingObservation::Malformed("lock_dir_unsafe".to_owned()),
            writer: AnchorFileState::Unsafe("lock_dir_unsafe".to_owned()),
            admission: AnchorFileState::Unsafe("lock_dir_unsafe".to_owned()),
            lanes: LaneId::ALL
                .into_iter()
                .map(|l| (l, AnchorFileState::Unsafe("lock_dir_unsafe".to_owned())))
                .collect(),
            intent_raw_digest: None,
            intent_parsed: None,
            any_anchor_busy: false,
        });
    }

    if lock_dir_id.is_none() {
        return Ok(LockSnapshot {
            uid,
            account_home: home_str,
            lock_root,
            lock_dir_id: None,
            lock_dir_unsafe: false,
            binding_path: binding_from_journal,
            writer_path,
            admission_path,
            intent_path,
            lane_paths,
            raw_binding: RawBindingObservation::Absent,
            writer: AnchorFileState::Absent,
            admission: AnchorFileState::Absent,
            lanes: LaneId::ALL
                .into_iter()
                .map(|l| (l, AnchorFileState::Absent))
                .collect(),
            intent_raw_digest: None,
            intent_parsed: None,
            any_anchor_busy: false,
        });
    }

    let raw_binding = inspect_raw_binding(&binding_from_journal);
    let (writer, writer_busy) = inspect_anchor_file(&writer_path, true, probe_busy);
    let (admission, admission_busy) = inspect_anchor_file(&admission_path, false, probe_busy);
    let mut any_anchor_busy = writer_busy || admission_busy;
    let mut lanes = Vec::with_capacity(LaneId::COUNT);
    for (lane, path) in &lane_paths {
        let (st, busy) = inspect_anchor_file(path, false, probe_busy);
        any_anchor_busy |= busy;
        lanes.push((*lane, st));
    }
    let (intent_raw_digest, intent_parsed) = inspect_intent_file(&intent_path);

    Ok(LockSnapshot {
        uid,
        account_home: home_str,
        lock_root,
        lock_dir_id,
        lock_dir_unsafe: false,
        binding_path: binding_from_journal,
        writer_path,
        admission_path,
        intent_path,
        lane_paths,
        raw_binding,
        writer,
        admission,
        lanes,
        intent_raw_digest,
        intent_parsed,
        any_anchor_busy,
    })
}

fn evaluate_binding_state(journal: &JournalSnapshot, locks: &LockSnapshot) -> (BindingState, u64) {
    match &locks.raw_binding {
        RawBindingObservation::Malformed(_) => (BindingState::MalformedOrContradictory, 0),
        RawBindingObservation::Absent => match &locks.writer {
            AnchorFileState::Present {
                marker_kind: MarkerKind::Established,
                ..
            } => (BindingState::AbsentWithEstablishedMarker, 0),
            AnchorFileState::Present {
                marker_kind: MarkerKind::Prefix | MarkerKind::Unexpected,
                ..
            }
            | AnchorFileState::Unsafe(_) => (BindingState::MalformedOrContradictory, 0),
            AnchorFileState::Absent
            | AnchorFileState::Present {
                marker_kind: MarkerKind::Empty | MarkerKind::NotChecked,
                ..
            } => (BindingState::Absent, 0),
        },
        RawBindingObservation::Present { binding, .. } => {
            let seq = u64::try_from(binding.dispatch_sequence).unwrap_or(u64::MAX);
            if binding.database_id != journal.database_id
                || binding.identity != journal.identity_digest
            {
                return (BindingState::PresentMismatchedIdentityOrDb, seq);
            }
            if binding.writer_inode.is_none() || binding.admission_inode.is_none() {
                return (BindingState::PresentLegacyUnanchored, seq);
            }
            (BindingState::PresentValid, seq)
        }
    }
}

fn evaluate_anchor_state(
    journal: &JournalSnapshot,
    locks: &LockSnapshot,
    intent: IntentState,
) -> AnchorState {
    let unsafe_writer = match locks.writer {
        AnchorFileState::Unsafe(_) => true,
        AnchorFileState::Present { marker_kind, .. } => {
            marker_kind == MarkerKind::Unexpected
                || marker_kind == MarkerKind::Prefix
                    && intent != IntentState::MatchingPublishedUnmarked
        }
        AnchorFileState::Absent => false,
    };
    if locks.lock_dir_unsafe
        || unsafe_writer
        || matches!(locks.admission, AnchorFileState::Unsafe(_))
        || locks
            .lanes
            .iter()
            .any(|(_, s)| matches!(s, AnchorFileState::Unsafe(_)))
    {
        return AnchorState::InvalidOrUnsafe;
    }

    let RawBindingObservation::Present { binding, .. } = &locks.raw_binding else {
        return AnchorState::InodesChangedOrMissing;
    };

    let (Some(exp_writer), Some(exp_adm)) = (binding.writer_inode, binding.admission_inode) else {
        return AnchorState::InodesChangedOrMissing;
    };

    let writer_exact = matches!(
        &locks.writer,
        AnchorFileState::Present {
            id,
            marker_kind: MarkerKind::Established,
            ..
        } if id.device == exp_writer.device && id.inode == exp_writer.inode
    );
    let admission_exact = matches!(
        &locks.admission,
        AnchorFileState::Present { id, .. }
            if id.device == exp_adm.device && id.inode == exp_adm.inode
    );

    let mut all_lanes_exact = true;
    for (idx, lane_rec) in journal.lanes.iter().enumerate() {
        let lane_exact = matches!(
            &locks.lanes[idx].1,
            AnchorFileState::Present { id, .. }
                if i64::try_from(id.device).ok() == Some(lane_rec.gate_device)
                    && i64::try_from(id.inode).ok() == Some(lane_rec.gate_inode)
        );
        if !lane_exact {
            all_lanes_exact = false;
        }
    }

    if writer_exact && admission_exact && all_lanes_exact {
        return AnchorState::AllExact;
    }

    // Check uniform supported Linux device shift across lock dir, writer, admission, and all 3 lanes,
    // including the existing half-completed state where SQLite lane devices were already refreshed to
    // `new_dev` while `.binding` still records `old_dev` (W5C-08).
    if let (
        Some(dir_id),
        AnchorFileState::Present {
            id: w_id,
            marker_kind: MarkerKind::Established,
            ..
        },
        AnchorFileState::Present { id: a_id, .. },
    ) = (&locks.lock_dir_id, &locks.writer, &locks.admission)
    {
        let old_dev = exp_writer.device;
        let new_dev = w_id.device;
        if exp_adm.device == old_dev
            && device_shift_permitted(old_dev, new_dev)
            && dir_id.device == new_dev
            && a_id.device == new_dev
            && w_id.inode == exp_writer.inode
            && a_id.inode == exp_adm.inode
        {
            let all_old = journal.lanes.iter().enumerate().all(|(idx, rec)| {
                matches!(
                    &locks.lanes[idx].1,
                    AnchorFileState::Present { id, .. }
                        if u64::try_from(rec.gate_device).ok() == Some(old_dev)
                            && id.device == new_dev
                            && i64::try_from(id.inode).ok() == Some(rec.gate_inode)
                )
            });
            let all_new = journal.lanes.iter().enumerate().all(|(idx, rec)| {
                matches!(
                    &locks.lanes[idx].1,
                    AnchorFileState::Present { id, .. }
                        if u64::try_from(rec.gate_device).ok() == Some(new_dev)
                            && id.device == new_dev
                            && i64::try_from(id.inode).ok() == Some(rec.gate_inode)
                )
            });
            if all_old || all_new {
                return AnchorState::UniformDeviceShift;
            }
        }
    }

    if writer_exact && admission_exact && !all_lanes_exact {
        return AnchorState::LaneGatesOnlyChangedOrMissing;
    }

    AnchorState::InodesChangedOrMissing
}

fn evaluate_intent_state(
    config_revision: &str,
    origins_revision: &str,
    journal: &JournalSnapshot,
    locks: &LockSnapshot,
) -> (IntentState, bool, bool, bool, bool) {
    let Some(parsed_res) = &locks.intent_parsed else {
        return (IntentState::None, false, false, false, false);
    };
    let Ok(intent) = parsed_res else {
        return (IntentState::DivergentOrCorrupt, false, false, false, false);
    };
    if intent.post_binding.validate().is_err() {
        return (
            IntentState::DivergentOrCorrupt,
            intent.lost_witness,
            false,
            false,
            false,
        );
    }
    let post_binding_bytes = match serde_json::to_vec(&intent.post_binding) {
        Ok(b) if b.len() <= MAX_REBIND_BINDING_BYTES => b,
        _ => {
            return (
                IntentState::DivergentOrCorrupt,
                intent.lost_witness,
                false,
                false,
                false,
            );
        }
    };
    if digest(&post_binding_bytes) != intent.post_binding_bytes_digest {
        return (
            IntentState::DivergentOrCorrupt,
            intent.lost_witness,
            false,
            false,
            false,
        );
    }

    let Some(lock_dir_id) = &locks.lock_dir_id else {
        return (
            IntentState::DivergentOrCorrupt,
            intent.lost_witness,
            false,
            false,
            false,
        );
    };

    let env_matches = intent.config_revision == config_revision
        && intent.origins_revision == origins_revision
        && intent.account_uid == locks.uid
        && intent.account_home == locks.account_home
        && intent.lock_dir_device == lock_dir_id.device
        && intent.lock_dir_inode == lock_dir_id.inode
        && intent.target_state_dir == journal.canonical_state_dir_str
        && intent.database_device == journal.db_device
        && intent.database_inode == journal.db_inode
        && intent.database_id == journal.database_id
        && intent.identity_digest == journal.identity_digest
        && intent.dispatch_sequence == journal.dispatch_sequence
        && intent.lanes.len() == LaneId::COUNT
        && intent.pre_generation.checked_add(1) == Some(intent.post_generation);
    if !env_matches {
        return (
            IntentState::DivergentOrCorrupt,
            intent.lost_witness,
            false,
            false,
            false,
        );
    }

    // Verify all 5 live anchors match exact postimage (dev, ino) recorded in intent.
    let (Some(exp_w), Some(exp_a)) = (
        intent.post_binding.writer_inode,
        intent.post_binding.admission_inode,
    ) else {
        return (
            IntentState::DivergentOrCorrupt,
            intent.lost_witness,
            false,
            false,
            false,
        );
    };
    let writer_marker = match &locks.writer {
        AnchorFileState::Present {
            id, marker_kind, ..
        } if id.device == exp_w.device && id.inode == exp_w.inode => Some(*marker_kind),
        _ => None,
    };
    let admission_id_ok = matches!(
        &locks.admission,
        AnchorFileState::Present { id, .. } if id.device == exp_a.device && id.inode == exp_a.inode
    );
    let lanes_id_ok = intent.lanes.iter().enumerate().all(|(idx, li)| {
        li.lane == LaneId::ALL[idx].as_str()
            && li.pre_revision.checked_add(1) == Some(li.post_revision)
            && matches!(
                &locks.lanes[idx].1,
                AnchorFileState::Present { id, .. }
                    if i64::try_from(id.device).ok() == Some(li.post_device)
                        && i64::try_from(id.inode).ok() == Some(li.post_inode)
            )
    });
    if writer_marker.is_none() || !admission_id_ok || !lanes_id_ok {
        return (
            IntentState::DivergentOrCorrupt,
            intent.lost_witness,
            false,
            false,
            false,
        );
    }

    let binding_matches_target = matches!(
        &locks.raw_binding,
        RawBindingObservation::Present { binding, raw_digest }
            if *binding == intent.post_binding
                && (writer_marker != Some(MarkerKind::Prefix)
                    || *raw_digest == intent.post_binding_bytes_digest)
    );
    let writer_marked_target = writer_marker == Some(MarkerKind::Established);

    let pre_journal_matches = journal.generation == intent.pre_generation
        && journal.paused == intent.pre_paused
        && journal.evidence_digest == intent.pre_evidence_digest
        && journal.lanes.iter().enumerate().all(|(idx, rec)| {
            let li = &intent.lanes[idx];
            rec.lane == li.lane
                && rec.paused == li.paused
                && rec.control_revision == li.pre_revision
                && rec.gate_device == li.pre_device
                && rec.gate_inode == li.pre_inode
                && rec.served_in_round == li.served_in_round
        });
    if pre_journal_matches {
        return (
            IntentState::MatchingPreCommit,
            intent.lost_witness,
            true,
            binding_matches_target,
            writer_marked_target,
        );
    }

    let post_journal_matches = journal.generation == intent.post_generation
        && journal.paused
        && journal.lanes.iter().enumerate().all(|(idx, rec)| {
            let li = &intent.lanes[idx];
            rec.lane == li.lane
                && rec.paused == li.paused
                && rec.control_revision == li.post_revision
                && rec.gate_device == li.post_device
                && rec.gate_inode == li.post_inode
                && rec.served_in_round == li.served_in_round
        });
    if post_journal_matches {
        let state = if !binding_matches_target {
            IntentState::MatchingCommitted
        } else if !writer_marked_target {
            IntentState::MatchingPublishedUnmarked
        } else {
            IntentState::MatchingFullyPublished
        };
        return (
            state,
            intent.lost_witness,
            true,
            binding_matches_target,
            writer_marked_target,
        );
    }

    (
        IntentState::DivergentOrCorrupt,
        intent.lost_witness,
        false,
        binding_matches_target,
        writer_marked_target,
    )
}

#[cfg(unix)]
fn protocol_observation(b: &InspectionBundle, durable: Option<&RebindIntent>) -> ProtocolState {
    let phase = match b.obs.intent {
        IntentState::None | IntentState::DivergentOrCorrupt => ProtocolPhase::ReadyToStage,
        IntentState::MatchingPreCommit => ProtocolPhase::IntentPreCommit,
        IntentState::MatchingCommitted => ProtocolPhase::JournalCommitted,
        IntentState::MatchingPublishedUnmarked => ProtocolPhase::BindingPublished,
        IntentState::MatchingFullyPublished => ProtocolPhase::WriterMarked,
    };
    let observed = b
        .locks
        .as_ref()
        .and_then(|locks| locks.intent_parsed.as_ref())
        .and_then(|parsed| parsed.as_ref().ok());
    let intent_durable = durable.is_some();
    let journal_committed = observed.is_some_and(|intent| {
        b.journal
            .as_ref()
            .is_ok_and(|journal| journal.generation == intent.post_generation)
    });
    let binding_published = journal_committed && b.binding_matches_target;
    ProtocolState {
        phase,
        journal_paused: b.journal.as_ref().is_ok_and(|journal| journal.paused),
        journal_committed,
        anchors_durable: intent_durable && durable == observed && b.anchors_match_intent,
        intent_durable,
        binding_published,
        writer_marked: binding_published && b.writer_marked_target,
        verified: false,
        lost_witness: requires_lost_witness_ack(b.obs),
    }
}

fn check_increments_and_binding_size(journal: &JournalSnapshot) -> (bool, bool) {
    let increments_safe = journal.generation.checked_add(1).is_some()
        && journal
            .lanes
            .iter()
            .all(|l| l.control_revision.checked_add(1).is_some());
    // Compute worst-case serialized `.binding` size with max u64 dev/ino and current location.
    let probe_binding = Binding {
        location: journal.canonical_state_dir_str.clone(),
        identity: journal.identity_digest.clone(),
        database_id: journal.database_id.clone(),
        dispatch_sequence: journal.dispatch_sequence,
        writer_inode: Some(WriterInode {
            device: u64::MAX,
            inode: u64::MAX,
        }),
        admission_inode: Some(WriterInode {
            device: u64::MAX,
            inode: u64::MAX,
        }),
    };
    let binding_size_safe = probe_binding.validate().is_ok()
        && serde_json::to_vec(&probe_binding)
            .is_ok_and(|bytes| bytes.len() <= MAX_REBIND_BINDING_BYTES);
    (increments_safe, binding_size_safe)
}

struct ApprovalPreimage<'a> {
    config_revision: &'a str,
    origins_revision: &'a str,
    journal: &'a JournalSnapshot,
    locks: &'a LockSnapshot,
    old_location: &'a OldLocationOutcome,
    classification: Classification,
    requires_lost_witness: bool,
    created_lock_dir: bool,
}

/// Blocker J: Complete domain-separated deterministic approval token over all mutable
/// and immutable preimage evidence.
fn compute_approval_token(pre: ApprovalPreimage<'_>) -> Result<String> {
    let lock_dir_json = if pre.created_lock_dir {
        json!({"state": "absent"})
    } else {
        match &pre.locks.lock_dir_id {
            Some(id) => json!({"state": "present", "device": id.device, "inode": id.inode}),
            None => json!({"state": "absent"}),
        }
    };
    let binding_digest = match &pre.locks.raw_binding {
        RawBindingObservation::Absent => json!("absent"),
        RawBindingObservation::Present { raw_digest, .. } => json!(raw_digest),
        RawBindingObservation::Malformed(r) => json!({"malformed": r}),
    };
    let old_loc_json = match pre.old_location {
        OldLocationOutcome::Same => json!({"relation": "same"}),
        OldLocationOutcome::VerifiedAbsent { old_location } => {
            json!({"relation": "moved_old_absent", "old_location": old_location})
        }
        OldLocationOutcome::Present {
            old_location,
            entry,
        } => json!({"relation": "moved_old_present", "old_location": old_location, "entry": entry}),
        OldLocationOutcome::Uncertain {
            old_location,
            reason,
        } => {
            json!({"relation": "moved_old_uncertain", "old_location": old_location, "reason": reason})
        }
    };
    let lane_anchors: Vec<Value> = pre
        .locks
        .lanes
        .iter()
        .map(|(lane, st)| {
            json!({
                "lane": lane.as_str(),
                "anchor": anchor_state_json(st),
            })
        })
        .collect();

    let payload = json!({
        "domain": APPROVAL_DOMAIN,
        "operation": "recover_rebind",
        "classification": classification_name(pre.classification),
        "requires_acknowledge_lost_witness": pre.requires_lost_witness,
        "config_revision": pre.config_revision,
        "origins_revision": pre.origins_revision,
        "account_uid": pre.locks.uid,
        "account_home": pre.locks.account_home,
        "lock_dir": lock_dir_json,
        "target_state_dir": pre.journal.canonical_state_dir_str,
        "database_device": pre.journal.db_device,
        "database_inode": pre.journal.db_inode,
        "database_id": pre.journal.database_id,
        "format": pre.journal.format,
        "dispatch_sequence": pre.journal.dispatch_sequence,
        "generation": pre.journal.generation,
        "paused": pre.journal.paused,
        "identity_digest": pre.journal.identity_digest,
        "routing_profile": pre.journal.routing_profile,
        "lanes": pre.journal.lanes,
        "evidence_digest": pre.journal.evidence_digest,
        "work_summary": pre.journal.work_summary,
        "previous_binding": binding_digest,
        "writer_anchor": anchor_state_json(&pre.locks.writer),
        "admission_anchor": anchor_state_json(&pre.locks.admission),
        "lane_anchors": lane_anchors,
        "old_location": old_loc_json,
        "intent_digest": pre.locks.intent_raw_digest.as_deref().unwrap_or("none"),
    });
    let mut hash = Sha256::new();
    hash.update(APPROVAL_DOMAIN.as_bytes());
    hash.update(b"\n");
    hash.update(serde_json::to_vec(&payload)?);
    Ok(format!("{:x}", hash.finalize()))
}

fn inspect_all(config_path: &Path, config: &Config, probe_busy: bool) -> Result<InspectionBundle> {
    inspect_all_with_created(config_path, config, probe_busy, false)
}

fn inspect_all_with_created(
    config_path: &Path,
    config: &Config,
    probe_busy: bool,
    created_lock_dir: bool,
) -> Result<InspectionBundle> {
    let config_bytes = Config::read_file_bytes(config_path)?;
    let config_revision = digest(&config_bytes);
    let origins_revision = config.load_origin_policy(config_path)?.file_revision;
    let managed = crate::installer::verify_managed_stopped_for_config(config_path, config);
    let journal = inspect_journal_recovery_only(config);

    let Ok(ref j) = journal else {
        let detail = journal.as_ref().err().cloned();
        let obs = RebindObservation {
            journal_valid: false,
            controller_stopped: managed.controller_stopped,
            pending_managed_update: managed.pending_update,
            journal_dispatch_seq: 0,
            binding_dispatch_seq: 0,
            binding: BindingState::Absent,
            anchors: AnchorState::InvalidOrUnsafe,
            location: LocationRelation::Same,
            intent: IntentState::None,
            intent_is_lost_witness: false,
            increments_safe: false,
            binding_size_safe: false,
        };
        let classification = classify(obs);
        return Ok(InspectionBundle {
            config_revision,
            origins_revision,
            managed,
            journal,
            locks: None,
            old_location: OldLocationOutcome::Same,
            obs,
            classification,
            binding_matches_target: false,
            writer_marked_target: false,
            anchors_match_intent: false,
            preview_token: None,
            preview_reason_detail: detail,
        });
    };

    let locks = inspect_locks(j, config, probe_busy)?;
    let (binding_state, binding_seq) = evaluate_binding_state(j, &locks);
    let old_location = match &locks.raw_binding {
        RawBindingObservation::Present { binding, .. } => {
            verify_old_location_absent(&binding.location, &j.canonical_state_dir_str)
        }
        _ => OldLocationOutcome::Same,
    };
    let location_rel = match &old_location {
        OldLocationOutcome::Same => LocationRelation::Same,
        OldLocationOutcome::VerifiedAbsent { .. } => LocationRelation::MovedOldAbsent,
        OldLocationOutcome::Present { .. } | OldLocationOutcome::Uncertain { .. } => {
            LocationRelation::MovedOldPresentOrUncertain
        }
    };
    let (
        intent_state,
        intent_is_lost_witness,
        anchors_match_intent,
        binding_matches_target,
        writer_marked_target,
    ) = evaluate_intent_state(&config_revision, &origins_revision, j, &locks);
    let anchor_state = evaluate_anchor_state(j, &locks, intent_state);
    let (increments_safe, binding_size_safe) = check_increments_and_binding_size(j);

    let obs = RebindObservation {
        journal_valid: true,
        controller_stopped: managed.controller_stopped && !locks.any_anchor_busy,
        pending_managed_update: managed.pending_update,
        journal_dispatch_seq: u64::try_from(j.dispatch_sequence).unwrap_or(0),
        binding_dispatch_seq: binding_seq,
        binding: binding_state,
        anchors: anchor_state,
        location: location_rel,
        intent: intent_state,
        intent_is_lost_witness,
        increments_safe,
        binding_size_safe,
    };
    let classification = classify(obs);
    let eligible = matches!(
        classification,
        Classification::Relocation
            | Classification::InodeRepair
            | Classification::CombinedRelocationAndRepair
            | Classification::LaneRepair
            | Classification::LostWitness
            | Classification::InterruptedRebind
    );
    let req_lw = requires_lost_witness_ack(obs);
    let preview_token = if eligible {
        Some(compute_approval_token(ApprovalPreimage {
            config_revision: &config_revision,
            origins_revision: &origins_revision,
            journal: j,
            locks: &locks,
            old_location: &old_location,
            classification,
            requires_lost_witness: req_lw,
            created_lock_dir,
        })?)
    } else {
        None
    };

    let preview_reason_detail = match &old_location {
        OldLocationOutcome::Present { entry, .. } => Some(format!("old_artifact_present:{entry}")),
        OldLocationOutcome::Uncertain { reason, .. } => Some(reason.clone()),
        _ => match &locks.raw_binding {
            RawBindingObservation::Malformed(r) => Some(r.clone()),
            _ => match &locks.intent_parsed {
                Some(Err(r)) => Some(r.clone()),
                _ if locks.any_anchor_busy => {
                    Some("account_lock_held_by_active_process".to_owned())
                }
                _ => None,
            },
        },
    };

    Ok(InspectionBundle {
        config_revision,
        origins_revision,
        managed,
        journal,
        locks: Some(locks),
        old_location,
        obs,
        classification,
        binding_matches_target,
        writer_marked_target,
        anchors_match_intent,
        preview_token,
        preview_reason_detail,
    })
}

fn selected_command(config_path: &Path) -> String {
    let is_default = crate::store::account_home()
        .ok()
        .and_then(|h| crate::profile::active_config_path_in_home(&h).ok())
        .or_else(|| dirs::home_dir().map(|h| h.join(".config/agmi/config.toml")))
        .and_then(|p| std::path::absolute(p).ok())
        .is_some_and(|default_path| {
            std::path::absolute(config_path)
                .ok()
                .is_some_and(|p| p == default_path)
        });
    if is_default {
        "agmi".to_owned()
    } else {
        let raw = config_path.display().to_string();
        let cfg_arg = if raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
        {
            raw
        } else {
            format!("'{}'", raw.replace('\'', "'\\''"))
        };
        format!("agmi --config {cfg_arg}")
    }
}

fn render_preview_json(config_path: &Path, bundle: &InspectionBundle) -> Value {
    let req_lw = requires_lost_witness_ack(bundle.obs);
    let refuse_reason = match bundle.classification {
        Classification::Refuse(r) => Some(refuse_name(r)),
        _ => None,
    };
    let eligible = bundle.preview_token.is_some();
    let cmd = selected_command(config_path);
    let ack = if req_lw {
        " --acknowledge-lost-witness"
    } else {
        ""
    };
    let apply_command = bundle
        .preview_token
        .as_deref()
        .map(|tok| format!("{cmd} recover rebind --apply {tok}{ack}"));
    let controller_stop_basis = if bundle.managed.managed_installation {
        "managed_verified"
    } else {
        "external_assumption"
    };
    let journal_json = match &bundle.journal {
        Ok(j) => json!({
            "valid": true,
            "format": j.format,
            "database_id": j.database_id,
            "dispatch_sequence": j.dispatch_sequence,
            "generation": j.generation,
            "paused": j.paused,
            "state_dir": j.canonical_state_dir_str,
            "work_summary": j.work_summary,
        }),
        Err(reason) => json!({
            "valid": false,
            "reason": reason,
        }),
    };
    let old_location_json = match &bundle.old_location {
        OldLocationOutcome::Same => json!({"relation": "same"}),
        OldLocationOutcome::VerifiedAbsent { old_location } => {
            json!({"relation": "moved_old_absent", "old_location": old_location})
        }
        OldLocationOutcome::Present {
            old_location,
            entry,
        } => json!({"relation": "moved_old_present", "old_location": old_location, "entry": entry}),
        OldLocationOutcome::Uncertain {
            old_location,
            reason,
        } => {
            json!({"relation": "moved_old_uncertain", "old_location": old_location, "reason": reason})
        }
    };
    let mut assumptions = vec![
        "All former controllers, timers, and supervisors for this account are externally stopped and fenced.",
        "The target journal (including any WAL/SHM state) is the latest consistent copy for this account.",
        "After rebind the account remains paused. Inspect this account's health and status before authorizing resume.",
    ];
    if req_lw {
        assumptions.push(
            "LOST WITNESS RISK: `.binding` is absent; rebind cannot prove an older journal snapshot was not restored after an executed dispatch. Pass `--acknowledge-lost-witness` only after confirming journal currency externally.",
        );
    }
    let next_hint = match bundle.classification {
        Classification::AlreadyBound => {
            "Authority is already valid and matches this journal; no rebind is needed.".to_owned()
        }
        Classification::UseExistingAdopt => {
            format!("Legacy unanchored authority. Only after externally stopping and fencing all controllers and verifying the latest journal, authorize `{cmd} recover adopt` instead.")
        }
        Classification::UseExistingDeviceRefresh => {
            "Uniform Linux block-device shift detected; normal startup refreshes device numbers automatically without rebind.".to_owned()
        }
        Classification::Refuse(_) => {
            format!("Rebind refused; resolve the reported condition and re-run `{cmd} recover rebind` preview.")
        }
        _ => match &apply_command {
            Some(apply) => format!("Externally stop and fence all controllers, timers and supervisors. Verify this is the latest consistent journal including WAL. Only then authorize `{apply}` (local write)."),
            None => format!("Keep controllers externally stopped and verify the latest journal. Obtain a fresh `{cmd} recover rebind` preview before authorizing a write."),
        },
    };
    json!({
        "dry_run": true,
        "applied": false,
        "eligible": eligible,
        "classification": classification_name(bundle.classification),
        "refuse_reason": refuse_reason,
        "reason_detail": bundle.preview_reason_detail,
        "lost_witness": req_lw,
        "requires_acknowledge_lost_witness": req_lw,
        "preview_token": bundle.preview_token,
        "apply_command": apply_command,
        "config_revision": bundle.config_revision,
        "origins_revision": bundle.origins_revision,
        "managed_installation": bundle.managed.managed_installation,
        "controller_stopped_verified": bundle.obs.controller_stopped,
        "controller_stop_basis": controller_stop_basis,
        "pending_managed_update": bundle.managed.pending_update,
        "journal": journal_json,
        "old_location": old_location_json,
        "read_only_preview": true,
        "account_locks_created": false,
        "sqlite_data_mutated": false,
        "postconditions": {
            "account_paused": true,
            "generation_incremented": true,
            "lane_revisions_incremented": true,
            "work_recovery_performed": false,
            "lane_observations_preserved": true,
            "binding_format": "anchored_v1"
        },
        "fencing_assumptions": assumptions,
        "next_hint": next_hint,
    })
}

#[cfg(unix)]
fn ensure_private_lock_dir(lock_root: &Path) -> Result<(File, bool)> {
    let created = match fs::symlink_metadata(lock_root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
            builder
                .create(lock_root)
                .context("cannot create private account lock directory")?;
            true
        }
        Ok(_) => false,
        Err(e) => return Err(e.into()),
    };
    validate_private_dir(lock_root)?;
    let dir = crate::os::files::open_dir_nofollow(lock_root)
        .context("cannot open private account lock directory")?;
    validate_private_dir(lock_root)?;
    // W5C-04: unconditionally fsync the parent directory on fresh AND resumed runs so an
    // interrupted directory creation never skips its predecessor durability barrier.
    if let Some(parent) = lock_root.parent() {
        use std::os::unix::fs::OpenOptionsExt;
        let parent_dir = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
            .context("cannot open parent of private account lock directory")?;
        parent_dir
            .sync_all()
            .context("cannot fsync parent of private account lock directory")?;
    }
    Ok((dir, created))
}

#[cfg(unix)]
fn create_anchor_staged<'a>(
    dir_fd: &File,
    path: &'a Path,
    avoid_ino: Option<u64>,
    label: &'static str,
    staged: &mut Vec<(PathBuf, &'a Path)>,
) -> Result<File> {
    use std::os::unix::fs::MetadataExt;

    // 1. Existing permanent anchor: NEVER unlink or replace (Blocker E).
    match lane_control::opened_file(path, true, false) {
        Ok(file) => {
            lock_anchor_nonblocking(&file, label)?;
            lane_control::check_opened_path(path, &file)?;
            return Ok(file);
        }
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
        Err(err) => return Err(err),
    }

    let final_name = path.file_name().context("anchor file name missing")?;
    let mut temp_os = final_name.to_os_string();
    temp_os.push(".rebind-new");
    let temp_path = path.with_file_name(&temp_os);

    let mut held_collisions: Vec<File> = Vec::new();
    let mut stale_cleaned = false;
    let mut collision_attempts = 0_u8;
    loop {
        let file = match crate::os::files::openat_create_new(dir_fd, &temp_os, 0o600, true) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if stale_cleaned {
                    drop(held_collisions);
                    return Err(RebindError::new(
                        "rebind_controller_active",
                        "Temporary anchor staging file appeared concurrently; stop all controllers and rerun `agmi recover rebind`.",
                        json!({"anchor": label}),
                    )
                    .into());
                }
                match lane_control::opened_file(&temp_path, true, false) {
                    Ok(stale) => {
                        lock_anchor_nonblocking(&stale, label)?;
                        match crate::os::files::unlink_in_dir(dir_fd, &temp_os, false) {
                            Ok(()) => {}
                            Err(u) if u.kind() == std::io::ErrorKind::NotFound => {}
                            Err(u) => {
                                return Err(u).context("cannot remove stale temporary anchor");
                            }
                        }
                        drop(stale);
                        stale_cleaned = true;
                        continue;
                    }
                    Err(open_err)
                        if open_err
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
                    {
                        stale_cleaned = true;
                        continue;
                    }
                    Err(open_err) => return Err(open_err),
                }
            }
            Err(e) => {
                drop(held_collisions);
                return Err(e).context("cannot create staged temporary account anchor file");
            }
        };

        validate_private_file(&file.metadata()?)?;
        lock_anchor_nonblocking(&file, label)?;

        let ino = file.metadata()?.ino();
        #[cfg(test)]
        let forced = take_test_forced_collision();
        #[cfg(not(test))]
        let forced = false;
        if avoid_ino.is_some_and(|a| a == ino) || forced {
            // Keep colliding File open while unlinking its temp name so OS cannot recycle its inode.
            crate::os::files::unlink_in_dir(dir_fd, &temp_os, false)
                .context("cannot unlink colliding temporary anchor")?;
            held_collisions.push(file);
            collision_attempts += 1;
            if collision_attempts >= 4 {
                drop(held_collisions);
                return Err(RebindError::new(
                    "rebind_anchor_identity_collision",
                    "Newly staged anchor repeatedly collided with the previously recorded inode; retry after filesystem activity settles.",
                    json!({"anchor": label}),
                )
                .into());
            }
            continue;
        }

        file.sync_all()?;
        lane_control::check_opened_path(&temp_path, &file)?;
        staged.push((temp_path, path));
        return Ok(file);
    }
}

#[cfg(unix)]
fn sync_anchor_set(
    lock_dir_fd: &File,
    admission_file: &File,
    writer_file: &File,
    lane_files: &[(LaneId, PathBuf, File)],
) -> Result<()> {
    admission_file.sync_all()?;
    writer_file.sync_all()?;
    for (_, _, f) in lane_files {
        f.sync_all()?;
    }
    lock_dir_fd.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn sync_journal_files(db_path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let db_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(db_path)
        .context("cannot open journal file for durability sync")?;
    ensure!(
        db_fd.metadata()?.file_type().is_file(),
        "journal file is not a regular file"
    );
    db_fd.sync_all()?;

    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&wal_path)
    {
        Ok(wal_fd) => {
            ensure!(
                wal_fd.metadata()?.file_type().is_file(),
                "journal WAL sidecar is not a regular file"
            );
            wal_fd.sync_all()?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("cannot open journal WAL sidecar for durability sync"),
    }

    if let Some(parent) = db_path.parent() {
        let dir_fd = crate::os::files::open_dir_nofollow(parent)
            .context("cannot open journal state_dir for durability sync")?;
        dir_fd.sync_all()?;
    }
    Ok(())
}

fn recheck_old_location_absent(l: &LockSnapshot, j: &JournalSnapshot) -> Result<()> {
    if let RawBindingObservation::Present { binding, .. } = &l.raw_binding {
        match verify_old_location_absent(&binding.location, &j.canonical_state_dir_str) {
            OldLocationOutcome::Same | OldLocationOutcome::VerifiedAbsent { .. } => {}
            OldLocationOutcome::Present { entry, .. } => {
                return Err(RebindError::from_refuse(
                    RefuseReason::OldLocationNotAbsent,
                    json!({"entry": entry}),
                )
                .into());
            }
            OldLocationOutcome::Uncertain { reason, .. } => {
                return Err(RebindError::from_refuse(
                    RefuseReason::OldLocationNotAbsent,
                    json!({"reason": reason}),
                )
                .into());
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn lock_anchor_nonblocking(file: &File, label: &'static str) -> Result<()> {
    match crate::os::files::try_lock_exclusive(file) {
        Ok(true) => Ok(()),
        Ok(false) => Err(RebindError::new(
            "rebind_controller_active",
            "An account or lane lock is held by another active process; stop all controllers and wait for in-flight commands before rebinding.",
            json!({"busy_lock": label}),
        )
        .into()),
        Err(e) => Err(e).context("cannot acquire nonblocking anchor lock"),
    }
}

#[cfg(unix)]
fn write_intent_atomic(dir_fd: &File, intent_path: &Path, intent: &RebindIntent) -> Result<()> {
    let bytes = serde_json::to_vec(intent)?;
    ensure!(
        bytes.len() as u64 <= MAX_INTENT_BYTES,
        "rebind intent exceeds protocol bound"
    );
    let tmp_path = intent_path.with_extension("rebind-intent-next");
    let mut file = lane_control::opened_file(&tmp_path, true, true)?;
    file.set_len(0)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    let tmp_name = tmp_path.file_name().context("temp intent name missing")?;
    let final_name = intent_path.file_name().context("intent name missing")?;
    crate::os::files::rename_in_dir(dir_fd, tmp_name, final_name)
        .context("cannot atomically publish rebind intent")?;
    dir_fd.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn commit_rebind_journal(
    journal: &JournalSnapshot,
    config: &Config,
    intent: &RebindIntent,
    anchors: &[(PathBuf, &File, u64, u64)],
) -> Result<()> {
    for (path, file, exp_dev, exp_ino) in anchors {
        lane_control::check_opened_path(path, file)?;
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        ensure!(
            meta.dev() == *exp_dev && meta.ino() == *exp_ino,
            "anchor identity changed before SQLite commit"
        );
    }

    let mut db = {
        let _opening = DATABASE_OPEN
            .lock()
            .map_err(|_| anyhow::anyhow!("database opening lock poisoned"))?;
        Connection::open_with_flags(
            &journal.db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?
    };
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    lane_control::check_file_identity(&journal.db_path, &journal.db_metadata)?;
    check_sqlite_has_moved(&db)?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;

    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    migration::ensure_complete(&tx)?;
    let (ver, generation, paused_int, stored_id_json): (i64, i64, i64, String) = tx.query_row(
        "SELECT version,generation,paused,identity FROM control WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(
        ver == CURRENT_JOURNAL_FORMAT
            && generation == intent.pre_generation
            && (paused_int == 1) == intent.pre_paused
            && digest(&stored_id_json) == intent.identity_digest
            && stored_id_json == identity(config)?,
        "journal control state diverged before rebind commit"
    );
    let (db_id, seq): (String, i64) = tx.query_row(
        "SELECT database_id,dispatch_sequence FROM authority WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure!(
        db_id == intent.database_id && seq == intent.dispatch_sequence,
        "journal authority diverged before rebind commit"
    );
    // W5C-07: authenticate the full journal evidence preimage inside BEGIN IMMEDIATE
    // before mutating control or lane_control rows.
    ensure!(
        compute_evidence_digest(&tx)? == intent.pre_evidence_digest,
        "journal evidence diverged before rebind commit"
    );

    let affected_ctrl = tx.execute(
        "UPDATE control SET paused=1, generation=?1 WHERE singleton=1 AND generation=?2 AND version=?3",
        params![intent.post_generation, intent.pre_generation, CURRENT_JOURNAL_FORMAT],
    )?;
    ensure!(
        affected_ctrl == 1,
        "control CAS failed during rebind commit"
    );

    for li in &intent.lanes {
        let affected_lane = tx.execute(
            "UPDATE lane_control SET control_revision=?1, gate_device=?2, gate_inode=?3 \
             WHERE lane=?4 AND control_revision=?5 AND gate_device=?6 AND gate_inode=?7 AND paused=?8",
            params![
                li.post_revision,
                li.post_device,
                li.post_inode,
                li.lane,
                li.pre_revision,
                li.pre_device,
                li.pre_inode,
                if li.paused { 1_i64 } else { 0_i64 },
            ],
        )?;
        ensure!(
            affected_lane == 1,
            "lane_control CAS failed for {} during rebind commit",
            li.lane
        );
    }

    // Blocker L: clear running indicator on existing runtime_state row without inventing a heartbeat.
    tx.execute(
        "UPDATE runtime_state SET controller_stopped=1 WHERE singleton=1",
        [],
    )?;
    tx.execute(
        "INSERT INTO events(at,code) VALUES(?1,'authority_rebound')",
        [now()],
    )?;
    lane_control::check_file_identity(&journal.db_path, &journal.db_metadata)?;
    check_sqlite_has_moved(&tx)?;
    tx.commit().map_err(|_| {
        RebindError::new(
            "rebind_outcome_uncertain",
            "SQLite commit did not confirm cleanly; preserve all files and inspect `agmi recover rebind` before retrying.",
            json!({"stage": "commit_journal"}),
        )
    })?;
    drop(db);
    Ok(())
}

/// Public preview or apply entry point for `agmi recover rebind`.
pub fn recover_rebind_with_guard(
    config_path: &Path,
    apply: Option<&str>,
    acknowledge_lost_witness: bool,
    guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    recover_rebind_inner(config_path, apply, acknowledge_lost_witness, guard, None)
}

#[cfg(test)]
pub(crate) fn recover_rebind_for_crash_test(
    config_path: &Path,
    apply: Option<&str>,
    acknowledge_lost_witness: bool,
    crash_point: Option<RebindCrashPoint>,
) -> Result<Value> {
    recover_rebind_inner(
        config_path,
        apply,
        acknowledge_lost_witness,
        None,
        crash_point,
    )
}

fn recover_rebind_inner(
    config_path: &Path,
    apply: Option<&str>,
    acknowledge_lost_witness: bool,
    mut guard: Option<&mut crate::lifecycle::ManagedMutationGuard>,
    #[cfg(test)] crash_point: Option<RebindCrashPoint>,
    #[cfg(not(test))] _crash_point: Option<()>,
) -> Result<Value> {
    // Preview acquires no managed lease, creates no config-dir or account-lock artifacts,
    // and never mutates SQLite data or schema (read-only WAL open may touch `-shm` per SQLite WAL §5).
    if apply.is_none() {
        let config = Config::load_metadata(config_path)?;
        let bundle = inspect_all(config_path, &config, true)?;
        return Ok(render_preview_json(config_path, &bundle));
    }

    #[cfg(not(unix))]
    {
        let _ = (acknowledge_lost_witness, guard);
        return Err(RebindError::new(
            "rebind_unsupported_platform",
            "Authority rebinding requires Unix stable file identities.",
            json!({}),
        )
        .into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let provided_token = apply.expect("apply token checked above");

        // Blocker I + W5C-03 lock order: managed recovery lease (direct OR overlapping canonical
        // managed config) BEFORE config directory lock, then admission -> writer -> all lane gates -> SQLite.
        let mut overlap_guard_owned = if guard.is_none() {
            let prelim_config = Config::load_metadata(config_path)?;
            match crate::installer::managed_overlap_config_path(config_path, &prelim_config) {
                Ok(Some(canon_path)) => {
                    crate::lifecycle::guard_managed_recovery_mutation(&canon_path)?
                }
                Ok(None) => None,
                Err(_) => {
                    return Err(RebindError::from_refuse(
                        RefuseReason::ControllerActiveOrPendingUpdate,
                        json!({"reason": "managed_overlap_unverifiable"}),
                    )
                    .into());
                }
            }
        } else {
            None
        };
        let mut active_guard = guard.take().or(overlap_guard_owned.as_mut());
        if active_guard
            .as_ref()
            .is_some_and(|g| g.has_pending_update())
        {
            return Err(RebindError::from_refuse(
                RefuseReason::ControllerActiveOrPendingUpdate,
                json!({"reason": "pending_managed_update"}),
            )
            .into());
        }

        let _configuration = crate::admin::lock_config_directory(config_path)?;
        let config = Config::load_metadata(config_path)?;
        if active_guard.is_none() {
            match crate::installer::managed_overlap_config_path(config_path, &config) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    return Err(RebindError::from_refuse(
                        RefuseReason::ControllerActiveOrPendingUpdate,
                        json!({"reason": "managed_overlap_detected_under_lock"}),
                    )
                    .into());
                }
                Err(_) => {
                    return Err(RebindError::from_refuse(
                        RefuseReason::ControllerActiveOrPendingUpdate,
                        json!({"reason": "managed_overlap_unverifiable"}),
                    )
                    .into());
                }
            }
        }

        // Phase 0: Pre-lock inspection & token check BEFORE creating any filesystem entry (Blocker J).
        let pre = inspect_all(config_path, &config, true)?;
        let approval_matches = |bundle: &InspectionBundle| {
            bundle.preview_token.as_deref() == Some(provided_token)
                || matches!(bundle.classification, Classification::InterruptedRebind)
                    && bundle
                        .locks
                        .as_ref()
                        .and_then(|l| l.intent_parsed.as_ref())
                        .and_then(|r| r.as_ref().ok())
                        .is_some_and(|intent| intent.original_approval_token == provided_token)
        };

        let initial_step = decide_step(
            pre.obs,
            approval_matches(&pre),
            acknowledge_lost_witness,
            pre.anchors_match_intent,
            pre.binding_matches_target,
            pre.writer_marked_target,
            None,
        );
        match initial_step {
            RebindStep::Refuse(r) => {
                return Err(RebindError::from_refuse(
                    r,
                    json!({
                        "classification": classification_name(pre.classification),
                        "detail": pre.preview_reason_detail,
                    }),
                )
                .into());
            }
            RebindStep::NoOpAlreadyBound => {
                return Err(RebindError::new(
                    "rebind_already_bound",
                    "Authority is already valid and bound to this journal; no rebind is required.",
                    json!({"classification": "already_bound"}),
                )
                .into());
            }
            RebindStep::DelegatedToAdopt => {
                return Err(RebindError::new(
                    "rebind_use_adopt",
                    "Legacy unanchored authority is intact; run `agmi recover adopt` while stopped instead of rebind.",
                    json!({"classification": "use_existing_adopt"}),
                )
                .into());
            }
            RebindStep::DelegatedToDeviceRefresh => {
                return Err(RebindError::new(
                    "rebind_use_device_refresh",
                    "Uniform Linux block-device shift is handled automatically on normal startup without rebind.",
                    json!({"classification": "use_existing_device_refresh"}),
                )
                .into());
            }
            RebindStep::SyncAnchorsAndStageIntent
            | RebindStep::CommitJournal
            | RebindStep::PublishBinding
            | RebindStep::MarkWriter
            | RebindStep::VerifyAndClearIntent
            | RebindStep::Complete
            | RebindStep::OutcomeUncertain => {}
        }

        let pre_journal = pre.journal.as_ref().map_err(|e| {
            RebindError::from_refuse(
                RefuseReason::JournalInvalidOrUnsupported,
                json!({"detail": e}),
            )
        })?;
        let pre_locks = pre.locks.as_ref().context("missing lock snapshot")?;

        // W5C-01: extract recorded inodes to reject OS inode reuse when staging missing anchors.
        let (avoid_admission_ino, avoid_writer_ino) = match &pre_locks.raw_binding {
            RawBindingObservation::Present { binding, .. } => (
                binding.admission_inode.map(|w| w.inode),
                binding.writer_inode.map(|w| w.inode),
            ),
            _ => (None, None),
        };

        let mut staged = Vec::new();
        let (lock_dir_fd, created_lock_dir) = ensure_private_lock_dir(&pre_locks.lock_root)?;
        let admission_file = create_anchor_staged(
            &lock_dir_fd,
            &pre_locks.admission_path,
            avoid_admission_ino,
            "admission",
            &mut staged,
        )?;
        let mut writer_file = create_anchor_staged(
            &lock_dir_fd,
            &pre_locks.writer_path,
            avoid_writer_ino,
            "writer",
            &mut staged,
        )?;
        let mut lane_files: Vec<(LaneId, PathBuf, File)> = Vec::with_capacity(LaneId::COUNT);
        for (idx, (lane, path)) in pre_locks.lane_paths.iter().enumerate() {
            let avoid_lane_ino = pre_journal
                .lanes
                .get(idx)
                .and_then(|rec| u64::try_from(rec.gate_inode).ok());
            let f = create_anchor_staged(
                &lock_dir_fd,
                path,
                avoid_lane_ino,
                lane.as_str(),
                &mut staged,
            )?;
            lane_files.push((*lane, path.clone(), f));
        }

        let mut current = inspect_all_with_created(config_path, &config, false, created_lock_dir)?;
        let locked_token_matches = approval_matches(&current);
        let mut active_intent: Option<RebindIntent> = current
            .locks
            .as_ref()
            .and_then(|l| l.intent_parsed.as_ref())
            .and_then(|r| r.as_ref().ok())
            .cloned();

        if active_intent.is_some() && locked_token_matches && current.anchors_match_intent {
            let locks = current.locks.as_ref().context("locked snapshot missing")?;
            lane_control::opened_file(&locks.intent_path, true, false)?.sync_all()?;
            sync_anchor_set(&lock_dir_fd, &admission_file, &writer_file, &lane_files)?;
        }
        let mut steps_taken = 0_u8;
        let mut verify_result: Option<bool> = None;
        let mut committed_in_run = false;
        let mut mutated_authority_in_run = false;

        // W5C-09: Once this invocation commits SQLite or mutates authority publication
        // (including on a resumed run that publishes `.binding` or writes `WRITER_MARKER`),
        // ANY subsequent failure must be reported as `rebind_outcome_uncertain`.
        let wrap_post_mutation = |err: anyhow::Error,
                                  stage: &'static str,
                                  committed: bool|
         -> anyhow::Error {
            if err
                .downcast_ref::<RebindError>()
                .is_some_and(|e| e.code == "rebind_outcome_uncertain")
            {
                return err;
            }
            let cause = err
                .downcast_ref::<RebindError>()
                .map(|e| e.code)
                .unwrap_or("internal_error");
            RebindError::new(
                "rebind_outcome_uncertain",
                "Authority or journal state was modified in this invocation, but a subsequent publication or verification step failed; preserve all files and inspect `agmi recover rebind` and `agmi health`.",
                json!({"stage": stage, "cause": cause, "committed_in_run": committed}),
            )
            .into()
        };

        loop {
            if steps_taken > 6 {
                let err = anyhow::anyhow!("rebind step bound exceeded");
                return Err(if mutated_authority_in_run {
                    wrap_post_mutation(err, "step_bound", committed_in_run)
                } else {
                    err
                });
            }
            steps_taken += 1;

            let step = decide_step(
                current.obs,
                locked_token_matches,
                acknowledge_lost_witness,
                current.anchors_match_intent,
                current.binding_matches_target,
                current.writer_marked_target,
                verify_result,
            );
            let expected_phase = match step {
                RebindStep::SyncAnchorsAndStageIntent => Some(ProtocolPhase::IntentPreCommit),
                RebindStep::CommitJournal => Some(ProtocolPhase::JournalCommitted),
                RebindStep::PublishBinding => Some(ProtocolPhase::BindingPublished),
                RebindStep::MarkWriter => Some(ProtocolPhase::WriterMarked),
                RebindStep::Complete | RebindStep::OutcomeUncertain => {
                    Some(ProtocolPhase::Complete)
                }
                RebindStep::VerifyAndClearIntent
                | RebindStep::Refuse(_)
                | RebindStep::NoOpAlreadyBound
                | RebindStep::DelegatedToAdopt
                | RebindStep::DelegatedToDeviceRefresh => None,
            };
            if let Some(expected) = expected_phase {
                let proto = protocol_observation(&current, active_intent.as_ref());
                let outcome = protocol_step(
                    proto,
                    locked_token_matches,
                    acknowledge_lost_witness,
                    verify_result == Some(true),
                );
                let error = match outcome {
                    ProtocolOutcome::Advanced(next)
                        if supported_state(proto)
                            && supported_state(next)
                            && !ordinary_unpaused_writer_can_dispatch(proto)
                            && next.phase == expected
                            && progress_rank(next.phase) < progress_rank(proto.phase) => None,
                    ProtocolOutcome::Advanced(_) => {
                        Some(anyhow::anyhow!("rebind protocol transition mismatch"))
                    }
                    ProtocolOutcome::Refused(reason) => {
                        Some(RebindError::from_refuse(reason, json!({"stage":"protocol"})).into())
                    }
                    ProtocolOutcome::OutcomeUncertain => Some(RebindError::new(
                        "rebind_outcome_uncertain",
                        "Post-rebind verification failed; preserve all files and inspect `agmi recover rebind` and `agmi health`.",
                        json!({"stage":"verify_and_clear_intent","committed_in_run":committed_in_run}),
                    ).into()),
                };
                if let Some(err) = error {
                    return Err(if mutated_authority_in_run {
                        wrap_post_mutation(err, "protocol_invariant", committed_in_run)
                    } else {
                        err
                    });
                }
            }

            match step {
                RebindStep::Refuse(r) => {
                    let err: anyhow::Error = RebindError::from_refuse(
                        r,
                        json!({
                            "classification": classification_name(current.classification),
                            "detail": current.preview_reason_detail,
                        }),
                    )
                    .into();
                    return Err(if mutated_authority_in_run {
                        wrap_post_mutation(err, "post_mutation_refusal", committed_in_run)
                    } else {
                        err
                    });
                }
                RebindStep::NoOpAlreadyBound => {
                    let err: anyhow::Error = RebindError::new(
                        "rebind_already_bound",
                        "Authority is already bound.",
                        json!({}),
                    )
                    .into();
                    return Err(if mutated_authority_in_run {
                        wrap_post_mutation(err, "post_mutation_already_bound", committed_in_run)
                    } else {
                        err
                    });
                }
                RebindStep::DelegatedToAdopt => {
                    let err: anyhow::Error = RebindError::new(
                        "rebind_use_adopt",
                        "Use `agmi recover adopt` for intact legacy unanchored authority.",
                        json!({}),
                    )
                    .into();
                    return Err(if mutated_authority_in_run {
                        wrap_post_mutation(err, "post_mutation_use_adopt", committed_in_run)
                    } else {
                        err
                    });
                }
                RebindStep::DelegatedToDeviceRefresh => {
                    let err: anyhow::Error = RebindError::new(
                        "rebind_use_device_refresh",
                        "Normal startup refreshes uniform Linux block-device shifts automatically.",
                        json!({}),
                    )
                    .into();
                    return Err(if mutated_authority_in_run {
                        wrap_post_mutation(err, "post_mutation_device_refresh", committed_in_run)
                    } else {
                        err
                    });
                }
                RebindStep::SyncAnchorsAndStageIntent => {
                    if let Some(g) = active_guard.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    let j = current
                        .journal
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("journal unavailable: {e}"))?;
                    let l = current.locks.as_ref().context("locks unavailable")?;
                    let lock_dir_id = l.lock_dir_id.as_ref().context("lock dir id missing")?;

                    let w_meta = writer_file.metadata()?;
                    let a_meta = admission_file.metadata()?;
                    let post_binding = Binding {
                        location: j.canonical_state_dir_str.clone(),
                        identity: j.identity_digest.clone(),
                        database_id: j.database_id.clone(),
                        dispatch_sequence: j.dispatch_sequence,
                        writer_inode: Some(WriterInode::from_metadata(&w_meta)?),
                        admission_inode: Some(WriterInode::from_metadata(&a_meta)?),
                    };
                    post_binding.validate()?;
                    let post_binding_bytes = serde_json::to_vec(&post_binding)?;
                    if post_binding_bytes.len() > MAX_REBIND_BINDING_BYTES {
                        return Err(RebindError::from_refuse(
                            RefuseReason::BindingSizeExceeded,
                            json!({"bytes": post_binding_bytes.len(), "limit": MAX_REBIND_BINDING_BYTES}),
                        )
                        .into());
                    }

                    let post_generation = j.generation.checked_add(1).ok_or_else(|| {
                        RebindError::from_refuse(RefuseReason::IntegerOverflow, json!({}))
                    })?;
                    let mut post_lanes = Vec::with_capacity(LaneId::COUNT);
                    for (idx, rec) in j.lanes.iter().enumerate() {
                        let lm = lane_files[idx].2.metadata()?;
                        let post_rev = rec.control_revision.checked_add(1).ok_or_else(|| {
                            RebindError::from_refuse(RefuseReason::IntegerOverflow, json!({}))
                        })?;
                        post_lanes.push(LanePostImage {
                            lane: rec.lane.clone(),
                            paused: rec.paused,
                            pre_revision: rec.control_revision,
                            post_revision: post_rev,
                            pre_device: rec.gate_device,
                            pre_inode: rec.gate_inode,
                            post_device: i64::try_from(lm.dev())?,
                            post_inode: i64::try_from(lm.ino())?,
                            served_in_round: rec.served_in_round,
                        });
                    }

                    let intent = RebindIntent {
                        version: INTENT_FORMAT_VERSION,
                        scenario: classification_name(current.classification).to_owned(),
                        lost_witness: requires_lost_witness_ack(current.obs),
                        original_approval_token: provided_token.to_owned(),
                        config_revision: current.config_revision.clone(),
                        origins_revision: current.origins_revision.clone(),
                        account_uid: l.uid,
                        account_home: l.account_home.clone(),
                        lock_dir_device: lock_dir_id.device,
                        lock_dir_inode: lock_dir_id.inode,
                        target_state_dir: j.canonical_state_dir_str.clone(),
                        database_device: j.db_device,
                        database_inode: j.db_inode,
                        database_id: j.database_id.clone(),
                        identity_digest: j.identity_digest.clone(),
                        dispatch_sequence: j.dispatch_sequence,
                        pre_paused: j.paused,
                        pre_generation: j.generation,
                        post_generation,
                        pre_evidence_digest: j.evidence_digest.clone(),
                        lanes: post_lanes,
                        post_binding,
                        post_binding_bytes_digest: digest(&post_binding_bytes),
                    };
                    let publish = || -> Result<()> {
                        for (temp, path) in &staged {
                            crate::os::files::rename_noreplace_in_dir(
                                &lock_dir_fd,
                                temp.file_name().context("staged anchor name missing")?,
                                path.file_name().context("anchor name missing")?,
                            )?;
                        }
                        lane_control::check_opened_path(&l.admission_path, &admission_file)?;
                        lane_control::check_opened_path(&l.writer_path, &writer_file)?;
                        for (_, path, file) in &lane_files {
                            lane_control::check_opened_path(path, file)?;
                        }
                        sync_anchor_set(&lock_dir_fd, &admission_file, &writer_file, &lane_files)
                    };
                    let publication_error = |error: anyhow::Error| {
                        error.context(RebindError::new(
                            "rebind_outcome_uncertain",
                            "Anchor publication or intent staging failed. Preserve all files and obtain a fresh `agmi recover rebind` preview before retrying.",
                            json!({"stage":"stage_intent","committed_in_run":false}),
                        ))
                    };
                    publish().map_err(publication_error)?;
                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::AfterAnchorCreate) {
                        bail!("injected_crash_after_anchor_create");
                    }
                    write_intent_atomic(&lock_dir_fd, &l.intent_path, &intent)
                        .map_err(publication_error)?;
                    active_intent = Some(intent);

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::StageIntent) {
                        bail!("injected_crash_after_stage_intent");
                    }
                    current = inspect_all(config_path, &config, false)?;
                }
                RebindStep::CommitJournal => {
                    if let Some(g) = active_guard.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    let j = current
                        .journal
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("journal unavailable: {e}"))?;
                    let l = current.locks.as_ref().context("locks unavailable")?;
                    let intent = active_intent.as_ref().context("rebind intent missing")?;

                    // W5C-04: repeat anchor durability barrier before commit on fresh and resumed runs.
                    sync_anchor_set(&lock_dir_fd, &admission_file, &writer_file, &lane_files)?;
                    // Blocker G + W5C-02: re-verify old-location absence immediately before commit.
                    recheck_old_location_absent(l, j)?;

                    let exp_w = intent
                        .post_binding
                        .writer_inode
                        .context("intent missing writer anchor")?;
                    let exp_a = intent
                        .post_binding
                        .admission_inode
                        .context("intent missing admission anchor")?;
                    let mut anchor_checks: Vec<(PathBuf, &File, u64, u64)> =
                        Vec::with_capacity(2 + LaneId::COUNT);
                    anchor_checks.push((
                        l.admission_path.clone(),
                        &admission_file,
                        exp_a.device,
                        exp_a.inode,
                    ));
                    anchor_checks.push((
                        l.writer_path.clone(),
                        &writer_file,
                        exp_w.device,
                        exp_w.inode,
                    ));
                    for (idx, (_, path, f)) in lane_files.iter().enumerate() {
                        anchor_checks.push((
                            path.clone(),
                            f,
                            u64::try_from(intent.lanes[idx].post_device)?,
                            u64::try_from(intent.lanes[idx].post_inode)?,
                        ));
                    }

                    commit_rebind_journal(j, &config, intent, &anchor_checks)?;
                    committed_in_run = true;
                    mutated_authority_in_run = true;

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::CommitJournal) {
                        bail!("injected_crash_after_commit_journal");
                    }
                    current = inspect_all(config_path, &config, false).map_err(|e| {
                        wrap_post_mutation(e, "commit_journal_reinspect", committed_in_run)
                    })?;
                }
                RebindStep::PublishBinding => {
                    let j = current
                        .journal
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("journal unavailable: {e}"))
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "publish_binding", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    let l = current
                        .locks
                        .as_ref()
                        .context("locks unavailable")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "publish_binding", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    let intent = active_intent
                        .as_ref()
                        .context("rebind intent missing")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "publish_binding", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    // W5C-04: ensure anchors and committed journal/WAL are durable before binding publish.
                    sync_anchor_set(&lock_dir_fd, &admission_file, &writer_file, &lane_files)
                        .and_then(|()| sync_journal_files(&j.db_path))
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "publish_binding_sync", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    // W5C-02: re-verify old-location absence immediately before binding publication.
                    recheck_old_location_absent(l, j).map_err(|e| {
                        if mutated_authority_in_run {
                            wrap_post_mutation(e, "publish_binding_old_location", committed_in_run)
                        } else {
                            e
                        }
                    })?;
                    let bytes = serde_json::to_vec(&intent.post_binding).map_err(|e| {
                        let err: anyhow::Error = e.into();
                        if mutated_authority_in_run {
                            wrap_post_mutation(err, "publish_binding", committed_in_run)
                        } else {
                            err
                        }
                    })?;
                    if !(bytes.len() <= MAX_REBIND_BINDING_BYTES
                        && bytes.len() <= MAX_BINDING_BYTES)
                    {
                        let err = anyhow::anyhow!("binding exceeds protocol size bound");
                        return Err(if mutated_authority_in_run {
                            wrap_post_mutation(err, "publish_binding", committed_in_run)
                        } else {
                            err
                        });
                    }
                    write_binding_bytes(&l.binding_path, &bytes).map_err(|_| {
                        RebindError::new(
                            "rebind_outcome_uncertain",
                            "Journal commit succeeded, but atomic binding publication failed; inspect `agmi recover rebind` before retrying.",
                            json!({"stage": "publish_binding"}),
                        )
                    })?;
                    mutated_authority_in_run = true;

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::PublishBinding) {
                        bail!("injected_crash_after_publish_binding");
                    }
                    current = inspect_all(config_path, &config, false).map_err(|e| {
                        wrap_post_mutation(e, "publish_binding_reinspect", committed_in_run)
                    })?;
                }
                RebindStep::MarkWriter => {
                    let j = current
                        .journal
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("journal unavailable: {e}"))
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "mark_writer", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    let l = current
                        .locks
                        .as_ref()
                        .context("locks unavailable")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "mark_writer", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    let intent = active_intent
                        .as_ref()
                        .context("rebind intent missing")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "mark_writer", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    // W5C-04: repeat anchor/dir and journal/WAL fsyncs BEFORE writing WRITER_MARKER
                    // so a resumed run cannot persist the marker ahead of the renamed `.binding`.
                    if sync_anchor_set(&lock_dir_fd, &admission_file, &writer_file, &lane_files)
                        .and_then(|()| sync_journal_files(&j.db_path))
                        .is_err()
                    {
                        return Err(RebindError::new(
                            "rebind_outcome_uncertain",
                            "Durability sync failed before writing permanent writer marker; inspect `agmi recover rebind`.",
                            json!({"stage": "mark_writer_sync"}),
                        )
                        .into());
                    }
                    // Binding-before-marker guard: verify exact postimage binding on disk first.
                    let on_disk = binding_at(&l.binding_path).ok().flatten();
                    if on_disk.as_ref() != Some(&intent.post_binding) {
                        return Err(RebindError::new(
                            "rebind_outcome_uncertain",
                            "Binding verification failed before writing permanent writer marker; inspect `agmi recover rebind`.",
                            json!({"stage": "mark_writer"}),
                        )
                        .into());
                    }
                    let mark_res: Result<()> = (|| {
                        lane_control::check_opened_path(&l.writer_path, &writer_file)?;
                        let marker = writer_marker(&writer_file)?;
                        let remaining = WRITER_MARKER
                            .strip_prefix(marker.as_slice())
                            .context("unrecognized writer marker")?;
                        writer_file.write_all(remaining)?;
                        ensure!(writer_marker(&writer_file)? == WRITER_MARKER);
                        writer_file.sync_all()?;
                        lock_dir_fd.sync_all()?;
                        Ok(())
                    })();
                    if mark_res.is_err() {
                        return Err(RebindError::new(
                            "rebind_outcome_uncertain",
                            "Journal and binding updated, but permanent writer marker publication could not be verified. Preserve all files and inspect `agmi recover rebind` before retrying.",
                            json!({"stage": "mark_writer"}),
                        )
                        .into());
                    }
                    mutated_authority_in_run = true;

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::MarkWriter) {
                        bail!("injected_crash_after_mark_writer");
                    }
                    current = inspect_all(config_path, &config, false).map_err(|e| {
                        wrap_post_mutation(e, "mark_writer_reinspect", committed_in_run)
                    })?;
                }
                RebindStep::VerifyAndClearIntent => {
                    let intent = active_intent
                        .as_ref()
                        .context("rebind intent missing")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "verify_and_clear_intent", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    // Blocker L: verify the complete ordinary `Store::read_only` path succeeds.
                    let verified = (|| -> Result<bool> {
                        let Some(store) = Store::read_only(&config)? else {
                            return Ok(false);
                        };
                        let (id, seq) = store.database_identity()?;
                        let ctrl = Store::control_in(&store.db)?;
                        Ok(id == intent.database_id
                            && seq == intent.dispatch_sequence
                            && ctrl.paused
                            && ctrl.generation == intent.post_generation)
                    })()
                    .unwrap_or(false);
                    verify_result = Some(verified);
                }
                RebindStep::OutcomeUncertain => {
                    return Err(RebindError::new(
                        "rebind_outcome_uncertain",
                        "Post-rebind ordinary authority verification failed; journal or binding may have been updated. Preserve all files and inspect `agmi recover rebind` and `agmi health`.",
                        json!({"stage": "verify_and_clear_intent", "committed_in_run": committed_in_run}),
                    )
                    .into());
                }
                RebindStep::Complete => {
                    let j = current
                        .journal
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("journal unavailable: {e}"))
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "complete", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    let l = current
                        .locks
                        .as_ref()
                        .context("locks unavailable")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "complete", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    let intent = active_intent
                        .as_ref()
                        .context("rebind intent missing")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "complete", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    // W5C-04: ensure writer marker, anchors, and journal/WAL are durable before
                    // unlinking `.rebind-intent` (critical on resumed runs starting at Verify).
                    if sync_anchor_set(&lock_dir_fd, &admission_file, &writer_file, &lane_files)
                        .and_then(|()| sync_journal_files(&j.db_path))
                        .is_err()
                    {
                        return Err(RebindError::new(
                            "rebind_outcome_uncertain",
                            "Durability sync failed before removing temporary rebind intent; rerun `agmi recover rebind` to finish cleanup.",
                            json!({"stage": "clear_intent_sync"}),
                        )
                        .into());
                    }
                    let intent_name = l
                        .intent_path
                        .file_name()
                        .context("intent file name missing")
                        .map_err(|e| {
                            if mutated_authority_in_run {
                                wrap_post_mutation(e, "clear_intent", committed_in_run)
                            } else {
                                e
                            }
                        })?;
                    if crate::os::files::unlink_in_dir(&lock_dir_fd, intent_name, false)
                        .and_then(|()| lock_dir_fd.sync_all())
                        .is_err()
                    {
                        return Err(RebindError::new(
                            "rebind_outcome_uncertain",
                            "Authority verified, but removing temporary rebind intent failed; rerun `agmi recover rebind` to finish cleanup.",
                            json!({"stage": "clear_intent"}),
                        )
                        .into());
                    }
                    // W5C-09 + W5C-12: VerifyAndClearIntent already proved ordinary Store::read_only
                    // sees `paused == true` and `generation == intent.post_generation`; render a clean
                    // post-rebind envelope with zero stale preview fields.
                    let controller_stop_basis = if current.managed.managed_installation {
                        "managed_verified"
                    } else {
                        "external_assumption"
                    };
                    return Ok(json!({
                        "dry_run": false,
                        "applied": true,
                        "rebound": true,
                        "eligible": false,
                        "classification": "rebound",
                        "scenario": intent.scenario,
                        "refuse_reason": Value::Null,
                        "reason_detail": Value::Null,
                        "lost_witness": false,
                        "requires_acknowledge_lost_witness": false,
                        "lost_witness_acknowledged": intent.lost_witness && acknowledge_lost_witness,
                        "preview_token": Value::Null,
                        "apply_command": Value::Null,
                        "config_revision": current.config_revision,
                        "origins_revision": current.origins_revision,
                        "managed_installation": current.managed.managed_installation,
                        "controller_stopped_verified": current.obs.controller_stopped,
                        "controller_stop_basis": controller_stop_basis,
                        "pending_managed_update": current.managed.pending_update,
                        "generation": intent.post_generation,
                        "paused": true,
                        "database_id": intent.database_id,
                        "dispatch_sequence": intent.dispatch_sequence,
                        "state_dir": intent.target_state_dir,
                        "journal": {
                            "valid": true,
                            "format": CURRENT_JOURNAL_FORMAT,
                            "database_id": intent.database_id,
                            "dispatch_sequence": intent.dispatch_sequence,
                            "generation": intent.post_generation,
                            "paused": true,
                            "state_dir": intent.target_state_dir,
                            "work_summary": j.work_summary,
                        },
                        "read_only_preview": false,
                        "account_locks_created": created_lock_dir || !staged.is_empty(),
                        "sqlite_data_mutated": committed_in_run,
                        "postconditions": {
                            "account_paused": true,
                            "generation_incremented": true,
                            "lane_revisions_incremented": true,
                            "work_recovery_performed": false,
                            "lane_observations_preserved": true,
                            "binding_format": "anchored_v1"
                        },
                        "next_hint": format!("Account paused. Keep former controllers externally fenced and verify this is the latest journal. Inspect `{cmd} health --summary` and `{cmd} status` before authorizing startup and `{cmd} resume` (local write).", cmd = selected_command(config_path)),
                    }));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_config(dir: &Path, state_dir: PathBuf, label: &str) -> (PathBuf, Config) {
        let cfg_path = dir.join("config.toml");
        let cred_path = dir.join("api.key");
        fs::write(&cred_path, "pk_test_1234567890abcdef1234567890abcdef\n").unwrap();
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut cfg = Config {
            state_dir,
            ..Default::default()
        };
        cfg.network.chain = format!(
            "rebind-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        cfg.network.address = format!("poa1{}", "1".repeat(32));
        cfg.network.credential_file = cred_path;
        let toml = toml::to_string(&cfg).unwrap();
        fs::write(&cfg_path, toml).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = Config::load_metadata(&cfg_path).unwrap();
        (cfg_path, loaded)
    }

    fn init_paused_journal(cfg: &Config) -> (String, i64) {
        let gate = AccountAdmissionGuard::for_initialization(cfg, false).unwrap();
        let mut store = AccountLock::control_store(cfg, &gate).unwrap();
        store.set_paused(true, &gate).unwrap();
        let (db_id, seq) = store.database_identity().unwrap();
        let ctrl = Store::control_in(&store.db).unwrap();
        assert!(ctrl.paused);
        (db_id, seq)
    }

    fn cleanup_account_locks(cfg: &Config, db_id: &str) {
        for suffix in [
            "binding",
            "binding-next",
            "writer",
            "admission",
            "rebind-intent",
            "rebind-intent-next",
        ] {
            if let Ok(p) = lock_path(cfg, suffix) {
                let _ = fs::remove_file(p);
            }
        }
        for lane in LaneId::ALL {
            if let Ok(p) = lock_path(cfg, &format!("lane-{db_id}-{}", lane.as_str())) {
                let _ = fs::remove_file(p);
            }
        }
    }

    #[test]
    fn later_busy_gate_leaves_missing_anchor_unpublished_and_token_reusable() {
        let tmp = tempfile::tempdir().unwrap();
        let (path, cfg) = test_config(tmp.path(), tmp.path().join("state"), "staging");
        let (id, _) = init_paused_journal(&cfg);
        let answer = lock_path(&cfg, &format!("lane-{id}-answer")).unwrap();
        let mine = lock_path(&cfg, &format!("lane-{id}-mine")).unwrap();
        fs::remove_file(&answer).unwrap();
        let preview = recover_rebind_with_guard(&path, None, false, None).unwrap();
        let token = preview["preview_token"].as_str().unwrap();
        {
            let held = lane_control::opened_file(&mine, true, false).unwrap();
            held.try_lock().unwrap();
            let dir = crate::os::files::open_dir_nofollow(answer.parent().unwrap()).unwrap();
            let mut staged = Vec::new();
            let _answer = create_anchor_staged(&dir, &answer, None, "answer", &mut staged).unwrap();
            let error = create_anchor_staged(&dir, &mine, None, "mine", &mut staged).unwrap_err();
            assert_eq!(
                error.downcast_ref::<RebindError>().unwrap().code,
                "rebind_controller_active"
            );
            assert!(!answer.exists());
        }
        let result = recover_rebind_with_guard(&path, Some(token), false, None).unwrap();
        assert_eq!(result["rebound"], true);
        cleanup_account_locks(&cfg, &id);
    }

    #[test]
    fn w5c_lost_witness_requires_ack_and_recovers_after_vm_replacement_or_failed_adopt() {
        let tmp = tempfile::tempdir().unwrap();
        let (cfg_path, cfg) = test_config(tmp.path(), tmp.path().join("state"), "lost");
        let (db_id, _seq) = init_paused_journal(&cfg);

        // 1. Healthy bound account -> already_bound, no token, apply refused.
        let ok_prev = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
        assert_eq!(ok_prev["classification"], "already_bound");
        assert_eq!(ok_prev["eligible"], false);
        assert!(ok_prev["preview_token"].is_null());

        // 2. Simulate VM replacement wiping ~/.agmi-account-locks (all files deleted).
        cleanup_account_locks(&cfg, &db_id);

        // Preview creates ZERO lock files and reports lost_witness + requires ack.
        let prev = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
        assert_eq!(prev["classification"], "lost_witness");
        assert_eq!(prev["eligible"], true);
        assert_eq!(prev["lost_witness"], true);
        assert_eq!(prev["requires_acknowledge_lost_witness"], true);
        assert!(!lock_path(&cfg, "binding").unwrap().exists());
        assert!(!lock_path(&cfg, "writer").unwrap().exists());
        assert!(!lock_path(&cfg, "admission").unwrap().exists());
        let token = prev["preview_token"].as_str().unwrap().to_owned();

        // Apply WITHOUT --acknowledge-lost-witness MUST fail closed without creating locks.
        let err = recover_rebind_with_guard(&cfg_path, Some(&token), false, None).unwrap_err();
        assert_eq!(
            err.downcast_ref::<RebindError>().map(|e| e.code),
            Some("rebind_lost_witness_ack_required")
        );
        assert!(!lock_path(&cfg, "binding").unwrap().exists());
        assert!(!lock_path(&cfg, "writer").unwrap().exists());

        // 3. Simulate failed `recover adopt` leaving empty .writer/.admission files (Blocker E).
        let _ = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(lock_path(&cfg, "writer").unwrap())
            .unwrap();
        fs::set_permissions(
            lock_path(&cfg, "writer").unwrap(),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let _ = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(lock_path(&cfg, "admission").unwrap())
            .unwrap();
        fs::set_permissions(
            lock_path(&cfg, "admission").unwrap(),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        // Old token MUST be rejected because live anchor state changed!
        let stale_err = recover_rebind_with_guard(&cfg_path, Some(&token), true, None).unwrap_err();
        assert_eq!(
            stale_err.downcast_ref::<RebindError>().map(|e| e.code),
            Some("rebind_approval_mismatch")
        );

        // Fresh preview sees lost_witness with empty anchor files and applies cleanly with ack.
        let prev2 = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
        assert_eq!(prev2["classification"], "lost_witness");
        let token2 = prev2["preview_token"].as_str().unwrap().to_owned();
        let applied = recover_rebind_with_guard(&cfg_path, Some(&token2), true, None).unwrap();
        assert_eq!(applied["rebound"], true);
        assert_eq!(applied["paused"], true);
        assert_eq!(applied["lost_witness_acknowledged"], true);

        // Ordinary Store::read_only succeeds and confirms paused + incremented generation.
        let store = Store::read_only(&cfg).unwrap().unwrap();
        assert_eq!(store.database_identity().unwrap().0, db_id);
        assert!(Store::control_in(&store.db).unwrap().paused);
        assert!(!lock_path(&cfg, "rebind-intent").unwrap().exists());

        cleanup_account_locks(&cfg, &db_id);
    }

    #[test]
    fn writer_prefix_requires_a_committed_intent_and_exact_published_binding() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let (path, cfg) = test_config(tmp.path(), tmp.path().join("state"), "marker");
        let (id, _) = init_paused_journal(&cfg);
        cleanup_account_locks(&cfg, &id);
        let preview = recover_rebind_with_guard(&path, None, false, None).unwrap();
        let token = preview["preview_token"].as_str().unwrap();
        let writer = lock_path(&cfg, "writer").unwrap();
        let prefix = &WRITER_MARKER[..WRITER_MARKER.len() - 1];
        for point in [
            RebindCrashPoint::StageIntent,
            RebindCrashPoint::CommitJournal,
            RebindCrashPoint::PublishBinding,
        ] {
            let err =
                recover_rebind_for_crash_test(&path, Some(token), true, Some(point)).unwrap_err();
            assert!(err.to_string().contains("injected_crash_"), "{err:#}");
            if point != RebindCrashPoint::PublishBinding {
                fs::write(&writer, prefix).unwrap();
                let refused = recover_rebind_with_guard(&path, None, false, None).unwrap();
                assert_eq!(refused["refuse_reason"], "unsafe_or_corrupt_authority");
                fs::write(&writer, []).unwrap();
            }
        }

        let inode = fs::metadata(&writer).unwrap().ino();
        let intent = lock_path(&cfg, "rebind-intent").unwrap();
        let corrupt = b"agmi-wrong";
        fs::write(&writer, corrupt).unwrap();
        let err = recover_rebind_with_guard(&path, Some(token), true, None).unwrap_err();
        assert_eq!(
            err.downcast_ref::<RebindError>().unwrap().code,
            "rebind_unsafe_authority"
        );
        assert_eq!(fs::read(&writer).unwrap(), corrupt);
        assert!(intent.exists());

        fs::write(&writer, prefix).unwrap();
        assert!(AccountLock::acquire(&cfg).is_err());
        let binding = lock_path(&cfg, "binding").unwrap();
        let mut bytes = fs::read(&binding).unwrap();
        bytes.push(b' ');
        fs::write(&binding, &bytes).unwrap();
        let refused = recover_rebind_with_guard(&path, None, false, None).unwrap();
        assert_eq!(refused["refuse_reason"], "unsafe_or_corrupt_authority");
        bytes.pop();
        fs::write(&binding, bytes).unwrap();
        let resumed = recover_rebind_with_guard(&path, Some(token), true, None).unwrap();
        assert_eq!(resumed["rebound"], true);
        assert_eq!(resumed["sqlite_data_mutated"], false);
        assert_eq!(fs::metadata(&writer).unwrap().ino(), inode);
        assert_eq!(fs::read(&writer).unwrap(), WRITER_MARKER);
        assert!(!intent.exists());

        fs::write(&writer, prefix).unwrap();
        let refused = recover_rebind_with_guard(&path, None, false, None).unwrap();
        assert_eq!(refused["refuse_reason"], "unsafe_or_corrupt_authority");
        cleanup_account_locks(&cfg, &id);
    }

    #[test]
    fn w5c_kill_injection_at_every_durable_step_fences_ordinary_openers_and_recovers_once() {
        for crash_pt in [
            RebindCrashPoint::StageIntent,
            RebindCrashPoint::CommitJournal,
            RebindCrashPoint::PublishBinding,
            RebindCrashPoint::MarkWriter,
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let (cfg_path, cfg) = test_config(
                tmp.path(),
                tmp.path().join("state"),
                &format!("crash-{crash_pt:?}"),
            );
            let (db_id, _seq) = init_paused_journal(&cfg);
            let pre_gen = Store::control_in(&Store::read_only(&cfg).unwrap().unwrap().db)
                .unwrap()
                .generation;

            // Unpause before simulating VM lock loss so we prove ordinary unpaused writers
            // CANNOT open before commit, and AFTER commit journal is paused=true!
            {
                let gate = AccountAdmissionGuard::acquire(&cfg).unwrap();
                let mut s = AccountLock::control_store(&cfg, &gate).unwrap();
                s.set_paused(false, &gate).unwrap();
            }
            let gen_before_loss = Store::control_in(&Store::read_only(&cfg).unwrap().unwrap().db)
                .unwrap()
                .generation;
            assert!(gen_before_loss > pre_gen);

            cleanup_account_locks(&cfg, &db_id);

            let prev = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            let token = prev["preview_token"].as_str().unwrap().to_owned();

            // Inject crash at `crash_pt`.
            let crash_err =
                recover_rebind_for_crash_test(&cfg_path, Some(&token), true, Some(crash_pt))
                    .unwrap_err();
            assert!(
                crash_err.to_string().contains("injected_crash_"),
                "unexpected error at {crash_pt:?}: {crash_err:#}"
            );
            assert!(lock_path(&cfg, "rebind-intent").unwrap().exists());

            // Verify ordinary writer opening at intermediate state:
            // - Before MarkWriter (AfterAnchorCreate, AfterStageIntent, AfterCommitJournal, AfterPublishBinding):
            //   ordinary AccountAdmissionGuard::acquire and AccountLock::acquire MUST FAIL CLOSED!
            // - After MarkWriter: ordinary Store::read_only succeeds ONLY as paused=true!
            match crash_pt {
                RebindCrashPoint::AfterAnchorCreate
                | RebindCrashPoint::StageIntent
                | RebindCrashPoint::CommitJournal
                | RebindCrashPoint::PublishBinding => {
                    assert!(
                        AccountAdmissionGuard::acquire(&cfg).is_err(),
                        "ordinary admission must be rejected at {crash_pt:?}"
                    );
                    assert!(
                        AccountLock::acquire(&cfg).is_err(),
                        "ordinary writer must be rejected at {crash_pt:?}"
                    );
                }
                RebindCrashPoint::MarkWriter => {
                    let s = Store::read_only(&cfg).unwrap().unwrap();
                    assert!(
                        Store::control_in(&s.db).unwrap().paused,
                        "journal must be paused at AfterMarkWriter"
                    );
                }
            }

            // Preview sees interrupted_rebind and still requires --acknowledge-lost-witness.
            let mid_prev = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            assert_eq!(mid_prev["classification"], "interrupted_rebind");
            assert_eq!(mid_prev["requires_acknowledge_lost_witness"], true);
            assert!(
                recover_rebind_with_guard(&cfg_path, Some(&token), false, None).is_err(),
                "retry without lost-witness ack must fail at {crash_pt:?}"
            );

            // Retry with exact original token finishes cleanly WITHOUT double-incrementing generation!
            let done = recover_rebind_with_guard(&cfg_path, Some(&token), true, None).unwrap();
            assert_eq!(done["rebound"], true);
            assert_eq!(done["classification"], "rebound");
            assert_eq!(done["eligible"], false);
            assert!(done["preview_token"].is_null());
            assert_eq!(done["lost_witness"], false);
            assert_eq!(done["requires_acknowledge_lost_witness"], false);
            assert_eq!(done["lost_witness_acknowledged"], true);
            assert_eq!(done["paused"], true);
            let expected_mutated = matches!(
                crash_pt,
                RebindCrashPoint::AfterAnchorCreate | RebindCrashPoint::StageIntent
            );
            assert_eq!(
                done["sqlite_data_mutated"], expected_mutated,
                "sqlite_data_mutated mismatch on resume from {crash_pt:?}"
            );
            assert_eq!(
                done["generation"].as_i64().unwrap(),
                gen_before_loss + 1,
                "generation must increment EXACTLY ONCE across crash/retry at {crash_pt:?}"
            );
            assert!(!lock_path(&cfg, "rebind-intent").unwrap().exists());

            let final_store = Store::read_only(&cfg).unwrap().unwrap();
            assert_eq!(
                Store::control_in(&final_store.db).unwrap().generation,
                gen_before_loss + 1
            );
            cleanup_account_locks(&cfg, &db_id);
        }
    }

    #[test]
    fn w5c_relocation_old_location_wal_symlink_witness_ahead_and_lane_repair() {
        let tmp = tempfile::tempdir().unwrap();
        let old_state = tmp.path().join("old-state");
        let new_state = tmp.path().join("new-state");
        let (old_cfg_path, old_cfg) = test_config(tmp.path(), old_state.clone(), "reloc");
        let (db_id, _seq) = init_paused_journal(&old_cfg);

        // Copy DB into new_state while leaving old_state intact -> MUST REFUSE (old_location_not_absent).
        fs::create_dir_all(&new_state).unwrap();
        fs::set_permissions(&new_state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(
            old_state.join("state.sqlite3"),
            new_state.join("state.sqlite3"),
        )
        .unwrap();
        fs::set_permissions(
            new_state.join("state.sqlite3"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let new_cfg_path = tmp.path().join("config-new.toml");
        let mut new_cfg_val = old_cfg.clone();
        new_cfg_val.state_dir = new_state.clone();
        fs::write(&new_cfg_path, toml::to_string(&new_cfg_val).unwrap()).unwrap();
        fs::set_permissions(&new_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let p_present = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(p_present["classification"], "refused");
        assert_eq!(p_present["refuse_reason"], "old_location_not_absent");
        assert!(p_present["preview_token"].is_null());

        // Remove state.sqlite3 from old_state, leave a WAL remnant -> STILL REFUSED!
        fs::remove_file(old_state.join("state.sqlite3")).unwrap();
        fs::write(old_state.join("state.sqlite3-wal"), b"wal-remnant").unwrap();
        let p_wal = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(p_wal["classification"], "refused");
        assert_eq!(p_wal["refuse_reason"], "old_location_not_absent");

        // Remove WAL remnant -> relocation succeeds WITHOUT needing --acknowledge-lost-witness!
        fs::remove_file(old_state.join("state.sqlite3-wal")).unwrap();
        let _ = fs::remove_file(old_state.join("state.sqlite3-shm"));
        let p_reloc = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(p_reloc["classification"], "relocation");
        assert_eq!(p_reloc["requires_acknowledge_lost_witness"], false);
        let reloc_tok = p_reloc["preview_token"].as_str().unwrap().to_owned();
        let reloc_done =
            recover_rebind_with_guard(&new_cfg_path, Some(&reloc_tok), false, None).unwrap();
        assert_eq!(reloc_done["rebound"], true);
        assert_eq!(reloc_done["paused"], true);

        let new_cfg = Config::load_metadata(&new_cfg_path).unwrap();
        assert!(Store::read_only(&new_cfg).unwrap().is_some());

        // Lane-only repair: delete ONLY answer lane gate -> classified as lane_repair!
        fs::remove_file(lock_path(&new_cfg, &format!("lane-{db_id}-answer")).unwrap()).unwrap();
        let p_lane = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(p_lane["classification"], "lane_repair");
        assert_eq!(p_lane["requires_acknowledge_lost_witness"], false);
        let lane_tok = p_lane["preview_token"].as_str().unwrap().to_owned();
        let lane_done =
            recover_rebind_with_guard(&new_cfg_path, Some(&lane_tok), false, None).unwrap();
        assert_eq!(lane_done["rebound"], true);
        assert!(Store::read_only(&new_cfg).unwrap().is_some());

        // Witness ahead of journal -> MUST REFUSE!
        let binding_path = lock_path(&new_cfg, "binding").unwrap();
        let mut ahead = binding_at(&binding_path).unwrap().unwrap();
        ahead.dispatch_sequence += 5;
        write_binding(&binding_path, &ahead).unwrap();
        let p_ahead = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(p_ahead["classification"], "refused");
        assert_eq!(p_ahead["refuse_reason"], "witness_ahead_of_journal");

        // Established marker with absent .binding -> MUST REFUSE!
        fs::remove_file(&binding_path).unwrap();
        let p_marker = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(p_marker["classification"], "refused");
        assert_eq!(p_marker["refuse_reason"], "unsafe_or_corrupt_authority");

        let _ = old_cfg_path;
        cleanup_account_locks(&new_cfg, &db_id);
    }

    #[test]
    fn w5c_symlink_parent_busy_lock_divergent_intent_legacy_adopt_and_work_preservation() {
        let tmp = tempfile::tempdir().unwrap();
        let real_parent = tmp.path().join("real-parent");
        fs::create_dir_all(&real_parent).unwrap();
        let sym_parent = tmp.path().join("sym-parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();

        let state = real_parent.join("state");
        let (cfg_path, cfg) = test_config(tmp.path(), state.clone(), "edges");
        let (db_id, _seq) = init_paused_journal(&cfg);

        // Insert a live dispatching operation and a lane_observation to verify rebind
        // NEVER performs work recovery or clears lane_observations (Blockers L & M).
        {
            let db = Connection::open(state.join("state.sqlite3")).unwrap();
            db.execute(
                "INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at) \
                 VALUES('answer','999:test','dispatching','{}',1,'rev',1000,1000)",
                [],
            )
            .unwrap();
            db.execute(
                "INSERT INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge) \
                 VALUES('answer',1,1,1,1000,1000,999,1000,0,'fp','{}')",
                [],
            )
            .unwrap();
        }

        // 1. Live flock held on .writer -> preview and apply both refuse as controller_active!
        {
            let writer_path = lock_path(&cfg, "writer").unwrap();
            let held = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&writer_path)
                .unwrap();
            assert!(crate::os::files::try_lock_exclusive(&held).unwrap());
            let prev_busy = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            assert_eq!(prev_busy["classification"], "refused");
            assert_eq!(
                prev_busy["refuse_reason"],
                "controller_active_or_pending_update"
            );
            assert_eq!(prev_busy["controller_stopped_verified"], false);
            assert!(prev_busy["preview_token"].is_null());
            let _ = held.unlock();
        }

        // 2. Legacy unanchored binding (writer_inode/admission_inode absent) -> use_existing_adopt!
        {
            let binding_path = lock_path(&cfg, "binding").unwrap();
            let orig = binding_at(&binding_path).unwrap().unwrap();
            let mut legacy = orig.clone();
            legacy.writer_inode = None;
            legacy.admission_inode = None;
            write_binding(&binding_path, &legacy).unwrap();

            let p_adopt = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            assert_eq!(p_adopt["classification"], "use_existing_adopt");
            assert_eq!(p_adopt["eligible"], false);
            assert!(p_adopt["preview_token"].is_null());
            let err_adopt =
                recover_rebind_with_guard(&cfg_path, Some("any"), false, None).unwrap_err();
            assert_eq!(
                err_adopt.downcast_ref::<RebindError>().map(|e| e.code),
                Some("rebind_use_adopt")
            );
            write_binding(&binding_path, &orig).unwrap();
        }

        // 3. Relocation with symlinked old parent path in `.binding.location` -> REFUSED by O_NOFOLLOW!
        {
            let new_state = tmp.path().join("moved-state");
            fs::create_dir_all(&new_state).unwrap();
            fs::set_permissions(&new_state, fs::Permissions::from_mode(0o700)).unwrap();
            fs::copy(state.join("state.sqlite3"), new_state.join("state.sqlite3")).unwrap();
            fs::set_permissions(
                new_state.join("state.sqlite3"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let mut moved_cfg = cfg.clone();
            moved_cfg.state_dir = new_state.clone();
            let moved_cfg_path = tmp.path().join("moved-config.toml");
            fs::write(&moved_cfg_path, toml::to_string(&moved_cfg).unwrap()).unwrap();
            fs::set_permissions(&moved_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

            // Point existing binding.location through canonical_tmp/sym-parent -> O_NOFOLLOW MUST reject!
            let binding_path = lock_path(&cfg, "binding").unwrap();
            let orig = binding_at(&binding_path).unwrap().unwrap();
            let mut sym_binding = orig.clone();
            let canonical_tmp = fs::canonicalize(tmp.path()).unwrap();
            sym_binding.location = canonical_tmp
                .join("sym-parent")
                .join("state")
                .to_string_lossy()
                .into_owned();
            write_binding(&binding_path, &sym_binding).unwrap();

            let p_sym = recover_rebind_with_guard(&moved_cfg_path, None, false, None).unwrap();
            assert_eq!(p_sym["classification"], "refused");
            assert_eq!(p_sym["refuse_reason"], "old_location_not_absent");
            assert_eq!(p_sym["reason_detail"], "old_parent_symlink_or_not_dir");

            // Restore binding and remove old state so combined relocation + inode repair runs.
            write_binding(&binding_path, &orig).unwrap();
            fs::remove_file(state.join("state.sqlite3")).unwrap();
            let _ = fs::remove_file(state.join("state.sqlite3-wal"));
            let _ = fs::remove_file(state.join("state.sqlite3-shm"));
            fs::remove_file(lock_path(&cfg, &format!("lane-{db_id}-judge")).unwrap()).unwrap();

            let p_comb = recover_rebind_with_guard(&moved_cfg_path, None, false, None).unwrap();
            assert_eq!(p_comb["classification"], "combined_relocation_and_repair");
            assert_eq!(p_comb["journal"]["work_summary"]["raw_dispatching"], 1);
            let comb_tok = p_comb["preview_token"].as_str().unwrap().to_owned();

            // Inject crash after StageIntent, then tamper config -> divergent intent MUST refuse!
            assert!(
                recover_rebind_for_crash_test(
                    &moved_cfg_path,
                    Some(&comb_tok),
                    false,
                    Some(RebindCrashPoint::StageIntent)
                )
                .is_err()
            );
            let orig_cfg_bytes = fs::read(&moved_cfg_path).unwrap();
            let mut tampered = orig_cfg_bytes.clone();
            tampered.extend_from_slice(b"\n# comment-changing-config-revision\n");
            fs::write(&moved_cfg_path, &tampered).unwrap();
            let p_div = recover_rebind_with_guard(&moved_cfg_path, None, false, None).unwrap();
            assert_eq!(p_div["classification"], "refused");
            assert_eq!(p_div["refuse_reason"], "intent_diverged");

            // Restore exact config -> interrupted_rebind finishes cleanly!
            fs::write(&moved_cfg_path, &orig_cfg_bytes).unwrap();
            let applied =
                recover_rebind_with_guard(&moved_cfg_path, Some(&comb_tok), false, None).unwrap();
            assert_eq!(applied["rebound"], true);

            // Verify raw_dispatching op & lane_observations survived 100% untouched!
            let db = Connection::open(new_state.join("state.sqlite3")).unwrap();
            let op_state: String = db
                .query_row(
                    "SELECT state FROM operations WHERE work_key='999:test'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(op_state, "dispatching");
            let obs_count: i64 = db
                .query_row("SELECT COUNT(*) FROM lane_observations", [], |r| r.get(0))
                .unwrap();
            assert_eq!(obs_count, 1);

            // Verify published `.binding` has ONLY N-1 compatible fields and fits well below 4032 bytes.
            let raw_b = fs::read(&binding_path).unwrap();
            assert!(raw_b.len() <= MAX_REBIND_BINDING_BYTES);
            let v: Value = serde_json::from_slice(&raw_b).unwrap();
            let keys: std::collections::BTreeSet<&str> =
                v.as_object().unwrap().keys().map(String::as_str).collect();
            assert_eq!(
                keys,
                std::collections::BTreeSet::from([
                    "admission_inode",
                    "database_id",
                    "dispatch_sequence",
                    "identity",
                    "location",
                    "writer_inode",
                ])
            );
        }

        cleanup_account_locks(&cfg, &db_id);
    }

    #[test]
    fn w5c_01_staged_anchor_avoids_inode_collision_and_fences_full_writer_on_lane_crash() {
        for crash_pt in [
            RebindCrashPoint::AfterAnchorCreate,
            RebindCrashPoint::StageIntent,
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let (cfg_path, cfg) = test_config(
                tmp.path(),
                tmp.path().join("state"),
                &format!("w5c01-{crash_pt:?}"),
            );
            let (db_id, _seq) = init_paused_journal(&cfg);

            // Leave `.binding`, `.writer`, and `.admission` intact, unpause, and delete ONLY answer lane gate.
            {
                let gate = AccountAdmissionGuard::acquire(&cfg).unwrap();
                let mut s = AccountLock::control_store(&cfg, &gate).unwrap();
                s.set_paused(false, &gate).unwrap();
            }
            let lane_path = lock_path(&cfg, &format!("lane-{db_id}-answer")).unwrap();
            fs::remove_file(&lane_path).unwrap();

            let prev = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            assert_eq!(prev["classification"], "lane_repair");
            let token = prev["preview_token"].as_str().unwrap().to_owned();

            // Force a simulated inode collision on the first staged creation attempt;
            // create_anchor_staged must unlink/hold the colliding inode and retry cleanly.
            arm_test_forced_inode_collision();
            let crash_err =
                recover_rebind_for_crash_test(&cfg_path, Some(&token), false, Some(crash_pt))
                    .unwrap_err();
            assert!(
                crash_err.to_string().contains("injected_crash_"),
                "unexpected error at {crash_pt:?}: {crash_err:#}"
            );
            // Temporary staging name must not be left behind after staged publication.
            let mut tmp_os = lane_path.file_name().unwrap().to_os_string();
            tmp_os.push(".rebind-new");
            assert!(!lane_path.with_file_name(tmp_os).exists());

            // CRITICAL (W5C-01): Full writer path (`AccountLock::acquire`) MUST fail closed
            // even though `.binding`, `.writer`, and `.admission` are intact!
            assert!(
                AccountLock::acquire(&cfg).is_err(),
                "ordinary writer must fail closed after {crash_pt:?}"
            );

            // Next preview MUST NOT classify as `already_bound` (recorded inode was avoided).
            let post_crash = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            let expected_cls = if crash_pt == RebindCrashPoint::AfterAnchorCreate {
                "lane_repair"
            } else {
                "interrupted_rebind"
            };
            assert_eq!(post_crash["classification"], expected_cls);
            let next_tok = post_crash["preview_token"].as_str().unwrap().to_owned();
            let done = recover_rebind_with_guard(&cfg_path, Some(&next_tok), false, None).unwrap();
            assert_eq!(done["rebound"], true);
            assert_eq!(done["paused"], true);
            assert!(AccountLock::acquire(&cfg).is_ok());

            cleanup_account_locks(&cfg, &db_id);
        }
    }

    #[test]
    fn w5c_02_committed_relocation_refuses_if_old_location_reappears_before_publish_binding() {
        let tmp = tempfile::tempdir().unwrap();
        let old_state = tmp.path().join("old-state");
        let new_state = tmp.path().join("new-state");
        let (_old_cfg_path, old_cfg) = test_config(tmp.path(), old_state.clone(), "w5c02");
        let (db_id, _seq) = init_paused_journal(&old_cfg);

        fs::create_dir_all(&new_state).unwrap();
        fs::set_permissions(&new_state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(
            old_state.join("state.sqlite3"),
            new_state.join("state.sqlite3"),
        )
        .unwrap();
        fs::set_permissions(
            new_state.join("state.sqlite3"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::remove_file(old_state.join("state.sqlite3")).unwrap();
        let _ = fs::remove_file(old_state.join("state.sqlite3-wal"));
        let _ = fs::remove_file(old_state.join("state.sqlite3-shm"));

        let new_cfg_path = tmp.path().join("config-new.toml");
        let mut new_cfg_val = old_cfg.clone();
        new_cfg_val.state_dir = new_state.clone();
        fs::write(&new_cfg_path, toml::to_string(&new_cfg_val).unwrap()).unwrap();
        fs::set_permissions(&new_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let prev = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(prev["classification"], "relocation");
        let token = prev["preview_token"].as_str().unwrap().to_owned();

        // Crash immediately AFTER CommitJournal and BEFORE PublishBinding.
        let crash_err = recover_rebind_for_crash_test(
            &new_cfg_path,
            Some(&token),
            false,
            Some(RebindCrashPoint::CommitJournal),
        )
        .unwrap_err();
        assert!(
            crash_err
                .to_string()
                .contains("injected_crash_after_commit_journal")
        );

        // Reintroduce a database file at the old location before PublishBinding!
        fs::write(old_state.join("state.sqlite3"), b"reappeared-copy").unwrap();
        let blocked_prev = recover_rebind_with_guard(&new_cfg_path, None, false, None).unwrap();
        assert_eq!(blocked_prev["classification"], "refused");
        assert_eq!(blocked_prev["refuse_reason"], "old_location_not_absent");
        let blocked_apply =
            recover_rebind_with_guard(&new_cfg_path, Some(&token), false, None).unwrap_err();
        assert_eq!(
            blocked_apply.downcast_ref::<RebindError>().map(|e| e.code),
            Some("rebind_old_location_not_absent")
        );

        // Remove the reappeared copy -> resumed publication completes cleanly without re-mutating SQLite!
        fs::remove_file(old_state.join("state.sqlite3")).unwrap();
        let done = recover_rebind_with_guard(&new_cfg_path, Some(&token), false, None).unwrap();
        assert_eq!(done["rebound"], true);
        assert_eq!(done["classification"], "rebound");
        assert_eq!(done["sqlite_data_mutated"], false);
        assert!(done["preview_token"].is_null());

        let new_cfg = Config::load_metadata(&new_cfg_path).unwrap();
        cleanup_account_locks(&new_cfg, &db_id);
    }

    #[test]
    fn w5c_06_08_10_12_hot_journal_device_shift_work_summary_and_apply_command() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let (cfg_path, cfg) = test_config(tmp.path(), state.clone(), "w5c-regressions");
        let (db_id, _seq) = init_paused_journal(&cfg);

        // W5C-10: Canonical work accounting (`superseded_model_unknown`, `generating`, `generated`, `loop_active`, `dispatching`).
        {
            let db = Connection::open(state.join("state.sqlite3")).unwrap();
            for (idx, op_state) in [
                "superseded_model_unknown",
                "generating",
                "generated",
                "loop_active",
                "dispatching",
            ]
            .into_iter()
            .enumerate()
            {
                db.execute(
                    "INSERT INTO operations(kind,work_key,state,request,generation,revision,created_at,updated_at) \
                     VALUES('answer',?1,?2,'{}',1,'rev',1000,1000)",
                    params![format!("900:{idx}"), op_state],
                )
                .unwrap();
            }
        }

        // W5C-08: Half-written Linux device shift (`.binding` on old_dev, SQLite lanes already on new_dev).
        {
            use std::os::unix::fs::MetadataExt;
            let binding_path = lock_path(&cfg, "binding").unwrap();
            let orig = binding_at(&binding_path).unwrap().unwrap();
            let live_dev = fs::symlink_metadata(lock_path(&cfg, "writer").unwrap())
                .unwrap()
                .dev();
            let fake_old_dev = live_dev.wrapping_add(4096);
            let mut shifted = orig.clone();
            shifted.writer_inode = shifted.writer_inode.map(|mut w| {
                w.device = fake_old_dev;
                w
            });
            shifted.admission_inode = shifted.admission_inode.map(|mut a| {
                a.device = fake_old_dev;
                a
            });
            write_binding(&binding_path, &shifted).unwrap();

            let _guard = with_test_device_shift(fake_old_dev, live_dev);
            let p_shift = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            assert_eq!(p_shift["classification"], "use_existing_device_refresh");
            assert_eq!(p_shift["eligible"], false);
            assert!(p_shift["preview_token"].is_null());
            let ws = &p_shift["journal"]["work_summary"];
            assert_eq!(ws["unresolved_model_attempts"], 1);
            assert_eq!(ws["active_preparation"], 2);
            assert_eq!(ws["sealed_candidates"], 1);
            assert_eq!(ws["loop_active"], 1);
            assert_eq!(ws["raw_dispatching"], 1);
            assert_eq!(ws["dispatch_liveness"], "not_assessed_controller_stopped");
            write_binding(&binding_path, &orig).unwrap();
        }

        // W5C-06: Hot rollback journal file present -> refused cleanly with bare static reason code.
        {
            let hot_path = state.join("state.sqlite3-journal");
            fs::write(&hot_path, b"hot-journal").unwrap();
            let p_hot = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            assert_eq!(p_hot["classification"], "refused");
            assert_eq!(p_hot["refuse_reason"], "journal_invalid_or_unsupported");
            assert_eq!(p_hot["journal"]["reason"], "hot_rollback_journal_present");
            fs::remove_file(&hot_path).unwrap();
        }

        // W5C-06: Non-WAL journal mode -> refused cleanly with `journal_mode_not_wal`.
        {
            let db = Connection::open(state.join("state.sqlite3")).unwrap();
            let mode: String = db
                .query_row("PRAGMA journal_mode=DELETE;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "delete");
            drop(db);
            let p_del = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
            assert_eq!(p_del["classification"], "refused");
            assert_eq!(p_del["refuse_reason"], "journal_invalid_or_unsupported");
            assert_eq!(p_del["journal"]["reason"], "journal_mode_not_wal");

            // Switch back to WAL and verify preview `apply_command` preserves `--config`.
            let db = Connection::open(state.join("state.sqlite3")).unwrap();
            let mode: String = db
                .query_row("PRAGMA journal_mode=WAL;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");
        }

        // W5C-12: Non-default config path is preserved in `apply_command` and success JSON has no stale preview metadata.
        cleanup_account_locks(&cfg, &db_id);
        let prev = recover_rebind_with_guard(&cfg_path, None, false, None).unwrap();
        let cmd = prev["apply_command"].as_str().unwrap();
        assert!(
            cmd.contains(&format!("--config {}", cfg_path.display())),
            "apply_command missing --config: {cmd}"
        );
        assert!(cmd.contains("--acknowledge-lost-witness"), "{cmd}");
        assert_eq!(prev["controller_stop_basis"], "external_assumption");
        assert_eq!(prev["postconditions"]["binding_format"], "anchored_v1");

        let tok = prev["preview_token"].as_str().unwrap().to_owned();
        let done = recover_rebind_with_guard(&cfg_path, Some(&tok), true, None).unwrap();
        assert_eq!(done["classification"], "rebound");
        assert_eq!(done["scenario"], "lost_witness");
        assert_eq!(done["eligible"], false);
        assert!(done["preview_token"].is_null());
        assert!(done["apply_command"].is_null());
        assert_eq!(done["lost_witness"], false);
        assert_eq!(done["requires_acknowledge_lost_witness"], false);
        assert_eq!(done["lost_witness_acknowledged"], true);
        assert_eq!(done["sqlite_data_mutated"], true);
        assert_eq!(done["postconditions"]["binding_format"], "anchored_v1");

        cleanup_account_locks(&cfg, &db_id);
    }

    #[cfg(unix)]
    #[test]
    fn sync_journal_files_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("state.sqlite3");
        crate::os::files::mkfifo(&fifo, 0o600).unwrap();
        let err = sync_journal_files(&fifo).unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "expected non-regular file refusal without blocking on FIFO, got: {err}"
        );
    }
}
