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
//! - Preview never acquires `.install-lock`, never creates lock files, and never
//!   mutates SQLite data.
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
    StageIntent,
    CommitJournal,
    PublishBinding,
    MarkWriter,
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
    let raw_dispatching: i64 = db.query_row(
        "SELECT COUNT(*) FROM operations WHERE state='dispatching'",
        [],
        |r| r.get(0),
    )?;
    let unresolved_effects: i64 = db.query_row(
        "SELECT COUNT(*) FROM operations WHERE state IN ('dispatching','queued','included_pending','unknown')",
        [],
        |r| r.get(0),
    )?;
    let unresolved_model_attempts: i64 = db.query_row(
        "SELECT COUNT(*) FROM operations WHERE state IN ('generating','model_unknown','loop_active')",
        [],
        |r| r.get(0),
    )?;
    let active_preparation: i64 = db.query_row(
        "SELECT COUNT(*) FROM operations WHERE state IN ('generated','prepared','retry')",
        [],
        |r| r.get(0),
    )?;
    let loop_active: i64 = db.query_row(
        "SELECT COUNT(*) FROM operations WHERE state='loop_active'",
        [],
        |r| r.get(0),
    )?;
    Ok(json!({
        "raw_dispatching": raw_dispatching,
        "unresolved_effects": unresolved_effects,
        "unresolved_model_attempts": unresolved_model_attempts,
        "active_preparation": active_preparation,
        "loop_active": loop_active,
        "work_recovery_performed": false,
        "note": "Rebind leaves operations, AnswerLoop slots, lane_observations, and uncertainty untouched; the next normal startup performs existing interruption recovery once."
    }))
}

/// Private recovery-only read-only SQLite inspector (Blocker C).
/// Never creates files, never weakens `Store::read_only`, verifies exact format 5,
/// completed migration, structural lane rows, identity, routing, and account namespace.
fn inspect_journal_recovery_only(config: &Config) -> Result<JournalSnapshot, String> {
    let state_dir = &config.state_dir;
    validate_private_dir(state_dir).map_err(|e| format!("state_dir_invalid: {e}"))?;
    let raw_db_path = state_dir.join("state.sqlite3");
    let pre_meta = match fs::symlink_metadata(&raw_db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("journal_missing".to_owned());
        }
        Err(e) => return Err(format!("journal_stat_failed: {e}")),
    };
    if pre_meta.file_type().is_symlink() {
        return Err("journal_symlink_rejected".to_owned());
    }
    validate_private_file(&pre_meta).map_err(|e| format!("journal_not_private: {e}"))?;

    let canonical_state_dir =
        fs::canonicalize(state_dir).map_err(|e| format!("state_dir_canonicalize_failed: {e}"))?;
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
        .map_err(|e| format!("journal_open_failed: {e}"))?
    };
    db.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| format!("journal_timeout_failed: {e}"))?;

    let reopened =
        fs::symlink_metadata(&db_path).map_err(|e| format!("journal_reopen_stat_failed: {e}"))?;
    if !same_journal_file(&pre_meta, &reopened) {
        return Err("journal_replaced_during_open".to_owned());
    }
    check_sqlite_has_moved(&db).map_err(|e| format!("journal_moved: {e}"))?;

    let format: i64 = db
        .query_row("SELECT version FROM control WHERE singleton=1", [], |r| {
            r.get(0)
        })
        .map_err(|_| "control_row_missing".to_owned())?;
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
    let expected_identity =
        identity(config).map_err(|e| format!("config_identity_invalid: {e}"))?;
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
        compute_evidence_digest(&db).map_err(|e| format!("evidence_digest_failed: {e}"))?;
    let work_summary =
        inspect_work_summary(&db).map_err(|e| format!("work_summary_failed: {e}"))?;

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
        Err(e) => return (AnchorFileState::Unsafe(format!("stat_error: {e}")), false),
    };
    if meta.file_type().is_symlink() {
        return (
            AnchorFileState::Unsafe("symlink_rejected".to_owned()),
            false,
        );
    }
    if let Err(e) = validate_private_file(&meta) {
        return (AnchorFileState::Unsafe(format!("not_private: {e}")), false);
    }
    let file = match lane_control::opened_file(path, false, false) {
        Ok(f) => f,
        Err(e) => return (AnchorFileState::Unsafe(format!("open_failed: {e}")), false),
    };
    let fmeta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return (AnchorFileState::Unsafe(format!("fstat_failed: {e}")), false),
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
            Err(e) => {
                return (
                    AnchorFileState::Unsafe(format!("lock_probe_failed: {e}")),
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
        Err(e) => return RawBindingObservation::Malformed(format!("binding_stat_failed: {e}")),
    };
    if meta.file_type().is_symlink() {
        return RawBindingObservation::Malformed("binding_symlink_rejected".to_owned());
    }
    let bytes = match read_private_bytes(path, 4096) {
        Ok(Some(b)) => b,
        Ok(None) => return RawBindingObservation::Absent,
        Err(e) => return RawBindingObservation::Malformed(format!("binding_read_failed: {e}")),
    };
    let raw_digest = digest(&bytes);
    match serde_json::from_slice::<Binding>(&bytes) {
        Ok(binding) => match binding.validate() {
            Ok(()) => RawBindingObservation::Present {
                binding,
                raw_digest,
            },
            Err(e) => RawBindingObservation::Malformed(format!("binding_invalid: {e}")),
        },
        Err(e) => RawBindingObservation::Malformed(format!("binding_json_invalid: {e}")),
    }
}

fn inspect_intent_file(path: &Path) -> (Option<String>, Option<Result<RebindIntent, String>>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, None),
        Err(e) => return (None, Some(Err(format!("intent_stat_failed: {e}")))),
    };
    if meta.file_type().is_symlink() {
        return (None, Some(Err("intent_symlink_rejected".to_owned())));
    }
    let bytes = match read_private_bytes(path, MAX_INTENT_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return (None, None),
        Err(e) => return (None, Some(Err(format!("intent_read_failed: {e}")))),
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
        Err(e) => (
            Some(raw_digest),
            Some(Err(format!("intent_json_invalid: {e}"))),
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
            Err(e) => {
                return OldLocationOutcome::Uncertain {
                    old_location: old_location.to_owned(),
                    reason: format!("root_open_failed: {e}"),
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
                        _ => format!("old_parent_unverifiable: {e}"),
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
                    Err(e2) => OldLocationOutcome::Uncertain {
                        old_location: old_location.to_owned(),
                        reason: format!("old_leaf_stat_failed: {e2}"),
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
                        Err(e) => {
                            return OldLocationOutcome::Uncertain {
                                old_location: old_location.to_owned(),
                                reason: format!("old_artifact_stat_failed_{name}: {e}"),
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
                    _ => format!("old_leaf_unverifiable: {e}"),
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
                marker_kind: MarkerKind::Unexpected,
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
    just_created: Option<&std::collections::BTreeSet<PathBuf>>,
) -> AnchorState {
    if locks.lock_dir_unsafe {
        return AnchorState::InvalidOrUnsafe;
    }
    if matches!(
        locks.writer,
        AnchorFileState::Unsafe(_)
            | AnchorFileState::Present {
                marker_kind: MarkerKind::Unexpected,
                ..
            }
    ) || matches!(locks.admission, AnchorFileState::Unsafe(_))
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

    let was_created = |p: &Path| just_created.is_some_and(|s| s.contains(p));
    let writer_exact = !was_created(&locks.writer_path)
        && matches!(
            &locks.writer,
            AnchorFileState::Present {
                id,
                marker_kind: MarkerKind::Established,
                ..
            } if id.device == exp_writer.device && id.inode == exp_writer.inode
        );
    let admission_exact = !was_created(&locks.admission_path)
        && matches!(
            &locks.admission,
            AnchorFileState::Present { id, .. }
                if id.device == exp_adm.device && id.inode == exp_adm.inode
        );

    let mut all_lanes_exact = true;
    for (idx, lane_rec) in journal.lanes.iter().enumerate() {
        let lane_exact = !was_created(&locks.lane_paths[idx].1)
            && matches!(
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

    // Check uniform supported Linux device shift across lock dir, writer, admission, and all 3 lanes.
    if just_created.is_none_or(|s| s.is_empty())
        && let (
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
            let lanes_uniform = journal.lanes.iter().enumerate().all(|(idx, rec)| {
                matches!(
                    &locks.lanes[idx].1,
                    AnchorFileState::Present { id, .. }
                        if u64::try_from(rec.gate_device).ok() == Some(old_dev)
                            && id.device == new_dev
                            && i64::try_from(id.inode).ok() == Some(rec.gate_inode)
                )
            });
            if lanes_uniform {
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
    let writer_id_ok = matches!(
        &locks.writer,
        AnchorFileState::Present { id, .. } if id.device == exp_w.device && id.inode == exp_w.inode
    );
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
    if !(writer_id_ok && admission_id_ok && lanes_id_ok) {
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
        RawBindingObservation::Present { binding, .. } if *binding == intent.post_binding
    );
    let writer_marked_target = matches!(
        &locks.writer,
        AnchorFileState::Present {
            marker_kind: MarkerKind::Established,
            ..
        }
    );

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
    excluded_created_anchors: Option<&'a std::collections::BTreeSet<PathBuf>>,
}

/// Blocker J: Complete domain-separated deterministic approval token over all mutable
/// and immutable preimage evidence.
fn compute_approval_token(pre: ApprovalPreimage<'_>) -> Result<String> {
    let normalize_anchor = |path: &Path, st: &AnchorFileState| -> Value {
        if pre
            .excluded_created_anchors
            .is_some_and(|set| set.contains(path))
        {
            json!({"state": "absent"})
        } else {
            anchor_state_json(st)
        }
    };
    let lock_dir_json = if pre
        .excluded_created_anchors
        .is_some_and(|set| set.contains(&pre.locks.lock_root))
    {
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
        .lane_paths
        .iter()
        .zip(pre.locks.lanes.iter())
        .map(|((lane, path), (_, st))| {
            json!({
                "lane": lane.as_str(),
                "anchor": normalize_anchor(path, st),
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
        "writer_anchor": normalize_anchor(&pre.locks.writer_path, &pre.locks.writer),
        "admission_anchor": normalize_anchor(&pre.locks.admission_path, &pre.locks.admission),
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
    inspect_all_with_created(config_path, config, probe_busy, None)
}

fn inspect_all_with_created(
    config_path: &Path,
    config: &Config,
    probe_busy: bool,
    just_created: Option<&std::collections::BTreeSet<PathBuf>>,
) -> Result<InspectionBundle> {
    let config_bytes = Config::read_file_bytes(config_path)?;
    let config_revision = digest(&config_bytes);
    let origins_revision = config.load_origin_policy(config_path)?.file_revision;
    let managed = crate::installer::verify_managed_stopped(config_path);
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
    let anchor_state = evaluate_anchor_state(j, &locks, just_created);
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
            excluded_created_anchors: None,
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

fn render_preview_json(bundle: &InspectionBundle, dry_run: bool, applied: bool) -> Value {
    let req_lw = requires_lost_witness_ack(bundle.obs);
    let refuse_reason = match bundle.classification {
        Classification::Refuse(r) => Some(refuse_name(r)),
        _ => None,
    };
    let eligible = bundle.preview_token.is_some();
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
        "After rebind completes, the account remains paused until you inspect health/status and explicitly run `agmi resume`.",
    ];
    if req_lw {
        assumptions.push(
            "LOST WITNESS RISK: `.binding` is absent; rebind cannot prove an older journal snapshot was not restored after an executed dispatch. Pass `--acknowledge-lost-witness` only after confirming journal currency externally.",
        );
    }
    let next_hint = match bundle.classification {
        Classification::AlreadyBound => {
            "Authority is already valid and matches this journal; no rebind is needed."
        }
        Classification::UseExistingAdopt => {
            "Legacy unanchored authority detected; run `agmi recover adopt` while stopped instead of rebind."
        }
        Classification::UseExistingDeviceRefresh => {
            "Uniform Linux block-device shift detected; normal startup refreshes device numbers automatically without rebind."
        }
        Classification::Refuse(_) => {
            "Rebind refused; resolve the reported condition and re-run `agmi recover rebind` preview."
        }
        _ if req_lw => {
            "Pass `--apply <preview_token> --acknowledge-lost-witness` while all controllers are stopped to establish replacement authority."
        }
        _ => {
            "Pass `--apply <preview_token>` while all controllers are stopped to apply this rebind."
        }
    };
    json!({
        "dry_run": dry_run,
        "applied": applied,
        "eligible": eligible,
        "classification": classification_name(bundle.classification),
        "refuse_reason": refuse_reason,
        "reason_detail": bundle.preview_reason_detail,
        "lost_witness": req_lw,
        "requires_acknowledge_lost_witness": req_lw,
        "preview_token": bundle.preview_token,
        "config_revision": bundle.config_revision,
        "origins_revision": bundle.origins_revision,
        "managed_installation": bundle.managed.managed_installation,
        "controller_stopped_verified": bundle.obs.controller_stopped,
        "pending_managed_update": bundle.managed.pending_update,
        "journal": journal_json,
        "old_location": old_location_json,
        "read_only_preview": dry_run,
        "account_locks_created": false,
        "sqlite_data_mutated": false,
        "postconditions": {
            "account_paused": true,
            "generation_incremented": true,
            "lane_revisions_incremented": true,
            "work_recovery_performed": false,
            "lane_observations_preserved": true,
            "binding_format": "v0.5.1_compatible"
        },
        "fencing_assumptions": assumptions,
        "next_hint": next_hint,
    })
}

#[cfg(unix)]
fn ensure_private_lock_dir(
    lock_root: &Path,
    created: &mut std::collections::BTreeSet<PathBuf>,
) -> Result<File> {
    match fs::symlink_metadata(lock_root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
            builder
                .create(lock_root)
                .context("cannot create private account lock directory")?;
            created.insert(lock_root.to_path_buf());
        }
        Ok(_) => {}
        Err(e) => return Err(e.into()),
    }
    validate_private_dir(lock_root)?;
    let dir = crate::os::files::open_dir_nofollow(lock_root)
        .context("cannot open private account lock directory")?;
    validate_private_dir(lock_root)?;
    Ok(dir)
}

#[cfg(unix)]
fn open_or_create_anchor_excl(
    dir_fd: &File,
    path: &Path,
    created: &mut std::collections::BTreeSet<PathBuf>,
) -> Result<File> {
    let name = path.file_name().context("anchor file name missing")?;
    let file = match crate::os::files::openat_create_new(dir_fd, name, 0o600, true) {
        Ok(f) => {
            created.insert(path.to_path_buf());
            f
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // NEVER unlink or replace an existing lock inode (Blocker E).
            lane_control::opened_file(path, true, false)?
        }
        Err(e) => return Err(e).context("cannot open or create account anchor file"),
    };
    validate_private_file(&file.metadata()?)?;
    lane_control::check_opened_path(path, &file)?;
    Ok(file)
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
    // Preview is strictly non-mutating: acquires NO managed lease, NO config dir lock file
    // creation, and NO account lock file creation (Blocker H & I).
    if apply.is_none() {
        let config = Config::load_metadata(config_path)?;
        let bundle = inspect_all(config_path, &config, true)?;
        return Ok(render_preview_json(&bundle, true, false));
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

        // Blocker I lock order: managed recovery lease (already held by caller `guard`),
        // then config directory lock, then admission -> writer -> all lane gates -> SQLite.
        if guard.as_ref().is_some_and(|g| g.has_pending_update()) {
            return Err(RebindError::from_refuse(
                RefuseReason::ControllerActiveOrPendingUpdate,
                json!({"reason": "pending_managed_update"}),
            )
            .into());
        }

        let _configuration = crate::admin::lock_config_directory(config_path)?;
        let config = Config::load_metadata(config_path)?;

        // Phase 0: Pre-lock inspection & token check BEFORE creating any filesystem entry (Blocker J).
        let pre = inspect_all(config_path, &config, true)?;
        let pre_approval_matches = pre.preview_token.as_deref() == Some(provided_token)
            || matches!(pre.classification, Classification::InterruptedRebind)
                && pre
                    .locks
                    .as_ref()
                    .and_then(|l| l.intent_parsed.as_ref())
                    .and_then(|r| r.as_ref().ok())
                    .is_some_and(|intent| intent.original_approval_token == provided_token);

        let initial_step = decide_step(
            pre.obs,
            pre_approval_matches,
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

        let _pre_journal = pre.journal.as_ref().map_err(|e| {
            RebindError::from_refuse(
                RefuseReason::JournalInvalidOrUnsupported,
                json!({"detail": e}),
            )
        })?;
        let pre_locks = pre.locks.as_ref().context("missing lock snapshot")?;

        // Ensure lock dir & open/create anchors via O_EXCL (never replacing existing inodes),
        // then lock in strict canonical order: admission -> writer -> answer -> judge -> mine.
        let mut created_anchors = std::collections::BTreeSet::new();
        let lock_dir_fd = ensure_private_lock_dir(&pre_locks.lock_root, &mut created_anchors)?;
        let admission_file = open_or_create_anchor_excl(
            &lock_dir_fd,
            &pre_locks.admission_path,
            &mut created_anchors,
        )?;
        lock_anchor_nonblocking(&admission_file, "admission")?;

        let mut writer_file =
            open_or_create_anchor_excl(&lock_dir_fd, &pre_locks.writer_path, &mut created_anchors)?;
        lock_anchor_nonblocking(&writer_file, "writer")?;

        let mut lane_files: Vec<(LaneId, PathBuf, File)> = Vec::with_capacity(LaneId::COUNT);
        for (lane, path) in &pre_locks.lane_paths {
            let f = open_or_create_anchor_excl(&lock_dir_fd, path, &mut created_anchors)?;
            lock_anchor_nonblocking(&f, lane.as_str())?;
            lane_files.push((*lane, path.clone(), f));
        }

        // Re-inspect under ALL locks (without busy-probing our own held locks!), treating
        // anchors created exclusively by this invocation as absent pre-staging so OS inode
        // reuse cannot masquerade as an already-bound exact match.
        let locked = inspect_all_with_created(config_path, &config, false, Some(&created_anchors))?;
        let locked_journal = locked.journal.as_ref().map_err(|e| {
            RebindError::from_refuse(
                RefuseReason::JournalInvalidOrUnsupported,
                json!({"detail": e}),
            )
        })?;
        let locked_locks = locked.locks.as_ref().context("locked snapshot missing")?;

        // Re-verify approval token under locks, allowing ONLY our tracked O_EXCL anchor creations.
        let locked_token_matches =
            if matches!(locked.classification, Classification::InterruptedRebind) {
                locked.preview_token.as_deref() == Some(provided_token)
                    || locked_locks
                        .intent_parsed
                        .as_ref()
                        .and_then(|r| r.as_ref().ok())
                        .is_some_and(|intent| intent.original_approval_token == provided_token)
            } else {
                let recomputed = compute_approval_token(ApprovalPreimage {
                    config_revision: &locked.config_revision,
                    origins_revision: &locked.origins_revision,
                    journal: locked_journal,
                    locks: locked_locks,
                    old_location: &locked.old_location,
                    classification: locked.classification,
                    requires_lost_witness: requires_lost_witness_ack(locked.obs),
                    excluded_created_anchors: Some(&created_anchors),
                })?;
                recomputed == provided_token
            };

        let mut current = locked;
        let mut active_intent: Option<RebindIntent> = current
            .locks
            .as_ref()
            .and_then(|l| l.intent_parsed.as_ref())
            .and_then(|r| r.as_ref().ok())
            .cloned();

        // Bounded deterministic 5-step execution loop driven exclusively by `decide_step`
        // and cross-checked against Kernel 8's formally verified `protocol_step` invariants.
        let mut steps_taken = 0_u8;
        let mut verify_result: Option<bool> = None;
        let mut committed_in_run = false;

        let project_protocol_state = |b: &InspectionBundle, verified: bool| -> ProtocolState {
            let paused = b.journal.as_ref().is_ok_and(|j| j.paused);
            let lw = requires_lost_witness_ack(b.obs);
            let phase = if verified {
                ProtocolPhase::Complete
            } else {
                match b.obs.intent {
                    IntentState::None => ProtocolPhase::ReadyToStage,
                    IntentState::MatchingPreCommit => ProtocolPhase::IntentPreCommit,
                    IntentState::MatchingCommitted => ProtocolPhase::JournalCommitted,
                    IntentState::MatchingPublishedUnmarked => ProtocolPhase::BindingPublished,
                    IntentState::MatchingFullyPublished => ProtocolPhase::WriterMarked,
                    IntentState::DivergentOrCorrupt => ProtocolPhase::ReadyToStage,
                }
            };
            ProtocolState {
                phase,
                journal_paused: paused,
                journal_committed: matches!(
                    phase,
                    ProtocolPhase::JournalCommitted
                        | ProtocolPhase::BindingPublished
                        | ProtocolPhase::WriterMarked
                        | ProtocolPhase::Complete
                ),
                anchors_durable: matches!(
                    phase,
                    ProtocolPhase::IntentPreCommit
                        | ProtocolPhase::JournalCommitted
                        | ProtocolPhase::BindingPublished
                        | ProtocolPhase::WriterMarked
                        | ProtocolPhase::Complete
                ),
                intent_durable: matches!(
                    phase,
                    ProtocolPhase::IntentPreCommit
                        | ProtocolPhase::JournalCommitted
                        | ProtocolPhase::BindingPublished
                        | ProtocolPhase::WriterMarked
                ),
                binding_published: matches!(
                    phase,
                    ProtocolPhase::BindingPublished
                        | ProtocolPhase::WriterMarked
                        | ProtocolPhase::Complete
                ),
                writer_marked: matches!(
                    phase,
                    ProtocolPhase::WriterMarked | ProtocolPhase::Complete
                ),
                verified,
                lost_witness: lw,
            }
        };

        loop {
            ensure!(steps_taken <= 6, "rebind step bound exceeded");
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
            if matches!(
                step,
                RebindStep::SyncAnchorsAndStageIntent
                    | RebindStep::CommitJournal
                    | RebindStep::PublishBinding
                    | RebindStep::MarkWriter
                    | RebindStep::VerifyAndClearIntent
            ) {
                let proto = project_protocol_state(&current, false);
                ensure!(
                    supported_state(proto) && !ordinary_unpaused_writer_can_dispatch(proto),
                    "rebind protocol fencing invariant violated"
                );
                if let ProtocolOutcome::Advanced(next_proto) = protocol_step(
                    proto,
                    locked_token_matches,
                    acknowledge_lost_witness,
                    verify_result.unwrap_or(true),
                ) {
                    ensure!(
                        progress_rank(next_proto.phase) < progress_rank(proto.phase),
                        "rebind protocol rank must strictly decrease"
                    );
                }
            }

            match step {
                RebindStep::Refuse(r) => {
                    return Err(RebindError::from_refuse(
                        r,
                        json!({
                            "classification": classification_name(current.classification),
                            "detail": current.preview_reason_detail,
                        }),
                    )
                    .into());
                }
                RebindStep::NoOpAlreadyBound => {
                    return Err(RebindError::new(
                        "rebind_already_bound",
                        "Authority is already bound.",
                        json!({}),
                    )
                    .into());
                }
                RebindStep::DelegatedToAdopt => {
                    return Err(RebindError::new(
                        "rebind_use_adopt",
                        "Use `agmi recover adopt` for intact legacy unanchored authority.",
                        json!({}),
                    )
                    .into());
                }
                RebindStep::DelegatedToDeviceRefresh => {
                    return Err(RebindError::new(
                        "rebind_use_device_refresh",
                        "Normal startup refreshes uniform Linux block-device shifts automatically.",
                        json!({}),
                    )
                    .into());
                }
                RebindStep::SyncAnchorsAndStageIntent => {
                    if let Some(g) = guard.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    let j = current
                        .journal
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("journal unavailable: {e}"))?;
                    let l = current.locks.as_ref().context("locks unavailable")?;
                    let lock_dir_id = l.lock_dir_id.as_ref().context("lock dir id missing")?;

                    // Step 1: Fsync all 5 anchor files + lock directory BEFORE writing intent/SQLite.
                    admission_file.sync_all()?;
                    writer_file.sync_all()?;
                    for (_, _, f) in &lane_files {
                        f.sync_all()?;
                    }
                    lock_dir_fd.sync_all()?;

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
                    write_intent_atomic(&lock_dir_fd, &l.intent_path, &intent)?;
                    active_intent = Some(intent);

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::StageIntent) {
                        bail!("injected_crash_after_stage_intent");
                    }
                    current = inspect_all(config_path, &config, false)?;
                }
                RebindStep::CommitJournal => {
                    if let Some(g) = guard.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    let j = current
                        .journal
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("journal unavailable: {e}"))?;
                    let l = current.locks.as_ref().context("locks unavailable")?;
                    let intent = active_intent.as_ref().context("rebind intent missing")?;

                    // Blocker G: re-verify old-location absence immediately before commit.
                    if let RawBindingObservation::Present { binding, .. } = &l.raw_binding {
                        match verify_old_location_absent(
                            &binding.location,
                            &j.canonical_state_dir_str,
                        ) {
                            OldLocationOutcome::Same
                            | OldLocationOutcome::VerifiedAbsent { .. } => {}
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

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::CommitJournal) {
                        bail!("injected_crash_after_commit_journal");
                    }
                    current = inspect_all(config_path, &config, false)?;
                }
                RebindStep::PublishBinding => {
                    let l = current.locks.as_ref().context("locks unavailable")?;
                    let intent = active_intent.as_ref().context("rebind intent missing")?;
                    let bytes = serde_json::to_vec(&intent.post_binding)?;
                    ensure!(
                        bytes.len() <= MAX_REBIND_BINDING_BYTES && bytes.len() <= MAX_BINDING_BYTES,
                        "binding exceeds protocol size bound"
                    );
                    write_binding_bytes(&l.binding_path, &bytes).map_err(|_| {
                        RebindError::new(
                            "rebind_outcome_uncertain",
                            "Journal commit succeeded, but atomic binding publication failed; inspect `agmi recover rebind` before retrying.",
                            json!({"stage": "publish_binding"}),
                        )
                    })?;

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::PublishBinding) {
                        bail!("injected_crash_after_publish_binding");
                    }
                    current = inspect_all(config_path, &config, false)?;
                }
                RebindStep::MarkWriter => {
                    let l = current.locks.as_ref().context("locks unavailable")?;
                    let intent = active_intent.as_ref().context("rebind intent missing")?;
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
                        writer_file.set_len(0)?;
                        writer_file.rewind()?;
                        writer_file.write_all(WRITER_MARKER)?;
                        writer_file.sync_all()?;
                        lock_dir_fd.sync_all()?;
                        Ok(())
                    })();
                    if mark_res.is_err() {
                        return Err(RebindError::new(
                            "rebind_outcome_uncertain",
                            "Journal and binding updated, but permanent writer marker write failed; rerun `agmi recover rebind` to complete.",
                            json!({"stage": "mark_writer"}),
                        )
                        .into());
                    }

                    #[cfg(test)]
                    if crash_point == Some(RebindCrashPoint::MarkWriter) {
                        bail!("injected_crash_after_mark_writer");
                    }
                    current = inspect_all(config_path, &config, false)?;
                }
                RebindStep::VerifyAndClearIntent => {
                    let intent = active_intent.as_ref().context("rebind intent missing")?;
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
                    let l = current.locks.as_ref().context("locks unavailable")?;
                    let intent = active_intent.as_ref().context("rebind intent missing")?;
                    let intent_name = l
                        .intent_path
                        .file_name()
                        .context("intent file name missing")?;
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
                    let final_ctrl = Store::read_only(&config)?
                        .context("rebound store vanished after verification")?;
                    let ctrl = Store::control_in(&final_ctrl.db)?;
                    let mut out = render_preview_json(&current, false, true);
                    out["rebound"] = json!(true);
                    out["scenario"] = json!(intent.scenario);
                    out["lost_witness_acknowledged"] =
                        json!(intent.lost_witness && acknowledge_lost_witness);
                    out["generation"] = json!(ctrl.generation);
                    out["paused"] = json!(ctrl.paused);
                    out["database_id"] = json!(intent.database_id);
                    out["dispatch_sequence"] = json!(intent.dispatch_sequence);
                    out["state_dir"] = json!(intent.target_state_dir);
                    out["sqlite_data_mutated"] = json!(true);
                    out["account_locks_created"] = json!(!created_anchors.is_empty());
                    out["next_hint"] = json!(
                        "Authority rebound cleanly with account paused. Inspect `agmi health --summary` and `agmi status`, then start your controller and run `agmi resume` when ready."
                    );
                    return Ok(out);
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
            // - Before MarkWriter (AfterStageIntent, AfterCommitJournal, AfterPublishBinding):
            //   ordinary AccountAdmissionGuard::acquire MUST FAIL CLOSED!
            // - After MarkWriter: ordinary Store::read_only succeeds ONLY as paused=true!
            match crash_pt {
                RebindCrashPoint::StageIntent
                | RebindCrashPoint::CommitJournal
                | RebindCrashPoint::PublishBinding => {
                    assert!(
                        AccountAdmissionGuard::acquire(&cfg).is_err(),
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
            assert_eq!(done["paused"], true);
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

            // Verify published `.binding` has ONLY v0.5.1 fields and fits well below 4032 bytes.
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
}
