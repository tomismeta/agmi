use super::*;

/// Additive DDL only. Migration owns legacy conversion and authority establishment.
pub(super) fn initialize_schema(db: &Connection) -> Result<()> {
    db.execute_batch(SCHEMA)?;
    db.execute_batch(FORMAT5_ADDITIONS_SCHEMA)?;
    initialize_query_indexes(db)
}

/// Narrow format 4 -> 5 DDL: creates only format-5 AnswerLoop tables and rebuildable
/// indexes, never silently fabricating missing predecessor tables.
pub(super) fn add_format5_state(db: &Connection) -> Result<()> {
    db.execute_batch(FORMAT5_ADDITIONS_SCHEMA)?;
    initialize_query_indexes(db)
}

/// Fast read-only check so `Store::open_inner` skips a startup write transaction
/// when all rebuildable query indexes are already present.
pub(super) fn query_indexes_present(db: &Connection) -> Result<bool> {
    let count: i64 = db.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name IN (
         'operations_reconciliation',
         'operations_model_key',
         'operations_model_retry_recent',
         'operations_model_retry_fair',
         'lane_observation_rejected',
         'events_operation',
         'risk_admissions_operation',
         'manual_grants_lookup',
         'operations_answer_history',
         'answerloop_run_work_key',
         'answerloop_run_active',
         'answerloop_run_unretired',
         'answerloop_slot_operation',
         'answerloop_material_operation',
         'answerloop_material_expiry'
        )",
        [],
        |row| row.get(0),
    )?;
    Ok(count == 15)
}

/// Rebuildable access paths, shared by fresh journals and validated writer opens.
pub(super) fn initialize_query_indexes(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS operations_reconciliation ON operations(kind,id)
         WHERE state IN ('queued','unknown','included_pending','confirmed')
         AND (job_id IS NOT NULL OR txid IS NOT NULL);
         CREATE INDEX IF NOT EXISTS operations_model_key ON operations(kind,work_key COLLATE NOCASE);
         CREATE INDEX IF NOT EXISTS operations_model_retry_recent ON operations(kind,updated_at DESC,id DESC)
         WHERE state IN ('rejected','model_unknown')
         AND payload IS NULL AND job_id IS NULL AND txid IS NULL;
         CREATE INDEX IF NOT EXISTS operations_model_retry_fair ON operations(kind,id DESC)
         WHERE state IN ('rejected','model_unknown')
         AND payload IS NULL AND job_id IS NULL AND txid IS NULL;
         CREATE INDEX IF NOT EXISTS lane_observation_rejected
         ON lane_observation_evidence(lane,authority_epoch,generation,epoch,fingerprint)
         WHERE applied=0;
         CREATE INDEX IF NOT EXISTS events_operation
         ON events(operation_id) WHERE operation_id IS NOT NULL;
         CREATE INDEX IF NOT EXISTS risk_admissions_operation
         ON risk_admissions(operation_id);
         CREATE INDEX IF NOT EXISTS manual_grants_lookup
         ON manual_grants(epoch,kind,generation);
         CREATE INDEX IF NOT EXISTS operations_answer_history
         ON operations(kind,id DESC)
         WHERE kind='answer' AND payload IS NOT NULL
         AND state IN ('final','confirmed','queued','unknown','included_pending');
         CREATE INDEX IF NOT EXISTS answerloop_run_work_key
         ON answerloop_run(work_key COLLATE NOCASE,operation_id DESC);
         CREATE INDEX IF NOT EXISTS answerloop_run_active
         ON answerloop_run(status) WHERE status='active';
         CREATE INDEX IF NOT EXISTS answerloop_run_unretired
         ON answerloop_run(operation_id) WHERE retired_at IS NULL;
         CREATE INDEX IF NOT EXISTS answerloop_slot_operation
         ON answerloop_slot(operation_id,slot_index);
         CREATE INDEX IF NOT EXISTS answerloop_material_operation
         ON answerloop_material(operation_id,role);
         CREATE INDEX IF NOT EXISTS answerloop_material_expiry
         ON answerloop_material(expires_at) WHERE content_text IS NOT NULL;",
    )?;
    Ok(())
}

/// Only explicit conversion calls this while holding its stopped-writer transaction.
pub(super) fn add_current_columns(db: &Connection) -> Result<()> {
    anyhow::ensure!(!db.is_autocommit(), "migration transaction required");
    for (table, column, definition) in [
        ("control", "work_revision", "INTEGER NOT NULL DEFAULT 0"),
        (
            "schedule",
            "served_in_round",
            "INTEGER NOT NULL DEFAULT 0 CHECK(served_in_round IN (0,1))",
        ),
        ("manual_grants", "lane_control_revision", "INTEGER"),
        ("operation_evidence", "model_attempt", "TEXT"),
        ("operation_timing", "generation_started_at", "INTEGER"),
        ("operation_timing", "model_captured_at", "INTEGER"),
        ("operation_timing", "queued_since", "INTEGER"),
        ("operation_timing", "dispatch_started_at", "INTEGER"),
        ("runtime_state", "runtime_instance", "TEXT"),
        (
            "runtime_state",
            "controller_stopped",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        ("runtime_state", "control_observations", "TEXT"),
        ("runtime_state", "lane_participation", "TEXT"),
    ] {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
            params![table, column],
            |row| row.get(0),
        )?;
        if !exists {
            db.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN {column} {definition}"
            ))?;
        }
    }
    Store::capture_work_revision(db)?;
    Ok(())
}

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS control (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), paused INTEGER NOT NULL,
 generation INTEGER NOT NULL, identity TEXT NOT NULL, version INTEGER NOT NULL,
 work_revision INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS lane_control (
 lane TEXT PRIMARY KEY, paused INTEGER NOT NULL CHECK(paused IN (0,1)),
 control_revision INTEGER NOT NULL CHECK(control_revision>=0),
 gate_device INTEGER NOT NULL CHECK(gate_device>=0), gate_inode INTEGER NOT NULL CHECK(gate_inode>=0));
CREATE TABLE IF NOT EXISTS operations (
 id INTEGER PRIMARY KEY, kind TEXT NOT NULL, work_key TEXT NOT NULL,
 state TEXT NOT NULL, request TEXT NOT NULL, result TEXT, payload TEXT,
 job_id TEXT, txid TEXT, generation INTEGER NOT NULL, revision TEXT NOT NULL,
 next_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 binding_revision INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS operations_key ON operations(kind,work_key);
CREATE INDEX IF NOT EXISTS operations_state ON operations(state,kind,updated_at);
CREATE INDEX IF NOT EXISTS operations_recovery ON operations(kind,next_at,id);
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY, at INTEGER NOT NULL, code TEXT NOT NULL, kind TEXT, operation_id INTEGER);
CREATE TABLE IF NOT EXISTS schedule (
 kind TEXT PRIMARY KEY, next_at INTEGER NOT NULL, cursor TEXT,
 served_in_round INTEGER NOT NULL DEFAULT 0 CHECK(served_in_round IN (0,1)));
CREATE TABLE IF NOT EXISTS read_state (
 owner TEXT NOT NULL, purpose TEXT NOT NULL, resource TEXT NOT NULL,
 operation_id INTEGER REFERENCES operations(id), binding_revision INTEGER, remote_resource TEXT,
 retired INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0,
 in_flight INTEGER NOT NULL DEFAULT 0, started_at INTEGER, finished_at INTEGER,
 last_http_success_at INTEGER, last_success_at INTEGER, last_failure_at INTEGER,
 failure_category TEXT, status INTEGER, local_next_at INTEGER NOT NULL DEFAULT 0,
 server_not_before INTEGER NOT NULL DEFAULT 0, retained_conservative_floor INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(owner,purpose,resource));
CREATE INDEX IF NOT EXISTS read_state_operation ON read_state(operation_id,binding_revision,retired);
CREATE INDEX IF NOT EXISTS read_state_live ON read_state(retired,owner,purpose,resource);
CREATE TABLE IF NOT EXISTS request_restrictions (
 authority TEXT NOT NULL, origin TEXT NOT NULL, scope TEXT NOT NULL, target TEXT NOT NULL,
 basis TEXT NOT NULL, not_before INTEGER NOT NULL, observed_at INTEGER NOT NULL,
 request_id TEXT NOT NULL, source TEXT NOT NULL, read_class INTEGER NOT NULL,
 effect_class INTEGER NOT NULL, server_minimum_seconds INTEGER, policy TEXT,
 PRIMARY KEY(authority,origin,scope,target,basis));
CREATE INDEX IF NOT EXISTS restrictions_deadline ON request_restrictions(not_before,scope);
CREATE TABLE IF NOT EXISTS lane_observations (
 lane TEXT PRIMARY KEY, authority_epoch INTEGER NOT NULL, generation INTEGER NOT NULL,
 request_sequence INTEGER NOT NULL, started_at INTEGER NOT NULL, observed_at INTEGER NOT NULL,
 epoch INTEGER NOT NULL, first_observed_at INTEGER NOT NULL, answered INTEGER NOT NULL,
 fingerprint TEXT NOT NULL, challenge TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS lane_observation_evidence (
 lane TEXT NOT NULL, authority_epoch INTEGER NOT NULL, generation INTEGER NOT NULL,
 request_sequence INTEGER NOT NULL, observed_at INTEGER NOT NULL, epoch INTEGER NOT NULL,
 fingerprint TEXT NOT NULL, applied INTEGER NOT NULL,
 PRIMARY KEY(lane,authority_epoch,generation,request_sequence));
CREATE TABLE IF NOT EXISTS runtime_state (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), effective_revision TEXT NOT NULL,
 reload_blocked INTEGER NOT NULL, capabilities TEXT NOT NULL, observed_at INTEGER NOT NULL,
 runtime_instance TEXT, controller_stopped INTEGER NOT NULL DEFAULT 0,
 control_observations TEXT, lane_participation TEXT);
CREATE TABLE IF NOT EXISTS runtime_authority (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), authority_epoch INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS health_evidence (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), hosted_identity_verified INTEGER,
 epoch INTEGER, first_observed_at INTEGER, answered INTEGER);
CREATE TABLE IF NOT EXISTS hosted_identity_evidence (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), status TEXT NOT NULL,
 observed_at INTEGER, last_verified_at INTEGER, rejection TEXT, legacy_failure INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS identity_normalizations (
 id INTEGER PRIMARY KEY, preview_token TEXT NOT NULL UNIQUE, audit TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS authority (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), database_id TEXT NOT NULL, dispatch_sequence INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS operation_evidence (
 operation_id INTEGER PRIMARY KEY REFERENCES operations(id), policy TEXT, model_deadline INTEGER,
 http_deadline INTEGER, dispatch_sequence INTEGER, blocked_since INTEGER, evidence TEXT,
 observed_at INTEGER, safety_observed_at INTEGER, resolution TEXT, model_attempt TEXT);
CREATE TABLE IF NOT EXISTS operation_candidates (
 operation_id INTEGER PRIMARY KEY REFERENCES operations(id), candidates TEXT NOT NULL,
 truncated INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS runtime_policy (singleton INTEGER PRIMARY KEY CHECK(singleton=1), policy TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS routing_profile (singleton INTEGER PRIMARY KEY CHECK(singleton=1), profile TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operation_links (
 operation_id INTEGER PRIMARY KEY REFERENCES operations(id), retry_of INTEGER NOT NULL REFERENCES operations(id),
 payload_reused INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS operation_timing (
 operation_id INTEGER PRIMARY KEY REFERENCES operations(id), retry_not_before INTEGER NOT NULL,
 generation_started_at INTEGER, model_captured_at INTEGER, queued_since INTEGER, dispatch_started_at INTEGER);
CREATE TABLE IF NOT EXISTS manual_grants (
 id INTEGER PRIMARY KEY, epoch INTEGER NOT NULL, kind TEXT NOT NULL, generation INTEGER NOT NULL,
 created_at INTEGER NOT NULL, consumed_by INTEGER REFERENCES operations(id), lane_control_revision INTEGER);
CREATE TABLE IF NOT EXISTS manual_grant_revocations (
 grant_id INTEGER PRIMARY KEY REFERENCES manual_grants(id), revoked_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS risk_admissions (
 dispatch_sequence INTEGER PRIMARY KEY, operation_id INTEGER NOT NULL REFERENCES operations(id),
 policy TEXT NOT NULL, revision TEXT NOT NULL, blocker_ids TEXT NOT NULL,
 retry_of INTEGER REFERENCES operations(id), manual_grant_id INTEGER REFERENCES manual_grants(id), admitted_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS risk_historical_answers (
 dispatch_sequence INTEGER NOT NULL REFERENCES risk_admissions(dispatch_sequence),
 operation_id INTEGER NOT NULL REFERENCES operations(id), accepted_answer_id INTEGER NOT NULL REFERENCES operations(id),
 PRIMARY KEY(dispatch_sequence,operation_id));
CREATE INDEX IF NOT EXISTS operation_links_retry_of ON operation_links(retry_of);
CREATE TABLE IF NOT EXISTS historical_answer_accounting_events (
 revision INTEGER PRIMARY KEY, original_id INTEGER NOT NULL REFERENCES operations(id),
 accepted_answer_id INTEGER REFERENCES operations(id), observed_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS historical_answer_accounting_original
 ON historical_answer_accounting_events(original_id,revision DESC);
CREATE TABLE IF NOT EXISTS risk_accounting_snapshots (
 dispatch_sequence INTEGER PRIMARY KEY REFERENCES risk_admissions(dispatch_sequence),
 witness_revision INTEGER NOT NULL, unresolved_count INTEGER NOT NULL,
 eligible_count INTEGER NOT NULL, exempt_count INTEGER NOT NULL);
";

pub(super) const FORMAT5_ADDITIONS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS answerloop_run (
 operation_id INTEGER PRIMARY KEY REFERENCES operations(id),
 database_id TEXT NOT NULL, work_key TEXT NOT NULL, epoch INTEGER NOT NULL,
 producer_revision TEXT NOT NULL, plan_json TEXT NOT NULL, plan_digest TEXT NOT NULL,
 rubric_digest TEXT NOT NULL, run_deadline_at INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN (
  'active','completed_winner','completed_no_winner','retired',
  'aborted_budget','aborted_deadline','aborted_unknown','aborted_error'
 )),
 incumbent_slot_id INTEGER, winner_slot_id INTEGER, winner_proof_digest TEXT,
 stop_reason TEXT, retired_at INTEGER, retired_reason TEXT,
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 FOREIGN KEY(operation_id,incumbent_slot_id) REFERENCES answerloop_slot(operation_id,id),
 FOREIGN KEY(operation_id,winner_slot_id) REFERENCES answerloop_slot(operation_id,id));
CREATE TABLE IF NOT EXISTS answerloop_slot (
 id INTEGER PRIMARY KEY,
 operation_id INTEGER NOT NULL REFERENCES answerloop_run(operation_id),
 slot_index INTEGER NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('pitch','sharpen','select')),
 round INTEGER NOT NULL DEFAULT 0,
 parent_slot_id INTEGER, incumbent_slot_id INTEGER, challenger_slot_id INTEGER,
 presentation_order TEXT CHECK(presentation_order IS NULL OR presentation_order IN ('incumbent_first','challenger_first')),
 requested_route_json TEXT NOT NULL, observed_route_json TEXT,
 invocation_id TEXT NOT NULL UNIQUE, launch_at INTEGER, completed_at INTEGER,
 execution TEXT NOT NULL CHECK(execution IN ('reserved','not_started','completed','unknown')),
 outcome TEXT NOT NULL CHECK(outcome IN ('pending','captured','invalid','not_started','unknown','skipped')),
 decision TEXT CHECK(decision IS NULL OR decision IN ('candidate_valid','candidate_invalid','keep_incumbent','promote_challenger','no_decision')),
 reason_code TEXT, answer_digest TEXT, input_material_id INTEGER, output_material_id INTEGER,
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 UNIQUE(operation_id,slot_index),
 UNIQUE(operation_id,id),
 FOREIGN KEY(operation_id,parent_slot_id) REFERENCES answerloop_slot(operation_id,id),
 FOREIGN KEY(operation_id,incumbent_slot_id) REFERENCES answerloop_slot(operation_id,id),
 FOREIGN KEY(operation_id,challenger_slot_id) REFERENCES answerloop_slot(operation_id,id),
 FOREIGN KEY(operation_id,input_material_id) REFERENCES answerloop_material(operation_id,id),
 FOREIGN KEY(operation_id,output_material_id) REFERENCES answerloop_material(operation_id,id));
CREATE TABLE IF NOT EXISTS answerloop_material (
 id INTEGER PRIMARY KEY,
 operation_id INTEGER NOT NULL REFERENCES answerloop_run(operation_id),
 role TEXT NOT NULL CHECK(role IN (
  'frozen_request','guidance_core','guidance_user','guidance_sharpen',
  'guidance_select','rubric','draft_answer','select_rationale'
 )),
 content_digest TEXT NOT NULL, content_text TEXT,
 redacted_reason TEXT CHECK(redacted_reason IS NULL OR redacted_reason IN ('retention_expired','operator_redacted','not_captured')),
 byte_len INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 UNIQUE(operation_id,id));
";
