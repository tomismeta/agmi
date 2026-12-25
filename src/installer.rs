//! Release-set installation. Only host systemd integration is delegated to tools;
//! filesystem publication, integrity, rendering and cutover belong to this module.
use crate::journal::CURRENT_JOURNAL_FORMAT;
use crate::lifecycle::{
    InstallerError, RepairRuntimeError, installer_evidence, installer_preflight_error,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::Path;

/// Local metadata evidence only; lifecycle checksum verification remains separate.
#[derive(serde::Serialize)]
pub(crate) struct SelectedObservation {
    ownership: &'static str,
    state: &'static str,
    reason: &'static str,
    inspected_at: i64,
    root: Option<std::path::PathBuf>,
    release: Option<String>,
    digest: Option<String>,
    manifest: Option<String>,
    image: Option<ImageObservation>,
    evidence_scope: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
struct ImageObservation {
    device: u64,
    inode: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[derive(serde::Serialize)]
pub(crate) struct ProcessObservation {
    state: &'static str,
    reason: &'static str,
    inspected_at: i64,
    pid: Option<u32>,
    start_ticks: Option<u64>,
    invocation_id: Option<String>,
    image_relation: &'static str,
    evidence_scope: &'static str,
    owner: &'static str,
    run_mode: &'static str,
}

pub(crate) fn observe_selected(config_path: &Path) -> SelectedObservation {
    let mut observation = SelectedObservation {
        ownership: "unknown",
        state: "unavailable",
        reason: "inspection_unavailable",
        inspected_at: crate::store::now(),
        root: None,
        release: None,
        digest: None,
        manifest: None,
        image: None,
        evidence_scope: "owned_manifest_and_stable_file_metadata_not_rehashed",
    };
    #[cfg(unix)]
    native::observe_selected_into(config_path, &mut observation);
    #[cfg(not(unix))]
    {
        let _ = config_path;
        observation.reason = "unsupported_platform";
    }
    observation
}

pub(crate) fn observe_process(config_path: &Path, status: &Value) -> ProcessObservation {
    let observation = ProcessObservation {
        state: "not_assessed",
        reason: "unsupported_platform",
        inspected_at: crate::store::now(),
        pid: None,
        start_ticks: None,
        invocation_id: None,
        image_relation: "unknown",
        evidence_scope: "managed_invocation_and_stable_file_object_not_checksum_attestation",
        owner: "unknown",
        run_mode: "unknown",
    };
    #[cfg(target_os = "linux")]
    let observation = {
        let mut observation = observation;
        native::observe_process_into(config_path, status, &mut observation);
        observation
    };
    #[cfg(not(target_os = "linux"))]
    let _ = (config_path, status);
    observation
}

/// Attributed owner/run-mode reported alongside a journal snapshot. Reads the
/// persisted run mode recorded by the writer, never the process table alone.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn snapshot_run_mode(status: &Value) -> &'static str {
    for location in [
        &status["effective_runtime"]["policy"]["process"]["run_mode"],
        &status["effective_runtime"]["policy"]["run_mode"],
    ] {
        match location.as_str() {
            Some("once") => return "once",
            Some("continuous") => return "continuous",
            _ => {}
        }
    }
    "unknown"
}

/// Read-only bracketed journal capture for diagnostics. Samples attributable
/// owner/process/runtime identity before and after `load_status`, matches the
/// bracket to the snapshot (not merely a heartbeat), and reports
/// mismatch/unavailable instead of granting autonomy. No network, no journal
/// mutation, no health authority; outputs stay untrusted and bounded.
pub(crate) fn observe_status_process(
    config_path: &Path,
    config: &crate::config::Config,
    load_status: impl FnOnce() -> anyhow::Result<Value>,
) -> anyhow::Result<(Value, ProcessObservation)> {
    #[cfg(target_os = "linux")]
    let before = native::journal_bracket(config, config_path);
    let status = load_status()?;
    let observation = observe_process(config_path, &status);
    #[cfg(target_os = "linux")]
    let observation = {
        let mut observation = observation;
        if before != native::journal_bracket(config, config_path)
            || (observation.state == "observed_match"
                && !native::matching_bracket(&before, &status))
        {
            observation.state = "unavailable";
            observation.reason = "snapshot_rollover";
            observation.image_relation = "unknown";
            observation.owner = "unknown";
            observation.run_mode = "unknown";
            observation.pid = None;
            observation.start_ticks = None;
            observation.invocation_id = None;
        }
        observation
    };
    #[cfg(not(target_os = "linux"))]
    let _ = config;
    Ok((status, observation))
}

pub(crate) fn current_start_ticks() -> Option<u64> {
    static START: std::sync::LazyLock<Option<u64>> = std::sync::LazyLock::new(|| {
        #[cfg(target_os = "linux")]
        {
            native::self_start_ticks()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    });
    *START
}

/// Runs local advisory adoption while installation ownership is synchronously held.
/// This does not fence standalone checkers from retired releases.
pub(crate) fn with_advisory_owner<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    #[cfg(target_os = "linux")]
    {
        native::with_advisory_owner(work)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let home = crate::store::account_home()?;
        let canonical = crate::profile::active_config_path_in_home(&home)?;
        let selected = observe_selected(&canonical);
        ensure!(
            selected.ownership == "unmanaged",
            "advisory_adoption_deferred"
        );
        work()
    }
}

pub(crate) fn pending_update_state(config_path: &Path) -> Result<Option<(String, bool)>> {
    #[cfg(unix)]
    {
        native::pending_update_state(config_path)
    }
    #[cfg(not(unix))]
    {
        let _ = config_path;
        Ok(None)
    }
}

pub(crate) fn pending_update_target(config_path: &Path) -> Result<Option<String>> {
    Ok(pending_update_state(config_path)?.map(|(target, _)| target))
}

#[cfg(unix)]
pub(crate) fn managed_root(config_path: &Path) -> Result<Option<std::path::PathBuf>> {
    native::managed_root(config_path)
}
#[cfg(unix)]
pub(crate) fn guard_managed_run(config_path: &Path) -> Result<()> {
    native::guard_managed_run(config_path)
}

#[cfg(unix)]
pub(crate) fn guard_managed_run_for_target(target: &crate::profile::ManagedTarget) -> Result<()> {
    native::guard_managed_run_for_target(target)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManagedStopEvidence {
    pub(crate) managed_installation: bool,
    pub(crate) controller_stopped: bool,
    pub(crate) pending_update: bool,
}

pub(crate) fn verify_managed_stopped_for_config(
    config_path: &Path,
    config: &crate::config::Config,
) -> ManagedStopEvidence {
    #[cfg(unix)]
    {
        native::verify_managed_stopped_for_config(config_path, config)
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, config);
        ManagedStopEvidence {
            managed_installation: false,
            controller_stopped: true,
            pending_update: false,
        }
    }
}

pub(crate) fn managed_overlap_config_path(
    config_path: &Path,
    config: &crate::config::Config,
) -> Result<Option<std::path::PathBuf>> {
    #[cfg(unix)]
    {
        native::managed_overlap_config_path(config_path, config)
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, config);
        Ok(None)
    }
}

#[cfg(unix)]
pub(crate) fn guard_managed_recovery(
    config_path: &Path,
    root: &Path,
    pending: Option<&crate::lifecycle::update_state::Record>,
) -> Result<()> {
    native::guard_managed_recovery(config_path, root, pending)
}

/// Read-only identity of the selected release, not the possibly stale caller.
pub(crate) struct InstalledIdentity {
    pub manifest: String,
    pub binary: std::path::PathBuf,
    pub release: String,
    pub digest: String,
}

pub(crate) fn installed_identity() -> Result<InstalledIdentity> {
    #[cfg(unix)]
    {
        native::installed_identity()
    }
    #[cfg(not(unix))]
    anyhow::bail!("managed installation requires Unix")
}

fn repair_restoration(reason: &'static str) -> Value {
    json!({
        "manager_action":"none","prior_runtime":"unknown","runtime":"caller_managed",
        "verified":false,"health_timer":"unchanged","enablement":"unchanged",
        "pause_state":"unchanged","reason":reason,"failure_code":"none",
        "hard_kill_limit":"SIGKILL, process abort, or host failure can prevent restoration"
    })
}

fn finish_repair(
    result: Result<Value>,
    restoration: Value,
    failure: Option<&'static str>,
) -> Result<Value> {
    match result {
        Ok(mut report) => {
            let Some(repairs) = report.get_mut("repairs").and_then(Value::as_object_mut) else {
                return Err(RepairRuntimeError {
                    code: failure.unwrap_or("repair_report_invalid"),
                    restoration,
                    report: Some(report),
                }
                .into());
            };
            repairs.insert("restoration".into(), restoration.clone());
            if let Some(code) = failure {
                return Err(RepairRuntimeError {
                    code,
                    restoration,
                    report: Some(report),
                }
                .into());
            }
            Ok(report)
        }
        Err(error) => Err(error.context(RepairRuntimeError {
            code: failure.unwrap_or("repair_action_failed"),
            restoration,
            report: None,
        })),
    }
}

fn caller_managed_repair(
    reason: &'static str,
    repair: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    finish_repair(repair(), repair_restoration(reason), None)
}

pub(crate) fn with_repair_runtime(
    config_path: &Path,
    repair: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    if !cfg!(target_os = "linux") {
        return caller_managed_repair("unsupported_host", repair);
    }
    #[cfg(unix)]
    {
        native::with_repair_runtime(config_path, repair)
    }
    #[cfg(not(unix))]
    {
        let _ = config_path;
        caller_managed_repair("unsupported_host", repair)
    }
}

pub(crate) fn run(arguments: &[String], dry_run: bool) -> Result<Value> {
    let mut plan = json!({"arguments":arguments,"dry_run":dry_run,"network_downloads":false,
        "trust":"Local operator-trusted binary and expected SHA256 only; hashes/build labels are not signed publisher or source provenance.",
        "pause_state":"preserve_original_intent","journal":"canonical_target_owned_conversion_only","preview":"plan only; operational preconditions are checked on execution",
        "stage":"preflight","staging":"not_started","activation":"not_started","service":"unknown","failure_code":"none"});
    if dry_run {
        plan["installation"] = installer_evidence(Some(&plan));
        return Ok(plan);
    }
    if !cfg!(target_os = "linux") {
        return Err(installer_preflight_error("unsupported_platform"));
    }
    #[cfg(unix)]
    {
        native::run(arguments, plan)
    }
    #[cfg(not(unix))]
    Err(installer_preflight_error("unsupported_platform"))
}

pub(crate) fn releases_list() -> Result<Value> {
    #[cfg(unix)]
    {
        native::releases_list()
    }
    #[cfg(not(unix))]
    Err(installer_preflight_error("unsupported_platform"))
}

pub(crate) fn releases_prune(keep: usize, dry_run: bool) -> Result<Value> {
    #[cfg(unix)]
    {
        native::releases_prune(keep, dry_run)
    }
    #[cfg(not(unix))]
    {
        let _ = (keep, dry_run);
        Err(installer_preflight_error("unsupported_platform"))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use native::apply_verified_user_dbus_env;

#[cfg(unix)]
mod native;
