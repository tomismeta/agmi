//! Single-active multi-profile management and transactional profile switching.
//!
//! Named profiles live in sibling directories under `~/.local/share/agmi-profiles/<name>/`
//! (never nested inside `~/.local/share/agmi/`) so default storage, format-5 journals,
//! and `~/.agmi-account-locks/` keyed strictly by `(chain, address)` stay intact.
//!
//! Selection is anchored by one private installer-owned active-target record
//! (`~/.local/share/agmi-profiles/.active-target.json`), outside `~/.local/share/agmi/releases/`
//! so prior N−1 releases never encounter unknown files in release directories.
#![forbid(unsafe_code)]

use crate::capability::LaneId;
use crate::config::{Config, Harness, Mode};
use crate::decision::profile_switch::{
    self as kernel, Phase, SelectedProfile, SwitchAction, SwitchEvidence, SwitchState,
};
use crate::fs_util::{
    ReservedContext, canonicalize_existing_prefix, now_unix_seconds, read_bounded_regular,
    read_bounded_regular_checked,
};
use crate::lifecycle::{InitOptions, LifecycleError};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_PROFILE: &str = "default";
const ACTIVE_TARGET_SCHEMA: u32 = 1;
const SWITCH_STATE_SCHEMA: u32 = 1;
const MAX_RECORD_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveTargetRecord {
    pub schema: u32,
    pub profile: String,
    pub selection_generation: u64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveTarget {
    pub profile: String,
    pub selection_generation: u64,
    pub record_present: bool,
    pub config_path: PathBuf,
}

/// Canonical managed-target snapshot carried into runtime admission and health checks
/// so startup verification and writer-authority checks always validate the same identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedTarget {
    pub home: PathBuf,
    pub profile: String,
    pub config_path: PathBuf,
    pub selection_generation: u64,
    pub record_present: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchTransaction {
    pub schema: u32,
    pub phase: String,
    pub source: String,
    pub target: String,
    pub source_revision: Option<String>,
    pub target_revision: String,
    pub source_database_id: Option<String>,
    #[serde(default)]
    pub source_control_generation: Option<i64>,
    #[serde(default)]
    pub source_post_pause_generation: Option<i64>,
    pub target_database_id: Option<String>,
    #[serde(default)]
    pub target_control_generation: Option<i64>,
    pub source_paused_before: Option<bool>,
    pub target_paused_before: Option<bool>,
    pub source_pause_owned: bool,
    #[serde(default)]
    pub controller_was_active: bool,
    #[serde(default)]
    pub timer_was_active: bool,
    #[serde(default)]
    pub prior_invocation_id: Option<String>,
    #[serde(default)]
    pub service_intent_captured: bool,
    pub explicit_resume: bool,
    #[serde(default)]
    pub target_resume_superseded: bool,
    pub cancelled: bool,
    pub selection_generation_before: u64,
    #[serde(default)]
    pub planned_generation: u64,
    pub updated_at: i64,
}

impl SwitchTransaction {
    pub(crate) fn kernel_phase(&self) -> Result<Phase> {
        match self.phase.as_str() {
            "prepared" => Ok(Phase::Prepared),
            "draining" => Ok(Phase::Draining),
            "quiesced" => Ok(Phase::Quiesced),
            "selected" => Ok(Phase::Selected),
            "restoring" => Ok(Phase::Restoring),
            "complete" => Ok(Phase::Complete),
            other => bail!("unsupported switch transaction phase '{other}'"),
        }
    }

    fn effective_planned_generation(&self) -> u64 {
        if self.planned_generation > 0 {
            self.planned_generation
        } else {
            self.selection_generation_before.saturating_add(1)
        }
    }
}

/// Strict single-component ASCII grammar for named profiles (`default` is reserved).
pub fn is_valid_named_profile(name: &str) -> bool {
    if name.is_empty() || name.len() > 32 || name == DEFAULT_PROFILE {
        return false;
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Accepts `"default"` or any valid named profile.
pub fn is_valid_profile_selector(name: &str) -> bool {
    name == DEFAULT_PROFILE || is_valid_named_profile(name)
}

pub fn default_config_in_home(home: &Path) -> PathBuf {
    home.join(".config/agmi/config.toml")
}

pub fn profiles_root_in_home(home: &Path) -> PathBuf {
    home.join(".local/share/agmi-profiles")
}

pub fn profile_dir_in_home(home: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        is_valid_named_profile(name),
        LifecycleError {
            code: "profile_invalid_name",
            message: "Profile name must be 1..=32 lowercase ASCII alphanumeric, '-' or '_' characters starting with a letter or digit, and cannot be 'default'.",
        }
    );
    Ok(profiles_root_in_home(home).join(name))
}

pub fn profile_config_in_home(home: &Path, name: &str) -> Result<PathBuf> {
    if name == DEFAULT_PROFILE {
        return Ok(default_config_in_home(home));
    }
    Ok(profile_dir_in_home(home, name)?.join("config.toml"))
}

pub fn active_target_path_in_home(home: &Path) -> PathBuf {
    profiles_root_in_home(home).join(".active-target.json")
}

pub fn switch_state_path_in_home(home: &Path) -> PathBuf {
    profiles_root_in_home(home).join(".switch-state.json")
}

fn switch_lock_path_in_home(home: &Path) -> PathBuf {
    profiles_root_in_home(home).join(".switch.lock")
}

fn namespace_lock_path_in_home(home: &Path) -> PathBuf {
    profiles_root_in_home(home).join(".namespace.lock")
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "profile directory is not a real directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Authorized atomic publisher for profile control records (`.active-target.json`,
/// `.switch-state.json`) inside the reserved profile control namespace.
fn write_control_record_file(path: &Path, bytes: &[u8], prefix: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("target path has no parent directory")?;
    ensure_private_dir(parent)?;
    #[cfg(unix)]
    {
        let name = path.file_name().context("invalid target filename")?;
        let dir_fd = File::open(parent)?;
        crate::fs_util::atomic_write_authorized_system_in_dir(&dir_fd, name, bytes, prefix)?;
    }
    #[cfg(not(unix))]
    {
        crate::fs_util::atomic_write(path, bytes, prefix)?;
    }
    Ok(())
}

/// Read the active-target record if present. Absent means legacy default-only mode.
/// Once present, any unreadable, symlinked, or malformed record fails closed.
pub fn read_active_target_in_home(home: &Path) -> Result<Option<ActiveTargetRecord>> {
    let path = active_target_path_in_home(home);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).context(LifecycleError {
                code: "profile_selection_corrupt",
                message: "Managed active-profile record cannot be inspected; refusing silent fallback to default.",
            });
        }
        Ok(meta) => {
            ensure!(
                meta.file_type().is_file(),
                LifecycleError {
                    code: "profile_selection_corrupt",
                    message: "Managed active-profile record is not a regular file; refusing silent fallback to default.",
                }
            );
        }
    }
    let bytes = read_bounded_regular(&path, MAX_RECORD_BYTES, true).map_err(|_| LifecycleError {
        code: "profile_selection_corrupt",
        message: "Managed active-profile record is unreadable or unsafe; refusing silent fallback to default.",
    })?;
    let rec: ActiveTargetRecord = serde_json::from_slice(&bytes).context(LifecycleError {
        code: "profile_selection_corrupt",
        message: "Managed active-profile record is corrupt; refusing silent fallback to default.",
    })?;
    ensure!(
        rec.schema == ACTIVE_TARGET_SCHEMA && is_valid_profile_selector(&rec.profile),
        LifecycleError {
            code: "profile_selection_corrupt",
            message: "Managed active-profile record has unsupported schema or invalid profile name; refusing silent fallback to default.",
        }
    );
    Ok(Some(rec))
}

pub fn active_target_in_home(home: &Path) -> Result<ActiveTarget> {
    match read_active_target_in_home(home)? {
        None => Ok(ActiveTarget {
            profile: DEFAULT_PROFILE.to_owned(),
            selection_generation: 0,
            record_present: false,
            config_path: default_config_in_home(home),
        }),
        Some(rec) => {
            let config_path = profile_config_in_home(home, &rec.profile)?;
            Ok(ActiveTarget {
                profile: rec.profile,
                selection_generation: rec.selection_generation,
                record_present: true,
                config_path,
            })
        }
    }
}

pub fn resolve_managed_target_in_home(home: &Path) -> Result<ManagedTarget> {
    let active = active_target_in_home(home)?;
    Ok(ManagedTarget {
        home: home.to_path_buf(),
        profile: active.profile,
        config_path: active.config_path,
        selection_generation: active.selection_generation,
        record_present: active.record_present,
    })
}

pub fn resolve_managed_target() -> Result<ManagedTarget> {
    let home = account_home()?;
    resolve_managed_target_in_home(&home)
}

pub fn verify_managed_target_unchanged(target: &ManagedTarget) -> Result<()> {
    let live = active_target_in_home(&target.home)?;
    ensure!(
        live.profile == target.profile
            && live.selection_generation == target.selection_generation
            && live.config_path == target.config_path,
        LifecycleError {
            code: "profile_selection_changed",
            message: "Active profile selection changed before writer authority stabilized; refusing stale runtime startup.",
        }
    );
    Ok(())
}

pub fn active_config_path_in_home(home: &Path) -> Result<PathBuf> {
    Ok(active_target_in_home(home)?.config_path)
}

pub fn account_home() -> Result<PathBuf> {
    crate::store::account_home()
}

/// Resolve the OS passwd account home for profile commands, refusing a mismatched `HOME`
/// environment variable so SSH/sudo sessions never diverge from systemd.
pub fn profile_account_home() -> Result<PathBuf> {
    let home = account_home()?;
    #[cfg(unix)]
    if let Some(env_home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let env_path = PathBuf::from(env_home);
        let matches = match (
            canonicalize_existing_prefix(&env_path),
            canonicalize_existing_prefix(&home),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => env_path == home,
        };
        ensure!(
            matches,
            LifecycleError {
                code: "profile_home_mismatch",
                message: "HOME differs from the operating-system account home; profile commands operate strictly on the OS account home.",
            }
        );
    }
    Ok(home)
}

pub fn active_target() -> Result<ActiveTarget> {
    let home = crate::store::account_home()?;
    active_target_in_home(&home)
}

pub fn active_selection_generation() -> Result<(String, u64)> {
    let target = active_target()?;
    Ok((target.profile, target.selection_generation))
}

pub fn ensure_selection_generation_unchanged(expected: &(String, u64)) -> Result<()> {
    let current = active_selection_generation()?;
    ensure!(
        current == *expected,
        LifecycleError {
            code: "profile_selection_changed",
            message: "Active profile selection changed during operation; aborting stale operation without mutating another profile.",
        }
    );
    Ok(())
}

pub fn read_switch_transaction_in_home(home: &Path) -> Result<Option<SwitchTransaction>> {
    let path = switch_state_path_in_home(home);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).context(LifecycleError {
                code: "profile_switch_corrupt",
                message: "Profile switch transaction record cannot be inspected.",
            });
        }
        Ok(meta) => {
            ensure!(
                meta.file_type().is_file(),
                LifecycleError {
                    code: "profile_switch_corrupt",
                    message: "Profile switch transaction record is not a regular file.",
                }
            );
        }
    }
    let bytes =
        read_bounded_regular(&path, MAX_RECORD_BYTES, true).map_err(|_| LifecycleError {
            code: "profile_switch_corrupt",
            message: "Profile switch transaction record is unreadable or unsafe.",
        })?;
    let tx: SwitchTransaction = serde_json::from_slice(&bytes).context(LifecycleError {
        code: "profile_switch_corrupt",
        message: "Profile switch transaction record is corrupt.",
    })?;
    ensure!(
        tx.schema == SWITCH_STATE_SCHEMA
            && is_valid_profile_selector(&tx.source)
            && is_valid_profile_selector(&tx.target),
        LifecycleError {
            code: "profile_switch_corrupt",
            message: "Profile switch transaction record has unsupported schema or invalid profile names.",
        }
    );
    let _ = tx.kernel_phase()?;
    Ok(Some(tx))
}

fn write_active_target_in_home(home: &Path, rec: &ActiveTargetRecord) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(rec)?;
    write_control_record_file(&active_target_path_in_home(home), &bytes, "active-target")
}

fn write_switch_transaction_in_home(home: &Path, tx: &SwitchTransaction) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(tx)?;
    write_control_record_file(&switch_state_path_in_home(home), &bytes, "switch-state")
}

fn remove_switch_transaction_in_home(home: &Path) -> Result<()> {
    let path = switch_state_path_in_home(home);
    match fs::remove_file(&path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                let _ = crate::fs_util::sync_directory(parent);
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Returns true whenever any `.update-state.json` exists in `~/.local/share/agmi/releases`.
/// Used strictly by `profile switch` so selection never changes while an update exists.
fn update_state_pending_in_home(home: &Path) -> Result<bool> {
    let root = home.join(".local/share/agmi/releases");
    match fs::symlink_metadata(&root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
        Ok(_) => {
            let state = root.join(".update-state.json");
            match fs::symlink_metadata(&state) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(_) => Ok(true),
                Ok(_) => match crate::lifecycle::update_state::read(&root) {
                    Ok(Some(_)) | Err(_) => Ok(true),
                    Ok(None) => Ok(false),
                },
            }
        }
    }
}

/// Startup fence for managed runtime startup invoking the formally verified
/// `decision::profile_switch::startup_allowed` kernel.
///
/// Callers MUST evaluate `guard_managed_run_for_target(target)` first so authorized
/// updater restoration passes `update_pending = false` while any conflicting or unreadable
/// update refuses before reaching this guard.
pub fn guard_managed_active_startup_in_home(
    home: &Path,
    target: &ManagedTarget,
    update_pending: bool,
) -> Result<()> {
    let active = active_target_in_home(home)?;
    let switch_tx = read_switch_transaction_in_home(home)?;
    let switch_phase = match &switch_tx {
        None => Phase::None,
        Some(tx) => tx.kernel_phase()?,
    };
    let selected_matches = active.profile == target.profile
        && active.selection_generation == target.selection_generation
        && active.config_path == target.config_path;
    let authority_matches = switch_tx.as_ref().is_none_or(|tx| {
        if matches!(switch_phase, Phase::Restoring | Phase::Complete) {
            tx.target == target.profile
                && tx.effective_planned_generation() == target.selection_generation
        } else {
            tx.source == target.profile
                && tx.selection_generation_before == target.selection_generation
        }
    });
    ensure!(
        kernel::startup_allowed(
            selected_matches,
            true,
            switch_phase,
            update_pending,
            authority_matches,
        ),
        LifecycleError {
            code: "profile_startup_fenced",
            message: "Managed runtime startup is fenced by an in-progress profile switch, pending update, or mismatched active-profile selection.",
        }
    );
    Ok(())
}

/// Probe whether a target `agmi` binary supports multi-profile management without
/// hardcoding release version literals or modifying `BUILD-INFO.txt` / `--installer-capabilities`.
pub fn target_binary_profile_aware(binary: &Path) -> bool {
    let Ok(output) = Command::new(binary)
        .env_remove("AGMI_MANAGED_SERVICE")
        .env_remove("AGMI_PROFILE")
        .args(["--json", "commands"])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok(parsed) = serde_json::from_slice::<Value>(&output.stdout) else {
        return false;
    };
    parsed["data"]["commands"].as_array().is_some_and(|cmds| {
        cmds.iter()
            .any(|c| c["name"].as_str() == Some("profile switch"))
    })
}

/// Honest N−1 downgrade fence driven by `decision::profile_switch::downgrade_allowed`:
/// refuses managed downgrade to a profile-unaware N−1 binary while a named profile is
/// active or a profile switch is pending.
pub fn check_downgrade_allowed_in_home(home: &Path, target_binary: &Path) -> Result<()> {
    let active = active_target_in_home(home)?;
    let switch_pending = read_switch_transaction_in_home(home)?.is_some();
    let named_active = active.profile != DEFAULT_PROFILE;
    let target_aware = if named_active {
        target_binary_profile_aware(target_binary)
    } else {
        true
    };
    ensure!(
        kernel::downgrade_allowed(named_active, target_aware, switch_pending),
        LifecycleError {
            code: "profile_downgrade_refused",
            message: "Cannot activate a profile-unaware release while a named profile is active or a profile switch is pending. Switch back to 'default' with `agmi profile switch default` first.",
        }
    );
    Ok(())
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let Some(ca) = canonicalize_existing_prefix(a) else {
        return true;
    };
    let Some(cb) = canonicalize_existing_prefix(b) else {
        return true;
    };
    ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca)
}

/// Enumerate all registered profiles (`default` first, then sorted named profiles).
pub fn registered_profiles_in_home(home: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut out = vec![(DEFAULT_PROFILE.to_owned(), default_config_in_home(home))];
    let root = profiles_root_in_home(home);
    let entries = match fs::read_dir(&root) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(err) => return Err(err.into()),
    };
    let mut names = BTreeSet::new();
    for entry in entries {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if is_valid_named_profile(name) && entry.file_type()?.is_dir() {
            names.insert(name.to_owned());
        }
    }
    for name in names {
        let cfg = profile_config_in_home(home, &name)?;
        out.push((name, cfg));
    }
    Ok(out)
}

/// Symmetric cross-profile disjointness check: validates that a candidate
/// profile's config, state_dir, spool dirs, and `(chain, address)` are strictly disjoint
/// from every other registered profile in `home` in both directions.
pub fn verify_disjoint_in_home(
    home: &Path,
    candidate_name: &str,
    candidate_config_path: &Path,
    candidate: &Config,
) -> Result<()> {
    let cand_spools = candidate.configured_spool_dirs();
    let cand_secrets = candidate.configured_secret_files();
    let cand_guidance: Vec<&Path> = candidate
        .configured_guidance_roles(true)
        .into_iter()
        .map(|(_, path)| path)
        .collect();
    for (other_name, other_cfg_path) in registered_profiles_in_home(home)? {
        if other_name == candidate_name {
            continue;
        }
        if !other_cfg_path.exists() {
            continue;
        }
        let other = Config::load_metadata(&other_cfg_path).with_context(|| {
            format!(
                "cannot verify cross-profile disjointness against profile '{other_name}': config unreadable"
            )
        })?;
        ensure!(
            !paths_overlap(candidate_config_path, &other_cfg_path),
            LifecycleError {
                code: "profile_overlap_refused",
                message: "Profile configuration path overlaps another registered profile.",
            }
        );
        ensure!(
            !paths_overlap(&candidate.state_dir, &other.state_dir),
            LifecycleError {
                code: "profile_overlap_refused",
                message: "Profile state_dir overlaps another registered profile's state_dir.",
            }
        );
        ensure!(
            !paths_overlap(candidate_config_path, &other.state_dir)
                && !paths_overlap(&other_cfg_path, &candidate.state_dir),
            LifecycleError {
                code: "profile_overlap_refused",
                message: "Profile configuration path is nested inside another profile's state directory.",
            }
        );
        let other_spools = other.configured_spool_dirs();
        for cs in &cand_spools {
            ensure!(
                !paths_overlap(cs, &other.state_dir) && !paths_overlap(cs, &other_cfg_path),
                LifecycleError {
                    code: "profile_overlap_refused",
                    message: "Profile spool directory overlaps another profile's state_dir or config.",
                }
            );
            for os in &other_spools {
                ensure!(
                    !paths_overlap(cs, os),
                    LifecycleError {
                        code: "profile_overlap_refused",
                        message: "Profile spool directory overlaps another registered profile's spool directory.",
                    }
                );
            }
        }
        // Symmetric reverse check: candidate state_dir/config against other profiles' spools.
        for os in &other_spools {
            ensure!(
                !paths_overlap(&candidate.state_dir, os)
                    && !paths_overlap(candidate_config_path, os),
                LifecycleError {
                    code: "profile_overlap_refused",
                    message: "Profile state_dir or config overlaps another registered profile's spool directory.",
                }
            );
        }
        // Symmetric cross-profile guidance vs. credential/secret/config/state separation.
        let other_secrets = other.configured_secret_files();
        let other_guidance: Vec<&Path> = other
            .configured_guidance_roles(true)
            .into_iter()
            .map(|(_, path)| path)
            .collect();
        for cg in &cand_guidance {
            ensure!(
                !paths_overlap(cg, &other_cfg_path)
                    && !paths_overlap(cg, &other.state_dir)
                    && other_secrets.iter().all(|s| !paths_overlap(cg, s)),
                LifecycleError {
                    code: "profile_overlap_refused",
                    message: "Profile guidance path overlaps another registered profile's credential, secret, config, or state directory.",
                }
            );
        }
        for og in &other_guidance {
            ensure!(
                !paths_overlap(og, candidate_config_path)
                    && !paths_overlap(og, &candidate.state_dir)
                    && cand_secrets.iter().all(|s| !paths_overlap(og, s)),
                LifecycleError {
                    code: "profile_overlap_refused",
                    message: "Another registered profile's guidance path overlaps this profile's credential, secret, config, or state directory.",
                }
            );
        }
        if !candidate.network.address.is_empty()
            && !other.network.address.is_empty()
            && candidate.network.chain == other.network.chain
            && candidate.network.address == other.network.address
        {
            return Err(LifecycleError {
                code: "profile_duplicate_account",
                message: "Another registered profile already owns this (chain, address) account identity.",
            }
            .into());
        }
    }
    Ok(())
}

/// Detect whether an explicit `--config` or `--root` path aliases any registered profile
/// (including not-yet-created `~/.local/share/agmi-profiles/<name>/config.toml` targets).
pub fn registered_profile_for_config_in_home(
    home: &Path,
    config_path: &Path,
) -> Result<Option<String>> {
    let Some(target) = canonicalize_existing_prefix(config_path) else {
        return Ok(None);
    };
    for (name, path) in registered_profiles_in_home(home)? {
        if canonicalize_existing_prefix(&path).as_ref() == Some(&target) {
            return Ok(Some(name));
        }
    }
    if let Some(root) = canonicalize_existing_prefix(&profiles_root_in_home(home))
        && let Ok(rel) = target.strip_prefix(&root)
    {
        let mut comps = rel.components();
        if let (
            Some(std::path::Component::Normal(name)),
            Some(std::path::Component::Normal(file)),
            None,
        ) = (comps.next(), comps.next(), comps.next())
            && file == std::ffi::OsStr::new("config.toml")
            && let Some(name_str) = name.to_str()
            && is_valid_named_profile(name_str)
        {
            return Ok(Some(name_str.to_owned()));
        }
    }
    Ok(None)
}

/// Enforce cross-profile disjointness whenever `config_path` is a registered profile
/// (called from `config init`, `init`, `config apply`, `lane set`, etc.).
pub fn verify_registered_config_disjoint_in_home(
    home: &Path,
    config_path: &Path,
    candidate: &Config,
) -> Result<()> {
    if let Some(name) = registered_profile_for_config_in_home(home, config_path)? {
        verify_disjoint_in_home(home, &name, config_path, candidate)?;
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JournalState {
    Absent,
    Initialized,
    Unavailable(String),
    Invalid(String),
}

#[derive(Clone, Debug)]
struct JournalSnapshot {
    state: JournalState,
    database_id: Option<String>,
    paused: Option<bool>,
    control_generation: Option<i64>,
}

fn load_journal_snapshot_detailed(cfg: &Config) -> JournalSnapshot {
    match crate::store::Store::read_only(cfg) {
        Ok(None) => JournalSnapshot {
            state: JournalState::Absent,
            database_id: None,
            paused: None,
            control_generation: None,
        },
        Ok(Some(store)) => match (store.database_identity(), store.control()) {
            (Ok((db_id, _)), Ok(ctl)) => JournalSnapshot {
                state: JournalState::Initialized,
                database_id: Some(db_id),
                paused: Some(ctl.paused),
                control_generation: Some(ctl.generation),
            },
            (Err(err), _) | (_, Err(err)) => JournalSnapshot {
                state: JournalState::Invalid(bounded_reason(&err.to_string())),
                database_id: None,
                paused: None,
                control_generation: None,
            },
        },
        Err(err) => {
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            let state = if lower.contains("corrupt")
                || lower.contains("schema")
                || lower.contains("continuity")
                || lower.contains("binding")
                || lower.contains("malformed")
            {
                JournalState::Invalid(bounded_reason(&msg))
            } else {
                JournalState::Unavailable(bounded_reason(&msg))
            };
            JournalSnapshot {
                state,
                database_id: None,
                paused: None,
                control_generation: None,
            }
        }
    }
}

fn bounded_reason(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(160)
        .collect();
    clean.trim().to_owned()
}

fn inspect_profile_entry(
    _home: &Path,
    name: &str,
    cfg_path: &Path,
    active: &ActiveTarget,
) -> Value {
    let exists = cfg_path.exists();
    let load_res = exists.then(|| Config::load_metadata(cfg_path));
    match load_res {
        Some(Ok(cfg)) => {
            let snap = load_journal_snapshot_detailed(&cfg);
            let (journal_state, journal_error, initialized) = match &snap.state {
                JournalState::Absent => ("absent", None, false),
                JournalState::Initialized => ("initialized", None, true),
                JournalState::Unavailable(reason) => ("unavailable", Some(reason.as_str()), false),
                JournalState::Invalid(reason) => ("invalid", Some(reason.as_str()), false),
            };
            json!({
                "name": name,
                "active": active.profile == name,
                "config_path": cfg_path.display().to_string(),
                "config_exists": true,
                "config_valid": true,
                "account": cfg.network.address,
                "chain": cfg.network.chain,
                "state_dir": cfg.state_dir.display().to_string(),
                "journal_initialized": initialized,
                "journal_state": journal_state,
                "journal_error": journal_error,
                "paused": snap.paused,
                "control_generation": snap.control_generation,
            })
        }
        Some(Err(err)) => json!({
            "name": name,
            "active": active.profile == name,
            "config_path": cfg_path.display().to_string(),
            "config_exists": true,
            "config_valid": false,
            "account": Value::Null,
            "chain": Value::Null,
            "state_dir": Value::Null,
            "journal_initialized": false,
            "journal_state": "invalid",
            "journal_error": bounded_reason(&err.to_string()),
            "paused": Value::Null,
            "control_generation": Value::Null,
        }),
        None => json!({
            "name": name,
            "active": active.profile == name,
            "config_path": cfg_path.display().to_string(),
            "config_exists": false,
            "config_valid": false,
            "account": Value::Null,
            "chain": Value::Null,
            "state_dir": Value::Null,
            "journal_initialized": false,
            "journal_state": "absent",
            "journal_error": Value::Null,
            "paused": Value::Null,
            "control_generation": Value::Null,
        }),
    }
}

pub fn list_in_home(home: &Path) -> Result<Value> {
    let active = active_target_in_home(home)?;
    let pending_switch = read_switch_transaction_in_home(home)?;
    let profiles: Vec<Value> = registered_profiles_in_home(home)?
        .into_iter()
        .map(|(name, cfg)| inspect_profile_entry(home, &name, &cfg, &active))
        .collect();
    Ok(json!({
        "active_profile": active.profile,
        "selection_generation": active.selection_generation,
        "managed_selection_enabled": active.record_present,
        "pending_switch": pending_switch.as_ref().map(|tx| json!({
            "phase": tx.phase,
            "source": tx.source,
            "target": tx.target,
            "cancelled": tx.cancelled,
        })),
        "profiles": profiles,
    }))
}

pub fn show_in_home(home: &Path, requested: Option<&str>) -> Result<Value> {
    let active = active_target_in_home(home)?;
    let name = requested.unwrap_or(active.profile.as_str());
    ensure!(
        is_valid_profile_selector(name),
        LifecycleError {
            code: "profile_invalid_name",
            message: "Invalid profile name.",
        }
    );
    let cfg_path = profile_config_in_home(home, name)?;
    let pending_switch = read_switch_transaction_in_home(home)?;
    let mut entry = inspect_profile_entry(home, name, &cfg_path, &active);
    entry["active_profile"] = json!(active.profile);
    entry["selection_generation"] = json!(active.selection_generation);
    entry["managed_selection_enabled"] = json!(active.record_present);
    entry["pending_switch"] = pending_switch.map_or(Value::Null, |tx| {
        json!({
            "phase": tx.phase,
            "source": tx.source,
            "target": tx.target,
            "cancelled": tx.cancelled,
        })
    });
    Ok(entry)
}

fn guidance_relative_target(kind: LaneId, layer: &str) -> Option<&'static str> {
    match (kind, layer) {
        (LaneId::Answer, "core") => Some("answer/core-guidance.md"),
        (LaneId::Answer, "user") => Some("answer/user-guidance.md"),
        (LaneId::Judge, "core") => Some("judge/core-guidance.md"),
        (LaneId::Judge, "user") => Some("judge/user-guidance.md"),
        (LaneId::Answer, "rubric") => Some("answerloop/rubric.md"),
        (LaneId::Answer, "sharpen") => Some("answerloop/sharpen.md"),
        (LaneId::Answer, "select") => Some("answerloop/select.md"),
        _ => None,
    }
}

fn isolate_spool_config(
    spool: &mut crate::config::SpoolConfig,
    profile_dir: &Path,
    role_slug: &str,
) {
    spool.dir = profile_dir.join("spool").join(role_slug);
    // Never inherit webhook endpoints or webhook secrets from a source profile.
    spool.webhook_url = None;
    spool.webhook_secret_file = None;
}

pub(crate) type ClonedCapabilities = (Vec<String>, Vec<(PathBuf, Vec<u8>)>);

/// Read-only role-aware capability cloning preparation:
/// enforces the source profile's `ReservedContext` (rejecting credentials, config,
/// companion, durable state, and reserved system namespaces on EVERY configured role,
/// including inactive AnswerLoop roles) BEFORE reading a single byte, and returns
/// in-memory `(target_path, bytes)` entries without writing to disk.
pub(crate) fn prepare_cloned_capabilities(
    source_cfg_path: &Path,
    source: &Config,
    profile_dir: &Path,
    target: &mut Config,
) -> Result<ClonedCapabilities> {
    target.capabilities = source.capabilities.clone();
    // Clear inherited guidance paths before re-binding each cloned role into `profile_dir`.
    target.capabilities.answer.model.core_guidance_file = None;
    target.capabilities.answer.model.guidance_file = None;
    target.capabilities.judge.model.core_guidance_file = None;
    target.capabilities.judge.model.guidance_file = None;
    if let Some(loop_cfg) = target.capabilities.answer.preparation.answer_loop.as_mut() {
        loop_cfg.rubric_file = None;
        loop_cfg.sharpen_guidance_file = None;
        loop_cfg.select_guidance_file = None;
    }

    let source_reserved = ReservedContext {
        config_path: source_cfg_path,
        credential_file: &source.network.credential_file,
        state_dir: &source.state_dir,
    };

    let mut copied_roles = Vec::new();
    let mut guidance_files = Vec::new();
    for (spec, src_path) in source.configured_guidance_roles(true) {
        let Some(rel) = guidance_relative_target(spec.kind, spec.layer) else {
            continue;
        };
        let bytes = read_bounded_regular_checked(src_path, spec.max_bytes, true, &source_reserved)
            .map_err(|err| {
                anyhow::anyhow!(
                    "cannot clone source guidance role {}:{} from {}: {err:?}",
                    spec.kind.as_str(),
                    spec.layer,
                    src_path.display()
                )
            })?;
        let dest = profile_dir.join(rel);
        guidance_files.push((dest.clone(), bytes));
        match (spec.kind, spec.layer) {
            (LaneId::Answer, "core") => {
                target.capabilities.answer.model.core_guidance_file = Some(dest);
            }
            (LaneId::Answer, "user") => {
                target.capabilities.answer.model.guidance_file = Some(dest);
            }
            (LaneId::Judge, "core") => {
                target.capabilities.judge.model.core_guidance_file = Some(dest);
            }
            (LaneId::Judge, "user") => {
                target.capabilities.judge.model.guidance_file = Some(dest);
            }
            (LaneId::Answer, "rubric") => {
                if let Some(l) = target.capabilities.answer.preparation.answer_loop.as_mut() {
                    l.rubric_file = Some(dest);
                }
            }
            (LaneId::Answer, "sharpen") => {
                if let Some(l) = target.capabilities.answer.preparation.answer_loop.as_mut() {
                    l.sharpen_guidance_file = Some(dest);
                }
            }
            (LaneId::Answer, "select") => {
                if let Some(l) = target.capabilities.answer.preparation.answer_loop.as_mut() {
                    l.select_guidance_file = Some(dest);
                }
            }
            _ => {}
        }
        copied_roles.push(format!("{}:{}", spec.kind.as_str(), spec.layer));
    }

    // Isolate every configured spool directory and clear inherited webhook secrets.
    if target.capabilities.answer.model.harness == Harness::Spool
        && let Some(spool) = target.capabilities.answer.model.spool.as_mut()
    {
        isolate_spool_config(spool, profile_dir, "answer");
    }
    if target.capabilities.judge.model.harness == Harness::Spool
        && let Some(spool) = target.capabilities.judge.model.spool.as_mut()
    {
        isolate_spool_config(spool, profile_dir, "judge");
    }
    if let Some(loop_cfg) = target.capabilities.answer.preparation.answer_loop.as_mut() {
        for (stage_opt, slug) in [
            (&mut loop_cfg.pitch_model, "answerloop-pitch"),
            (&mut loop_cfg.sharpen_model, "answerloop-sharpen"),
            (&mut loop_cfg.select_model, "answerloop-select"),
        ] {
            if let Some(stage) = stage_opt.as_mut()
                && stage.harness == Harness::Spool
                && let Some(spool) = stage.spool.as_mut()
            {
                isolate_spool_config(spool, profile_dir, slug);
            }
        }
    }

    Ok((copied_roles, guidance_files))
}

/// Exclusive lock on the profile namespace shared between `profile create` and
/// named `--profile <name> config init` / `init`.
pub struct ProfileNamespaceLock {
    _file: File,
}

impl ProfileNamespaceLock {
    pub fn acquire(home: &Path) -> Result<Self> {
        let root = profiles_root_in_home(home);
        ensure_private_dir(&root)?;
        let lock_path = namespace_lock_path_in_home(home);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = opts.open(&lock_path)?;
        file.try_lock().map_err(|_| LifecycleError {
            code: "profile_namespace_busy",
            message: "Another profile creation or initialization holds the profile namespace lock.",
        })?;
        Ok(Self { _file: file })
    }
}

pub struct CreateOptions<'a> {
    pub name: &'a str,
    pub from: Option<&'a str>,
    pub init: InitOptions<'a>,
}

pub async fn create_in_home(home: &Path, mut opts: CreateOptions<'_>) -> Result<Value> {
    let profile_dir = profile_dir_in_home(home, opts.name)?;
    ensure!(
        !profile_dir.exists(),
        LifecycleError {
            code: "profile_already_exists",
            message: "A profile with this name already exists.",
        }
    );
    let source_pair = if let Some(from_name) = opts.from {
        ensure!(
            is_valid_profile_selector(from_name),
            LifecycleError {
                code: "profile_invalid_name",
                message: "Invalid --from source profile name.",
            }
        );
        let src_path = profile_config_in_home(home, from_name)?;
        ensure!(
            src_path.exists(),
            LifecycleError {
                code: "profile_not_found",
                message: "The --from source profile does not exist.",
            }
        );
        let src_cfg = Config::load(&src_path).context("cannot load --from source profile")?;
        Some((src_path, src_cfg))
    } else {
        None
    };

    // Validate cloned guidance roles (including reserved-target checks) in memory
    // BEFORE reading stdin, making network requests, or touching disk.
    let mut precheck_cloned = None;
    if let Some((src_path, src_cfg)) = source_pair.as_ref() {
        let mut probe_cfg = Config::default();
        let (roles, files) =
            prepare_cloned_capabilities(src_path, src_cfg, &profile_dir, &mut probe_cfg)?;
        precheck_cloned = Some((roles, files, probe_cfg.capabilities));
    }

    let config_path = profile_dir.join("config.toml");
    opts.init.portable_root = true;
    let dry_run = opts.init.dry_run;
    let external_cred = opts.init.credential_file.is_some();

    // Read credentials and verify hosted identity BEFORE creating `profile_dir` or acquiring
    // any lock so a waiting/failing `profile create` can never collide with or delete another
    // cooperating CLI writer's directory.
    let mut prepared = crate::lifecycle::prepare_init(&config_path, opts.init).await?;

    let mut cloned_roles = Vec::new();
    let mut cloned_guidance: Option<Vec<(PathBuf, Vec<u8>)>> = None;
    if let Some((roles, files, cloned_caps)) = precheck_cloned {
        prepared.config.capabilities = cloned_caps;
        prepared.config.validate()?;
        cloned_roles = roles;
        cloned_guidance = Some(files);
    }

    // Evaluate cross-profile disjointness on the prospective configuration in BOTH dry-run
    // and live modes.
    verify_disjoint_in_home(home, opts.name, &config_path, &prepared.config)?;

    if dry_run {
        let mut report = crate::lifecycle::commit_prepared_init(prepared, None, None)?;
        report["profile"] = json!(opts.name);
        report["profile_dir"] = json!(profile_dir.display().to_string());
        report["cloned_from"] = json!(opts.from);
        report["cloned_guidance_roles"] = json!(cloned_roles);
        report["external_credential_reference"] = json!(external_cred);
        report["dry_run"] = json!(true);
        return Ok(report);
    }

    // Publish under the shared profile namespace lock with strict no-replace semantics.
    let _ns_lock = ProfileNamespaceLock::acquire(home)?;
    // If a prior interrupted create left an empty directory before writing config.toml,
    // remove_dir succeeds ONLY when strictly empty; any non-empty directory is preserved.
    if profile_dir.exists() && !config_path.exists() {
        let _ = fs::remove_dir(&profile_dir);
    }
    ensure!(
        !profile_dir.exists(),
        LifecycleError {
            code: "profile_already_exists",
            message: "A profile with this name was created concurrently; existing profile files were preserved.",
        }
    );
    verify_disjoint_in_home(home, opts.name, &config_path, &prepared.config)?;

    fs::create_dir(&profile_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::Error::new(LifecycleError {
                code: "profile_already_exists",
                message: "A profile with this name already exists.",
            })
        } else {
            err.into()
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&profile_dir, fs::Permissions::from_mode(0o700))?;
    }

    let mut report =
        match crate::lifecycle::commit_prepared_init(prepared, cloned_guidance.as_deref(), None) {
            Ok(report) => report,
            Err(err) => {
                // Remove only known paths that this exclusively created directory could contain;
                // never call blanket `remove_dir_all` on a directory another writer could populate.
                let mut candidates = vec![
                    config_path.clone(),
                    crate::fs_util::origins_companion_path(&config_path),
                    profile_dir.join("credential"),
                    profile_dir.join("answer/core-guidance.md"),
                    profile_dir.join("answer/user-guidance.md"),
                    profile_dir.join("judge/core-guidance.md"),
                    profile_dir.join("judge/user-guidance.md"),
                    profile_dir.join("answerloop/rubric.md"),
                    profile_dir.join("answerloop/sharpen.md"),
                    profile_dir.join("answerloop/select.md"),
                    profile_dir.join(".config.lock"),
                ];
                if let Some(files) = &cloned_guidance {
                    for (path, _) in files {
                        candidates.push(path.clone());
                    }
                }
                for file in candidates {
                    let _ = fs::remove_file(file);
                }
                for sub in ["answer", "judge", "answerloop"] {
                    let _ = fs::remove_dir(profile_dir.join(sub));
                }
                let _ = fs::remove_dir(&profile_dir);
                return Err(err);
            }
        };

    report["profile"] = json!(opts.name);
    report["profile_dir"] = json!(profile_dir.display().to_string());
    report["cloned_from"] = json!(opts.from);
    report["cloned_guidance_roles"] = json!(cloned_roles);
    report["external_credential_reference"] = json!(external_cred);
    Ok(report)
}

pub struct SwitchOptions<'a> {
    pub target: &'a str,
    pub drain_seconds: u64,
    pub explicit_resume: bool,
    pub dry_run: bool,
}

struct SwitchLockGuard {
    _file: File,
}

impl SwitchLockGuard {
    fn acquire(home: &Path) -> Result<Self> {
        let root = profiles_root_in_home(home);
        ensure_private_dir(&root)?;
        let lock_path = switch_lock_path_in_home(home);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = opts.open(&lock_path)?;
        file.try_lock().map_err(|_| LifecycleError {
            code: "profile_switch_busy",
            message: "Another profile switch transaction holds the exclusive switch lock.",
        })?;
        Ok(Self { _file: file })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ManagedServiceStatus {
    managed_installed: bool,
    controller_active: bool,
    controller_stopped: bool,
    controller_pid: Option<u64>,
    controller_invocation_id: Option<String>,
    timer_active: bool,
    timer_stopped: bool,
}

trait SwitchServiceOps {
    fn probe_installed_profile_aware(&self, home: &Path, target: &str) -> bool;
    fn observe_status(&self, home: &Path) -> Result<ManagedServiceStatus>;
    fn stop_units(&self, home: &Path) -> Result<()>;
    fn verify_source_writer_free(&self, source_cfg: Option<&Config>) -> Result<bool>;
    fn start_units(&self, home: &Path, controller: bool, timer: bool) -> Result<()>;
    fn verify_target_running(
        &self,
        home: &Path,
        target_cfg: &Config,
        controller_expected: bool,
        timer_expected: bool,
        prior_invocation_id: Option<&str>,
    ) -> Result<()>;
}

struct RealSwitchServiceOps;

impl RealSwitchServiceOps {
    #[cfg(target_os = "linux")]
    fn systemd_unit_invocation_id(unit: &str) -> Result<Option<String>> {
        let systemctl = crate::solver::resolve_trusted_executable(Path::new("systemctl"))?;
        let mut cmd = Command::new(systemctl);
        crate::installer::apply_verified_user_dbus_env(&mut cmd);
        let out = cmd
            .env_remove("NOTIFY_SOCKET")
            .env_remove("AGMI_MANAGED_SERVICE")
            .env_remove("AGMI_PROFILE")
            .args(["--user", "show", "--property=InvocationID", "--value", unit])
            .output()?;
        ensure!(
            out.status.success(),
            "cannot query systemd InvocationID for {unit}"
        );
        let id = String::from_utf8(out.stdout)?.trim().to_owned();
        Ok((!id.is_empty()).then_some(id))
    }

    #[cfg(target_os = "linux")]
    fn start_single_unit(unit: &str) -> Result<()> {
        let systemctl = crate::solver::resolve_trusted_executable(Path::new("systemctl"))?;
        let mut cmd = Command::new(systemctl);
        crate::installer::apply_verified_user_dbus_env(&mut cmd);
        let out = cmd
            .env_remove("NOTIFY_SOCKET")
            .env_remove("AGMI_MANAGED_SERVICE")
            .env_remove("AGMI_PROFILE")
            .args(["--user", "start", unit])
            .output()?;
        ensure!(out.status.success(), "cannot start managed unit {unit}");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn parse_manager_status(
        status_out: &Value,
        invocation_id: Option<String>,
    ) -> Result<ManagedServiceStatus> {
        let ctrl = &status_out["manager"]["controller"];
        let timer = &status_out["manager"]["health_timer"];
        ensure!(
            ctrl.is_object() && timer.is_object(),
            "managed service status missing controller or health_timer snapshot"
        );
        ensure!(
            ctrl["error"].is_null() && timer["error"].is_null(),
            "managed service status reported a unit inspection error"
        );
        let ctrl_active_str = ctrl["active"]
            .as_str()
            .context("managed service status missing manager.controller.active")?;
        let timer_active_str = timer["active"]
            .as_str()
            .context("managed service status missing manager.health_timer.active")?;
        let controller_stopped = matches!(ctrl_active_str, "inactive" | "failed");
        let timer_stopped = matches!(timer_active_str, "inactive" | "failed");
        let controller_active = matches!(ctrl_active_str, "active" | "activating" | "reloading");
        let timer_active = matches!(timer_active_str, "active" | "activating" | "reloading");
        let controller_pid = ctrl["pid"].as_u64().filter(|p| *p > 0);
        Ok(ManagedServiceStatus {
            managed_installed: true,
            controller_active,
            controller_stopped,
            controller_pid,
            controller_invocation_id: invocation_id,
            timer_active,
            timer_stopped,
        })
    }
}

impl SwitchServiceOps for RealSwitchServiceOps {
    fn probe_installed_profile_aware(&self, home: &Path, target: &str) -> bool {
        if target == DEFAULT_PROFILE {
            return true;
        }
        let current_bin = home.join(".local/share/agmi/releases/current/agmi");
        if !current_bin.exists() {
            return true;
        }
        target_binary_profile_aware(&current_bin)
    }

    fn observe_status(&self, home: &Path) -> Result<ManagedServiceStatus> {
        #[cfg(target_os = "linux")]
        {
            if !home.join(".local/share/agmi/releases/current").exists() {
                return Ok(ManagedServiceStatus {
                    managed_installed: false,
                    controller_active: false,
                    controller_stopped: true,
                    controller_pid: None,
                    controller_invocation_id: None,
                    timer_active: false,
                    timer_stopped: true,
                });
            }
            let status_out = crate::installer::run(&["service".into(), "status".into()], false)?;
            let inv = Self::systemd_unit_invocation_id("agmi.service")?;
            Self::parse_manager_status(&status_out, inv)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = home;
            Ok(ManagedServiceStatus {
                managed_installed: false,
                controller_active: false,
                controller_stopped: true,
                controller_pid: None,
                controller_invocation_id: None,
                timer_active: false,
                timer_stopped: true,
            })
        }
    }

    fn stop_units(&self, home: &Path) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            if home.join(".local/share/agmi/releases/current").exists() {
                let _ = crate::installer::run(&["service".into(), "stop".into()], false)?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = home;
            Ok(())
        }
    }

    fn verify_source_writer_free(&self, source_cfg: Option<&Config>) -> Result<bool> {
        let Some(cfg) = source_cfg else {
            return Ok(true);
        };
        if crate::store::Store::read_only(cfg)?.is_none() {
            return Ok(true);
        }
        // Probe the exclusive OS writer lock without leaving it held.
        match crate::store::AccountLock::stopped(cfg) {
            Ok(_guard) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    fn start_units(&self, home: &Path, controller: bool, timer: bool) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            if !home.join(".local/share/agmi/releases/current").exists() {
                return Ok(());
            }
            match (controller, timer) {
                (true, true) => {
                    let _ = crate::installer::run(&["service".into(), "start".into()], false)?;
                }
                (true, false) => {
                    Self::start_single_unit("agmi.service")?;
                }
                (false, true) => {
                    Self::start_single_unit("agmi-health.timer")?;
                }
                (false, false) => {}
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (home, controller, timer);
            Ok(())
        }
    }

    fn verify_target_running(
        &self,
        home: &Path,
        target_cfg: &Config,
        controller_expected: bool,
        timer_expected: bool,
        prior_invocation_id: Option<&str>,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            if !home.join(".local/share/agmi/releases/current").exists() {
                return Ok(());
            }
            let attempts = if controller_expected { 50 } else { 1 };
            let mut last_err = None;
            for attempt in 0..attempts {
                let st = self.observe_status(home)?;
                if !controller_expected {
                    ensure!(
                        st.controller_stopped && st.controller_pid.is_none(),
                        "controller is unexpectedly active after stopped profile switch"
                    );
                    if timer_expected {
                        ensure!(st.timer_active, "health timer failed to restore");
                    } else {
                        ensure!(st.timer_stopped, "health timer is unexpectedly active");
                    }
                    return Ok(());
                }
                let check: Result<()> = (|| {
                    ensure!(st.controller_active, "target controller is not active");
                    if timer_expected {
                        ensure!(st.timer_active, "health timer is not active");
                    } else {
                        ensure!(st.timer_stopped, "health timer should remain stopped");
                    }
                    let pid = st
                        .controller_pid
                        .filter(|p| *p > 0)
                        .context("target controller has no MainPID")?;
                    let inv = st
                        .controller_invocation_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .context("target controller has no InvocationID")?;
                    if let Some(prior) = prior_invocation_id {
                        ensure!(
                            inv != prior,
                            "controller InvocationID did not change across profile switch"
                        );
                    }
                    // Prove the new controller attached writer authority to the TARGET profile's journal.
                    let evidence = crate::runtime::status_evidence(target_cfg)?;
                    let proc_info = &evidence["effective_runtime"]["policy"]["process"];
                    ensure!(
                        proc_info["pid"].as_u64() == Some(pid)
                            && proc_info["invocation_id"].as_str() == Some(inv),
                        "target journal writer identity does not match restored controller MainPID/InvocationID"
                    );
                    Ok(())
                })();
                match check {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        last_err = Some(err);
                        if attempt + 1 < attempts {
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("target runtime verification failed")))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                home,
                target_cfg,
                controller_expected,
                timer_expected,
                prior_invocation_id,
            );
            Ok(())
        }
    }
}

/// Fault-injection hook used strictly by unit tests to verify crash recovery at every
/// durable transaction phase.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestSwitchFault {
    Prepared,
    DrainingWrite,
    QuiescedWrite,
    ActiveTargetPublish,
    SelectedWrite,
    RestoringWrite,
}

fn is_control_conflict_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("update restoration control conflict")
        || msg.contains("database identity conflict")
}

fn is_control_generation_conflict(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("update restoration control conflict")
}

fn validate_target_snapshot(
    tx: &SwitchTransaction,
    snap: &JournalSnapshot,
    code: &'static str,
) -> Result<()> {
    match &snap.state {
        JournalState::Absent | JournalState::Initialized => {}
        JournalState::Invalid(_) | JournalState::Unavailable(_) => {
            return Err(LifecycleError {
                code,
                message: "Target profile journal is invalid or unavailable during switch.",
            }
            .into());
        }
    }
    if let Some(expected_db_id) = tx.target_database_id.as_deref()
        && snap.database_id.as_deref() != Some(expected_db_id)
    {
        return Err(LifecycleError {
            code,
            message: "Target profile journal authority identity changed during switch.",
        }
        .into());
    }
    Ok(())
}

fn validate_target_config_revision(
    tx: &SwitchTransaction,
    target_cfg_path: &Path,
    code: &'static str,
) -> Result<()> {
    let live_cfg = Config::load(target_cfg_path).map_err(|_| LifecycleError {
        code,
        message: "Target profile configuration became unreadable during switch.",
    })?;
    live_cfg.validate().map_err(|_| LifecycleError {
        code,
        message: "Target profile configuration became invalid during switch.",
    })?;
    let live_revision = live_cfg.revision()?;
    ensure!(
        live_revision == tx.target_revision,
        LifecycleError {
            code,
            message: "Target profile configuration changed during switch; refusing to proceed with stale authorization.",
        }
    );
    Ok(())
}

/// Execute the formally gated 7-phase single-active profile switch transaction.
pub async fn switch_in_home(home: &Path, opts: SwitchOptions<'_>) -> Result<Value> {
    switch_in_home_with_ops(home, opts, &RealSwitchServiceOps, None).await
}

async fn switch_in_home_with_ops(
    home: &Path,
    opts: SwitchOptions<'_>,
    ops: &dyn SwitchServiceOps,
    #[cfg_attr(not(test), allow(unused_variables))] fault: Option<usize>,
) -> Result<Value> {
    ensure!(
        is_valid_profile_selector(opts.target),
        LifecycleError {
            code: "profile_invalid_name",
            message: "Invalid target profile name.",
        }
    );

    // Dry-run is strictly read-only: NEVER create directories or lock files.
    let _switch_lock = if opts.dry_run {
        None
    } else {
        Some(SwitchLockGuard::acquire(home)?)
    };

    let update_pending = update_state_pending_in_home(home)?;
    let active_res = active_target_in_home(home);
    let mut existing_tx = read_switch_transaction_in_home(home)?;

    let target_cfg_path = profile_config_in_home(home, opts.target)?;
    ensure!(
        target_cfg_path.exists(),
        LifecycleError {
            code: "profile_not_found",
            message: "Target profile configuration does not exist.",
        }
    );
    let target_cfg = Config::load(&target_cfg_path).context("cannot load target profile config")?;
    target_cfg
        .validate()
        .context("target profile config invalid")?;
    verify_disjoint_in_home(home, opts.target, &target_cfg_path, &target_cfg)?;

    let target_revision = target_cfg.revision()?;
    let mut target_snap = load_journal_snapshot_detailed(&target_cfg);
    if matches!(
        target_snap.state,
        JournalState::Unavailable(_) | JournalState::Invalid(_)
    ) {
        return Err(LifecycleError {
            code: "profile_journal_unavailable",
            message: "Target profile journal is unreadable or invalid; refusing profile switch.",
        }
        .into());
    }
    let target_originally_paused = target_snap.paused.unwrap_or(true);

    // Already-active fast path: honor explicit `--resume` consistently via
    // guarded initialization + conditional CAS resume rather than silently skipping it.
    if let Ok(active) = &active_res
        && active.profile == opts.target
        && existing_tx.is_none()
    {
        let mut target_resumed = false;
        let mut target_resume_superseded = false;
        if opts.explicit_resume && !opts.dry_run {
            let (db_id, expected_gen, expected_paused) = match (
                target_snap.database_id.clone(),
                target_snap.control_generation,
                target_snap.paused,
            ) {
                (Some(id), Some(generation), Some(p)) => (id, generation, p),
                _ => crate::runtime::init_control_store(&target_cfg)?,
            };
            if expected_paused {
                match crate::runtime::restore_update_pause(
                    &target_cfg,
                    &db_id,
                    expected_gen,
                    true,
                    false,
                ) {
                    Ok(ev_res) => {
                        target_resumed = ev_res["paused"] == false;
                    }
                    Err(err) if is_control_conflict_error(&err) => {
                        target_resume_superseded = true;
                    }
                    Err(err) => return Err(err),
                }
            }
            target_snap = load_journal_snapshot_detailed(&target_cfg);
        }
        return Ok(json!({
            "status": "already_active",
            "profile": active.profile,
            "active_profile": active.profile,
            "current": active.profile,
            "proposed": opts.target,
            "selection_generation": active.selection_generation,
            "dry_run": opts.dry_run,
            "target_resumed": target_resumed,
            "target_resume_superseded": target_resume_superseded,
            "target_paused": target_snap.paused.unwrap_or(true),
        }));
    }

    let source_name = existing_tx
        .as_ref()
        .map(|tx| tx.source.clone())
        .or_else(|| active_res.as_ref().ok().map(|a| a.profile.clone()))
        .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    let source_cfg_path = profile_config_in_home(home, &source_name)?;
    let source_cfg = source_cfg_path
        .exists()
        .then(|| Config::load(&source_cfg_path))
        .transpose()?;
    let source_revision = source_cfg.as_ref().map(Config::revision).transpose()?;
    let source_snap = match source_cfg.as_ref() {
        Some(cfg) => {
            let snap = load_journal_snapshot_detailed(cfg);
            if matches!(
                snap.state,
                JournalState::Unavailable(_) | JournalState::Invalid(_)
            ) {
                return Err(LifecycleError {
                    code: "profile_journal_unavailable",
                    message: "Source profile journal is unreadable or invalid; refusing profile switch.",
                }
                .into());
            }
            snap
        }
        None => JournalSnapshot {
            state: JournalState::Absent,
            database_id: None,
            paused: None,
            control_generation: None,
        },
    };

    // Reconcile the `(Quiesced, Target)` crash window: active-target publication
    // with `planned_generation` is the monotonic commit point, so roll forward to `selected`.
    if let (Some(tx), Ok(active)) = (existing_tx.as_mut(), &active_res) {
        ensure!(
            tx.target == opts.target,
            LifecycleError {
                code: "profile_switch_conflict",
                message: "An interrupted switch transaction targets a different profile; finish or recover that switch first.",
            }
        );
        if tx.phase == "quiesced"
            && active.profile == opts.target
            && active.selection_generation == tx.effective_planned_generation()
        {
            tx.phase = "selected".into();
            tx.updated_at = now_unix_seconds();
            if !opts.dry_run {
                write_switch_transaction_in_home(home, tx)?;
            }
        }
    }

    let initial_selected = match &active_res {
        Err(_) => SelectedProfile::Corrupt,
        Ok(active) if active.profile == source_name => SelectedProfile::Source,
        Ok(active) if active.profile == opts.target => SelectedProfile::Target,
        Ok(_) => SelectedProfile::Foreign,
    };

    // Probe actual installed release capability under the installer lease.
    let target_profile_aware = ops.probe_installed_profile_aware(home, opts.target);

    // Derive real authority, pause, and intent evidence from live observations.
    let compute_evidence = |tx_opt: Option<&SwitchTransaction>,
                            src_snap: &JournalSnapshot,
                            tgt_snap: &JournalSnapshot,
                            drain_verified: bool,
                            stopped_verified: bool,
                            target_running_verified: bool|
     -> SwitchEvidence {
        let source_authority_matches = tx_opt.is_none_or(|tx| {
            tx.source_database_id == src_snap.database_id && tx.source_revision == source_revision
        });
        let target_valid = matches!(
            tgt_snap.state,
            JournalState::Absent | JournalState::Initialized
        );
        let target_authority_matches = target_valid
            && tx_opt.is_none_or(|tx| {
                let db_ok = tx.target_database_id.is_none()
                    || tx.target_database_id == tgt_snap.database_id;
                db_ok && tx.target_revision == target_revision
            });
        let source_pause_matches = tx_opt.is_none_or(|tx| {
            match (
                tx.source_control_generation,
                tx.source_post_pause_generation,
                src_snap.control_generation,
            ) {
                (None, _, None) => true,
                (_, Some(post_gen), Some(live_gen)) => live_gen == post_gen,
                (Some(pre_gen), None, Some(live_gen)) => live_gen == pre_gen,
                _ => false,
            }
        });
        let target_intent_matches = tx_opt.is_none_or(|tx| {
            if tx.target_database_id.is_none() {
                return true;
            }
            let same_before = tx.target_control_generation == tgt_snap.control_generation
                && tx.target_paused_before == tgt_snap.paused;
            let already_resumed = tx.explicit_resume
                && tgt_snap.paused == Some(false)
                && tx.target_control_generation.is_some_and(|g| {
                    tgt_snap.control_generation == Some(g)
                        || tgt_snap.control_generation == Some(g + 1)
                });
            same_before || already_resumed
        });
        SwitchEvidence {
            lease_held: true,
            source_authority_matches,
            target_authority_matches,
            target_valid,
            drain_verified,
            stopped_verified,
            source_pause_matches,
            target_intent_matches,
            target_running_verified,
            target_profile_aware,
        }
    };

    // Dry-run preview: read-only kernel check and explicit `dry_run`/`current`/`proposed`.
    if opts.dry_run {
        let initial_phase = match &existing_tx {
            None => Phase::None,
            Some(tx) => tx.kernel_phase()?,
        };
        let ev = compute_evidence(
            existing_tx.as_ref(),
            &source_snap,
            &target_snap,
            matches!(initial_phase, Phase::Draining | Phase::Quiesced),
            matches!(initial_phase, Phase::Quiesced),
            matches!(initial_phase, Phase::Restoring),
        );
        let st = SwitchState {
            phase: initial_phase,
            selected: initial_selected,
            cancelled: existing_tx.as_ref().is_some_and(|tx| tx.cancelled),
            target_originally_paused,
            explicit_resume: opts.explicit_resume,
            update_pending,
        };
        let first_action = kernel::next_action(st, &ev);
        ensure!(
            first_action != SwitchAction::Hold,
            LifecycleError {
                code: "profile_switch_fenced",
                message: "Profile switch refused by decision kernel (pending update, profile-unaware release, foreign/corrupt selection, or authority mismatch).",
            }
        );
        let active = active_res?;
        return Ok(json!({
            "status": "dry_run",
            "dry_run": true,
            "current": active.profile,
            "proposed": opts.target,
            "active_profile": active.profile,
            "source": source_name,
            "target": opts.target,
            "selection_generation": active.selection_generation,
            "explicit_resume": opts.explicit_resume,
            "source_paused_before": source_snap.paused,
            "target_paused_before": target_snap.paused,
            "planned_first_action": format!("{first_action:?}"),
            "default_left_paused_for_n_minus_1_safety": source_name == DEFAULT_PROFILE,
        }));
    }

    let active = active_res?;
    let planned_generation = active
        .selection_generation
        .checked_add(1)
        .context("profile selection generation overflow")?;

    // Check fresh-start authorization before persisting a brand-new transaction.
    if existing_tx.is_none() {
        let ev = compute_evidence(None, &source_snap, &target_snap, false, false, false);
        let st = SwitchState {
            phase: Phase::None,
            selected: initial_selected,
            cancelled: false,
            target_originally_paused,
            explicit_resume: opts.explicit_resume,
            update_pending,
        };
        let first = kernel::next_action(st, &ev);
        ensure!(
            first == SwitchAction::Prepare,
            LifecycleError {
                code: "profile_switch_fenced",
                message: "Profile switch refused by decision kernel (pending update, profile-unaware installed release, foreign/corrupt selection, or authority mismatch).",
            }
        );
    }

    let mut tx = existing_tx.unwrap_or(SwitchTransaction {
        schema: SWITCH_STATE_SCHEMA,
        phase: "prepared".into(),
        source: source_name.clone(),
        target: opts.target.to_owned(),
        source_revision: source_revision.clone(),
        target_revision: target_revision.clone(),
        source_database_id: source_snap.database_id.clone(),
        source_control_generation: source_snap.control_generation,
        source_post_pause_generation: None,
        target_database_id: target_snap.database_id.clone(),
        target_control_generation: target_snap.control_generation,
        source_paused_before: source_snap.paused,
        target_paused_before: target_snap.paused,
        source_pause_owned: false,
        controller_was_active: false,
        timer_was_active: false,
        prior_invocation_id: None,
        service_intent_captured: false,
        explicit_resume: opts.explicit_resume,
        target_resume_superseded: false,
        cancelled: false,
        selection_generation_before: active.selection_generation,
        planned_generation,
        updated_at: now_unix_seconds(),
    });

    // If a fresh transaction was just initialized, persist `prepared`.
    if tx.phase == "prepared" && read_switch_transaction_in_home(home)?.is_none() {
        write_switch_transaction_in_home(home, &tx)?;
        #[cfg(test)]
        if fault == Some(TestSwitchFault::Prepared as usize) {
            bail!("injected fault: after prepared");
        }
    }

    let mut selected_now = initial_selected;
    let mut source_snap_now = source_snap;
    let mut target_snap_now = target_snap;

    // Cancelled pre-commit recovery path: uses `may_restore_source_pause` with the
    // real `tx.source_pause_owned` flag and conditional generation-checked restoration.
    if tx.cancelled {
        let ev = compute_evidence(
            Some(&tx),
            &source_snap_now,
            &target_snap_now,
            false,
            false,
            false,
        );
        let st = SwitchState {
            phase: tx.kernel_phase()?,
            selected: selected_now,
            cancelled: true,
            target_originally_paused,
            explicit_resume: tx.explicit_resume,
            update_pending: update_state_pending_in_home(home)?,
        };
        ensure!(
            kernel::next_action(st, &ev) == SwitchAction::RecoverSource,
            LifecycleError {
                code: "profile_switch_fenced",
                message: "Cancelled profile switch cannot be safely rolled back automatically.",
            }
        );
        let mut source_restored = false;
        if kernel::may_restore_source_pause(st, &ev, tx.source_pause_owned)
            && source_name != DEFAULT_PROFILE
            && let (Some(src_cfg), Some(db_id), Some(post_gen)) = (
                source_cfg.as_ref(),
                tx.source_database_id.as_deref(),
                tx.source_post_pause_generation,
            )
        {
            match crate::runtime::restore_update_pause(src_cfg, db_id, post_gen, true, false) {
                Ok(res) => source_restored = res["paused"] == false,
                Err(err) if is_control_conflict_error(&err) => source_restored = false,
                Err(err) => return Err(err),
            }
        }
        remove_switch_transaction_in_home(home)?;
        return Ok(json!({
            "status": "cancelled_recovered",
            "active_profile": source_name,
            "source_pause_restored": source_restored,
            "selection_generation": active.selection_generation,
        }));
    }

    // Helper: detect if a newer operator control change on target changed its
    // control generation or paused state (with or without `--resume`), syncing
    // the transaction's expected target snapshot so Phase 5 preserves the newer
    // operator pause rather than stranding selection. Callers MUST validate the
    // snapshot with `validate_target_snapshot` first so invalid/unavailable
    // observations or mismatched database IDs are never accepted as supersession.
    let check_target_supersede =
        |tx: &mut SwitchTransaction, live: &JournalSnapshot, already_selected: bool| -> bool {
            if !matches!(live.state, JournalState::Absent | JournalState::Initialized) {
                return false;
            }
            let changed = match tx.target_database_id.as_deref() {
                Some(expected_id) => {
                    if live.database_id.as_deref() != Some(expected_id) {
                        return false;
                    }
                    live.control_generation != tx.target_control_generation
                        || live.paused != tx.target_paused_before
                }
                None => live.database_id.is_some(),
            };
            if !changed {
                return false;
            }
            if tx.explicit_resume {
                let own_resume_completed = already_selected
                    && live.paused == Some(false)
                    && tx.target_control_generation.is_some_and(|g| {
                        live.control_generation == Some(g) || live.control_generation == Some(g + 1)
                    });
                if own_resume_completed {
                    return false;
                }
                tx.target_resume_superseded = true;
                tx.explicit_resume = false;
            }
            if tx.target_database_id.is_none() {
                tx.target_database_id = live.database_id.clone();
            }
            tx.target_control_generation = live.control_generation;
            tx.target_paused_before = live.paused;
            true
        };

    // Phase 2 runs strictly before acquiring the post-drain installer lease so
    // `pause_with_drain`'s internal `guard_managed_mutation` never self-deadlocks.
    let mut drain_verified = false;
    let mut stopped_verified = false;
    if selected_now == SelectedProfile::Source {
        // Phase 2: Prepared -> Draining, OR replay unfinished Draining on retry.
        let phase_now = tx.kernel_phase()?;
        if matches!(phase_now, Phase::Prepared | Phase::Draining) {
            if phase_now == Phase::Prepared {
                let ev = compute_evidence(
                    Some(&tx),
                    &source_snap_now,
                    &target_snap_now,
                    false,
                    false,
                    false,
                );
                let st = SwitchState {
                    phase: Phase::Prepared,
                    selected: selected_now,
                    cancelled: tx.cancelled,
                    target_originally_paused,
                    explicit_resume: tx.explicit_resume,
                    update_pending: update_state_pending_in_home(home)?,
                };
                ensure!(
                    kernel::next_action(st, &ev) == SwitchAction::DrainSource,
                    LifecycleError {
                        code: "profile_switch_fenced",
                        message: "Decision kernel refused draining source profile.",
                    }
                );
                tx.phase = "draining".into();
                tx.updated_at = now_unix_seconds();
                write_switch_transaction_in_home(home, &tx)?;
                #[cfg(test)]
                if fault == Some(TestSwitchFault::DrainingWrite as usize) {
                    bail!("injected fault: after draining write");
                }
            }

            // Execute/replay idempotent drain on source without holding the installer lease
            // (so `pause_with_drain`'s internal `guard_managed_mutation` never deadlocks)
            // and without re-incrementing `control.generation` if the pause already committed.
            if let Some(src_cfg) = source_cfg.as_ref()
                && crate::store::Store::read_only(src_cfg)?.is_some()
            {
                let drain_report = if source_snap_now.paused == Some(true) {
                    crate::runtime::wait_paused_drain(&source_cfg_path, opts.drain_seconds).await?
                } else {
                    crate::runtime::pause_with_drain(&source_cfg_path, opts.drain_seconds).await?
                };
                let drained = drain_report["drained"].as_bool().unwrap_or(false);
                ensure!(
                    drained,
                    LifecycleError {
                        code: "profile_switch_drain_failed",
                        message: "Source profile did not drain cleanly within the drain budget; active selection was NOT changed.",
                    }
                );
                source_snap_now = load_journal_snapshot_detailed(src_cfg);
                if tx.source_paused_before == Some(false) {
                    tx.source_pause_owned = true;
                }
                tx.source_post_pause_generation = source_snap_now.control_generation;
                tx.updated_at = now_unix_seconds();
                write_switch_transaction_in_home(home, &tx)?;
            }
            drain_verified = true;
        } else if phase_now == Phase::Quiesced {
            // Re-observe source pause state on retry of pre-commit `Quiesced`.
            if let Some(src_cfg) = source_cfg.as_ref() {
                source_snap_now = load_journal_snapshot_detailed(src_cfg);
                ensure!(
                    source_snap_now.paused != Some(false),
                    LifecycleError {
                        code: "profile_switch_fenced",
                        message: "Source profile was resumed concurrently during quiesce; refusing commit.",
                    }
                );
            }
            drain_verified = true;
        }
    }

    // Acquire the installer lease AFTER `pause_with_drain` completes (avoiding self-deadlock)
    // and hold it continuously across quiesce, installed-release capability verification,
    // atomic active-target commit, service restoration, and final verification (including
    // crash-resumed post-commit phases).
    #[cfg(unix)]
    let _post_drain_install_lease = {
        let releases = home.join(".local/share/agmi/releases");
        if releases.is_dir() {
            Some(crate::lifecycle::update_state::Lease::acquire_or_reuse(
                &releases,
            )?)
        } else {
            None
        }
    };

    // Phases 3-4 run strictly before selection crosses to Target (monotonic forward recovery!).
    if selected_now == SelectedProfile::Source {
        let target_profile_aware_under_lease = ops.probe_installed_profile_aware(home, opts.target);
        ensure!(
            target_profile_aware_under_lease,
            LifecycleError {
                code: "profile_switch_fenced",
                message: "Installed release is profile-unaware; refusing named profile switch.",
            }
        );

        // Phase 3: Draining -> Quiesced, OR replay unfinished Quiesced on retry.
        let phase_now = tx.kernel_phase()?;
        if phase_now == Phase::Draining {
            let ev = compute_evidence(
                Some(&tx),
                &source_snap_now,
                &target_snap_now,
                drain_verified,
                false,
                false,
            );
            let st = SwitchState {
                phase: Phase::Draining,
                selected: selected_now,
                cancelled: tx.cancelled,
                target_originally_paused,
                explicit_resume: tx.explicit_resume,
                update_pending: update_state_pending_in_home(home)?,
            };
            ensure!(
                kernel::next_action(st, &ev) == SwitchAction::QuiesceSource,
                LifecycleError {
                    code: "profile_switch_fenced",
                    message: "Decision kernel refused quiescing source profile.",
                }
            );
            // Capture independent controller & timer intent BEFORE stopping.
            if !tx.service_intent_captured {
                let st_svc = ops.observe_status(home)?;
                tx.controller_was_active = st_svc.controller_active;
                tx.timer_was_active = st_svc.timer_active;
                tx.prior_invocation_id = st_svc.controller_invocation_id;
                tx.service_intent_captured = true;
            }
            tx.phase = "quiesced".into();
            tx.updated_at = now_unix_seconds();
            write_switch_transaction_in_home(home, &tx)?;
            #[cfg(test)]
            if fault == Some(TestSwitchFault::QuiescedWrite as usize) {
                bail!("injected fault: after quiesced write");
            }
        }

        // Observe/replay managed stop and REQUIRE affirmative quiescence evidence.
        let mut svc_status = ops.observe_status(home)?;
        if !tx.service_intent_captured {
            tx.controller_was_active = svc_status.controller_active;
            tx.timer_was_active = svc_status.timer_active;
            tx.prior_invocation_id = svc_status.controller_invocation_id.clone();
            tx.service_intent_captured = true;
            tx.updated_at = now_unix_seconds();
            write_switch_transaction_in_home(home, &tx)?;
        }
        if svc_status.managed_installed
            && (!svc_status.controller_stopped || !svc_status.timer_stopped)
        {
            ops.stop_units(home)?;
            svc_status = ops.observe_status(home)?;
        }
        ensure!(
            svc_status.controller_stopped
                && svc_status.controller_pid.is_none()
                && svc_status.timer_stopped,
            LifecycleError {
                code: "profile_switch_quiesce_failed",
                message: "Managed controller or health timer remained active after stop; active selection was NOT changed.",
            }
        );
        ensure!(
            ops.verify_source_writer_free(source_cfg.as_ref())?,
            LifecycleError {
                code: "profile_switch_quiesce_failed",
                message: "Source profile writer authority is still held; active selection was NOT changed.",
            }
        );
        stopped_verified = true;

        // Re-read source snapshot AFTER acquiring the post-drain installer lease and verifying
        // source quiescence so any concurrent `agmi resume` between drain and lease acquisition
        // fails closed rather than leaving a switched-away source unpaused.
        if let Some(src_cfg) = source_cfg.as_ref() {
            source_snap_now = load_journal_snapshot_detailed(src_cfg);
            let source_valid = matches!(
                source_snap_now.state,
                JournalState::Absent | JournalState::Initialized
            );
            let expected_gen = tx
                .source_post_pause_generation
                .or(tx.source_control_generation);
            ensure!(
                source_valid
                    && source_snap_now.paused != Some(false)
                    && source_snap_now.database_id == tx.source_database_id
                    && source_snap_now.control_generation == expected_gen,
                LifecycleError {
                    code: "profile_switch_commit_refused",
                    message: "Source profile authority or pause state changed after drain; refusing selection commit.",
                }
            );
        }

        // Re-read and validate target config revision and journal snapshot before commit so
        // concurrent config edits, invalid observations, or authority mismatches fail closed.
        validate_target_config_revision(&tx, &target_cfg_path, "profile_switch_commit_refused")?;
        target_snap_now = load_journal_snapshot_detailed(&target_cfg);
        validate_target_snapshot(&tx, &target_snap_now, "profile_switch_commit_refused")?;
        if check_target_supersede(&mut tx, &target_snap_now, false) {
            tx.updated_at = now_unix_seconds();
            write_switch_transaction_in_home(home, &tx)?;
        }

        // Phase 4: CommitSelection (atomic active-target publication).
        let ev_commit = compute_evidence(
            Some(&tx),
            &source_snap_now,
            &target_snap_now,
            drain_verified,
            stopped_verified,
            false,
        );
        let st_commit = SwitchState {
            phase: tx.kernel_phase()?,
            selected: selected_now,
            cancelled: tx.cancelled,
            target_originally_paused,
            explicit_resume: tx.explicit_resume,
            update_pending: update_state_pending_in_home(home)?,
        };
        ensure!(
            kernel::next_action(st_commit, &ev_commit) == SwitchAction::CommitSelection,
            LifecycleError {
                code: "profile_switch_commit_refused",
                message: "Decision kernel refused selection commit.",
            }
        );
        let next_gen = tx.effective_planned_generation();
        write_active_target_in_home(
            home,
            &ActiveTargetRecord {
                schema: ACTIVE_TARGET_SCHEMA,
                profile: opts.target.to_owned(),
                selection_generation: next_gen,
                updated_at: now_unix_seconds(),
            },
        )?;
        #[cfg(test)]
        if fault == Some(TestSwitchFault::ActiveTargetPublish as usize) {
            bail!("injected fault: after active target publish");
        }
        selected_now = SelectedProfile::Target;
        tx.phase = "selected".into();
        tx.updated_at = now_unix_seconds();
        write_switch_transaction_in_home(home, &tx)?;
        #[cfg(test)]
        if fault == Some(TestSwitchFault::SelectedWrite as usize) {
            bail!("injected fault: after selected write");
        }
    }

    // Phase 5: Selected -> Restoring (post-commit monotonic forward).
    // Note: ALL switched-away sources intentionally remain paused after commit.
    // Participation is restored only via explicit `--resume` on a subsequent switch or `agmi resume`.
    let mut target_resumed = false;
    if tx.kernel_phase()? == Phase::Selected {
        validate_target_config_revision(&tx, &target_cfg_path, "profile_switch_restore_refused")?;
        target_snap_now = load_journal_snapshot_detailed(&target_cfg);
        validate_target_snapshot(&tx, &target_snap_now, "profile_switch_restore_refused")?;
        if check_target_supersede(&mut tx, &target_snap_now, true) {
            tx.updated_at = now_unix_seconds();
            write_switch_transaction_in_home(home, &tx)?;
        }
        let ev_restore = compute_evidence(
            Some(&tx),
            &source_snap_now,
            &target_snap_now,
            drain_verified,
            stopped_verified,
            false,
        );
        let st_restore = SwitchState {
            phase: Phase::Selected,
            selected: selected_now,
            cancelled: tx.cancelled,
            target_originally_paused,
            explicit_resume: tx.explicit_resume,
            update_pending: update_state_pending_in_home(home)?,
        };
        ensure!(
            kernel::next_action(st_restore, &ev_restore) == SwitchAction::RestoreSourceAndTarget,
            LifecycleError {
                code: "profile_switch_restore_refused",
                message: "Decision kernel refused post-selection restoration.",
            }
        );

        // Target resume is strictly opt-in via `--resume`, gated by `may_resume_target`,
        // initializes fresh journals if absent, and uses conditional CAS.
        if kernel::may_resume_target(st_restore, &ev_restore) {
            let (db_id, expected_gen, expected_paused) = match (
                tx.target_database_id.clone(),
                tx.target_control_generation,
                tx.target_paused_before,
            ) {
                (Some(id), Some(generation), Some(p)) => (id, generation, p),
                _ => {
                    let (id, generation, p) = crate::runtime::init_control_store(&target_cfg)?;
                    tx.target_database_id = Some(id.clone());
                    tx.target_control_generation = Some(generation);
                    tx.target_paused_before = Some(p);
                    tx.updated_at = now_unix_seconds();
                    write_switch_transaction_in_home(home, &tx)?;
                    (id, generation, p)
                }
            };
            if expected_paused {
                match crate::runtime::restore_update_pause(
                    &target_cfg,
                    &db_id,
                    expected_gen,
                    true,
                    false,
                ) {
                    Ok(ev_res) => {
                        target_resumed = ev_res["paused"] == false;
                    }
                    Err(err) if is_control_generation_conflict(&err) => {
                        // Newer concurrent operator control mutation wins (never DB identity conflict).
                        tx.target_resume_superseded = true;
                        tx.explicit_resume = false;
                        target_resumed = false;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        tx.phase = "restoring".into();
        tx.updated_at = now_unix_seconds();
        write_switch_transaction_in_home(home, &tx)?;
        #[cfg(test)]
        if fault == Some(TestSwitchFault::RestoringWrite as usize) {
            bail!("injected fault: after restoring write");
        }
    }

    // Re-validate target config revision and journal authority before starting managed services
    // (essential on crash-resumed `restoring` re-entry, which bypasses Phase 5).
    validate_target_config_revision(&tx, &target_cfg_path, "profile_switch_restore_refused")?;
    target_snap_now = load_journal_snapshot_detailed(&target_cfg);
    validate_target_snapshot(&tx, &target_snap_now, "profile_switch_restore_refused")?;

    // Phase 6-7: Restoring -> VerifyAndFinish (replays managed service start & verifies
    // new InvocationID + target journal writer PID on both initial run and retry).
    if tx.controller_was_active || tx.timer_was_active {
        let cur = ops.observe_status(home)?;
        let need_ctrl = tx.controller_was_active && !cur.controller_active;
        let need_timer = tx.timer_was_active && !cur.timer_active;
        if need_ctrl || need_timer {
            ops.start_units(home, need_ctrl, need_timer)?;
        }
    }
    ops.verify_target_running(
        home,
        &target_cfg,
        tx.controller_was_active,
        tx.timer_was_active,
        tx.prior_invocation_id.as_deref(),
    )?;
    let target_running_verified = true;

    validate_target_config_revision(&tx, &target_cfg_path, "profile_switch_verify_failed")?;
    target_snap_now = load_journal_snapshot_detailed(&target_cfg);
    validate_target_snapshot(&tx, &target_snap_now, "profile_switch_verify_failed")?;
    let ev_finish = compute_evidence(
        Some(&tx),
        &source_snap_now,
        &target_snap_now,
        drain_verified,
        stopped_verified,
        target_running_verified,
    );
    let st_finish = SwitchState {
        phase: tx.kernel_phase()?,
        selected: selected_now,
        cancelled: tx.cancelled,
        target_originally_paused,
        explicit_resume: tx.explicit_resume,
        update_pending: update_state_pending_in_home(home)?,
    };
    ensure!(
        kernel::next_action(st_finish, &ev_finish) == SwitchAction::VerifyAndFinish,
        LifecycleError {
            code: "profile_switch_verify_failed",
            message: "Decision kernel refused final verification of profile switch.",
        }
    );
    let final_active = active_target_in_home(home)?;
    ensure!(
        final_active.profile == opts.target
            && final_active.selection_generation == tx.effective_planned_generation(),
        LifecycleError {
            code: "profile_switch_verify_failed",
            message: "Active target verification failed after switch.",
        }
    );
    remove_switch_transaction_in_home(home)?;

    let target_paused_after = target_snap_now.paused.unwrap_or(true);
    if !target_resumed && tx.explicit_resume && !tx.target_resume_superseded && !target_paused_after
    {
        // Retry recovery after resume already applied prior to crash in `restoring`.
        target_resumed = true;
    }

    Ok(json!({
        "status": "switched",
        "dry_run": false,
        "source": source_name,
        "target": opts.target,
        "active_profile": final_active.profile,
        "selection_generation": final_active.selection_generation,
        "target_resumed": target_resumed,
        "target_resume_superseded": tx.target_resume_superseded,
        "target_paused": target_paused_after,
        "default_paused_fence": source_name == DEFAULT_PROFILE,
    }))
}

#[allow(dead_code)]
fn _mode_check(_: Mode) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AnswerLoopConfig, Harness, Mode, SpoolConfig};
    use std::sync::Mutex;

    fn make_cfg(dir: &Path, chain: &str, addr: &str) -> (PathBuf, Config) {
        let cfg_path = dir.join("config.toml");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let key = dir.join("api.key");
        fs::write(&key, "pk_test_profile_key_0123456789abcdef\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut cfg = Config {
            state_dir,
            ..Default::default()
        };
        cfg.network.chain = chain.into();
        cfg.network.address = addr.into();
        cfg.network.credential_file = key;
        cfg.capabilities.answer.mode = Mode::Off;
        cfg.capabilities.judge.mode = Mode::Off;
        cfg.capabilities.mine.mode = Mode::Off;
        fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();
        (cfg_path, cfg)
    }

    #[derive(Default)]
    struct FakeServiceState {
        profile_aware: bool,
        status_error: bool,
        controller_active: bool,
        timer_active: bool,
        pid: Option<u64>,
        invocation_id: Option<String>,
        stop_fails_to_quiesce: bool,
        stop_calls: usize,
        start_calls: Vec<(bool, bool)>,
        writer_free: bool,
        verify_new_invocation_mismatch: bool,
    }

    struct FakeServiceOps(Mutex<FakeServiceState>);

    impl SwitchServiceOps for FakeServiceOps {
        fn probe_installed_profile_aware(&self, _home: &Path, target: &str) -> bool {
            target == DEFAULT_PROFILE || self.0.lock().unwrap().profile_aware
        }

        fn observe_status(&self, _home: &Path) -> Result<ManagedServiceStatus> {
            let s = self.0.lock().unwrap();
            ensure!(!s.status_error, "simulated service status failure");
            Ok(ManagedServiceStatus {
                managed_installed: true,
                controller_active: s.controller_active,
                controller_stopped: !s.controller_active,
                controller_pid: if s.controller_active { s.pid } else { None },
                controller_invocation_id: s.invocation_id.clone(),
                timer_active: s.timer_active,
                timer_stopped: !s.timer_active,
            })
        }

        fn stop_units(&self, _home: &Path) -> Result<()> {
            let mut s = self.0.lock().unwrap();
            s.stop_calls += 1;
            if !s.stop_fails_to_quiesce {
                s.controller_active = false;
                s.timer_active = false;
                s.pid = None;
            }
            Ok(())
        }

        fn verify_source_writer_free(&self, _source_cfg: Option<&Config>) -> Result<bool> {
            Ok(self.0.lock().unwrap().writer_free)
        }

        fn start_units(&self, _home: &Path, controller: bool, timer: bool) -> Result<()> {
            let mut s = self.0.lock().unwrap();
            s.start_calls.push((controller, timer));
            if controller {
                s.controller_active = true;
                s.pid = Some(9999);
                if !s.verify_new_invocation_mismatch {
                    s.invocation_id = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into());
                }
            }
            if timer {
                s.timer_active = true;
            }
            Ok(())
        }

        fn verify_target_running(
            &self,
            _home: &Path,
            _target_cfg: &Config,
            controller_expected: bool,
            timer_expected: bool,
            prior_invocation_id: Option<&str>,
        ) -> Result<()> {
            let s = self.0.lock().unwrap();
            ensure!(
                s.controller_active == controller_expected,
                "controller mismatch"
            );
            ensure!(s.timer_active == timer_expected, "timer mismatch");
            if controller_expected {
                ensure!(s.pid.is_some(), "missing pid");
                if let Some(prior) = prior_invocation_id {
                    ensure!(
                        s.invocation_id.as_deref() != Some(prior),
                        "invocation id did not rotate"
                    );
                }
            }
            Ok(())
        }
    }

    #[test]
    fn profile_name_grammar_is_strict_single_component_ascii() {
        for valid in [
            "alpha",
            "beta-2",
            "gamma_1",
            "a",
            "0123456789abcdef0123456789abcdef",
        ] {
            assert!(is_valid_named_profile(valid), "expected valid: {valid}");
            assert!(is_valid_profile_selector(valid));
        }
        assert!(!is_valid_named_profile("default"));
        assert!(is_valid_profile_selector("default"));
        for invalid in [
            "",
            ".",
            "..",
            ".hidden",
            "-leading",
            "Upper",
            "a/b",
            "a\\b",
            "a b",
            "a.b",
            "0123456789abcdef0123456789abcdefX",
        ] {
            assert!(
                !is_valid_named_profile(invalid),
                "expected invalid: {invalid}"
            );
            assert!(!is_valid_profile_selector(invalid));
        }
    }

    #[test]
    fn active_target_defaults_when_absent_and_fails_closed_when_corrupt() {
        let home = tempfile::tempdir().unwrap();
        let legacy = active_target_in_home(home.path()).unwrap();
        assert_eq!(legacy.profile, "default");
        assert_eq!(legacy.selection_generation, 0);
        assert!(!legacy.record_present);
        assert_eq!(legacy.config_path, default_config_in_home(home.path()));

        // Corrupt record must fail closed, never silently falling back to default.
        let path = active_target_path_in_home(home.path());
        write_control_record_file(&path, b"{not valid json", "corrupt").unwrap();
        assert!(active_target_in_home(home.path()).is_err());

        // Unknown schema version fails closed.
        write_control_record_file(
            &path,
            br#"{"schema":2,"profile":"alpha","selection_generation":1,"updated_at":1}"#,
            "bad-schema",
        )
        .unwrap();
        assert!(active_target_in_home(home.path()).is_err());

        // Valid record selects named profile cleanly.
        write_active_target_in_home(
            home.path(),
            &ActiveTargetRecord {
                schema: 1,
                profile: "alpha".into(),
                selection_generation: 3,
                updated_at: 1_798_000_000,
            },
        )
        .unwrap();
        let active = active_target_in_home(home.path()).unwrap();
        assert_eq!(active.profile, "alpha");
        assert_eq!(active.selection_generation, 3);
        assert!(active.record_present);
        assert_eq!(
            active.config_path,
            home.path()
                .join(".local/share/agmi-profiles/alpha/config.toml")
        );
    }

    fn persistent_test_home() -> tempfile::TempDir {
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join(".cache"))
            .expect("HOME must be set for persistent spool tests");
        fs::create_dir_all(&base).unwrap();
        tempfile::Builder::new()
            .prefix("agmi-profile-unit-")
            .tempdir_in(&base)
            .expect("create persistent profile test dir")
    }

    #[test]
    fn disjointness_rejects_overlapping_state_spool_symmetrically_and_duplicate_account() {
        let home = persistent_test_home();
        let default_dir = home.path().join(".config/agmi");
        fs::create_dir_all(&default_dir).unwrap();
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (_, mut default_cfg) = make_cfg(&default_dir, "test-chain", &addr_a);
        default_cfg.state_dir = home.path().join(".local/share/agmi");
        default_cfg.capabilities.answer.model.harness = Harness::Spool;
        default_cfg.capabilities.answer.model.executable = PathBuf::new();
        default_cfg.capabilities.answer.model.spool = Some(SpoolConfig {
            dir: home.path().join("shared-spool"),
            ..SpoolConfig::default()
        });
        fs::create_dir_all(&default_cfg.state_dir).unwrap();
        fs::write(
            default_config_in_home(home.path()),
            toml::to_string_pretty(&default_cfg).unwrap(),
        )
        .unwrap();

        let pdir = profile_dir_in_home(home.path(), "alpha").unwrap();
        fs::create_dir_all(&pdir).unwrap();
        let (p_cfg_path, mut p_cfg) = make_cfg(&pdir, "test-chain", &addr_b);

        // Distinct sibling layout + distinct account succeeds.
        verify_disjoint_in_home(home.path(), "alpha", &p_cfg_path, &p_cfg).unwrap();

        // Duplicate account fails closed.
        p_cfg.network.address = addr_a;
        assert!(verify_disjoint_in_home(home.path(), "alpha", &p_cfg_path, &p_cfg).is_err());

        // Nested state_dir inside default's state_dir fails closed.
        p_cfg.network.address = addr_b.clone();
        p_cfg.state_dir = default_cfg.state_dir.join("nested");
        assert!(verify_disjoint_in_home(home.path(), "alpha", &p_cfg_path, &p_cfg).is_err());

        // Symmetric check: candidate state_dir overlapping other profile's spool fails closed.
        p_cfg.state_dir = home.path().join("shared-spool");
        assert!(verify_disjoint_in_home(home.path(), "alpha", &p_cfg_path, &p_cfg).is_err());
    }

    #[test]
    fn role_aware_clone_copies_guidance_isolates_spools_and_blocks_inactive_credential_rubric() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        let dst_dir = dir.path().join("dst");
        fs::create_dir_all(src_dir.join("answer")).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        let core_md = src_dir.join("answer/core.md");
        fs::write(&core_md, "Answer core guidance fixture\n").unwrap();
        let cred_file = src_dir.join("api.key");
        fs::write(&cred_file, "pk_secret_fixture_0123456789abcdef\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&core_md, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let src_cfg_path = src_dir.join("config.toml");
        let mut source = Config {
            state_dir: src_dir.join("state"),
            ..Default::default()
        };
        source.network.credential_file = cred_file.clone();
        source.capabilities.answer.model.harness = Harness::Spool;
        source.capabilities.answer.model.core_guidance_file = Some(core_md);
        source.capabilities.answer.model.spool = Some(SpoolConfig {
            dir: src_dir.join("spool"),
            webhook_url: Some("https://hook.example/notify".into()),
            webhook_secret_file: Some(src_dir.join("secret.key")),
            ..SpoolConfig::default()
        });

        let mut target = Config::default();
        let (roles, files) =
            prepare_cloned_capabilities(&src_cfg_path, &source, &dst_dir, &mut target).unwrap();
        assert_eq!(roles, vec!["answer:core"]);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, dst_dir.join("answer/core-guidance.md"));
        assert_eq!(files[0].1, b"Answer core guidance fixture\n");
        let cloned_spool = target.capabilities.answer.model.spool.as_ref().unwrap();
        assert_eq!(cloned_spool.dir, dst_dir.join("spool/answer"));
        assert!(cloned_spool.webhook_url.is_none());
        assert!(cloned_spool.webhook_secret_file.is_none());

        // disabled AnswerLoop rubric pointing at source credential MUST fail closed before reading.
        source.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
            enabled: false,
            rubric_file: Some(cred_file),
            ..AnswerLoopConfig::default()
        });
        let err =
            prepare_cloned_capabilities(&src_cfg_path, &source, &dst_dir, &mut target).unwrap_err();
        assert!(
            format!("{err:#}").contains("ReservedTarget"),
            "expected ReservedTarget refusal, got: {err:#}"
        );
    }

    #[tokio::test]
    async fn switch_transaction_advances_generation_keeps_target_paused_and_blocks_downgrade() {
        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config/agmi");
        let blue_dir = profile_dir_in_home(home.path(), "blue").unwrap();
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();

        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let chain = format!("profile-switch-test-{}", std::process::id());
        let (_, _) = make_cfg(&default_dir, &chain, &addr_a);
        let (_, _) = make_cfg(&blue_dir, &chain, &addr_b);

        // dry-run is mutation-free (creates no lock/profile control files) and returns current/proposed/dry_run.
        let preview = switch_in_home(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(preview["status"], "dry_run");
        assert_eq!(preview["dry_run"], true);
        assert_eq!(preview["current"], "default");
        assert_eq!(preview["proposed"], "blue");
        assert!(!switch_lock_path_in_home(home.path()).exists());
        assert!(!active_target_path_in_home(home.path()).exists());

        // Switch default -> blue (no --resume: target stays paused).
        let switched = switch_in_home(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(switched["status"], "switched");
        assert_eq!(switched["active_profile"], "blue");
        assert_eq!(switched["selection_generation"], 1);
        assert_eq!(switched["target_resumed"], false);
        assert_eq!(switched["default_paused_fence"], true);
        assert!(
            read_switch_transaction_in_home(home.path())
                .unwrap()
                .is_none()
        );

        // Startup guard validates full ManagedTarget snapshot & respects update_pending flag.
        let mt_blue = resolve_managed_target_in_home(home.path()).unwrap();
        assert_eq!(mt_blue.profile, "blue");
        assert_eq!(mt_blue.selection_generation, 1);
        guard_managed_active_startup_in_home(home.path(), &mt_blue, false).unwrap();
        assert!(guard_managed_active_startup_in_home(home.path(), &mt_blue, true).is_err());
        let stale_default = ManagedTarget {
            home: home.path().to_path_buf(),
            profile: "default".into(),
            config_path: default_config_in_home(home.path()),
            selection_generation: 0,
            record_present: false,
        };
        assert!(guard_managed_active_startup_in_home(home.path(), &stale_default, false).is_err());

        // Downgrade fence refuses a profile-unaware target binary while blue is active.
        let fake_old = home.path().join("fake-prior");
        fs::write(
            &fake_old,
            "#!/bin/sh\nprintf '{\"ok\":true,\"data\":{\"commands\":[]}}'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_old, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(check_downgrade_allowed_in_home(home.path(), &fake_old).is_err());

        // already-active + --resume initializes fresh journal & resumes cleanly!
        let resumed_active = switch_in_home(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: true,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(resumed_active["status"], "already_active");
        assert_eq!(resumed_active["target_resumed"], true);
        assert_eq!(resumed_active["target_paused"], false);

        // Switch back to default -> generation advances to 2 and downgrade to old binary succeeds.
        let back = switch_in_home(
            home.path(),
            SwitchOptions {
                target: "default",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(back["status"], "switched");
        assert_eq!(back["active_profile"], "default");
        assert_eq!(back["selection_generation"], 2);
        check_downgrade_allowed_in_home(home.path(), &fake_old).unwrap();

        // switched-away named profile `blue` stays paused after commit.
        let shown_blue = show_in_home(home.path(), Some("blue")).unwrap();
        assert_eq!(shown_blue["paused"], true);
    }

    #[tokio::test]
    async fn switch_w4_01_04_05_08_10_15_recovery_and_guardrails() {
        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config/agmi");
        let blue_dir = profile_dir_in_home(home.path(), "blue").unwrap();
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();

        let addr_a = format!("poa1{}3", "1".repeat(31));
        let addr_b = format!("poa1{}4", "1".repeat(31));
        let chain = format!("profile-recovery-test-{}", std::process::id());
        let (_, default_cfg) = make_cfg(&default_dir, &chain, &addr_a);
        let (_, blue_cfg) = make_cfg(&blue_dir, &chain, &addr_b);

        // Initialize default journal and unpause it so we exercise real drain + pause ownership.
        let (db_a, gen_a, paused_a) = crate::runtime::init_control_store(&default_cfg).unwrap();
        assert!(paused_a);
        crate::runtime::restore_update_pause(&default_cfg, &db_a, gen_a, true, false).unwrap();

        // profile-unaware installed release refuses switching to named profile `blue`.
        let unaware_ops = FakeServiceOps(Mutex::new(FakeServiceState {
            profile_aware: false,
            writer_free: true,
            ..Default::default()
        }));
        let err = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: true,
                dry_run: false,
            },
            &unaware_ops,
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("refused by decision kernel"));

        // manager status error or stuck active controller fails closed before active-target publish!
        let stuck_ops = FakeServiceOps(Mutex::new(FakeServiceState {
            profile_aware: true,
            controller_active: true,
            timer_active: false,
            pid: Some(4242),
            invocation_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            stop_fails_to_quiesce: true,
            writer_free: true,
            ..Default::default()
        }));
        assert!(
            switch_in_home_with_ops(
                home.path(),
                SwitchOptions {
                    target: "blue",
                    drain_seconds: 5,
                    explicit_resume: true,
                    dry_run: false,
                },
                &stuck_ops,
                None,
            )
            .await
            .is_err()
        );
        // Active target MUST still be `default`!
        assert_eq!(
            active_target_in_home(home.path()).unwrap().profile,
            "default"
        );

        // now retry with a healthy manager -> recovers from persisted `quiesced`,
        // preserves controller=true / timer=false independently, rotates InvocationID, and initializes+resumes fresh `blue`!
        let healthy_ops = FakeServiceOps(Mutex::new(FakeServiceState {
            profile_aware: true,
            controller_active: true,
            timer_active: false,
            pid: Some(4242),
            invocation_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            writer_free: true,
            ..Default::default()
        }));
        let recovered = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: true,
                dry_run: false,
            },
            &healthy_ops,
            None,
        )
        .await
        .unwrap();
        assert_eq!(recovered["status"], "switched");
        assert_eq!(recovered["active_profile"], "blue");
        assert_eq!(recovered["target_resumed"], true);
        assert_eq!(recovered["target_paused"], false);
        assert_eq!(
            healthy_ops.0.lock().unwrap().start_calls,
            vec![(true, false)]
        );
        // Default stays paused for N-1 safety.
        assert_eq!(
            show_in_home(home.path(), Some("default")).unwrap()["paused"],
            true
        );

        // inject fault at EVERY durable phase when switching blue -> default, then recover cleanly!
        for fault in [
            TestSwitchFault::Prepared,
            TestSwitchFault::DrainingWrite,
            TestSwitchFault::QuiescedWrite,
            TestSwitchFault::ActiveTargetPublish,
            TestSwitchFault::SelectedWrite,
            TestSwitchFault::RestoringWrite,
        ] {
            // Reset to blue active & unpaused before each fault injection cycle.
            write_active_target_in_home(
                home.path(),
                &ActiveTargetRecord {
                    schema: 1,
                    profile: "blue".into(),
                    selection_generation: 10,
                    updated_at: now_unix_seconds(),
                },
            )
            .unwrap();
            let _ = remove_switch_transaction_in_home(home.path());
            let snap_b = load_journal_snapshot_detailed(&blue_cfg);
            if snap_b.paused == Some(true) {
                crate::runtime::restore_update_pause(
                    &blue_cfg,
                    snap_b.database_id.as_deref().unwrap(),
                    snap_b.control_generation.unwrap(),
                    true,
                    false,
                )
                .unwrap();
            }
            let ops_f = FakeServiceOps(Mutex::new(FakeServiceState {
                profile_aware: true,
                controller_active: true,
                timer_active: true,
                pid: Some(5050),
                invocation_id: Some("cccccccccccccccccccccccccccccccc".into()),
                writer_free: true,
                ..Default::default()
            }));
            assert!(
                switch_in_home_with_ops(
                    home.path(),
                    SwitchOptions {
                        target: "default",
                        drain_seconds: 5,
                        explicit_resume: true,
                        dry_run: false,
                    },
                    &ops_f,
                    Some(fault as usize),
                )
                .await
                .is_err(),
                "expected injected fault {fault:?}"
            );
            let done = switch_in_home_with_ops(
                home.path(),
                SwitchOptions {
                    target: "default",
                    drain_seconds: 5,
                    explicit_resume: true,
                    dry_run: false,
                },
                &ops_f,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("recovery from {fault:?} failed: {e:#}"));
            assert_eq!(done["status"], "switched");
            assert_eq!(done["active_profile"], "default");
            assert_eq!(done["target_resumed"], true);
            assert_eq!(done["target_paused"], false);
        }

        // Concurrent newer operator `pause` on `blue` during `draining` MUST WIN over `--resume`!
        let snap_b = load_journal_snapshot_detailed(&blue_cfg);
        if snap_b.paused == Some(true) {
            crate::runtime::restore_update_pause(
                &blue_cfg,
                snap_b.database_id.as_deref().unwrap(),
                snap_b.control_generation.unwrap(),
                true,
                false,
            )
            .unwrap();
        }
        let ops_c = FakeServiceOps(Mutex::new(FakeServiceState {
            profile_aware: true,
            writer_free: true,
            ..Default::default()
        }));
        assert!(
            switch_in_home_with_ops(
                home.path(),
                SwitchOptions {
                    target: "blue",
                    drain_seconds: 5,
                    explicit_resume: true,
                    dry_run: false,
                },
                &ops_c,
                Some(TestSwitchFault::DrainingWrite as usize),
            )
            .await
            .is_err()
        );
        // Terminal B pauses `blue` while Terminal A is in `draining`.
        crate::runtime::pause(&blue_cfg).unwrap();
        // Terminal A resumes its switch -> must complete WITHOUT overwriting Terminal B's pause!
        let finished = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: true,
                dry_run: false,
            },
            &ops_c,
            None,
        )
        .await
        .unwrap();
        assert_eq!(finished["status"], "switched");
        assert_eq!(finished["target_resumed"], false);
        assert_eq!(finished["target_resume_superseded"], true);
        assert_eq!(finished["target_paused"], true);
        assert_eq!(
            show_in_home(home.path(), Some("blue")).unwrap()["paused"],
            true
        );

        // Cancelled pre-commit switch from named profile `blue` restores owned source pause!
        let snap_b2 = load_journal_snapshot_detailed(&blue_cfg);
        crate::runtime::restore_update_pause(
            &blue_cfg,
            snap_b2.database_id.as_deref().unwrap(),
            snap_b2.control_generation.unwrap(),
            true,
            false,
        )
        .unwrap();
        assert!(
            switch_in_home_with_ops(
                home.path(),
                SwitchOptions {
                    target: "default",
                    drain_seconds: 5,
                    explicit_resume: false,
                    dry_run: false,
                },
                &ops_c,
                Some(TestSwitchFault::QuiescedWrite as usize),
            )
            .await
            .is_err()
        );
        // Mark transaction cancelled before commit -> recovery restores blue's owned pause!
        let mut tx = read_switch_transaction_in_home(home.path())
            .unwrap()
            .unwrap();
        assert!(tx.source_pause_owned);
        tx.cancelled = true;
        write_switch_transaction_in_home(home.path(), &tx).unwrap();
        let rec_cancel = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "default",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops_c,
            None,
        )
        .await
        .unwrap();
        assert_eq!(rec_cancel["status"], "cancelled_recovered");
        assert_eq!(rec_cancel["source_pause_restored"], true);
        assert_eq!(
            show_in_home(home.path(), Some("blue")).unwrap()["paused"],
            false
        );

        // Combined absent-target, managed releases dir no-deadlock, and no double pause generation:
        let green_dir = profile_dir_in_home(home.path(), "green").unwrap();
        fs::create_dir_all(&green_dir).unwrap();
        let addr_c = format!("poa1{}7", "1".repeat(31));
        let (_, green_cfg) = make_cfg(&green_dir, &chain, &addr_c);
        write_active_target_in_home(
            home.path(),
            &ActiveTargetRecord {
                schema: 1,
                profile: "default".into(),
                selection_generation: 30,
                updated_at: now_unix_seconds(),
            },
        )
        .unwrap();
        let _ = remove_switch_transaction_in_home(home.path());
        fs::create_dir_all(home.path().join(".local/share/agmi/releases")).unwrap();
        let gen_before_drain = load_journal_snapshot_detailed(&default_cfg)
            .control_generation
            .unwrap();
        assert!(
            switch_in_home_with_ops(
                home.path(),
                SwitchOptions {
                    target: "green",
                    drain_seconds: 5,
                    explicit_resume: true,
                    dry_run: false,
                },
                &ops_c,
                Some(TestSwitchFault::DrainingWrite as usize),
            )
            .await
            .is_err()
        );
        // Concurrent operator initializes `green` (starts paused!) while switch is in `draining`.
        let (_, _, green_paused) = crate::runtime::init_control_store(&green_cfg).unwrap();
        assert!(green_paused);
        let green_done = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "green",
                drain_seconds: 5,
                explicit_resume: true,
                dry_run: false,
            },
            &ops_c,
            None,
        )
        .await
        .unwrap();
        assert_eq!(green_done["status"], "switched");
        assert_eq!(green_done["target_resumed"], false);
        assert_eq!(green_done["target_resume_superseded"], true);
        assert_eq!(green_done["target_paused"], true);
        assert_eq!(
            load_journal_snapshot_detailed(&default_cfg).control_generation,
            Some(gen_before_drain)
        );
    }

    #[test]
    fn profile_inspect_distinguishes_absent_vs_invalid_journal_state() {
        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config/agmi");
        fs::create_dir_all(&default_dir).unwrap();
        let addr_a = format!("poa1{}5", "1".repeat(31));
        let (_, cfg) = make_cfg(&default_dir, "journal-inspect-test", &addr_a);

        // Absent journal -> journal_state == "absent".
        let absent = show_in_home(home.path(), Some("default")).unwrap();
        assert_eq!(absent["journal_state"], "absent");
        assert_eq!(absent["journal_initialized"], false);

        // Corrupt sqlite file -> journal_state != "absent" (invalid/unavailable, with diagnostic).
        fs::write(cfg.state_dir.join("state.sqlite3"), b"corrupt sqlite bytes").unwrap();
        let broken = show_in_home(home.path(), Some("default")).unwrap();
        assert_ne!(broken["journal_state"], "absent");
        assert!(broken["journal_error"].is_string());
    }

    #[tokio::test]
    async fn failed_profile_create_never_deletes_concurrent_writer_files_and_control_files_are_reserved()
     {
        let home = tempfile::tempdir().unwrap();
        let blue_dir = profile_dir_in_home(home.path(), "blue").unwrap();
        let bad_key = home.path().join("oversized.key");
        // Exceed 4096-byte credential limit so prepare_init fails cleanly.
        fs::write(&bad_key, "x".repeat(4097)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bad_key, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Pre-populate a concurrent writer's config before create fails; create must NOT delete it.
        let failed = create_in_home(
            home.path(),
            CreateOptions {
                name: "blue",
                from: None,
                init: InitOptions {
                    account: Some(&format!("poa1{}6", "1".repeat(31))),
                    network: crate::config::NetworkConfig::default(),
                    credential_file: Some(&bad_key),
                    key_stdin: false,
                    state_dir: None,
                    portable_root: true,
                    dry_run: false,
                    no_mirror: true,
                },
            },
        )
        .await;
        assert!(failed.is_err());
        // Failed create must NOT have created `blue_dir` at all.
        assert!(!blue_dir.exists());

        // Now create `blue_dir/config.toml` as another writer and retry failed create: existing file survives!
        fs::create_dir_all(&blue_dir).unwrap();
        let existing_cfg = blue_dir.join("config.toml");
        fs::write(&existing_cfg, "# concurrent writer config\n").unwrap();
        let failed_again = create_in_home(
            home.path(),
            CreateOptions {
                name: "blue",
                from: None,
                init: InitOptions {
                    account: Some(&format!("poa1{}6", "1".repeat(31))),
                    network: crate::config::NetworkConfig::default(),
                    credential_file: Some(&bad_key),
                    key_stdin: false,
                    state_dir: None,
                    portable_root: true,
                    dry_run: false,
                    no_mirror: true,
                },
            },
        )
        .await;
        assert!(failed_again.is_err());
        assert_eq!(
            fs::read_to_string(&existing_cfg).unwrap(),
            "# concurrent writer config\n"
        );

        // profile control records inside account_home are reserved while normal profile configs are allowed.
        if let Ok(acct_home) = account_home() {
            assert!(crate::fs_util::is_reserved_system_namespace(
                &active_target_path_in_home(&acct_home)
            ));
            assert!(crate::fs_util::is_reserved_system_namespace(
                &switch_state_path_in_home(&acct_home)
            ));
            assert!(crate::fs_util::is_reserved_system_namespace(
                &switch_lock_path_in_home(&acct_home)
            ));
            assert!(!crate::fs_util::is_reserved_system_namespace(
                &profile_config_in_home(&acct_home, "blue").unwrap()
            ));
        }
    }

    #[tokio::test]
    async fn interrupted_non_resume_switch_preserves_concurrent_target_pause_and_completes() {
        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config").join("agmi");
        let blue_dir = profiles_root_in_home(home.path()).join("blue");
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();
        let chain = format!(
            "test-nonresume-pause-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (_, default_cfg) = make_cfg(&default_dir, &chain, &addr_a);
        let (_, blue_cfg) = make_cfg(&blue_dir, &chain, &addr_b);
        // Initialize default active and blue unpaused (so switching without `--resume` would preserve unpaused).
        crate::runtime::init_control_store(&default_cfg).unwrap();
        let (blue_db_id, blue_gen, blue_paused) =
            crate::runtime::init_control_store(&blue_cfg).unwrap();
        assert!(blue_paused);
        crate::runtime::restore_update_pause(&blue_cfg, &blue_db_id, blue_gen, true, false)
            .unwrap();
        assert_eq!(
            load_journal_snapshot_detailed(&blue_cfg).paused,
            Some(false)
        );

        let ops = FakeServiceOps(Mutex::new(FakeServiceState {
            profile_aware: true,
            controller_active: true,
            timer_active: true,
            pid: Some(4040),
            invocation_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            writer_free: true,
            ..Default::default()
        }));
        // Inject failure right after Draining write on a non-`--resume` switch.
        let err = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 10,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            Some(TestSwitchFault::DrainingWrite as usize),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("after draining write"), "{err}");

        // Concurrent operator explicitly pauses inactive `blue` while switch is interrupted.
        let snap_before_pause = load_journal_snapshot_detailed(&blue_cfg);
        crate::runtime::restore_update_pause(
            &blue_cfg,
            snap_before_pause.database_id.as_deref().unwrap(),
            snap_before_pause.control_generation.unwrap(),
            false,
            true,
        )
        .unwrap();
        assert_eq!(load_journal_snapshot_detailed(&blue_cfg).paused, Some(true));

        // Retry switch without `--resume`: must NOT strand selection; must complete preserving pause.
        let out = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 10,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            None,
        )
        .await
        .unwrap();
        assert_eq!(out["active_profile"], "blue");
        assert_eq!(out["target_resumed"], false);
        assert_eq!(out["target_resume_superseded"], false);
        assert_eq!(out["target_paused"], true);
        assert_eq!(load_journal_snapshot_detailed(&blue_cfg).paused, Some(true));
        assert!(!switch_state_path_in_home(home.path()).exists());
    }

    #[test]
    fn cross_profile_guidance_referencing_other_credential_or_webhook_secret_fails_closed() {
        let home = persistent_test_home();
        let default_dir = home.path().join(".config").join("agmi");
        let blue_dir = profiles_root_in_home(home.path()).join("blue");
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (default_cfg_path, mut default_cfg) =
            make_cfg(&default_dir, "test-guidance-secret", &addr_a);
        let (blue_cfg_path, mut blue_cfg) = make_cfg(&blue_dir, "test-guidance-secret", &addr_b);

        // Point default's user guidance at blue's credential file -> must refuse.
        default_cfg.capabilities.answer.model.guidance_file =
            Some(blue_cfg.network.credential_file.clone());
        let err = verify_disjoint_in_home(home.path(), "default", &default_cfg_path, &default_cfg)
            .unwrap_err();
        assert!(err.to_string().contains("guidance path overlaps"), "{err}");

        // Also check reverse direction: blue's spool webhook secret targeted by default's guidance.
        let webhook_secret = home.path().join("blue-webhook.secret");
        fs::write(&webhook_secret, "s".repeat(64)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&webhook_secret, fs::Permissions::from_mode(0o600)).unwrap();
        }
        blue_cfg.capabilities.answer.model.harness = Harness::Spool;
        blue_cfg.capabilities.answer.model.executable = PathBuf::new();
        blue_cfg.capabilities.answer.model.model = String::new();
        blue_cfg.capabilities.answer.model.spool = Some(SpoolConfig {
            dir: home.path().join("blue-spool"),
            webhook_url: Some("https://hooks.example.com/wake".into()),
            webhook_secret_file: Some(webhook_secret.clone()),
            ..Default::default()
        });
        fs::write(&blue_cfg_path, toml::to_string_pretty(&blue_cfg).unwrap()).unwrap();
        default_cfg.capabilities.answer.model.guidance_file = Some(webhook_secret);
        let err2 = verify_disjoint_in_home(home.path(), "default", &default_cfg_path, &default_cfg)
            .unwrap_err();
        assert!(
            err2.to_string().contains("guidance path overlaps"),
            "{err2}"
        );
    }

    #[tokio::test]
    async fn switch_fails_closed_on_invalid_or_authority_changed_refreshed_target_snapshot() {
        struct CorruptingOps {
            inner: FakeServiceOps,
            target_db: PathBuf,
            corrupt_on_stop: Mutex<bool>,
            corrupt_on_verify: Mutex<bool>,
        }
        impl SwitchServiceOps for CorruptingOps {
            fn probe_installed_profile_aware(&self, home: &Path, target: &str) -> bool {
                self.inner.probe_installed_profile_aware(home, target)
            }
            fn observe_status(&self, home: &Path) -> Result<ManagedServiceStatus> {
                self.inner.observe_status(home)
            }
            fn stop_units(&self, home: &Path) -> Result<()> {
                self.inner.stop_units(home)?;
                let mut flag = self.corrupt_on_stop.lock().unwrap();
                if *flag {
                    *flag = false;
                    // Corrupt target journal AFTER initial load/drain and right BEFORE
                    // Phase 4 pre-commit snapshot refresh.
                    fs::write(&self.target_db, b"not-a-valid-sqlite-database")?;
                }
                Ok(())
            }
            fn start_units(&self, home: &Path, ctrl: bool, timer: bool) -> Result<()> {
                self.inner.start_units(home, ctrl, timer)
            }
            fn verify_source_writer_free(&self, source_cfg: Option<&Config>) -> Result<bool> {
                self.inner.verify_source_writer_free(source_cfg)
            }
            fn verify_target_running(
                &self,
                home: &Path,
                target_cfg: &Config,
                expect_ctrl: bool,
                expect_timer: bool,
                prior_inv: Option<&str>,
            ) -> Result<()> {
                self.inner.verify_target_running(
                    home,
                    target_cfg,
                    expect_ctrl,
                    expect_timer,
                    prior_inv,
                )?;
                let mut flag = self.corrupt_on_verify.lock().unwrap();
                if *flag {
                    *flag = false;
                    // Corrupt target journal right BEFORE final verification snapshot.
                    fs::write(&self.target_db, b"corrupt-before-final-verify")?;
                }
                Ok(())
            }
        }

        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config").join("agmi");
        let blue_dir = profiles_root_in_home(home.path()).join("blue");
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();
        let chain = format!(
            "test-target-invalid-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (_, default_cfg) = make_cfg(&default_dir, &chain, &addr_a);
        let (_, blue_cfg) = make_cfg(&blue_dir, &chain, &addr_b);
        crate::runtime::init_control_store(&default_cfg).unwrap();
        let (orig_blue_db_id, _, _) = crate::runtime::init_control_store(&blue_cfg).unwrap();
        let blue_db = blue_cfg.state_dir.join("state.sqlite3");
        let backup_db = fs::read(&blue_db).unwrap();

        let ops = CorruptingOps {
            inner: FakeServiceOps(Mutex::new(FakeServiceState {
                profile_aware: true,
                controller_active: true,
                timer_active: true,
                pid: Some(5151),
                invocation_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                writer_free: true,
                ..Default::default()
            })),
            target_db: blue_db.clone(),
            corrupt_on_stop: Mutex::new(true),
            corrupt_on_verify: Mutex::new(false),
        };

        // 1. Target becomes invalid mid-switch right before Phase 4 pre-commit refresh ->
        //    must fail closed with `profile_switch_commit_refused`, preserving target_database_id.
        let invalid_err = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            invalid_err.downcast_ref::<LifecycleError>().map(|e| e.code),
            Some("profile_switch_commit_refused")
        );
        let tx_after = read_switch_transaction_in_home(home.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            tx_after.target_database_id.as_deref(),
            Some(orig_blue_db_id.as_str())
        );
        assert_eq!(
            active_target_in_home(home.path()).unwrap().profile,
            "default"
        );

        // 2. Restore valid DB, inject final-verify corruption right before VerifyAndFinish ->
        //    must fail closed with `profile_switch_verify_failed` and keep switch tx intact.
        fs::write(&blue_db, &backup_db).unwrap();
        *ops.corrupt_on_verify.lock().unwrap() = true;
        let verify_err = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            verify_err.downcast_ref::<LifecycleError>().map(|e| e.code),
            Some("profile_switch_verify_failed")
        );
        assert!(switch_state_path_in_home(home.path()).exists());

        // 3. Restore valid DB -> switch finishes cleanly on retry.
        fs::write(&blue_db, &backup_db).unwrap();
        let done = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            None,
        )
        .await
        .unwrap();
        assert_eq!(done["active_profile"], "blue");
        assert!(!switch_state_path_in_home(home.path()).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn switch_holds_installer_lease_through_post_commit_restore_and_verify() {
        struct LeaseCheckingOps {
            inner: FakeServiceOps,
            releases_dir: PathBuf,
            start_checked: Mutex<bool>,
            verify_checked: Mutex<bool>,
        }
        impl SwitchServiceOps for LeaseCheckingOps {
            fn probe_installed_profile_aware(&self, home: &Path, target: &str) -> bool {
                self.inner.probe_installed_profile_aware(home, target)
            }
            fn observe_status(&self, home: &Path) -> Result<ManagedServiceStatus> {
                self.inner.observe_status(home)
            }
            fn stop_units(&self, home: &Path) -> Result<()> {
                self.inner.stop_units(home)
            }
            fn start_units(&self, home: &Path, ctrl: bool, timer: bool) -> Result<()> {
                // Non-reusing Lease::acquire MUST fail because switch holds `_post_drain_install_lease`.
                assert!(
                    crate::lifecycle::update_state::Lease::acquire(&self.releases_dir).is_err(),
                    "installer lease must remain held during Phase 6 start_units"
                );
                *self.start_checked.lock().unwrap() = true;
                self.inner.start_units(home, ctrl, timer)
            }
            fn verify_source_writer_free(&self, source_cfg: Option<&Config>) -> Result<bool> {
                self.inner.verify_source_writer_free(source_cfg)
            }
            fn verify_target_running(
                &self,
                home: &Path,
                target_cfg: &Config,
                expect_ctrl: bool,
                expect_timer: bool,
                prior_inv: Option<&str>,
            ) -> Result<()> {
                assert!(
                    crate::lifecycle::update_state::Lease::acquire(&self.releases_dir).is_err(),
                    "installer lease must remain held during Phase 7 verify_target_running"
                );
                *self.verify_checked.lock().unwrap() = true;
                self.inner.verify_target_running(
                    home,
                    target_cfg,
                    expect_ctrl,
                    expect_timer,
                    prior_inv,
                )
            }
        }

        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config").join("agmi");
        let blue_dir = profiles_root_in_home(home.path()).join("blue");
        let releases_dir = home.path().join(".local/share/agmi/releases");
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();
        fs::create_dir_all(&releases_dir).unwrap();
        let chain = format!(
            "test-lease-scope-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (_, default_cfg) = make_cfg(&default_dir, &chain, &addr_a);
        let (_, blue_cfg) = make_cfg(&blue_dir, &chain, &addr_b);
        crate::runtime::init_control_store(&default_cfg).unwrap();
        crate::runtime::init_control_store(&blue_cfg).unwrap();

        let ops = LeaseCheckingOps {
            inner: FakeServiceOps(Mutex::new(FakeServiceState {
                profile_aware: true,
                controller_active: true,
                timer_active: true,
                pid: Some(6161),
                invocation_id: Some("cccccccccccccccccccccccccccccccc".into()),
                writer_free: true,
                ..Default::default()
            })),
            releases_dir: releases_dir.clone(),
            start_checked: Mutex::new(false),
            verify_checked: Mutex::new(false),
        };

        let out = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            None,
        )
        .await
        .unwrap();
        assert_eq!(out["active_profile"], "blue");
        assert!(*ops.start_checked.lock().unwrap());
        assert!(*ops.verify_checked.lock().unwrap());
        // After switch completes, lease must be cleanly released.
        assert!(crate::lifecycle::update_state::Lease::acquire(&releases_dir).is_ok());
    }

    #[tokio::test]
    async fn switch_refuses_changed_target_revision_before_restore() {
        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config").join("agmi");
        let blue_dir = profiles_root_in_home(home.path()).join("blue");
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();
        let chain = format!(
            "test-target-rev-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (_, default_cfg) = make_cfg(&default_dir, &chain, &addr_a);
        let (blue_cfg_path, mut blue_cfg) = make_cfg(&blue_dir, &chain, &addr_b);
        crate::runtime::init_control_store(&default_cfg).unwrap();
        crate::runtime::init_control_store(&blue_cfg).unwrap();

        let ops = FakeServiceOps(Mutex::new(FakeServiceState {
            profile_aware: true,
            controller_active: true,
            timer_active: true,
            pid: Some(7171),
            invocation_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
            writer_free: true,
            ..Default::default()
        }));

        // Interrupt right after `RestoringWrite` so re-entry goes directly to Phase 6.
        let err = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            Some(TestSwitchFault::RestoringWrite as usize),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("after restoring write"), "{err}");

        // Mutate target configuration revision before restoring re-entry.
        blue_cfg.runtime.shutdown_seconds = 19;
        fs::write(&blue_cfg_path, toml::to_string_pretty(&blue_cfg).unwrap()).unwrap();

        let rev_err = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            rev_err.downcast_ref::<LifecycleError>().map(|e| e.code),
            Some("profile_switch_restore_refused")
        );
        assert!(
            ops.0.lock().unwrap().start_calls.is_empty(),
            "changed target config revision must be refused BEFORE starting managed units"
        );
    }

    #[tokio::test]
    async fn concurrent_source_resume_after_drain_refuses_selection() {
        struct ResumingOps {
            inner: FakeServiceOps,
            source_cfg: Config,
            resume_once: Mutex<bool>,
        }
        impl SwitchServiceOps for ResumingOps {
            fn probe_installed_profile_aware(&self, home: &Path, target: &str) -> bool {
                self.inner.probe_installed_profile_aware(home, target)
            }
            fn observe_status(&self, home: &Path) -> Result<ManagedServiceStatus> {
                self.inner.observe_status(home)
            }
            fn stop_units(&self, home: &Path) -> Result<()> {
                self.inner.stop_units(home)?;
                let mut flag = self.resume_once.lock().unwrap();
                if *flag {
                    *flag = false;
                    // Simulate a concurrent `agmi resume` against source after drain snapshot.
                    let snap = load_journal_snapshot_detailed(&self.source_cfg);
                    crate::runtime::restore_update_pause(
                        &self.source_cfg,
                        snap.database_id.as_deref().unwrap(),
                        snap.control_generation.unwrap(),
                        true,
                        false,
                    )?;
                }
                Ok(())
            }
            fn start_units(&self, home: &Path, ctrl: bool, timer: bool) -> Result<()> {
                self.inner.start_units(home, ctrl, timer)
            }
            fn verify_source_writer_free(&self, source_cfg: Option<&Config>) -> Result<bool> {
                self.inner.verify_source_writer_free(source_cfg)
            }
            fn verify_target_running(
                &self,
                home: &Path,
                target_cfg: &Config,
                expect_ctrl: bool,
                expect_timer: bool,
                prior_inv: Option<&str>,
            ) -> Result<()> {
                self.inner.verify_target_running(
                    home,
                    target_cfg,
                    expect_ctrl,
                    expect_timer,
                    prior_inv,
                )
            }
        }

        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config").join("agmi");
        let blue_dir = profiles_root_in_home(home.path()).join("blue");
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&blue_dir).unwrap();
        let chain = format!(
            "test-source-resume-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (_, default_cfg) = make_cfg(&default_dir, &chain, &addr_a);
        let (_, blue_cfg) = make_cfg(&blue_dir, &chain, &addr_b);
        crate::runtime::init_control_store(&default_cfg).unwrap();
        crate::runtime::init_control_store(&blue_cfg).unwrap();

        let ops = ResumingOps {
            inner: FakeServiceOps(Mutex::new(FakeServiceState {
                profile_aware: true,
                controller_active: true,
                timer_active: true,
                pid: Some(8181),
                invocation_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                writer_free: true,
                ..Default::default()
            })),
            source_cfg: default_cfg.clone(),
            resume_once: Mutex::new(true),
        };

        let err = switch_in_home_with_ops(
            home.path(),
            SwitchOptions {
                target: "blue",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
            &ops,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<LifecycleError>().map(|e| e.code),
            Some("profile_switch_commit_refused")
        );
        assert_eq!(
            active_target_in_home(home.path()).unwrap().profile,
            "default",
            "concurrent source resume after drain must refuse selection commit"
        );
    }
}
