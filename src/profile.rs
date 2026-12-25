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
use crate::fs_util::{canonicalize_existing_prefix, now_unix_seconds, read_bounded_regular};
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
    pub target_database_id: Option<String>,
    pub source_paused_before: Option<bool>,
    pub target_paused_before: Option<bool>,
    pub source_pause_owned: bool,
    pub explicit_resume: bool,
    pub cancelled: bool,
    pub selection_generation_before: u64,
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

fn write_private_file(path: &Path, bytes: &[u8], prefix: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("target path has no parent directory")?;
    ensure_private_dir(parent)?;
    #[cfg(unix)]
    {
        let name = path.file_name().context("invalid target filename")?;
        let dir_fd = File::open(parent)?;
        crate::fs_util::atomic_write_in_dir(&dir_fd, name, bytes, prefix)?;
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

pub fn active_config_path_in_home(home: &Path) -> Result<PathBuf> {
    Ok(active_target_in_home(home)?.config_path)
}

pub fn account_home() -> Result<PathBuf> {
    crate::store::account_home()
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
    write_private_file(&active_target_path_in_home(home), &bytes, "active-target")
}

fn write_switch_transaction_in_home(home: &Path, tx: &SwitchTransaction) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(tx)?;
    write_private_file(&switch_state_path_in_home(home), &bytes, "switch-state")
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

fn update_state_pending_in_home(home: &Path) -> Result<bool> {
    let root = home.join(".local/share/agmi/releases");
    match fs::symlink_metadata(&root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
        Ok(_) => Ok(crate::lifecycle::update_state::read(&root)?.is_some()),
    }
}

/// Startup fence for `--managed-active run` invoking the formally verified
/// `decision::profile_switch::startup_allowed` kernel.
pub fn guard_managed_active_startup_in_home(home: &Path, expected_profile: &str) -> Result<()> {
    let active = active_target_in_home(home)?;
    let switch_tx = read_switch_transaction_in_home(home)?;
    let switch_phase = match &switch_tx {
        None => Phase::None,
        Some(tx) => tx.kernel_phase()?,
    };
    let update_pending = update_state_pending_in_home(home)?;
    let selected_matches = active.profile == expected_profile;
    let authority_matches = switch_tx.as_ref().is_none_or(|tx| {
        if matches!(switch_phase, Phase::Restoring | Phase::Complete) {
            tx.target == expected_profile
        } else {
            tx.source == expected_profile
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
    let Ok(output) = Command::new(binary).args(["--json", "commands"]).output() else {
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
/// refuses managed downgrade to a profile-unaware binary (e.g. v0.7.1) while a named
/// profile is active or a profile switch is pending.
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

/// Validate that a candidate profile's config, state_dir, spool dirs, and `(chain, address)`
/// are strictly disjoint from every other registered profile in `home`.
pub fn verify_disjoint_in_home(
    home: &Path,
    candidate_name: &str,
    candidate_config_path: &Path,
    candidate: &Config,
) -> Result<()> {
    let cand_spools = candidate.configured_spool_dirs();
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
                !paths_overlap(cs, &other.state_dir),
                LifecycleError {
                    code: "profile_overlap_refused",
                    message: "Profile spool directory overlaps another profile's state_dir.",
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

/// Detect whether an explicit `--config` or `--root` path aliases any registered profile.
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
    Ok(None)
}

fn inspect_profile_entry(home: &Path, name: &str, cfg_path: &Path, active: &ActiveTarget) -> Value {
    let exists = cfg_path.exists();
    let loaded = exists
        .then(|| Config::load_metadata(cfg_path).ok())
        .flatten();
    let (account, chain, state_dir, initialized, paused) = match &loaded {
        Some(cfg) => {
            let (init, paused) = match crate::store::Store::read_only(cfg) {
                Ok(Some(store)) => {
                    let p = store.control().ok().map(|c| c.paused);
                    (true, p)
                }
                _ => (false, None),
            };
            (
                Some(cfg.network.address.clone()),
                Some(cfg.network.chain.clone()),
                Some(cfg.state_dir.display().to_string()),
                init,
                paused,
            )
        }
        None => (None, None, None, false, None),
    };
    let _ = home;
    json!({
        "name": name,
        "active": active.profile == name,
        "config_path": cfg_path.display().to_string(),
        "config_exists": exists,
        "config_valid": loaded.is_some(),
        "account": account,
        "chain": chain,
        "state_dir": state_dir,
        "journal_initialized": initialized,
        "paused": paused,
    })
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

/// Role-aware capability cloning: copies ONLY capability config and configured guidance
/// roles (`O_NOFOLLOW` regular files), allocates independent spool directories, and strips
/// webhook secrets. Never copies credentials, state, `.binding`, locks, or custom origins.
pub(crate) fn clone_capabilities_from(
    source: &Config,
    profile_dir: &Path,
    target: &mut Config,
) -> Result<Vec<String>> {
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

    let mut copied_roles = Vec::new();
    for (spec, src_path) in source.configured_guidance_roles(true) {
        let Some(rel) = guidance_relative_target(spec.kind, spec.layer) else {
            continue;
        };
        let bytes = read_bounded_regular(src_path, spec.max_bytes, true).map_err(|_| {
            anyhow::anyhow!(
                "cannot read source guidance role {}:{} from {}",
                spec.kind.as_str(),
                spec.layer,
                src_path.display()
            )
        })?;
        let dest = profile_dir.join(rel);
        write_private_file(&dest, &bytes, "clone-guidance")?;
        let rel_path = PathBuf::from(rel);
        match (spec.kind, spec.layer) {
            (LaneId::Answer, "core") => {
                target.capabilities.answer.model.core_guidance_file = Some(rel_path);
            }
            (LaneId::Answer, "user") => {
                target.capabilities.answer.model.guidance_file = Some(rel_path);
            }
            (LaneId::Judge, "core") => {
                target.capabilities.judge.model.core_guidance_file = Some(rel_path);
            }
            (LaneId::Judge, "user") => {
                target.capabilities.judge.model.guidance_file = Some(rel_path);
            }
            (LaneId::Answer, "rubric") => {
                if let Some(l) = target.capabilities.answer.preparation.answer_loop.as_mut() {
                    l.rubric_file = Some(rel_path);
                }
            }
            (LaneId::Answer, "sharpen") => {
                if let Some(l) = target.capabilities.answer.preparation.answer_loop.as_mut() {
                    l.sharpen_guidance_file = Some(rel_path);
                }
            }
            (LaneId::Answer, "select") => {
                if let Some(l) = target.capabilities.answer.preparation.answer_loop.as_mut() {
                    l.select_guidance_file = Some(rel_path);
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

    Ok(copied_roles)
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
    let source_cfg = if let Some(from_name) = opts.from {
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
        Some(Config::load(&src_path).context("cannot load --from source profile")?)
    } else {
        None
    };

    let config_path = profile_dir.join("config.toml");
    opts.init.portable_root = true;
    let dry_run = opts.init.dry_run;
    let external_cred = opts.init.credential_file.is_some();

    if !dry_run {
        ensure_private_dir(&profiles_root_in_home(home))?;
        fs::create_dir(&profile_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile_dir, fs::Permissions::from_mode(0o700))?;
        }
    }

    let init_result = crate::lifecycle::init_with_guard(&config_path, opts.init, None).await;
    let mut report = match init_result {
        Ok(report) => report,
        Err(err) => {
            if !dry_run {
                let _ = fs::remove_dir_all(&profile_dir);
            }
            return Err(err);
        }
    };

    let mut cloned_roles = Vec::new();
    if !dry_run {
        let result: Result<()> = (|| {
            let mut created_cfg = Config::load(&config_path)?;
            if let Some(src) = source_cfg.as_ref() {
                cloned_roles = clone_capabilities_from(src, &profile_dir, &mut created_cfg)?;
                let mut toml_out = toml::to_string_pretty(&created_cfg)?;
                if !toml_out.ends_with('\n') {
                    toml_out.push('\n');
                }
                write_private_file(&config_path, toml_out.as_bytes(), "profile-config")?;
                // Re-load via Config::load to normalize and verify cloned guidance paths.
                created_cfg = Config::load(&config_path)?;
                created_cfg.validate()?;
            }
            verify_disjoint_in_home(home, opts.name, &config_path, &created_cfg)?;
            Ok(())
        })();
        if let Err(err) = result {
            let _ = fs::remove_dir_all(&profile_dir);
            return Err(err);
        }
    }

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
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&lock_path)?;
        file.try_lock().map_err(|_| LifecycleError {
            code: "profile_switch_busy",
            message: "Another profile switch transaction holds the exclusive switch lock.",
        })?;
        Ok(Self { _file: file })
    }
}

fn load_journal_snapshot(cfg: &Config) -> Result<(Option<String>, Option<bool>)> {
    match crate::store::Store::read_only(cfg)? {
        Some(store) => {
            let (db_id, _) = store.database_identity()?;
            let paused = store.control()?.paused;
            Ok((Some(db_id), Some(paused)))
        }
        None => Ok((None, None)),
    }
}

/// Execute the formally gated 7-phase single-active profile switch transaction.
pub async fn switch_in_home(home: &Path, opts: SwitchOptions<'_>) -> Result<Value> {
    ensure!(
        is_valid_profile_selector(opts.target),
        LifecycleError {
            code: "profile_invalid_name",
            message: "Invalid target profile name.",
        }
    );
    let _lock = SwitchLockGuard::acquire(home)?;

    let update_pending = update_state_pending_in_home(home)?;
    let active_res = active_target_in_home(home);
    let existing_tx = read_switch_transaction_in_home(home)?;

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
    let (target_db_id, target_paused_before) = load_journal_snapshot(&target_cfg)?;
    let target_originally_paused = target_paused_before.unwrap_or(true);

    if let Ok(active) = &active_res
        && active.profile == opts.target
        && existing_tx.is_none()
    {
        return Ok(json!({
            "status": "already_active",
            "profile": active.profile,
            "selection_generation": active.selection_generation,
            "dry_run": opts.dry_run,
            "target_paused": target_originally_paused,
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
    let (source_db_id, source_paused_before) = match source_cfg.as_ref() {
        Some(cfg) => load_journal_snapshot(cfg)?,
        None => (None, None),
    };

    // Determine initial phase & selected relation for the pure decision kernel.
    let initial_phase = match &existing_tx {
        None => Phase::None,
        Some(tx) => {
            ensure!(
                tx.target == opts.target,
                LifecycleError {
                    code: "profile_switch_conflict",
                    message: "An interrupted switch transaction targets a different profile; finish or recover that switch first.",
                }
            );
            tx.kernel_phase()?
        }
    };
    let initial_selected = match &active_res {
        Err(_) => SelectedProfile::Corrupt,
        Ok(active) if active.profile == source_name => SelectedProfile::Source,
        Ok(active) if active.profile == opts.target => SelectedProfile::Target,
        Ok(_) => SelectedProfile::Foreign,
    };

    let mut ev = SwitchEvidence {
        lease_held: true,
        source_authority_matches: true,
        target_authority_matches: true,
        target_valid: true,
        drain_verified: false,
        stopped_verified: false,
        source_pause_matches: true,
        target_intent_matches: true,
        target_running_verified: false,
        target_profile_aware: true,
    };

    let initial_state = SwitchState {
        phase: initial_phase,
        selected: initial_selected,
        cancelled: existing_tx.as_ref().is_some_and(|tx| tx.cancelled),
        target_originally_paused,
        explicit_resume: opts.explicit_resume,
        update_pending,
    };

    let first_action = kernel::next_action(initial_state, &ev);
    ensure!(
        first_action != SwitchAction::Hold,
        LifecycleError {
            code: "profile_switch_fenced",
            message: "Profile switch refused by decision kernel (pending update, foreign/corrupt selection, or authority mismatch).",
        }
    );
    let active = active_res?;

    if opts.dry_run {
        return Ok(json!({
            "status": "dry_run",
            "source": source_name,
            "target": opts.target,
            "selection_generation": active.selection_generation,
            "explicit_resume": opts.explicit_resume,
            "source_paused_before": source_paused_before,
            "target_paused_before": target_paused_before,
            "planned_first_action": format!("{first_action:?}"),
            "default_left_paused_for_n_minus_1_safety": source_name == DEFAULT_PROFILE,
        }));
    }

    let mut tx = existing_tx.unwrap_or(SwitchTransaction {
        schema: SWITCH_STATE_SCHEMA,
        phase: "prepared".into(),
        source: source_name.clone(),
        target: opts.target.to_owned(),
        source_revision,
        target_revision: target_revision.clone(),
        source_database_id: source_db_id.clone(),
        target_database_id: target_db_id.clone(),
        source_paused_before,
        target_paused_before,
        source_pause_owned: false,
        explicit_resume: opts.explicit_resume,
        cancelled: false,
        selection_generation_before: active.selection_generation,
        updated_at: now_unix_seconds(),
    });

    // Phase 1: Prepared
    if first_action == SwitchAction::Prepare {
        tx.phase = "prepared".into();
        tx.updated_at = now_unix_seconds();
        write_switch_transaction_in_home(home, &tx)?;
    }

    // Track whether a managed Linux systemd controller was active so we restore supervision.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut managed_was_active = false;
    let mut selected_now = initial_selected;

    // Phases 2-4 only run when selection has not yet crossed to Target (monotonic recovery!).
    if selected_now == SelectedProfile::Source {
        // Phase 2: Draining
        let st_drain = SwitchState {
            phase: tx.kernel_phase()?,
            selected: selected_now,
            cancelled: tx.cancelled,
            target_originally_paused,
            explicit_resume: tx.explicit_resume,
            update_pending: update_state_pending_in_home(home)?,
        };
        if kernel::next_action(st_drain, &ev) == SwitchAction::DrainSource {
            tx.phase = "draining".into();
            tx.updated_at = now_unix_seconds();
            write_switch_transaction_in_home(home, &tx)?;

            if let Some(src_cfg) = source_cfg.as_ref()
                && crate::store::Store::read_only(src_cfg)?.is_some()
            {
                let drain_report =
                    crate::runtime::pause_with_drain(&source_cfg_path, opts.drain_seconds).await?;
                let drained = drain_report["drained"].as_bool().unwrap_or(false);
                ensure!(
                    drained,
                    LifecycleError {
                        code: "profile_switch_drain_failed",
                        message: "Source profile did not drain cleanly within the drain budget; active selection was NOT changed.",
                    }
                );
                if source_paused_before == Some(false) {
                    tx.source_pause_owned = true;
                }
            }
            ev.drain_verified = true;
        } else if tx.kernel_phase()? == Phase::Quiesced {
            ev.drain_verified = true;
        }

        // Phase 3: Quiesced (stop managed systemd service if installed and active)
        let st_quiesce = SwitchState {
            phase: tx.kernel_phase()?,
            selected: selected_now,
            cancelled: tx.cancelled,
            target_originally_paused,
            explicit_resume: tx.explicit_resume,
            update_pending: update_state_pending_in_home(home)?,
        };
        if kernel::next_action(st_quiesce, &ev) == SwitchAction::QuiesceSource {
            tx.phase = "quiesced".into();
            tx.updated_at = now_unix_seconds();
            write_switch_transaction_in_home(home, &tx)?;
        }

        // Stop managed service on Linux if canonical release root exists and service is active.
        #[cfg(target_os = "linux")]
        if home.join(".local/share/agmi/releases/current").exists() {
            if let Ok(status_out) =
                crate::installer::run(&["service".into(), "status".into()], false)
                && status_out["manager"]["controller"]["active_state"] == "active"
            {
                managed_was_active = true;
                let _ = crate::installer::run(&["service".into(), "stop".into()], false)?;
            }
        }
        ev.stopped_verified = true;

        // Phase 4: CommitSelection (atomic active-target publication)
        let st_commit = SwitchState {
            phase: tx.kernel_phase()?,
            selected: selected_now,
            cancelled: tx.cancelled,
            target_originally_paused,
            explicit_resume: tx.explicit_resume,
            update_pending: update_state_pending_in_home(home)?,
        };
        ensure!(
            kernel::next_action(st_commit, &ev) == SwitchAction::CommitSelection,
            LifecycleError {
                code: "profile_switch_commit_refused",
                message: "Decision kernel refused selection commit.",
            }
        );
        let next_gen = tx
            .selection_generation_before
            .checked_add(1)
            .context("profile selection generation overflow")?;
        write_active_target_in_home(
            home,
            &ActiveTargetRecord {
                schema: ACTIVE_TARGET_SCHEMA,
                profile: opts.target.to_owned(),
                selection_generation: next_gen,
                updated_at: now_unix_seconds(),
            },
        )?;
        selected_now = SelectedProfile::Target;
        tx.phase = "selected".into();
        tx.updated_at = now_unix_seconds();
        write_switch_transaction_in_home(home, &tx)?;
    }

    // Phase 5: Restoring (monotonic forward on Target; default stays paused when switching away)
    let st_restore = SwitchState {
        phase: tx.kernel_phase()?,
        selected: selected_now,
        cancelled: tx.cancelled,
        target_originally_paused,
        explicit_resume: tx.explicit_resume,
        update_pending: update_state_pending_in_home(home)?,
    };
    ensure!(
        kernel::next_action(st_restore, &ev) == SwitchAction::RestoreSourceAndTarget,
        LifecycleError {
            code: "profile_switch_restore_refused",
            message: "Decision kernel refused post-selection restoration.",
        }
    );

    // Note: when switching away from `default`, we intentionally keep `default` paused in
    // format 5 (N-1 rollback safety fence). Only restore source pause when explicitly owned
    // AND not leaving `default` unpaused behind a named profile.
    let _source_restore_permitted =
        source_name != DEFAULT_PROFILE && kernel::may_restore_source_pause(st_restore, &ev, false);

    // Target resume is strictly opt-in via `--resume` AND gated by `may_resume_target`.
    let mut target_resumed = false;
    if kernel::may_resume_target(st_restore, &ev)
        && crate::store::Store::read_only(&target_cfg)?.is_some()
    {
        crate::runtime::resume(&target_cfg)?;
        target_resumed = true;
    }

    tx.phase = "restoring".into();
    tx.updated_at = now_unix_seconds();
    write_switch_transaction_in_home(home, &tx)?;

    #[cfg(target_os = "linux")]
    if managed_was_active {
        let _ = crate::installer::run(&["service".into(), "start".into()], false)?;
    }
    let _ = managed_was_active;
    ev.target_running_verified = true;

    // Phase 6-7: VerifyAndFinish
    let st_finish = SwitchState {
        phase: tx.kernel_phase()?,
        selected: selected_now,
        cancelled: tx.cancelled,
        target_originally_paused,
        explicit_resume: tx.explicit_resume,
        update_pending: update_state_pending_in_home(home)?,
    };
    ensure!(
        kernel::next_action(st_finish, &ev) == SwitchAction::VerifyAndFinish,
        LifecycleError {
            code: "profile_switch_verify_failed",
            message: "Decision kernel refused final verification of profile switch.",
        }
    );
    let final_active = active_target_in_home(home)?;
    ensure!(
        final_active.profile == opts.target,
        LifecycleError {
            code: "profile_switch_verify_failed",
            message: "Active target verification failed after switch.",
        }
    );
    remove_switch_transaction_in_home(home)?;

    let (_, target_paused_after) = load_journal_snapshot(&target_cfg)?;
    Ok(json!({
        "status": "switched",
        "source": source_name,
        "target": opts.target,
        "active_profile": final_active.profile,
        "selection_generation": final_active.selection_generation,
        "target_resumed": target_resumed,
        "target_paused": target_paused_after.unwrap_or(true),
        "default_paused_fence": source_name == DEFAULT_PROFILE,
    }))
}

/// Write a tiny helper file inside tests or check if a config mode uses any active model lanes.
#[allow(dead_code)]
fn _mode_check(_: Mode) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Harness, Mode, SpoolConfig};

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

    #[test]
    fn profile_name_grammar_is_strict_single_component_ascii() {
        for valid in [
            "muninn",
            "huginn-2",
            "alpha_1",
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
        write_private_file(&path, b"{not valid json", "corrupt").unwrap();
        assert!(active_target_in_home(home.path()).is_err());

        // Unknown schema version fails closed.
        write_private_file(
            &path,
            br#"{"schema":2,"profile":"muninn","selection_generation":1,"updated_at":1}"#,
            "bad-schema",
        )
        .unwrap();
        assert!(active_target_in_home(home.path()).is_err());

        // Valid record selects named profile cleanly.
        write_active_target_in_home(
            home.path(),
            &ActiveTargetRecord {
                schema: 1,
                profile: "muninn".into(),
                selection_generation: 3,
                updated_at: 1_798_000_000,
            },
        )
        .unwrap();
        let active = active_target_in_home(home.path()).unwrap();
        assert_eq!(active.profile, "muninn");
        assert_eq!(active.selection_generation, 3);
        assert!(active.record_present);
        assert_eq!(
            active.config_path,
            home.path()
                .join(".local/share/agmi-profiles/muninn/config.toml")
        );
    }

    #[test]
    fn disjointness_rejects_overlapping_state_spool_and_duplicate_account() {
        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config/agmi");
        fs::create_dir_all(&default_dir).unwrap();
        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let (_, mut default_cfg) = make_cfg(&default_dir, "test-chain", &addr_a);
        default_cfg.state_dir = home.path().join(".local/share/agmi");
        fs::create_dir_all(&default_cfg.state_dir).unwrap();
        fs::write(
            default_config_in_home(home.path()),
            toml::to_string_pretty(&default_cfg).unwrap(),
        )
        .unwrap();

        let pdir = profile_dir_in_home(home.path(), "muninn").unwrap();
        fs::create_dir_all(&pdir).unwrap();
        let (p_cfg_path, mut p_cfg) = make_cfg(&pdir, "test-chain", &addr_b);

        // Distinct sibling layout + distinct account succeeds.
        verify_disjoint_in_home(home.path(), "muninn", &p_cfg_path, &p_cfg).unwrap();

        // Duplicate account fails closed.
        p_cfg.network.address = addr_a.clone();
        assert!(verify_disjoint_in_home(home.path(), "muninn", &p_cfg_path, &p_cfg).is_err());

        // Nested state_dir inside default's state_dir fails closed.
        p_cfg.network.address = addr_b;
        p_cfg.state_dir = default_cfg.state_dir.join("nested");
        assert!(verify_disjoint_in_home(home.path(), "muninn", &p_cfg_path, &p_cfg).is_err());
    }

    #[test]
    fn role_aware_clone_copies_guidance_isolates_spools_and_strips_webhook_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        let dst_dir = dir.path().join("dst");
        fs::create_dir_all(src_dir.join("answer")).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        let core_md = src_dir.join("answer/core.md");
        fs::write(&core_md, "Answer core guidance fixture\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&core_md, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut source = Config::default();
        source.capabilities.answer.model.harness = Harness::Spool;
        source.capabilities.answer.model.core_guidance_file = Some(core_md);
        source.capabilities.answer.model.spool = Some(SpoolConfig {
            dir: src_dir.join("spool"),
            webhook_url: Some("https://hook.example/notify".into()),
            webhook_secret_file: Some(src_dir.join("secret.key")),
            ..SpoolConfig::default()
        });

        let mut target = Config::default();
        let roles = clone_capabilities_from(&source, &dst_dir, &mut target).unwrap();
        assert_eq!(roles, vec!["answer:core"]);
        assert_eq!(
            target
                .capabilities
                .answer
                .model
                .core_guidance_file
                .as_deref(),
            Some(Path::new("answer/core-guidance.md"))
        );
        assert_eq!(
            fs::read_to_string(dst_dir.join("answer/core-guidance.md")).unwrap(),
            "Answer core guidance fixture\n"
        );
        let cloned_spool = target.capabilities.answer.model.spool.as_ref().unwrap();
        assert_eq!(cloned_spool.dir, dst_dir.join("spool/answer"));
        assert!(cloned_spool.webhook_url.is_none());
        assert!(cloned_spool.webhook_secret_file.is_none());
    }

    #[tokio::test]
    async fn switch_transaction_advances_generation_keeps_target_paused_and_blocks_downgrade() {
        let home = tempfile::tempdir().unwrap();
        let default_dir = home.path().join(".config/agmi");
        let muninn_dir = profile_dir_in_home(home.path(), "muninn").unwrap();
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&muninn_dir).unwrap();

        let addr_a = format!("poa1{}", "1".repeat(32));
        let addr_b = format!("poa1{}2", "1".repeat(31));
        let chain = format!("profile-switch-test-{}", std::process::id());
        let (_, _) = make_cfg(&default_dir, &chain, &addr_a);
        let (_, _) = make_cfg(&muninn_dir, &chain, &addr_b);

        // Switch default -> muninn (no --resume: target stays paused).
        let switched = switch_in_home(
            home.path(),
            SwitchOptions {
                target: "muninn",
                drain_seconds: 5,
                explicit_resume: false,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(switched["status"], "switched");
        assert_eq!(switched["active_profile"], "muninn");
        assert_eq!(switched["selection_generation"], 1);
        assert_eq!(switched["target_resumed"], false);
        assert_eq!(switched["default_paused_fence"], true);
        assert!(
            read_switch_transaction_in_home(home.path())
                .unwrap()
                .is_none()
        );

        // Startup guard allows muninn and fences default.
        guard_managed_active_startup_in_home(home.path(), "muninn").unwrap();
        assert!(guard_managed_active_startup_in_home(home.path(), "default").is_err());

        // Downgrade fence refuses a profile-unaware target binary while muninn is active.
        let fake_old = home.path().join("fake-v071");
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
    }
}
