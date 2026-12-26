use super::*;
use crate::lifecycle::update_state::{self, Header, Record};
use crate::store::migration::{self, UpgradeKind};
type InstallLock = update_state::Lease;
use crate::fs_util::Sha256;
use std::os::fd::AsRawFd;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    },
    path::{Component, Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, LazyLock, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering},
    },
    time::Duration,
};

const UNITS: [(&str, &str, &str); 3] = [
    (
        "agmi.service",
        "unit_agmi_service_sha256",
        include_str!("../../deploy/agmi.service"),
    ),
    (
        "agmi-health.service",
        "unit_agmi_health_service_sha256",
        include_str!("../../deploy/agmi-health.service"),
    ),
    (
        "agmi-health.timer",
        "unit_agmi_health_timer_sha256",
        include_str!("../../deploy/agmi-health.timer"),
    ),
];
const WANTS_LINKS: [(&str, &str); 2] = [
    ("agmi.service", "default.target.wants"),
    ("agmi-health.timer", "timers.target.wants"),
];
const ARTIFACTS: [&str; 5] = [
    "agmi",
    "agmi.service",
    "agmi-health.service",
    "agmi-health.timer",
    "MANIFEST",
];
const RESERVE_KIB: u64 = 262_144;
const MARGIN_KIB: u64 = 4096;
const CAPTURE_LIMIT: usize = 256 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_MAX_BYTES: usize = 65_536;
static CANCELLED: AtomicI32 = AtomicI32::new(0);
static CANCELLED_FLAG: LazyLock<Arc<AtomicBool>> =
    LazyLock::new(|| Arc::new(AtomicBool::new(false)));
static SIGNAL_OWNER: Mutex<()> = Mutex::new(());
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct InstallerCancellation {
    _signals: crate::os::terminal::SignalGuard,
    _owner: MutexGuard<'static, ()>,
}
impl InstallerCancellation {
    fn acquire() -> Result<Self> {
        let owner = SIGNAL_OWNER
            .try_lock()
            .map_err(|_| installer_preflight_error("installer_busy"))?;
        CANCELLED.store(0, Ordering::Relaxed);
        CANCELLED_FLAG.store(false, Ordering::Relaxed);
        extern "C" fn cancel(signal: libc::c_int) {
            CANCELLED.store(signal, Ordering::Relaxed);
            CANCELLED_FLAG.store(true, Ordering::Relaxed);
        }
        let signals = crate::os::terminal::SignalGuard::install(
            &[libc::SIGHUP, libc::SIGINT, libc::SIGTERM],
            cancel,
        )
        .map_err(|_| anyhow::anyhow!("cannot own installer cancellation"))?;
        Ok(Self {
            _signals: signals,
            _owner: owner,
        })
    }
}
fn checkpoint() -> Result<()> {
    ensure!(
        CANCELLED.load(Ordering::Relaxed) == 0,
        "installer interrupted"
    );
    Ok(())
}

fn read_bounded_drain(mut reader: impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(kept),
            Ok(n) => {
                let room = limit.saturating_sub(kept.len());
                if room > 0 {
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn capture(command: &mut Command, cancellable: bool) -> Result<Output> {
    let mut started = false;
    capture_tracked(command, cancellable, &mut started)
}

fn capture_tracked(command: &mut Command, cancellable: bool, started: &mut bool) -> Result<Output> {
    if cancellable {
        checkpoint()?;
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    *started = true;
    let stdout = child.stdout.take().context("missing child stdout")?;
    let stderr = child.stderr.take().context("missing child stderr")?;
    std::thread::scope(|scope| {
        let out = scope.spawn(move || read_bounded_drain(stdout, CAPTURE_LIMIT));
        let err = scope.spawn(move || read_bounded_drain(stderr, CAPTURE_LIMIT));
        let mut forwarded = false;
        let mut forward_error = None;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(error);
                }
            }
            let signal = CANCELLED.load(Ordering::Relaxed);
            if cancellable && signal != 0 && !forwarded {
                if let Err(error) = crate::os::process::kill_process(child.id(), signal)
                    && error.raw_os_error() != Some(libc::ESRCH)
                {
                    forward_error = Some(error);
                }
                forwarded = true;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if let Some(error) = forward_error {
            let mut evidence = installer_evidence(None);
            evidence["failure_code"] = json!("interrupted");
            evidence["signal_forward_failed"] = json!(true);
            return Err(anyhow::Error::new(error).context(InstallerError { evidence }));
        }
        let stdout = out
            .join()
            .map_err(|_| anyhow::anyhow!("child stdout reader failed"))??;
        let stderr = err
            .join()
            .map_err(|_| anyhow::anyhow!("child stderr reader failed"))??;
        Ok(Output {
            status: status?,
            stdout,
            stderr,
        })
    })
}

fn owned_random_hex128() -> Result<String> {
    let mut raw = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut raw)?;
    let mut out = String::with_capacity(32);
    for byte in raw {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

struct OwnedPath {
    path: PathBuf,
    identity: (u64, u64),
    directory: bool,
    owned_children: Vec<(PathBuf, (u64, u64))>,
    armed: bool,
}
impl OwnedPath {
    fn record(path: PathBuf, directory: bool) -> Result<Self> {
        let metadata = fs::symlink_metadata(&path)?;
        Ok(Self {
            path,
            identity: (metadata.dev(), metadata.ino()),
            directory,
            owned_children: Vec::new(),
            armed: true,
        })
    }
    fn track_child_identity(&mut self, child: PathBuf, identity: (u64, u64)) {
        self.owned_children.push((child, identity));
    }
    fn directory(parent: &Path, _prefix: &str) -> Result<Self> {
        for _ in 0..1000 {
            checkpoint()?;
            let suffix = owned_random_hex128()?;
            let path = parent.join(format!(".agmi-owned-{suffix}"));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let owned = Self::record(path, true)?;
                    fs::set_permissions(&owned.path, fs::Permissions::from_mode(0o700))?;
                    return Ok(owned);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        anyhow::bail!("cannot allocate private installer directory")
    }
}
impl Drop for OwnedPath {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if (meta.dev(), meta.ino()) != self.identity {
            return;
        }
        if self.directory {
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return;
            }
            for (child, id) in self.owned_children.iter().rev() {
                if fs::symlink_metadata(child)
                    .is_ok_and(|cm| (cm.dev(), cm.ino()) == *id && !cm.file_type().is_dir())
                {
                    let _ = fs::remove_file(child);
                }
            }
            let _ = fs::remove_dir(&self.path);
        } else if !meta.file_type().is_dir() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn hex(value: &str, length: usize) -> bool {
    crate::fs_util::is_lower_hex(value, length)
}
fn valid_id(value: &str) -> bool {
    value.strip_prefix("r-").is_some_and(|hash| hex(hash, 64))
}
fn regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "artifact is not a regular file");
    Ok(file)
}

mod process;
mod repair;
mod staging;
mod upgrade_inputs;
#[cfg(any(target_os = "linux", test))]
pub(super) use process::matching_bracket;
pub(super) use process::observe_selected_into;
use process::*;
#[cfg(target_os = "linux")]
pub(super) use process::{journal_bracket, observe_process_into, self_start_ticks};
#[cfg(target_os = "linux")]
pub(super) use repair::with_advisory_owner;
use repair::*;
pub(super) use repair::{
    guard_managed_recovery, guard_managed_run, guard_managed_run_for_target, installed_identity,
    managed_overlap_config_path, managed_root, pending_update_state, pending_update_target,
    verify_managed_stopped_for_config, with_repair_runtime,
};
use staging::*;
use upgrade_inputs::*;

#[derive(serde::Serialize)]
struct BootstrapRecovery {
    disable_command_succeeded: bool,
    definitions_restored: bool,
    manager_reload_succeeded: bool,
}

fn startup_config(path: &Path) -> Result<crate::config::Config> {
    let config = crate::config::Config::load(path)?;
    config.validate()?;
    config.load_origin_policy(path)?;
    Ok(config)
}

struct Installation {
    home: PathBuf,
    root: PathBuf,
    bin: PathBuf,
    units: PathBuf,
    config: PathBuf,
    state_dir: Option<PathBuf>,
    systemctl: PathBuf,
    analyze: PathBuf,
    phase: &'static str,
    staging: &'static str,
    activation: &'static str,
    service: &'static str,
    failure: &'static str,
    stop_on_failure: bool,
    migration_only: bool,
    migrate: bool,
    force_drain: bool,
    automatic: bool,
    already_current: bool,
    transaction: Option<Record>,
    restoration: Value,
    proposal: Value,
    expected_token: Option<String>,
    inspection: Option<crate::store::migration::UpgradeInspection>,
    compatibility: Value,
    migration: Value,
    preview: Option<Value>,
    lock: Option<InstallLock>,
    output: String,
    manager: Value,
    bootstrap_recovery: Option<BootstrapRecovery>,
    #[cfg(test)]
    proc_root: PathBuf,
}
impl Installation {
    fn new(home: PathBuf) -> Result<Self> {
        ensure!(home.is_absolute(), "HOME must be absolute");
        let config = crate::profile::active_config_path_in_home(&home)?;
        Self::new_for_config(home, config)
    }

    fn new_for_config(home: PathBuf, config: PathBuf) -> Result<Self> {
        ensure!(home.is_absolute(), "HOME must be absolute");
        Ok(Self {
            root: home.join(".local/share/agmi/releases"),
            bin: home.join(".local/bin"),
            units: home.join(".config/systemd/user"),
            config,
            state_dir: None,
            home,
            systemctl: "systemctl".into(),
            analyze: "systemd-analyze".into(),
            phase: "preflight",
            staging: "not_started",
            activation: "not_started",
            service: "unknown",
            failure: "preparation_failed",
            stop_on_failure: false,
            migration_only: false,
            migrate: false,
            force_drain: false,
            automatic: false,
            already_current: false,
            transaction: None,
            restoration: json!({"status":"not_needed","runtime":"unknown","timer":"unknown","pause_state":"unknown","verified":false}),
            proposal: json!({}),
            expected_token: None,
            inspection: None,
            compatibility: Value::Null,
            migration: Value::Null,
            preview: None,
            lock: None,
            manager: Value::Null,
            output: String::new(),
            bootstrap_recovery: None,
            #[cfg(test)]
            proc_root: "/proc".into(),
        })
    }
    fn evidence(&self, success: bool) -> Value {
        installer_evidence(Some(
            &json!({"stage":self.phase,"staging":self.staging,"activation":self.activation,
            "service":self.service,"failure_code":if success { "none" } else { self.failure },
            "bootstrap_recovery":self.bootstrap_recovery,
            "operation_mode":self.transaction.as_ref().map_or("unknown", |record| {
                if record.payload["explicit_maintenance"] == true { "maintenance" } else { "standard" }
            }),
            "compatibility":self.compatibility,"migration":self.migration,"restoration":self.restoration}),
        ))
    }
    fn record_migration_failure(&mut self, status: Option<Value>, expected: Option<&str>) {
        let observed = status.filter(|status| {
            status["pending"] == true
                || (status["phase"] == "complete"
                    && status["token"].as_str().is_some_and(|token| {
                        Some(token) == self.migration["token"].as_str().or(expected)
                    }))
        });
        if !matches!(
            self.migration["phase"].as_str(),
            Some("complete" | "recovery_required")
        ) {
            self.migration["phase"] = json!("failed");
        }
        if let Some(status) = observed {
            self.migration = json!({
                "phase":if status["pending"] == true { "recovery_required" } else { "complete" },
                "participation_resumed":self.migration["participation_resumed"].as_bool(),
                "release_id":self.migration["release_id"],
                "token":status["token"],"target_journal_format":status["target_journal_format"],
                "recovery_supported":status["recovery_supported"],
                "further_migration_required":status["further_migration_required"],
                "pending":status["pending"],
                "recovery_prerequisite":if status["recovery_prerequisite"].is_string() {
                    Some("authority_adoption")
                } else { None }});
        }
    }

    fn maintenance(&self) -> bool {
        self.migrate
            && self.inspection.as_ref().is_some_and(|inspection| {
                inspection.kind != UpgradeKind::Compatible || self.expected_token.is_some()
            })
    }

    fn inspect_upgrade(&mut self) -> Result<PathBuf> {
        let inspection = migration::inspect_upgrade(&self.config)?;
        let required = inspection.kind != UpgradeKind::Compatible;
        let classification = match inspection.kind {
            UpgradeKind::Compatible => "compatible",
            UpgradeKind::MarkerOnly => "marker_only",
            UpgradeKind::Conversion => "conversion",
            UpgradeKind::Pending => "pending",
        };
        self.compatibility = json!({"classification":classification,
            "migration_required":required,"target_journal_format":CURRENT_JOURNAL_FORMAT});
        self.migration = json!({"phase":if required { "required" } else { "not_required" },
            "participation_resumed":false});
        self.failure = "migration_conflict";
        if let Some(previous) = &self.inspection {
            ensure!(
                previous.source_sha256 == inspection.source_sha256,
                "configuration changed during upgrade"
            );
            ensure!(
                previous.state_dir == inspection.state_dir,
                "state location changed during upgrade"
            );
        }
        if required && !self.migrate && !self.migration_only {
            self.migrate = true;
        }
        if required
            && inspection.kind != UpgradeKind::Pending
            && self.proposal == json!({})
            && self.expected_token.is_none()
            && self
                .transaction
                .as_ref()
                .is_none_or(|r| r.payload["authorization"] == "preserving")
        {
            match migration::automatic_upgrade(&self.config)? {
                migration::AutomaticUpgrade::Preserving => self.automatic = true,
                migration::AutomaticUpgrade::DecisionRequired(reason) => {
                    self.failure = "decision_required";
                    self.migration["phase"] = json!("decision_required");
                    self.migration["decision_reason"] = json!(reason);
                    anyhow::bail!(
                        "canonical migration requires an explicit policy or authority decision"
                    );
                }
            }
        }
        if inspection.kind == UpgradeKind::Pending
            || (inspection.kind == UpgradeKind::Compatible && self.expected_token.is_some())
        {
            let status = match &inspection.pending {
                Some(status) => status.clone(),
                None => migration::status(&inspection.state_dir)?,
            };
            self.migration = json!({"phase":"recovery_required","participation_resumed":false,
                "token":status["token"],"target_journal_format":status["target_journal_format"],
                "recovery_supported":status["recovery_supported"],
                "further_migration_required":status["further_migration_required"],
                "pending":status["pending"],
                "recovery_prerequisite":if status["recovery_prerequisite"].is_string() {
                    Some("authority_adoption")
                } else { None }});
            if inspection.kind == UpgradeKind::Pending {
                self.failure = "migration_conflict";
                ensure!(
                    self.proposal == json!({}),
                    "pending recovery does not accept a new proposal"
                );
                ensure!(
                    status["recovery_supported"] == true,
                    "sealed recovery is unsupported"
                );
            }
            if self.expected_token.is_some()
                && matches!(
                    inspection.kind,
                    UpgradeKind::Pending | UpgradeKind::Compatible
                )
            {
                ensure!(
                    status["token"].as_str() == self.expected_token.as_deref(),
                    "sealed continuation token changed"
                );
                if inspection.kind == UpgradeKind::Compatible {
                    ensure!(
                        status["phase"] == "complete" && inspection.paused == Some(true),
                        "completed migration no longer has its stopped intent"
                    );
                }
            }
        }
        if required && inspection.kind != UpgradeKind::Pending {
            migration::validate_upgrade_proposal(&self.config, &self.proposal)?;
            if inspection.kind == UpgradeKind::MarkerOnly {
                ensure!(
                    self.proposal == json!({}) && self.expected_token.is_none(),
                    "marker-only migration does not accept a policy or external approval"
                );
            }
            if self.expected_token.is_some() && inspection.journal_format.is_some_and(|v| v >= 3) {
                ensure!(
                    inspection.paused == Some(true),
                    "approved pause intent changed"
                );
            }
        }
        let state = inspection.state_dir.clone();
        self.inspection = Some(inspection);
        Ok(state)
    }

    fn systemctl(&self, arguments: &[&str], cancellable: bool) -> Result<Output> {
        let mut command = Command::new(&self.systemctl);
        command.arg("--user").args(arguments);
        command.env_remove("NOTIFY_SOCKET");
        apply_verified_user_dbus_env(&mut command);
        capture(&mut command, cancellable)
    }
    fn systemctl_probe(&self, arguments: &[&str], cancellable: bool) -> Result<Output> {
        if cancellable {
            checkpoint()?;
            CANCELLED_FLAG.store(CANCELLED.load(Ordering::Relaxed) != 0, Ordering::Relaxed);
        }
        let mut command = Command::new(&self.systemctl);
        command.arg("--user").args(arguments);
        command.env_remove("NOTIFY_SOCKET");
        apply_verified_user_dbus_env(&mut command);
        let probe = crate::os::process::run_bounded_probe(
            command,
            crate::os::process::ProbeOptions {
                timeout: PROBE_TIMEOUT,
                max_bytes: PROBE_MAX_BYTES,
                capture_stderr: true,
                fail_on_truncation: false,
                cancel: cancellable.then(|| Arc::clone(&CANCELLED_FLAG)),
            },
        )
        .map_err(|err| match err {
            crate::os::process::ProbeError::Cancelled => anyhow::anyhow!("installer interrupted"),
            crate::os::process::ProbeError::Timeout => anyhow::anyhow!("manager probe timed out"),
            crate::os::process::ProbeError::Truncated => anyhow::anyhow!("manager output limit"),
            crate::os::process::ProbeError::Spawn(e)
            | crate::os::process::ProbeError::Setup(e)
            | crate::os::process::ProbeError::Read(e)
            | crate::os::process::ProbeError::Wait(e) => e.into(),
        })?;
        Ok(Output {
            status: probe.status,
            stdout: probe.stdout,
            stderr: probe.stderr,
        })
    }
    fn control(&self, arguments: &[&str]) -> Result<()> {
        ensure!(
            self.systemctl(arguments, true)?.status.success(),
            "systemd operation failed"
        );
        Ok(())
    }
    fn property(&self, unit: &str, property: &str, cancellable: bool) -> Result<String> {
        let output = self.systemctl_probe(
            &["show", unit, &format!("--property={property}"), "--value"],
            cancellable,
        )?;
        ensure!(output.status.success(), "cannot inspect loaded unit");
        Ok(String::from_utf8(output.stdout)?
            .trim_end_matches('\n')
            .to_owned())
    }
    fn manager_entry(&self, unit: &'static str, probe: bool) -> Value {
        let properties = if probe {
            "--property=LoadState,ActiveState,SubState,UnitFileState,MainPID,Description,Result,ExecMainStatus"
        } else {
            "--property=LoadState,ActiveState,SubState,UnitFileState,MainPID,Description"
        };
        let output = self.systemctl_probe(&["show", unit, properties], false);
        let text = output.as_ref().ok().and_then(|output| {
            (output.stdout.len() <= 4096)
                .then(|| std::str::from_utf8(&output.stdout).ok())
                .flatten()
        });
        let field = |name| {
            let mut values = text?.lines().filter_map(|line| {
                let (key, value) = line.split_once('=')?;
                (key == name).then_some(value)
            });
            let value = values.next()?;
            (value.len() <= 256 && values.next().is_none()).then_some(value)
        };
        let load = field("LoadState");
        let active = field("ActiveState");
        let substate = field("SubState");
        let result = probe.then(|| (field("Result"), field("ExecMainStatus")));
        let error = if load == Some("not-found") {
            Some("unavailable")
        } else if !output.as_ref().is_ok_and(|output| output.status.success()) {
            Some("client_error")
        } else if load.is_none()
            || active.is_none()
            || substate.is_none()
            || result == Some((None, None))
        {
            Some("unavailable")
        } else {
            None
        };
        manager_unit_entry(
            unit,
            ManagerUnitProperties {
                load,
                active,
                substate,
                unit_file_state: field("UnitFileState"),
                pid: field("MainPID"),
                description: field("Description"),
                probe: result,
                error,
            },
        )
    }
    /// Typed, sanitized manager identity for `service status`: the
    /// independently observed controller, health probe (with result/exit),
    /// and health timer units. Never fails; gaps are explicit unavailable
    /// or client-error entries. The free-text `.data.output` is retained
    /// separately and stays untrusted.
    fn manager_snapshot(&self) -> Value {
        let installed = fs::read_link(self.root.join("current"))
            .ok()
            .and_then(|p| p.to_str().filter(|id| valid_id(id)).map(str::to_owned));
        json!({
            "installed_release": installed,
            "controller": self.manager_entry("agmi.service", false),
            "health_probe": self.manager_entry("agmi-health.service", true),
            "health_timer": self.manager_entry("agmi-health.timer", false),
        })
    }
    fn account_context(&self) -> Result<()> {
        ensure!(
            resolve_missing(&self.home)? == resolve_missing(&crate::store::account_home()?)?,
            "HOME differs from the operating-system account home"
        );
        Ok(())
    }
    fn manager_context(&self) -> Result<()> {
        self.manager_search_context()?;
        self.manager_loaded_context()
    }
    fn manager_search_context(&self) -> Result<()> {
        let output = self.systemctl_probe(&["show", "--property=UnitPath", "--value"], true)?;
        ensure!(output.status.success(), "cannot inspect manager unit paths");
        let paths = String::from_utf8(output.stdout)?;
        let units = resolve_missing(&self.units)?;
        ensure!(
            paths
                .split_whitespace()
                .any(|path| { resolve_missing(Path::new(path)).is_ok_and(|path| path == units) }),
            "manager does not load this installation's unit directory"
        );
        Ok(())
    }
    fn manager_loaded_context(&self) -> Result<()> {
        for (unit, _, _) in UNITS {
            match self.property(unit, "LoadState", true)?.as_str() {
                "not-found" => {}
                "masked" => {
                    let loaded = self.property(unit, "FragmentPath", true)?;
                    if !loaded.is_empty() {
                        self.unit_path(unit)?;
                    } else {
                        ensure!(
                            fs::read_link(self.units.join(unit)).ok().as_deref()
                                == Some(Path::new("/dev/null")),
                            "masked unit belongs to another installation"
                        );
                    }
                }
                _ => {
                    if let Err(err) = self.unit_path(unit) {
                        let loaded = self.property(unit, "FragmentPath", true)?;
                        let expected = self.units.join(unit);
                        let both_missing = !loaded.is_empty()
                            && fs::symlink_metadata(&loaded)
                                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                            && fs::symlink_metadata(&expected)
                                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
                        if !both_missing
                            || resolve_missing(Path::new(&loaded))? != resolve_missing(&expected)?
                        {
                            return Err(err);
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn unit_path(&self, unit: &str) -> Result<()> {
        self.unit_path_cancellable(unit, true)
    }
    fn unit_path_cancellable(&self, unit: &str, cancellable: bool) -> Result<()> {
        let loaded = self.property(unit, "FragmentPath", cancellable)?;
        ensure!(!loaded.is_empty(), "loaded unit has no file identity");
        ensure!(
            fs::canonicalize(loaded)? == fs::canonicalize(self.units.join(unit))?,
            "loaded unit belongs to another installation"
        );
        Ok(())
    }
    fn active(&self, unit: &str) -> Result<bool> {
        match self.property(unit, "LoadState", true)?.as_str() {
            "not-found" => Ok(false),
            "loaded" => match self.property(unit, "ActiveState", true)?.as_str() {
                "active" | "reloading" => Ok(true),
                "inactive" | "failed" => Ok(false),
                _ => anyhow::bail!("service intent is transitional or unavailable"),
            },
            _ => anyhow::bail!("service load state is unavailable"),
        }
    }
    fn stop_units(&self, cancellable: bool) -> Result<()> {
        let mut failed = false;
        for (unit, _, _) in UNITS.iter().rev() {
            match self.property(unit, "LoadState", cancellable) {
                Ok(load) if load == "not-found" => {}
                Ok(_) => {
                    if !self
                        .systemctl(&["stop", unit], cancellable)
                        .is_ok_and(|o| o.status.success())
                    {
                        failed = true;
                    }
                }
                Err(_) => failed = true,
            }
        }
        ensure!(!failed, "cannot stop every unit");
        Ok(())
    }
    fn verify_stopped(&self) -> Result<()> {
        for unit in ["agmi.service", "agmi-health.service", "agmi-health.timer"] {
            let state = self.property(unit, "ActiveState", true)?;
            ensure!(
                matches!(state.as_str(), "inactive" | "failed"),
                "unit did not stop"
            );
        }
        ensure!(
            self.property("agmi.service", "MainPID", true)? == "0",
            "stopped runtime still owns a process"
        );
        Ok(())
    }
    fn verify_upgrade_stopped(&self) -> Result<()> {
        self.verify_stopped()?;
        for unit in ["agmi.service", "agmi-health.service"] {
            let group = self.property(unit, "ControlGroup", true)?;
            if !group.is_empty() {
                Self::verify_empty_cgroup(Path::new("/sys/fs/cgroup"), &group)?;
            }
        }
        Ok(())
    }

    fn verify_empty_cgroup(root: &Path, group: &str) -> Result<()> {
        let group = Path::new(group);
        ensure!(
            group.is_absolute()
                && group
                    .components()
                    .all(|part| { matches!(part, Component::RootDir | Component::Normal(_)) }),
            "invalid unit cgroup location"
        );
        let directory = root.join(group.strip_prefix("/")?);
        match fs::read_to_string(directory.join("cgroup.events")) {
            Ok(events) => ensure!(
                events
                    .lines()
                    .any(|line| { line.split_whitespace().eq(["populated", "0"]) }),
                "stopped unit still owns descendants"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ensure!(!directory.try_exists()?, "cannot verify unit descendants");
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
    /// Normalize existing systemd `.wants/` symlinks that `systemctl enable` dereferenced
    /// into a release-specific `releases/r-<hash>/<unit>` path (including dangling ones
    /// left behind after pruning) so they follow `releases/current/<unit>` instead. Never
    /// creates missing `.wants/` links (preserving boot-disabled intent) and never modifies
    /// operator-owned links targeting paths outside `self.root`.
    pub(super) fn normalize_wants_links(&self) -> Result<bool> {
        let canonical_root = fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        let mut changed = false;
        for (unit, wants_dir) in WANTS_LINKS {
            let dir = self.units.join(wants_dir);
            let link = dir.join(unit);
            match fs::symlink_metadata(&link) {
                Ok(meta) if meta.file_type().is_symlink() => {}
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            }
            let desired = self.root.join("current").join(unit);
            let target = fs::read_link(&link)?;
            if target == desired {
                continue;
            }
            let resolved = if target.is_absolute() {
                target
            } else {
                dir.join(target)
            };
            if release_id_in_path(&self.root, &resolved).is_none()
                && release_id_in_path(&canonical_root, &resolved).is_none()
            {
                continue;
            }
            let dir_meta = fs::symlink_metadata(&dir)?;
            ensure!(
                dir_meta.file_type().is_dir() && !dir_meta.file_type().is_symlink(),
                "systemd wants directory must be a real directory"
            );
            account_owned(&dir)?;
            replace_link(&desired, &link)?;
            sync_directory(&dir)?;
            changed = true;
        }
        Ok(changed)
    }

    fn verify_autostart_disabled(&self) -> Result<()> {
        for unit in ["agmi.service", "agmi-health.timer"] {
            ensure!(
                matches!(
                    self.property(unit, "UnitFileState", true)?.as_str(),
                    "disabled" | "linked" | "linked-runtime"
                ),
                "boot activation remains enabled"
            );
        }
        Ok(())
    }
    fn definition_targets(&self) -> Result<[Option<PathBuf>; UNITS.len()]> {
        let mut targets: [Option<PathBuf>; UNITS.len()] = Default::default();
        for ((unit, _, _), target) in UNITS.iter().zip(&mut targets) {
            let definition = self.units.join(unit);
            *target = match fs::symlink_metadata(&definition) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    Some(fs::read_link(&definition)?)
                }
                Ok(_) => None,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
        }
        Ok(targets)
    }
    fn disable_autostart(&mut self) -> Result<()> {
        let targets = self.definition_targets()?;
        let runtime_enabled = self.property("agmi.service", "UnitFileState", true)?
            == "enabled-runtime"
            || self.property("agmi-health.timer", "UnitFileState", true)? == "enabled-runtime";
        // Remove runtime links while persistent definitions still exist for lookup.
        let disabled = (if runtime_enabled {
            self.control(&[
                "disable",
                "--runtime",
                "--no-reload",
                "agmi.service",
                "agmi-health.timer",
            ])
        } else {
            Ok(())
        })
        .and_then(|()| {
            self.control(&[
                "disable",
                "--no-reload",
                "agmi.service",
                "agmi-health.timer",
            ])
        });
        // systemd can remove definition links even when disable fails.
        // Restore their original targets before reporting failure or cancellation.
        let mut restored = Ok(());
        for ((unit, _, _), target) in UNITS.iter().zip(&targets) {
            let Some(target) = target else {
                continue;
            };
            let definition = self.units.join(unit);
            let result = match fs::symlink_metadata(&definition) {
                Ok(metadata)
                    if metadata.file_type().is_symlink()
                        && fs::read_link(&definition).as_ref().ok() == Some(target) =>
                {
                    Ok(())
                }
                Ok(_) => Err(std::io::Error::other(
                    "unit definition changed during disable",
                )),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    symlink(target, &definition)
                }
                Err(error) => Err(error),
            };
            restored = restored.and(result.map_err(anyhow::Error::from));
        }
        restored = restored.and(sync_directory(&self.units));
        let reloaded = self.systemctl(&["daemon-reload"], false);
        let reload_succeeded = reloaded
            .as_ref()
            .is_ok_and(|output| output.status.success());
        for ((unit, _, _), target) in UNITS.iter().zip(&targets) {
            if let Some(target) = target
                && fs::read_link(self.units.join(unit)).as_ref().ok() != Some(target)
            {
                restored = Err(anyhow::anyhow!("unit definition changed during reload"));
            }
        }
        self.bootstrap_recovery = Some(BootstrapRecovery {
            disable_command_succeeded: disabled.is_ok(),
            definitions_restored: restored.is_ok(),
            manager_reload_succeeded: reload_succeeded,
        });
        if restored.is_err() || !reload_succeeded {
            self.failure = "bootstrap_recovery_failed";
        }
        disabled?;
        restored?;
        ensure!(reload_succeeded, "cannot reload restored unit definitions");
        self.verify_autostart_disabled()
    }
    pub(super) fn canonical_definitions_verified(&self) -> bool {
        std::iter::once(("agmi", self.bin.join("agmi")))
            .chain(
                UNITS
                    .iter()
                    .map(|(unit, _, _)| (*unit, self.units.join(unit))),
            )
            .all(|(name, dest)| {
                fs::read_link(&dest).ok().as_deref()
                    == Some(self.root.join("current").join(name).as_path())
            })
            && UNITS
                .iter()
                .all(|(unit, _, _)| !exists(&self.units.join(format!("{unit}.d"))).unwrap_or(true))
    }
    pub(super) fn cancel_pending_update(&self, expected_nonce: Option<&str>) -> Result<()> {
        let has_lease = self.lock.as_ref().is_some_and(|lock| !lock.inherited);
        if !has_lease {
            return Ok(());
        }
        let Some(mut record) = update_state::read(&self.root)? else {
            return Ok(());
        };
        let nonce_ok = expected_nonce.is_none_or(|nonce| record.header.nonce == nonce);
        ensure!(nonce_ok, "update record nonce changed before cancellation");
        let next_cancelled = crate::decision::lifecycle::cancel(
            record.cancelled,
            crate::decision::lifecycle::Mutation::Validated,
            has_lease,
            nonce_ok,
        );
        if next_cancelled != record.cancelled {
            record.cancelled = next_cancelled;
            update_state::save(&self.root, &record)?;
        }
        Ok(())
    }
    fn loaded(&self, id: &str) -> Result<()> {
        self.loaded_cancellable(id, true)
    }
    fn loaded_cancellable(&self, id: &str, cancellable: bool) -> Result<()> {
        for (unit, _, _) in UNITS {
            self.unit_path_cancellable(unit, cancellable)?;
            ensure!(
                self.property(unit, "Description", cancellable)?
                    .ends_with(&format!("[release={id}]")),
                "loaded identity mismatch"
            );
            ensure!(
                self.property(unit, "DropInPaths", cancellable)?.is_empty(),
                "unsupported loaded overrides"
            );
        }
        ensure!(
            self.property("agmi.service", "TimeoutStopUSec", cancellable)? == "infinity",
            "incompatible loaded stop deadline"
        );
        Ok(())
    }
    fn verify_units(&mut self, release: &Path) -> Result<()> {
        self.failure = "unit_invalid";
        let mut command = Command::new(&self.analyze);
        command.args(["--user", "verify"]);
        apply_verified_user_dbus_env(&mut command);
        for (unit, _, _) in UNITS {
            command.arg(release.join(unit));
        }
        ensure!(
            capture(&mut command, true)?.status.success(),
            "invalid release units"
        );
        Ok(())
    }
    fn prepare(&mut self, activation: bool) -> Result<InstallLock> {
        for path in std::iter::once(&self.root)
            .chain(activation.then_some(&self.bin))
            .chain(activation.then_some(&self.units))
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        }
        ensure!(
            !fs::symlink_metadata(&self.root)?.file_type().is_symlink(),
            "linked releases directory"
        );
        InstallLock::acquire_or_reuse(&self.root)
    }
    fn fresh(&self) -> Result<()> {
        for path in [self.root.join("current"), self.bin.join("agmi")]
            .into_iter()
            .chain(UNITS.iter().map(|(unit, _, _)| self.units.join(unit)))
        {
            ensure!(!exists(&path)?, "installation already exists; use update");
        }
        Ok(())
    }
    fn legacy_size(&self) -> Result<u64> {
        let mut total = 0;
        for path in [self.bin.join("agmi")]
            .into_iter()
            .chain(UNITS.iter().map(|(unit, _, _)| self.units.join(unit)))
        {
            match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_file() => total += metadata.blocks().div_ceil(2),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(total)
    }
    fn space_at(path: &Path, required: u64, label: &str, output: &mut String) -> Result<()> {
        use std::fmt::Write;
        let available = crate::os::account::available_bytes(path)
            .map_err(|_| anyhow::anyhow!("cannot inspect free space"))?
            / 1024;
        writeln!(
            output,
            "space_{label}_available_kib={available} required_kib={required}"
        )?;
        ensure!(
            available >= required,
            installer_preflight_error("insufficient_space")
        );
        Ok(())
    }
    fn space_checks(&mut self, binary: &Path, incoming_kib: u64, activation: bool) -> Result<()> {
        use std::fmt::Write;
        self.failure = "configuration_invalid";
        let state = if self.migrate || (!self.migration_only && exists(&self.root.join("current"))?)
        {
            self.inspect_upgrade()?
        } else {
            // Only the retained binary interprets its legacy config, and only
            // to report the state path. No runtime or journal command is run.
            let retained_binary;
            let binary = if self.migration_only {
                let selected = fs::read_link(self.root.join("current"))?;
                let id = selected.to_str().context("invalid retained release")?;
                let release = self.root.join(id);
                validate_release_metadata(&release, id, true)?;
                ensure!(
                    matches!(
                        metadata(
                            &fs::read_to_string(release.join("MANIFEST"))?,
                            "journal_schema"
                        )?,
                        "2" | "3" | "4"
                    ),
                    "migration-only requires a retained format2, format3 or format4 release"
                );
                retained_binary = release.join("agmi");
                retained_binary.as_path()
            } else {
                binary
            };
            let result = capture(
                Command::new(binary)
                    .arg("--config")
                    .arg(&self.config)
                    .args(["config", "state-path"]),
                true,
            )
            .map_err(|error| {
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
                {
                    installer_preflight_error("candidate_execution_unavailable")
                } else {
                    error
                }
            })?;
            if !result.status.success() {
                // The ordinary parser stays strict. Recognized historical state
                // gets actionable refusal, never an implicit migration.
                let _ = self.inspect_upgrade();
                anyhow::bail!("cannot inspect configured state path");
            }
            PathBuf::from(String::from_utf8(result.stdout)?.trim_end_matches('\n'))
        };
        ensure!(state.is_absolute(), "state path must be absolute");
        let canonical_state = resolve_missing(&state)?;
        let canonical_root = fs::canonicalize(&self.root)?;
        ensure!(
            !canonical_state.starts_with(canonical_root),
            "state must remain outside releases"
        );
        let mut parent = canonical_state.as_path();
        while !parent.is_dir() {
            parent = parent.parent().context("cannot locate state filesystem")?;
        }
        self.failure = "preparation_failed";
        let retained = allocated_kib(&self.root)?;
        let legacy = self.legacy_size()?;
        writeln!(
            &mut self.output,
            "retained_release_kib={retained} incoming_release_kib={incoming_kib} legacy_backup_kib={legacy} journal_wal_reserve_kib={RESERVE_KIB}"
        )?;
        Self::space_at(
            &self.root,
            incoming_kib + legacy + RESERVE_KIB + MARGIN_KIB,
            "releases",
            &mut self.output,
        )?;
        Self::space_at(parent, RESERVE_KIB + MARGIN_KIB, "state", &mut self.output)?;
        Self::space_at(
            &self.home,
            RESERVE_KIB + MARGIN_KIB,
            "binding",
            &mut self.output,
        )?;
        // Bin/unit headroom belongs to activation alone; staging checks
        // only the release store, state and binding headroom.
        if activation {
            Self::space_at(&self.bin, RESERVE_KIB + MARGIN_KIB, "cli", &mut self.output)?;
            Self::space_at(
                &self.units,
                RESERVE_KIB + MARGIN_KIB,
                "units",
                &mut self.output,
            )?;
        }
        self.state_dir = Some(canonical_state);
        Ok(())
    }
    fn verify_journal_activation(&mut self) -> Result<()> {
        let state = self
            .state_dir
            .as_deref()
            .context("configured state path not inspected")?;
        if let Some((format, complete)) = crate::store::migration::activation_journal_format(state)?
        {
            if !self.migration_only
                && !self.maintenance()
                && (!complete || format != CURRENT_JOURNAL_FORMAT)
            {
                self.inspect_upgrade()?;
            }
            ensure!(
                if self.maintenance() {
                    (1..=CURRENT_JOURNAL_FORMAT).contains(&format)
                } else if self.migration_only {
                    matches!(format, 1..=4)
                } else {
                    complete && format == CURRENT_JOURNAL_FORMAT
                },
                "existing journal requires explicit stopped migration-only activation and local migration; it is not a fresh installation"
            );
        }
        Ok(())
    }
    fn stage(&mut self, binary: &Path, expected: &str) -> Result<String> {
        self.phase = "staging";
        self.staging = "in_progress";
        self.failure = "release_invalid";
        let id = format!("r-{expected}");
        let release = self.root.join(&id);
        if exists(&release)? {
            validate_release(&release, &id)?;
            self.verify_units(&release)?;
        } else {
            // The source is already privately copied and trusted, but a second
            // digest check still gates every execution from the final stage.
            let binary_kib = regular(binary)?.metadata()?.len().div_ceil(1024);
            let units_kib: u64 = UNITS
                .iter()
                .map(|(_, _, text)| (text.len() as u64).div_ceil(1024))
                .sum();
            Self::space_at(
                &self.root,
                binary_kib + units_kib + RESERVE_KIB + MARGIN_KIB,
                "staging",
                &mut self.output,
            )?;
            let mut staging = OwnedPath::directory(&self.root, ".agmi-owned")?;
            let staged_binary = staging.path.join("agmi");
            copy_candidate(binary, &staged_binary, expected, &mut staging)?;
            fs::set_permissions(&staged_binary, fs::Permissions::from_mode(0o755))?;
            self.space_checks(&staged_binary, units_kib, false)?;
            self.failure = "release_invalid";
            let embedded = manifest_output(&staged_binary).map_err(|error| {
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
                {
                    installer_preflight_error("candidate_execution_unavailable")
                } else {
                    error
                }
            })?;
            ensure!(
                metadata(&embedded, "build_format")? == "1",
                "unsupported binary identity"
            );
            for (name, key, template) in UNITS {
                ensure!(
                    crate::fs_util::sha256_hex(template.as_bytes()) == metadata(&embedded, key)?,
                    "unit template does not match incoming binary"
                );
                let unit_path = staging.path.join(name);
                write_owned_file(
                    &mut staging,
                    &unit_path,
                    template.replace("@AGMI_RELEASE_ID@", &id).as_bytes(),
                    0o644,
                )?;
            }
            let manifest_path = staging.path.join("MANIFEST");
            write_owned_file(
                &mut staging,
                &manifest_path,
                format!("{embedded}\nrelease_id={id}\nbinary_sha256={expected}\n").as_bytes(),
                0o600,
            )?;
            let sums_path = staging.path.join("SHA256SUMS");
            let sums = checksums(&staging.path)?;
            write_owned_file(&mut staging, &sums_path, sums.as_bytes(), 0o600)?;
            validate_release(&staging.path, &id)?;
            regular(&staged_binary)?.sync_all()?;
            sync_directory(&staging.path)?;
            checkpoint()?;
            self.staging = "unknown";
            // The exclusive installer lock protects cooperative publication;
            // do not overwrite even an empty directory supplied by an operator.
            ensure!(!exists(&release)?, "release appeared during staging");
            fs::rename(&staging.path, &release)?;
            staging.armed = false;
            self.staging = "published";
            sync_directory(&self.root)?;
            self.verify_units(&release)?;
        }
        self.staging = "complete";
        self.output.push_str(&format!("staged_release={id}\nNo pointer, loaded unit, running process, state, credential or pause setting changed.\n"));
        Ok(id)
    }
    fn backup_legacy(&self) -> Result<()> {
        let mut backup: Option<OwnedPath> = None;
        for path in [self.bin.join("agmi")]
            .into_iter()
            .chain(UNITS.iter().map(|(unit, _, _)| self.units.join(unit)))
        {
            if !exists(&path)? || fs::symlink_metadata(&path)?.file_type().is_symlink() {
                continue;
            }
            if backup.is_none() {
                let mut directory = OwnedPath::directory(&self.root, "legacy-unversioned")?;
                let marker_path = directory.path.join("INCOMPATIBLE");
                write_owned_file(
                    &mut directory,
                    &marker_path,
                    b"Inspection only: predates journal schema 2; never activate or restore its journal.\n",
                    0o600,
                )?;
                backup = Some(directory);
            }
            let directory = backup.as_mut().context("missing legacy backup")?;
            let source = regular(&path)?;
            let metadata = source.metadata()?;
            let destination = directory
                .path
                .join(path.file_name().context("missing legacy name")?);
            let mut source = source;
            let mut target = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(metadata.permissions().mode())
                .open(&destination)?;
            let target_meta = target.metadata()?;
            directory.track_child_identity(destination, (target_meta.dev(), target_meta.ino()));
            std::io::copy(&mut source, &mut target)?;
            target.set_permissions(metadata.permissions())?;
            target.set_times(
                fs::FileTimes::new()
                    .set_accessed(metadata.accessed()?)
                    .set_modified(metadata.modified()?),
            )?;
            target.sync_all()?;
        }
        if let Some(mut backup) = backup {
            sync_directory(&backup.path)?;
            backup.armed = false;
            sync_directory(&self.root)?;
        }
        Ok(())
    }
    // Fresh installation and migration-only bootstrap stay stopped.
    // Managed updates alone capture and restore independent lifecycle intent.
    fn activate(&mut self, id: &str, request: &Request<'_>) -> Result<()> {
        self.bootstrap_recovery = None;
        self.phase = "activation_preflight";
        self.failure = "release_invalid";
        // Held by run's InstallLock through staging and cutover. A release
        // discovered before downloading must not replace a concurrent update.
        if let Some(expected) = request.expected_release {
            ensure!(
                fs::read_link(self.root.join("current"))? == Path::new(expected),
                "selected release changed before activation"
            );
        }
        let release = self.root.join(id);
        validate_release(&release, id)?;
        self.space_checks(&release.join("agmi"), 0, true)?;
        self.failure = "journal_incompatible";
        self.verify_journal_activation()?;
        self.verify_units(&release)?;
        self.failure = "release_invalid";
        let current = self.root.join("current");
        let mut previous_release: Option<String> = None;
        if exists(&current)? {
            let previous = fs::read_link(&current)?;
            let previous = previous.to_str().context("invalid current release")?;
            ensure!(
                valid_id(previous),
                "current is not a versioned release pointer"
            );
            previous_release = Some(previous.to_owned());
            validate_release_metadata(&self.root.join(previous), previous, true)?;
            let old = fs::read_to_string(self.root.join(previous).join("MANIFEST"))?;
            let new = fs::read_to_string(release.join("MANIFEST"))?;
            if self.inspection.is_some() && !request.migration_only {
                ensure!(
                    metadata(&old, "journal_schema")?.parse::<u32>()? > 0
                        && metadata(&new, "journal_schema")? == CURRENT_JOURNAL_FORMAT.to_string(),
                    "unsupported target identity"
                );
            } else {
                activation_schema(
                    metadata(&old, "journal_schema")?,
                    metadata(&new, "journal_schema")?,
                    request.migration_only,
                    request.stopped,
                )?;
            }
            self.output
                .push_str(&format!("retained_previous_release={previous}\n"));
        } else {
            ensure!(
                !request.migration_only && !self.maintenance(),
                "migration-only requires an installed format2, format3 or format4 release"
            );
        }
        self.failure = "unit_invalid";
        for (unit, _, _) in UNITS {
            ensure!(
                !self.units.join(format!("{unit}.d")).is_dir(),
                "unsupported unit overrides"
            );
        }
        self.failure = "service_state_unavailable";
        self.active("agmi.service")?;
        self.active("agmi-health.timer")?;
        checkpoint()?;
        self.phase = "stopping";
        self.failure = "stop_failed";
        // Acquire stop exclusion BEFORE arming `stop_on_failure` or mutating activation
        // state so any refusal leaves services completely untouched (fail-closed).
        let _stop_exclusion = self.acquire_stop_exclusion()?;
        self.activation = "in_progress";
        self.stop_on_failure = true;
        self.stop_units(true)?;
        self.verify_stopped()?;
        drop(_stop_exclusion);
        self.failure = "journal_incompatible";
        self.verify_journal_activation()?;
        self.service = "stopped";
        self.phase = "switching";
        self.failure = "switch_failed";
        self.backup_legacy()?;
        for (name, destination) in std::iter::once(("agmi", self.bin.join("agmi"))).chain(
            UNITS
                .iter()
                .map(|(name, _, _)| (*name, self.units.join(name))),
        ) {
            let target = self.root.join("current").join(name);
            if fs::read_link(&destination).ok().as_ref() != Some(&target) {
                replace_link(&target, &destination)?;
            }
        }
        sync_directory(&self.bin)?;
        sync_directory(&self.units)?;
        if request.migration_only {
            self.phase = "stopping";
            self.failure = "stop_failed";
            self.disable_autostart()?;
            self.phase = "switching";
            self.failure = "switch_failed";
        }
        checkpoint()?;
        if let Some(prev) = previous_release.as_deref() {
            stage_previous_release(&self.root, prev, id)?;
        }
        self.activation = "unknown";
        replace_link(Path::new(id), &current)?;
        self.activation = "selected";
        sync_directory(&self.root)?;
        if let Some(prev) = previous_release.as_deref() {
            record_previous_release(&self.root, prev, id)?;
        }
        if !request.migration_only {
            self.normalize_wants_links()?;
        }
        self.phase = "reloading";
        self.failure = "reload_failed";
        self.control(&["daemon-reload"])?;
        self.loaded(id)?;
        self.activation = "loaded_verified";
        if request.migration_only {
            self.failure = "stop_failed";
            self.verify_autostart_disabled()?;
            self.output.push_str("Migration bootstrap disabled boot activation. After local migration, explicitly enable/start services; participation still requires resume.\n");
        } else if request.action == "install" {
            self.control(&["enable", "agmi.service", "agmi-health.timer"])?;
            if self.normalize_wants_links()? {
                self.control(&["daemon-reload"])?;
            }
        }
        self.verify_stopped()?;
        self.status()?;
        checkpoint()?;
        self.phase = "complete";
        self.output.push_str("Activated without changing pause/admission, credentials, native harnesses, or journal history.\nAfter one-way state migration, use compatible releases, roll forward, or stop; never restore an older journal.\n");
        Ok(())
    }
    fn preflight_positive_service(&mut self) -> Result<PathBuf> {
        self.failure = "release_invalid";
        let selected = fs::read_link(self.root.join("current"))?;
        let id = selected.to_str().context("invalid installed release")?;
        let release = self.root.join(id);
        let executable = validate_release_metadata(&release, id, true)?;
        ensure!(
            selected_replay_fence_capable(&executable, true),
            installer_preflight_error("selected_replay_fence_required")
        );
        let manifest = fs::read_to_string(release.join("MANIFEST"))?;
        ensure!(
            metadata(&manifest, "journal_schema")?.parse::<i64>()? == CURRENT_JOURNAL_FORMAT,
            "incompatible journal schema"
        );
        if let Some(record) = update_state::read(&self.root)? {
            verified_pinned_executable(
                &self.root,
                &self.config,
                &record,
                &selected,
                Some(executable),
            )?;
        }
        Ok(selected)
    }

    fn verify_started_runtime_identity(&self, id: &str) -> Result<()> {
        let attempts = 20;
        let wait = Duration::from_millis(if cfg!(test) { 5 } else { 50 });
        let mut last_err = None;
        for attempt in 0..attempts {
            checkpoint()?;
            ensure!(
                self.active("agmi.service")?,
                "controller is not active while verifying runtime identity"
            );
            match self.repair_runtime_identity(id, true) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_err = Some(err);
                    if attempt + 1 < attempts {
                        std::thread::sleep(wait);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("runtime identity verification failed")))
    }

    fn verify_final_service_snapshot(&self, id: &str) -> Result<()> {
        ensure!(
            self.manager["installed_release"].as_str() == Some(id),
            "selected release changed after service command"
        );
        for (field, unit) in [
            ("controller", "agmi.service"),
            ("health_timer", "agmi-health.timer"),
        ] {
            ensure!(
                self.manager[field]["active"] == "active"
                    && self.manager[field]["error"].is_null()
                    && self.manager[field]["loaded_release"].as_str() == Some(id),
                "final manager observation did not confirm active unit {unit}"
            );
        }
        let pid = self.manager["controller"]["pid"]
            .as_u64()
            .filter(|pid| *pid > 0)
            .context("final manager observation has no controller process identity")?;
        self.repair_runtime_identity(id, true)?;
        ensure!(
            self.property("agmi.service", "MainPID", true)? == pid.to_string(),
            "controller process changed after final manager snapshot"
        );
        Ok(())
    }

    fn delegate(&mut self, binary: &Path, request: &Request<'_>) -> Result<Value> {
        let prior_selection = fs::read_link(self.root.join("current"))
            .ok()
            .and_then(|p| p.to_str().filter(|id| valid_id(id)).map(str::to_owned));
        let mut started = false;
        match incoming(binary, request, &mut started) {
            Ok(delegated) => Ok(delegated),
            Err(error) => {
                if !started {
                    return Err(error);
                }
                if request.action == "stage" {
                    if error.downcast_ref::<InstallerError>().is_some() {
                        return Err(error);
                    }
                    let mut evidence = installer_evidence(None);
                    if CANCELLED.load(Ordering::Relaxed) != 0 {
                        evidence["failure_code"] = json!("interrupted");
                    }
                    return Err(InstallerError { evidence }.into());
                }
                let manager = self.manager_snapshot();
                self.manager = manager.clone();
                if let Some(le) = error.downcast_ref::<crate::lifecycle::LifecycleError>()
                    && matches!(
                        le.code,
                        "update_deferred_active_answerloop" | "update_drain_check_unavailable"
                    )
                {
                    let selection_unchanged =
                        manager["installed_release"].as_str().map(str::to_owned) == prior_selection;
                    if selection_unchanged {
                        return Err(error);
                    }
                }
                let mut evidence = error
                    .downcast_ref::<InstallerError>()
                    .map(|err| err.evidence.clone())
                    .unwrap_or_else(|| installer_evidence(None));
                if CANCELLED.load(Ordering::Relaxed) != 0 && evidence["failure_code"] == "unknown" {
                    evidence["failure_code"] = json!("interrupted");
                }
                evidence["manager"] = manager;
                Err(InstallerError { evidence }.into())
            }
        }
    }

    #[cfg(test)]
    fn service(&mut self, action: &str, selected: Option<&Path>) -> Result<()> {
        self.service_with_nonce(action, selected, None)
    }

    fn service_with_nonce(
        &mut self,
        action: &str,
        selected: Option<&Path>,
        pending_nonce: Option<&str>,
    ) -> Result<()> {
        self.phase = "service";
        self.failure = "service_failed";
        match action {
            "stop" => {
                for (unit, _, _) in UNITS.iter().rev() {
                    self.property(unit, "LoadState", true)?;
                }
                checkpoint()?;
                self.cancel_pending_update(pending_nonce)?;
                self.stop_units(true)?;
            }
            "disable" => {
                let _ = self.definition_targets()?;
                let _ = self.property("agmi.service", "UnitFileState", true)?;
                let _ = self.property("agmi-health.timer", "UnitFileState", true)?;
                checkpoint()?;
                self.cancel_pending_update(pending_nonce)?;
                self.disable_autostart()?;
            }
            "start" | "restart" | "enable" => {
                let id = selected
                    .and_then(Path::to_str)
                    .context("missing service preflight")?;
                self.loaded(id)?;
                self.failure = "configuration_invalid";
                startup_config(&self.config)?;
                self.failure = "service_failed";
                checkpoint()?;
                self.cancel_pending_update(pending_nonce)?;
                if action == "enable" && self.normalize_wants_links()? {
                    self.control(&["daemon-reload"])?;
                }
                let command_result = self.control(&[action, "agmi.service", "agmi-health.timer"]);
                if action == "enable" {
                    let enable_result = command_result.and_then(|()| {
                        if self.normalize_wants_links()? {
                            self.control(&["daemon-reload"])?;
                        }
                        Ok(())
                    });
                    self.manager = self.manager_snapshot();
                    enable_result?;
                } else {
                    let mut verify = command_result.and_then(|()| {
                        self.loaded(id)?;
                        for unit in ["agmi.service", "agmi-health.timer"] {
                            ensure!(
                                self.systemctl_probe(&["is-active", "--quiet", unit], true)?
                                    .status
                                    .success()
                                    && self.active(unit)?,
                                "unit is not active after service command"
                            );
                        }
                        self.verify_started_runtime_identity(id)
                    });
                    self.manager = self.manager_snapshot();
                    if verify.is_ok() {
                        verify = self.verify_final_service_snapshot(id);
                    }
                    if let Err(err) = verify {
                        let ctrl = self.manager["controller"]["active"].as_str();
                        let timer = self.manager["health_timer"]["active"].as_str();
                        self.service = if matches!(ctrl, Some("inactive" | "failed"))
                            && matches!(timer, Some("inactive" | "failed"))
                        {
                            "stopped"
                        } else {
                            "unknown"
                        };
                        return Err(err);
                    }
                }
            }
            _ => anyhow::bail!("invalid service action"),
        }
        self.service = "command_completed";
        Ok(())
    }
    fn status(&mut self) -> Result<()> {
        let installed = fs::read_link(self.root.join("current"))
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned));
        if let Some(id) = &installed {
            self.output.push_str(&format!("installed_release={id}\n"));
            if valid_id(id) && self.root.join(id).join("MANIFEST").is_file() {
                self.output
                    .push_str(&fs::read_to_string(self.root.join(id).join("MANIFEST"))?);
                self.output.push_str(&format!(
                    "installed_binary_sha256={}\n",
                    digest(regular(&self.root.join(id).join("agmi"))?)?
                ));
            }
        } else {
            self.output
                .push_str("installed_release=unversioned_or_absent\n");
        }
        for (unit, _, _) in UNITS {
            self.output.push_str(&format!("loaded_unit={unit}\n"));
            let output = self.systemctl_probe(
                &[
                    "show",
                    unit,
                    "--property=Description",
                    "--property=LoadState",
                    "--property=UnitFileState",
                    "--property=ActiveState",
                    "--property=SubState",
                    "--property=MainPID",
                    "--property=InvocationID",
                    "--property=ExecMainStartTimestamp",
                    "--property=TimeoutStopUSec",
                ],
                true,
            );
            match output {
                Ok(output) if output.status.success() => self
                    .output
                    .push_str(&String::from_utf8_lossy(&output.stdout)),
                _ => self.output.push_str("loaded_identity=unavailable\n"),
            }
        }
        let pid = self
            .property("agmi.service", "MainPID", true)
            .unwrap_or_default();
        if pid.parse::<u32>().is_ok_and(|pid| pid > 0) {
            match File::open(format!("/proc/{pid}/exe")).map_err(anyhow::Error::from).and_then(digest) {
                Ok(hash) => self.output.push_str(&format!("running_pid={pid}\nrunning_binary_sha256={hash}\nrunning_matches_installed={}\n", installed.as_deref().and_then(|id| id.strip_prefix("r-")) == Some(hash.as_str()))),
                Err(_) => self.output.push_str("running_binary_sha256=unavailable\n"),
            }
        } else {
            self.output
                .push_str("running_binary_sha256=none_or_unavailable\n");
        }
        self.output.push_str(
            "identity_evidence=checksums_and_build_labels_not_signed_source_provenance\n",
        );
        self.manager = self.manager_snapshot();
        checkpoint()
    }
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
fn allocated_kib(path: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(path)?;
    let mut blocks = metadata.blocks();
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            checkpoint()?;
            blocks += allocated_kib(&entry?.path())? * 2;
        }
    }
    Ok(blocks.div_ceil(2))
}
// Resolve symlinks before '..', including a missing final suffix, as readlink
// -m did. A lexical-only normalizer could let a state symlink enter releases.
fn resolve_missing(path: &Path) -> Result<PathBuf> {
    fn walk(path: &Path, resolved: &mut PathBuf, links: &mut usize) -> Result<()> {
        for component in path.components() {
            match component {
                Component::RootDir => *resolved = PathBuf::from("/"),
                Component::CurDir => {}
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::Normal(name) => {
                    resolved.push(name);
                    match fs::symlink_metadata(&resolved) {
                        Ok(metadata) if metadata.file_type().is_symlink() => {
                            *links += 1;
                            ensure!(*links <= 40, "too many state symlinks");
                            let target = fs::read_link(&resolved)?;
                            resolved.pop();
                            walk(&target, resolved, links)?;
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                Component::Prefix(_) => anyhow::bail!("unsupported path prefix"),
            }
        }
        Ok(())
    }
    let mut resolved = PathBuf::new();
    walk(path, &mut resolved, &mut 0)?;
    Ok(resolved)
}
const PREVIOUS_RELEASE_FILE: &str = ".previous-release";

fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn sanitize_manifest_field(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn write_previous_release_lines(root: &Path, lines: &[&str]) -> Result<()> {
    let mut body = String::new();
    for line in lines {
        body.push_str(line);
        body.push('\n');
    }
    let tmp = root.join(format!(
        ".previous-release.tmp.{}.{}",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let dest = root.join(PREVIOUS_RELEASE_FILE);
    write_file(&tmp, body.as_bytes(), 0o600)?;
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    sync_directory(root)?;
    Ok(())
}

fn validate_previous_release_dir(root: &Path, source: &str) -> Result<bool> {
    let source_dir = root.join(source);
    match fs::symlink_metadata(&source_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
        Ok(meta) if !meta.file_type().is_dir() || meta.file_type().is_symlink() => {
            anyhow::bail!("previous release directory is not a canonical directory");
        }
        Ok(_) => Ok(true),
    }
}

/// Durably stage rollback evidence BEFORE nontransactional `current` cutover so a crash
/// on either side of `replace_link` preserves the active selection's predecessor (preserving
/// any existing predecessor while `current` still points to `source`, and protecting `source`
/// immediately once `current` points to `target`).
pub(super) fn stage_previous_release(root: &Path, source: &str, target: &str) -> Result<()> {
    if source == target || !valid_id(source) {
        return Ok(());
    }
    if !validate_previous_release_dir(root, source)? {
        return Ok(());
    }
    let prior = read_previous_release(root, Some(source))
        .map_err(|_| anyhow::anyhow!("existing rollback pointer is unreadable or invalid"))?;
    match prior.as_deref() {
        Some(prior_id) if prior_id != source => {
            write_previous_release_lines(root, &[source, prior_id])
        }
        _ => write_previous_release_lines(root, &[source]),
    }
}

/// Durably record the verified previously active release ID before removing `.update-state.json`
/// (or to narrow a staged cutover pointer after `current` is synced). Caller MUST hold
/// `.install-lock`. Returns an error on persistence failure so callers never lose the rollback
/// record.
pub(super) fn record_previous_release(root: &Path, source: &str, target: &str) -> Result<()> {
    if source == target || !valid_id(source) {
        return Ok(());
    }
    if !validate_previous_release_dir(root, source)? {
        return Ok(());
    }
    write_previous_release_lines(root, &[source])
}

/// Returns `Ok(None)` when absent, `Ok(Some(id))` when valid, or `Err(())` when the
/// `.previous-release` file exists but is unreadable, symlinked, malformed, or its
/// target directory inspection fails with a non-NotFound error (fail closed).
/// Accepts a canonical 1-line record (`<source>`) or an in-flight 2-line cutover record
/// (`<source>\n<prior>`), selecting the first entry distinct from `current_id`.
pub(super) fn read_previous_release(
    root: &Path,
    current_id: Option<&str>,
) -> std::result::Result<Option<String>, ()> {
    let path = root.join(PREVIOUS_RELEASE_FILE);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
        Ok(meta) if !meta.file_type().is_file() || meta.file_type().is_symlink() => return Err(()),
        Ok(_) => {}
    }
    let raw = read_bounded_regular_file(&path, 256).ok_or(())?;
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() || lines.len() > 2 || !lines.iter().all(|id| valid_id(id)) {
        return Err(());
    }
    let Some(id) = lines
        .into_iter()
        .find(|candidate| current_id != Some(*candidate))
    else {
        return Ok(None);
    };
    let dir = root.join(id);
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => Ok(Some(id.to_owned())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(_) | Err(_) => Err(()),
    }
}

fn is_two_digit_suffix(suffix: &str) -> bool {
    let Some((a, b)) = suffix.split_once('.') else {
        return false;
    };
    !a.is_empty()
        && !b.is_empty()
        && a.bytes().all(|c| c.is_ascii_digit())
        && b.bytes().all(|c| c.is_ascii_digit())
}

fn is_unowned_temp_name(name: &str, allow_stage: bool) -> bool {
    if name
        .strip_prefix(".agmi-owned-")
        .is_some_and(|rest| hex(rest, 32))
    {
        return true;
    }
    if allow_stage
        && let Some(rest) = name.strip_prefix(".stage.")
        && is_two_digit_suffix(rest)
    {
        return true;
    }
    name.strip_prefix(".agmi-link.")
        .is_some_and(is_two_digit_suffix)
}

fn is_real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
}

fn try_list_unowned_temp_entries(
    root: &Path,
    bin: Option<&Path>,
    units: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for (dir, allow_stage) in [(Some(root), true), (bin, false), (units, false)] {
        let Some(dir) = dir else {
            continue;
        };
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                ensure!(
                    meta.file_type().is_dir() && !meta.file_type().is_symlink(),
                    "managed directory is not a real directory"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(name_str) = name.to_str()
                && is_unowned_temp_name(name_str, allow_stage)
            {
                found.push(entry.path());
            }
        }
    }
    Ok(found)
}

fn list_unowned_temp_entries(
    root: &Path,
    bin: Option<&Path>,
    units: Option<&Path>,
) -> Vec<PathBuf> {
    try_list_unowned_temp_entries(root, bin, units).unwrap_or_default()
}

fn ensure_clean_handoff_temp_entries(root: &Path, bin: &Path, units: &Path) -> Result<()> {
    let entries = try_list_unowned_temp_entries(root, Some(bin), Some(units))?;
    ensure!(
        entries.is_empty(),
        "refusing handoff while unowned legacy-shaped temporary entries exist in managed directories"
    );
    Ok(())
}

fn replace_link(target: &Path, destination: &Path) -> Result<()> {
    checkpoint()?;
    let parent = destination.parent().context("missing link parent")?;
    let temporary = (0..1000)
        .find_map(|_| {
            let suffix = match owned_random_hex128() {
                Ok(s) => s,
                Err(error) => return Some(Err(error)),
            };
            let candidate = parent.join(format!(".agmi-owned-{suffix}"));
            match symlink(target, &candidate) {
                Ok(()) => Some(Ok(candidate)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(error) => Some(Err(error.into())),
            }
        })
        .context("cannot allocate temporary symlink")??;
    let mut owned = OwnedPath::record(temporary, false)?;
    checkpoint()?;
    fs::rename(&owned.path, destination)?;
    owned.armed = false;
    Ok(())
}
fn prerequisite(program: &mut PathBuf) -> bool {
    match crate::solver::resolve_trusted_executable(program) {
        Ok(resolved) => {
            *program = resolved;
            true
        }
        Err(_) => false,
    }
}
/// Hardened SSH D-Bus auto-detection for non-root Linux sessions where
/// `XDG_RUNTIME_DIR` or `DBUS_SESSION_BUS_ADDRESS` was stripped by SSH.
/// Strictly verifies ownership, mode 0700, non-symlink directory, Unix socket,
/// and consistency with any already-set partial environment variable (L5).
#[cfg(any(target_os = "linux", test))]
pub(super) fn verified_user_dbus_env_at(
    run_user_base: &Path,
    euid: u32,
    existing_xdg: Option<&std::ffi::OsStr>,
    existing_dbus: Option<&std::ffi::OsStr>,
) -> Option<(PathBuf, String)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let xdg_val = existing_xdg.filter(|v| !v.is_empty());
    let dbus_val = existing_dbus.filter(|v| !v.is_empty());
    if euid == 0 || (xdg_val.is_some() && dbus_val.is_some()) {
        return None;
    }
    let runtime_dir = run_user_base.join(euid.to_string());
    let dir_meta = fs::symlink_metadata(&runtime_dir).ok()?;
    if !dir_meta.file_type().is_dir()
        || dir_meta.file_type().is_symlink()
        || dir_meta.uid() != euid
        || (dir_meta.mode() & 0o777) != 0o700
    {
        return None;
    }
    let bus_path = runtime_dir.join("bus");
    let bus_meta = fs::symlink_metadata(&bus_path).ok()?;
    if !bus_meta.file_type().is_socket()
        || bus_meta.file_type().is_symlink()
        || bus_meta.uid() != euid
    {
        return None;
    }
    let canonical_bus = format!("unix:path={}", bus_path.display());
    // Never mix a deliberately custom/non-canonical XDG_RUNTIME_DIR or DBUS_SESSION_BUS_ADDRESS
    // with the canonical `/run/user/<euid>` session pair.
    if let Some(xdg) = xdg_val
        && Path::new(xdg) != runtime_dir
    {
        return None;
    }
    if let Some(dbus) = dbus_val
        && dbus != std::ffi::OsStr::new(&canonical_bus)
    {
        return None;
    }
    Some((runtime_dir, canonical_bus))
}

pub(crate) fn apply_verified_user_dbus_env(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        let xdg_env = std::env::var_os("XDG_RUNTIME_DIR");
        let dbus_env = std::env::var_os("DBUS_SESSION_BUS_ADDRESS");
        let xdg_present = xdg_env.as_deref().is_some_and(|v| !v.is_empty());
        let dbus_present = dbus_env.as_deref().is_some_and(|v| !v.is_empty());
        let euid = crate::os::account::euid();
        if let Some((runtime_dir, dbus_addr)) = verified_user_dbus_env_at(
            Path::new("/run/user"),
            euid,
            xdg_env.as_deref(),
            dbus_env.as_deref(),
        ) {
            if !xdg_present {
                command.env("XDG_RUNTIME_DIR", runtime_dir);
            }
            if !dbus_present {
                command.env("DBUS_SESSION_BUS_ADDRESS", dbus_addr);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                total = total.saturating_add(dir_size_bytes(&p));
            }
        }
    }
    total
}

fn release_id_in_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let first = rel.components().next()?.as_os_str().to_str()?;
    valid_id(first).then(|| first.to_owned())
}

fn extract_release_ids_from_text(text: &str, out: &mut std::collections::BTreeSet<String>) {
    // Scan pure ASCII bytes so valid non-ASCII UTF-8 text can never panic on a byte slice boundary.
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 66 <= bytes.len() {
        if bytes[i] == b'r'
            && bytes[i + 1] == b'-'
            && bytes[i + 2..i + 66]
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            let candidate = std::str::from_utf8(&bytes[i..i + 66]).expect("ascii hex release id");
            out.insert(candidate.to_owned());
            i += 66;
            continue;
        }
        i += 1;
    }
}

struct ReferenceScan {
    current_id: Option<String>,
    symlink_refs: std::collections::BTreeSet<String>,
    active_proc: std::collections::BTreeSet<String>,
    unverifiable_refs: bool,
    proc_verified: bool,
}

fn read_proc_bytes(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular proc file",
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Inspect a non-dumpable (`PR_SET_DUMPABLE=0`) own-UID process whose `/proc/<pid>/exe`
/// returned `PermissionDenied` (e.g. `systemd --user`, `(sd-pam)`, `sshd-session`).
/// Returns `true` only when the process either exited mid-scan or is provably a
/// non-`agmi` helper whose `comm` and `cmdline` do not reference `agmi` or the
/// releases root; any release IDs observed in `cmdline` are still protected.
fn verify_non_dumpable_own_proc(
    pid_dir: &Path,
    root: &Path,
    canonical_root: &Path,
    active_proc: &mut std::collections::BTreeSet<String>,
) -> bool {
    let comm_bytes = match read_proc_bytes(&pid_dir.join("comm"), 256) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let cmdline_bytes = match read_proc_bytes(&pid_dir.join("cmdline"), 64 * 1024) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let cmdline_lossy = String::from_utf8_lossy(&cmdline_bytes);
    extract_release_ids_from_text(&cmdline_lossy, active_proc);
    let comm = String::from_utf8_lossy(&comm_bytes);
    let comm = comm.trim();
    if comm.is_empty() || comm == "agmi" || comm.starts_with("agmi-") {
        return false;
    }
    let argv0 = cmdline_bytes
        .split(|&b| b == 0)
        .next()
        .map(|s| String::from_utf8_lossy(s))
        .unwrap_or_default();
    let argv0_base = Path::new(argv0.as_ref())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if argv0_base == "agmi" || argv0_base.starts_with("agmi-") {
        return false;
    }
    let root_str = root.to_string_lossy();
    let canon_str = canonical_root.to_string_lossy();
    if cmdline_lossy.contains(root_str.as_ref()) || cmdline_lossy.contains(canon_str.as_ref()) {
        return false;
    }
    true
}

fn collect_referenced_release_ids(
    root: &Path,
    bin: &Path,
    units: &Path,
    proc_root: Option<&Path>,
) -> ReferenceScan {
    use std::collections::BTreeSet;
    let mut symlink_refs = BTreeSet::new();
    let mut active_proc = BTreeSet::new();
    let mut unverifiable_refs = false;
    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    // Resolve `current` canonically first so multi-hop links / `..` cannot misattribute target.
    let current_link = root.join("current");
    let current_id = match fs::symlink_metadata(&current_link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if let Ok(canon) = fs::canonicalize(&current_link) {
                if let Some(id) = release_id_in_path(&canonical_root, &canon) {
                    Some(id)
                } else {
                    unverifiable_refs = true;
                    None
                }
            } else {
                // Dangling `current` symlink: fail closed for destructive prune, fall back lexically for display.
                unverifiable_refs = true;
                fs::read_link(&current_link).ok().and_then(|target| {
                    if target.is_absolute() {
                        release_id_in_path(root, &target)
                    } else {
                        target.to_str().filter(|s| valid_id(s)).map(str::to_owned)
                    }
                })
            }
        }
        Ok(_) => {
            unverifiable_refs = true;
            None
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => {
            unverifiable_refs = true;
            None
        }
    };
    // Inspect bin/agmi and managed unit symlinks, regular unit files, and drop-in directories (H5).
    let inspect_ref_path =
        |path: &Path, is_unit: bool, refs: &mut BTreeSet<String>, unverifiable: &mut bool| {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    if let Ok(canon) = fs::canonicalize(path) {
                        if let Some(id) = release_id_in_path(&canonical_root, &canon) {
                            refs.insert(id);
                        } else if is_unit {
                            // External unit symlink resolving outside releases root: scan its
                            // text for inspection visibility AND mark unverifiable so destructive
                            // prune never guesses over an indirect external unit reference.
                            if let Some(text) = read_bounded_regular_file(&canon, 64 * 1024) {
                                extract_release_ids_from_text(&text, refs);
                            }
                            *unverifiable = true;
                        }
                    } else {
                        // Dangling link: try lexical pin AND mark unverifiable so destructive GC refuses.
                        *unverifiable = true;
                        if let Ok(target) = fs::read_link(path) {
                            let resolved = if target.is_absolute() {
                                target
                            } else {
                                path.parent().unwrap_or(root).join(target)
                            };
                            if let Some(id) = release_id_in_path(root, &resolved)
                                .or_else(|| release_id_in_path(&canonical_root, &resolved))
                            {
                                refs.insert(id);
                            }
                        }
                    }
                }
                Ok(meta) if meta.file_type().is_file() && is_unit => {
                    if let Some(text) = read_bounded_regular_file(path, 64 * 1024) {
                        extract_release_ids_from_text(&text, refs);
                    } else {
                        *unverifiable = true;
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    *unverifiable = true;
                }
            }
        };
    inspect_ref_path(
        &bin.join("agmi"),
        false,
        &mut symlink_refs,
        &mut unverifiable_refs,
    );
    for (unit, _, _) in UNITS {
        inspect_ref_path(
            &units.join(unit),
            true,
            &mut symlink_refs,
            &mut unverifiable_refs,
        );
        // Inspect systemd drop-in overrides (`<unit>.d/*.conf`).
        let dropin_dir = units.join(format!("{unit}.d"));
        match fs::symlink_metadata(&dropin_dir) {
            Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
                if let Ok(entries) = fs::read_dir(&dropin_dir) {
                    for entry in entries {
                        let Ok(entry) = entry else {
                            unverifiable_refs = true;
                            continue;
                        };
                        let p = entry.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("conf") {
                            if let Some(text) = read_bounded_regular_file(&p, 64 * 1024) {
                                extract_release_ids_from_text(&text, &mut symlink_refs);
                            } else {
                                unverifiable_refs = true;
                            }
                        }
                    }
                } else {
                    unverifiable_refs = true;
                }
            }
            Ok(_) => {
                unverifiable_refs = true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                unverifiable_refs = true;
            }
        }
    }
    // Inspect systemd `.wants/` boot-enablement symlinks so pruning cannot delete a
    // release still pinned by an un-normalized `.wants/` entry or overlook a dangling one.
    for (unit, wants_dir) in WANTS_LINKS {
        inspect_ref_path(
            &units.join(wants_dir).join(unit),
            true,
            &mut symlink_refs,
            &mut unverifiable_refs,
        );
    }
    // Inspect active processes via /proc/*/exe; mark proc_verified=false if proc_root is absent,
    // unreadable, /proc/self/exe is unreadable on real /proc, or an own-UID process's `exe`
    // symlink fails with a non-NotFound error that is not a provably non-agmi non-dumpable helper
    // (such as `systemd --user`, `(sd-pam)`, or `sshd-session`).
    let mut proc_verified = false;
    if let Some(proc_dir) = proc_root
        && (proc_dir != Path::new("/proc") || fs::read_link(proc_dir.join("self/exe")).is_ok())
        && let Ok(entries) = fs::read_dir(proc_dir)
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = crate::os::account::euid();
        proc_verified = true;
        for entry in entries {
            let Ok(entry) = entry else {
                proc_verified = false;
                continue;
            };
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let own_proc = match entry.metadata() {
                Ok(m) => m.uid() == my_uid,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    proc_verified = false;
                    continue;
                }
            };
            if !own_proc {
                continue;
            }
            match fs::read_link(entry.path().join("exe")) {
                Ok(exe) => {
                    let exe_str = exe.to_string_lossy();
                    let clean = exe_str.strip_suffix(" (deleted)").unwrap_or(&exe_str);
                    let clean_path = Path::new(clean);
                    if let Some(id) = release_id_in_path(root, clean_path)
                        .or_else(|| release_id_in_path(&canonical_root, clean_path))
                    {
                        active_proc.insert(id);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    if !verify_non_dumpable_own_proc(
                        &entry.path(),
                        root,
                        &canonical_root,
                        &mut active_proc,
                    ) {
                        proc_verified = false;
                    }
                }
                Err(_) => {
                    proc_verified = false;
                }
            }
        }
    }
    ReferenceScan {
        current_id,
        symlink_refs,
        active_proc,
        unverifiable_refs,
        proc_verified,
    }
}

fn count_unowned_temp_entries(root: &Path, bin: &Path, units: &Path) -> usize {
    list_unowned_temp_entries(root, Some(bin), Some(units)).len()
}

struct ReleaseEntry {
    id: String,
    version: Option<String>,
    commit: Option<String>,
    target: Option<String>,
    size_bytes: u64,
    modified_at: i64,
    manifest_verified: bool,
}

fn scan_releases(root: &Path) -> Result<Vec<ReleaseEntry>> {
    let mut entries = Vec::new();
    if !root.is_dir() {
        return Ok(entries);
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str() else {
            continue;
        };
        if !valid_id(id) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let modified_at = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let manifest = read_bounded_regular_file(&path.join("MANIFEST"), 16 * 1024);
        let field = |key: &str| {
            manifest
                .as_deref()
                .and_then(|text| metadata(text, key).ok())
                .and_then(sanitize_manifest_field)
        };
        let version = field("package_version");
        let commit = field("commit");
        let target = field("target");
        let manifest_verified = manifest.is_some()
            && field("release_id").as_deref() == Some(id)
            && field("binary_sha256").as_deref() == Some(&id[2..])
            && field("build_format").as_deref() == Some("1")
            && version.is_some()
            && commit.as_deref().is_some_and(|c| hex(c, 40));
        entries.push(ReleaseEntry {
            id: id.to_owned(),
            version,
            commit,
            target,
            size_bytes: dir_size_bytes(&path),
            modified_at,
            manifest_verified,
        });
    }
    // Newest first; tie-break deterministically by release id descending.
    entries.sort_by(|a, b| {
        b.modified_at
            .cmp(&a.modified_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(entries)
}

fn update_transaction_active(root: &Path) -> bool {
    fs::symlink_metadata(root.join(".update-state.json")).is_ok()
        || !matches!(update_state::read(root), Ok(None))
}

pub(super) fn releases_list_at(home: &Path, proc_root: Option<&Path>) -> Result<Value> {
    let root = home.join(".local/share/agmi/releases");
    let bin = home.join(".local/bin");
    let units = home.join(".config/systemd/user");
    let refs = collect_referenced_release_ids(&root, &bin, &units, proc_root);
    let entries = scan_releases(&root)?;
    // H4: Read the durably recorded previous active release rather than guessing by mtime.
    let rollback_result = read_previous_release(&root, refs.current_id.as_deref());
    let rollback_unverifiable = rollback_result.is_err();
    let rollback_id = rollback_result.ok().flatten();
    let update_in_progress = update_transaction_active(&root);
    let orphaned_temp_count = count_unowned_temp_entries(&root, &bin, &units);
    let mut total_bytes = 0u64;
    let mut reclaimable_count = 0usize;
    let mut reclaimable_bytes = 0u64;
    let rows: Vec<Value> = entries
        .iter()
        .enumerate()
        .map(|(idx, e)| {
            let is_current = refs.current_id.as_deref() == Some(e.id.as_str());
            let is_rollback = rollback_id.as_deref() == Some(e.id.as_str());
            let is_active_proc = refs.active_proc.contains(&e.id);
            let is_unit_or_bin = refs.symlink_refs.contains(&e.id);
            let protected = is_current || is_rollback || is_active_proc || is_unit_or_bin;
            total_bytes = total_bytes.saturating_add(e.size_bytes);
            if !protected && idx >= 2 {
                reclaimable_count = reclaimable_count.saturating_add(1);
                reclaimable_bytes = reclaimable_bytes.saturating_add(e.size_bytes);
            }
            json!({
                "id": e.id,
                "version": e.version,
                "commit": e.commit,
                "target": e.target,
                "size_bytes": e.size_bytes,
                "modified_at": e.modified_at,
                "current": is_current,
                "rollback_target": is_rollback,
                "active_process": is_active_proc,
                "unit_or_bin_referenced": is_unit_or_bin,
                "protected": protected,
            })
        })
        .collect();
    let references_verified = !refs.unverifiable_refs && !rollback_unverifiable;
    let prune_eligible = !update_in_progress && references_verified && refs.proc_verified;
    Ok(json!({
        "root": root.to_string_lossy(),
        "current": refs.current_id,
        "rollback_target": rollback_id,
        "count": rows.len(),
        "total_bytes": total_bytes,
        "reclaimable_count": prune_eligible.then_some(reclaimable_count),
        "reclaimable_bytes": prune_eligible.then_some(reclaimable_bytes),
        "update_in_progress": update_in_progress,
        "orphaned_temp_count": orphaned_temp_count,
        "references_verified": references_verified,
        "process_scan_verified": refs.proc_verified,
        "releases": rows,
    }))
}

pub(super) fn releases_prune_at(
    home: &Path,
    proc_root: Option<&Path>,
    keep: usize,
    dry_run: bool,
) -> Result<Value> {
    if keep < 2 {
        return Err(crate::lifecycle::LifecycleError {
            code: "releases_invalid_keep",
            message: "Release pruning requires --keep >= 2 (current release plus at least one rollback target).",
        }
        .into());
    }
    let mut installation = Installation::new(home.to_path_buf())?;
    let root = installation.root.clone();
    let bin = installation.bin.clone();
    let units = installation.units.clone();
    if !is_real_directory(&root) {
        return Ok(json!({
            "dry_run": dry_run,
            "keep": keep,
            "kept_count": 0,
            "pruned_count": 0,
            "kept": [],
            "pruned": [],
            "reclaimed_bytes": 0,
            "orphans_swept": 0,
            "would_sweep_orphans": 0,
        }));
    }
    // M4: --dry-run is strictly mutation-free (never creates bin/, units/, or .install-lock).
    let _lock = if dry_run {
        None
    } else {
        Some(installation.prepare(true).map_err(|_| crate::lifecycle::LifecycleError {
            code: "releases_installer_busy",
            message: "Cannot acquire installer lock to prune releases; another install or update may be running.",
        })?)
    };
    if update_transaction_active(&root) {
        return Err(crate::lifecycle::LifecycleError {
            code: "releases_update_in_progress",
            message: "Cannot prune releases while an update transaction (.update-state.json) is in progress.",
        }
        .into());
    }
    let refs = collect_referenced_release_ids(&root, &bin, &units, proc_root);
    let rollback_result = read_previous_release(&root, refs.current_id.as_deref());
    // H4/H5: Refuse both preview (--dry-run) and destructive prune identically whenever
    // managed links, units, drop-ins, rollback pointer, or process scan cannot be verified.
    if refs.unverifiable_refs || rollback_result.is_err() {
        return Err(crate::lifecycle::LifecycleError {
            code: "releases_references_unverifiable",
            message: "Refusing release prune because one or more managed links, units, drop-in overrides, or the rollback pointer could not be verified.",
        }
        .into());
    }
    if !refs.proc_verified {
        return Err(crate::lifecycle::LifecycleError {
            code: "releases_process_scan_unavailable",
            message: "Refusing release prune because running-process verification (/proc) is unavailable.",
        }
        .into());
    }
    let entries = scan_releases(&root)?;
    if account_owned_ancestors(&root, home).is_err() {
        return Err(crate::lifecycle::LifecycleError {
            code: "releases_references_unverifiable",
            message: "Refusing release prune because the releases root ancestry is not exclusively account-owned.",
        }
        .into());
    }
    let rollback_id = rollback_result.ok().flatten();
    let mut kept_ids = std::collections::BTreeSet::new();
    for (idx, entry) in entries.iter().enumerate() {
        let protected = refs.current_id.as_deref() == Some(entry.id.as_str())
            || rollback_id.as_deref() == Some(entry.id.as_str())
            || refs.symlink_refs.contains(&entry.id)
            || refs.active_proc.contains(&entry.id)
            || idx < keep;
        if protected {
            kept_ids.insert(entry.id.clone());
        }
    }
    // Refuse both preview and deletion of any candidate release directory whose MANIFEST
    // identity, binary SHA-256 digest, or exclusive account ownership cannot be verified.
    for entry in &entries {
        if !kept_ids.contains(&entry.id) {
            let candidate_dir = root.join(&entry.id);
            if !entry.manifest_verified
                || account_owned(&candidate_dir).is_err()
                || verified_release_executable(&candidate_dir, &entry.id, false).is_err()
            {
                return Err(crate::lifecycle::LifecycleError {
                    code: "releases_references_unverifiable",
                    message: "Refusing release prune because a candidate release failed manifest, binary digest, or ownership verification.",
                }
                .into());
            }
        }
    }
    let mut kept = Vec::new();
    let mut pruned = Vec::new();
    let mut reclaimed_bytes = 0u64;
    for entry in &entries {
        if kept_ids.contains(&entry.id) {
            kept.push(json!({
                "id": entry.id,
                "version": entry.version,
                "size_bytes": entry.size_bytes,
                "current": refs.current_id.as_deref() == Some(entry.id.as_str()),
                "rollback_target": rollback_id.as_deref() == Some(entry.id.as_str()),
            }));
        } else {
            if !dry_run {
                fs::remove_dir_all(root.join(&entry.id))?;
            }
            reclaimed_bytes = reclaimed_bytes.saturating_add(entry.size_bytes);
            pruned.push(json!({
                "id": entry.id,
                "version": entry.version,
                "size_bytes": entry.size_bytes,
            }));
        }
    }
    let unowned_temp_entries = count_unowned_temp_entries(&root, &bin, &units);
    Ok(json!({
        "dry_run": dry_run,
        "keep": keep,
        "kept_count": kept.len(),
        "pruned_count": pruned.len(),
        "reclaimed_bytes": reclaimed_bytes,
        "orphans_swept": 0usize,
        "would_sweep_orphans": 0usize,
        "unowned_temp_entries": unowned_temp_entries,
        "kept": kept,
        "pruned": pruned,
    }))
}

pub(super) fn releases_list() -> Result<Value> {
    let home: PathBuf = std::env::var_os("HOME").context("HOME unavailable")?.into();
    let proc_root = cfg!(target_os = "linux").then(|| Path::new("/proc"));
    releases_list_at(&home, proc_root)
}

pub(super) fn releases_prune(keep: usize, dry_run: bool) -> Result<Value> {
    let home: PathBuf = std::env::var_os("HOME").context("HOME unavailable")?.into();
    let proc_root = cfg!(target_os = "linux").then(|| Path::new("/proc"));
    releases_prune_at(&home, proc_root, keep, dry_run)
}

pub(super) fn run(arguments: &[String], plan: Value) -> Result<Value> {
    let request =
        Request::parse(arguments).map_err(|_| installer_preflight_error("invalid_arguments"))?;
    let _cancellation = InstallerCancellation::acquire()?;
    let mut installation =
        Installation::new(std::env::var_os("HOME").context("HOME unavailable")?.into())?;
    installation.migration_only = request.migration_only;
    installation.migrate = request.migrate;
    installation.expected_token = request.expected_token().map(str::to_owned);
    // Keep all owned input and lock paths alive until post-switch cleanup is done.
    let mut private = None;
    let result = (|| -> Result<Option<Value>> {
        let cancelled_source_reselection = |record: &Record| -> bool {
            request.action == "activate"
                && record.cancelled
                && record.header.protocol == 1
                && record.header.payload_format == 1
                && record.payload["phase"] == "converting"
                && record.header.source == request.target
                && record.header.source != record.header.target
                && request.proposal.is_none()
                && request.expected_token().is_none()
                && !request.migrate
                && !request.migration_only
        };
        if request.action != "service"
            && let Some(pending) = pending_update_target(&installation.config)?
        {
            let requested = request
                .digest
                .map(|hash| format!("r-{hash}"))
                .unwrap_or_else(|| request.target.to_owned());
            let reselect_ok = update_state::read(&installation.root)?
                .as_ref()
                .is_some_and(cancelled_source_reselection);
            ensure!(
                (requested == pending || reselect_ok) && !request.migration_only,
                "pending update cannot be retargeted or changed to bootstrap mode"
            );
        }
        let requested_target = request
            .digest
            .map(|hash| format!("r-{hash}"))
            .unwrap_or_else(|| request.target.to_owned());
        if matches!(request.action, "activate" | "update")
            && let Some(peek) = update_state::read(&installation.root)?
            && peek.cancelled
            && peek.header.protocol == 1
            && peek.header.payload_format == 1
            && peek.header.target == requested_target
            && matches!(
                peek.payload["phase"].as_str(),
                Some("prepared" | "quiescing" | "converting")
            )
            && digest_cancellable(File::open("/proc/self/exe")?, false)? != requested_target[2..]
        {
            let peek_nonce = peek.header.nonce.clone();
            installation.failure = "manager_context_mismatch";
            installation.account_context()?;
            if !prerequisite(&mut installation.analyze)
                || !prerequisite(&mut installation.systemctl)
            {
                installation.failure = "missing_prerequisite";
                anyhow::bail!("missing systemd prerequisite");
            }
            installation.manager_search_context()?;
            installation.lock = Some(installation.prepare(true)?);
            let record = update_state::read(&installation.root)?
                .context("pending update record disappeared under lease")?;
            ensure!(
                record.header.nonce == peek_nonce
                    && hex(&record.header.nonce, 64)
                    && record.cancelled
                    && record.header.protocol == 1
                    && record.header.payload_format == 1
                    && record.header.target == requested_target
                    && !request.migration_only,
                "pending update record changed under lease"
            );
            validate_update_payload(&record.payload)?;
            let selected = fs::read_link(installation.root.join("current"))?;
            if let Some(expected) = request.expected_release {
                installation.failure = "release_invalid";
                ensure!(
                    selected == Path::new(expected),
                    "selected release changed before activation"
                );
            }
            verified_pinned_executable(
                &installation.root,
                &installation.config,
                &record,
                &selected,
                None,
            )?;
            let phase = record.payload["phase"]
                .as_str()
                .context("missing transaction phase")?;
            let sel = if selected == Path::new(&record.header.target)
                && record.header.source == record.header.target
            {
                crate::decision::lifecycle::Selection::Same
            } else if selected == Path::new(&record.header.target) {
                crate::decision::lifecycle::Selection::Target
            } else if selected == Path::new(&record.header.source) {
                crate::decision::lifecycle::Selection::Source
            } else {
                crate::decision::lifecycle::Selection::Foreign
            };
            let current = migration::inspect_upgrade(&installation.config)?;
            let seal = migration::status(&current.state_dir)?;
            validate_continuation(&record, &request, &current, &seal)?;
            let blocking_seal = seal_blocks_update_cleanup(&seal, &record);
            let config_committed = current.kind == UpgradeKind::Compatible
                && current.journal_format.is_none()
                && record.payload["database_id"].is_null()
                && record.payload["token"].is_string()
                && current.source_sha256 == record.payload["candidate_sha256"]
                && crate::config::Config::load(&installation.config)
                    .and_then(|cfg| cfg.revision())
                    .ok()
                    .map(|rev| json!(rev))
                    .as_ref()
                    == Some(&record.payload["candidate_revision"]);
            let no_seal = !blocking_seal && !config_committed;
            let authority_verified = serde_json::to_value(&current.database_id).ok().as_ref()
                == Some(&record.payload["database_id"])
                && (record.payload["dispatch_sequence"].is_null()
                    || current
                        .dispatch_sequence
                        .zip(record.payload["dispatch_sequence"].as_i64())
                        .is_some_and(|(actual, before)| actual >= before));
            let source_dir = installation.root.join(&record.header.source);
            let source_schema_ok = validate_retained_source(&source_dir, &record.header.source)
                .ok()
                .and_then(|_| fs::read_to_string(source_dir.join("MANIFEST")).ok())
                .and_then(|manifest| {
                    metadata(&manifest, "journal_schema")
                        .ok()?
                        .parse::<i64>()
                        .ok()
                })
                .is_some_and(|source_schema| {
                    current
                        .journal_format
                        .is_none_or(|observed| observed <= source_schema)
                });
            let source_unchanged = source_schema_ok
                && authority_verified
                && no_seal
                && sel == crate::decision::lifecycle::Selection::Source;
            let exact_destination = fs::canonicalize(&installation.config)
                .is_ok_and(|path| path == record.header.config)
                && current.state_dir.is_absolute();
            let parsed_phase = match phase {
                "prepared" => crate::decision::lifecycle::Phase::Prepared,
                "quiescing" => crate::decision::lifecycle::Phase::Quiescing,
                "converting" => crate::decision::lifecycle::Phase::Converting,
                _ => crate::decision::lifecycle::Phase::None,
            };
            let handle_source = sel == crate::decision::lifecycle::Selection::Source
                && matches!(phase, "prepared" | "quiescing" | "converting");
            let handle_compatible_target = phase == "converting"
                && matches!(
                    sel,
                    crate::decision::lifecycle::Selection::Target
                        | crate::decision::lifecycle::Selection::Same
                )
                && current.kind == UpgradeKind::Compatible
                && no_seal;
            if handle_source || handle_compatible_target {
                let conversion = if config_committed {
                    crate::decision::lifecycle::Conversion::ConfigCommitted
                } else if current.kind == UpgradeKind::Compatible && no_seal {
                    crate::decision::lifecycle::Conversion::Compatible
                } else if matches!(
                    current.kind,
                    UpgradeKind::Conversion | UpgradeKind::MarkerOnly
                ) && no_seal
                {
                    crate::decision::lifecycle::Conversion::Needed
                } else {
                    crate::decision::lifecycle::Conversion::Conflict
                };
                let state = crate::decision::lifecycle::State {
                    phase: parsed_phase,
                    selected: sel,
                    conversion,
                    shift: crate::decision::lifecycle::Shift::Exact,
                    init: crate::decision::lifecycle::Init::Established,
                    cancelled: true,
                    pause_pending: record.payload["pause_pending"] == true,
                    decision: false,
                };
                let nonce_verified =
                    record.header.nonce == peek_nonce && hex(&record.header.nonce, 64);
                let pins_verified = verified_pinned_executable(
                    &installation.root,
                    &installation.config,
                    &record,
                    &selected,
                    None,
                )
                .is_ok();
                let evidence = crate::decision::lifecycle::Evidence {
                    lease: installation.lock.is_some(),
                    nonce: nonce_verified,
                    pins: pins_verified,
                    compatible: current.kind == UpgradeKind::Compatible,
                    authority: authority_verified,
                    approved: false,
                    stopped: installation.verify_upgrade_stopped().is_ok(),
                    inputs: false,
                    definitions: installation.canonical_definitions_verified(),
                    loaded: installation.loaded(&requested_target).is_ok()
                        && installation.repair_loaded(true).is_ok(),
                    ready: false,
                    owned_pause: false,
                    source_unchanged,
                    no_seal,
                    exact_destination,
                    shift_proven: false,
                    explicit_resume: false,
                    absent_binding: false,
                    empty_marker: false,
                    absent_final: false,
                    active_intent_current: false,
                };
                match crate::decision::lifecycle::advance(state, &evidence) {
                    crate::decision::lifecycle::Step::ClearSource => {
                        installation.recover_update_definitions(None)?;
                        installation.manager_loaded_context()?;
                        installation.transaction = Some(record);
                        installation.finish_cancelled_preconversion(&requested_target)?;
                        return Ok(None);
                    }
                    crate::decision::lifecycle::Step::ClearTarget => {
                        installation.manager_loaded_context()?;
                        installation.transaction = Some(record);
                        installation.finish_cancelled_transaction(&requested_target)?;
                        return Ok(None);
                    }
                    crate::decision::lifecycle::Step::Switch => {
                        installation.verify_upgrade_stopped()?;
                        installation.sync_current_links_and_reload(&requested_target)?;
                        installation.manager_loaded_context()?;
                        installation.transaction = Some(record);
                        installation.finish_cancelled_transaction(&requested_target)?;
                        return Ok(None);
                    }
                    _ => {
                        anyhow::bail!(
                            "cancelled pre-conversion intent requires an explicit recovery decision"
                        );
                    }
                }
            }
            installation.lock = None;
        }
        if request.action == "activate" {
            let reselect_target = update_state::read(&installation.root)?
                .filter(cancelled_source_reselection)
                .map(|record| record.header.target);
            let delegate_id = reselect_target.as_deref().unwrap_or(request.target);
            let target = installation.root.join(delegate_id).join("agmi");
            let executable = regular(&target)?;
            ensure!(
                digest_cancellable(&executable, false)? == delegate_id[2..],
                "retained target executable changed"
            );
            if digest_cancellable(File::open("/proc/self/exe")?, false)? != delegate_id[2..] {
                ensure_clean_handoff_temp_entries(
                    &installation.root,
                    &installation.bin,
                    &installation.units,
                )?;
                let fd_path = executable_fd_path(&executable);
                return installation.delegate(&fd_path, &request).map(Some);
            }
        }
        let candidate = if let Some(expected) = request.digest {
            let mut directory = OwnedPath::directory(&std::env::temp_dir(), "agmi-installer")?;
            let candidate = directory.path.join("incoming-agmi");
            copy_candidate(
                Path::new(request.target),
                &candidate,
                expected,
                &mut directory,
            )?;
            private = Some(directory);
            let running = digest(File::open("/proc/self/exe")?)?;
            if running != expected {
                ensure_clean_handoff_temp_entries(
                    &installation.root,
                    &installation.bin,
                    &installation.units,
                )?;
                return installation.delegate(&candidate, &request).map(Some);
            }
            Some(candidate)
        } else {
            None
        };
        if let Some(path) = request.proposal {
            installation.failure = "invalid_arguments";
            let bytes = crate::admin::read_optional(Path::new(path), true)?
                .context("private proposal missing")?;
            ensure!(bytes.len() <= 64 * 1024, "proposal too large");
            installation.proposal = serde_json::from_slice(&bytes)?;
            ensure!(
                installation.proposal.is_object(),
                "proposal must be an object"
            );
        }
        if request.action != "stage" {
            installation.failure = "manager_context_mismatch";
            installation.account_context()?;
        }
        if request.action == "service" && request.target == "status" {
            installation.failure = "missing_prerequisite";
            ensure!(
                prerequisite(&mut installation.systemctl),
                "missing systemctl"
            );
            installation.failure = "manager_context_mismatch";
            installation.manager_context()?;
            installation.phase = "status";
            installation.status()?;
            return Ok(None);
        }
        // Stage never needs a user manager, only the unit verifier. Other
        // actions still require both systemd tools before taking the lock.
        if !prerequisite(&mut installation.analyze)
            || (request.action != "stage" && !prerequisite(&mut installation.systemctl))
        {
            installation.failure = "missing_prerequisite";
            anyhow::bail!("missing systemd prerequisite");
        }
        if request.action != "stage" {
            installation.failure = "manager_context_mismatch";
            installation.manager_search_context()?;
        }
        let positive_service =
            request.action == "service" && matches!(request.target, "start" | "restart" | "enable");
        installation.lock =
            Some(installation.prepare(request.action != "stage" && !positive_service)?);
        // Re-resolve active profile config under the exclusive installer lease.
        installation.config = crate::profile::active_config_path_in_home(&installation.home)?;
        let pending_record = update_state::read(&installation.root)?;
        if let Some(record) = &pending_record
            && request.action != "service"
            && (request.expected_token().is_some() || request.proposal.is_some())
        {
            installation.failure = "migration_conflict";
            let current = migration::inspect_upgrade(&installation.config)?;
            let seal = migration::status(&current.state_dir)?;
            validate_continuation(record, &request, &current, &seal)?;
        }
        let pending_nonce = pending_record.map(|record| record.header.nonce);
        let selected = positive_service
            .then(|| installation.preflight_positive_service())
            .transpose()?;
        if !positive_service && let Some(pending) = pending_update_target(&installation.config)? {
            let requested = request
                .digest
                .map(|hash| format!("r-{hash}"))
                .unwrap_or_else(|| request.target.to_owned());
            let reselect_ok = update_state::read(&installation.root)?
                .as_ref()
                .is_some_and(cancelled_source_reselection);
            ensure!(
                request.action == "service"
                    || ((requested == pending || reselect_ok) && !request.migration_only),
                "pending update cannot be retargeted or changed to bootstrap mode"
            );
        }
        if let Some(expected) = request.expected_release {
            installation.failure = "release_invalid";
            ensure!(
                fs::read_link(installation.root.join("current"))? == Path::new(expected),
                "selected release changed before staging"
            );
        }
        if request.action != "stage" {
            installation.failure = "manager_context_mismatch";
            if request.action != "service" {
                installation.recover_update_definitions(selected.as_deref())?;
            }
            installation.manager_loaded_context()?;
        }
        if request.expected_token().is_some() {
            installation.failure = "migration_conflict";
            ensure!(
                fs::read_link(installation.root.join("current"))? == Path::new(request.target),
                "continuation must use the prepared selected release"
            );
        }
        if request.action == "install" && !request.migration_only {
            installation.fresh()?;
        }
        if request.action == "service" {
            installation.service_with_nonce(
                request.target,
                selected.as_deref(),
                pending_nonce.as_deref(),
            )?;
            return Ok(None);
        }
        let id = if let Some(record) = update_state::read(&installation.root)? {
            record.header.target
        } else if let Some(candidate) = candidate {
            installation.stage(&candidate, request.digest.context("missing digest")?)?
        } else {
            request.target.to_owned()
        };
        if request.action != "stage" {
            installation.force_drain = request.force;
            if matches!(request.action, "update" | "activate") && !request.migration_only {
                installation.managed_update(&id, &request)?;
            } else {
                installation.activate(&id, &request)?;
            }
        }
        checkpoint()?;
        installation.stop_on_failure = false;
        Ok(None)
    })();
    match result {
        Ok(Some(delegated)) => {
            if CANCELLED.load(Ordering::Relaxed) != 0 {
                let mut evidence = installer_evidence(Some(&delegated["installation"]));
                evidence["failure_code"] = json!("interrupted");
                evidence["manager"] = installation.manager_snapshot();
                Err(InstallerError { evidence }.into())
            } else {
                Ok(delegated)
            }
        }
        Ok(None) => {
            let decision = installation.migration["phase"] == "decision_required";
            let evidence = installation.evidence(!decision);
            let mut result =
                json!({"plan":plan,"installation":evidence,"output":installation.output});
            if installation.phase == "status" || installation.manager.is_object() {
                result["manager"] = std::mem::take(&mut installation.manager);
            }
            if decision {
                result["status"] = json!("decision_required");
            }
            if installation.already_current {
                result["status"] = json!("current");
            }
            for key in ["compatibility", "migration", "restoration"] {
                if !result["installation"][key].is_null() {
                    result[key] = result["installation"][key].clone();
                }
            }
            if let Some(preview) = installation.preview.take() {
                result["private"] = json!(true);
                result["preview"] = preview;
            }
            Ok(result)
        }
        Err(error) => {
            if installation.stop_on_failure {
                installation.service = if installation.stop_units(false).is_ok()
                    && (!installation.maintenance()
                        || installation.verify_upgrade_stopped().is_ok())
                {
                    "stopped"
                } else {
                    "unknown"
                };
                installation.stop_on_failure = false;
            }
            if installation.phase == "migration" {
                match installation
                    .state_dir
                    .as_deref()
                    .map(migration::status)
                    .transpose()
                {
                    Ok(status) => {
                        installation.record_migration_failure(status, request.expected_token())
                    }
                    Err(_) => {
                        installation.failure = "recovery_required";
                        installation.migration["phase"] = json!("recovery_required");
                    }
                }
            }
            if installation.transaction.is_some() {
                let cancelled = installation
                    .transaction
                    .as_ref()
                    .is_some_and(|r| r.cancelled);
                installation
                    .observed_restoration(if cancelled { "cancelled" } else { "failed" }, false);
            }
            // Preserve typed update drain deferrals and profile downgrade fences from incoming-binary handoff.
            if let Some(le) = error.downcast_ref::<crate::lifecycle::LifecycleError>()
                && matches!(
                    le.code,
                    "update_deferred_active_answerloop"
                        | "update_drain_check_unavailable"
                        | "update_private_approval_unsupported"
                        | "profile_downgrade_refused"
                )
            {
                return Err(error);
            }
            // Private-copy errors precede staging, but failures at a later
            // boundary must retain that boundary's actual machine evidence.
            if let Some(error) = error.downcast_ref::<InstallerError>() {
                if installation.phase == "preflight" {
                    return Err(InstallerError {
                        evidence: error.evidence.clone(),
                    }
                    .into());
                }
                if let Some(code) = error.evidence["failure_code"].as_str() {
                    installation.failure = match code {
                        "digest_mismatch" => "digest_mismatch",
                        "candidate_unavailable" => "candidate_unavailable",
                        "candidate_execution_unavailable" => "candidate_execution_unavailable",
                        "insufficient_space" => "insufficient_space",
                        "interrupted" => "interrupted",
                        _ => installation.failure,
                    };
                }
            }
            if !installation.manager.is_object()
                && matches!(
                    installation.phase,
                    "service" | "starting" | "stopping" | "switching" | "reloading" | "restoring"
                )
            {
                installation.manager = installation.manager_snapshot();
            }
            let mut evidence = installation.evidence(false);
            if let Some(error) = error.downcast_ref::<InstallerError>() {
                for key in ["signal_forward_failed", "malformed_json_lines"] {
                    if let Some(value) = error.evidence.get(key) {
                        evidence[key] = value.clone();
                    }
                }
            }
            if installation.manager.is_object() {
                evidence["manager"] = std::mem::take(&mut installation.manager);
            }
            Err(InstallerError { evidence }.into())
        }
    }
}

#[cfg(test)]
mod tests;
