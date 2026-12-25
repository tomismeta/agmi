//! Managed lifecycle guards, advisory ownership, and runtime repair transactions.
use super::*;

#[cfg(target_os = "linux")]
pub(in super::super) fn with_advisory_owner<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    let home = crate::store::account_home()?;
    let config = crate::profile::active_config_path_in_home(&home)?;
    let selected = super::observe_selected(&config);
    if selected.ownership == "unmanaged" {
        return work();
    }
    let _owner = (|| -> Result<InstallLock> {
        ensure!(
            selected.ownership == "managed",
            "advisory_adoption_deferred"
        );
        ensure!(
            std::env::var_os("AGMI_UPDATE_LEASE_FD").is_none(),
            "advisory_adoption_deferred"
        );
        let root = selected
            .root
            .as_ref()
            .context("missing installation root")?;
        let lease = InstallLock::acquire(root)?;
        ensure!(
            !lease.inherited && update_state::read(root)?.is_none(),
            "advisory_adoption_deferred"
        );
        let current = super::observe_selected(&config);
        ensure!(
            current.release == selected.release && current.image == selected.image,
            "advisory_adoption_deferred"
        );
        let invoking = regular(&std::env::current_exe()?)?;
        ensure!(
            Some(image_metadata(&invoking.metadata()?)) == selected.image,
            "advisory_adoption_deferred"
        );
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        let mut remaining = 65_536;
        let before = observation_properties(deadline, &mut remaining)?;
        ensure!(
            before["LoadState"] == "loaded" && before["DropInPaths"].is_empty(),
            "advisory_adoption_deferred"
        );
        let release = selected
            .release
            .as_deref()
            .context("missing selected release")?;
        let (unit, link, selection) =
            observed_unit(&home, root, release, Path::new(&before["FragmentPath"]))?;
        let unit_image = image_metadata(&unit.metadata()?);
        let pid: u32 = before["MainPID"].parse()?;
        if pid == 0 {
            ensure!(
                matches!(before["ActiveState"].as_str(), "inactive" | "failed"),
                "advisory_adoption_deferred"
            );
        } else {
            ensure!(
                before["ActiveState"] == "active",
                "advisory_adoption_deferred"
            );
            let process = PathBuf::from(format!("/proc/{pid}"));
            ensure!(
                fs::metadata(&process)?.uid() == crate::os::account::euid(),
                "advisory_adoption_deferred"
            );
            ensure!(
                Some(image_metadata(
                    &File::open(process.join("exe"))?.metadata()?
                )) == selected.image,
                "advisory_adoption_deferred"
            );
            let default_config = crate::profile::default_config_in_home(&home);
            ensure!(
                managed_argv(
                    &fs::read(process.join("cmdline"))?,
                    &root.join(release).join("agmi"),
                    &default_config
                ),
                "advisory_adoption_deferred"
            );
        }
        let after = observation_properties(deadline, &mut remaining)?;
        let (final_unit, final_link, final_selection) =
            observed_unit(&home, root, release, Path::new(&after["FragmentPath"]))?;
        let final_selected = super::observe_selected(&config);
        ensure!(
            before == after
                && link == final_link
                && selection == final_selection
                && unit_image == image_metadata(&final_unit.metadata()?)
                && selected.image == final_selected.image
                && selected.release == final_selected.release
                && std::time::Instant::now() < deadline,
            "advisory_adoption_deferred"
        );
        Ok(lease)
    })()
    .map_err(|_| anyhow::anyhow!("advisory_adoption_deferred"))?;
    work()
}

pub(in super::super) fn managed_root(config_path: &Path) -> Result<Option<PathBuf>> {
    let home = crate::store::account_home()?;
    let selected = if config_path.is_absolute() {
        config_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(config_path)
    };
    let canonical = crate::profile::active_config_path_in_home(&home)?;
    if resolve_missing(&selected)? != resolve_missing(&canonical)? {
        return Ok(None);
    }
    let root = home.join(".local/share/agmi/releases");
    if !exists(&root)? {
        return Ok(None);
    }
    ensure!(
        fs::symlink_metadata(&root)?.is_dir(),
        "invalid release root"
    );
    account_owned_ancestors(&root, &home)?;
    if !exists(&root.join("current"))? && update_state::read(&root)?.is_none() {
        return Ok(None);
    }
    Ok(Some(root))
}

pub(super) fn verified_pinned_executable(
    root: &Path,
    config_path: &Path,
    record: &Record,
    selected: &Path,
    verified_selected: Option<File>,
) -> Result<File> {
    verified_pinned_executable_in_home(
        root,
        &crate::store::account_home()?,
        config_path,
        record,
        selected,
        verified_selected,
    )
}

pub(super) fn verified_pinned_executable_in_home(
    root: &Path,
    home: &Path,
    config_path: &Path,
    record: &Record,
    selected: &Path,
    verified_selected: Option<File>,
) -> Result<File> {
    let h = &record.header;
    ensure!(
        h.config == fs::canonicalize(config_path)?,
        "update configuration identity changed"
    );
    ensure!(
        selected == Path::new(&h.source) || selected == Path::new(&h.target),
        "selected release conflicts with pending update"
    );
    let release = root.join(&h.target);
    ensure!(
        fs::symlink_metadata(&release)?.is_dir(),
        "pinned release is missing"
    );
    account_owned_ancestors(&release, home)?;
    let executable = match verified_selected {
        Some(executable) if selected == Path::new(&h.target) => executable,
        _ => verified_release_executable(&release, &h.target, false)?,
    };
    account_owned_metadata(&executable.metadata()?)?;
    let mut manifest = String::new();
    regular(&release.join("MANIFEST"))?
        .take(16385)
        .read_to_string(&mut manifest)?;
    ensure!(
        manifest.len() <= 16384,
        "pinned manifest exceeds protocol bound"
    );
    ensure!(
        metadata(&manifest, "update_protocol")? == "1"
            && metadata(&manifest, "release_id")? == h.target
            && metadata(&manifest, "binary_sha256")? == h.digest,
        "pinned release identity changed"
    );
    let suffix = format!("\nrelease_id={}\nbinary_sha256={}", h.target, h.digest);
    let embedded = manifest
        .trim_end_matches('\n')
        .strip_suffix(&suffix)
        .context("invalid pinned identity envelope")?;
    ensure!(
        format!("{:x}", Sha256::digest(embedded.as_bytes())) == h.embedded_sha256,
        "pinned embedded identity changed"
    );
    Ok(executable)
}

pub(in super::super) fn pending_update_state(config_path: &Path) -> Result<Option<(String, bool)>> {
    let Some(root) = managed_root(config_path)? else {
        return Ok(None);
    };
    let Some(record) = update_state::read(&root)? else {
        return Ok(None);
    };
    let selected = fs::read_link(root.join("current"))?;
    verified_pinned_executable(&root, config_path, &record, &selected, None)?;
    // Both `prepared` and `quiescing` are persisted BEFORE verified controller stop.
    let requires_drain = matches!(
        record.payload["phase"].as_str(),
        Some("prepared" | "quiescing")
    );
    Ok(Some((record.header.target, requires_drain)))
}

pub(in super::super) fn pending_update_target(config_path: &Path) -> Result<Option<String>> {
    Ok(pending_update_state(config_path)?.map(|(target, _)| target))
}

pub(super) fn selected_runtime_executable(root: &Path, selected: &Path) -> Result<File> {
    let id = selected.to_str().context("invalid selected release")?;
    ensure!(valid_id(id), "invalid selected release");
    let release = root.join(id);
    account_owned(&release)?;
    let executable = verified_release_executable(&release, id, false)?;
    account_owned_metadata(&executable.metadata()?)?;
    Ok(executable)
}

pub(super) fn require_runtime_replay_fence(executable: &File) -> Result<()> {
    ensure!(
        selected_replay_fence_capable(executable, false),
        crate::lifecycle::selected_replay_fence_error()
    );
    Ok(())
}

pub(in super::super) fn managed_overlap_config_path(
    config_path: &Path,
    config: &crate::config::Config,
) -> Result<Option<PathBuf>> {
    if managed_root(config_path)?.is_some() {
        return Ok(Some(config_path.to_path_buf()));
    }
    let home = crate::store::account_home()?;
    let canonical_cfg = crate::profile::active_config_path_in_home(&home)?;
    if managed_root(&canonical_cfg)?.is_none() {
        return Ok(None);
    }
    let canon = match crate::config::Config::load_metadata(&canonical_cfg) {
        Ok(c) => c,
        Err(_) => return Ok(Some(canonical_cfg)),
    };
    let same_account = canon.network.chain == config.network.chain
        && canon.network.address == config.network.address;
    if same_account || resolve_missing(&canon.state_dir)? == resolve_missing(&config.state_dir)? {
        Ok(Some(canonical_cfg))
    } else {
        Ok(None)
    }
}

pub(in super::super) fn verify_managed_stopped_for_config(
    config_path: &Path,
    config: &crate::config::Config,
) -> crate::installer::ManagedStopEvidence {
    match managed_overlap_config_path(config_path, config) {
        Ok(Some(effective_cfg)) => verify_managed_stopped(&effective_cfg),
        Ok(None) => crate::installer::ManagedStopEvidence {
            managed_installation: false,
            controller_stopped: true,
            pending_update: false,
        },
        Err(_) => crate::installer::ManagedStopEvidence {
            managed_installation: true,
            controller_stopped: false,
            pending_update: true,
        },
    }
}

fn verify_managed_stopped(config_path: &Path) -> crate::installer::ManagedStopEvidence {
    let root = match managed_root(config_path) {
        Ok(Some(root)) => root,
        Ok(None) => {
            return crate::installer::ManagedStopEvidence {
                managed_installation: false,
                controller_stopped: true,
                pending_update: false,
            };
        }
        Err(_) => {
            return crate::installer::ManagedStopEvidence {
                managed_installation: true,
                controller_stopped: false,
                pending_update: true,
            };
        }
    };
    let pending_update = update_state::read(&root).map_or(true, |opt| opt.is_some());
    #[cfg(target_os = "linux")]
    let controller_stopped = crate::store::account_home()
        .and_then(Installation::new)
        .and_then(|inst| inst.verify_upgrade_stopped())
        .is_ok();
    #[cfg(not(target_os = "linux"))]
    let controller_stopped = false;
    crate::installer::ManagedStopEvidence {
        managed_installation: true,
        controller_stopped,
        pending_update,
    }
}

pub(in super::super) fn guard_managed_recovery(
    config_path: &Path,
    root: &Path,
    pending: Option<&Record>,
) -> Result<()> {
    let selected = fs::read_link(root.join("current"))?;
    if let Some(record) = pending {
        let pinned = verified_pinned_executable(root, config_path, record, &selected, None)?;
        if selected == Path::new(&record.header.target) {
            return require_runtime_replay_fence(&pinned);
        }
    }
    require_runtime_replay_fence(&selected_runtime_executable(root, &selected)?)
}

pub(super) fn guard_managed_run_with(
    installation: &Installation,
    config_path: &Path,
    running_exe: &Path,
) -> Result<()> {
    let root = &installation.root;
    let selected = fs::read_link(root.join("current"))?;
    let Some(record) = update_state::read(root)? else {
        return require_runtime_replay_fence(&selected_runtime_executable(root, &selected)?);
    };
    let pinned = verified_pinned_executable_in_home(
        root,
        &installation.home,
        config_path,
        &record,
        &selected,
        None,
    )?;
    ensure!(
        record.header.payload_format == 1,
        "unsupported target update payload"
    );
    validate_update_payload(&record.payload)?;
    let phase = match record.payload["phase"].as_str() {
        None => crate::decision::lifecycle::Phase::None,
        Some("prepared") => crate::decision::lifecycle::Phase::Prepared,
        Some("quiescing") => crate::decision::lifecycle::Phase::Quiescing,
        Some("converting") => crate::decision::lifecycle::Phase::Converting,
        Some("runtime_ready") => crate::decision::lifecycle::Phase::RuntimeReady,
        Some("restoring") => crate::decision::lifecycle::Phase::Restoring,
        Some("complete") => crate::decision::lifecycle::Phase::Complete,
        Some(_) => anyhow::bail!("pending update fences runtime startup"),
    };
    let sel = if selected == Path::new(&record.header.target)
        && selected == Path::new(&record.header.source)
    {
        crate::decision::lifecycle::Selection::Same
    } else if selected == Path::new(&record.header.target) {
        crate::decision::lifecycle::Selection::Target
    } else if selected == Path::new(&record.header.source) {
        crate::decision::lifecycle::Selection::Source
    } else {
        crate::decision::lifecycle::Selection::Foreign
    };
    let running = File::open(running_exe)?;
    let same_image = same_executable(&running.metadata()?, &pinned.metadata()?);
    let running_matches = same_image || digest_cancellable(running, false)? == record.header.digest;
    let pins = running_matches && (same_image || selected_replay_fence_capable(&pinned, false));
    let inspection = migration::inspect_upgrade(config_path);
    let compatible = inspection
        .as_ref()
        .is_ok_and(|obs| obs.kind == UpgradeKind::Compatible);
    let authority = inspection.as_ref().is_ok_and(|obs| {
        serde_json::to_value(&obs.database_id).ok().as_ref() == Some(&record.payload["database_id"])
            && (record.payload["dispatch_sequence"].is_null()
                || obs
                    .dispatch_sequence
                    .zip(record.payload["dispatch_sequence"].as_i64())
                    .is_some_and(|(actual, before)| actual >= before))
    });
    let definitions = installation.canonical_definitions_verified();
    let loaded = installation
        .loaded_cancellable(&record.header.target, false)
        .is_ok()
        && installation.repair_loaded(false).is_ok();
    let ready = matches!(
        phase,
        crate::decision::lifecycle::Phase::RuntimeReady
            | crate::decision::lifecycle::Phase::Restoring
            | crate::decision::lifecycle::Phase::Complete
    ) && record.payload["revision"].as_str().is_some_and(|expected| {
        crate::config::Config::load(config_path)
            .and_then(|cfg| cfg.revision())
            .is_ok_and(|actual| actual == expected)
    });
    let inputs = upgrade_inputs(config_path).ok().as_deref() == record.payload["inputs"].as_str();
    let no_seal = inspection.as_ref().is_ok_and(|obs| {
        migration::status(&obs.state_dir).is_ok_and(|s| seal_phase_uncommitted(s["phase"].as_str()))
    });
    let exact_destination = fs::canonicalize(config_path)
        .is_ok_and(|path| path == record.header.config)
        && inspection
            .as_ref()
            .is_ok_and(|obs| obs.state_dir.is_absolute());
    let state = crate::decision::lifecycle::State {
        phase,
        selected: sel,
        conversion: if compatible {
            crate::decision::lifecycle::Conversion::Compatible
        } else {
            crate::decision::lifecycle::Conversion::Conflict
        },
        shift: crate::decision::lifecycle::Shift::Exact,
        init: crate::decision::lifecycle::Init::Established,
        cancelled: record.cancelled,
        pause_pending: record.payload["pause_pending"] == true,
        decision: false,
    };
    let evidence = crate::decision::lifecycle::Evidence {
        lease: std::env::var_os("AGMI_UPDATE_LEASE_FD").is_some(),
        nonce: hex(&record.header.nonce, 64),
        pins,
        compatible,
        authority,
        approved: false,
        stopped: false,
        inputs,
        definitions,
        loaded,
        ready,
        owned_pause: false,
        source_unchanged: false,
        no_seal,
        exact_destination,
        shift_proven: false,
        explicit_resume: false,
        absent_binding: false,
        empty_marker: false,
        absent_final: false,
        active_intent_current: false,
    };
    ensure!(
        crate::decision::lifecycle::startup(state, &evidence),
        "pending update fences runtime startup"
    );
    Ok(())
}

pub(in super::super) fn guard_managed_run(config_path: &Path) -> Result<()> {
    let Some(_root) = managed_root(config_path)? else {
        return Ok(());
    };
    let home = crate::store::account_home()?;
    let installation = Installation::new(home)?;
    guard_managed_run_with(&installation, config_path, Path::new("/proc/self/exe"))
}

pub(in super::super) fn guard_managed_run_for_target(
    target: &crate::profile::ManagedTarget,
) -> Result<()> {
    let root = target.home.join(".local/share/agmi/releases");
    if !exists(&root)? {
        return Ok(());
    }
    ensure!(
        fs::symlink_metadata(&root)?.is_dir(),
        "invalid managed releases directory"
    );
    account_owned_ancestors(&root, &target.home)?;
    let installation =
        Installation::new_for_config(target.home.clone(), target.config_path.clone())?;
    guard_managed_run_with(
        &installation,
        &target.config_path,
        Path::new("/proc/self/exe"),
    )
}

pub(in super::super) fn installed_identity() -> Result<InstalledIdentity> {
    let installation =
        Installation::new(std::env::var_os("HOME").context("HOME unavailable")?.into())?;
    installation.account_context()?;
    let selected = fs::read_link(installation.root.join("current"))?;
    let id = selected.to_str().context("invalid selected release")?;
    ensure!(valid_id(id), "invalid selected release");
    let release = installation.root.join(id);
    account_owned_ancestors(&release, &installation.home)?;
    ensure!(
        fs::symlink_metadata(&release)?.is_dir(),
        "selected release is not a real directory"
    );
    let binary = release.join("agmi");
    let manifest_path = release.join("MANIFEST");
    account_owned(&binary)?;
    account_owned(&manifest_path)?;
    let mut manifest = String::new();
    regular(&manifest_path)?
        .take(16_385)
        .read_to_string(&mut manifest)?;
    ensure!(manifest.len() <= 16_384, "manifest too large");
    let hash = digest_cancellable(regular(&binary)?, false)?;
    ensure!(
        hash == id[2..]
            && metadata(&manifest, "release_id")? == id
            && metadata(&manifest, "binary_sha256")? == hash,
        "selected release identity changed"
    );
    ensure!(
        fs::read_link(installation.bin.join("agmi"))? == installation.root.join("current/agmi"),
        "executable is not a canonical release link"
    );
    Ok(InstalledIdentity {
        manifest,
        binary,
        release: id.to_owned(),
        digest: hash,
    })
}

pub(super) struct RepairIntent {
    pub(super) runtime: String,
    pub(super) timer: String,
    pub(super) enablement: [String; 3],
}

impl Installation {
    pub(super) fn repair_release(&self) -> Result<String> {
        let id = fs::read_link(self.root.join("current"))?;
        let id = id.to_str().context("invalid selected release")?;
        ensure!(valid_id(id), "invalid selected release");
        let release = self.root.join(id);
        for path in [&self.root, &release, &self.bin, &self.units, &self.config] {
            account_owned_ancestors(path, &self.home)?;
        }
        regular(&self.config)?;
        // Validate ownership before validate_release executes the selected
        // binary's embedded-manifest query.
        for name in ARTIFACTS.into_iter().chain(["SHA256SUMS"]) {
            account_owned(&release.join(name))?;
        }
        validate_release(&release, id)?;
        for (name, destination) in std::iter::once(("agmi", self.bin.join("agmi"))).chain(
            UNITS
                .iter()
                .map(|(name, _, _)| (*name, self.units.join(name))),
        ) {
            ensure!(
                fs::read_link(&destination)? == self.root.join("current").join(name),
                "installation entry is not a canonical release link"
            );
        }
        for (unit, _, template) in UNITS {
            ensure!(
                !exists(&self.units.join(format!("{unit}.d")))?,
                "unsupported unit overrides"
            );
            ensure!(
                fs::read_to_string(release.join(unit))?
                    == template.replace("@AGMI_RELEASE_ID@", id),
                "unsupported canonical runtime template"
            );
        }
        self.manager_context()?;
        self.loaded(id)?;
        self.repair_loaded(true)?;
        Ok(id.to_owned())
    }

    pub(super) fn repair_loaded(&self, cancellable: bool) -> Result<()> {
        for (unit, _, _) in UNITS {
            ensure!(
                self.property(unit, "LoadState", cancellable)? == "loaded"
                    && self.property(unit, "NeedDaemonReload", cancellable)? == "no",
                "installed units are not coherently loaded"
            );
        }
        Ok(())
    }

    pub(super) fn repair_runtime_state(&self, cancellable: bool) -> Result<String> {
        let state = self.property("agmi.service", "ActiveState", cancellable)?;
        ensure!(
            matches!(state.as_str(), "active" | "inactive" | "failed"),
            "runtime state is transitional"
        );
        let job = self.property("agmi.service", "Job", cancellable)?;
        ensure!(job.is_empty() || job == "0", "runtime has a pending job");
        ensure!(
            self.property("agmi.service", "ControlPID", cancellable)? == "0",
            "runtime has an active control process"
        );
        if state == "active" {
            ensure!(
                self.property("agmi.service", "SubState", cancellable)? == "running",
                "runtime is not stably running"
            );
        } else {
            ensure!(
                self.property("agmi.service", "MainPID", cancellable)? == "0",
                "stopped runtime still owns a process"
            );
        }
        Ok(state)
    }

    pub(super) fn repair_intent(&self) -> Result<RepairIntent> {
        let runtime = self.repair_runtime_state(true)?;
        let timer = self.property("agmi-health.timer", "ActiveState", true)?;
        ensure!(
            matches!(timer.as_str(), "active" | "inactive" | "failed"),
            "health timer state is transitional"
        );
        let mut enablement = [String::new(), String::new(), String::new()];
        for ((unit, _, _), state) in UNITS.into_iter().zip(&mut enablement) {
            *state = self.property(unit, "UnitFileState", true)?;
            ensure!(
                matches!(
                    state.as_str(),
                    "enabled"
                        | "enabled-runtime"
                        | "disabled"
                        | "static"
                        | "indirect"
                        | "linked"
                        | "linked-runtime"
                ),
                "unit enablement is unsupported"
            );
        }
        Ok(RepairIntent {
            runtime,
            timer,
            enablement,
        })
    }

    pub(super) fn repair_runtime_identity(&self, id: &str, cancellable: bool) -> Result<()> {
        let pid = self.property("agmi.service", "MainPID", cancellable)?;
        ensure!(
            pid.parse::<u32>().is_ok_and(|pid| pid > 0),
            "runtime has no process identity"
        );
        #[cfg(test)]
        let proc_root = self.proc_root.as_path();
        #[cfg(not(test))]
        let proc_root = Path::new("/proc");
        let process = proc_root.join(&pid);
        ensure!(
            fs::metadata(&process)?.uid() == crate::os::account::euid(),
            "runtime process belongs to another account"
        );
        let binary = self.root.join(id).join("agmi");
        ensure!(
            fs::canonicalize(process.join("exe"))? == fs::canonicalize(&binary)?
                && digest_cancellable(File::open(process.join("exe"))?, cancellable)? == id[2..],
            "runtime binary does not match the selected release"
        );
        let command = fs::read(process.join("cmdline"))?;
        let default_config = crate::profile::default_config_in_home(&self.home);
        ensure!(
            managed_argv(&command, &binary, &default_config),
            "runtime arguments do not own the canonical configuration"
        );
        ensure!(
            self.property("agmi.service", "MainPID", cancellable)? == pid,
            "runtime identity changed during inspection"
        );
        Ok(())
    }

    pub(super) fn restore_repair_runtime(
        &self,
        id: &str,
        intent: &RepairIntent,
        stop_attempted: bool,
        restoration: &mut Value,
    ) -> Result<()> {
        // Recovery is deliberately non-cancellable. A handled signal cannot
        // interrupt the commands or identity checks needed to restore intent.
        self.loaded_cancellable(id, false)?;
        self.repair_loaded(false)?;
        ensure!(
            fs::read_link(self.root.join("current"))? == Path::new(id),
            "selected release changed during repair"
        );
        let state = self.repair_runtime_state(false)?;
        if stop_attempted {
            if state != "active" {
                ensure!(
                    self.systemctl(&["start", "agmi.service"], false)?
                        .status
                        .success(),
                    "runtime restoration start failed"
                );
            }
            ensure!(
                self.repair_runtime_state(false)? == "active",
                "restored runtime is not active"
            );
            self.repair_runtime_identity(id, false)?;
            restoration["runtime"] = json!("restored");
        } else {
            ensure!(
                state == intent.runtime,
                "runtime intent changed during repair"
            );
            if state == "active" {
                self.repair_runtime_identity(id, false)?;
            }
            restoration["runtime"] = json!("unchanged");
        }
        ensure!(
            self.property("agmi-health.timer", "ActiveState", false)? == intent.timer,
            "health timer state changed during repair"
        );
        restoration["health_timer"] = json!("unchanged");
        for ((unit, _, _), expected) in UNITS.into_iter().zip(&intent.enablement) {
            ensure!(
                self.property(unit, "UnitFileState", false)? == *expected,
                "unit enablement changed during repair"
            );
        }
        restoration["enablement"] = json!("unchanged");
        restoration["verified"] = json!(true);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn repair_runtime(&self, repair: impl FnOnce() -> Result<Value>) -> Result<Value> {
        self.repair_runtime_with_nonce(None, repair)
    }

    pub(super) fn repair_runtime_with_nonce(
        &self,
        pending_nonce: Option<&str>,
        repair: impl FnOnce() -> Result<Value>,
    ) -> Result<Value> {
        let (id, intent) = (|| {
            ensure!(self.lock.is_some(), "repair requires the installer lock");
            let id = self.repair_release()?;
            let intent = self.repair_intent()?;
            if intent.runtime == "active" {
                self.repair_runtime_identity(&id, true)?;
            }
            checkpoint()?;
            Ok::<_, anyhow::Error>((id, intent))
        })()
        .map_err(repair_unavailable)?;
        let mut restoration = repair_restoration("canonical_user_systemd");
        restoration["prior_runtime"] = json!(intent.runtime);
        restoration["runtime"] = json!("unknown");
        restoration["health_timer"] = json!("unverified");
        restoration["enablement"] = json!("unverified");
        let mut stop_attempted = false;
        let mut failure = None;
        let result = (|| {
            checkpoint()?;
            if intent.runtime == "active" {
                crate::doctor::validate_repair_origins(&self.config)?;
                let _stop_exclusion = self.acquire_stop_exclusion().inspect_err(|_| {
                    failure = Some("repair_runtime_unavailable");
                })?;
                self.cancel_pending_update(pending_nonce).inspect_err(|_| {
                    failure = Some("repair_runtime_unavailable");
                })?;
                stop_attempted = true;
                restoration["manager_action"] = json!("runtime_stop_attempted");
                failure = Some("repair_runtime_stop_failed");
                ensure!(
                    self.systemctl(&["stop", "agmi.service"], false)?
                        .status
                        .success(),
                    "runtime stop failed"
                );
                ensure!(
                    self.repair_runtime_state(false)? == "inactive",
                    "runtime did not stop"
                );
                restoration["manager_action"] = json!("runtime_stop");
            } else {
                self.cancel_pending_update(pending_nonce).inspect_err(|_| {
                    failure = Some("repair_runtime_unavailable");
                })?;
            }
            failure = None;
            checkpoint()?;
            repair()
        })();
        let restored = self.restore_repair_runtime(&id, &intent, stop_attempted, &mut restoration);
        if restored.is_err() {
            restoration["failure_code"] = json!("restoration_failed");
            restoration["verified"] = json!(false);
            // Never publish raw systemctl/proc/config failure text.
            return finish_repair(result, restoration, Some("repair_runtime_restore_failed"));
        }
        if CANCELLED.load(Ordering::Relaxed) != 0 {
            failure = Some("repair_interrupted");
        }
        restoration["failure_code"] = json!(failure.unwrap_or("none"));
        finish_repair(result, restoration, failure)
    }
}

fn repair_prereq_fallback(
    installation_exists: bool,
    systemctl_ready: bool,
) -> Result<Option<&'static str>> {
    if !installation_exists {
        return Ok(Some(if systemctl_ready {
            "installation_absent"
        } else {
            "unsupported_host"
        }));
    }
    if !systemctl_ready {
        return Err(repair_unavailable(anyhow::anyhow!(
            "trusted systemctl executable unavailable for canonical installation"
        )));
    }
    Ok(None)
}

pub(in super::super) fn with_repair_runtime(
    config_path: &Path,
    repair: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    let account_home = crate::store::account_home().map_err(repair_unavailable)?;
    let selected = if config_path.is_absolute() {
        config_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| repair_unavailable(error.into()))?
            .join(config_path)
    };
    let canonical =
        crate::profile::active_config_path_in_home(&account_home).map_err(repair_unavailable)?;
    if resolve_missing(&selected).map_err(repair_unavailable)?
        != resolve_missing(&canonical).map_err(repair_unavailable)?
    {
        return caller_managed_repair("noncanonical_config", repair);
    }
    let mut installation = Installation::new(
        std::env::var_os("HOME")
            .context("HOME unavailable")
            .map_err(repair_unavailable)?
            .into(),
    )
    .map_err(repair_unavailable)?;
    installation.account_context().map_err(repair_unavailable)?;
    let installation_exists = exists(&installation.root).map_err(repair_unavailable)?;
    let systemctl_ready = prerequisite(&mut installation.systemctl);
    if let Some(reason) = repair_prereq_fallback(installation_exists, systemctl_ready)? {
        return caller_managed_repair(reason, repair);
    }
    let cancellation = InstallerCancellation::acquire().map_err(repair_unavailable)?;
    let pending_nonce = (|| {
        ensure!(
            fs::symlink_metadata(&installation.root)?.is_dir(),
            "release root is not a real directory"
        );
        account_owned_ancestors(&installation.root, &installation.home)?;
        installation.lock = Some(InstallLock::acquire(&installation.root)?);
        let active_under_lock = crate::profile::active_config_path_in_home(&account_home)?;
        ensure!(
            resolve_missing(&selected)? == resolve_missing(&active_under_lock)?,
            "active profile selection changed during repair"
        );
        installation.config = active_under_lock;
        // A selected Doctor child must repair as the release that the
        // installer lock still selects, not whichever release replaced it.
        // A standalone operator binary retains the existing local workflow.
        let executable = Path::new("/proc/self/exe");
        let running = fs::read_link(executable)?;
        if let Some(release_dir) = running.parent()
            && release_dir.parent() == Some(installation.root.canonicalize()?.as_path())
            && let Some(running_release) = release_dir.file_name().and_then(|name| name.to_str())
            && valid_id(running_release)
        {
            let selected = fs::read_link(installation.root.join("current"))?;
            ensure!(
                selected == Path::new(running_release),
                "repair release changed"
            );
            let target = File::open(release_dir.join("agmi"))?;
            ensure!(
                same_executable(&target.metadata()?, &fs::metadata(executable)?),
                "repair executable changed"
            );
        }
        let pending_nonce =
            update_state::read(&installation.root)?.map(|record| record.header.nonce);
        Ok::<_, anyhow::Error>(pending_nonce)
    })()
    .map_err(repair_unavailable)?;
    if !exists(&installation.root.join("current")).map_err(repair_unavailable)? {
        let absent = (|| {
            for path in std::iter::once(installation.bin.join("agmi")).chain(
                UNITS
                    .iter()
                    .map(|(unit, _, _)| installation.units.join(unit)),
            ) {
                ensure!(!exists(&path)?, "installation has no selected release");
            }
            Ok::<_, anyhow::Error>(())
        })();
        absent.map_err(repair_unavailable)?;
        drop(cancellation);
        return caller_managed_repair("installation_absent", repair);
    }
    installation.repair_runtime_with_nonce(pending_nonce.as_deref(), repair)
}
impl Drop for Installation {
    fn drop(&mut self) {
        // A panic also fails closed. The normal error path records whether
        // stopping succeeded before returning sanitized machine evidence.
        if self.stop_on_failure {
            let _ = self.stop_units(false);
        }
    }
}

#[cfg(test)]
mod repair_prereq_tests {
    use super::*;

    #[test]
    fn existing_canonical_install_refuses_untrusted_systemctl_without_running_repair() {
        assert_eq!(
            repair_prereq_fallback(false, false).unwrap(),
            Some("unsupported_host")
        );
        assert_eq!(
            repair_prereq_fallback(false, true).unwrap(),
            Some("installation_absent")
        );
        assert_eq!(repair_prereq_fallback(true, true).unwrap(), None);

        let mut closure_called = false;
        let result: Result<Value> = (|| {
            if let Some(reason) = repair_prereq_fallback(true, false)? {
                return caller_managed_repair(reason, || {
                    closure_called = true;
                    Ok(json!({}))
                });
            }
            closure_called = true;
            Ok(json!({}))
        })();
        assert!(
            !closure_called,
            "repair closure must never execute when canonical install lacks trusted systemctl"
        );
        let err = result.unwrap_err();
        let runtime_err = err
            .downcast_ref::<crate::installer::RepairRuntimeError>()
            .expect("must fail with RepairRuntimeError");
        assert_eq!(runtime_err.code, "repair_runtime_unavailable");
    }
}
