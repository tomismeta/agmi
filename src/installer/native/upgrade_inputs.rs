//! Upgrade input canonicalization, ownership validation, and update payload checks.
use super::*;

pub(super) fn repair_unavailable(error: anyhow::Error) -> anyhow::Error {
    let mut restoration = repair_restoration("canonical_installation_unverified");
    restoration["runtime"] = json!("unknown");
    restoration["failure_code"] = json!("preflight_failed");
    error.context(RepairRuntimeError {
        code: "repair_runtime_unavailable",
        restoration,
        report: None,
    })
}

pub(super) fn account_owned(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "installation path must not be a symlink"
    );
    account_owned_metadata(&metadata)
}

pub(super) fn account_owned_metadata(metadata: &fs::Metadata) -> Result<()> {
    ensure!(
        metadata.uid() == crate::os::account::euid() && metadata.permissions().mode() & 0o022 == 0,
        "installation path is not exclusively account-owned"
    );
    Ok(())
}

pub(super) fn completed_migration_evidence(
    id: &str,
    token: Value,
    participation_resumed: Option<bool>,
    inspection: &crate::store::migration::UpgradeInspection,
    sealed: Option<&Value>,
) -> Value {
    let config_only_current = inspection.kind == UpgradeKind::Compatible
        && inspection.journal_format.is_none()
        && sealed.is_some_and(|status| {
            (status["phase"] == "absent" && status["journal_present"] == false)
                || (status["phase"] == "complete" && status["branch"] == "config_only")
        });
    if config_only_current {
        return json!({
            "phase": "complete",
            "release_id": id,
            "token": token,
            "participation_resumed": participation_resumed,
            "paused": inspection.paused,
            "generation": inspection.generation,
            "pending": false,
            "target_journal_format": CURRENT_JOURNAL_FORMAT,
            "further_migration_required": false,
            "recovery_prerequisite": Value::Null,
        });
    }
    let Some(status) = sealed else {
        return json!({
            "phase": "recovery_required",
            "release_id": id,
            "token": token,
            "participation_resumed": participation_resumed,
            "paused": inspection.paused,
            "generation": inspection.generation,
        });
    };
    let target = status["target_journal_format"].as_i64();
    let affirmative_current = inspection.kind == UpgradeKind::Compatible
        && inspection.journal_format == Some(CURRENT_JOURNAL_FORMAT)
        && status["phase"] == "complete"
        && status.get("pending").is_none_or(|v| v == false)
        && target == Some(CURRENT_JOURNAL_FORMAT)
        && status["further_migration_required"] == false
        && status.get("recovery_prerequisite") == Some(&Value::Null);
    if affirmative_current {
        return json!({
            "phase": "complete",
            "release_id": id,
            "token": token,
            "participation_resumed": participation_resumed,
            "paused": inspection.paused,
            "generation": inspection.generation,
            "pending": false,
            "target_journal_format": CURRENT_JOURNAL_FORMAT,
            "further_migration_required": false,
            "recovery_prerequisite": Value::Null,
        });
    }
    let mut payload = json!({
        "phase": "recovery_required",
        "release_id": id,
        "token": token,
        "participation_resumed": participation_resumed,
        "paused": inspection.paused,
        "generation": inspection.generation,
    });
    if let Some(format) = target {
        payload["target_journal_format"] = json!(format);
    }
    if let Some(pending) = status["pending"].as_bool() {
        payload["pending"] = json!(pending);
    }
    if let Some(further) = status["further_migration_required"].as_bool() {
        payload["further_migration_required"] = json!(further);
    }
    if status["recovery_prerequisite"] == "authority_adoption" {
        payload["recovery_prerequisite"] = json!("authority_adoption");
    } else if status
        .get("recovery_prerequisite")
        .is_some_and(Value::is_null)
    {
        payload["recovery_prerequisite"] = Value::Null;
    }
    payload
}

pub(super) fn account_owned_ancestors(path: &Path, home: &Path) -> Result<()> {
    ensure!(
        path.starts_with(home),
        "installation path leaves account home"
    );
    for ancestor in path.ancestors() {
        account_owned(ancestor)?;
        if ancestor == home {
            return Ok(());
        }
    }
    anyhow::bail!("installation path has no account home")
}

pub(super) fn validate_update_payload(payload: &Value) -> Result<()> {
    ensure!(payload.is_object(), "invalid target update payload");
    ensure!(
        matches!(
            payload["phase"].as_str(),
            Some(
                "prepared"
                    | "quiescing"
                    | "converting"
                    | "runtime_ready"
                    | "restoring"
                    | "complete"
            )
        ),
        "unsupported update phase"
    );
    for key in [
        "runtime",
        "timer",
        "conversion",
        "explicit_maintenance",
        "decision",
        "pause_pending",
    ] {
        ensure!(payload[key].is_boolean(), "missing update intent flag");
    }
    for key in ["paused", "original_pause"] {
        ensure!(
            payload
                .get(key)
                .is_some_and(|v| v.is_null() || v.is_boolean()),
            "invalid update pause intent"
        );
    }
    ensure!(
        payload["generation"].is_null() || payload["generation"].as_i64().is_some_and(|v| v >= 0),
        "invalid update control generation"
    );
    ensure!(
        payload["database_id"].is_null()
            || payload["database_id"]
                .as_str()
                .is_some_and(|id| hex(id, 32)),
        "invalid update database identity"
    );
    ensure!(
        payload["inputs"].as_str().is_some_and(|hash| hex(hash, 64)),
        "missing update input identity"
    );
    ensure!(
        matches!(
            payload["authorization"].as_str(),
            Some("preserving" | "explicit")
        ),
        "unknown update authorization"
    );
    ensure!(
        payload["enablement"]
            .as_array()
            .is_some_and(|values| values.len() == 3
                && values.iter().all(|v| matches!(
                    v.as_str(),
                    Some(
                        "enabled"
                            | "enabled-runtime"
                            | "disabled"
                            | "static"
                            | "indirect"
                            | "linked"
                            | "linked-runtime"
                    )
                ))),
        "invalid boot intent"
    );
    ensure!(
        payload["definitions"].as_array().is_some_and(|values| {
            values.len() == UNITS.len()
                && values.iter().all(|v| {
                    v.is_null() || v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 4096)
                })
        }),
        "invalid captured unit definitions"
    );
    ensure!(
        payload["boot"].as_str().is_some_and(
            |v| v.len() == 36 && v.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        ),
        "invalid captured boot identity"
    );
    ensure!(
        payload.get("resume").is_some_and(|v| v.is_null()
            || (v["generation"].as_i64().is_some_and(|g| g >= 0)
                && v["paused"].is_boolean()
                && v["desired"].is_boolean())),
        "invalid conditional resume transition"
    );
    ensure!(
        payload["token"].is_null()
            || payload["token"].as_str().is_some_and(|v| v
                .strip_prefix("agmi.atomic-migration.v1:")
                .is_some_and(|v| hex(v, 64))),
        "invalid pinned migration token"
    );
    if matches!(
        payload["phase"].as_str(),
        Some("runtime_ready" | "restoring" | "complete")
    ) {
        ensure!(
            payload["revision"].as_str().is_some_and(|v| hex(v, 64)),
            "missing approved runtime revision"
        );
    }
    Ok(())
}

pub(super) fn validate_continuation(
    record: &Record,
    request: &Request<'_>,
    current: &migration::UpgradeInspection,
    seal: &Value,
) -> Result<()> {
    let token = record.payload["token"].as_str();
    let sealed = current.kind == UpgradeKind::Pending
        || (token.is_some()
            && (current.kind == UpgradeKind::Compatible || seal["token"].as_str() == token));
    if sealed {
        ensure!(
            request.proposal.is_none()
                && token.is_some()
                && (current.journal_format.is_none() || seal["token"].as_str() == token),
            "sealed continuation does not accept changed authorization"
        );
    }
    if let Some(expected) = request.expected_token() {
        ensure!(
            token == Some(expected)
                || (token.is_none()
                    && !sealed
                    && record.payload["phase"] == "converting"
                    && record.payload["conversion"] == true
                    && current.kind == UpgradeKind::Conversion),
            "continuation token differs from update authorization"
        );
    }
    Ok(())
}

fn explicit_preview(config: &Path, proposal: &mut Value, record: &Record) -> Result<Value> {
    if let Some(id) = record.payload["initial_database_id"].as_str() {
        ensure!(
            proposal["adopt_legacy"] == true
                && proposal
                    .get("initial_database_id")
                    .is_none_or(|value| value == id),
            "initial adoption proposal differs from update authorization"
        );
        proposal["initial_database_id"] = json!(id);
    }
    migration::preview(config, proposal)
}

pub(super) fn historical_complete(
    inspection: &migration::UpgradeInspection,
    seal: &Value,
    record: &Record,
) -> bool {
    matches!(
        inspection.kind,
        UpgradeKind::Conversion | UpgradeKind::MarkerOnly
    ) && seal["phase"] == "complete"
        && seal["recovery_supported"] == true
        && seal["further_migration_required"] == true
        && seal["recovery_prerequisite"].is_null()
        && seal["token"].is_string()
        && seal["token"] == record.payload["token"]
        && seal["candidate_sha256"] == inspection.source_sha256
        && seal["target_journal_format"].as_i64() == inspection.journal_format
}

pub(super) fn seal_phase_uncommitted(phase: Option<&str>) -> bool {
    matches!(phase, Some("absent" | "not_started"))
}

pub(super) fn seal_blocks_update_cleanup(seal: &Value, record: &Record) -> bool {
    use crate::decision::store_control::SealAdmissibility;
    let phase = seal["phase"].as_str();
    let decision = if seal_phase_uncommitted(phase) {
        SealAdmissibility::Absent
    } else if let (Some(target), Some(token)) = (
        seal["target_journal_format"].as_i64(),
        seal["token"].as_str(),
    ) && seal["recovery_supported"] == true
    {
        if record.payload["token"].as_str() == Some(token) {
            SealAdmissibility::Recoverable { target }
        } else {
            SealAdmissibility::TokenMismatch {
                complete: phase == Some("complete"),
            }
        }
    } else {
        SealAdmissibility::Invalid
    };
    decision.blocks_cleanup()
}

pub(super) fn boot_identity() -> Result<String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = boot.trim();
    ensure!(
        boot.len() == 36 && boot.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
        "boot identity unavailable"
    );
    Ok(boot.to_owned())
}

// Hash only local inputs; never retain configuration or guidance bodies.
pub(super) fn upgrade_inputs(config: &Path) -> Result<String> {
    fn answer_loop_effective(root: &toml::Value) -> bool {
        let Some(al) = root
            .get("capabilities")
            .and_then(|v| v.get("answer"))
            .and_then(|v| v.get("preparation"))
            .and_then(|v| v.get("answer_loop"))
            .and_then(toml::Value::as_table)
        else {
            return false;
        };
        if !al
            .get("enabled")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false)
        {
            return false;
        }
        let pitches = al
            .get("pitch_count")
            .and_then(toml::Value::as_integer)
            .unwrap_or(1);
        let sharpen = al
            .get("max_sharpen_rounds")
            .and_then(toml::Value::as_integer)
            .unwrap_or(0);
        let has_overrides = [
            "pitch_model",
            "sharpen_model",
            "select_model",
            "rubric_file",
            "sharpen_guidance_file",
            "select_guidance_file",
        ]
        .iter()
        .any(|k| al.contains_key(*k));
        pitches > 1 || sharpen > 0 || has_overrides
    }
    fn guidance(
        value: &toml::Value,
        base: &Path,
        include_answer_loop: bool,
        hash: &mut Sha256,
    ) -> Result<()> {
        if let Some(table) = value.as_table() {
            for (key, value) in table {
                let is_base = matches!(key.as_str(), "guidance_file" | "core_guidance_file");
                let is_al = include_answer_loop
                    && matches!(
                        key.as_str(),
                        "rubric_file" | "sharpen_guidance_file" | "select_guidance_file"
                    );
                if is_base || is_al {
                    let path = value.as_str().context("invalid guidance path")?;
                    let path = base.join(path);
                    hash.update(path.as_os_str().as_bytes());
                    hash.update(digest_cancellable(regular(&path)?, false)?.as_bytes());
                } else {
                    guidance(value, base, include_answer_loop, hash)?;
                }
            }
        }
        Ok(())
    }
    fn collect_guidance_paths(value: &toml::Value, base: &Path, out: &mut Vec<PathBuf>) {
        if let Some(table) = value.as_table() {
            for (key, value) in table {
                if matches!(
                    key.as_str(),
                    "guidance_file"
                        | "core_guidance_file"
                        | "rubric_file"
                        | "sharpen_guidance_file"
                        | "select_guidance_file"
                ) {
                    if let Some(raw) = value
                        .as_str()
                        .filter(|s| !s.is_empty() && !s.starts_with('~'))
                    {
                        out.push(crate::config::resolve_path(base, Path::new(raw)));
                    }
                } else {
                    collect_guidance_paths(value, base, out);
                }
            }
        }
    }
    let bytes = crate::config::Config::read_file_bytes(config)?;
    let value: toml::Value = toml::from_str(std::str::from_utf8(&bytes)?)?;
    let mut hash = Sha256::new();
    hash.update(&bytes);
    let include_al = answer_loop_effective(&value);
    guidance(
        &value,
        config.parent().context("missing config parent")?,
        include_al,
        &mut hash,
    )?;
    let companion = crate::fs_util::origins_companion_path(config);
    if let Ok(parsed) = crate::config::Config::parse_bytes(config, &bytes, false) {
        crate::config::ensure_companion_target_safe(&parsed, config, &companion)
            .context("origin fallback companion targets a protected artifact during update")?;
    } else {
        let absolute_config = if config.is_absolute() {
            config.to_path_buf()
        } else {
            std::env::current_dir()?.join(config)
        };
        let root = absolute_config
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("missing config parent")?;
        let cred_file = value
            .get("network")
            .and_then(|v| v.get("credential_file"))
            .and_then(toml::Value::as_str)
            .filter(|s| !s.is_empty() && !s.starts_with('~'))
            .map(|s| crate::config::resolve_path(root, Path::new(s)))
            .unwrap_or_default();
        let state_dir = value
            .get("state_dir")
            .and_then(toml::Value::as_str)
            .filter(|s| !s.is_empty() && !s.starts_with('~'))
            .map(|s| crate::config::resolve_path(root, Path::new(s)))
            .unwrap_or_else(|| crate::config::default_state_dir_for_config(&absolute_config));
        let mut guidance_paths = Vec::new();
        collect_guidance_paths(&value, root, &mut guidance_paths);
        let guidance_refs: Vec<&Path> = guidance_paths.iter().map(PathBuf::as_path).collect();
        ensure!(
            !crate::fs_util::is_companion_target_reserved(
                &absolute_config,
                &cred_file,
                &state_dir,
                &guidance_refs,
                &companion,
            ),
            "origin fallback companion targets a protected artifact during update"
        );
    }
    match crate::fs_util::read_bounded_regular(&companion, 65536, false) {
        Ok(companion_bytes) => {
            hash.update(b"\0agmi.origins.v1\0");
            hash.update(&companion_bytes);
        }
        Err(crate::fs_util::RegularReadError::NotFound) => {}
        Err(_) => anyhow::bail!("cannot read origin fallback companion during update"),
    }
    Ok(format!("{:x}", hash.finalize()))
}

struct ValidatedInputs {
    digest: String,
    token: Value,
}

impl Installation {
    fn validated_inputs(&mut self, request: &Request<'_>) -> Result<ValidatedInputs> {
        let inspection = self
            .inspection
            .as_ref()
            .context("missing source inspection")?;
        if inspection.kind == UpgradeKind::Compatible {
            self.failure = "configuration_invalid";
            startup_config(&self.config)?;
        }
        self.failure = "migration_conflict";
        if inspection.kind == UpgradeKind::Conversion
            && let Some(expected) = request.expected_token()
        {
            let preview = migration::preview(&self.config, &self.proposal)?;
            ensure!(
                preview["token"].as_str() == Some(expected)
                    && (preview["risk_change_required"] == false
                        || request.accept_risk_change() == Some(expected)),
                "migration approval does not match the canonical preview"
            );
        }
        let token = inspection
            .pending
            .as_ref()
            .and_then(|status| status["token"].as_str())
            .or(request.expected_token());
        Ok(ValidatedInputs {
            digest: upgrade_inputs(&self.config)?,
            token: json!(token),
        })
    }

    pub(super) fn persist_transaction(&self) -> Result<()> {
        ensure!(
            update_state::read(&self.root)?.is_some_and(|saved| self
                .transaction
                .as_ref()
                .is_some_and(|record| saved.header.nonce == record.header.nonce)),
            "update record disappeared or was replaced"
        );
        update_state::save(
            &self.root,
            self.transaction
                .as_ref()
                .context("missing update transaction")?,
        )
    }
    pub(super) fn transaction_phase(&mut self, phase: &str) -> Result<()> {
        self.transaction
            .as_mut()
            .context("missing update transaction")?
            .payload["phase"] = json!(phase);
        self.persist_transaction()
    }
    pub(super) fn observed_restoration(&mut self, status: &str, verified: bool) {
        let runtime = self.repair_runtime_state(false).ok();
        let timer = self
            .property("agmi-health.timer", "ActiveState", false)
            .ok();
        let pause = migration::inspect_upgrade(&self.config).ok();
        self.restoration = json!({"status":status,
            "runtime":match runtime.as_deref() { Some("active") => "running", Some("inactive" | "failed") => "stopped", _ => "unknown" },
            "timer":match timer.as_deref() { Some("active") => "active", Some("inactive" | "failed") => "stopped", _ => "unknown" },
            "pause_state":match pause { Some(i) => match i.paused { Some(true) => "paused", Some(false) => "unpaused", None => "absent" }, None => "unknown" },
            "verified":verified});
    }
    pub(super) fn verify_transaction_inputs(&self) -> Result<()> {
        let record = self
            .transaction
            .as_ref()
            .context("missing update transaction")?;
        ensure!(
            upgrade_inputs(&self.config)?
                == record.payload["inputs"]
                    .as_str()
                    .context("missing input identity")?,
            "configuration or guidance changed during update"
        );
        Self::verify_control_inputs(record, &migration::inspect_upgrade(&self.config)?)
    }
    fn verify_control_inputs(
        record: &Record,
        observed: &migration::UpgradeInspection,
    ) -> Result<()> {
        ensure!(
            serde_json::to_value(&observed.database_id)? == record.payload["database_id"],
            "database identity changed during update"
        );
        ensure!(
            observed
                .dispatch_sequence
                .zip(record.payload["dispatch_sequence"].as_i64())
                .is_none_or(|(actual, before)| actual >= before),
            "dispatch authority regressed during update"
        );
        ensure!(
            serde_json::to_value(observed.generation)? == record.payload["generation"]
                && serde_json::to_value(observed.paused)? == record.payload["paused"],
            "control intent changed during update"
        );
        Ok(())
    }
    pub(super) fn recover_update_definitions(
        &self,
        verified_selected: Option<&Path>,
    ) -> Result<()> {
        let Some(record) = update_state::read(&self.root)? else {
            return Ok(());
        };
        if record.header.payload_format != 1 || record.payload["phase"] != "quiescing" {
            return Ok(());
        }
        validate_update_payload(&record.payload)?;
        if verified_selected != Some(Path::new(&record.header.source)) {
            validate_release_metadata(
                &self.root.join(&record.header.source),
                &record.header.source,
                true,
            )?;
        }
        for (index, (unit, _, _)) in UNITS.iter().enumerate() {
            let Some(target) = record.payload["definitions"][index].as_str() else {
                continue;
            };
            let resolved = fs::canonicalize(self.units.join(target))?;
            ensure!(
                resolved == fs::canonicalize(self.root.join(&record.header.source).join(unit))?
                    || resolved
                        == fs::canonicalize(self.root.join(&record.header.target).join(unit))?,
                "captured definition is outside the pinned releases"
            );
            let definition = self.units.join(unit);
            match fs::symlink_metadata(&definition) {
                Ok(metadata) => ensure!(
                    metadata.file_type().is_symlink()
                        && fs::read_link(&definition)? == Path::new(target),
                    "unit definition changed during interrupted disable"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    symlink(target, &definition)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        sync_directory(&self.units)?;
        self.control(&["daemon-reload"])
    }
    fn capture_transaction(
        &mut self,
        id: &str,
        request: &Request<'_>,
        inputs: ValidatedInputs,
    ) -> Result<()> {
        let intent = self.repair_intent().inspect_err(|_| {
            self.failure = "service_state_unavailable";
        })?;
        self.loaded(
            fs::read_link(self.root.join("current"))?
                .to_str()
                .context("invalid selected release")?,
        )?;
        self.repair_loaded(true)?;
        let inspection = self
            .inspection
            .as_ref()
            .context("missing source inspection")?;
        let source = fs::read_link(self.root.join("current"))?
            .to_str()
            .context("invalid source release")?
            .to_owned();
        validate_release_metadata(&self.root.join(&source), &source, true)?;
        if intent.runtime == "active" {
            self.repair_runtime_identity(&source, true)?;
        }
        let definitions = serde_json::to_value(self.definition_targets()?)?;
        let embedded = manifest_output(&self.root.join(id).join("agmi"))?;
        let mut random = [0u8; 32];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let nonce = format!("{:x}", Sha256::digest(random));
        let maintenance = request.migrate && self.maintenance();
        self.transaction = Some(Record {
            header: Header {
                format: 1,
                protocol: 1,
                nonce,
                root: fs::canonicalize(&self.root)?,
                config: fs::canonicalize(&self.config)?,
                source,
                target: id.to_owned(),
                digest: id[2..].to_owned(),
                embedded_sha256: format!("{:x}", Sha256::digest(embedded.as_bytes())),
                payload_format: 1,
            },
            cancelled: false,
            payload: json!({"phase":"prepared","runtime":intent.runtime == "active" && !request.stopped && !maintenance,
                "timer":intent.timer == "active" && !request.stopped && !maintenance,
                "enablement":intent.enablement,"definitions":definitions,"boot":boot_identity()?,"original_pause":inspection.paused,
                "paused":inspection.paused,"generation":inspection.generation,"database_id":inspection.database_id,
                "dispatch_sequence":inspection.dispatch_sequence,"inputs":inputs.digest,
                "conversion":self.maintenance(),"explicit_maintenance":maintenance,
                "authorization":if self.automatic || (inspection.kind == UpgradeKind::Pending && request.proposal.is_none()) { "preserving" } else { "explicit" },
                "token":inputs.token,
                "decision":false,"pause_pending":false,"resume":null}),
        });
        update_state::save(&self.root, self.transaction.as_ref().unwrap())?;
        self.restoration["status"] = json!("pending");
        Ok(())
    }
    pub(super) fn pause_transaction(&mut self) -> Result<()> {
        let inspection = migration::inspect_upgrade(&self.config)?;
        let record = self
            .transaction
            .as_ref()
            .context("missing update transaction")?;
        if record.payload["pause_pending"] == true {
            let before = record.payload["generation"]
                .as_i64()
                .context("missing source generation")?;
            if inspection.paused == Some(false) && inspection.generation == Some(before) {
                self.verify_transaction_inputs()?;
                self.transaction.as_mut().unwrap().payload["pause_pending"] = json!(false);
                self.persist_transaction()?;
                return self.pause_transaction();
            }
            ensure!(
                inspection.paused == Some(true)
                    && inspection.generation == before.checked_add(1)
                    && serde_json::to_value(&inspection.database_id)?
                        == record.payload["database_id"],
                "interrupted source pause has no exact owned post-state"
            );
        } else {
            self.verify_transaction_inputs()?;
            if inspection.kind == UpgradeKind::Pending
                || inspection.journal_format.is_none_or(|v| v < 3)
                || inspection.paused != Some(false)
            {
                return Ok(());
            }
            ensure!(
                inspection.generation.is_some() && inspection.database_id.is_some(),
                "source pause lacks continuity evidence"
            );
            self.transaction.as_mut().unwrap().payload["pause_pending"] = json!(true);
            self.persist_transaction()?;
            if inspection.kind == UpgradeKind::MarkerOnly
                && inspection.journal_format == Some(crate::journal::CURRENT_JOURNAL_FORMAT)
            {
                // Older current-format runtimes reject retired `schema_version` in ordinary
                // `pause` metadata loading. Because services are already stopped and the journal
                // is already `CURRENT_JOURNAL_FORMAT`, persist the pause directly using the
                // unversioned `Config` verified by `inspect_upgrade_with_config_timeout`.
                let (_, cfg) = migration::inspect_upgrade_with_config_timeout(
                    &self.config,
                    Duration::from_secs(5),
                )?;
                let (_lock, mut store) = crate::store::AccountLock::acquire(&cfg)?;
                let gate = crate::store::AccountAdmissionGuard::acquire(&cfg)?;
                store.set_paused(true, &gate)?;
            } else {
                let record = self.transaction.as_ref().unwrap();
                let release = self.root.join(&record.header.source);
                validate_release_metadata(&release, &record.header.source, true)?;
                let mut command = Command::new(release.join("agmi"));
                command
                    .arg("--config")
                    .arg(&self.config)
                    .args(["--json", "pause"]);
                self.lock
                    .as_ref()
                    .context("missing update lease")?
                    .inherit(&mut command, &record.header.nonce)?;
                let output = capture(&mut command, true)?;
                ensure!(
                    output.status.success(),
                    "retained runtime could not persist pause"
                );
            }
            let after = migration::inspect_upgrade(&self.config)?;
            ensure!(
                after.paused == Some(true)
                    && after.generation
                        == inspection
                            .generation
                            .and_then(|generation| generation.checked_add(1))
                    && after.database_id == inspection.database_id,
                "source pause did not produce its exact expected transition"
            );
            return self.pause_transaction();
        }
        let record = self.transaction.as_mut().unwrap();
        record.payload["pause_pending"] = json!(false);
        record.payload["paused"] = json!(inspection.paused);
        record.payload["generation"] = json!(inspection.generation);
        self.persist_transaction()
    }
    pub(super) fn config_only_complete(
        &self,
        inspection: &migration::UpgradeInspection,
    ) -> Result<bool> {
        let record = self.transaction.as_ref().context("missing transaction")?;
        Ok(inspection.kind == UpgradeKind::Compatible
            && inspection.journal_format.is_none()
            && record.payload["database_id"].is_null()
            && record.payload["token"].is_string()
            && inspection.source_sha256 == record.payload["candidate_sha256"]
            && crate::config::Config::load(&self.config)?.revision()?
                == record.payload["candidate_revision"])
    }
    pub(super) fn checkpoint_initial_adoption(
        &mut self,
        current: &migration::UpgradeInspection,
    ) -> Result<()> {
        let record = self.transaction.as_mut().context("missing transaction")?;
        ensure!(
            record.payload["database_id"].is_null()
                && record.payload["dispatch_sequence"].is_null()
                && (record.payload["initial_database_id"].is_null()
                    || record.payload["initial_database_id"].as_str()
                        == current.database_id.as_deref()),
            "initial adoption authority changed"
        );
        let token = record.payload["token"]
            .as_str()
            .context("missing adoption token")?;
        migration::verify_initial_adoption(&self.config, current, token)?;
        record.payload["database_id"] = json!(current.database_id);
        record.payload["dispatch_sequence"] = json!(current.dispatch_sequence);
        self.persist_transaction()
    }

    pub(super) fn convert_transaction(&mut self, id: &str, request: &Request<'_>) -> Result<bool> {
        self.phase = "migration";
        self.failure = "migration_conflict";
        let inspection = migration::inspect_upgrade(&self.config)?;
        let record = self.transaction.as_ref().context("missing transaction")?;
        let token = record.payload["token"].as_str().map(str::to_owned);
        if record.payload["decision"] == true
            && request.proposal.is_none()
            && request.expected_token().is_none()
        {
            self.migration = json!({"phase":"decision_required","release_id":id,"token":token,
                "approval_required":true,"participation_resumed":false,"decision_reason":record.payload["decision_reason"],"target_journal_format":CURRENT_JOURNAL_FORMAT});
            self.failure = "decision_required";
            return Ok(false);
        }
        let sealed = migration::status(&inspection.state_dir)?;
        validate_continuation(record, request, &inspection, &sealed)?;
        let completed = if inspection.kind == UpgradeKind::Pending {
            let sealed_token = sealed["token"].as_str().context("missing sealed token")?;
            migration::resume(&self.config, &inspection.state_dir, sealed_token)?
        } else if inspection.kind == UpgradeKind::Compatible {
            if let Some(token) = token {
                if inspection.journal_format.is_none() {
                    ensure!(
                        self.config_only_complete(&inspection)?,
                        "config-only conversion completion cannot be proven"
                    );
                    json!({
                        "phase": "complete",
                        "branch": "config_only",
                        "token": token,
                        "pending": false,
                        "target_journal_format": CURRENT_JOURNAL_FORMAT,
                        "further_migration_required": false,
                        "recovery_prerequisite": null
                    })
                } else {
                    ensure!(
                        sealed["token"] == token && sealed["phase"] == "complete",
                        "conversion completion cannot be proven"
                    );
                    if record.cancelled {
                        sealed.clone()
                    } else {
                        migration::resume(&self.config, &inspection.state_dir, &token)?
                    }
                }
            } else {
                anyhow::bail!("conversion completion lacks exact recorded approval")
            }
        } else if historical_complete(&inspection, &sealed, record) {
            migration::resume(
                &self.config,
                &inspection.state_dir,
                token
                    .as_deref()
                    .context("missing historical authorization")?,
            )?
        } else {
            if let Some(predecessor) = record.payload["historical_token"].as_str() {
                ensure!(
                    sealed["phase"] == "complete" && sealed["token"] == predecessor,
                    "historical migration predecessor changed"
                );
            }
            self.verify_transaction_inputs()?;
            let preserving = !record.cancelled && record.payload["authorization"] == "preserving";
            let automatic = preserving || (record.cancelled && request.proposal.is_none());
            if automatic
                && let migration::AutomaticUpgrade::DecisionRequired(reason) =
                    migration::automatic_upgrade(&self.config)?
            {
                let record = self.transaction.as_mut().unwrap();
                record.payload["authorization"] = json!("explicit");
                record.payload["decision"] = json!(true);
                record.payload["decision_reason"] = json!(reason);
                self.persist_transaction()?;
                self.migration = json!({"phase":"decision_required","release_id":id,"approval_required":true,
                    "participation_resumed":false,"decision_reason":reason,"target_journal_format":CURRENT_JOURNAL_FORMAT});
                self.failure = "decision_required";
                return Ok(false);
            }
            let preview = if automatic {
                migration::automatic_preview(&self.config)?
            } else {
                explicit_preview(&self.config, &mut self.proposal, record)?
            };
            let preview_token = preview["token"]
                .as_str()
                .context("missing canonical token")?;
            if let Some(token) = token.as_deref() {
                ensure!(token == preview_token, "approved migration inputs changed");
            }
            ensure!(
                request
                    .expected_token()
                    .is_none_or(|token| token == preview_token),
                "approval token differs from exact preview"
            );
            let record = self.transaction.as_mut().unwrap();
            if preview["snapshot"]["branch"] == "initial_adoption" {
                record.payload["initial_database_id"] =
                    preview["request"]["initial_database_id"].clone();
            }
            record.payload["token"] = json!(preview_token);
            if !preserving
                && (request.expected_token() != Some(preview_token)
                    || (preview["risk_change_required"] == true
                        && request.accept_risk_change() != Some(preview_token)))
            {
                record.payload["decision"] = json!(true);
                self.persist_transaction()?;
                self.migration = json!({"phase":"decision_required","release_id":id,"token":preview_token,
                    "approval_required":true,"risk_change_required":preview["risk_change_required"],"participation_resumed":false,
                    "target_journal_format":CURRENT_JOURNAL_FORMAT});
                self.preview = Some(preview);
                self.failure = "decision_required";
                return Ok(false);
            }
            record.payload["decision"] = json!(false);
            record.payload["candidate_sha256"] = preview["seal"]["candidate_sha256"].clone();
            record.payload["candidate_revision"] = preview["seal"]["effective_revision"].clone();
            self.persist_transaction()?;
            migration::apply(
                &self.config,
                &preview["request"],
                preview_token,
                request.accept_risk_change(),
            )?
        };
        ensure!(
            completed["recovery_prerequisite"].is_null(),
            "canonical authority prerequisite blocks activation"
        );
        let after = migration::inspect_upgrade(&self.config)?;
        if after.kind != UpgradeKind::Compatible {
            ensure!(
                completed["phase"] == "complete"
                    && completed["further_migration_required"] == true
                    && completed["target_journal_format"].as_i64() == after.journal_format,
                "conversion remains incomplete"
            );
            let record = self.transaction.as_mut().unwrap();
            record.payload["historical_token"] = completed["token"].clone();
            record.payload["token"] = Value::Null;
            record.payload["decision"] = json!(false);
            record.payload["initial_database_id"] = Value::Null;
            record.payload["inputs"] = json!(upgrade_inputs(&self.config)?);
            record.payload["paused"] = json!(after.paused);
            record.payload["generation"] = json!(after.generation);
            record.payload["database_id"] = json!(after.database_id);
            record.payload["dispatch_sequence"] = json!(after.dispatch_sequence);
            if record.cancelled {
                record.payload["authorization"] = json!("explicit");
            }
            self.persist_transaction()?;
            let next = Request {
                approval: None,
                ..*request
            };
            return self.convert_transaction(id, &next);
        }
        let record = self.transaction.as_mut().unwrap();
        record.payload["inputs"] = json!(upgrade_inputs(&self.config)?);
        record.payload["paused"] = json!(after.paused);
        record.payload["generation"] = json!(after.generation);
        record.payload["database_id"] = json!(after.database_id);
        record.payload["dispatch_sequence"] = json!(after.dispatch_sequence);
        record.payload["revision"] = json!(crate::config::Config::load(&self.config)?.revision()?);
        self.migration = completed_migration_evidence(
            id,
            completed["token"].clone(),
            Some(false),
            &after,
            Some(&completed),
        );
        self.transaction_phase("runtime_ready")?;
        Ok(true)
    }

    pub(super) fn verify_update_runtime(&self, id: &str, revision: &str) -> Result<()> {
        for _ in 0..100 {
            checkpoint()?;
            ensure!(
                self.repair_runtime_state(true)? == "active",
                "requested runtime did not remain active"
            );
            if self.repair_runtime_identity(id, true).is_err() {
                // Type=simple may acknowledge the fork before its exec. Never
                // accept that process until both executable and policy agree.
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            let pid = self
                .property("agmi.service", "MainPID", true)?
                .parse::<u32>()?;
            let invocation = self.property("agmi.service", "InvocationID", true)?;
            ensure!(
                hex(&invocation, 32),
                "runtime invocation identity unavailable"
            );
            let config = crate::config::Config::load(&self.config)?;
            ensure!(
                config.revision()? == revision,
                "effective configuration changed"
            );
            let status = crate::runtime::status_evidence(&config)?;
            let effective = &status["effective_runtime"];
            if effective["policy"]["process"]["pid"].as_u64() == Some(u64::from(pid))
                && effective["policy"]["process"]["invocation_id"] == invocation
                && effective["revision"] == revision
                && effective["reload_blocked"] == false
            {
                ensure!(
                    self.property("agmi.service", "InvocationID", true)? == invocation
                        && self.property("agmi.service", "MainPID", true)? == pid.to_string(),
                    "runtime invocation changed"
                );
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        anyhow::bail!("current invocation has not published the approved effective policy")
    }
    pub(super) fn restoration_enablement(
        payload: &Value,
        index: usize,
        same_boot: bool,
    ) -> Result<&str> {
        let before = payload["enablement"][index]
            .as_str()
            .context("missing boot intent")?;
        Ok(if before == "enabled-runtime" && !same_boot {
            "disabled"
        } else {
            before
        })
    }
    // Completed prior-boot work verifies durable state, not old transient activity.
    pub(super) fn verify_restored_transaction(&self, id: &str) -> Result<bool> {
        let record = self
            .transaction
            .as_ref()
            .context("missing update transaction")?;
        let revision = record.payload["revision"]
            .as_str()
            .context("missing ready revision")?;
        ensure!(
            fs::read_link(self.root.join("current"))? == Path::new(id),
            "selected target changed"
        );
        self.loaded(id)?;
        self.repair_loaded(true)?;
        ensure!(
            crate::config::Config::load(&self.config)?.revision()? == revision,
            "configuration changed during restoration"
        );
        let same_boot = record.payload["boot"] == boot_identity()?;
        let runtime = record.payload["runtime"] == true;
        let timer = record.payload["timer"] == true;
        let completed_after_boot = record.payload["phase"] == "complete"
            && !same_boot
            && record.payload["explicit_maintenance"] != true;
        let actual_runtime = self.repair_runtime_state(true)? == "active";
        ensure!(
            completed_after_boot || actual_runtime == runtime,
            "runtime intent was not restored"
        );
        if actual_runtime {
            self.verify_update_runtime(id, revision)?;
        }
        let actual_timer = self.active("agmi-health.timer")?;
        ensure!(
            completed_after_boot || actual_timer == timer,
            "timer intent was not restored"
        );
        if record.payload["explicit_maintenance"] == true {
            self.verify_autostart_disabled()?;
        } else {
            for (index, unit) in [(0, "agmi.service"), (2, "agmi-health.timer")] {
                let desired = Self::restoration_enablement(&record.payload, index, same_boot)?;
                let actual = self.property(unit, "UnitFileState", true)?;
                ensure!(
                    actual == desired
                        || (!matches!(desired, "enabled" | "enabled-runtime")
                            && matches!(
                                actual.as_str(),
                                "disabled" | "linked" | "linked-runtime" | "static" | "indirect"
                            )),
                    "boot intent was not restored"
                );
            }
        }
        let final_control = migration::inspect_upgrade(&self.config)?;
        ensure!(
            final_control.kind == UpgradeKind::Compatible,
            "canonical data is not runtime-ready"
        );
        if !record.payload["database_id"].is_null() {
            ensure!(
                serde_json::to_value(&final_control.database_id)? == record.payload["database_id"],
                "database changed during restoration"
            );
            let resume = &record.payload["resume"];
            let (paused, generation) = if resume.is_null() {
                (
                    record.payload["paused"].as_bool(),
                    record.payload["generation"].as_i64(),
                )
            } else {
                (
                    resume["desired"].as_bool(),
                    resume["generation"].as_i64().and_then(|g| {
                        g.checked_add(i64::from(resume["desired"] != resume["paused"]))
                    }),
                )
            };
            ensure!(
                final_control.paused == paused && final_control.generation == generation,
                "control changed during restoration"
            );
        }
        Ok(!completed_after_boot)
    }
    pub(super) fn sync_current_links_and_reload(&mut self, id: &str) -> Result<()> {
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
        self.control(&["daemon-reload"])?;
        self.loaded(id)?;
        self.repair_loaded(true)?;
        Ok(())
    }

    pub(super) fn finish_cancelled_preconversion(&mut self, id: &str) -> Result<()> {
        self.failure = "recovery_required";
        let record = self
            .transaction
            .as_ref()
            .context("missing transaction")?
            .clone();
        ensure!(record.cancelled, "restoration was not cancelled");
        ensure!(
            record.header.target == id,
            "cancelled update target mismatch"
        );
        let selected = fs::read_link(self.root.join("current"))?;
        ensure!(
            selected == Path::new(&record.header.source),
            "cancelled pre-conversion update cannot clear source after selection changed"
        );
        let source_dir = self.root.join(&record.header.source);
        validate_retained_source(&source_dir, &record.header.source)?;
        let source_manifest = fs::read_to_string(source_dir.join("MANIFEST"))?;
        let source_schema: i64 = metadata(&source_manifest, "journal_schema")?.parse()?;
        let current = migration::inspect_upgrade(&self.config)?;
        if let Some(observed_schema) = current.journal_format {
            ensure!(
                observed_schema <= source_schema,
                "cancelled pre-conversion journal schema exceeds retained source"
            );
        }
        ensure!(
            serde_json::to_value(&current.database_id)? == record.payload["database_id"],
            "cancelled pre-conversion database identity changed"
        );
        ensure!(
            record.payload["dispatch_sequence"].is_null()
                || current
                    .dispatch_sequence
                    .zip(record.payload["dispatch_sequence"].as_i64())
                    .is_some_and(|(actual, before)| actual >= before),
            "cancelled pre-conversion dispatch authority regressed"
        );
        let seal = migration::status(&current.state_dir)?;
        ensure!(
            !seal_blocks_update_cleanup(&seal, &record),
            "cancelled update already committed a sealed conversion; cannot clear source"
        );
        ensure!(
            !self.config_only_complete(&current)?,
            "cancelled update already committed config-only conversion; cannot clear source"
        );
        for (index, (unit, _, _)) in UNITS.iter().enumerate() {
            let Some(target) = record.payload["definitions"][index].as_str() else {
                continue;
            };
            let resolved = fs::canonicalize(self.units.join(target))?;
            ensure!(
                resolved == fs::canonicalize(self.root.join(&record.header.source).join(unit))?,
                "captured definition does not match verified source release"
            );
            let definition = self.units.join(unit);
            match fs::symlink_metadata(&definition) {
                Ok(metadata) => ensure!(
                    metadata.file_type().is_symlink()
                        && fs::read_link(&definition)? == Path::new(target),
                    "unit definition changed during interrupted disable"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    symlink(target, &definition)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        sync_directory(&self.units)?;
        self.control(&["daemon-reload"])?;
        self.stop_on_failure = false;
        self.observed_restoration("cancelled", false);
        update_state::remove(&self.root, &record.header.nonce)?;
        sync_directory(&self.root)?;
        self.service = "cancelled_before_switch";
        self.activation = "not_started";
        self.already_current = true;
        self.phase = "complete";
        self.output.push_str("Pending update was cancelled before switch; source release remains selected and no historical activity, boot or pause intent was restored.\n");
        Ok(())
    }

    pub(super) fn finish_cancelled_transaction(&mut self, id: &str) -> Result<()> {
        self.failure = "recovery_required";
        ensure!(
            fs::read_link(self.root.join("current"))? == Path::new(id),
            "cancelled update has not selected its pinned target"
        );
        self.loaded(id)?;
        self.repair_loaded(true)?;
        let current = migration::inspect_upgrade(&self.config)?;
        ensure!(
            current.kind == UpgradeKind::Compatible,
            "cancelled update still requires canonical conversion"
        );
        let _ = crate::config::Config::load(&self.config)?.revision()?;
        let record = self.transaction.as_ref().context("missing transaction")?;
        ensure!(record.cancelled, "restoration was not cancelled");
        ensure!(
            serde_json::to_value(&current.database_id)? == record.payload["database_id"],
            "cancelled update database identity changed"
        );
        let source = record.header.source.clone();
        let target = record.header.target.clone();
        let nonce = record.header.nonce.clone();
        let sealed = (record.payload["conversion"] == true)
            .then(|| migration::status(&current.state_dir))
            .transpose()?;
        let token = record.payload["token"].clone();
        self.stop_on_failure = false;
        self.observed_restoration("cancelled", false);
        record_previous_release(&self.root, &source, &target)?;
        update_state::remove(&self.root, &nonce)?;
        sync_directory(&self.root)?;
        if let Some(sealed) = sealed.as_ref() {
            self.migration =
                completed_migration_evidence(id, token, Some(false), &current, Some(sealed));
        } else {
            self.migration = json!({"phase":"not_required","participation_resumed":false});
        }
        self.activation = "loaded_verified";
        self.phase = "complete";
        self.output.push_str("Pinned conversion is complete. Later operator intent cancelled automatic restoration; no historical activity, boot or pause intent was replayed.\n");
        Ok(())
    }

    pub(super) fn restore_transaction(&mut self, id: &str) -> Result<()> {
        self.phase = "restoring";
        self.failure = "restoration_incomplete";
        let record = self
            .transaction
            .as_ref()
            .context("missing transaction")?
            .clone();
        if record.cancelled {
            return self.finish_cancelled_transaction(id);
        }
        let same_boot = record.payload["boot"] == boot_identity()?;
        let runtime = record.payload["runtime"] == true;
        let timer = record.payload["timer"] == true;
        let config = startup_config(&self.config)?;
        let revision = record.payload["revision"]
            .as_str()
            .context("missing ready configuration revision")?;
        ensure!(
            config.revision()? == revision,
            "ready configuration changed"
        );
        self.loaded(id)?;
        self.repair_loaded(true)?;
        ensure!(
            fs::read_link(self.root.join("current"))? == Path::new(id),
            "selected target changed"
        );
        let inspection = migration::inspect_upgrade(&self.config)?;
        ensure!(
            inspection.kind == UpgradeKind::Compatible,
            "canonical data is not runtime-ready"
        );
        // A recorded resume transition is reconciled by the canonical helper below,
        // not by comparing its post-state to a stale pre-state.
        if record.payload["resume"].is_null() {
            self.verify_transaction_inputs()?;
        }
        self.transaction_phase("restoring")?;
        if runtime {
            if self.repair_runtime_state(true)? != "active" {
                self.control(&["start", "agmi.service"])?;
            }
            self.verify_update_runtime(id, revision)?;
        } else {
            ensure!(
                self.repair_runtime_state(true)? != "active",
                "runtime activity conflicts with recorded stopped intent"
            );
        }
        if record.payload["conversion"] == true
            && record.payload["explicit_maintenance"] != true
            && let Some(desired) = record.payload["original_pause"].as_bool()
        {
            if record.payload["resume"].is_null() {
                self.transaction.as_mut().unwrap().payload["resume"] = json!({
                        "generation":record.payload["generation"],"paused":record.payload["paused"],"desired":desired});
                self.persist_transaction()?;
            }
            let resume = &self.transaction.as_ref().unwrap().payload["resume"];
            let evidence = crate::runtime::restore_update_pause(
                &config,
                record.payload["database_id"]
                    .as_str()
                    .context("missing database identity")?,
                resume["generation"]
                    .as_i64()
                    .context("missing expected generation")?,
                resume["paused"]
                    .as_bool()
                    .context("missing expected pause")?,
                desired,
            )?;
            if !desired {
                self.migration["participation_resumed"] = json!(true);
            }
            self.migration["paused"] = evidence["paused"].clone();
            self.migration["generation"] = evidence["generation"].clone();
        }
        // Once participation is restored, diagnostics or a timer failure must
        // not trigger the old blanket failure-stop cleanup.
        self.stop_on_failure = false;
        if record.payload["explicit_maintenance"] == true {
            self.verify_autostart_disabled()?;
        }
        if record.payload["explicit_maintenance"] != true {
            for (index, unit) in [(0, "agmi.service"), (2, "agmi-health.timer")] {
                let desired = Self::restoration_enablement(&record.payload, index, same_boot)?;
                let actual = self.property(unit, "UnitFileState", true)?;
                if actual != desired {
                    ensure!(
                        matches!(actual.as_str(), "disabled" | "linked" | "linked-runtime"),
                        "boot enablement changed outside the update"
                    );
                    match desired {
                        "enabled" => {
                            if self.normalize_wants_links()? {
                                self.control(&["daemon-reload"])?;
                            }
                            self.control(&["enable", unit])?;
                            if self.normalize_wants_links()? {
                                self.control(&["daemon-reload"])?;
                            }
                        }
                        "enabled-runtime" => self.control(&["enable", "--runtime", unit])?,
                        "disabled" | "linked" | "linked-runtime" | "static" | "indirect" => {
                            ensure!(
                                !matches!(actual.as_str(), "enabled" | "enabled-runtime"),
                                "unexpected boot enablement conflicts with intent"
                            );
                        }
                        _ => anyhow::bail!("unsupported boot intent"),
                    }
                }
            }
        }
        if timer {
            if !self.active("agmi-health.timer")? {
                self.control(&["start", "agmi-health.timer"])?;
            }
            ensure!(
                self.active("agmi-health.timer")?,
                "health timer did not restore"
            );
        } else {
            ensure!(
                !self.active("agmi-health.timer")?,
                "timer activity conflicts with recorded intent"
            );
        }
        self.verify_restored_transaction(id)?;
        let maintenance = record.payload["explicit_maintenance"] == true;
        self.observed_restoration(
            if maintenance {
                "not_needed"
            } else {
                "restored"
            },
            !maintenance,
        );
        self.transaction_phase("complete")?;
        self.service = if record.payload["explicit_maintenance"] == true {
            "stopped"
        } else {
            "previous_intent_restored"
        };
        record_previous_release(&self.root, &record.header.source, &record.header.target)?;
        update_state::remove(&self.root, &record.header.nonce)?;
        self.phase = "complete";
        self.output.push_str(if record.payload["explicit_maintenance"] == true {
            "Explicit migration maintenance completed with services stopped and boot activation disabled.\n"
        } else {
            "Activated the pinned target and restored the recorded independent runtime, timer, boot and pause intent.\n"
        });
        Ok(())
    }

    /// Final fail-closed exclusion barrier owned uniformly at every service-stop boundary
    /// (`managed_update`, `activate`, and `repair_runtime`).
    ///
    /// When not `--force`, inspects the configured journal under a single shared deadline,
    /// acquires the Answer lane admission gate (`LaneAdmissionGuard`), rechecks that no
    /// AnswerLoop run is active, and retains that gate until `stop_units` + stop verification
    /// complete. Unreadable config, corrupt journal, or active AnswerLoop runs always fail closed
    /// without stopping services.
    pub(super) fn acquire_stop_exclusion(
        &self,
    ) -> Result<Option<crate::store::LaneAdmissionGuard>> {
        if self.force_drain {
            return Ok(None);
        }
        let exists = match self.config.try_exists() {
            Ok(exists) => exists,
            Err(_) => {
                return Err(crate::lifecycle::LifecycleError {
                    code: "update_drain_check_unavailable",
                    message: "Could not inspect configuration path before stopping the service. Inspect host state or pass --force to override.",
                }
                .into());
            }
        };
        if !exists {
            return Ok(None);
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let remaining = || -> Result<Duration> {
            deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    crate::lifecycle::LifecycleError {
                        code: "update_drain_check_unavailable",
                        message: "Timed out verifying whether an AnswerLoop run is active before stopping the service. Inspect host state or pass --force to override.",
                    }
                    .into()
                })
        };
        let (inspected, config) = match crate::store::migration::inspect_upgrade_with_config_timeout(
            &self.config,
            remaining()?,
        ) {
            Ok(result) => result,
            Err(_) => {
                return Err(crate::lifecycle::LifecycleError {
                    code: "update_drain_check_unavailable",
                    message: "Could not verify whether an AnswerLoop run is active before stopping the service. Inspect host state or pass --force to override.",
                }
                .into());
            }
        };
        let Some(format) = inspected.journal_format else {
            return Ok(None);
        };
        if format < crate::journal::CURRENT_JOURNAL_FORMAT {
            return Ok(None);
        }
        let gate = match crate::store::LaneAdmissionGuard::try_acquire_with_timeout(
            &config,
            crate::capability::LaneId::Answer,
            remaining()?.min(Duration::from_millis(250)),
        ) {
            Ok(gate) => gate,
            Err(err)
                if err.chain().any(|cause| {
                    matches!(
                        cause.downcast_ref::<crate::store::LaneControlError>(),
                        Some(crate::store::LaneControlError::Busy)
                    )
                }) =>
            {
                return Err(crate::lifecycle::update_deferred_error_with_certainty(
                    None, false,
                ));
            }
            // Once inspect_upgrade positively confirmed a current-format journal, missing or
            // unreadable lane control / binding means evidence disappeared mid-check: fail closed.
            Err(_) => {
                return Err(crate::lifecycle::LifecycleError {
                    code: "update_drain_check_unavailable",
                    message: "Could not synchronize with the Answer admission gate before stopping the service. Inspect host state or pass --force to override.",
                }
                .into());
            }
        };
        let Some(store) = crate::store::Store::read_only_with_timeout(&config, remaining()?)
            .map_err(|_| crate::lifecycle::LifecycleError {
                code: "update_drain_check_unavailable",
                message: "Could not verify whether an AnswerLoop run is active before stopping the service. Inspect host state or pass --force to override.",
            })?
        else {
            return Err(crate::lifecycle::LifecycleError {
                code: "update_drain_check_unavailable",
                message: "Journal disappeared during stop-exclusion verification. Inspect host state or pass --force to override.",
            }
            .into());
        };
        if let Some(active) = store
            .active_answerloop_operation_summary()
            .map_err(|_| crate::lifecycle::LifecycleError {
                code: "update_drain_check_unavailable",
                message: "Could not query active AnswerLoop runs before stopping the service. Inspect host state or pass --force to override.",
            })?
        {
            return Err(crate::lifecycle::update_deferred_error(Some(active)));
        }
        Ok(Some(gate))
    }

    pub(super) fn managed_update(&mut self, id: &str, request: &Request<'_>) -> Result<()> {
        self.failure = "recovery_required";
        ensure!(
            digest(File::open("/proc/self/exe")?)? == id[2..],
            "transaction must execute its pinned target"
        );
        if let Some(record) = update_state::read(&self.root)? {
            ensure!(
                pending_update_target(&self.config)?.as_deref() == Some(id),
                "update must recover its exact pinned target"
            );
            ensure!(
                record.header.payload_format == 1,
                "unsupported update payload format"
            );
            validate_update_payload(&record.payload)?;
            ensure!(
                !request.stopped
                    || (record.payload["runtime"] != true && record.payload["timer"] != true),
                "pending update would restore activity; use a canonical service stop to cancel it"
            );
            ensure!(
                !request.migrate || record.payload["explicit_maintenance"] == true,
                "pending update cannot change to a different maintenance mode"
            );
            self.migrate = record.payload["conversion"] == true;
            self.automatic = record.payload["authorization"] == "preserving";
            let inspected = migration::inspect_upgrade(&self.config)?;
            self.state_dir = Some(inspected.state_dir.clone());
            if record.payload["conversion"] == true {
                let resumed = if record.payload["resume"].is_null()
                    || record.payload["resume"]["desired"] == true
                {
                    Some(false)
                } else if record.payload["phase"] == "complete" {
                    Some(true)
                } else {
                    None
                };
                if matches!(
                    record.payload["phase"].as_str(),
                    Some("runtime_ready" | "restoring" | "complete")
                ) {
                    let sealed = if record.payload["database_id"].is_null()
                        || inspected.journal_format.is_some()
                    {
                        Some(migration::status(&inspected.state_dir)?)
                    } else {
                        None
                    };
                    self.migration = completed_migration_evidence(
                        id,
                        record.payload["token"].clone(),
                        resumed,
                        &inspected,
                        sealed.as_ref(),
                    );
                } else {
                    self.migration = json!({
                        "phase": "recovery_required",
                        "release_id": id,
                        "token": record.payload["token"],
                        "target_journal_format": CURRENT_JOURNAL_FORMAT,
                        "participation_resumed": resumed
                    });
                }
            } else {
                self.migration = json!({"phase":"not_required","participation_resumed":false});
            }
            self.transaction = Some(record);
            self.restoration["status"] = json!("pending");
        } else {
            validate_release(&self.root.join(id), id)?;
            self.space_checks(&self.root.join(id).join("agmi"), 0, true)?;
            self.verify_units(&self.root.join(id))?;
            if fs::read_link(self.root.join("current"))? == Path::new(id)
                && !self.maintenance()
                && !request.stopped
            {
                self.phase = "complete";
                self.activation = "loaded_verified";
                self.loaded(id)?;
                self.already_current = true;
                return Ok(());
            }
            let inputs = self.validated_inputs(request)?;
            self.capture_transaction(id, request, inputs)?;
            self.migrate = self.transaction.as_ref().unwrap().payload["conversion"] == true;
        }
        let record = self.transaction.as_ref().unwrap().clone();
        let phase = record.payload["phase"]
            .as_str()
            .context("missing transaction phase")?;
        ensure!(
            matches!(
                phase,
                "prepared"
                    | "quiescing"
                    | "converting"
                    | "runtime_ready"
                    | "restoring"
                    | "complete"
            ),
            "unknown update phase"
        );
        validate_release(&self.root.join(id), id)?;
        if phase == "complete" && !record.cancelled {
            self.failure = "restoration_incomplete";
            let activity_verified = self.verify_restored_transaction(id)?;
            let maintenance = record.payload["explicit_maintenance"] == true;
            self.observed_restoration(
                if maintenance || !activity_verified {
                    "not_needed"
                } else {
                    "restored"
                },
                !maintenance && activity_verified,
            );
            if record.payload["conversion"] == true && record.payload["resume"]["desired"] == false
            {
                self.migration["participation_resumed"] = json!(true);
            }
            record_previous_release(&self.root, &record.header.source, &record.header.target)?;
            update_state::remove(&self.root, &record.header.nonce)?;
            self.service = if maintenance {
                "stopped"
            } else if !activity_verified {
                "unchanged"
            } else {
                "previous_intent_restored"
            };
            self.already_current = !activity_verified;
            self.phase = "complete";
            return Ok(());
        }
        if record.cancelled {
            let selected = fs::read_link(self.root.join("current"))?;
            let sel = if selected == Path::new(id) && record.header.source == id {
                crate::decision::lifecycle::Selection::Same
            } else if selected == Path::new(id) {
                crate::decision::lifecycle::Selection::Target
            } else if selected == Path::new(&record.header.source) {
                crate::decision::lifecycle::Selection::Source
            } else {
                crate::decision::lifecycle::Selection::Foreign
            };
            let current = migration::inspect_upgrade(&self.config)?;
            let config_committed = self.config_only_complete(&current)?;
            let seal = migration::status(&current.state_dir)?;
            let blocking_seal = seal_blocks_update_cleanup(&seal, &record);
            let seal_state = seal["phase"].as_str().filter(|phase| {
                seal["recovery_supported"] == true
                    && seal["token"].is_string()
                    && seal["token"] == record.payload["token"]
                    && !seal_phase_uncommitted(Some(phase))
            });
            let no_seal = !blocking_seal && !config_committed;
            let nonce_verified =
                update_state::read(&self.root)
                    .ok()
                    .flatten()
                    .is_some_and(|saved| {
                        saved.header.nonce == record.header.nonce && hex(&record.header.nonce, 64)
                    });
            let pins_verified =
                verified_pinned_executable(&self.root, &self.config, &record, &selected, None)
                    .is_ok();
            let stopped_verified = self.verify_upgrade_stopped().is_ok();
            let exact_destination = fs::canonicalize(&self.config)
                .is_ok_and(|path| path == record.header.config)
                && current.state_dir.is_absolute();
            let reselect_source = request.action == "activate" && request.target != id;
            if phase == "converting"
                && !reselect_source
                && record.payload["conversion"] == true
                && record.payload["database_id"].is_null()
                && seal_state.is_some()
                && seal["branch"] == "initial_adoption"
                && matches!(
                    sel,
                    crate::decision::lifecycle::Selection::Target
                        | crate::decision::lifecycle::Selection::Same
                )
                && self.lock.is_some()
                && nonce_verified
                && pins_verified
                && stopped_verified
                && exact_destination
            {
                self.checkpoint_initial_adoption(&current)?;
            }
            let authority = &self.transaction.as_ref().unwrap().payload;
            let authority_verified = serde_json::to_value(&current.database_id).ok().as_ref()
                == Some(&authority["database_id"])
                && (authority["dispatch_sequence"].is_null()
                    || current
                        .dispatch_sequence
                        .zip(authority["dispatch_sequence"].as_i64())
                        .is_some_and(|(actual, before)| actual >= before));
            let inputs_verified = self.verify_transaction_inputs().is_ok();
            let definitions_verified = self.canonical_definitions_verified();
            let loaded_verified = self.loaded(id).is_ok() && self.repair_loaded(true).is_ok();
            let ready_verified = matches!(phase, "runtime_ready" | "restoring" | "complete")
                && record.payload["revision"].as_str().is_some_and(|expected| {
                    crate::config::Config::load(&self.config)
                        .and_then(|cfg| cfg.revision())
                        .is_ok_and(|actual| actual == expected)
                });
            let source_dir = self.root.join(&record.header.source);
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
                && record.payload["historical_token"].is_null()
                && (sel == crate::decision::lifecycle::Selection::Source
                    || matches!(phase, "prepared" | "quiescing")
                    || (sel == crate::decision::lifecycle::Selection::Target
                        && record.header.source != record.header.target
                        && inputs_verified));
            let explicit_approved = phase == "converting"
                && matches!(
                    sel,
                    crate::decision::lifecycle::Selection::Target
                        | crate::decision::lifecycle::Selection::Same
                )
                && matches!(
                    current.kind,
                    UpgradeKind::Conversion | UpgradeKind::MarkerOnly
                )
                && no_seal
                && inputs_verified
                && request.expected_token().is_some()
                && (|| -> Result<bool> {
                    let expected = request.expected_token().context("missing token")?;
                    let preview = if request.proposal.is_some() {
                        explicit_preview(&self.config, &mut self.proposal, &record)?
                    } else if matches!(
                        migration::automatic_upgrade(&self.config)?,
                        migration::AutomaticUpgrade::Preserving
                    ) {
                        migration::automatic_preview(&self.config)?
                    } else {
                        return Ok(false);
                    };
                    let preview_token = preview["token"].as_str().context("missing token")?;
                    Ok(preview_token == expected
                        && record.payload["token"]
                            .as_str()
                            .is_none_or(|recorded| recorded == preview_token)
                        && (preview["risk_change_required"] != true
                            || request.accept_risk_change() == Some(preview_token)))
                })()
                .unwrap_or(false);
            let conversion = if config_committed {
                crate::decision::lifecycle::Conversion::ConfigCommitted
            } else if seal_state == Some("complete")
                && (current.kind == UpgradeKind::Compatible
                    || historical_complete(&current, &seal, &record))
            {
                crate::decision::lifecycle::Conversion::SealedComplete
            } else if seal_state.is_some() && current.kind == UpgradeKind::Pending {
                crate::decision::lifecycle::Conversion::JournalReady
            } else if current.kind == UpgradeKind::Compatible && no_seal {
                crate::decision::lifecycle::Conversion::Compatible
            } else if explicit_approved {
                crate::decision::lifecycle::Conversion::Approved
            } else if matches!(
                current.kind,
                UpgradeKind::Conversion | UpgradeKind::MarkerOnly
            ) && no_seal
            {
                crate::decision::lifecycle::Conversion::Needed
            } else {
                crate::decision::lifecycle::Conversion::Conflict
            };
            let parsed_phase = match phase {
                "prepared" => crate::decision::lifecycle::Phase::Prepared,
                "quiescing" => crate::decision::lifecycle::Phase::Quiescing,
                "converting" => crate::decision::lifecycle::Phase::Converting,
                "runtime_ready" => crate::decision::lifecycle::Phase::RuntimeReady,
                "restoring" => crate::decision::lifecycle::Phase::Restoring,
                "complete" => crate::decision::lifecycle::Phase::Complete,
                _ => crate::decision::lifecycle::Phase::None,
            };
            let state = crate::decision::lifecycle::State {
                phase: parsed_phase,
                selected: sel,
                conversion,
                shift: crate::decision::lifecycle::Shift::Exact,
                init: crate::decision::lifecycle::Init::Established,
                cancelled: true,
                pause_pending: record.payload["pause_pending"] == true,
                decision: reselect_source,
            };
            let evidence = crate::decision::lifecycle::Evidence {
                lease: self.lock.is_some(),
                nonce: nonce_verified,
                pins: pins_verified,
                compatible: current.kind == UpgradeKind::Compatible,
                authority: authority_verified,
                approved: seal_state.is_some() || config_committed || explicit_approved,
                stopped: stopped_verified,
                inputs: inputs_verified,
                definitions: definitions_verified,
                loaded: loaded_verified,
                ready: ready_verified,
                owned_pause: false,
                source_unchanged,
                no_seal,
                exact_destination,
                shift_proven: false,
                explicit_resume: seal_state.is_some() || config_committed,
                absent_binding: false,
                empty_marker: false,
                absent_final: false,
                active_intent_current: false,
            };
            let step = crate::decision::lifecycle::advance(state, &evidence);
            ensure!(
                !reselect_source
                    || (request.target == record.header.source
                        && step == crate::decision::lifecycle::Step::ClearSource),
                "requested source release cannot be safely reselected"
            );
            match step {
                crate::decision::lifecycle::Step::ClearSource => {
                    if sel != crate::decision::lifecycle::Selection::Source {
                        self.verify_upgrade_stopped()?;
                        validate_retained_source(&source_dir, &record.header.source)?;
                        replace_link(Path::new(&record.header.source), &self.root.join("current"))?;
                        sync_directory(&self.root)?;
                        self.sync_current_links_and_reload(&record.header.source)?;
                    }
                    return self.finish_cancelled_preconversion(id);
                }
                crate::decision::lifecycle::Step::ClearTarget
                | crate::decision::lifecycle::Step::ClearComplete => {
                    return self.finish_cancelled_transaction(id);
                }
                crate::decision::lifecycle::Step::Switch => {
                    self.verify_upgrade_stopped()?;
                    self.sync_current_links_and_reload(id)?;
                    return self.finish_cancelled_transaction(id);
                }
                crate::decision::lifecycle::Step::AwaitDecision
                    if inputs_verified && request.expected_token().is_none() && self.migrate => {}
                crate::decision::lifecycle::Step::Convert
                | crate::decision::lifecycle::Step::Resume
                | crate::decision::lifecycle::Step::MarkReady
                | crate::decision::lifecycle::Step::Restore
                | crate::decision::lifecycle::Step::VerifyComplete => {}
                _ => {
                    anyhow::bail!(
                        "cancelled pre-conversion intent requires an explicit recovery decision"
                    );
                }
            }
        }
        if matches!(phase, "prepared" | "quiescing") {
            self.phase = "stopping";
            self.failure = "migration_conflict";
            let _stop_exclusion = self.acquire_stop_exclusion()?;
            self.inspect_upgrade()?;
            let inputs = self.validated_inputs(request)?;
            ensure!(
                record.payload["inputs"] == inputs.digest
                    && record.payload["token"] == inputs.token
                    && record.payload["conversion"] == self.maintenance(),
                "update inputs or approval changed before quiescing"
            );
            if record.payload["pause_pending"] != true {
                Self::verify_control_inputs(&record, self.inspection.as_ref().unwrap())?;
            }
            self.transaction_phase("quiescing")?;
            self.stop_on_failure = true;
            if self.migrate || record.payload["explicit_maintenance"] == true {
                self.disable_autostart()?;
            }
            self.stop_units(true)?;
            self.verify_upgrade_stopped()?;
            drop(_stop_exclusion);
            self.service = "stopped";
            if self.migrate {
                self.pause_transaction()?;
            }
            self.transaction_phase("converting")?;
        }
        if self.transaction.as_ref().unwrap().payload["phase"] == "converting" {
            self.verify_upgrade_stopped()?;
            self.phase = "switching";
            self.failure = "switch_failed";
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
            replace_link(Path::new(id), &self.root.join("current"))?;
            sync_directory(&self.root)?;
            self.activation = "selected";
            if !self.migrate
                && let Err(err) = self.normalize_wants_links()
            {
                self.output.push_str(&format!(
                    "warning: skipped systemd wants symlink normalization: {err}\n"
                ));
            }
            self.phase = "reloading";
            self.failure = "reload_failed";
            self.control(&["daemon-reload"])?;
            self.loaded(id)?;
            self.activation = "loaded_verified";
            if self.migrate {
                self.verify_autostart_disabled()?;
                if !self.convert_transaction(id, request)? {
                    self.observed_restoration(
                        if record.cancelled {
                            "cancelled"
                        } else {
                            "pending"
                        },
                        false,
                    );
                    self.stop_on_failure = false;
                    return Ok(());
                }
            } else {
                self.verify_transaction_inputs()?;
                self.transaction.as_mut().unwrap().payload["revision"] =
                    json!(crate::config::Config::load(&self.config)?.revision()?);
                self.transaction_phase("runtime_ready")?;
            }
        }
        self.restore_transaction(id)
    }
}
