//! Release artifact staging, digest verification, manifest parsing, and preflight.
use super::*;

pub(super) fn digest(file: File) -> Result<String> {
    digest_cancellable(file, true)
}
pub(super) fn digest_cancellable(mut file: impl Read, cancellable: bool) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 65536];
    loop {
        if cancellable {
            checkpoint()?;
        }
        let count = match file.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
pub(super) fn write_file(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    checkpoint()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(contents)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    Ok(())
}
pub(super) fn write_owned_file(
    owner: &mut OwnedPath,
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<()> {
    checkpoint()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    let meta = file.metadata()?;
    owner.track_child_identity(path.to_path_buf(), (meta.dev(), meta.ino()));
    file.write_all(contents)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    Ok(())
}
pub(super) fn sync_directory(path: &Path) -> Result<()> {
    crate::fs_util::sync_directory(path)?;
    #[cfg(target_os = "linux")]
    {
        let file = File::open(path)?;
        crate::os::files::syncfs(&file)
            .map_err(|_| anyhow::anyhow!("cannot sync installer filesystem"))?;
    }
    Ok(())
}
pub(super) fn copy_candidate(
    source: &Path,
    destination: &Path,
    expected: &str,
    owner: &mut OwnedPath,
) -> Result<()> {
    let mut source =
        regular(source).map_err(|_| installer_preflight_error("candidate_unavailable"))?;
    ensure!(
        source.metadata()?.permissions().mode() & 0o111 != 0,
        installer_preflight_error("candidate_execution_unavailable")
    );
    let mut target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(destination)?;
    let target_meta = target.metadata()?;
    owner.track_child_identity(
        destination.to_path_buf(),
        (target_meta.dev(), target_meta.ino()),
    );
    target.set_permissions(fs::Permissions::from_mode(0o700))?;
    let mut buffer = [0_u8; 65536];
    loop {
        checkpoint()?;
        let count = match source.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if count == 0 {
            break;
        }
        target.write_all(&buffer[..count])?;
    }
    target.sync_all()?;
    drop(target);
    ensure!(
        digest(regular(destination)?)? == expected,
        installer_preflight_error("digest_mismatch")
    );
    Ok(())
}
pub(super) fn metadata<'a>(manifest: &'a str, key: &str) -> Result<&'a str> {
    let mut values = manifest
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter_map(|(name, value)| (name == key).then_some(value));
    let value = values.next().context("missing manifest field")?;
    ensure!(values.next().is_none(), "duplicate manifest field");
    Ok(value)
}
pub(super) fn manifest_output(binary: &Path) -> Result<String> {
    let output = capture(
        Command::new(binary).args(["build-info", "--manifest"]),
        true,
    )?;
    ensure!(output.status.success(), "cannot read embedded identity");
    Ok(String::from_utf8(output.stdout)?
        .trim_end_matches('\n')
        .to_owned())
}
pub(super) fn checksums(release: &Path) -> Result<String> {
    let hash = digest(regular(&release.join("agmi"))?)?;
    release_checksums(release, &hash)
}
pub(super) fn release_checksums(release: &Path, binary_digest: &str) -> Result<String> {
    use std::fmt::Write;
    let mut sums = String::new();
    for name in ARTIFACTS {
        if name == "agmi" {
            writeln!(&mut sums, "{binary_digest}  {name}")?;
        } else {
            writeln!(
                &mut sums,
                "{}  {name}",
                digest(regular(&release.join(name))?)?
            )?;
        }
    }
    Ok(sums)
}
pub(super) fn validate_release(release: &Path, id: &str) -> Result<()> {
    validate_release_metadata(release, id, false).map(drop)
}

pub(super) fn validate_retained_source(release: &Path, id: &str) -> Result<File> {
    validate_release_metadata(release, id, true)
}

pub(super) fn verified_release_executable(
    release: &Path,
    id: &str,
    cancellable: bool,
) -> Result<File> {
    ensure!(valid_id(id), "invalid release identity");
    ensure!(
        fs::symlink_metadata(release)?.is_dir(),
        "release is not a directory"
    );
    let binary = regular(&release.join("agmi"))?;
    ensure!(
        binary.metadata()?.permissions().mode() & 0o111 != 0,
        "release is not executable"
    );
    ensure!(
        digest_cancellable(&binary, cancellable)? == id[2..],
        "release executable changed"
    );
    Ok(binary)
}

// Legacy metadata is inspection-only for the retained current release.
pub(super) fn validate_release_metadata(release: &Path, id: &str, retained: bool) -> Result<File> {
    let binary = verified_release_executable(release, id, true)?;
    let mut manifest = String::new();
    regular(&release.join("MANIFEST"))?.read_to_string(&mut manifest)?;
    let mut sums = String::new();
    regular(&release.join("SHA256SUMS"))?.read_to_string(&mut sums)?;
    ensure!(
        release_checksums(release, &id[2..])?.trim_end_matches('\n') == sums.trim_end_matches('\n'),
        "release checksums changed"
    );
    ensure!(
        metadata(&manifest, "release_id")? == id
            && metadata(&manifest, "binary_sha256")? == &id[2..],
        "release identity mismatch"
    );
    ensure!(
        metadata(&manifest, "build_format")? == "1",
        "unsupported manifest format"
    );
    ensure!(
        hex(metadata(&manifest, "commit")?, 40),
        "unknown build commit"
    );
    ensure!(
        matches!(metadata(&manifest, "source_dirty")?, "clean" | "dirty"),
        "unknown source dirty marker"
    );
    ensure!(
        if retained {
            metadata(&manifest, "journal_schema")?.parse::<u32>()? > 0
        } else {
            metadata(&manifest, "journal_schema")?.parse::<i64>()? == CURRENT_JOURNAL_FORMAT
        },
        "incompatible journal schema"
    );
    ensure!(
        metadata(&manifest, "stop_timeout")? == "infinity",
        "incompatible shutdown policy"
    );
    let embedded = {
        #[cfg(target_os = "linux")]
        {
            use std::io::Seek;
            let mut probe = binary.try_clone()?;
            probe.seek(std::io::SeekFrom::Start(0))?;
            let mut magic = [0u8; 4];
            let is_elf = probe.read_exact(&mut magic).is_ok() && magic == *b"\x7fELF";
            if is_elf {
                manifest_output(&executable_fd_path(&binary))?
            } else {
                let path = release.join("agmi");
                ensure!(
                    same_executable(&binary.metadata()?, &fs::symlink_metadata(&path)?),
                    "release executable changed"
                );
                manifest_output(&path)?
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let path = release.join("agmi");
            ensure!(
                same_executable(&binary.metadata()?, &fs::symlink_metadata(&path)?),
                "release executable changed"
            );
            manifest_output(&path)?
        }
    };
    for (name, key, _) in UNITS {
        let rendered = fs::read_to_string(release.join(name))?;
        let template = rendered.replace(id, "@AGMI_RELEASE_ID@");
        ensure!(
            !rendered.contains("@AGMI_RELEASE_ID@")
                && crate::fs_util::sha256_hex(template.as_bytes()) == metadata(&embedded, key)?,
            "release unit does not match embedded template"
        );
    }
    ensure!(
        manifest.trim_end_matches('\n')
            == format!("{embedded}\nrelease_id={id}\nbinary_sha256={}", &id[2..]),
        "embedded identity mismatch"
    );
    Ok(binary)
}
pub(super) fn activation_schema(
    installed: &str,
    candidate: &str,
    migration_only: bool,
    stopped: bool,
) -> Result<()> {
    let installed: i64 = installed.parse()?;
    let candidate: i64 = candidate.parse()?;
    ensure!(
        candidate == CURRENT_JOURNAL_FORMAT
            && if migration_only {
                stopped && matches!(installed, 2..=4)
            } else {
                installed == CURRENT_JOURNAL_FORMAT
            },
        "journal crossing requires explicit stopped format2/3/4-to-current migration-only activation; downgrades are forbidden"
    );
    Ok(())
}

pub(super) struct Request<'a> {
    pub(super) action: &'a str,
    pub(super) target: &'a str,
    pub(super) digest: Option<&'a str>,
    pub(super) expected_release: Option<&'a str>,
    pub(super) stopped: bool,
    pub(super) migration_only: bool,
    pub(super) migrate: bool,
    pub(super) proposal: Option<&'a str>,
    pub(super) approval: Option<(&'a str, crate::update::Approval)>,
    pub(super) force: bool,
    pub(super) drain_seconds: Option<u64>,
}
impl<'a> Request<'a> {
    pub(super) fn expected_token(&self) -> Option<&str> {
        self.approval
            .as_ref()
            .map(|(_, a)| a.expected_token.as_str())
    }

    pub(super) fn accept_risk_change(&self) -> Option<&str> {
        self.approval.as_ref()?.1.accept_risk_change.as_deref()
    }

    pub(super) fn parse(arguments: &'a [String]) -> Result<Self> {
        let action = arguments.first().context("missing action")?.as_str();
        let target = arguments.get(1).context("missing target")?.as_str();
        let mut request = Self {
            action,
            target,
            digest: None,
            expected_release: None,
            stopped: action == "install",
            migration_only: false,
            migrate: false,
            proposal: None,
            approval: None,
            force: false,
            drain_seconds: None,
        };
        let mut rest = arguments[2..].iter();
        let mut stopped_seen = false;
        while let Some(option) = rest.next() {
            match option.as_str() {
                "--sha256"
                    if matches!(action, "stage" | "install" | "update")
                        && request.digest.is_none() =>
                {
                    request.digest = Some(rest.next().context("missing digest")?);
                }
                "--expected-release"
                    if matches!(action, "update" | "activate")
                        && request.expected_release.is_none() =>
                {
                    let expected = rest.next().context("missing expected release")?;
                    ensure!(valid_id(expected), "invalid expected release");
                    request.expected_release = Some(expected);
                }
                "--migration-only"
                    if matches!(action, "install" | "activate" | "update")
                        && !request.migration_only =>
                {
                    request.migration_only = true;
                }
                "--migrate" if matches!(action, "update" | "activate") && !request.migrate => {
                    request.migrate = true;
                }
                "--proposal" if request.proposal.is_none() => {
                    request.proposal = Some(rest.next().context("missing proposal path")?);
                }
                "--approval-file" if action == "activate" && request.approval.is_none() => {
                    let path = rest.next().context("missing approval path")?;
                    request.approval = Some((path, crate::update::read_approval(Path::new(path))?));
                }
                "--stopped" if matches!(action, "activate" | "update") && !stopped_seen => {
                    stopped_seen = true;
                    request.stopped = true;
                }
                "--force" if matches!(action, "activate" | "update") && !request.force => {
                    request.force = true;
                }
                "--drain-seconds"
                    if matches!(action, "activate" | "update")
                        && request.drain_seconds.is_none() =>
                {
                    let raw = rest.next().context("missing drain seconds")?;
                    let secs: u64 = raw.parse().context("invalid drain seconds")?;
                    ensure!(secs <= 3600, "drain seconds out of bounds");
                    request.drain_seconds = Some(secs);
                }
                _ => anyhow::bail!("invalid installer option"),
            }
        }
        match action {
            "stage" | "install" | "update" => ensure!(
                Path::new(target).is_absolute() && request.digest.is_some_and(|hash| hex(hash, 64)),
                "invalid binary request"
            ),
            "activate" => ensure!(valid_id(target), "invalid release request"),
            "service" => ensure!(
                matches!(
                    target,
                    "status" | "start" | "stop" | "restart" | "enable" | "disable"
                ),
                "invalid service request"
            ),
            _ => anyhow::bail!("invalid installer action"),
        }
        ensure!(
            !request.migration_only || request.stopped,
            "migration-only requires stopped activation"
        );
        ensure!(
            !request.migration_only || (!request.migrate && request.approval.is_none()),
            "invalid migration request"
        );
        Ok(request)
    }
}

pub(super) fn executable_fd_path(executable: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", executable.as_raw_fd()))
}

pub(super) fn same_executable(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

pub(super) fn bound_dispute_capable(binary: &Path, cancellable: bool) -> bool {
    capture(
        Command::new(binary).args(["build-info", "--installer-capabilities"]),
        cancellable,
    )
    .is_ok_and(|probe| {
        probe.status.success()
            && probe.stdout == b"bound_dispute_fence=1\n"
            && probe.stderr.is_empty()
    })
}

pub(super) fn selected_replay_fence_capable(executable: &File, cancellable: bool) -> bool {
    // The already digest-verified inode may be this capable running image.
    // In particular systemd startup needs no nested capability process.
    fs::metadata("/proc/self/exe").is_ok_and(|running| {
        executable
            .metadata()
            .is_ok_and(|selected| same_executable(&running, &selected))
    }) || bound_dispute_capable(&executable_fd_path(executable), cancellable)
}

fn incoming_update_help(binary: &Path) -> Option<String> {
    let probe = capture(Command::new(binary).args(["update", "--help"]), true).ok()?;
    if probe.status.success() {
        String::from_utf8(probe.stdout).ok()
    } else {
        None
    }
}

pub(super) fn incoming(binary: &Path, request: &Request<'_>, started: &mut bool) -> Result<Value> {
    ensure!(
        request.action == "stage" || bound_dispute_capable(binary, true),
        installer_preflight_error("target_replay_fence_required")
    );
    // Verify downgrade allowance under the installer lease and release BEFORE spawning
    // the incoming binary so the child installer can acquire `.install-lock` (`W4-03`, `W4-13`).
    if request.action != "stage" {
        let home = crate::store::account_home()?;
        let releases = home.join(".local/share/agmi/releases");
        let _downgrade_lease = releases
            .is_dir()
            .then(|| update_state::Lease::acquire_or_reuse(&releases))
            .transpose()?;
        crate::profile::check_downgrade_allowed_in_home(&home, binary)?;
    }
    let action = match request.action {
        "stage" => "install",
        "activate" => "update",
        action => action,
    };
    let mut command = Command::new(binary);
    command
        .env_remove("AGMI_MANAGED_SERVICE")
        .env_remove("AGMI_PROFILE")
        .args(["--json", action]);
    if request.action == "activate" {
        command.args(["--release", request.target]);
    } else {
        command
            .arg("--binary")
            .arg(binary)
            .args(["--sha256", request.digest.context("missing digest")?]);
    }
    if request.action == "stage" {
        command.arg("--stage-only");
    }
    if request.stopped && matches!(request.action, "update" | "activate") {
        command.arg("--stopped");
    }
    if request.migration_only {
        command.arg("--migration-only");
    }
    if let Some(expected) = request.expected_release {
        command.args(["--expected-release", expected]);
    }
    if request.migrate {
        command.arg("--migrate");
    }
    let drain = action == "update" && (request.force || request.drain_seconds.is_some());
    let help = if drain || request.approval.is_some() {
        incoming_update_help(binary).unwrap_or_default()
    } else {
        String::new()
    };
    if drain && help.contains("--drain-seconds") && help.contains("--force") {
        if request.force {
            command.arg("--force");
        }
        if let Some(secs) = request.drain_seconds {
            command.args(["--drain-seconds", &secs.to_string()]);
        }
    }
    if let Some(path) = request.proposal {
        command.args(["--proposal", path]);
    }
    if let Some((path, _)) = &request.approval {
        ensure!(
            help.contains("--approval-file"),
            crate::lifecycle::LifecycleError {
                code: "update_private_approval_unsupported",
                message: "The selected release cannot receive a private migration approval. No approval was sent.",
            }
        );
        command.args(["--approval-file", path]);
    }
    let output = capture_tracked(&mut command, true, started).map_err(|error| {
        if error.is::<InstallerError>() {
            error
        } else if !*started
            && error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
        {
            installer_preflight_error("candidate_execution_unavailable")
        } else {
            InstallerError {
                evidence: installer_evidence(None),
            }
            .into()
        }
    })?;
    if !output.status.success() {
        let mut malformed = 0usize;
        let mut evidence = None;
        let mut update = None;
        let mut deferral = None;
        for (stdout, stream) in [(false, &output.stderr), (true, &output.stdout)] {
            for line in stream.split(|byte| *byte == b'\n') {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let Ok(mut value) = serde_json::from_slice::<Value>(line) else {
                    malformed += 1;
                    continue;
                };
                if value["schema"] != "agmi.cli.v1" {
                    continue;
                }
                if stdout
                    && action == "update"
                    && value["type"] == "update"
                    && value["data"]["installation"].is_object()
                {
                    update = Some(value["data"].take());
                } else if value["type"] == "error" && deferral.is_none() {
                    match value["error"]["code"].as_str() {
                        Some("update_deferred_active_answerloop") => {
                            let details = &value["error"]["details"];
                            let verified_current =
                                details["active_info_verified_current"].as_bool() != Some(false);
                            let active = details["active_operation_id"]
                                .as_i64()
                                .or_else(|| details["last_observed_operation_id"].as_i64())
                                .map(|op_id| crate::store::answerloop::ActiveAnswerLoopSummary {
                                    operation_id: op_id,
                                    epoch: details["active_epoch"]
                                        .as_u64()
                                        .or_else(|| details["last_observed_epoch"].as_u64()),
                                    run_deadline_at: details["run_deadline_at"].as_i64().or_else(
                                        || details["last_observed_run_deadline_at"].as_i64(),
                                    ),
                                });
                            deferral =
                                Some(crate::lifecycle::update_deferred_error_with_certainty(
                                    active,
                                    verified_current,
                                ));
                        }
                        Some("update_drain_check_unavailable") => {
                            deferral = Some(crate::lifecycle::LifecycleError {
                                code: "update_drain_check_unavailable",
                                message: "Could not verify whether an AnswerLoop run is active (config or journal unreadable). Inspect host state or pass --force to override.",
                            }
                            .into());
                        }
                        Some("installer_failed") if !stdout && evidence.is_none() => {
                            evidence = Some(installer_evidence(Some(&value["error"]["details"])));
                        }
                        _ => {}
                    }
                }
            }
        }
        if malformed == 0
            && let Some(error) = deferral
        {
            return Err(error);
        }
        if let Some(data) = update {
            let installation = installer_evidence(Some(&data["installation"]));
            if malformed == 0
                && (installation["failure_code"] == "decision_required"
                    || (installation["stage"] == "complete"
                        && installation["failure_code"] == "none"))
            {
                return Ok(data);
            }
            evidence = Some(installation);
        }
        let mut evidence = evidence.unwrap_or_else(|| installer_evidence(None));
        if malformed != 0 {
            evidence["malformed_json_lines"] = json!(malformed);
        }
        return Err(InstallerError { evidence }.into());
    }
    let mut envelope: Value =
        serde_json::from_slice(&output.stdout).map_err(|_| InstallerError {
            evidence: installer_evidence(None),
        })?;
    ensure!(
        envelope["schema"] == "agmi.cli.v1"
            && envelope["ok"] == true
            && envelope["type"] == action
            && envelope.get("data").is_some(),
        InstallerError {
            evidence: installer_evidence(None)
        }
    );
    Ok(envelope["data"].take())
}
