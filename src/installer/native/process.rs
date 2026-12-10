//! Live process, systemd unit, and selected-release observation.
use super::*;

pub(super) fn image_metadata(m: &fs::Metadata) -> ImageObservation {
    ImageObservation {
        device: m.dev(),
        inode: m.ino(),
        size: m.len(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        ctime: m.ctime(),
        ctime_nsec: m.ctime_nsec(),
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn bounded_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(path)?.take(16_385).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16_384, "observation input exceeds bound");
    Ok(bytes)
}

pub(in super::super) fn observe_selected_into(path: &Path, result: &mut SelectedObservation) {
    let inspected = (|| -> Result<()> {
        let home = crate::store::account_home()?;
        if resolve_missing(path)? != resolve_missing(&home.join(".config/agmi/config.toml"))? {
            result.ownership = "unmanaged";
            result.state = "not_assessed";
            result.reason = "noncanonical_config";
            return Ok(());
        }
        let root = home.join(".local/share/agmi/releases");
        let launcher = home.join(".local/bin/agmi");
        if !exists(&root)?
            && !exists(&launcher)?
            && !exists(&home.join(".config/systemd/user/agmi.service"))?
        {
            result.ownership = "unmanaged";
            result.state = "not_assessed";
            result.reason = "no_managed_installation";
            return Ok(());
        }
        let (release, manifest, image) = selected_metadata(&home, &root, &launcher)?;
        result.digest = Some(release[2..].to_owned());
        result.release = Some(release);
        result.manifest = Some(manifest);
        result.image = Some(image);
        result.root = Some(root);
        result.ownership = "managed";
        result.state = "observed";
        result.reason = "stable_selected_object";
        Ok(())
    })();
    if inspected.is_err() {
        result.reason = "managed_identity_unavailable";
    }
}

pub(super) fn selected_metadata(
    home: &Path,
    root: &Path,
    launcher: &Path,
) -> Result<(String, String, ImageObservation)> {
    account_owned_ancestors(root, home)?;
    ensure!(fs::symlink_metadata(root)?.is_dir(), "invalid release root");
    let selected = fs::read_link(root.join("current"))?;
    let id = selected.to_str().context("invalid selection")?;
    ensure!(valid_id(id), "invalid selected release");
    let release = root.join(id);
    account_owned_ancestors(&release, home)?;
    ensure!(
        fs::symlink_metadata(&release)?.is_dir(),
        "invalid release directory"
    );
    account_owned_ancestors(launcher.parent().context("missing launcher parent")?, home)?;
    ensure!(
        fs::read_link(launcher)? == root.join("current/agmi"),
        "foreign launcher"
    );
    let binary = regular(&release.join("agmi"))?;
    let manifest_file = regular(&release.join("MANIFEST"))?;
    account_owned(&release.join("agmi"))?;
    account_owned(&release.join("MANIFEST"))?;
    let before = image_metadata(&binary.metadata()?);
    let manifest_before = image_metadata(&manifest_file.metadata()?);
    ensure!(
        binary.metadata()?.permissions().mode() & 0o111 != 0,
        "not executable"
    );
    let mut manifest = String::new();
    (&manifest_file)
        .take(16_385)
        .read_to_string(&mut manifest)?;
    ensure!(manifest.len() <= 16_384, "manifest too large");
    ensure!(
        metadata(&manifest, "release_id")? == id
            && metadata(&manifest, "binary_sha256")? == &id[2..]
            && metadata(&manifest, "build_format")? == "1"
            && metadata(&manifest, "update_protocol")? == "1"
            && hex(metadata(&manifest, "commit")?, 40)
            && matches!(metadata(&manifest, "source_dirty")?, "clean" | "dirty")
            && metadata(&manifest, "journal_schema")?.parse::<u32>()? > 0
            && !metadata(&manifest, "target")?.is_empty()
            && !metadata(&manifest, "package_version")?.is_empty(),
        "invalid manifest identity"
    );
    ensure!(
        before == image_metadata(&binary.metadata()?)
            && before == image_metadata(&regular(&release.join("agmi"))?.metadata()?)
            && manifest_before == image_metadata(&manifest_file.metadata()?)
            && manifest_before == image_metadata(&regular(&release.join("MANIFEST"))?.metadata()?)
            && fs::read_link(root.join("current"))? == selected
            && fs::read_link(launcher)? == root.join("current/agmi"),
        "selected identity changed"
    );
    Ok((id.to_owned(), manifest, before))
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn observed_unit(
    home: &Path,
    root: &Path,
    release: &str,
    fragment: &Path,
) -> Result<(File, ImageObservation, ImageObservation)> {
    ensure!(valid_id(release), "invalid selected release");
    let unit = home.join(".config/systemd/user/agmi.service");
    let directory = root.join(release);
    // Only the two installer-owned links may be followed. In particular,
    // neither an ancestor nor the release artifact may introduce a link.
    for parent in [unit.parent().context("missing unit parent")?, &directory] {
        account_owned_ancestors(parent, home)?;
        for ancestor in parent.ancestors() {
            ensure!(
                fs::symlink_metadata(ancestor)?.is_dir(),
                "linked unit ancestor"
            );
            if ancestor == home {
                break;
            }
        }
    }
    let current = root.join("current");
    let unit_link = fs::symlink_metadata(&unit)?;
    let current_link = fs::symlink_metadata(&current)?;
    for link in [&unit_link, &current_link] {
        ensure!(
            link.file_type().is_symlink() && link.uid() == unsafe { libc::geteuid() },
            "foreign managed link"
        );
    }
    ensure!(
        fs::read_link(&unit)? == root.join("current/agmi.service")
            && fs::read_link(&current)? == Path::new(release),
        "foreign managed unit selection"
    );
    let target = directory.join("agmi.service");
    ensure!(
        fragment == unit || fragment == target || fragment == root.join("current/agmi.service"),
        "foreign loaded unit path"
    );
    let file = regular(&target)?;
    account_owned(&target)?;
    let image = image_metadata(&file.metadata()?);
    ensure!(
        image == image_metadata(&regular(&target)?.metadata()?)
            && image_metadata(&unit_link) == image_metadata(&fs::symlink_metadata(&unit)?)
            && image_metadata(&current_link) == image_metadata(&fs::symlink_metadata(&current)?)
            && fs::read_link(&unit)? == root.join("current/agmi.service")
            && fs::read_link(&current)? == Path::new(release),
        "managed unit changed"
    );
    Ok((
        file,
        image_metadata(&unit_link),
        image_metadata(&current_link),
    ))
}

#[cfg(target_os = "linux")]
pub(super) fn process_start(bytes: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(bytes)?;
    let (_, fields) = text.rsplit_once(") ").context("invalid process stat")?;
    fields
        .split_whitespace()
        .nth(19)
        .context("missing process start")?
        .parse()
        .map_err(Into::into)
}

#[cfg(target_os = "linux")]
pub(in super::super) fn self_start_ticks() -> Option<u64> {
    process_start(&bounded_bytes(Path::new("/proc/self/stat")).ok()?).ok()
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn managed_argv(command: &[u8], binary: &Path, config: &Path) -> bool {
    command.split(|byte| *byte == 0).eq([
        binary.as_os_str().as_bytes(),
        b"--config",
        config.as_os_str().as_bytes(),
        b"run",
        b"",
    ])
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn related_runtime_snapshot(tuple: &Value, status: &Value) -> bool {
    let policy = &status["effective_runtime"]["policy"]["process"];
    tuple["process"] == *policy
        && tuple["generation"] == status["generation"]
        && tuple["revision"] == status["effective_runtime"]["revision"]
        && tuple["runtime_instance"] == status["effective_runtime"]["runtime_instance"]
        && tuple["authority_epoch"] == status["effective_runtime"]["authority_epoch"]
        && tuple["runtime_instance"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
        && tuple["authority_epoch"].as_u64().is_some()
        && tuple["generation"].as_i64().is_some()
        && policy["runtime_instance"] == tuple["runtime_instance"]
        && policy["authority_epoch"] == tuple["authority_epoch"]
        && policy["account_generation"] == tuple["generation"]
}
#[cfg(target_os = "linux")]
pub(in super::super) fn journal_bracket(
    config: &crate::config::Config,
    config_path: &Path,
) -> Value {
    let selected = super::observe_selected(config_path);
    let tuple = runtime_tuple(config).ok();
    let live_process = tuple
        .as_ref()
        .and_then(|tuple| live_process(&tuple["process"]));
    json!({"release": selected.release, "image": selected.image,
        "tuple":tuple,"live_process":live_process})
}

#[cfg(target_os = "linux")]
pub(super) fn live_process(policy: &Value) -> Option<(u32, u64, ImageObservation)> {
    let pid = u32::try_from(policy["pid"].as_u64()?)
        .ok()
        .filter(|pid| *pid > 0)?;
    let path = PathBuf::from(format!("/proc/{pid}"));
    if fs::metadata(&path).ok()?.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    let start = process_start(&bounded_bytes(&path.join("stat")).ok()?).ok()?;
    if policy["start_ticks"].as_u64() != Some(start) {
        return None;
    }
    let image = fs::metadata(path.join("exe")).ok()?;
    Some((pid, start, image_metadata(&image)))
}

/// The bracket is attributable only to the exact database the snapshot was
/// read from: same content id and same file object. A path heartbeat
/// match across a swap (including ABA) never grants autonomy.
#[cfg(any(target_os = "linux", test))]
pub(super) fn journal_identity_matches(tuple: &Value, status: &Value) -> bool {
    let database = tuple["database_id"].as_str().unwrap_or_default();
    let identity = &status["journal_identity"];
    !database.is_empty()
        && Some(database) == identity["database_id"].as_str()
        && tuple["journal_device"] == identity["device"]
        && tuple["journal_inode"] == identity["inode"]
        && !identity["device"].is_null()
        && !identity["inode"].is_null()
}

#[cfg(any(target_os = "linux", test))]
pub(in super::super) fn matching_bracket(bracket: &Value, status: &Value) -> bool {
    !bracket["live_process"].is_null()
        && related_runtime_snapshot(&bracket["tuple"], status)
        && journal_identity_matches(&bracket["tuple"], status)
        && bracket["tuple"]["paused"] == status["paused"]
        && bracket["tuple"]["stopped"] == status["controller_stopped"]
        && crate::capability::LaneId::NAMES.into_iter().all(|lane| {
            let desired = &status["lane_controls"][lane]["desired"];
            bracket["tuple"]["lane_controls"][lane]["revision"] == desired["control_revision"]
                && bracket["tuple"]["lane_controls"][lane]["paused"].as_i64()
                    == desired["paused"].as_bool().map(i64::from)
                && desired["control_revision"].as_i64().is_some()
        })
}

/// Manager property values are untrusted; only bounded allowlisted shapes
/// survive, everything else is explicit unavailable.
pub(super) fn sanitize_load_state(value: Option<&str>) -> &str {
    match value {
        Some("loaded" | "not-found" | "masked" | "masked-runtime" | "error" | "bad-setting") => {
            value.expect("matched load state")
        }
        _ => "unavailable",
    }
}

pub(super) fn sanitize_active_state(value: Option<&str>) -> &str {
    match value {
        Some("active" | "reloading" | "inactive" | "failed" | "activating" | "deactivating") => {
            value.expect("matched active state")
        }
        _ => "unavailable",
    }
}

pub(super) fn sanitize_substate(value: Option<&str>) -> String {
    match value {
        Some(state)
            if !state.is_empty()
                && state.len() <= 64
                && state
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') =>
        {
            state.to_owned()
        }
        _ => "unavailable".to_owned(),
    }
}

pub(super) fn sanitize_result(value: Option<&str>) -> Value {
    match value {
        Some(
            "success" | "protocol" | "timeout" | "exit-code" | "signal" | "core-dump" | "watchdog"
            | "start-limit-hit" | "resources" | "canceled" | "assert" | "failure" | "skip"
            | "oom-kill",
        ) => Value::String(value.expect("matched result").to_owned()),
        Some(_) => Value::String("unknown".to_owned()),
        None => Value::Null,
    }
}

pub(super) fn sanitize_pid(value: Option<&str>) -> Option<u32> {
    value?.trim().parse::<u32>().ok().filter(|pid| *pid > 0)
}

pub(super) fn sanitize_exit(value: Option<&str>) -> Value {
    value
        .and_then(|text| text.trim().parse::<i32>().ok())
        .map_or(Value::Null, |code| json!(code))
}

pub(super) fn sanitize_unit_file_state(value: Option<&str>) -> &'static str {
    match value {
        Some("enabled") => "enabled",
        Some("enabled-runtime") => "enabled-runtime",
        Some("linked") => "linked",
        Some("linked-runtime") => "linked-runtime",
        Some("alias") => "alias",
        Some("masked") => "masked",
        Some("masked-runtime") => "masked-runtime",
        Some("static") => "static",
        Some("disabled") => "disabled",
        Some("indirect") => "indirect",
        Some("generated") => "generated",
        Some("transient") => "transient",
        Some("bad") => "bad",
        _ => "unavailable",
    }
}

pub(super) fn extract_unit_release_id(description: Option<&str>) -> Option<&str> {
    let text = description?;
    let rest = text.rsplit_once("[release=")?.1;
    let id = rest.strip_suffix(']')?;
    let hex = id.strip_prefix("r-")?;
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(id)
}

/// One typed unit entry from already-fetched property strings. Pure and
/// bounded for tests; the caller reports fetch failures via `error`.
/// `probe` carries the health-probe result/exit properties; other units
/// omit them.
#[allow(clippy::too_many_arguments)]
pub(super) fn manager_unit_entry(
    unit: &'static str,
    load: Option<&str>,
    active: Option<&str>,
    substate: Option<&str>,
    unit_file_state: Option<&str>,
    pid: Option<&str>,
    description: Option<&str>,
    probe: Option<(Option<&str>, Option<&str>)>,
    error: Option<&'static str>,
) -> Value {
    let mut entry = serde_json::Map::new();
    entry.insert("unit".into(), Value::String(unit.to_owned()));
    entry.insert(
        "load".into(),
        Value::String(sanitize_load_state(load).to_owned()),
    );
    entry.insert(
        "active".into(),
        Value::String(sanitize_active_state(active).to_owned()),
    );
    entry.insert(
        "substate".into(),
        Value::String(sanitize_substate(substate)),
    );
    entry.insert(
        "unit_file_state".into(),
        Value::String(sanitize_unit_file_state(unit_file_state).to_owned()),
    );
    entry.insert(
        "pid".into(),
        sanitize_pid(pid).map_or(Value::Null, |pid| json!(pid)),
    );
    entry.insert(
        "loaded_release".into(),
        extract_unit_release_id(description).map_or(Value::Null, |id| Value::String(id.to_owned())),
    );
    if let Some((result, exit_code)) = probe {
        entry.insert("result".into(), sanitize_result(result));
        entry.insert("exit_code".into(), sanitize_exit(exit_code));
    }
    entry.insert(
        "error".into(),
        error.map_or(Value::Null, |error| Value::String(error.to_owned())),
    );
    Value::Object(entry)
}

#[cfg(target_os = "linux")]
pub(super) fn observation_properties(
    deadline: std::time::Instant,
    remaining: &mut usize,
) -> Result<std::collections::BTreeMap<String, String>> {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new("systemctl");
    command
        .args(["--user", "show", "agmi.service", "--no-pager",
            "--property=MainPID,InvocationID,ActiveState,SubState,LoadState,FragmentPath,DropInPaths,User"])
        .env("SYSTEMD_PAGER", "").stdin(Stdio::null())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    super::apply_verified_user_dbus_env(&mut command);
    let mut child = command.spawn()?;
    let mut reaped = false;
    let result = (|| -> Result<Vec<u8>> {
        let mut stdout = child.stdout.take().context("missing stdout")?;
        let mut stderr = child.stderr.take().context("missing stderr")?;
        for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
            ensure!(
                unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } >= 0,
                "cannot bound manager output"
            );
        }
        let mut output = Vec::new();
        let mut eof = [false; 2];
        let mut buffer = [0u8; 4096];
        loop {
            ensure!(std::time::Instant::now() < deadline, "observation deadline");
            for (index, pipe) in [&mut stdout as &mut dyn Read, &mut stderr as &mut dyn Read]
                .into_iter()
                .enumerate()
            {
                match pipe.read(&mut buffer) {
                    Ok(0) => eof[index] = true,
                    Ok(n) => {
                        ensure!(n <= *remaining, "manager output limit");
                        *remaining -= n;
                        if index == 0 {
                            output.extend_from_slice(&buffer[..n]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if let Some(status) = child.try_wait()? {
                reaped = true;
                ensure!(status.success(), "manager unavailable");
                if eof == [true, true] {
                    return Ok(output);
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    })();
    // Also terminate descendants retaining pipe handles, but never signal a
    // process group after its leader PID has been reaped and could be reused.
    if result.is_err() && !reaped {
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
        }
        let _ = child.kill();
    }
    if !reaped {
        let _ = child.wait();
    }
    let text = String::from_utf8(result?)?;
    let mut properties = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=').context("invalid manager properties")?;
        ensure!(
            properties
                .insert(key.to_owned(), value.to_owned())
                .is_none(),
            "duplicate manager property"
        );
    }
    for key in [
        "MainPID",
        "InvocationID",
        "ActiveState",
        "SubState",
        "LoadState",
        "FragmentPath",
        "DropInPaths",
        "User",
    ] {
        ensure!(properties.contains_key(key), "missing manager property");
    }
    Ok(properties)
}

#[cfg(target_os = "linux")]
pub(super) fn runtime_tuple(config: &crate::config::Config) -> Result<Value> {
    use rusqlite::{Connection, OpenFlags};
    let path = config.state_dir.join("state.sqlite3");
    account_owned_ancestors(&config.state_dir, &crate::store::account_home()?)?;
    let file = regular(&path)?;
    account_owned(&path)?;
    ensure!(
        file.metadata()?.mode() & 0o077 == 0 && file.metadata()?.nlink() == 1,
        "journal is not a private single-link file"
    );
    let before = image_metadata(&file.metadata()?);
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_millis(50))?;
    let tuple = db.query_row(
        "SELECT s.runtime_instance,s.effective_revision,s.controller_stopped,
         a.authority_epoch,c.generation,json_extract(p.policy,'$.process'),
         (SELECT json_group_object(lane,json_object('revision',control_revision,'paused',paused)) FROM lane_control),
         c.paused,
         (SELECT database_id FROM authority WHERE singleton=1)
         FROM runtime_state s,runtime_authority a,control c,runtime_policy p
         WHERE s.singleton=1 AND a.singleton=1 AND c.singleton=1 AND p.singleton=1
         AND length(p.policy)<=1048576",
        [],
        |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, u64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, bool>(7)?,
                r.get::<_, String>(8)?,
            ))
        },
    )?;
    ensure!(
        tuple.5.len() <= 16_384
            && before.device == file.metadata()?.dev()
            && before.inode == fs::symlink_metadata(&path)?.ino()
            && tuple.8.len() == 32
            && tuple.8.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "journal changed"
    );
    Ok(
        json!({"runtime_instance":tuple.0,"revision":tuple.1,"stopped":tuple.2,
        "authority_epoch":tuple.3,"generation":tuple.4,
        "process":serde_json::from_str::<Value>(&tuple.5)?,
        "lane_controls":serde_json::from_str::<Value>(&tuple.6)?,
        "journal_device":before.device,"journal_inode":before.inode,"paused":tuple.7,
        "database_id":tuple.8}),
    )
}

#[cfg(target_os = "linux")]
pub(in super::super) fn observe_process_into(
    path: &Path,
    status: &Value,
    result: &mut ProcessObservation,
) {
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    let selected = super::observe_selected(path);
    if selected.ownership == "unmanaged" {
        result.reason = "unmanaged_installation";
        // An unmanaged layout is not evidence of foreground ownership.
        let mode = super::snapshot_run_mode(status);
        if mode != "unknown"
            && let Ok(config) = crate::config::Config::load_metadata(path)
            && let Ok(tuple) = runtime_tuple(&config)
            && related_runtime_snapshot(&tuple, status)
            && journal_identity_matches(&tuple, status)
            && tuple["stopped"] == false
            && tuple["process"]["invocation_id"].is_null()
            && let Some((pid, start, _)) = live_process(&tuple["process"])
        {
            result.state = "observed_match";
            result.reason = "matched_unmanaged_writer";
            result.evidence_scope = "recorded_local_writer_and_stable_process_identity";
            result.owner = "foreground";
            result.run_mode = mode;
            result.pid = Some(pid);
            result.start_ticks = Some(start);
        }
        return;
    }
    result.state = "unavailable";
    result.reason = "inspection_unavailable";
    let inspected = (|| -> Result<()> {
        ensure!(selected.state == "observed", "selected unavailable");
        let home = crate::store::account_home()?;
        let root = selected.root.as_ref().context("missing root")?;
        let mut remaining = 65_536;
        let before = observation_properties(deadline, &mut remaining)?;
        let release = selected.release.as_deref().context("missing release")?;
        ensure!(
            before["LoadState"] == "loaded" && before["DropInPaths"].is_empty(),
            "foreign managed unit"
        );
        let (unit_file, unit_link, current_link) =
            observed_unit(&home, root, release, Path::new(&before["FragmentPath"]))?;
        let unit_image = image_metadata(&unit_file.metadata()?);
        let pid: u32 = before["MainPID"].parse()?;
        result.pid = Some(pid);
        if pid == 0 {
            let after = observation_properties(deadline, &mut remaining)?;
            let final_selected = super::observe_selected(path);
            let (final_unit, final_link, final_current) =
                observed_unit(&home, root, release, Path::new(&after["FragmentPath"]))?;
            ensure!(
                before == after
                    && final_selected.state == "observed"
                    && selected.release == final_selected.release
                    && selected.image == final_selected.image
                    && unit_image == image_metadata(&unit_file.metadata()?)
                    && unit_image == image_metadata(&final_unit.metadata()?)
                    && unit_link == final_link
                    && current_link == final_current
                    && std::time::Instant::now() < deadline,
                "snapshot rollover"
            );
            if matches!(before["ActiveState"].as_str(), "inactive" | "failed") {
                // The canonical unit is down, but stopped still needs the
                // journal actually read: an attributable live foreground
                // writer is running, not managed/stopped.
                let config = crate::config::Config::load_metadata(path)?;
                let tuple = runtime_tuple(&config)?;
                ensure!(
                    related_runtime_snapshot(&tuple, status),
                    "unrelated runtime snapshot"
                );
                ensure!(
                    journal_identity_matches(&tuple, status),
                    "snapshot journal identity mismatch"
                );
                if tuple["stopped"] == false
                    && tuple["process"]["invocation_id"].is_null()
                    && let Some((live_pid, live_start, _)) = live_process(&tuple["process"])
                {
                    result.state = "observed_match";
                    result.reason = "matched_foreground_writer";
                    result.evidence_scope = "recorded_local_writer_and_stable_process_identity";
                    result.owner = "foreground";
                    result.run_mode = super::snapshot_run_mode(status);
                    result.pid = Some(live_pid);
                    result.start_ticks = Some(live_start);
                } else {
                    ensure!(
                        tuple["stopped"] == true && live_process(&tuple["process"]).is_none(),
                        "writer state unproven"
                    );
                    result.state = "stopped";
                    result.reason = "managed_service_inactive";
                    result.owner = "managed";
                    result.run_mode = "unknown";
                }
            }
            return Ok(());
        }
        let config = crate::config::Config::load_metadata(path)?;
        let tuple = runtime_tuple(&config)?;
        ensure!(
            before["ActiveState"] == "active" && hex(&before["InvocationID"], 32),
            "transitional invocation"
        );
        result.invocation_id = Some(before["InvocationID"].clone());
        let process = PathBuf::from(format!("/proc/{pid}"));
        ensure!(
            fs::metadata(&process)?.uid() == unsafe { libc::geteuid() },
            "foreign process owner"
        );
        let start = process_start(&bounded_bytes(&process.join("stat"))?)?;
        result.start_ticks = Some(start);
        let executable = File::open(process.join("exe"))?;
        let image = image_metadata(&executable.metadata()?);
        ensure!(executable.metadata()?.is_file(), "nonregular executable");
        let command = bounded_bytes(&process.join("cmdline"))?;
        let binary = root
            .join(selected.release.as_ref().context("missing release")?)
            .join("agmi");
        let canonical_config = home.join(".config/agmi/config.toml");
        let argv_matches = managed_argv(&command, &binary, &canonical_config);
        let policy = &status["effective_runtime"]["policy"]["process"];
        ensure!(
            related_runtime_snapshot(&tuple, status),
            "unrelated runtime snapshot"
        );
        ensure!(
            journal_identity_matches(&tuple, status),
            "snapshot journal identity mismatch"
        );
        let identity_matches = policy["pid"].as_u64() == Some(u64::from(pid))
            && policy["invocation_id"] == before["InvocationID"]
            && policy["start_ticks"]
                .as_u64()
                .is_none_or(|ticks| ticks == start)
            && tuple["stopped"] == false;
        let after = observation_properties(deadline, &mut remaining)?;
        ensure!(
            before == after
                && start == process_start(&bounded_bytes(&process.join("stat"))?)?
                && image == image_metadata(&executable.metadata()?)
                && image == image_metadata(&File::open(process.join("exe"))?.metadata()?)
                && command == bounded_bytes(&process.join("cmdline"))?
                && fs::metadata(&process)?.uid() == unsafe { libc::geteuid() }
                && tuple == runtime_tuple(&config)?,
            "snapshot rollover"
        );
        let final_selected = super::observe_selected(path);
        let (final_unit, final_link, final_current) =
            observed_unit(&home, root, release, Path::new(&after["FragmentPath"]))?;
        ensure!(
            selected.release == final_selected.release
                && selected.image == final_selected.image
                && final_selected.state == "observed"
                && unit_image == image_metadata(&unit_file.metadata()?)
                && unit_image == image_metadata(&final_unit.metadata()?)
                && unit_link == final_link
                && current_link == final_current
                && std::time::Instant::now() < deadline,
            "selected rollover or deadline"
        );
        let same_image = selected.image.as_ref() == Some(&image);
        result.image_relation = if same_image {
            "same_object"
        } else {
            "different_object"
        };
        result.state = if same_image && argv_matches && identity_matches {
            "observed_match"
        } else {
            "mismatch"
        };
        result.reason = if !same_image {
            "running_selected_object_differs"
        } else if !argv_matches {
            "managed_arguments_differ"
        } else if !identity_matches {
            "recorded_invocation_differs"
        } else {
            "stable_managed_invocation"
        };
        // Owner proves the stable managed invocation; run mode is proven
        // separately from the persisted mode the writer recorded.
        // Anything less leaves owner and mode unknown.
        if result.state == "observed_match" {
            result.owner = "managed";
            result.run_mode = super::snapshot_run_mode(status);
        } else {
            result.owner = "unknown";
            result.run_mode = "unknown";
        }
        Ok(())
    })();
    if inspected.is_err() {
        result.state = "unavailable";
        result.reason = if std::time::Instant::now() >= deadline {
            "observation_budget_exceeded"
        } else {
            "identity_or_snapshot_unavailable"
        };
        result.image_relation = "unknown";
        result.owner = "unknown";
        result.run_mode = "unknown";
        if result.pid != Some(0) {
            result.pid = None;
        }
        result.start_ticks = None;
        result.invocation_id = None;
    }
}
