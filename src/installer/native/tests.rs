use super::*;

static TEST_SERIAL: Mutex<()> = Mutex::new(());
#[test]
fn manager_unit_entry_sanitizes_untrusted_properties() {
    let valid_rel = format!("r-{}", "a".repeat(64));
    let valid_desc = format!("agmi — Agent network harness [release={valid_rel}]");
    let entry = manager_unit_entry(
        "agmi.service",
        ManagerUnitProperties {
            load: Some("loaded"),
            active: Some("active"),
            substate: Some("running"),
            unit_file_state: Some("enabled"),
            pid: Some("123"),
            description: Some(&valid_desc),
            probe: None,
            error: None,
        },
    );
    assert_eq!(entry["unit"], "agmi.service");
    assert_eq!(entry["load"], "loaded");
    assert_eq!(entry["active"], "active");
    assert_eq!(entry["substate"], "running");
    assert_eq!(entry["unit_file_state"], "enabled");
    assert_eq!(entry["pid"], 123);
    assert_eq!(entry["loaded_release"], valid_rel);
    assert!(entry.get("result").is_none());
    assert!(entry["error"].is_null());

    let probe_desc = format!("agmi health [release={valid_rel}]");
    let probe = manager_unit_entry(
        "agmi-health.service",
        ManagerUnitProperties {
            load: Some("loaded"),
            active: Some("active"),
            substate: Some("running"),
            unit_file_state: Some("static"),
            pid: Some("7"),
            description: Some(&probe_desc),
            probe: Some((Some("success"), Some("0"))),
            error: None,
        },
    );
    assert_eq!(probe["unit_file_state"], "static");
    assert_eq!(probe["loaded_release"], valid_rel);
    assert_eq!(probe["result"], "success");
    assert_eq!(probe["exit_code"], 0);

    // Untrusted manager output collapses to bounded explicit values.
    let long_substate = "x".repeat(200);
    let hostile = manager_unit_entry(
        "agmi-health.service",
        ManagerUnitProperties {
            load: Some("loaded\ninjected"),
            active: Some("ACTIVE"),
            substate: Some(&long_substate),
            unit_file_state: Some("enabled\ninjected"),
            pid: Some("0"),
            description: Some("hostile [release=r-NOTHEX;rm]"),
            probe: Some((Some("weird;`rm -rf /`"), Some("99999999999"))),
            error: None,
        },
    );
    assert_eq!(hostile["load"], "unavailable");
    assert_eq!(hostile["active"], "unavailable");
    assert_eq!(hostile["substate"], "unavailable");
    assert_eq!(hostile["unit_file_state"], "unavailable");
    assert!(hostile["pid"].is_null());
    assert!(hostile["loaded_release"].is_null());
    assert_eq!(hostile["result"], "unknown");
    assert!(hostile["exit_code"].is_null());

    let missing = manager_unit_entry(
        "agmi.service",
        ManagerUnitProperties {
            error: Some("client_error"),
            ..Default::default()
        },
    );
    assert_eq!(missing["error"], "client_error");
    assert_eq!(missing["load"], "unavailable");
    assert_eq!(missing["unit_file_state"], "unavailable");
    assert!(missing["loaded_release"].is_null());

    let absent = manager_unit_entry(
        "agmi-health.timer",
        ManagerUnitProperties {
            load: Some("not-found"),
            unit_file_state: Some("linked"),
            error: Some("unavailable"),
            ..Default::default()
        },
    );
    assert_eq!(absent["load"], "not-found");
    assert_eq!(absent["unit_file_state"], "linked");
    assert_eq!(absent["error"], "unavailable");
}

#[test]
fn normalize_wants_links_heals_stale_and_dangling_release_pins_without_enabling_disabled_units()
-> Result<()> {
    let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-wants-norm")?;
    let home = temp.path.join("home");
    let root = home.join(".local/share/agmi/releases");
    let units = home.join(".config/systemd/user");
    let svc_wants = units.join("default.target.wants");
    let tmr_wants = units.join("timers.target.wants");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&svc_wants)?;
    fs::create_dir_all(&tmr_wants)?;
    let old_id = format!("r-{}", "1".repeat(64));
    let cur_id = format!("r-{}", "2".repeat(64));
    fs::create_dir_all(root.join(&cur_id))?;
    write_file(&root.join(&cur_id).join("agmi.service"), b"[Unit]\n", 0o644)?;
    write_file(
        &root.join(&cur_id).join("agmi-health.timer"),
        b"[Unit]\n",
        0o644,
    )?;
    symlink(&cur_id, root.join("current"))?;

    // Dangling release-pinned service link (e.g., after pruning an older release) + missing timer link (linked).
    symlink(
        root.join(&old_id).join("agmi.service"),
        svc_wants.join("agmi.service"),
    )?;
    // Before normalization, collect_referenced_release_ids flags the dangling .wants/ link as unverifiable.
    let pre_refs = collect_referenced_release_ids(&root, &home.join(".local/bin"), &units, None);
    assert!(pre_refs.unverifiable_refs);
    assert!(pre_refs.symlink_refs.contains(&old_id));

    let installation = Installation::new(home.clone())?;
    assert!(installation.normalize_wants_links()?);
    assert_eq!(
        fs::read_link(svc_wants.join("agmi.service"))?,
        root.join("current/agmi.service")
    );
    // Missing timer link must NOT be created (boot-disabled intent preserved).
    assert!(fs::symlink_metadata(tmr_wants.join("agmi-health.timer")).is_err());
    // Second pass is a no-op.
    assert!(!installation.normalize_wants_links()?);

    // After normalization, references verify cleanly and point only to current_id.
    let post_refs = collect_referenced_release_ids(&root, &home.join(".local/bin"), &units, None);
    assert!(!post_refs.unverifiable_refs);
    assert!(post_refs.symlink_refs.contains(&cur_id));
    assert!(!post_refs.symlink_refs.contains(&old_id));

    // Operator-owned external link outside `releases/` is never rewritten.
    let external = temp.path.join("custom-timer.timer");
    write_file(&external, b"[Unit]\n", 0o644)?;
    symlink(&external, tmr_wants.join("agmi-health.timer"))?;
    assert!(!installation.normalize_wants_links()?);
    assert_eq!(
        fs::read_link(tmr_wants.join("agmi-health.timer"))?,
        external
    );
    Ok(())
}

#[test]
fn snapshot_run_mode_reads_only_the_persisted_mode() {
    let once = json!({"effective_runtime":{"policy":{"process":{"run_mode":"once"}}}});
    assert_eq!(crate::installer::snapshot_run_mode(&once), "once");
    let policy = json!({"effective_runtime":{"policy":{"run_mode":"continuous"}}});
    assert_eq!(crate::installer::snapshot_run_mode(&policy), "continuous");
    let garbage = json!({"effective_runtime":{"run_mode":"turbo"}});
    assert_eq!(crate::installer::snapshot_run_mode(&garbage), "unknown");
    assert_eq!(crate::installer::snapshot_run_mode(&json!({})), "unknown");
}

fn bracket_fixture() -> (Value, Value) {
    let process = json!({"pid":1,"start_ticks":2,"run_mode":"continuous",
                "runtime_instance":"ri","authority_epoch":7,"account_generation":3,
                "invocation_id":null});
    let lanes = json!({"answer":{"revision":5,"paused":0},
                "judge":{"revision":6,"paused":0},"mine":{"revision":7,"paused":1}});
    let tuple = json!({"runtime_instance":"ri","revision":"rev","stopped":false,
                "authority_epoch":7,"generation":3,"process":process,
                "lane_controls":lanes,"journal_device":11,"journal_inode":22,
                "paused":false,"database_id":"ab".repeat(16)});
    let status = json!({"paused":false,"controller_stopped":false,"generation":3,
                "effective_runtime":{"revision":"rev","runtime_instance":"ri",
                    "authority_epoch":7,"observed_at":1000,
                    "policy":{"process":tuple["process"]}},
                "lane_controls":{"answer":{"desired":{"control_revision":5,"paused":false}},
                    "judge":{"desired":{"control_revision":6,"paused":false}},
                    "mine":{"desired":{"control_revision":7,"paused":true}}},
                "journal_identity":{"database_id":tuple["database_id"],
                    "device":11,"inode":22}});
    (tuple, status)
}

#[test]
fn bracket_must_match_the_database_actually_read() {
    let (tuple, status) = bracket_fixture();
    let live = json!([1, 2, {"device":11,"inode":22}]);
    let bracket = json!({"tuple":tuple,"live_process":live});
    assert!(matching_bracket(&bracket, &status));
    // Same content, different database: a path swap (including ABA)
    // never grants autonomy.
    let mut swapped = status.clone();
    swapped["journal_identity"]["database_id"] = json!("cd".repeat(16));
    assert!(!matching_bracket(&bracket, &swapped));
    // Same content id, different file object.
    let mut relinked = status.clone();
    relinked["journal_identity"]["inode"] = json!(23);
    assert!(!matching_bracket(&bracket, &relinked));
    // Snapshots without the read database identity prove nothing.
    let mut unidentified = status.clone();
    unidentified
        .as_object_mut()
        .unwrap()
        .remove("journal_identity");
    assert!(!matching_bracket(&bracket, &unidentified));
    // Missing attribution still proves nothing even with identity.
    let mut unattributed = bracket.clone();
    unattributed["live_process"] = Value::Null;
    assert!(!matching_bracket(&unattributed, &status));
}

fn observed_unit_fixture() -> Result<(tempfile::TempDir, PathBuf, String, PathBuf)> {
    let home = tempfile::tempdir()?;
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
    let root = home.path().join(".local/share/agmi/releases");
    let id = format!("r-{}", "a".repeat(64));
    fs::create_dir_all(root.join(&id))?;
    let unit = home.path().join(".config/systemd/user/agmi.service");
    fs::create_dir_all(unit.parent().unwrap())?;
    for parent in [root.join(&id), unit.parent().unwrap().to_path_buf()] {
        for ancestor in parent.ancestors() {
            fs::set_permissions(ancestor, fs::Permissions::from_mode(0o700))?;
            if ancestor == home.path() {
                break;
            }
        }
    }
    let target = root.join(&id).join("agmi.service");
    fs::write(&target, b"owned unit")?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    symlink(&id, root.join("current"))?;
    symlink(root.join("current/agmi.service"), &unit)?;
    Ok((home, root, id, unit))
}

#[test]
fn observed_unit_accepts_only_the_installer_chain_without_writing() -> Result<()> {
    let (home, root, id, unit) = observed_unit_fixture()?;
    let target = root.join(&id).join("agmi.service");
    let before = fs::read(&target)?;
    // The generic helper must still refuse even this authorized symlink.
    assert!(regular(&unit).is_err());
    let (mut file, link, current) = observed_unit(home.path(), &root, &id, &unit)?;
    let image = image_metadata(&file.metadata()?);
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    assert_eq!(contents, before);
    let (again, next_link, next_current) = observed_unit(home.path(), &root, &id, &target)?;
    assert_eq!(image, image_metadata(&again.metadata()?));
    assert_eq!(link, next_link);
    assert_eq!(current, next_current);
    observed_unit(home.path(), &root, &id, &root.join("current/agmi.service"))?;
    assert_eq!(fs::read(&target)?, before);
    assert_eq!(fs::read_link(&unit)?, root.join("current/agmi.service"));
    assert_eq!(fs::read_link(root.join("current"))?, Path::new(&id));
    Ok(())
}

#[test]
fn observed_unit_rejects_foreign_dangling_and_escaped_chains() -> Result<()> {
    let (home, root, id, unit) = observed_unit_fixture()?;
    let target = root.join(&id).join("agmi.service");
    let foreign = home.path().join("foreign.service");
    symlink(&target, &foreign)?;
    assert!(observed_unit(home.path(), &root, &id, &foreign).is_err());
    for link in [
        target.clone(),
        foreign.clone(),
        PathBuf::from("../../../../.local/share/agmi/releases/current/agmi.service"),
        home.path().join("missing.service"),
    ] {
        fs::remove_file(&unit)?;
        symlink(link, &unit)?;
        assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    }
    fs::remove_file(&unit)?;
    symlink(root.join("current/agmi.service"), &unit)?;
    for selection in [
        PathBuf::from("../outside"),
        root.join(&id),
        PathBuf::from(format!("r-{}", "b".repeat(64))),
    ] {
        fs::remove_file(root.join("current"))?;
        symlink(selection, root.join("current"))?;
        assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    }
    fs::remove_file(root.join("current"))?;
    symlink(&id, root.join("current"))?;
    fs::rename(&target, root.join(&id).join("saved.service"))?;
    assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    symlink("saved.service", &target)?;
    assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    fs::remove_file(&target)?;
    fs::rename(root.join(&id).join("saved.service"), &target)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o622))?;
    assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    let parent = unit.parent().unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o722))?;
    assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    // An exclusively owned directory alias still is not the owned chain.
    let moved = home.path().join("outside-units");
    fs::rename(parent, &moved)?;
    symlink(&moved, parent)?;
    assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    fs::remove_file(parent)?;
    fs::rename(moved, parent)?;
    let directory = root.join(&id);
    let moved = home.path().join("outside-release");
    fs::rename(&directory, &moved)?;
    symlink(&moved, &directory)?;
    assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    Ok(())
}

#[test]
fn observed_unit_pins_artifact_and_detects_link_replacement() -> Result<()> {
    let (home, root, id, unit) = observed_unit_fixture()?;
    let target = root.join(&id).join("agmi.service");
    let (file, link, current) = observed_unit(home.path(), &root, &id, &unit)?;
    let image = image_metadata(&file.metadata()?);
    // Preserve the old objects so inode reuse cannot make the test flaky.
    fs::rename(&target, root.join(&id).join("old.service"))?;
    fs::write(&target, b"owned unit")?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    let (replacement, _, _) = observed_unit(home.path(), &root, &id, &unit)?;
    assert_ne!(image, image_metadata(&replacement.metadata()?));
    assert_eq!(image.inode, file.metadata()?.ino());
    fs::rename(&unit, unit.with_extension("old"))?;
    symlink(root.join("current/agmi.service"), &unit)?;
    let (_, replacement_link, _) = observed_unit(home.path(), &root, &id, &unit)?;
    assert_ne!(link, replacement_link);
    fs::rename(root.join("current"), root.join("old-current"))?;
    symlink(&id, root.join("current"))?;
    let (_, _, replacement_current) = observed_unit(home.path(), &root, &id, &unit)?;
    assert_ne!(current, replacement_current);
    let next_id = format!("r-{}", "b".repeat(64));
    fs::create_dir(root.join(&next_id))?;
    fs::write(root.join(&next_id).join("agmi.service"), b"next unit")?;
    fs::remove_file(root.join("current"))?;
    symlink(next_id, root.join("current"))?;
    assert!(observed_unit(home.path(), &root, &id, &unit).is_err());
    Ok(())
}

#[test]
fn observed_selection_is_metadata_not_checksum_attestation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
    let root = temp.path().join("releases");
    fs::create_dir(&root)?;
    let id = format!("r-{}", "a".repeat(64));
    let release = root.join(&id);
    fs::create_dir(&release)?;
    let binary = release.join("agmi");
    fs::write(&binary, b"not the claimed checksum")?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
    let manifest = format!(
        "build_format=1\npackage_version={}\ncommit={}\nsource_dirty=clean\ntarget=test\njournal_schema=4\nupdate_protocol=1\nrelease_id={id}\nbinary_sha256={}\n",
        env!("CARGO_PKG_VERSION"),
        "b".repeat(40),
        "a".repeat(64)
    );
    fs::write(release.join("MANIFEST"), &manifest)?;
    symlink(&id, root.join("current"))?;
    let launcher = temp.path().join("agmi");
    symlink(root.join("current/agmi"), &launcher)?;
    let (_, label, first) = selected_metadata(temp.path(), &root, &launcher)?;
    assert_eq!(label, manifest);
    fs::rename(&binary, release.join("old"))?;
    fs::copy(release.join("old"), &binary)?;
    let (_, _, replacement) = selected_metadata(temp.path(), &root, &launcher)?;
    assert_ne!(first, replacement);
    fs::remove_file(root.join("current"))?;
    symlink("../outside", root.join("current"))?;
    assert!(selected_metadata(temp.path(), &root, &launcher).is_err());
    fs::remove_file(root.join("current"))?;
    symlink(&id, root.join("current"))?;
    fs::write(release.join("MANIFEST"), manifest.replace(&id, "r-invalid"))?;
    assert!(selected_metadata(temp.path(), &root, &launcher).is_err());
    Ok(())
}

#[test]
fn observed_arguments_are_exact_and_proc_inputs_are_bounded() -> Result<()> {
    let binary = Path::new("/release/agmi");
    let config = Path::new("/account/config.toml");
    assert!(managed_argv(
        b"/release/agmi\0--config\0/account/config.toml\0run\0",
        binary,
        config
    ));
    for argv in [
        b"/release/agmi\0--config\0/other/config.toml\0run\0".as_slice(),
        b"/release/agmi\0--config\0/account/config.toml\0run\0--once\0",
        b"/release/agmi\0--config\0/account/config.toml\0run",
    ] {
        assert!(!managed_argv(argv, binary, config));
    }
    let file = tempfile::NamedTempFile::new()?;
    fs::write(file.path(), vec![0; 16_385])?;
    assert!(bounded_bytes(file.path()).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn observed_start_ticks_handle_parentheses_and_pid_reuse() -> Result<()> {
    let stat = |start| {
        format!(
            "42 (name ) with spaces) S {} {start} 0",
            vec!["0"; 18].join(" ")
        )
    };
    assert_eq!(process_start(stat(123).as_bytes())?, 123);
    assert_ne!(
        process_start(stat(123).as_bytes())?,
        process_start(stat(124).as_bytes())?
    );
    assert!(process_start(b"42 (truncated) S").is_err());
    assert!(super::super::current_start_ticks().is_some());
    Ok(())
}

#[test]
fn process_snapshot_rollover_and_legacy_absence_are_not_matches() {
    let tuple = json!({"runtime_instance":"instance-a","authority_epoch":3,
                "generation":4,"revision":"revision",
                "process":{"runtime_instance":"instance-a","authority_epoch":3,
                    "account_generation":4,"pid":42}});
    let status = json!({"generation":4,"effective_runtime":{
                "revision":"revision","runtime_instance":"instance-a","authority_epoch":3,
                "policy":{"process":tuple["process"]}}});
    assert!(related_runtime_snapshot(&tuple, &status));
    for (field, changed) in [
        ("runtime_instance", json!("instance-b")),
        ("authority_epoch", json!(4)),
        ("generation", json!(5)),
        ("revision", json!("revision-b")),
    ] {
        let mut rollover = tuple.clone();
        rollover[field] = changed;
        assert!(!related_runtime_snapshot(&rollover, &status), "{field}");
    }
    let mut legacy = status.clone();
    legacy["effective_runtime"]["policy"]["process"] = json!({"pid":42});
    assert!(!related_runtime_snapshot(&tuple, &legacy));
    assert!(!related_runtime_snapshot(&json!({}), &json!({})));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn unsupported_process_observation_never_claims_a_match() {
    let observed = super::super::observe_process(Path::new("/unread"), &json!({}));
    assert_eq!(observed.state, "not_assessed");
    assert_eq!(observed.reason, "unsupported_platform");
    assert_eq!(super::super::current_start_ticks(), None);
}

// Fixture writers belong to a dedicated process: unrelated libtest spawns
// must not inherit writable descriptors for executables being staged.
fn run_fixture_in_subprocess(name: &str) -> Result<bool> {
    const SELECTED: &str = "AGMI_INSTALLER_FIXTURE_TEST";
    const RECEIPT: &str = "AGMI_INSTALLER_FIXTURE_RECEIPT";
    if std::env::var(SELECTED).ok().as_deref() == Some(name) {
        let receipt = std::env::var_os(RECEIPT).context("missing fixture entry receipt")?;
        fs::write(receipt, b"x")?;
        return Ok(false);
    }
    // Preserve the fixture group's existing serialization of syncfs-heavy work.
    let _serial = TEST_SERIAL.lock().unwrap();
    let mut receipt = tempfile::NamedTempFile::new()?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(SELECTED, name)
        .env(RECEIPT, receipt.path())
        .output()
        .context("run isolated installer fixture")?;
    ensure!(
        output.status.success(),
        "isolated installer fixture failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // libtest succeeds when an exact filter matches zero cases.
    let mut entered = [0];
    receipt
        .as_file_mut()
        .read_exact(&mut entered)
        .context("isolated installer case did not enter its original body")?;
    ensure!(entered == *b"x", "invalid fixture entry receipt");
    Ok(true)
}

#[test]
fn target_evidence_preserves_future_schema_and_real_restoration() {
    let raw = json!({"stage":"complete","failure_code":"none",
                "compatibility":{"classification":"conversion","migration_required":true,"target_journal_format":5},
                "migration":{"phase":"complete","target_journal_format":5,"participation_resumed":true},
                "restoration":{"status":"restored","runtime":"running","timer":"stopped","pause_state":"unpaused","verified":true,"private":"never-export"}});
    let bounded = installer_evidence(Some(&raw));
    assert_eq!(bounded["compatibility"]["target_journal_format"], 5);
    assert_eq!(bounded["migration"]["target_journal_format"], 5);
    assert_eq!(bounded["migration"]["participation_resumed"], true);
    assert_eq!(bounded["restoration"]["verified"], true);
    assert!(bounded["restoration"].get("private").is_none());
    let invalid = installer_evidence(Some(&json!({"compatibility":{
                "classification":"conversion","target_journal_format":u64::from(u32::MAX) + 1}})));
    assert!(invalid["compatibility"]["target_journal_format"].is_null());
}

#[test]
fn schema_crossing_requires_exact_explicit_stopped_forward_pair() {
    let current = CURRENT_JOURNAL_FORMAT.to_string();
    for installed in ["1", "2", "3", "4", &current, "99"] {
        for candidate in ["1", "2", "3", "4", &current, "99"] {
            for migration_only in [false, true] {
                for stopped in [false, true] {
                    let allowed = if migration_only {
                        matches!(installed, "2" | "3" | "4") && candidate == current && stopped
                    } else {
                        installed == current && candidate == current
                    };
                    assert_eq!(
                        activation_schema(installed, candidate, migration_only, stopped).is_ok(),
                        allowed,
                        "{installed}->{candidate}, migration={migration_only}, stopped={stopped}"
                    );
                }
            }
        }
    }
}

#[test]
fn actual_journal_not_release_pointer_defines_fresh_compatibility() -> Result<()> {
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-journal-policy")?;
    let state = temp.path.join("state");
    fs::create_dir(&state)?;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
    let mut installation = Installation::new(temp.path.clone())?;
    installation.state_dir = Some(state.clone());
    assert!(installation.verify_journal_activation().is_ok());
    let path = state.join("state.sqlite3");
    let db = rusqlite::Connection::open(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    db.execute_batch(
        "CREATE TABLE control(singleton INTEGER PRIMARY KEY, version INTEGER);
                INSERT INTO control VALUES(1,3);",
    )?;
    assert!(installation.verify_journal_activation().is_err());
    installation.migration_only = true;
    assert!(installation.verify_journal_activation().is_ok());
    db.execute("UPDATE control SET version=?1", [CURRENT_JOURNAL_FORMAT])?;
    assert!(installation.verify_journal_activation().is_err());
    installation.migration_only = false;
    assert!(installation.verify_journal_activation().is_ok());
    db.execute_batch(
        "CREATE TABLE capability_migration(singleton INTEGER PRIMARY KEY, phase TEXT);
                INSERT INTO capability_migration VALUES(1,'journal_ready');",
    )?;
    assert!(installation.verify_journal_activation().is_err());
    db.execute("UPDATE capability_migration SET phase='complete'", [])?;
    assert!(installation.verify_journal_activation().is_ok());
    db.execute("UPDATE control SET version=99", [])?;
    for migration_only in [false, true] {
        installation.migration_only = migration_only;
        assert!(installation.verify_journal_activation().is_err());
    }
    Ok(())
}

#[test]
fn committed_internal_migration_survives_independent_postcondition_failure() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let token = format!("agmi.atomic-migration.v1:{}", "a".repeat(64));
    for (observed, phase) in [
        (
            json!({"phase":"complete","token":token,"target_journal_format":4}),
            "complete",
        ),
        (
            json!({"phase":"complete","token":format!("agmi.atomic-migration.v1:{}", "b".repeat(64))}),
            "failed",
        ),
        (
            json!({"phase":"journal_ready","pending":true,"token":token,"target_journal_format":4}),
            "recovery_required",
        ),
    ] {
        let mut installation = Installation::new(temp.path().to_owned())?;
        installation.phase = "migration";
        installation.activation = "loaded_verified";
        installation.service = "unknown";
        installation.failure = "stop_failed";
        installation.migration = json!({"phase":"required","token":token,
                    "release_id":format!("r-{}", "c".repeat(64)),"participation_resumed":false});
        installation.record_migration_failure(Some(observed), None);
        let evidence = installation.evidence(false);
        assert_eq!(evidence["migration"]["phase"], phase);
        assert_eq!(evidence["failure_code"], "stop_failed");
        assert_eq!(evidence["activation"], "loaded_verified");
        assert_eq!(evidence["service"], "unknown");
        assert_eq!(evidence["migration"]["participation_resumed"], false);
    }
    let mut completed = Installation::new(temp.path().to_owned())?;
    completed.migration = json!({"phase":"complete","token":token,"participation_resumed":true});
    completed.record_migration_failure(None, None);
    assert_eq!(completed.evidence(false)["migration"]["phase"], "complete");
    completed.record_migration_failure(
        Some(json!({"phase":"complete","token":token,"target_journal_format":4})),
        None,
    );
    assert_eq!(
        completed.evidence(false)["migration"]["participation_resumed"],
        true
    );
    Ok(())
}

#[test]
fn stopped_migration_refuses_live_descendants_and_unsafe_locations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let group = temp.path().join("unit");
    fs::create_dir(&group)?;
    let events = group.join("cgroup.events");
    fs::write(&events, "populated 1\nfrozen 0\n")?;
    assert!(Installation::verify_empty_cgroup(temp.path(), "/unit").is_err());
    fs::write(&events, "populated 0\nfrozen 0\n")?;
    Installation::verify_empty_cgroup(temp.path(), "/unit")?;
    fs::remove_file(events)?;
    assert!(Installation::verify_empty_cgroup(temp.path(), "/unit").is_err());
    Installation::verify_empty_cgroup(temp.path(), "/already-removed")?;
    for unsafe_path in ["relative", "/../elsewhere"] {
        assert!(Installation::verify_empty_cgroup(temp.path(), unsafe_path).is_err());
    }
    Ok(())
}

#[test]
fn migration_approval_keeps_canonical_token_and_pins_continuation() -> Result<()> {
    let token = format!("agmi.atomic-migration.v1:{}", "a".repeat(64));
    let file = tempfile::NamedTempFile::new()?;
    let approval = json!({"expected_token":token,"accept_risk_change":token});
    fs::write(file.path(), approval.to_string())?;
    let args = vec![
        "activate".into(),
        format!("r-{}", "b".repeat(64)),
        "--migrate".into(),
        "--approval-file".into(),
        file.path().to_str().unwrap().to_owned(),
    ];
    assert_eq!(
        Request::parse(&args)?.expected_token(),
        Some(token.as_str())
    );
    let mut wrong = approval.clone();
    wrong["accept_risk_change"] = json!(format!("agmi.atomic-migration.v1:{}", "c".repeat(64)));
    fs::write(file.path(), wrong.to_string())?;
    assert!(Request::parse(&args).is_err());
    fs::write(file.path(), approval.to_string())?;
    let mut legacy = args;
    legacy.push("--migration-only".into());
    legacy.push("--stopped".into());
    assert!(Request::parse(&legacy).is_err());
    Ok(())
}

#[test]
fn delegated_approval_is_private_and_requires_candidate_support() -> Result<()> {
    let _serial = TEST_SERIAL.lock().unwrap();
    let temp = tempfile::tempdir()?;
    let binary = temp.path().join("candidate");
    let token = format!("agmi.atomic-migration.v1:{}", "c".repeat(64));
    let file = temp.path().join("approval");
    let body = json!({"expected_token":token,"accept_risk_change":token}).to_string();
    write_file(&file, body.as_bytes(), 0o600)?;
    let args = [
        "activate".into(),
        format!("r-{}", "a".repeat(64)),
        "--approval-file".into(),
        file.to_str().unwrap().to_owned(),
    ];
    let request = Request::parse(&args)?;
    for supported in [false, true] {
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = build-info ]; then echo bound_dispute_fence=1; exit; fi\n\
             if [ \"$2\" = --help ]; then echo '{}'; exit; fi\n\
             printf '%s\\n' \"$@\" > {}\n\
             [ \"$5\" = --approval-file ] && cat \"$6\" > {} || exit 1\n\
             echo '{{\"schema\":\"agmi.cli.v1\",\"ok\":true,\"type\":\"update\",\"data\":{{}}}}'\n",
            if supported {
                "--approval-file"
            } else {
                "--expected-token"
            },
            quoted(&temp.path().join("argv")),
            quoted(&temp.path().join("received")),
        );
        fs::write(&binary, script)?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
        let mut started = false;
        let result = incoming(&binary, &request, &mut started);
        if !supported {
            assert_eq!(
                result
                    .unwrap_err()
                    .downcast_ref::<crate::lifecycle::LifecycleError>()
                    .unwrap()
                    .code,
                "update_private_approval_unsupported"
            );
            assert!(!started && !temp.path().join("argv").exists());
            continue;
        }
        result?;
        let argv = fs::read_to_string(temp.path().join("argv"))?;
        assert!(!argv.contains(&token));
        assert!(!argv.contains("--expected-token") && !argv.contains("--accept-risk-change"));
        assert_eq!(fs::read_to_string(temp.path().join("received"))?, body);
    }
    Ok(())
}

#[test]
fn migration_request_is_explicit_and_stopped() {
    let id = format!("r-{}", "a".repeat(64));
    let mut args = vec!["activate".into(), id, "--migration-only".into()];
    assert!(Request::parse(&args).is_err());
    args.push("--stopped".into());
    assert!(Request::parse(&args).unwrap().migration_only);
    args.push("--migration-only".into());
    assert!(Request::parse(&args).is_err());
    let args = vec![
        "stage".into(),
        "/candidate".into(),
        "--sha256".into(),
        "a".repeat(64),
        "--migration-only".into(),
    ];
    assert!(Request::parse(&args).is_err());
    let mut args = args;
    args[0] = "install".into();
    let request = Request::parse(&args).unwrap();
    assert!(request.migration_only && request.stopped);
}

#[test]
fn expected_release_fence_refuses_before_any_cutover() -> Result<()> {
    let home = tempfile::tempdir()?;
    let mut installation = Installation::new(home.path().to_owned())?;
    fs::create_dir_all(&installation.root)?;
    let actual = format!("r-{}", "a".repeat(64));
    let expected = format!("r-{}", "b".repeat(64));
    symlink(&actual, installation.root.join("current"))?;
    let arguments = vec![
        "activate".into(),
        actual.clone(),
        "--expected-release".into(),
        expected,
    ];
    let request = Request::parse(&arguments)?;
    let error = installation.activate(&actual, &request).unwrap_err();
    assert!(error.to_string().contains("selected release changed"));
    assert_eq!(installation.phase, "activation_preflight");
    assert_eq!(installation.activation, "not_started");
    assert!(!installation.stop_on_failure);
    assert_eq!(
        fs::read_link(installation.root.join("current"))?,
        Path::new(&actual)
    );
    for bad in [
        vec![
            "activate".into(),
            actual.clone(),
            "--expected-release".into(),
            "invalid".into(),
        ],
        vec![
            "activate".into(),
            actual.clone(),
            "--expected-release".into(),
            actual.clone(),
            "--expected-release".into(),
            actual,
        ],
    ] {
        assert!(Request::parse(&bad).is_err());
    }
    Ok(())
}

fn quoted(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}
fn candidate(path: &Path, state: &Path, dirty: &str) -> Result<String> {
    let mut manifest = format!(
        "build_format=1\ncommit={}\nsource_dirty={dirty}\njournal_schema={CURRENT_JOURNAL_FORMAT}\nstop_timeout=infinity\n",
        "a".repeat(40)
    );
    for (_, key, template) in UNITS {
        manifest.push_str(&format!(
            "{key}={:x}\n",
            Sha256::digest(template.as_bytes())
        ));
    }
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\nbuild-info) cat <<'MANIFEST'\n{manifest}MANIFEST\n;;\n--config) printf '%s\\n' {};;\n*) exit 91;;\nesac\n",
        quoted(state)
    );
    write_file(path, script.as_bytes(), 0o700)?;
    digest(regular(path)?)
}
fn no_temporary_paths(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let name = entry?.file_name();
        assert!(!name.to_string_lossy().starts_with(".stage."));
        assert!(!name.to_string_lossy().starts_with(".agmi-link."));
    }
    Ok(())
}
#[test]
fn migration_bootstrap_requires_durable_disabled_boot_intent() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::migration_bootstrap_requires_durable_disabled_boot_intent",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-bootstrap-test")?;
    let home = temporary.path.join("home");
    fs::create_dir(&home)?;
    let state = home.join("state-not-created");
    let binary = temporary.path.join("candidate");
    let expected = candidate(&binary, &state, "clean")?;
    let verifier = temporary.path.join("verify");
    write_file(&verifier, b"#!/bin/sh\nexit 0\n", 0o700)?;
    let mut installation = Installation::new(home)?;
    installation.analyze = verifier;
    installation.lock = Some(installation.prepare(true)?);
    let id = installation.stage(&binary, &expected)?;
    let release = installation.root.join(&id);

    let old_binary = fs::read_to_string(&binary)?.replace(
        &format!("journal_schema={CURRENT_JOURNAL_FORMAT}\n"),
        "journal_schema=2\n",
    );
    let old_digest = format!("{:x}", Sha256::digest(old_binary.as_bytes()));
    let old_id = format!("r-{old_digest}");
    let old_release = installation.root.join(&old_id);
    fs::create_dir(&old_release)?;
    write_file(&old_release.join("agmi"), old_binary.as_bytes(), 0o700)?;
    for (unit, _, template) in UNITS {
        write_file(
            &old_release.join(unit),
            template.replace("@AGMI_RELEASE_ID@", &old_id).as_bytes(),
            0o600,
        )?;
    }
    let old_manifest = fs::read_to_string(release.join("MANIFEST"))?
        .replace(
            &format!("journal_schema={CURRENT_JOURNAL_FORMAT}\n"),
            "journal_schema=2\n",
        )
        .replace(&id, &old_id)
        .replace(&expected, &old_digest);
    write_file(
        &old_release.join("MANIFEST"),
        old_manifest.as_bytes(),
        0o600,
    )?;
    write_file(
        &old_release.join("SHA256SUMS"),
        checksums(&old_release)?.as_bytes(),
        0o600,
    )?;
    let current = installation.root.join("current");
    symlink(&old_id, &current)?;
    for (unit, _, _) in UNITS {
        symlink(current.join(unit), installation.units.join(unit))?;
    }
    let mut boot_links = Vec::new();
    for (unit, target) in [
        ("agmi.service", "default.target.wants"),
        ("agmi-health.timer", "timers.target.wants"),
    ] {
        let directory = installation.units.join(target);
        fs::create_dir(&directory)?;
        let link = directory.join(unit);
        symlink(installation.units.join(unit), &link)?;
        boot_links.push(link);
    }
    for (unit, _, _) in UNITS {
        fs::write(temporary.path.join(format!("manager-{unit}")), "loaded\n")?;
    }
    let control = temporary.path.join("systemctl");
    write_file(
        &control,
        format!(
            r#"#!/bin/sh
root={}
units="$root/home/.config/systemd/user"
current="$root/home/.local/share/agmi/releases/current"
[ "$1" = --user ] || exit 94
shift
case "$1" in
show)
  case "$3" in
  --property=LoadState) cat "$root/manager-$2";;
  --property=ActiveState) printf 'inactive\n';;
  --property=FragmentPath) printf '%s/%s\n' "$units" "$2";;
  --property=MainPID) printf '0\n';;
  --property=DropInPaths) printf '\n';;
  --property=TimeoutStopUSec) printf 'infinity\n';;
  --property=Description) printf 'fixture [release=%s]\n' "$(readlink "$current")";;
  --property=UnitFileState)
    if [ -L "$units/default.target.wants/$2" ] || [ -L "$units/timers.target.wants/$2" ]; then
      printf 'enabled\n'
    else
      printf 'linked\n'
    fi;;
  *) exit 95;;
  esac;;
disable)
  [ ! -e "$root/refuse-disable" ] || exit 0
  shift
  no_reload=0
  for unit in "$@"; do
    case "$unit" in
      --no-reload) no_reload=1; continue;;
      --*) continue;;
    esac
    rm -f "$units/$unit" "$units/default.target.wants/$unit" "$units/timers.target.wants/$unit"
    if [ "$no_reload" = 0 ]; then
      printf 'not-found\n' > "$root/manager-$unit"
    fi
    [ ! -e "$root/partial-disable" ] || exit 1
  done
  if [ -e "$root/replace-definition" ]; then
    ln -s "$root/operator-owned.service" "$units/agmi.service"
    [ ! -e "$root/replace-fails" ] || exit 1
  fi
  if [ -e "$root/break-definitions" ]; then
    mv "$units" "$units.saved"
    : > "$units"
    exit 1
  fi
  if [ -e "$root/cancel-disable" ]; then
    kill -TERM "$PPID"
    exit 1
  fi;;
daemon-reload)
  [ ! -e "$root/fail-reload" ] || exit 1
  if [ -e "$root/replace-on-reload" ]; then
    rm -f "$units/agmi.service"
    ln -s "$root/operator-owned.service" "$units/agmi.service"
  fi
  for unit in agmi.service agmi-health.service agmi-health.timer; do
    if [ -f "$units/$unit" ]; then
      printf 'loaded\n' > "$root/manager-$unit"
    else
      printf 'not-found\n' > "$root/manager-$unit"
    fi
  done;;
stop) exit 0;;
*) exit 96;;
esac
"#,
            quoted(&temporary.path)
        )
        .as_bytes(),
        0o700,
    )?;
    installation.systemctl = control;
    installation.migration_only = true;
    let request = Request {
        action: "activate",
        target: &id,
        digest: None,
        expected_release: None,
        stopped: true,
        migration_only: true,
        migrate: false,
        proposal: None,
        approval: None,
        force: false,
        drain_seconds: None,
    };
    let refusal = temporary.path.join("refuse-disable");
    fs::write(&refusal, [])?;
    assert!(installation.activate(&id, &request).is_err());
    assert_eq!(fs::read_link(&current)?, Path::new(&old_id));
    assert!(boot_links.iter().all(|path| path.is_symlink()));

    fs::remove_file(refusal)?;
    // Failed legacy backup must precede any boot-intent mutation.
    let launcher = installation.bin.join("agmi");
    fs::remove_file(&launcher)?;
    fs::create_dir(&launcher)?;
    assert!(installation.activate(&id, &request).is_err());
    assert_eq!(fs::read_link(&current)?, Path::new(&old_id));
    assert!(boot_links.iter().all(|path| path.is_symlink()));
    fs::remove_dir(&launcher)?;
    symlink(current.join("agmi"), &launcher)?;

    // A manager may remove definitions before reporting failure.
    let partial = temporary.path.join("partial-disable");
    fs::write(&partial, [])?;
    assert!(installation.activate(&id, &request).is_err());
    assert_eq!(fs::read_link(&current)?, Path::new(&old_id));
    for (unit, _, _) in UNITS {
        let definition = installation.units.join(unit);
        assert_eq!(fs::read_link(&definition)?, current.join(unit));
        assert!(definition.is_file());
        assert_eq!(installation.property(unit, "LoadState", false)?, "loaded");
    }
    assert!(!boot_links[0].is_symlink());
    assert!(boot_links[1].is_symlink());
    fs::remove_file(&partial)?;

    // One definition uses a relative target. Disable snapshots must preserve
    // its exact bytes through restore instead of canonicalizing them.
    let relative_unit = "agmi-health.timer";
    let relative_target = {
        let mut target = PathBuf::new();
        for _ in installation
            .units
            .strip_prefix(&installation.home)?
            .components()
        {
            target.push("..");
        }
        target.push(current.strip_prefix(&installation.home)?);
        target.push(relative_unit);
        target
    };
    fs::remove_file(installation.units.join(relative_unit))?;
    symlink(&relative_target, installation.units.join(relative_unit))?;
    let expected_definition = |unit: &str| -> PathBuf {
        if unit == relative_unit {
            relative_target.clone()
        } else {
            current.join(unit)
        }
    };
    installation.service("disable", None)?;
    assert_eq!(
        fs::read_link(installation.units.join(relative_unit))?,
        relative_target
    );
    assert!(installation.units.join(relative_unit).is_file());
    assert_eq!(
        installation.evidence(false)["bootstrap_recovery"]["definitions_restored"],
        true
    );

    let replacement = temporary.path.join("operator-owned.service");
    fs::write(&replacement, "operator-owned definition")?;
    for (marker, disable_fails) in [
        ("replace-definition", false),
        ("replace-definition", true),
        ("replace-on-reload", false),
    ] {
        let marker = temporary.path.join(marker);
        let failed = temporary.path.join("replace-fails");
        fs::write(&marker, [])?;
        if disable_fails {
            fs::write(&failed, [])?;
        }
        assert!(installation.service("disable", None).is_err());
        assert_eq!(fs::read_link(&current)?, Path::new(&old_id));
        let evidence = installation.evidence(false);
        assert_eq!(evidence["failure_code"], "bootstrap_recovery_failed");
        assert_eq!(
            evidence["bootstrap_recovery"]["disable_command_succeeded"],
            !disable_fails
        );
        assert_eq!(
            evidence["bootstrap_recovery"]["definitions_restored"],
            false
        );
        assert_eq!(
            fs::read_link(installation.units.join("agmi.service"))?,
            replacement
        );
        for unit in ["agmi-health.service", "agmi-health.timer"] {
            assert_eq!(
                fs::read_link(installation.units.join(unit))?,
                expected_definition(unit)
            );
        }
        fs::remove_file(marker)?;
        if disable_fails {
            fs::remove_file(failed)?;
        }
        fs::remove_file(installation.units.join("agmi.service"))?;
        symlink(
            current.join("agmi.service"),
            installation.units.join("agmi.service"),
        )?;
    }

    for disable_fails in [false, true] {
        let reload_failure = temporary.path.join("fail-reload");
        fs::write(&reload_failure, [])?;
        if disable_fails {
            fs::write(&partial, [])?;
        }
        let result = installation.activate(&id, &request);
        fs::remove_file(reload_failure)?;
        if disable_fails {
            fs::remove_file(&partial)?;
        }
        assert!(result.is_err());
        assert_eq!(fs::read_link(&current)?, Path::new(&old_id));
        let evidence = installation.evidence(false);
        assert_eq!(evidence["failure_code"], "bootstrap_recovery_failed");
        assert_eq!(
            evidence["bootstrap_recovery"],
            json!({
                "disable_command_succeeded": !disable_fails,
                "definitions_restored": true,
                "manager_reload_succeeded": false
            })
        );
        assert_eq!(
            installation.property("agmi.service", "LoadState", false)?,
            "loaded"
        );
        assert!(installation.units.join("agmi.service").is_file());
    }

    let broken_definitions = temporary.path.join("break-definitions");
    fs::write(&broken_definitions, [])?;
    let result = installation.activate(&id, &request);
    fs::remove_file(broken_definitions)?;
    fs::remove_file(&installation.units)?;
    fs::rename(
        installation.units.with_file_name("user.saved"),
        &installation.units,
    )?;
    assert!(result.is_err());
    assert_eq!(fs::read_link(&current)?, Path::new(&old_id));
    let evidence = installation.evidence(false);
    assert_eq!(evidence["failure_code"], "bootstrap_recovery_failed");
    assert_eq!(
        evidence["bootstrap_recovery"],
        json!({
            "disable_command_succeeded": false,
            "definitions_restored": false,
            "manager_reload_succeeded": true
        })
    );
    assert_eq!(
        installation.property("agmi.service", "LoadState", false)?,
        "not-found"
    );

    let cancellation = temporary.path.join("cancel-disable");
    fs::write(&cancellation, [])?;
    let result = installation.activate(&id, &request);
    let cancelled = CANCELLED.swap(0, Ordering::Relaxed);
    fs::remove_file(cancellation)?;
    assert!(result.is_err());
    assert_ne!(cancelled, 0);
    assert_eq!(fs::read_link(&current)?, Path::new(&old_id));
    for (unit, _, _) in UNITS {
        assert!(installation.units.join(unit).is_file());
        assert_eq!(installation.property(unit, "LoadState", false)?, "loaded");
    }

    installation.activate(&id, &request)?;
    assert_eq!(fs::read_link(&current)?, Path::new(&id));
    assert_eq!(installation.service, "stopped");
    assert_eq!(installation.activation, "loaded_verified");
    drop(installation);
    assert!(boot_links.iter().all(|path| !path.is_symlink()));
    assert!(!state.exists());
    Ok(())
}

/// Native staging/cutover coverage on both Darwin and Linux. Only the
/// external systemd boundary is replaced; real hashes, private copies,
/// manifest validation, publication, fsync and RAII run unchanged.
#[test]
fn filesystem_publication_and_failure_boundaries() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::filesystem_publication_and_failure_boundaries",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let mut temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-native-installer-test")?;
    let home = temporary.path.join("home");
    fs::create_dir(&home)?;
    assert!(Installation::new(home.clone())?.account_context().is_err());
    Installation::new(crate::store::account_home()?)?.account_context()?;
    let private_input = home.join("private-input");
    write_file(&private_input, b"credential and journal sentinel", 0o600)?;
    let state = home.join("state-not-created");
    let binary = temporary.path.join("candidate");
    let expected = candidate(&binary, &state, "clean")?;
    let verifier = temporary.path.join("verify");
    let verified = temporary.path.join("verified");
    write_file(&verifier, format!("#!/bin/sh\n[ \"$1\" = --user ] && [ \"$2\" = verify ] || exit 92\nshift 2\nfor file in \"$@\"; do [ -f \"$file\" ] || exit 93; done\nprintf '%s\\n' \"$@\" > {}\n", quoted(&verified)).as_bytes(), 0o700)?;
    let mut installation = Installation::new(home.clone())?;
    installation.analyze = verifier.clone();
    installation.systemctl = temporary.path.join("must-not-contact-a-manager");
    installation.lock = Some(installation.prepare(false)?);
    assert!(installation.root.join(".install-lock").is_file());
    let busy = InstallLock::acquire(&installation.root)
        .err()
        .context("lock unexpectedly shared")?;
    assert_eq!(
        busy.downcast_ref::<InstallerError>().unwrap().evidence["failure_code"],
        "update_in_progress"
    );
    let id = installation.stage(&binary, &expected)?;
    let release = installation.root.join(&id);
    assert_eq!(installation.staging, "complete");
    assert_eq!(
        fs::read_to_string(release.join("SHA256SUMS"))?,
        checksums(&release)?
    );
    assert_eq!(digest(regular(&release.join("agmi"))?)?, expected);
    for (unit, _, template) in UNITS {
        assert_eq!(
            fs::read_to_string(release.join(unit))?,
            template.replace("@AGMI_RELEASE_ID@", &id)
        );
        assert_eq!(
            fs::metadata(release.join(unit))?.permissions().mode() & 0o777,
            0o644
        );
    }
    assert!(
        fs::read_to_string(&verified)?
            .lines()
            .all(|line| Path::new(line).starts_with(&release))
    );
    assert!(!exists(&installation.root.join("current"))?);
    assert!(!exists(&installation.bin)?);
    assert!(!exists(&installation.units)?);
    assert!(!state.exists());
    assert_eq!(
        fs::read(&private_input)?,
        b"credential and journal sentinel"
    );
    assert_eq!(installation.stage(&binary, &expected)?, id);
    no_temporary_paths(&installation.root)?;

    // A recomputed mutable checksum cannot authorize a changed unit.
    let timer = release.join("agmi-health.timer");
    let original_timer = fs::read(&timer)?;
    fs::write(&timer, b"[Timer]\nOnUnitActiveSec=1\n")?;
    fs::write(release.join("SHA256SUMS"), checksums(&release)?)?;
    assert!(validate_release(&release, &id).is_err());
    fs::write(&timer, original_timer)?;
    fs::write(release.join("SHA256SUMS"), checksums(&release)?)?;
    validate_release(&release, &id)?;

    // A failed unit check retains the complete published set, but it is
    // neither selected nor silently considered verified.
    let rejected = temporary.path.join("reject-verifier");
    write_file(&rejected, b"#!/bin/sh\nexit 1\n", 0o700)?;
    installation.analyze = rejected;
    let second = temporary.path.join("second-candidate");
    let second_hash = candidate(&second, &state, "dirty")?;
    assert!(installation.stage(&second, &second_hash).is_err());
    assert_eq!(installation.staging, "published");
    assert_eq!(installation.failure, "unit_invalid");
    let second_release = installation.root.join(format!("r-{second_hash}"));
    validate_release(&second_release, &format!("r-{second_hash}"))?;
    assert!(!exists(&installation.root.join("current"))?);
    no_temporary_paths(&installation.root)?;
    installation.analyze = verifier;

    // Bad identity and state containment fail before any publication.
    let invalid = temporary.path.join("unknown-build");
    let invalid_hash = candidate(&invalid, &state, "unknown")?;
    assert!(installation.stage(&invalid, &invalid_hash).is_err());
    assert!(!installation.root.join(format!("r-{invalid_hash}")).exists());
    no_temporary_paths(&installation.root)?;
    let state_alias = home.join("state-alias");
    symlink(&installation.root, &state_alias)?;
    let overlapping = temporary.path.join("overlapping-state");
    let overlapping_hash = candidate(&overlapping, &state_alias.join("missing/journal"), "clean")?;
    assert!(installation.stage(&overlapping, &overlapping_hash).is_err());
    assert_eq!(installation.failure, "configuration_invalid");
    assert!(
        !installation
            .root
            .join(format!("r-{overlapping_hash}"))
            .exists()
    );
    no_temporary_paths(&installation.root)?;

    // Changed bytes and symlink candidates never reach executable use.
    let copied = temporary.path.join("private-copy");
    let mismatch = copy_candidate(&second, &copied, &expected, &mut temporary).unwrap_err();
    assert_eq!(
        mismatch.downcast_ref::<InstallerError>().unwrap().evidence["failure_code"],
        "digest_mismatch"
    );
    let linked = temporary.path.join("linked-candidate");
    symlink(&binary, &linked)?;
    assert!(
        copy_candidate(
            &linked,
            &temporary.path.join("linked-copy"),
            &expected,
            &mut temporary
        )
        .is_err()
    );
    let mut space_output = String::new();
    let reserve = Installation::space_at(&home, u64::MAX, "test", &mut space_output).unwrap_err();
    assert_eq!(
        reserve.downcast_ref::<InstallerError>().unwrap().evidence["failure_code"],
        "insufficient_space"
    );

    // Fail after the single pointer switch. Drop must stop every unit
    // even under cancellation, while it still owns the installation lock;
    // it must never restore the old pointer or touch private inputs.
    drop(installation.lock.take());
    installation.lock = Some(installation.prepare(true)?);
    let events = temporary.path.join("systemd-events");
    let control = temporary.path.join("systemctl-fixture");
    let lock_path = installation.root.join(".install-lock");
    let active_state = temporary.path.join("active-state");
    let unit_paths = temporary.path.join("unit-paths");
    let fragment_root = temporary.path.join("fragment-root");
    fs::write(
        &fragment_root,
        installation.units.to_string_lossy().as_bytes(),
    )?;
    fs::write(&active_state, "inactive\n")?;
    fs::write(&unit_paths, "/another/home/.config/systemd/user\n")?;
    write_file(
        &control,
        format!(
            r#"#!/bin/sh
[ -f {} ] || exit 94
printf '%s\n' "$*" >> {}
shift
case "$1" in
show)
  if [ "$2" = --property=UnitPath ]; then cat {}; exit; fi
  case "$3" in
  --property=LoadState) printf 'loaded\n';;
  --property=ActiveState) cat {};;
  --property=FragmentPath) printf '%s/%s\n' "$(cat {})" "$2";;
  --property=MainPID) printf '0\n';;
  *) exit 95;;
  esac;;
stop) exit 0;;
daemon-reload) exit 1;;
*) exit 96;;
esac
"#,
            quoted(&lock_path),
            quoted(&events),
            quoted(&unit_paths),
            quoted(&active_state),
            quoted(&fragment_root)
        )
        .as_bytes(),
        0o700,
    )?;
    installation.systemctl = control;
    assert!(installation.manager_context().is_err());
    assert!(!fs::read_to_string(&events)?.contains("--user stop "));
    fs::write(&unit_paths, installation.units.to_string_lossy().as_bytes())?;
    for (unit, _, _) in UNITS {
        symlink(release.join(unit), installation.units.join(unit))?;
    }
    fs::write(temporary.path.join("agmi.service"), "foreign unit")?;
    fs::write(&fragment_root, temporary.path.to_string_lossy().as_bytes())?;
    assert!(installation.manager_context().is_err());
    assert!(!fs::read_to_string(&events)?.contains("--user stop "));
    fs::write(
        &fragment_root,
        installation.units.to_string_lossy().as_bytes(),
    )?;
    installation.manager_context()?;
    for (state, expected) in [
        ("active", true),
        ("reloading", true),
        ("inactive", false),
        ("failed", false),
    ] {
        fs::write(&active_state, state)?;
        assert_eq!(installation.active("agmi.service")?, expected);
    }
    let request = Request {
        action: "activate",
        target: &id,
        digest: None,
        expected_release: None,
        stopped: true,
        migration_only: false,
        migrate: false,
        proposal: None,
        approval: None,
        force: false,
        drain_seconds: None,
    };
    fs::write(&active_state, "activating")?;
    assert!(installation.activate(&id, &request).is_err());
    assert_eq!(installation.failure, "service_state_unavailable");
    assert!(!installation.stop_on_failure);
    assert!(!fs::read_to_string(&events)?.contains("--user stop "));
    fs::write(&active_state, "inactive")?;
    assert!(installation.activate(&id, &request).is_err());
    assert_eq!(installation.phase, "reloading");
    assert_eq!(installation.activation, "selected");
    assert!(installation.stop_on_failure);
    let root = installation.root.clone();
    let bin = installation.bin.clone();
    let units = installation.units.clone();
    CANCELLED.store(libc::SIGTERM, Ordering::Relaxed);
    drop(installation);
    CANCELLED.store(0, Ordering::Relaxed);
    assert_eq!(fs::read_link(root.join("current"))?, Path::new(&id));
    assert_eq!(fs::read_link(bin.join("agmi"))?, root.join("current/agmi"));
    assert!(events.exists());
    let events = fs::read_to_string(events)?;
    assert_eq!(events.matches("--user stop ").count(), 6, "{events}");
    assert!(root.join(".install-lock").is_file());
    assert!(release.is_dir() && second_release.is_dir());
    assert!(!state.exists());
    assert_eq!(
        fs::read(&private_input)?,
        b"credential and journal sentinel"
    );
    no_temporary_paths(&root)?;
    no_temporary_paths(&bin)?;
    no_temporary_paths(&units)?;

    // Pre-feature directory leases are a separate explicit recovery boundary.
    fs::remove_file(root.join(".install-lock"))?;
    fs::create_dir(root.join(".install-lock"))?;
    assert!(InstallLock::acquire(&root).is_err());
    assert!(root.join(".install-lock").is_dir());
    Ok(())
}
fn repair_fixture(directory: &Path) -> Result<Installation> {
    let home = directory.join("home");
    fs::create_dir(&home)?;
    let mut installation = Installation::new(home)?;
    installation.lock = Some(installation.prepare(true)?);
    fs::create_dir_all(installation.config.parent().unwrap())?;
    let repair_state = directory.join("repair-state");
    fs::create_dir_all(&repair_state)?;
    fs::set_permissions(&repair_state, fs::Permissions::from_mode(0o700))?;
    let repair_cred = directory.join("repair-key");
    write_file(&repair_cred, b"pk_test_repair_key_12345\n", 0o600)?;
    let mut cfg = crate::config::Config {
        state_dir: repair_state,
        ..Default::default()
    };
    cfg.network.chain = format!(
        "repair-fixture-{}-{}",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    cfg.network.address = format!("poa1{}", "1".repeat(32));
    cfg.network.base_url = "http://127.0.0.1:9".to_owned();
    cfg.network.credential_file = repair_cred;
    let repair_config = format!("# private sentinel\n{}", toml::to_string(&cfg)?);
    write_file(&installation.config, repair_config.as_bytes(), 0o600)?;
    let binary = directory.join("candidate");
    let expected = candidate(&binary, &directory.join("state"), "clean")?;
    let verifier = directory.join("verify");
    write_file(&verifier, b"#!/bin/sh\nexit 0\n", 0o700)?;
    installation.analyze = verifier;
    let id = installation.stage(&binary, &expected)?;
    symlink(&id, installation.root.join("current"))?;
    symlink(
        installation.root.join("current/agmi"),
        installation.bin.join("agmi"),
    )?;
    for (unit, _, _) in UNITS {
        symlink(
            installation.root.join("current").join(unit),
            installation.units.join(unit),
        )?;
    }
    installation.proc_root = directory.join("proc");
    let process = installation.proc_root.join("42");
    fs::create_dir_all(&process)?;
    let executable = installation.root.join(&id).join("agmi");
    symlink(&executable, process.join("exe"))?;
    let mut command = Vec::new();
    for argument in [
        executable.as_os_str().as_bytes(),
        b"--config",
        installation.config.as_os_str().as_bytes(),
        b"run",
    ] {
        command.extend_from_slice(argument);
        command.push(0);
    }
    fs::write(process.join("cmdline"), command)?;
    fs::write(directory.join("runtime"), "active")?;
    fs::write(directory.join("timer"), "active")?;
    fs::write(directory.join("dropins"), "")?;
    fs::write(directory.join("job"), "0")?;
    fs::write(
        directory.join("fragment"),
        installation.units.as_os_str().as_bytes(),
    )?;
    fs::write(directory.join("events"), "")?;
    installation.systemctl = directory.join("systemctl");
    write_file(
        &installation.systemctl,
        format!(
            r#"#!/bin/sh
root={}
units={}
id={}
[ -f {} ] || exit 94
printf '%s\n' "$*" >> "$root/events"
[ "$1" = --user ] || exit 95
shift
case "$1" in
show)
  if [ "$2" = --property=UnitPath ]; then printf '%s\n' "$units"; exit; fi
  case "$3" in
    --property=LoadState) printf 'loaded\n';;
    --property=FragmentPath) printf '%s/%s\n' "$(cat "$root/fragment")" "$2";;
    --property=Description) printf 'fixture [release=%s]\n' "$id";;
    --property=DropInPaths) cat "$root/dropins";;
    --property=TimeoutStopUSec) printf 'infinity\n';;
    --property=NeedDaemonReload) printf 'no\n';;
    --property=ActiveState)
      case "$2" in
        agmi.service) cat "$root/runtime";;
        agmi-health.timer) cat "$root/timer";;
        *) printf 'inactive\n';;
      esac;;
    --property=SubState) printf 'running\n';;
    --property=Job) cat "$root/job";;
    --property=ControlPID) printf '0\n';;
    --property=MainPID)
      if [ "$(cat "$root/runtime")" = active ]; then printf '42\n'; else printf '0\n'; fi;;
    --property=UnitFileState)
      case "$2" in
        agmi.service) printf 'disabled\n';;
        agmi-health.timer) printf 'enabled\n';;
        *) printf 'static\n';;
      esac;;
    *) exit 96;;
  esac;;
stop)
  [ "$2" = agmi.service ] || exit 97
  [ ! -f "$root/stop-stays-active" ] || exit 1
  printf 'inactive' > "$root/runtime"
  [ ! -f "$root/stop-fails" ];;
start)
  [ "$2" = agmi.service ] || exit 98
  [ ! -f "$root/start-fails" ] || exit 1
  printf 'active' > "$root/runtime";;
*) exit 99;;
esac
"#,
            quoted(directory),
            quoted(&installation.units),
            quoted(Path::new(&id)),
            quoted(&installation.root.join(".install-lock")),
        )
        .as_bytes(),
        0o700,
    )?;
    Ok(installation)
}

fn repair_report() -> Value {
    json!({"repairs":{"applied":1,"failure":null}})
}

fn repair_controls(directory: &Path) -> Result<Vec<String>> {
    Ok(fs::read_to_string(directory.join("events"))?
        .lines()
        .filter(|line| !line.starts_with("--user show "))
        .map(str::to_owned)
        .collect())
}

#[test]
fn repair_restores_active_intent_after_actions_errors_and_cancellation() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::repair_restores_active_intent_after_actions_errors_and_cancellation",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-repair-test")?;
    let directory = &temporary.path;
    let installation = repair_fixture(directory)?;
    let report = installation.repair_runtime(|| {
        assert_eq!(fs::read_to_string(directory.join("runtime"))?, "inactive");
        assert!(InstallLock::acquire(&installation.root).is_err());
        Ok(repair_report())
    })?;
    assert_eq!(report["repairs"]["applied"], 1);
    assert_eq!(report["repairs"]["restoration"]["verified"], true);
    assert_eq!(report["repairs"]["restoration"]["runtime"], "restored");
    assert_eq!(report["repairs"]["restoration"]["prior_runtime"], "active");
    assert_eq!(
        repair_controls(directory)?,
        ["--user stop agmi.service", "--user start agmi.service"]
    );
    assert_eq!(fs::read_to_string(directory.join("timer"))?, "active");
    assert!(
        fs::read_to_string(&installation.config)?.contains("# private sentinel\n"),
        "repair_runtime must never mutate config.toml"
    );

    fs::write(directory.join("events"), "")?;
    let error = installation
        .repair_runtime(|| {
            Err(crate::lifecycle::LifecycleError {
                code: "account_locked",
                message: "sanitized action refusal",
            }
            .into())
        })
        .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<crate::lifecycle::LifecycleError>()
            .unwrap()
            .code,
        "account_locked"
    );
    let evidence = error.downcast_ref::<RepairRuntimeError>().unwrap();
    assert_eq!(evidence.code, "repair_action_failed");
    assert_eq!(evidence.restoration["verified"], true);
    assert_eq!(fs::read_to_string(directory.join("runtime"))?, "active");
    assert_eq!(
        repair_controls(directory)?,
        ["--user stop agmi.service", "--user start agmi.service"]
    );

    fs::write(directory.join("events"), "")?;
    let interrupted = installation.repair_runtime(|| {
        CANCELLED.store(libc::SIGTERM, Ordering::Relaxed);
        Ok(repair_report())
    });
    CANCELLED.store(0, Ordering::Relaxed);
    let error = interrupted.unwrap_err();
    let evidence = error.downcast_ref::<RepairRuntimeError>().unwrap();
    assert_eq!(evidence.code, "repair_interrupted");
    assert_eq!(evidence.restoration["verified"], true);
    assert_eq!(evidence.report.as_ref().unwrap()["repairs"]["applied"], 1);
    assert_eq!(fs::read_to_string(directory.join("runtime"))?, "active");
    assert_eq!(
        repair_controls(directory)?,
        ["--user stop agmi.service", "--user start agmi.service"]
    );

    // Stopped and failed intent stays stopped; the paused configuration
    // and even an inactive health timer remain byte-for-byte unchanged.
    fs::write(directory.join("timer"), "inactive")?;
    for state in ["inactive", "failed"] {
        fs::write(directory.join("events"), "")?;
        fs::write(directory.join("runtime"), state)?;
        let report = installation.repair_runtime(|| Ok(repair_report()))?;
        assert_eq!(report["repairs"]["restoration"]["runtime"], "unchanged");
        assert_eq!(report["repairs"]["restoration"]["prior_runtime"], state);
        assert_eq!(report["repairs"]["restoration"]["manager_action"], "none");
        assert_eq!(report["repairs"]["restoration"]["verified"], true);
        assert_eq!(fs::read_to_string(directory.join("runtime"))?, state);
        assert!(repair_controls(directory)?.is_empty());
    }
    assert_eq!(fs::read_to_string(directory.join("timer"))?, "inactive");
    assert!(
        fs::read_to_string(&installation.config)?.contains("# private sentinel\n"),
        "repair_runtime must never mutate config.toml"
    );
    Ok(())
}

#[test]
fn repair_stop_and_restore_failures_never_hide_completed_actions() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::repair_stop_and_restore_failures_never_hide_completed_actions",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-repair-failure-test")?;
    let directory = &temporary.path;
    let installation = repair_fixture(directory)?;
    for (flag, controls) in [
        (
            "stop-fails",
            vec!["--user stop agmi.service", "--user start agmi.service"],
        ),
        ("stop-stays-active", vec!["--user stop agmi.service"]),
    ] {
        fs::write(directory.join("events"), "")?;
        fs::write(directory.join(flag), "")?;
        let error = installation
            .repair_runtime(|| panic!("failed stop ran repair"))
            .unwrap_err();
        let evidence = error.downcast_ref::<RepairRuntimeError>().unwrap();
        assert_eq!(evidence.code, "repair_runtime_stop_failed");
        assert_eq!(evidence.restoration["verified"], true);
        assert_eq!(repair_controls(directory)?, controls);
        assert_eq!(fs::read_to_string(directory.join("runtime"))?, "active");
        fs::remove_file(directory.join(flag))?;
    }
    fs::write(directory.join("start-fails"), "")?;
    for action_fails in [false, true] {
        fs::write(directory.join("runtime"), "active")?;
        fs::write(directory.join("events"), "")?;
        let error = installation
            .repair_runtime(|| {
                if action_fails {
                    anyhow::bail!("private callback failure not for presentation");
                }
                Ok(repair_report())
            })
            .unwrap_err();
        let evidence = error.downcast_ref::<RepairRuntimeError>().unwrap();
        assert_eq!(evidence.code, "repair_runtime_restore_failed");
        assert_eq!(evidence.restoration["verified"], false);
        assert_eq!(evidence.restoration["failure_code"], "restoration_failed");
        assert_eq!(evidence.report.is_none(), action_fails);
        if let Some(report) = &evidence.report {
            assert_eq!(report["repairs"]["applied"], 1);
            assert_eq!(report["repairs"]["restoration"]["verified"], false);
        }
        assert!(!error.to_string().contains("private"));
        assert!(!evidence.restoration.to_string().contains("private"));
        assert_eq!(fs::read_to_string(directory.join("runtime"))?, "inactive");
        assert_eq!(
            repair_controls(directory)?,
            ["--user stop agmi.service", "--user start agmi.service"]
        );
    }
    fs::remove_file(directory.join("start-fails"))?;

    // A successful start is insufficient: the actual process must use
    // the selected binary and canonical config before success is claimed.
    fs::write(directory.join("runtime"), "active")?;
    let error = installation
        .repair_runtime(|| {
            fs::write(
                installation.proc_root.join("42/cmdline"),
                b"other\0--config\0private\0run\0",
            )?;
            Ok(repair_report())
        })
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<RepairRuntimeError>().unwrap().code,
        "repair_runtime_restore_failed"
    );
    assert_eq!(
        error
            .downcast_ref::<RepairRuntimeError>()
            .unwrap()
            .restoration["verified"],
        false
    );
    Ok(())
}

#[test]
fn repair_refuses_unvalidated_installations_before_manager_actions() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::repair_refuses_unvalidated_installations_before_manager_actions",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-repair-preflight-test")?;
    let directory = &temporary.path;
    let installation = repair_fixture(directory).context("prepare repair preflight fixture")?;
    let refused = || -> Result<()> {
        fs::write(directory.join("events"), "")?;
        let error = installation
            .repair_runtime(|| panic!("unvalidated installation ran repair"))
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<RepairRuntimeError>().unwrap().code,
            "repair_runtime_unavailable"
        );
        assert_eq!(
            error
                .downcast_ref::<RepairRuntimeError>()
                .unwrap()
                .restoration["manager_action"],
            "none"
        );
        assert!(repair_controls(directory)?.is_empty());
        Ok(())
    };
    for state in ["activating", "deactivating", "reloading"] {
        fs::write(directory.join("runtime"), state)?;
        refused()?;
    }
    fs::write(directory.join("runtime"), "active")?;
    fs::write(directory.join("job"), "12")?;
    refused()?;
    fs::write(directory.join("job"), "0")?;
    fs::write(directory.join("dropins"), "/private/unsupported-override")?;
    refused()?;
    fs::write(directory.join("dropins"), "")?;
    fs::write(directory.join("fragment"), directory.as_os_str().as_bytes())?;
    refused()?;
    fs::write(
        directory.join("fragment"),
        installation.units.as_os_str().as_bytes(),
    )?;
    let override_path = installation.units.join("agmi.service.d");
    fs::create_dir(&override_path)?;
    refused()?;
    fs::remove_dir(override_path)?;
    fs::set_permissions(&installation.config, fs::Permissions::from_mode(0o666))?;
    refused()?;
    fs::set_permissions(&installation.config, fs::Permissions::from_mode(0o600))?;

    let command_path = installation.proc_root.join("42/cmdline");
    let command = fs::read(&command_path)?;
    fs::write(&command_path, b"other\0--config\0different-config\0run\0")?;
    refused()?;
    fs::write(&command_path, command)?;
    let id = fs::read_link(installation.root.join("current"))?;
    let release = installation.root.join(&id);
    let unit = release.join("agmi.service");
    let template = fs::read(&unit)?;
    fs::write(&unit, b"[Service]\nExecStart=/unrelated/runtime\n")?;
    fs::write(release.join("SHA256SUMS"), checksums(&release)?)?;
    refused()?;
    fs::write(&unit, template)?;
    fs::write(release.join("SHA256SUMS"), checksums(&release)?)?;
    replace_link(
        Path::new("not-a-release"),
        &installation.root.join("current"),
    )?;
    refused()?;
    replace_link(&id, &installation.root.join("current"))?;
    assert_eq!(
        installation
            .repair_runtime(|| Ok(repair_report()))
            .context("repair validated installation after refusal cases")?["repairs"]["restoration"]
            ["verified"],
        true
    );
    Ok(())
}

#[test]
fn initial_adoption_reprepares_exact_approval_and_recovers_cancelled_commit() -> Result<()> {
    for complete in [false, true] {
        let fixture = migration::Fixture::new(Some(1));
        let home = fixture.path.parent().unwrap();
        let mut installation = Installation::new(home.to_owned())?;
        installation.config = fixture.path.clone();
        let source = migration::inspect_upgrade(&fixture.path)?;
        installation.root = source.state_dir.join("releases");
        fs::create_dir(&installation.root)?;
        fs::set_permissions(&installation.root, fs::Permissions::from_mode(0o700))?;
        installation.lock = Some(update_state::Lease::acquire(&installation.root)?);
        let target = format!("r-{}", "a".repeat(64));
        let record = Record {
            header: Header {
                format: 1,
                protocol: 1,
                nonce: "1".repeat(64),
                root: fs::canonicalize(&installation.root)?,
                config: fs::canonicalize(&fixture.path)?,
                source: format!("r-{}", "b".repeat(64)),
                target: target.clone(),
                digest: "a".repeat(64),
                embedded_sha256: "d".repeat(64),
                payload_format: 1,
            },
            cancelled: false,
            payload: json!({
                "phase":"converting","conversion":true,"authorization":"explicit",
                "database_id":null,"dispatch_sequence":null,"generation":source.generation,
                "paused":source.paused,"inputs":upgrade_inputs(&fixture.path)?,"token":null,
                "decision":false,"runtime":false,"timer":false,"explicit_maintenance":false,
                "pause_pending":false,"original_pause":source.paused,"resume":null,
                "boot":"00000000-0000-4000-8000-000000000000","definitions":[null,null,null],
                "enablement":["disabled","static","disabled"]
            }),
        };
        update_state::save(&installation.root, &record)?;
        installation.transaction = Some(record);
        let proposal = json!({"caps":{"answer":2,"judge":1,"mine":1},"adopt_legacy":true});
        let args = [
            "activate".into(),
            target.clone(),
            "--proposal".into(),
            "private".into(),
        ];
        let prepare = Request::parse(&args)?;
        installation.proposal = proposal.clone();
        assert!(!installation.convert_transaction(&target, &prepare)?);
        let saved = update_state::read(&installation.root)?.unwrap();
        validate_update_payload(&saved.payload)?;
        let id = saved.payload["initial_database_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let token = saved.payload["token"].as_str().unwrap().to_owned();
        installation.preview = None;
        installation.transaction = Some(saved);
        installation.proposal = proposal;
        assert!(!installation.convert_transaction(&target, &prepare)?);
        let preview = installation.preview.take().unwrap();
        assert_eq!(preview["token"], token);
        assert_eq!(preview["request"]["initial_database_id"], id);
        fixture.stage(&preview);
        if complete {
            migration::resume(&fixture.path, &source.state_dir, &token)?;
        }
        let mut saved = update_state::read(&installation.root)?.unwrap();
        saved.cancelled = true;
        saved.payload["decision"] = json!(false);
        saved.payload["candidate_sha256"] = preview["seal"]["candidate_sha256"].clone();
        saved.payload["candidate_revision"] = preview["seal"]["effective_revision"].clone();
        if complete {
            saved
                .payload
                .as_object_mut()
                .unwrap()
                .remove("initial_database_id");
        }
        update_state::save(&installation.root, &saved)?;
        installation.transaction = Some(saved);
        let mut current = migration::inspect_upgrade(&fixture.path)?;
        current.database_id = Some(if id.starts_with('a') { "b" } else { "a" }.repeat(32));
        assert!(installation.checkpoint_initial_adoption(&current).is_err());
        let pending = update_state::read(&installation.root)?.unwrap();
        assert!(pending.payload["database_id"].is_null());
        current.database_id = Some(id.clone());
        let bad = Request {
            approval: Some((
                "private",
                crate::update::Approval {
                    expected_token: format!("agmi.atomic-migration.v1:{}", "e".repeat(64)),
                    accept_risk_change: None,
                },
            )),
            proposal: None,
            ..prepare
        };
        assert!(installation.convert_transaction(&target, &bad).is_err());
        assert!(installation.convert_transaction(&target, &prepare).is_err());
        assert_eq!(migration::status(&source.state_dir)?["pending"], !complete);
        installation.checkpoint_initial_adoption(&current)?;
        let recovered = update_state::read(&installation.root)?.unwrap();
        assert!(recovered.cancelled);
        assert_eq!(recovered.payload["database_id"], id);
        assert_eq!(recovered.payload["dispatch_sequence"], 0);
        let request = Request {
            approval: None,
            ..bad
        };
        assert!(installation.convert_transaction(&target, &request)?);
        assert_eq!(migration::status(&source.state_dir)?["phase"], "complete");
        let ready = update_state::read(&installation.root)?.unwrap();
        assert!(ready.cancelled);
        assert_eq!(ready.payload["phase"], "runtime_ready");
        assert_eq!(ready.payload["database_id"], id);
    }
    Ok(())
}

#[test]
fn crash_reentry_after_completed_historical_seal_advances_to_format5() -> Result<()> {
    // Model a crash right after historical target-4 recovery completes, before the
    // installer checkpoints `token = null` and obtains a distinct format-5 approval.
    for (authorization, cancelled) in [
        ("preserving", false),
        ("explicit", false),
        ("preserving", true),
    ] {
        let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-hist-reentry-test")?;
        let home = &temp.path;
        let cfg_dir = home.join(".config/agmi");
        let state_dir = home.join(".local/share/agmi");
        let root_dir = state_dir.join("releases");
        fs::create_dir_all(&cfg_dir)?;
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))?;
        fs::create_dir_all(&root_dir)?;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700))?;

        let cred_path = cfg_dir.join("api.key");
        fs::write(&cred_path, "test-key-0123456789abcdef\n")?;
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600))?;
        let core_path = cfg_dir.join("core.md");
        fs::write(&core_path, "Core test instructions.\n")?;
        fs::set_permissions(&core_path, fs::Permissions::from_mode(0o600))?;

        let mut config = crate::config::Config {
            state_dir: state_dir.clone(),
            ..Default::default()
        };
        config.network.address = format!("poa1{}", "1".repeat(32));
        config.network.chain = format!(
            "hist-reentry-{}",
            &format!("{:x}", Sha256::digest(home.as_os_str().as_encoded_bytes()))[..32]
        );
        config.network.credential_file = cred_path.clone();
        config.capabilities.answer.model.core_guidance_file = Some(core_path.clone());
        config.capabilities.judge.model.core_guidance_file = Some(core_path.clone());
        let config_path = cfg_dir.join("config.toml");
        fs::write(&config_path, toml::to_string_pretty(&config)?)?;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;

        // Initialize an authoritative paused journal, then stage and complete a genuine
        // historical target_journal_format=4 seal (further_migration_required=true).
        let loaded = crate::config::Config::load(&config_path)?;
        let (_writer, mut store) = crate::store::AccountLock::acquire(&loaded)?;
        let account = crate::store::AccountAdmissionGuard::acquire(&loaded)?;
        store.set_paused(true, &account)?;
        drop(account);
        drop(store);
        drop(_writer);

        let db = rusqlite::Connection::open(state_dir.join("state.sqlite3"))?;
        db.execute_batch(
            "DROP TABLE IF EXISTS answerloop_material;
             DROP TABLE IF EXISTS answerloop_slot;
             DROP TABLE IF EXISTS answerloop_run;
             UPDATE control SET version=4 WHERE singleton=1;",
        )?;
        drop(db);

        // Apply a format-5 preview, then downgrade that completed seal authentically to
        // a completed historical target-4 seal (matching post-resume historical state).
        let p5_seed = migration::preview(&config_path, &json!({}))?;
        let seed_token = p5_seed["token"].as_str().unwrap().to_owned();
        migration::apply(&config_path, &p5_seed["request"], &seed_token, None)?;

        let db = rusqlite::Connection::open(state_dir.join("state.sqlite3"))?;
        db.execute_batch(
            "DROP TABLE IF EXISTS answerloop_material;
             DROP TABLE IF EXISTS answerloop_slot;
             DROP TABLE IF EXISTS answerloop_run;
             UPDATE control SET version=4 WHERE singleton=1;",
        )?;
        let (_, raw): (String, String) = db.query_row(
            "SELECT token, sealed FROM capability_migration WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut sealed: Value = serde_json::from_str(&raw)?;
        sealed["target_journal_format"] = json!(4);
        let mut approval = sealed.clone();
        for key in [
            "source_toml",
            "candidate_toml",
            "risk_acknowledged",
            "initial_adoption_pending",
            "post_evidence_digest",
            "sealed_generation",
        ] {
            approval.as_object_mut().unwrap().remove(key);
        }
        let hist_token = format!(
            "agmi.atomic-migration.v1:{:x}",
            Sha256::digest(serde_json::to_vec(&approval)?)
        );
        db.execute(
            "UPDATE capability_migration SET phase='complete', token=?1, sealed=?2 WHERE singleton=1",
            rusqlite::params![hist_token, serde_json::to_string(&sealed)?],
        )?;
        drop(db);

        // Verify post-crash journal state: classified as Conversion with completed historical seal.
        let insp = migration::inspect_upgrade(&config_path)?;
        assert_eq!(insp.kind, UpgradeKind::Conversion);
        assert_eq!(insp.journal_format, Some(4));
        let st = migration::status(&state_dir)?;
        assert_eq!(st["phase"], "complete");
        assert_eq!(st["token"], hist_token);
        assert_eq!(st["further_migration_required"], true);

        // Build Installation holding the pre-checkpoint transaction still pointing at hist_token.
        let target_id = format!("r-{}", "a".repeat(64));
        let source_id = format!("r-{}", "b".repeat(64));
        let mut installation = Installation::new(home.clone())?;
        installation.config = config_path.clone();
        installation.root = root_dir.clone();
        let lease = update_state::Lease::acquire(&root_dir)?;
        let record = Record {
            header: Header {
                format: 1,
                protocol: 1,
                nonce: "1".repeat(64),
                root: fs::canonicalize(&root_dir)?,
                config: fs::canonicalize(&config_path)?,
                source: source_id,
                target: target_id.clone(),
                digest: "a".repeat(64),
                embedded_sha256: "d".repeat(64),
                payload_format: 1,
            },
            cancelled,
            payload: json!({
                "phase": "converting",
                "runtime": false,
                "timer": false,
                "conversion": true,
                "explicit_maintenance": false,
                "decision": false,
                "pause_pending": false,
                "paused": true,
                "original_pause": true,
                "generation": insp.generation,
                "database_id": insp.database_id,
                "inputs": upgrade_inputs(&config_path)?,
                "authorization": authorization,
                "enablement": ["disabled", "disabled", "disabled"],
                "token": hist_token,
                "candidate_sha256": sealed["candidate_sha256"],
                "candidate_revision": sealed["effective_revision"],
                "revision": crate::config::Config::load(&config_path)?.revision()?,
            }),
        };
        update_state::save(&root_dir, &record)?;
        installation.lock = Some(lease);
        installation.transaction = Some(record);

        let req = Request {
            action: "activate",
            target: &target_id,
            digest: None,
            expected_release: None,
            stopped: false,
            migration_only: false,
            migrate: false,
            proposal: None,
            approval: None,
            force: false,
            drain_seconds: None,
        };
        assert!(historical_complete(
            &insp,
            &st,
            installation.transaction.as_ref().unwrap()
        ));
        let done = installation.convert_transaction(&target_id, &req)?;
        if authorization == "preserving" && !cancelled {
            assert!(done, "preserving re-entry must advance cleanly to format 5");
            assert_eq!(installation.migration["phase"], "complete");
            assert_eq!(
                installation.migration["target_journal_format"],
                CURRENT_JOURNAL_FORMAT
            );
            assert_ne!(
                installation.migration["token"].as_str(),
                Some(hist_token.as_str())
            );
            let after = migration::inspect_upgrade(&config_path)?;
            assert_eq!(after.kind, UpgradeKind::Compatible);
            assert_eq!(after.journal_format, Some(CURRENT_JOURNAL_FORMAT));
        } else {
            assert!(
                !done,
                "explicit re-entry must pause for a distinct format-5 approval"
            );
            assert_eq!(installation.failure, "decision_required");
            assert_eq!(installation.migration["phase"], "decision_required");
            let next_token = installation.migration["token"].as_str().unwrap();
            assert_ne!(next_token, hist_token);
            let persisted = update_state::read(&root_dir)?.unwrap();
            assert_eq!(persisted.payload["token"], next_token);
            assert_eq!(persisted.payload["decision"], true);
            assert_eq!(persisted.payload["historical_token"], hist_token);
            assert_eq!(persisted.cancelled, cancelled);
            if cancelled {
                assert_eq!(migration::status(&state_dir)?["token"], hist_token);
                let approved = Request {
                    approval: Some((
                        "private",
                        crate::update::Approval {
                            expected_token: next_token.to_owned(),
                            accept_risk_change: None,
                        },
                    )),
                    ..req
                };
                assert!(installation.convert_transaction(&target_id, &approved)?);
                let ready = update_state::read(&root_dir)?.unwrap();
                assert!(ready.cancelled);
                assert_eq!(ready.payload["phase"], "runtime_ready");
                assert_ne!(ready.payload["token"], hist_token);
                assert_eq!(
                    migration::status(&state_dir)?["token"],
                    ready.payload["token"]
                );
            }
        }
    }
    Ok(())
}

#[test]
fn c15_sweep_orphaned_staging_cleans_temp_entries_and_preserves_releases() -> Result<()> {
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-c15-sweep")?;
    let root = temp.path.join("releases");
    let bin = temp.path.join("bin");
    let units = temp.path.join("units");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&units)?;

    let orphan_stage = root.join(".stage.99999.1");
    fs::create_dir_all(&orphan_stage)?;
    write_file(&orphan_stage.join("agmi"), b"partial", 0o600)?;

    let valid_release = root.join(format!("r-{}", "a".repeat(64)));
    fs::create_dir_all(&valid_release)?;
    write_file(&valid_release.join("agmi"), b"real", 0o755)?;
    symlink(&valid_release, root.join("current"))?;

    let orphan_root_link = root.join(".agmi-link.99999.1");
    symlink(&valid_release, &orphan_root_link)?;

    let orphan_bin_link = bin.join(".agmi-link.99999.2");
    symlink(valid_release.join("agmi"), &orphan_bin_link)?;
    let regular_bin = bin.join(".agmi-link.regular-not-symlink");
    write_file(&regular_bin, b"keep-me", 0o600)?;

    let orphan_unit_link = units.join(".agmi-link.99999.3");
    symlink(valid_release.join("agmi.service"), &orphan_unit_link)?;

    let unowned = list_unowned_temp_entries(&root, Some(&bin), Some(&units));
    assert_eq!(unowned.len(), 4);
    assert!(orphan_stage.is_dir());
    assert!(fs::symlink_metadata(&orphan_root_link).is_ok());
    assert!(fs::symlink_metadata(&orphan_bin_link).is_ok());
    assert!(fs::symlink_metadata(&orphan_unit_link).is_ok());
    let owned_dir_path = {
        let mut owned = OwnedPath::directory(&root, ".agmi-owned")?;
        let child = owned.path.join("agmi");
        write_owned_file(&mut owned, &child, b"owned-stage", 0o600)?;
        owned.path.clone()
    };
    assert!(!owned_dir_path.exists());
    assert!(valid_release.join("agmi").is_file());
    assert!(root.join("current").is_symlink());
    assert!(regular_bin.is_file());
    Ok(())
}

#[test]
fn dbus_auto_detect_verifies_uid_mode_symlinks_and_socket() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let euid = crate::os::account::euid();
    if euid == 0 {
        // Root must always be refused regardless of directory contents.
        let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-dbus-root")?;
        assert!(verified_user_dbus_env_at(&temp.path, 0, None, None).is_none());
        return Ok(());
    }

    let tmp_root = if std::env::temp_dir().as_os_str().len() > 32 {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let temp = OwnedPath::directory(&tmp_root, "agmi-dbus")?;
    let base = temp.path.join("ru");
    fs::create_dir_all(&base)?;

    // Root euid=0 is always refused.
    assert!(verified_user_dbus_env_at(&base, 0, None, None).is_none());

    let user_dir = base.join(euid.to_string());
    // 1. Symlinked runtime directory is refused.
    let real_target = temp.path.join("real-target");
    fs::create_dir(&real_target)?;
    fs::set_permissions(&real_target, fs::Permissions::from_mode(0o700))?;
    symlink(&real_target, &user_dir)?;
    let _sock_target = UnixListener::bind(real_target.join("bus"))?;
    assert!(verified_user_dbus_env_at(&base, euid, None, None).is_none());
    fs::remove_file(&user_dir)?;

    // 2. Wrong permissions (0755 instead of 0700) is refused.
    fs::create_dir(&user_dir)?;
    fs::set_permissions(&user_dir, fs::Permissions::from_mode(0o755))?;
    let bus_path = user_dir.join("bus");
    let sock = UnixListener::bind(&bus_path)?;
    assert!(verified_user_dbus_env_at(&base, euid, None, None).is_none());

    // 3. Regular file instead of Unix socket is refused.
    drop(sock);
    fs::remove_file(&bus_path)?;
    fs::set_permissions(&user_dir, fs::Permissions::from_mode(0o700))?;
    write_file(&bus_path, b"not-a-socket", 0o600)?;
    assert!(verified_user_dbus_env_at(&base, euid, None, None).is_none());
    fs::remove_file(&bus_path)?;

    // 4. Symlinked bus socket is refused.
    symlink(real_target.join("bus"), &bus_path)?;
    assert!(verified_user_dbus_env_at(&base, euid, None, None).is_none());
    fs::remove_file(&bus_path)?;

    // 5. Genuine owned 0700 directory + Unix socket succeeds when env is missing.
    let _live_sock = UnixListener::bind(&bus_path)?;
    let detected = verified_user_dbus_env_at(&base, euid, None, None)
        .expect("verified non-root 0700 dir + unix socket must succeed");
    assert_eq!(detected.0, user_dir);
    assert_eq!(detected.1, format!("unix:path={}", bus_path.display()));

    // 6. Both env vars already present returns None (no override).
    let canonical_bus = std::ffi::OsString::from(format!("unix:path={}", bus_path.display()));
    assert!(
        verified_user_dbus_env_at(
            &base,
            euid,
            Some(user_dir.as_os_str()),
            Some(&canonical_bus)
        )
        .is_none()
    );
    // 7. Partial pair with matching canonical XDG_RUNTIME_DIR completes DBUS_SESSION_BUS_ADDRESS,
    //    but a custom/non-canonical XDG_RUNTIME_DIR refuses mixing with canonical bus (L5).
    assert!(verified_user_dbus_env_at(&base, euid, Some(user_dir.as_os_str()), None).is_some());
    assert!(
        verified_user_dbus_env_at(
            &base,
            euid,
            Some(std::ffi::OsStr::new("/tmp/custom-xdg")),
            None
        )
        .is_none()
    );
    Ok(())
}

#[test]
fn releases_list_and_prune_protect_references_enforce_keep_and_refuse_active_update() -> Result<()>
{
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-rel-prune")?;
    let home = temp.path.join("home");
    let root = home.join(".local/share/agmi/releases");
    let bin = home.join(".local/bin");
    let units = home.join(".config/systemd/user");
    let proc_dir = temp.path.join("proc");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&units)?;
    fs::create_dir_all(proc_dir.join("4242"))?;

    // Create 5 valid content-addressed release IDs with canonical MANIFEST + matching agmi binary.
    // Ascending mtimes ensure deterministic newest-first order: ids[4] > ids[3] > ... > ids[0].
    let mut ids = Vec::with_capacity(5);
    let mut bodies = Vec::with_capacity(5);
    let mut manifests = Vec::with_capacity(5);
    for idx in 0..5usize {
        let body = vec![b'1' + idx as u8; 1024 * (idx + 1)];
        let bin_digest = format!("{:x}", Sha256::digest(&body));
        let id = format!("r-{bin_digest}");
        let dir = root.join(&id);
        fs::create_dir_all(&dir)?;
        let version = semver::Version::new(1, 0, idx as u64);
        let manifest_text = format!(
            "build_format=1\npackage_version={version}\ncommit={}\ntarget=x86_64-unknown-linux-musl\nrelease_id={id}\nbinary_sha256={bin_digest}\n",
            "a".repeat(40)
        );
        write_file(&dir.join("MANIFEST"), manifest_text.as_bytes(), 0o600)?;
        write_file(&dir.join("agmi"), &body, 0o700)?;
        let _ = std::process::Command::new("touch")
            .args(["-t", &format!("2026010{}0000", idx + 1)])
            .arg(&dir)
            .status();
        ids.push(id);
        bodies.push(body);
        manifests.push(manifest_text);
    }

    // Current = ids[3] (activated from verified rollback ids[0]!), while ids[4] was staged later!
    // bin/agmi references ids[2]; /proc/4242/exe references ids[1].
    // Only ids[4] would be unprotected if not in top-keep — test H4 specifically:
    // Current = ids[4], durably recorded rollback = ids[0] (oldest!), bin=ids[2], proc=ids[1].
    // With keep=2, ids[4] (current + newest), ids[3] (2nd newest), ids[2] (bin), ids[1] (proc),
    // AND ids[0] (durable .previous-release rollback!) are ALL protected!
    // Let's first test durable rollback = ids[3], leaving ids[0] as the single prunable release.
    symlink(&ids[4], root.join("current"))?;
    record_previous_release(&root, &ids[3], &ids[4])?;
    symlink(root.join(&ids[2]).join("agmi"), bin.join("agmi"))?;
    symlink(root.join(&ids[1]).join("agmi"), proc_dir.join("4242/exe"))?;

    // Add orphaned staging + symlink artifacts AND a non-installer `.stage.custom` that must be untouched (M2).
    let orphan_stage = root.join(".stage.777.1");
    fs::create_dir_all(&orphan_stage)?;
    write_file(&orphan_stage.join("agmi"), b"partial", 0o600)?;
    let unrelated_stage = root.join(".stage.custom");
    fs::create_dir_all(&unrelated_stage)?;
    symlink(&ids[4], bin.join(".agmi-link.777.1"))?;

    // 1. releases_list_at reports exact tags, total/reclaimable disk bytes & orphan count (ignoring non-grammar `.stage.custom`).
    let listed = releases_list_at(&home, Some(&proc_dir))?;
    assert_eq!(listed["count"], 5);
    assert_eq!(listed["current"], ids[4]);
    assert_eq!(listed["rollback_target"], ids[3]);
    assert_eq!(listed["reclaimable_count"], 1);
    assert!(listed["total_bytes"].as_u64().unwrap() > 0);
    assert!(listed["reclaimable_bytes"].as_u64().unwrap() > 0);
    assert_eq!(listed["orphaned_temp_count"], 2);
    assert_eq!(listed["update_in_progress"], false);
    assert_eq!(listed["references_verified"], true);
    assert_eq!(listed["process_scan_verified"], true);
    let rows = listed["releases"].as_array().unwrap();
    assert_eq!(rows[0]["id"], ids[4]);
    assert_eq!(rows[0]["current"], true);
    assert_eq!(rows[1]["id"], ids[3]);
    assert_eq!(rows[1]["rollback_target"], true);
    assert_eq!(rows[2]["unit_or_bin_referenced"], true);
    assert_eq!(rows[3]["active_process"], true);
    assert_eq!(rows[4]["protected"], false);

    // 1b. H4 proof: if durable rollback points to OLDEST ids[0] (even when newer ids[3] was merely staged),
    //     ids[0] is STILL protected as rollback_target!
    record_previous_release(&root, &ids[0], &ids[4])?;
    let listed_h4 = releases_list_at(&home, Some(&proc_dir))?;
    assert_eq!(listed_h4["rollback_target"], ids[0]);
    let dry_h4 = releases_prune_at(&home, Some(&proc_dir), 2, true)?;
    assert_eq!(
        dry_h4["pruned_count"], 0,
        "durable rollback ids[0] must never be pruned"
    );
    assert!(
        !root.join(".install-lock").exists(),
        "dry-run must not create .install-lock (M4)"
    );
    // Restore rollback to ids[3] for remaining checks.
    record_previous_release(&root, &ids[3], &ids[4])?;

    let dry = releases_prune_at(&home, Some(&proc_dir), 2, true)?;
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["kept_count"], 4);
    assert_eq!(dry["pruned_count"], 1);
    assert_eq!(dry["pruned"][0]["id"], ids[0]);
    assert_eq!(dry["orphans_swept"], 0);
    assert_eq!(dry["would_sweep_orphans"], 0);
    assert_eq!(dry["unowned_temp_entries"], 2);
    assert!(root.join(&ids[0]).is_dir(), "dry-run must not delete");
    assert!(orphan_stage.is_dir(), "dry-run must not sweep orphans");
    assert!(
        !root.join(".install-lock").exists(),
        "dry-run must not create .install-lock (M4)"
    );

    // 1d. H5 proof: unavailable /proc refuses BOTH preview (--dry-run) and apply fail-closed
    //     without creating `.install-lock` on dry-run or deleting candidates/orphans.
    let dry_proc_err = releases_prune_at(&home, None, 2, true).unwrap_err();
    assert_eq!(
        dry_proc_err
            .downcast_ref::<crate::lifecycle::LifecycleError>()
            .unwrap()
            .code,
        "releases_process_scan_unavailable"
    );
    assert!(
        !root.join(".install-lock").exists(),
        "refused dry-run must still not create .install-lock (M4)"
    );
    assert!(root.join(&ids[0]).is_dir() && orphan_stage.is_dir());
    let proc_err = releases_prune_at(&home, None, 2, false).unwrap_err();
    assert_eq!(
        proc_err
            .downcast_ref::<crate::lifecycle::LifecycleError>()
            .unwrap()
            .code,
        "releases_process_scan_unavailable"
    );
    // Real Linux systemd --user / (sd-pam) / sshd-session helpers set PR_SET_DUMPABLE=0
    // so /proc/<pid>/exe returns EACCES while comm & cmdline remain readable. Verify
    // provably non-agmi helpers pass while non-dumpable agmi or root-referencing helpers fail closed.
    {
        let nd_root = temp.path.join("non-dumpable-proc");
        let helper_systemd = nd_root.join("234");
        let helper_sdpam = nd_root.join("235");
        let helper_agmi = nd_root.join("999");
        let helper_rootref = nd_root.join("1000");
        let helper_missing = nd_root.join("1001");
        for p in [
            &helper_systemd,
            &helper_sdpam,
            &helper_agmi,
            &helper_rootref,
        ] {
            fs::create_dir_all(p)?;
        }
        fs::write(helper_systemd.join("comm"), b"systemd\n")?;
        fs::write(
            helper_systemd.join("cmdline"),
            b"/usr/lib/systemd/systemd\0--user\0",
        )?;
        fs::write(helper_sdpam.join("comm"), b"(sd-pam)\n")?;
        fs::write(helper_sdpam.join("cmdline"), b"(sd-pam)\0")?;
        fs::write(helper_agmi.join("comm"), b"agmi\n")?;
        fs::write(helper_agmi.join("cmdline"), b"/usr/local/bin/agmi\0run\0")?;
        fs::write(helper_rootref.join("comm"), b"wrapper\n")?;
        fs::write(
            helper_rootref.join("cmdline"),
            format!("/bin/sh\0-c\0{}/{}/agmi\0", root.display(), ids[0]).as_bytes(),
        )?;
        let canon_root = fs::canonicalize(&root)?;
        let mut active = std::collections::BTreeSet::new();
        assert!(verify_non_dumpable_own_proc(
            &helper_systemd,
            &root,
            &canon_root,
            &mut active
        ));
        assert!(verify_non_dumpable_own_proc(
            &helper_sdpam,
            &root,
            &canon_root,
            &mut active
        ));
        assert!(verify_non_dumpable_own_proc(
            &helper_missing,
            &root,
            &canon_root,
            &mut active
        ));
        assert!(!verify_non_dumpable_own_proc(
            &helper_agmi,
            &root,
            &canon_root,
            &mut active
        ));
        assert!(!verify_non_dumpable_own_proc(
            &helper_rootref,
            &root,
            &canon_root,
            &mut active
        ));
        assert!(
            active.contains(&ids[0]),
            "release id seen in non-dumpable cmdline must still be protected"
        );
    }
    let dropin_dir = units.join("agmi.service.d");
    fs::create_dir_all(&dropin_dir)?;
    // Include multi-byte UTF-8 comment near `r-` to verify zero UTF-8 slicing panic (H5).
    write_file(
        &dropin_dir.join("10-pin.conf"),
        format!(
            "# r-ééé — non-ASCII comment\n[Service]\nExecStart={}/{}/agmi\n",
            root.display(),
            ids[0]
        )
        .as_bytes(),
        0o600,
    )?;
    let dry_dropin = releases_prune_at(&home, Some(&proc_dir), 2, true)?;
    assert_eq!(
        dry_dropin["pruned_count"], 0,
        "drop-in .conf ExecStart reference must protect ids[0]"
    );
    fs::remove_dir_all(&dropin_dir)?;

    // Corrupt .previous-release must fail closed on BOTH preview (--dry-run) and apply.
    fs::write(root.join(PREVIOUS_RELEASE_FILE), b"not-a-release-id\n")?;
    for dry_run in [true, false] {
        let bad_prev = releases_prune_at(&home, Some(&proc_dir), 2, dry_run).unwrap_err();
        assert_eq!(
            bad_prev
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .unwrap()
                .code,
            "releases_references_unverifiable"
        );
    }
    record_previous_release(&root, &ids[3], &ids[4])?;

    // Failed predecessor persistence (e.g. read-only releases root) must propagate Err rather
    // than silently succeeding before transaction removal.
    {
        let orig_root_mode = fs::metadata(&root)?.permissions().mode();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500))?;
        let persist_err = record_previous_release(&root, &ids[2], &ids[4]);
        fs::set_permissions(&root, fs::Permissions::from_mode(orig_root_mode))?;
        assert!(
            persist_err.is_err(),
            "record_previous_release must propagate write failure"
        );
    }

    // External unit symlink resolving outside releases root must fail closed on destructive prune
    // while keeping the candidate release intact.
    {
        let external_unit = home.join("external-agmi.service");
        write_file(
            &external_unit,
            b"[Service]\nExecStart=/usr/local/bin/wrapper\n",
            0o600,
        )?;
        let unit_link = units.join("agmi.service");
        let saved_target = fs::read_link(&unit_link).ok();
        let _ = fs::remove_file(&unit_link);
        std::os::unix::fs::symlink(&external_unit, &unit_link)?;
        let ext_list = releases_list_at(&home, Some(&proc_dir))?;
        assert_eq!(ext_list["references_verified"], false);
        assert!(ext_list["reclaimable_count"].is_null());
        assert!(ext_list["reclaimable_bytes"].is_null());
        let ext_err = releases_prune_at(&home, Some(&proc_dir), 2, false).unwrap_err();
        assert_eq!(
            ext_err
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .unwrap()
                .code,
            "releases_references_unverifiable"
        );
        assert!(
            root.join(&ids[0]).is_dir(),
            "candidate must survive refused external-unit prune"
        );
        fs::remove_file(&unit_link)?;
        if let Some(target) = saved_target {
            std::os::unix::fs::symlink(&target, &unit_link)?;
        }
        fs::remove_file(&external_unit)?;
    }

    // Unreadable, empty, mismatched-identity MANIFEST or tampered binary digest on a deletion
    // candidate must ALL fail closed on destructive prune while keeping the candidate intact.
    {
        let manifest_path = root.join(&ids[0]).join("MANIFEST");
        let orig_manifest_mode = fs::metadata(&manifest_path)?.permissions().mode();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o000))?;
        let m_err = releases_prune_at(&home, Some(&proc_dir), 2, false).unwrap_err();
        fs::set_permissions(
            &manifest_path,
            fs::Permissions::from_mode(orig_manifest_mode),
        )?;
        assert_eq!(
            m_err
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .unwrap()
                .code,
            "releases_references_unverifiable"
        );
        assert!(root.join(&ids[0]).is_dir());

        // Empty MANIFEST must NOT count as manifest_verified.
        fs::write(&manifest_path, b"")?;
        let empty_err = releases_prune_at(&home, Some(&proc_dir), 2, false).unwrap_err();
        assert_eq!(
            empty_err
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .unwrap()
                .code,
            "releases_references_unverifiable"
        );
        assert!(root.join(&ids[0]).is_dir());

        fs::write(
            &manifest_path,
            format!(
                "build_format=1\npackage_version={}\ncommit={}\nrelease_id={}\nbinary_sha256={}\n",
                env!("CARGO_PKG_VERSION"),
                "a".repeat(40),
                ids[1],
                &ids[1][2..]
            ),
        )?;
        let wrong_id_err = releases_prune_at(&home, Some(&proc_dir), 2, false).unwrap_err();
        assert_eq!(
            wrong_id_err
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .unwrap()
                .code,
            "releases_references_unverifiable"
        );
        assert!(root.join(&ids[0]).is_dir());
        fs::write(&manifest_path, manifests[0].as_bytes())?;

        // Duplicate identity key in MANIFEST must fail closed (matching staging::metadata).
        fs::write(
            &manifest_path,
            format!("{}release_id={}\n", manifests[0], ids[1]),
        )?;
        let dup_err = releases_prune_at(&home, Some(&proc_dir), 2, false).unwrap_err();
        assert_eq!(
            dup_err
                .downcast_ref::<crate::lifecycle::LifecycleError>()
                .unwrap()
                .code,
            "releases_references_unverifiable"
        );
        assert!(root.join(&ids[0]).is_dir());
        fs::write(&manifest_path, manifests[0].as_bytes())?;

        // Tampered candidate binary digest must fail closed on BOTH preview and apply.
        let bin_path = root.join(&ids[0]).join("agmi");
        fs::write(&bin_path, b"tampered-binary")?;
        for dry_run in [true, false] {
            let digest_err = releases_prune_at(&home, Some(&proc_dir), 2, dry_run).unwrap_err();
            assert_eq!(
                digest_err
                    .downcast_ref::<crate::lifecycle::LifecycleError>()
                    .unwrap()
                    .code,
                "releases_references_unverifiable"
            );
        }
        assert!(root.join(&ids[0]).is_dir());
        fs::write(&bin_path, &bodies[0])?;
    }

    // Crash-consistent staged predecessor persistence for nontransactional activate:
    // staging ids[3] -> ids[4] when prior rollback was ids[2] preserves ids[2] if crash happens
    // BEFORE `current` flips, and immediately protects ids[3] the instant `current` flips!
    {
        record_previous_release(&root, &ids[2], &ids[3])?;
        stage_previous_release(&root, &ids[3], &ids[4])?;
        assert_eq!(
            read_previous_release(&root, Some(&ids[3])),
            Ok(Some(ids[2].clone())),
            "before current flips, staged cutover must still preserve prior rollback"
        );
        assert_eq!(
            read_previous_release(&root, Some(&ids[4])),
            Ok(Some(ids[3].clone())),
            "once current flips, staged cutover must immediately protect source release"
        );
        record_previous_release(&root, &ids[3], &ids[4])?;
        assert_eq!(
            read_previous_release(&root, Some(&ids[4])),
            Ok(Some(ids[3].clone()))
        );

        // Critical rollback-to-recorded-predecessor case: current=ids[4], .previous-release=ids[0]
        // (oldest release outside --keep 2!), cutover target=ids[0].
        // Staging BEFORE current flips MUST still protect ids[0] from destructive prune if a crash
        // happens before replace_link, AND protect ids[4] immediately once current flips!
        record_previous_release(&root, &ids[0], &ids[4])?;
        stage_previous_release(&root, &ids[4], &ids[0])?;
        assert_eq!(
            read_previous_release(&root, Some(&ids[4])),
            Ok(Some(ids[0].clone())),
            "staging cutover back to recorded predecessor must preserve target's rollback protection before current flips"
        );
        let dry_rollback_target = releases_prune_at(&home, Some(&proc_dir), 2, true)?;
        assert_eq!(
            dry_rollback_target["pruned_count"], 0,
            "old rollback target ids[0] must remain protected against prune before current flips"
        );
        assert_eq!(
            read_previous_release(&root, Some(&ids[0])),
            Ok(Some(ids[4].clone())),
            "once current flips to ids[0], ids[4] must immediately be protected"
        );
        // Restore test fixture state (rollback = ids[3], leaving ids[0] prunable for step 5).
        record_previous_release(&root, &ids[3], &ids[4])?;
    }

    // 2. keep < 2 is refused with typed LifecycleError.
    let err = releases_prune_at(&home, Some(&proc_dir), 1, true).unwrap_err();
    assert_eq!(
        err.downcast_ref::<crate::lifecycle::LifecycleError>()
            .unwrap()
            .code,
        "releases_invalid_keep"
    );

    // 3. Active .update-state.json refuses prune cleanly.
    let state_path = root.join(".update-state.json");
    write_file(
        &state_path,
        b"{\"format\":1,\"kind\":\"update\",\"release_id\":\"r-111\"}\n",
        0o600,
    )?;
    let err = releases_prune_at(&home, Some(&proc_dir), 2, false).unwrap_err();
    assert_eq!(
        err.downcast_ref::<crate::lifecycle::LifecycleError>()
            .unwrap()
            .code,
        "releases_update_in_progress"
    );
    fs::remove_file(&state_path)?;

    // 5. Live prune deletes ONLY ids[0] + sweeps valid orphans, leaving unrelated `.stage.custom` untouched!
    let live = releases_prune_at(&home, Some(&proc_dir), 2, false)?;
    assert_eq!(live["dry_run"], false);
    assert_eq!(live["kept_count"], 4);
    assert_eq!(live["pruned_count"], 1);
    assert_eq!(live["pruned"][0]["id"], ids[0]);
    assert_eq!(live["orphans_swept"], 0);
    assert_eq!(live["would_sweep_orphans"], 0);
    assert_eq!(live["unowned_temp_entries"], 2);
    assert!(!root.join(&ids[0]).exists());
    assert!(orphan_stage.is_dir());
    assert!(unrelated_stage.is_dir());
    assert!(fs::symlink_metadata(bin.join(".agmi-link.777.1")).is_ok());
    for protected_id in &ids[1..] {
        assert!(
            root.join(protected_id).is_dir(),
            "protected release {protected_id} must remain"
        );
    }
    Ok(())
}

#[test]
fn activate_and_repair_stop_exclusion_refusal_never_stops_services() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::activate_and_repair_stop_exclusion_refusal_never_stops_services",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-stop-excl")?;
    let directory = &temporary.path;
    let mut installation = repair_fixture(directory)?;
    let id = fs::read_link(installation.root.join("current"))?
        .to_string_lossy()
        .into_owned();

    // Seed a real format-5 journal with an active AnswerLoop run at installation.config.
    let cfg = crate::config::Config::load_metadata(&installation.config)?;
    let (lock, mut store) = crate::store::AccountLock::acquire(&cfg)?;
    let gate = crate::store::AccountAdmissionGuard::acquire(&cfg)?;
    store.set_paused(false, &gate)?;
    drop(gate);
    let op = store.seed_operation_for_test(
        crate::capability::LaneId::Answer,
        "100:active-stop-exclusion",
        "prepared",
        &json!({"solver":{"epoch":100}}),
        store.control()?,
        &cfg.lane_revision(crate::capability::LaneId::Answer)?,
    )?;
    drop(store);
    drop(lock);
    rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3"))?.execute(
        "UPDATE operations SET state='loop_active' WHERE id=?1",
        [op.id],
    )?;

    // 1. Nontransactional activate refusal must NOT arm stop_on_failure and must NOT issue stop.
    fs::write(directory.join("events"), "")?;
    let request = Request {
        action: "activate",
        target: &id,
        digest: None,
        expected_release: None,
        stopped: true,
        migration_only: false,
        migrate: false,
        proposal: None,
        approval: None,
        force: false,
        drain_seconds: None,
    };
    let activate_err = installation.activate(&id, &request).unwrap_err();
    assert_eq!(
        activate_err
            .downcast_ref::<crate::lifecycle::LifecycleError>()
            .expect("typed drain deferral")
            .code,
        "update_deferred_active_answerloop"
    );
    assert!(
        !installation.stop_on_failure,
        "refused stop exclusion must leave stop_on_failure disarmed so error cleanup never stops services"
    );
    let activate_events = fs::read_to_string(directory.join("events"))?;
    assert!(
        !activate_events.contains("--user stop "),
        "activate refusal must never invoke systemctl stop: {activate_events}"
    );

    // 2. Repair runtime refusal on active AnswerLoop must fail closed without stopping service.
    fs::write(directory.join("events"), "")?;
    let repair_err = installation
        .repair_runtime(|| panic!("repair closure must not run when stop exclusion refuses"))
        .unwrap_err();
    let repair_evidence = repair_err
        .downcast_ref::<RepairRuntimeError>()
        .expect("typed RepairRuntimeError");
    assert_eq!(repair_evidence.code, "repair_runtime_unavailable");
    assert_eq!(repair_evidence.restoration["runtime"], "unchanged");
    assert_eq!(repair_evidence.restoration["verified"], true);
    assert_eq!(
        repair_err
            .chain()
            .find_map(|c| c.downcast_ref::<crate::lifecycle::LifecycleError>())
            .map(|e| e.code),
        Some("update_deferred_active_answerloop")
    );
    let repair_events = fs::read_to_string(directory.join("events"))?;
    assert!(
        !repair_events.contains("--user stop "),
        "repair_runtime refusal must never invoke systemctl stop: {repair_events}"
    );

    // 3. Corrupt/unreadable journal during repair_runtime must also fail closed (no silent Ok(None)!).
    fs::write(directory.join("events"), "")?;
    fs::write(cfg.state_dir.join("state.sqlite3"), b"corrupt-sqlite-bytes")?;
    let corrupt_err = installation
        .repair_runtime(|| panic!("repair closure must not run on corrupt journal"))
        .unwrap_err();
    let corrupt_evidence = corrupt_err
        .downcast_ref::<RepairRuntimeError>()
        .expect("typed RepairRuntimeError");
    assert_eq!(corrupt_evidence.code, "repair_runtime_unavailable");
    assert_eq!(
        corrupt_err
            .chain()
            .find_map(|c| c.downcast_ref::<crate::lifecycle::LifecycleError>())
            .map(|e| e.code),
        Some("update_drain_check_unavailable")
    );
    let corrupt_events = fs::read_to_string(directory.join("events"))?;
    assert!(
        !corrupt_events.contains("--user stop "),
        "corrupt journal in repair_runtime must never invoke systemctl stop: {corrupt_events}"
    );
    Ok(())
}

#[test]
fn marker_only_unpaused_conversion_persists_pause_directly() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::marker_only_unpaused_conversion_persists_pause_directly",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-marker-pause")?;
    let mut inst = repair_fixture(&temp.path)?;
    let cfg = crate::config::Config::load_metadata(&inst.config)?;
    let (lck, mut store) = crate::store::AccountLock::acquire(&cfg)?;
    let gate = crate::store::AccountAdmissionGuard::acquire(&cfg)?;
    store.set_paused(false, &gate)?;
    drop(gate);
    let gen_before = store.control()?.generation;
    drop(store);
    drop(lck);

    let orig_toml = fs::read_to_string(&inst.config)?;
    let marker_toml = format!("schema_version = 2\n{orig_toml}");
    fs::remove_file(&inst.config)?;
    write_file(&inst.config, marker_toml.as_bytes(), 0o600)?;

    let _stop_excl = inst.acquire_stop_exclusion()?;
    let insp = migration::inspect_upgrade(&inst.config)?;
    assert_eq!(insp.kind, migration::UpgradeKind::MarkerOnly);
    assert_eq!(
        insp.journal_format,
        Some(crate::journal::CURRENT_JOURNAL_FORMAT)
    );
    assert_eq!(insp.paused, Some(false));

    let cur_id = fs::read_link(inst.root.join("current"))?
        .to_string_lossy()
        .into_owned();
    // Point `source` to a non-existent release id so any invocation of the retained binary
    // would fail immediately, proving current-format MarkerOnly pause persists directly.
    inst.transaction = Some(Record {
        header: Header {
            format: 1,
            protocol: 1,
            nonce: "3".repeat(64),
            root: fs::canonicalize(&inst.root)?,
            config: fs::canonicalize(&inst.config)?,
            source: format!("r-{}", "9".repeat(64)),
            target: cur_id.clone(),
            digest: cur_id[2..].to_owned(),
            embedded_sha256: "e".repeat(64),
            payload_format: 1,
        },
        cancelled: false,
        payload: json!({
            "phase": "quiescing",
            "runtime": false,
            "timer": false,
            "conversion": true,
            "explicit_maintenance": false,
            "decision": false,
            "pause_pending": false,
            "paused": false,
            "original_pause": false,
            "generation": insp.generation,
            "database_id": insp.database_id,
            "dispatch_sequence": insp.dispatch_sequence,
            "inputs": upgrade_inputs(&inst.config)?,
            "authorization": "preserving",
            "token": null,
            "resume": null,
            "boot": "00000000-0000-4000-8000-000000000000",
            "enablement": ["disabled", "static", "enabled"],
            "definitions": [null, null, null]
        }),
    });
    update_state::save(&inst.root, inst.transaction.as_ref().unwrap())?;
    inst.pause_transaction()?;
    let after = migration::inspect_upgrade(&inst.config)?;
    assert_eq!(after.paused, Some(true));
    assert_eq!(after.generation, Some(gen_before + 1));
    assert_eq!(
        inst.transaction.as_ref().unwrap().payload["pause_pending"],
        json!(false)
    );
    Ok(())
}

#[test]
fn downgrade_handoff_refuses_and_preserves_legacy_temp_entries() -> Result<()> {
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-handoff-legacy")?;
    let home = temp.path.join("home");
    let root = home.join(".local/share/agmi/releases");
    let bin = home.join(".local/bin");
    let units = home.join(".config/systemd/user");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&units)?;
    ensure_clean_handoff_temp_entries(&root, &bin, &units)?;

    let legacy_cfg = root.join(".stage.42.1");
    write_file(&legacy_cfg, b"state_dir = \"/tmp/preserved\"\n", 0o600)?;
    let err = ensure_clean_handoff_temp_entries(&root, &bin, &units).unwrap_err();
    assert!(err.to_string().contains("refusing handoff"), "{err}");
    assert_eq!(
        fs::read_to_string(&legacy_cfg)?,
        "state_dir = \"/tmp/preserved\"\n"
    );
    fs::remove_file(&legacy_cfg)?;
    ensure_clean_handoff_temp_entries(&root, &bin, &units)?;

    let legacy_bin_link = bin.join(".agmi-link.42.1");
    symlink(root.join("current/agmi"), &legacy_bin_link)?;
    assert!(ensure_clean_handoff_temp_entries(&root, &bin, &units).is_err());
    assert!(
        fs::symlink_metadata(&legacy_bin_link)?
            .file_type()
            .is_symlink()
    );
    fs::remove_file(&legacy_bin_link)?;

    let orig_mode = fs::metadata(&units)?.permissions().mode();
    fs::set_permissions(&units, fs::Permissions::from_mode(0o000))?;
    let unreadable_result = try_list_unowned_temp_entries(&root, Some(&bin), Some(&units));
    fs::set_permissions(&units, fs::Permissions::from_mode(orig_mode))?;
    assert!(unreadable_result.is_err());
    Ok(())
}

#[test]
fn copy_candidate_wrong_digest_cleans_up_owned_staging_tree() -> Result<()> {
    let private_tmp = OwnedPath::directory(&std::env::temp_dir(), "agmi-copy-leak")?;
    let source = private_tmp.path.join("candidate-bin");
    write_file(&source, b"#!/bin/sh\nexit 0\n", 0o700)?;
    let wrong_digest = "0".repeat(64);
    let staging_parent = private_tmp.path.join("staging-parent");
    fs::create_dir(&staging_parent)?;
    {
        let mut owned = OwnedPath::directory(&staging_parent, "agmi-installer")?;
        let dest = owned.path.join("incoming-agmi");
        let err = copy_candidate(&source, &dest, &wrong_digest, &mut owned).unwrap_err();
        assert_eq!(
            err.downcast_ref::<InstallerError>().unwrap().evidence["failure_code"],
            "digest_mismatch"
        );
    }
    let remaining: Vec<_> = fs::read_dir(&staging_parent)?.collect::<std::io::Result<_>>()?;
    assert!(
        remaining.is_empty(),
        "wrong digest leaked staging entries: {remaining:?}"
    );
    Ok(())
}

#[test]
fn service_and_repair_refusal_never_cancels_pending_update() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::service_and_repair_refusal_never_cancels_pending_update",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-fence-cancel")?;
    let mut inst = repair_fixture(&temp.path)?;
    let cur_id = fs::read_link(inst.root.join("current"))?
        .to_string_lossy()
        .into_owned();
    let nonce = "4".repeat(64);
    let record = Record {
        header: Header {
            format: 1,
            protocol: 1,
            nonce: nonce.clone(),
            root: fs::canonicalize(&inst.root)?,
            config: fs::canonicalize(&inst.config)?,
            source: cur_id.clone(),
            target: cur_id.clone(),
            digest: cur_id[2..].to_owned(),
            embedded_sha256: "e".repeat(64),
            payload_format: 1,
        },
        cancelled: false,
        payload: json!({
            "phase": "prepared",
            "runtime": true,
            "timer": true,
            "conversion": false,
            "explicit_maintenance": false,
            "decision": false,
            "pause_pending": false,
            "paused": null,
            "original_pause": null,
            "generation": null,
            "database_id": null,
            "dispatch_sequence": null,
            "inputs": upgrade_inputs(&inst.config)?,
            "authorization": "preserving",
            "token": null,
            "resume": null,
            "boot": "00000000-0000-4000-8000-000000000000",
            "enablement": ["enabled", "static", "enabled"],
            "definitions": [null, null, null]
        }),
    };
    update_state::save(&inst.root, &record)?;
    let before_bytes = fs::read(inst.root.join(".update-state.json"))?;

    let other_release = format!("r-{}", "a".repeat(64));
    assert!(
        inst.service_with_nonce("start", Some(Path::new(&other_release)), Some(&nonce))
            .is_err()
    );
    assert_eq!(
        fs::read(inst.root.join(".update-state.json"))?,
        before_bytes
    );

    let cfg = crate::config::Config::load_metadata(&inst.config)?;
    fs::write(cfg.state_dir.join("state.sqlite3"), b"corrupt-sqlite-bytes")?;
    assert!(
        inst.repair_runtime_with_nonce(Some(&nonce), || panic!("must not run"))
            .is_err()
    );
    assert_eq!(
        fs::read(inst.root.join(".update-state.json"))?,
        before_bytes
    );
    Ok(())
}

#[test]
fn guard_managed_run_reflects_observed_loaded_state() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::guard_managed_run_reflects_observed_loaded_state",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-guard-run")?;
    let inst = repair_fixture(&temp.path)?;
    let cur_id = fs::read_link(inst.root.join("current"))?
        .to_string_lossy()
        .into_owned();
    let release_dir = inst.root.join(&cur_id);
    let manifest_path = release_dir.join("MANIFEST");
    let orig_manifest = fs::read_to_string(&manifest_path)?;
    let suffix = format!("\nrelease_id={cur_id}\nbinary_sha256={}", &cur_id[2..]);
    let orig_embedded = orig_manifest
        .trim_end_matches('\n')
        .strip_suffix(&suffix)
        .context("missing manifest suffix")?;
    let embedded = format!("{orig_embedded}\nupdate_protocol=1");
    fs::write(&manifest_path, format!("{embedded}{suffix}\n"))?;
    let embedded_sha256 = format!("{:x}", Sha256::digest(embedded.as_bytes()));
    let revision = crate::config::Config::load(&inst.config)?.revision()?;
    let record = Record {
        header: Header {
            format: 1,
            protocol: 1,
            nonce: "5".repeat(64),
            root: fs::canonicalize(&inst.root)?,
            config: fs::canonicalize(&inst.config)?,
            source: cur_id.clone(),
            target: cur_id.clone(),
            digest: cur_id[2..].to_owned(),
            embedded_sha256,
            payload_format: 1,
        },
        cancelled: false,
        payload: json!({
            "phase": "runtime_ready",
            "runtime": true,
            "timer": true,
            "conversion": false,
            "explicit_maintenance": false,
            "decision": false,
            "pause_pending": false,
            "paused": null,
            "original_pause": null,
            "generation": null,
            "database_id": null,
            "dispatch_sequence": null,
            "inputs": upgrade_inputs(&inst.config)?,
            "authorization": "preserving",
            "token": null,
            "resume": null,
            "revision": revision,
            "boot": "00000000-0000-4000-8000-000000000000",
            "enablement": ["enabled", "static", "enabled"],
            "definitions": [null, null, null]
        }),
    };
    update_state::save(&inst.root, &record)?;
    let running_exe = release_dir.join("agmi");
    guard_managed_run_with(&inst, &inst.config, &running_exe)?;

    fs::write(temp.path.join("dropins"), "/tmp/override.conf")?;
    assert!(guard_managed_run_with(&inst, &inst.config, &running_exe).is_err());
    fs::write(temp.path.join("dropins"), "")?;
    guard_managed_run_with(&inst, &inst.config, &running_exe)?;
    Ok(())
}

#[test]
fn finish_cancelled_transaction_preserves_valid_phase_on_persist_failure() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::finish_cancelled_transaction_preserves_valid_phase_on_persist_failure",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-cancel-phase")?;
    let mut inst = repair_fixture(&temp.path)?;
    let cur_id = fs::read_link(inst.root.join("current"))?
        .to_string_lossy()
        .into_owned();
    let record = Record {
        header: Header {
            format: 1,
            protocol: 1,
            nonce: "6".repeat(64),
            root: fs::canonicalize(&inst.root)?,
            config: fs::canonicalize(&inst.config)?,
            source: cur_id.clone(),
            target: cur_id.clone(),
            digest: cur_id[2..].to_owned(),
            embedded_sha256: "e".repeat(64),
            payload_format: 1,
        },
        cancelled: true,
        payload: json!({
            "phase": "converting",
            "runtime": false,
            "timer": false,
            "conversion": false,
            "explicit_maintenance": false,
            "decision": false,
            "pause_pending": false,
            "paused": null,
            "original_pause": null,
            "generation": null,
            "database_id": null,
            "dispatch_sequence": null,
            "inputs": upgrade_inputs(&inst.config)?,
            "authorization": "preserving",
            "token": null,
            "resume": null,
            "boot": "00000000-0000-4000-8000-000000000000",
            "enablement": ["disabled", "static", "disabled"],
            "definitions": [null, null, null]
        }),
    };
    update_state::save(&inst.root, &record)?;
    inst.transaction = Some(record);
    let orig_mode = fs::metadata(&inst.root)?.permissions().mode();
    fs::set_permissions(&inst.root, fs::Permissions::from_mode(0o500))?;
    let err = inst.finish_cancelled_transaction(&cur_id);
    fs::set_permissions(&inst.root, fs::Permissions::from_mode(orig_mode))?;
    assert!(err.is_err());
    let persisted = update_state::read(&inst.root)?.context("missing persisted record")?;
    assert_eq!(persisted.payload["phase"], "converting");
    validate_update_payload(&persisted.payload)?;
    Ok(())
}

#[test]
fn finish_cancelled_preconversion_accepts_retained_format4_source() -> Result<()> {
    if run_fixture_in_subprocess(
        "installer::native::tests::finish_cancelled_preconversion_accepts_retained_format4_source",
    )? {
        return Ok(());
    }
    let _cancellation = InstallerCancellation::acquire()?;
    let temp = OwnedPath::directory(&std::env::temp_dir(), "agmi-cancel-f4")?;
    let mut inst = repair_fixture(&temp.path)?;
    let target_id = fs::read_link(inst.root.join("current"))?
        .to_string_lossy()
        .into_owned();
    let f4_bin = temp.path.join("source-f4");
    let f4_script = format!(
        "#!/bin/sh\nif [ \"$1\" = build-info ] && [ \"$2\" = --manifest ]; then\n  cat <<'EOF'\nbuild_format=1\npackage_version={}\ncommit={}\nsource_dirty=clean\ntarget=test\njournal_schema=4\nstop_timeout=infinity\nunit_agmi_service_sha256={:x}\nunit_agmi_health_service_sha256={:x}\nunit_agmi_health_timer_sha256={:x}\nEOF\n  exit 0\nfi\nexit 1\n",
        env!("CARGO_PKG_VERSION"),
        "c".repeat(40),
        Sha256::digest(UNITS[0].2.as_bytes()),
        Sha256::digest(UNITS[1].2.as_bytes()),
        Sha256::digest(UNITS[2].2.as_bytes()),
    );
    write_file(&f4_bin, f4_script.as_bytes(), 0o700)?;
    let f4_hash = digest(regular(&f4_bin)?)?;
    let f4_id = format!("r-{f4_hash}");
    let f4_dir = inst.root.join(&f4_id);
    fs::create_dir(&f4_dir)?;
    fs::copy(&f4_bin, f4_dir.join("agmi"))?;
    fs::set_permissions(f4_dir.join("agmi"), fs::Permissions::from_mode(0o755))?;
    for (unit, _, template) in UNITS {
        write_file(
            &f4_dir.join(unit),
            template.replace("@AGMI_RELEASE_ID@", &f4_id).as_bytes(),
            0o644,
        )?;
    }
    let embedded = manifest_output(&f4_dir.join("agmi"))?;
    write_file(
        &f4_dir.join("MANIFEST"),
        format!("{embedded}\nrelease_id={f4_id}\nbinary_sha256={f4_hash}\n").as_bytes(),
        0o600,
    )?;
    write_file(
        &f4_dir.join("SHA256SUMS"),
        checksums(&f4_dir)?.as_bytes(),
        0o600,
    )?;
    assert!(validate_release(&f4_dir, &f4_id).is_err());
    validate_retained_source(&f4_dir, &f4_id)?;

    let reload_ctl = temp.path.join("systemctl-reload");
    let orig_ctl = inst.systemctl.clone();
    write_file(
        &reload_ctl,
        format!(
            "#!/bin/sh\nif [ \"$1\" = --user ] && [ \"$2\" = daemon-reload ]; then exit 0; fi\nexec {} \"$@\"\n",
            quoted(&orig_ctl)
        )
        .as_bytes(),
        0o700,
    )?;
    inst.systemctl = reload_ctl;
    replace_link(Path::new(&f4_id), &inst.root.join("current"))?;
    let record = Record {
        header: Header {
            format: 1,
            protocol: 1,
            nonce: "7".repeat(64),
            root: fs::canonicalize(&inst.root)?,
            config: fs::canonicalize(&inst.config)?,
            source: f4_id.clone(),
            target: target_id.clone(),
            digest: target_id[2..].to_owned(),
            embedded_sha256: "e".repeat(64),
            payload_format: 1,
        },
        cancelled: true,
        payload: json!({
            "phase": "quiescing",
            "runtime": false,
            "timer": false,
            "conversion": true,
            "explicit_maintenance": false,
            "decision": false,
            "pause_pending": false,
            "paused": null,
            "original_pause": null,
            "generation": null,
            "database_id": null,
            "dispatch_sequence": null,
            "inputs": upgrade_inputs(&inst.config)?,
            "authorization": "preserving",
            "token": null,
            "resume": null,
            "boot": "00000000-0000-4000-8000-000000000000",
            "enablement": ["disabled", "static", "disabled"],
            "definitions": [null, null, null]
        }),
    };
    update_state::save(&inst.root, &record)?;
    inst.transaction = Some(record);
    inst.finish_cancelled_preconversion(&target_id)?;
    assert_eq!(inst.service, "cancelled_before_switch");
    assert_eq!(inst.phase, "complete");
    assert!(inst.already_current);
    assert_eq!(inst.restoration["status"], "cancelled");
    assert_eq!(inst.restoration["verified"], false);
    assert!(update_state::read(&inst.root)?.is_none());
    assert_eq!(fs::read_link(inst.root.join("current"))?, Path::new(&f4_id));
    Ok(())
}

#[test]
fn service_start_and_restart_verify_controller_and_timer_independently_and_preserve_partial_state()
-> Result<()> {
    let _serial = TEST_SERIAL.lock().unwrap();
    CANCELLED.store(0, Ordering::Relaxed);
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-service-indep")?;
    let home = temporary.path.join("home");
    fs::create_dir_all(&home)?;
    let mut inst = Installation::new(home.clone())?;
    fs::create_dir_all(inst.config.parent().unwrap())?;
    let svc_state = temporary.path.join("svc-state");
    fs::create_dir_all(&svc_state)?;
    fs::set_permissions(&svc_state, fs::Permissions::from_mode(0o700))?;
    let svc_cred = temporary.path.join("svc-key");
    write_file(&svc_cred, b"pk_test_service_key_12345\n", 0o600)?;
    let mut cfg = crate::config::Config {
        state_dir: svc_state,
        ..Default::default()
    };
    cfg.network.chain = format!(
        "service-fixture-{}-{}",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    cfg.network.address = format!("poa1{}", "1".repeat(32));
    cfg.network.base_url = "http://127.0.0.1:9".to_owned();
    cfg.network.credential_file = svc_cred;
    write_file(&inst.config, toml::to_string(&cfg)?.as_bytes(), 0o600)?;
    let bin_bytes = b"#!/bin/sh\nexit 0\n";
    let expected = format!("{:x}", Sha256::digest(bin_bytes));
    let id = format!("r-{expected}");
    let rel_dir = inst.root.join(&id);
    fs::create_dir_all(&rel_dir)?;
    fs::create_dir_all(&inst.bin)?;
    fs::create_dir_all(&inst.units)?;
    let selected_bin = rel_dir.join("agmi");
    write_file(&selected_bin, bin_bytes, 0o700)?;
    let other_bin = temporary.path.join("other-agmi");
    write_file(&other_bin, b"#!/bin/sh\nexit 1\n", 0o700)?;
    for (unit, _, _) in UNITS {
        fs::write(
            rel_dir.join(unit),
            format!("[Unit]\nDescription=agmi [release={id}]\n"),
        )?;
    }
    symlink(Path::new(&id), inst.root.join("current"))?;
    for (unit, _, _) in UNITS {
        symlink(inst.root.join("current").join(unit), inst.units.join(unit))?;
    }
    inst.proc_root = temporary.path.join("proc");
    let proc_dir = inst.proc_root.join("42");
    fs::create_dir_all(&proc_dir)?;
    symlink(&selected_bin, proc_dir.join("exe"))?;
    let mut cmdline = Vec::new();
    for arg in [
        selected_bin.as_os_str().as_bytes(),
        b"--config",
        inst.config.as_os_str().as_bytes(),
        b"run",
    ] {
        cmdline.extend_from_slice(arg);
        cmdline.push(0);
    }
    fs::write(proc_dir.join("cmdline"), &cmdline)?;
    let state_file = temporary.path.join("unit-states");
    let fail_snapshot_file = temporary.path.join("fail-snapshot");
    let zero_pid_file = temporary.path.join("zero-pid");
    let fake_ctl = temporary.path.join("systemctl");
    let mut owner = OwnedPath::directory(&temporary.path, "scripts")?;
    let script = format!(
        "#!/bin/sh\n\
        [ \"$1\" = --user ] || exit 99\n\
        shift\n\
        cmd=\"$1\"; shift\n\
        state_of() {{ awk -v u=\"$1\" '$1==u {{print $2}}' {}; }}\n\
        case \"$cmd\" in\n\
          start|restart) exit 0 ;;\n\
          is-active)\n\
            [ \"$1\" = --quiet ] && shift\n\
            any_active=1\n\
            for u in \"$@\"; do\n\
              if [ \"$(state_of \"$u\")\" = active ]; then any_active=0; fi\n\
            done\n\
            exit \"$any_active\" ;;\n\
          show)\n\
            unit=\"$1\"; shift\n\
            act=\"$(state_of \"$unit\")\"\n\
            [ -n \"$act\" ] || act=inactive\n\
            sub=dead; [ \"$act\" = active ] && sub=running\n\
            pid=0\n\
            if [ \"$unit\" = agmi.service ] && [ \"$act\" = active ]; then\n\
              if [ -f {} ]; then pid=0; else pid=42; fi\n\
            fi\n\
            if [ \"$2\" = --value ]; then\n\
              case \"$1\" in\n\
                --property=FragmentPath) printf '%s\\n' \"{}/$unit\" ;;\n\
                --property=Description) printf 'agmi [release={id}]\\n' ;;\n\
                --property=DropInPaths) printf '\\n' ;;\n\
                --property=TimeoutStopUSec) printf 'infinity\\n' ;;\n\
                --property=LoadState) printf 'loaded\\n' ;;\n\
                --property=ActiveState) printf '%s\\n' \"$act\" ;;\n\
                --property=MainPID) printf '%s\\n' \"$pid\" ;;\n\
                *) printf '\\n' ;;\n\
              esac\n\
            else\n\
              if [ \"$unit\" = agmi.service ] && [ -f {} ]; then\n\
                act=failed; sub=failed; pid=0\n\
              fi\n\
              printf 'LoadState=loaded\\nActiveState=%s\\nSubState=%s\\nUnitFileState=enabled\\nMainPID=%s\\nDescription=agmi [release={id}]\\n' \"$act\" \"$sub\" \"$pid\"\n\
            fi ;;\n\
          *) exit 96 ;;\n\
        esac\n",
        quoted(&state_file),
        quoted(&zero_pid_file),
        inst.units.display(),
        quoted(&fail_snapshot_file),
    );
    write_owned_file(&mut owner, &fake_ctl, script.as_bytes(), 0o700)?;
    inst.systemctl = fake_ctl;

    for action in ["start", "restart"] {
        fs::write(
            &state_file,
            "agmi.service active\nagmi-health.timer inactive\n",
        )?;
        assert!(inst.service(action, Some(Path::new(&id))).is_err());
        assert_eq!(inst.manager["controller"]["active"], "active");
        assert_eq!(inst.manager["health_timer"]["active"], "inactive");
        assert_eq!(inst.manager["installed_release"], id);
        assert_ne!(inst.service, "command_completed");

        fs::write(
            &state_file,
            "agmi.service failed\nagmi-health.timer active\n",
        )?;
        assert!(inst.service(action, Some(Path::new(&id))).is_err());
        assert_eq!(inst.manager["controller"]["active"], "failed");
        assert_eq!(inst.manager["health_timer"]["active"], "active");
        assert_ne!(inst.service, "command_completed");

        fs::write(
            &state_file,
            "agmi.service active\nagmi-health.timer active\n",
        )?;
        fs::write(&fail_snapshot_file, b"1")?;
        assert!(inst.service(action, Some(Path::new(&id))).is_err());
        assert_eq!(inst.manager["controller"]["active"], "failed");
        assert_eq!(inst.manager["health_timer"]["active"], "active");
        assert_eq!(inst.manager["installed_release"], id);
        assert_ne!(inst.service, "command_completed");
        fs::remove_file(&fail_snapshot_file)?;

        fs::remove_file(proc_dir.join("exe"))?;
        symlink(&other_bin, proc_dir.join("exe"))?;
        assert!(inst.service(action, Some(Path::new(&id))).is_err());
        assert_eq!(inst.manager["controller"]["active"], "active");
        assert_eq!(inst.manager["controller"]["pid"], 42);
        assert_eq!(inst.manager["health_timer"]["active"], "active");
        assert_ne!(inst.service, "command_completed");
        fs::remove_file(proc_dir.join("exe"))?;
        symlink(&selected_bin, proc_dir.join("exe"))?;

        fs::write(&zero_pid_file, b"1")?;
        assert!(inst.service(action, Some(Path::new(&id))).is_err());
        assert_ne!(inst.service, "command_completed");
        fs::remove_file(&zero_pid_file)?;

        inst.service(action, Some(Path::new(&id)))?;
        assert_eq!(inst.service, "command_completed");
        assert_eq!(inst.manager["controller"]["active"], "active");
        assert_eq!(inst.manager["controller"]["pid"], 42);
        assert_eq!(inst.manager["health_timer"]["active"], "active");
    }
    Ok(())
}

#[test]
fn delegated_installer_interruption_reobserves_selection_and_units() -> Result<()> {
    let _serial = TEST_SERIAL.lock().unwrap();
    CANCELLED.store(0, Ordering::Relaxed);
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-delegate-obs")?;
    let home = temporary.path.join("home");
    fs::create_dir_all(&home)?;
    let mut inst = Installation::new(home.clone())?;
    fs::create_dir_all(&inst.root)?;
    let old_id = format!("r-{}", "1".repeat(64));
    symlink(Path::new(&old_id), inst.root.join("current"))?;

    let mut scripts = OwnedPath::directory(&temporary.path, "scripts")?;
    let candidate = temporary.path.join("candidate-agmi");
    let candidate_script = format!(
        "#!/bin/sh\n\
        if [ \"$1\" = build-info ] && [ \"$2\" = --installer-capabilities ]; then\n\
          printf 'bound_dispute_fence=1\\n'\n\
          exit 0\n\
        fi\n\
        rm -f {}\n\
        ln -s \"r-$6\" {}\n\
        printf '{{\"schema\":\"agmi.cli.v1\"'\n\
        kill -KILL $$\n",
        quoted(&inst.root.join("current")),
        quoted(&inst.root.join("current")),
    );
    write_owned_file(&mut scripts, &candidate, candidate_script.as_bytes(), 0o700)?;
    let expected = format!("{:x}", Sha256::digest(candidate_script.as_bytes()));
    let new_id = format!("r-{expected}");

    let ctl_fail = temporary.path.join("ctl-fail");
    let fake_ctl = temporary.path.join("systemctl");
    let ctl_script = format!(
        "#!/bin/sh\n\
        [ \"$1\" = --user ] || exit 99\n\
        shift\n\
        if [ -f {} ]; then exit 1; fi\n\
        [ \"$1\" = show ] || exit 96\n\
        unit=\"$2\"\n\
        case \"$unit\" in\n\
          agmi.service)\n\
            printf 'LoadState=loaded\\nActiveState=active\\nSubState=running\\nUnitFileState=enabled\\nMainPID=77\\nDescription=agmi [release={new_id}]\\n' ;;\n\
          agmi-health.timer)\n\
            printf 'LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nUnitFileState=enabled\\nMainPID=0\\nDescription=agmi [release={new_id}]\\n' ;;\n\
          agmi-health.service)\n\
            printf 'LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nUnitFileState=static\\nMainPID=0\\nDescription=agmi [release={new_id}]\\nResult=success\\nExecMainStatus=0\\n' ;;\n\
          *) exit 96 ;;\n\
        esac\n",
        quoted(&ctl_fail),
    );
    write_owned_file(&mut scripts, &fake_ctl, ctl_script.as_bytes(), 0o700)?;
    inst.systemctl = fake_ctl;

    let target_str = candidate.to_str().unwrap();
    let request = Request {
        action: "update",
        target: target_str,
        digest: Some(&expected),
        expected_release: None,
        stopped: false,
        migration_only: false,
        migrate: false,
        proposal: None,
        approval: None,
        force: false,
        drain_seconds: None,
    };
    let err = inst.delegate(&candidate, &request).unwrap_err();
    let evidence = &err.downcast_ref::<InstallerError>().unwrap().evidence;
    assert_eq!(evidence["manager"]["installed_release"], new_id);
    assert_eq!(evidence["manager"]["controller"]["active"], "active");
    assert_eq!(evidence["manager"]["controller"]["pid"], 77);
    assert_eq!(evidence["manager"]["health_timer"]["active"], "inactive");

    fs::write(&ctl_fail, b"1")?;
    let err_unavail = inst.delegate(&candidate, &request).unwrap_err();
    let unavail = &err_unavail
        .downcast_ref::<InstallerError>()
        .unwrap()
        .evidence;
    assert_eq!(unavail["manager"]["installed_release"], new_id);
    assert_eq!(unavail["manager"]["controller"]["active"], "unavailable");
    assert_eq!(unavail["manager"]["controller"]["error"], "client_error");
    assert_eq!(unavail["manager"]["health_timer"]["active"], "unavailable");
    assert_eq!(unavail["manager"]["health_timer"]["error"], "client_error");
    fs::remove_file(&ctl_fail)?;

    let _ = fs::remove_file(inst.root.join("current"));
    symlink(Path::new(&old_id), inst.root.join("current"))?;
    let drain_after_switch = temporary.path.join("drain-after-switch-agmi");
    let drain_script = format!(
        "#!/bin/sh\n\
        if [ \"$1\" = build-info ] && [ \"$2\" = --installer-capabilities ]; then\n\
          printf 'bound_dispute_fence=1\\n'\n\
          exit 0\n\
        fi\n\
        rm -f {}\n\
        ln -s \"r-$6\" {}\n\
        printf '{{\"schema\":\"agmi.cli.v1\",\"ok\":false,\"type\":\"error\",\"error\":{{\"code\":\"update_drain_check_unavailable\",\"message\":\"drain unavailable\"}}}}\\n' >&2\n\
        exit 1\n",
        quoted(&inst.root.join("current")),
        quoted(&inst.root.join("current")),
    );
    write_owned_file(
        &mut scripts,
        &drain_after_switch,
        drain_script.as_bytes(),
        0o700,
    )?;
    let drain_err = inst.delegate(&drain_after_switch, &request).unwrap_err();
    let drain_ev = &drain_err
        .downcast_ref::<InstallerError>()
        .expect("cutover before drain_check_unavailable must re-observe manager")
        .evidence;
    assert_eq!(drain_ev["manager"]["installed_release"], new_id);
    assert_eq!(drain_ev["manager"]["controller"]["active"], "active");
    assert_eq!(drain_ev["manager"]["health_timer"]["active"], "inactive");

    let unfenced = temporary.path.join("unfenced-agmi");
    write_owned_file(&mut scripts, &unfenced, b"#!/bin/sh\nexit 1\n", 0o700)?;
    let pre_err = inst.delegate(&unfenced, &request).unwrap_err();
    let pre = &pre_err.downcast_ref::<InstallerError>().unwrap().evidence;
    assert_eq!(pre["stage"], "preflight");
    assert_eq!(pre["failure_code"], "target_replay_fence_required");
    assert!(pre.get("manager").is_none());

    let non_exec = temporary.path.join("non-exec-agmi");
    write_owned_file(&mut scripts, &non_exec, b"#!/bin/sh\nexit 0\n", 0o600)?;
    let stage_req = Request {
        action: "stage",
        target: non_exec.to_str().unwrap(),
        digest: Some(&expected),
        expected_release: None,
        stopped: false,
        migration_only: false,
        migrate: false,
        proposal: None,
        approval: None,
        force: false,
        drain_seconds: None,
    };
    let perm_err = inst.delegate(&non_exec, &stage_req).unwrap_err();
    let perm = &perm_err.downcast_ref::<InstallerError>().unwrap().evidence;
    assert_eq!(perm["stage"], "preflight");
    assert_eq!(perm["failure_code"], "candidate_execution_unavailable");
    assert!(perm.get("manager").is_none());

    let stage_ctl_marker = temporary.path.join("stage-contacted-systemctl");
    let stage_ctl_trap = temporary.path.join("systemctl-stage-trap");
    write_owned_file(
        &mut scripts,
        &stage_ctl_trap,
        format!(
            "#!/bin/sh\n: > \"{}\"\nexit 1\n",
            stage_ctl_marker.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let stage_fail_child = temporary.path.join("stage-fail-agmi");
    write_owned_file(
        &mut scripts,
        &stage_fail_child,
        b"#!/bin/sh\nif [ \"$2\" = \"--installer-capabilities\" ]; then\n  printf 'protocol=1\\njournal_schema=5\\ntarget=x86_64-unknown-linux-musl\\n'\n  exit 0\nfi\nprintf '{\"schema\":\"agmi.cli.v1\",\"ok\":false,\"type\":\"error\",\"error\":{\"code\":\"installer_failed\",\"message\":\"unit invalid\",\"details\":{\"stage\":\"staging\",\"staging\":\"published\",\"activation\":\"not_started\",\"failure_code\":\"unit_invalid\"}}}\\n' >&2\nexit 1\n",
        0o700,
    )?;
    let prev_ctl = std::mem::replace(&mut inst.systemctl, stage_ctl_trap);
    let stage_fail_req = Request {
        target: stage_fail_child.to_str().unwrap(),
        ..stage_req
    };
    let sf_err = inst
        .delegate(&stage_fail_child, &stage_fail_req)
        .unwrap_err();
    inst.systemctl = prev_ctl;
    let sf = &sf_err.downcast_ref::<InstallerError>().unwrap().evidence;
    assert_eq!(sf["failure_code"], "unit_invalid");
    assert!(sf.get("manager").is_none());
    assert!(!stage_ctl_marker.exists());
    Ok(())
}

#[test]
fn completed_migration_evidence_requires_affirmative_current_facts() {
    let id = format!("r-{}", "a".repeat(64));
    let tok = json!(format!("agmi.atomic-migration.v1:{}", "b".repeat(64)));
    let current_insp = crate::store::migration::UpgradeInspection {
        kind: UpgradeKind::Compatible,
        source_sha256: "0".repeat(64),
        state_dir: PathBuf::from("/tmp/state"),
        journal_format: Some(CURRENT_JOURNAL_FORMAT),
        paused: Some(true),
        generation: Some(2),
        database_id: Some("1".repeat(32)),
        dispatch_sequence: Some(0),
        pending: None,
    };
    let verified = completed_migration_evidence(
        &id,
        tok.clone(),
        Some(false),
        &current_insp,
        Some(&json!({
            "phase": "complete",
            "pending": false,
            "target_journal_format": CURRENT_JOURNAL_FORMAT,
            "further_migration_required": false,
            "recovery_prerequisite": null
        })),
    );
    assert_eq!(verified["phase"], "complete");
    assert_eq!(verified["pending"], false);
    assert_eq!(verified["target_journal_format"], CURRENT_JOURNAL_FORMAT);
    assert_eq!(verified["further_migration_required"], false);
    assert_eq!(verified.get("recovery_prerequisite"), Some(&Value::Null));

    let older = completed_migration_evidence(
        &id,
        tok.clone(),
        Some(false),
        &current_insp,
        Some(&json!({
            "phase": "complete",
            "pending": false,
            "target_journal_format": 4,
            "further_migration_required": true,
            "recovery_prerequisite": "authority_adoption"
        })),
    );
    assert_ne!(older["phase"], "complete");
    assert_eq!(older["target_journal_format"], 4);
    assert_eq!(older["further_migration_required"], true);
    assert_eq!(older["recovery_prerequisite"], "authority_adoption");

    let foreign = completed_migration_evidence(
        &id,
        tok.clone(),
        Some(false),
        &current_insp,
        Some(&json!({"phase": "complete"})),
    );
    assert_ne!(foreign["phase"], "complete");
    assert!(foreign.get("target_journal_format").is_none());
    assert!(foreign.get("further_migration_required").is_none());
    assert!(foreign.get("recovery_prerequisite").is_none());
    assert!(foreign.get("pending").is_none());

    let absent = completed_migration_evidence(&id, tok.clone(), Some(false), &current_insp, None);
    assert_ne!(absent["phase"], "complete");
    assert_eq!(absent["phase"], "recovery_required");
    assert!(absent.get("target_journal_format").is_none());
    assert!(absent.get("further_migration_required").is_none());
    assert!(absent.get("pending").is_none());

    let pending = completed_migration_evidence(
        &id,
        tok.clone(),
        Some(false),
        &current_insp,
        Some(&json!({
            "phase": "journal_ready",
            "pending": true,
            "target_journal_format": CURRENT_JOURNAL_FORMAT
        })),
    );
    assert_ne!(pending["phase"], "complete");
    assert_eq!(pending["phase"], "recovery_required");
    assert_eq!(pending["pending"], true);
    assert_eq!(pending["target_journal_format"], CURRENT_JOURNAL_FORMAT);
    assert!(pending.get("further_migration_required").is_none());

    let mut config_only_insp = current_insp;
    config_only_insp.journal_format = None;
    let config_only_missing =
        completed_migration_evidence(&id, tok.clone(), Some(false), &config_only_insp, None);
    assert_ne!(config_only_missing["phase"], "complete");
    let config_only_absent = completed_migration_evidence(
        &id,
        tok.clone(),
        Some(false),
        &config_only_insp,
        Some(&json!({"phase": "absent", "journal_present": false})),
    );
    assert_eq!(config_only_absent["phase"], "complete");
    assert_eq!(config_only_absent["pending"], false);
    assert_eq!(
        config_only_absent["target_journal_format"],
        CURRENT_JOURNAL_FORMAT
    );
    let config_only_direct = completed_migration_evidence(
        &id,
        tok,
        Some(false),
        &config_only_insp,
        Some(&json!({"phase": "complete", "branch": "config_only"})),
    );
    assert_eq!(config_only_direct["phase"], "complete");
    assert_eq!(config_only_direct["pending"], false);
}

#[test]
fn manager_loaded_context_accepts_own_unlinked_or_masked_units_and_rejects_foreign() -> Result<()> {
    let temporary = OwnedPath::directory(&std::env::temp_dir(), "agmi-loaded-ctx-test")?;
    let home = temporary.path.join("home");
    fs::create_dir(&home)?;
    let mut inst = Installation::new(home.clone())?;
    fs::create_dir_all(&inst.units)?;
    let state_dir = temporary.path.join("state");
    fs::create_dir(&state_dir)?;
    let control = temporary.path.join("systemctl");
    write_file(
        &control,
        format!(
            r#"#!/bin/sh
state={}
[ "$1" = --user ] || exit 94
shift
[ "$1" = show ] || exit 95
unit="$2"
case "$3" in
--property=LoadState) cat "$state/$unit.load";;
--property=FragmentPath) cat "$state/$unit.frag";;
*) exit 96;;
esac
"#,
            quoted(&state_dir)
        )
        .as_bytes(),
        0o700,
    )?;
    inst.systemctl = control;
    for (unit, _, _) in UNITS {
        fs::write(state_dir.join(format!("{unit}.load")), "not-found\n")?;
        fs::write(state_dir.join(format!("{unit}.frag")), "\n")?;
    }
    assert!(inst.manager_loaded_context().is_ok());

    fs::write(state_dir.join("agmi.service.load"), "loaded\n")?;
    fs::write(
        state_dir.join("agmi.service.frag"),
        format!("{}\n", inst.units.join("agmi.service").display()),
    )?;
    assert!(inst.manager_loaded_context().is_ok());

    fs::write(
        state_dir.join("agmi.service.frag"),
        format!("{}\n", temporary.path.join("other/agmi.service").display()),
    )?;
    assert!(inst.manager_loaded_context().is_err());

    fs::write(state_dir.join("agmi.service.load"), "not-found\n")?;
    fs::write(state_dir.join("agmi-health.timer.load"), "masked\n")?;
    fs::write(state_dir.join("agmi-health.timer.frag"), "\n")?;
    assert!(inst.manager_loaded_context().is_err());

    symlink("/dev/null", inst.units.join("agmi-health.timer"))?;
    assert!(inst.manager_loaded_context().is_ok());
    Ok(())
}

#[test]
fn systemctl_and_probe_strip_inherited_notify_socket() -> Result<()> {
    const INNER: &str = "AGMI_NOTIFY_SOCKET_STRIP_TEST";
    if std::env::var_os(INNER).is_none() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let output = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "installer::native::tests::systemctl_and_probe_strip_inherited_notify_socket",
                "--nocapture",
            ])
            .env(INNER, "1")
            .env("NOTIFY_SOCKET", "/run/user/1000/systemd/notify")
            .output()?;
        ensure!(
            output.status.success(),
            "subprocess test failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    assert!(std::env::var_os("NOTIFY_SOCKET").is_some());
    let temp = tempfile::tempdir()?;
    let mut inst = Installation::new(temp.path().to_path_buf())?;
    let control = temp.path().join("fake-systemctl");
    write_file(
        &control,
        b"#!/bin/sh\nif [ -n \"${NOTIFY_SOCKET:-}\" ]; then echo \"LEAKED=$NOTIFY_SOCKET\" >&2; exit 42; fi\necho ok\n",
        0o700,
    )?;
    inst.systemctl = control;
    let out1 = inst.systemctl(&["show"], false)?;
    assert!(out1.status.success(), "{out1:?}");
    let out2 = inst.systemctl_probe(&["show"], false)?;
    assert!(out2.status.success(), "{out2:?}");
    Ok(())
}
