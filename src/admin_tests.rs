use super::*;

#[test]
fn schema_exposes_only_typed_lane_fields() {
    let schema = schema();
    assert_eq!(schema["schema"], "agmi.config");
    let defaults = &schema["defaults"];
    assert!(defaults.get("schema_version").is_none());
    for old in [
        "solver",
        "timeouts",
        "schedule",
        "preparation",
        "participation",
        "excluded_judging_assignments",
    ] {
        assert!(defaults.get(old).is_none());
    }
    assert!(defaults["capabilities"]["mine"].get("model").is_none());
    assert!(
        defaults["capabilities"]["mine"]
            .get("preparation")
            .is_none()
    );
    let settings = schema["settings"].as_array().unwrap();
    let setting = |path: &str| settings.iter().find(|s| s["path"] == path).unwrap();
    assert!(
        !settings
            .iter()
            .any(|setting| setting["path"] == "schema_version")
    );
    assert_eq!(
        setting("capabilities.judge.mode")["enum"],
        json!(["active", "read_only", "off"])
    );
    assert_eq!(
        setting("capabilities.judge.participation.mode")["enum"],
        json!(["strict", "participation_first", "manual"])
    );
    assert!(setting("capabilities.judge.model.model")["enum"].is_null());
    assert_eq!(
        setting("capabilities.answer.participation.max_unresolved_operations")["type"],
        "integer|string"
    );
    assert_eq!(
        setting("capabilities.judge.preparation.max_attempts_per_work")["one_of"][1]["const"],
        "unbounded"
    );
    assert_eq!(
        setting("capabilities.judge.preparation.max_uncertain_replacements_per_work")["default"],
        1
    );
    assert_eq!(
        setting("capabilities.judge.preparation.max_uncertain_replacements_per_work")["maximum"],
        8
    );
    for lane in ["answer", "judge", "mine"] {
        assert_eq!(
            setting(&format!("capabilities.{lane}.timeouts.read_http_seconds"))["type"],
            "integer"
        );
        assert_eq!(
            setting(&format!(
                "capabilities.{lane}.schedule.discovery_retry_seconds"
            ))["type"],
            "integer|null"
        );
        assert_eq!(
            setting(&format!("capabilities.{lane}.schedule.queued_job_polling"))["type"],
            "object|null"
        );
    }
}

#[test]
fn omp_patch_selects_an_independent_native_route() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    let config = Config {
        state_dir: directory.path().join("state"),
        ..Config::default()
    };
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let revision = file_revision(&path).unwrap();
    apply(&path, &revision, br#"{"capabilities":{"answer":{"model":{"harness":"omp","executable":"omp","model":"fixture/model","omp":{"profile":"work","provider_discovery_cwd":"project","env":["OPENAI_API_KEY"]}}}}}"#, false).unwrap();
    let loaded = Config::load(&path).unwrap();
    assert_eq!(
        loaded.capabilities.answer.model.harness,
        crate::config::Harness::Omp
    );
    let route = loaded.capabilities.answer.model.omp.as_ref().unwrap();
    assert_eq!(route.profile.as_deref(), Some("work"));
    assert_eq!(
        route.provider_discovery_cwd.as_deref(),
        Some(directory.path().join("project").as_path())
    );
    assert_eq!(route.env, ["OPENAI_API_KEY"]);
    assert_eq!(
        loaded.capabilities.judge.model.harness,
        crate::config::Harness::Hermes
    );
    assert!(loaded.capabilities.judge.model.omp.is_none());
}

#[test]
fn nested_patch_is_lane_local_and_null_preserves_required_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let revision = file_revision(&path).unwrap();
    apply(&path, &revision, br#"{"capabilities":{"answer":{"schedule":{"retry_seconds":17,"discovery_retry_seconds":5,"queued_job_polling":{"initial_seconds":2,"max_seconds":9}}}}}"#, false).unwrap();
    let loaded = Config::load(&path).unwrap();
    assert_eq!(loaded.capabilities.answer.schedule.retry_seconds, 17);
    assert_eq!(loaded.capabilities.judge.schedule.retry_seconds, 180);
    assert_eq!(loaded.capabilities.mine.schedule.retry_seconds, 180);
    assert_eq!(
        loaded.capabilities.answer.schedule.discovery_retry_seconds,
        Some(5)
    );
    let revision = file_revision(&path).unwrap();
    apply(&path, &revision, br#"{"capabilities":{"answer":{"schedule":{"discovery_retry_seconds":null,"queued_job_polling":null}}}}"#, false).unwrap();
    let loaded = Config::load(&path).unwrap();
    assert_eq!(
        loaded.capabilities.answer.schedule.discovery_retry_seconds,
        None
    );
    assert_eq!(loaded.capabilities.answer.schedule.queued_job_polling, None);
    assert_eq!(loaded.capabilities.answer.schedule.retry_seconds, 17);
    let revision = file_revision(&path).unwrap();
    for patch in [
        br#"{"schema_version":null}"#.as_slice(),
        br#"{"schema_version":1}"#.as_slice(),
        br#"{"capabilities":{"mine":{"model":{}}}}"#.as_slice(),
        br#"{"capabilities":{"judge":{"participation":{"retry_uncertain_answers":true}}}}"#
            .as_slice(),
        br#"{"schedule":{"retry_seconds":1}}"#.as_slice(),
        br#"{"capabilities":{"answer":{"schedule":{"queued_job_polling":{"initial_seconds":2}}}}}"#
            .as_slice(),
    ] {
        assert!(apply(&path, &revision, patch, false).is_err());
        assert_eq!(file_revision(&path).unwrap(), revision);
    }
    assert!(guidance_show(&path, "mine", "user").is_err());
}

#[test]
fn pending_migration_blocks_mutations_but_not_private_reads() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let journal = state.join("state.sqlite3");
    let db = rusqlite::Connection::open(&journal).unwrap();
    db.execute_batch("CREATE TABLE capability_migration(singleton INTEGER PRIMARY KEY, phase TEXT NOT NULL,token TEXT NOT NULL,sealed TEXT NOT NULL); INSERT INTO capability_migration VALUES(1,'journal_ready','private-token-canary','{}');").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config {
        state_dir: state,
        ..Config::default()
    };
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let revision = file_revision(&path).unwrap();
    assert!(show(&path).is_ok());
    assert!(guidance_show(&path, "answer", "user").is_ok());
    for dry_run in [false, true] {
        let error = apply(
            &path,
            &revision,
            br#"{"runtime":{"shutdown_seconds":20}}"#,
            dry_run,
        )
        .unwrap_err();
        assert_eq!(error_code(&error), Some("admin_migration_blocked"));
        assert!(!error.to_string().contains("private-token-canary"));
        assert!(
            guidance_set(
                &path,
                "answer",
                "user",
                &revision,
                "missing",
                b"private guidance",
                dry_run
            )
            .is_err()
        );
    }
    assert_eq!(file_revision(&path).unwrap(), revision);
    assert!(!dir.path().join("answer-guidance.md").exists());
}

#[test]
fn schema_distinguishes_identity_routing_and_trust_changes() {
    let schema = schema();
    let settings = schema["settings"].as_array().unwrap();
    let immutable: Vec<_> = settings
        .iter()
        .filter(|setting| setting["immutable_when_initialized"] == true)
        .map(|setting| setting["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        immutable,
        vec![
            "network.address",
            "network.base_url",
            "network.chain",
            "network.credential_file",
            "state_dir"
        ]
    );
    let routes: Vec<_> = settings
        .iter()
        .filter(|setting| {
            setting["path"]
                .as_str()
                .unwrap()
                .starts_with("network.api.")
        })
        .collect();
    assert!(!routes.is_empty());
    for route in routes {
        assert_eq!(route["immutable_when_initialized"], false);
        assert_eq!(
            route["change_conditions"]["when_initialized"],
            json!(["controller_stopped", "journal_drained"])
        );
    }
    let trust = settings
        .iter()
        .find(|setting| setting["path"] == "network.trusted_origins")
        .unwrap();
    assert_eq!(trust["immutable_when_initialized"], false);
    assert_eq!(
        trust["change_conditions"]["bound_origin_must_remain_authorized"],
        true
    );
    assert_eq!(
        trust["change_conditions"]["credential_delivery_authorization_required"],
        true
    );
}

#[test]
fn guidance_layers_are_discoverable_and_updated_independently() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    assert_eq!(schema()["guidance"]["layers"], json!(["core", "user"]));
    for kind in ["answer", "judge"] {
        for layer in ["core", "user"] {
            let before = guidance_show(&path, kind, layer).unwrap();
            assert_eq!(before["status"], "unconfigured");
            let config_revision = before["config_file_revision"].as_str().unwrap();
            let content = format!("{kind} {layer} private instructions");
            let preview = guidance_set(
                &path,
                kind,
                layer,
                config_revision,
                "missing",
                content.as_bytes(),
                true,
            )
            .unwrap();
            assert_eq!(preview["saved"], false);
            assert!(!dir.path().join(conventional_guidance(kind, layer)).exists());
            guidance_set(
                &path,
                kind,
                layer,
                config_revision,
                "missing",
                content.as_bytes(),
                false,
            )
            .unwrap();
            let after = guidance_show(&path, kind, layer).unwrap();
            assert_eq!(after["status"], "present");
            assert_eq!(after["layer"], layer);
            assert_eq!(after["content"], content);
            assert!(
                guidance_set(
                    &path,
                    kind,
                    layer,
                    config_revision,
                    "missing",
                    b"stale",
                    false,
                )
                .is_err()
            );
        }
    }
    let loaded = Config::load(&path).unwrap();
    assert_eq!(
        &*loaded.capabilities.answer.model.core_guidance,
        "answer core private instructions"
    );
    assert_eq!(
        &*loaded.capabilities.answer.model.guidance,
        "answer user private instructions"
    );
    assert_eq!(
        &*loaded.capabilities.judge.model.core_guidance,
        "judge core private instructions"
    );
    assert_eq!(
        &*loaded.capabilities.judge.model.guidance,
        "judge user private instructions"
    );
    let current = guidance_show(&path, "answer", "core").unwrap();
    assert!(
        guidance_set(
            &path,
            "answer",
            "core",
            current["config_file_revision"].as_str().unwrap(),
            current["guidance_revision"].as_str().unwrap(),
            b" \n",
            false,
        )
        .is_err()
    );
    assert!(guidance_show(&path, "answer", "unknown").is_err());
}

#[test]
fn answerloop_patch_and_schema_expose_optional_stage_fields_and_validate_guidance() {
    let schema = schema();
    let settings = schema["settings"].as_array().unwrap();
    let al = settings
        .iter()
        .find(|s| s["path"] == "capabilities.answer.preparation.answer_loop")
        .unwrap();
    assert_eq!(al["type"], "object|null");
    assert!(al["default"].is_null());
    assert_eq!(al["properties"]["pitch_count"]["maximum"], 8);
    let max_att = settings
        .iter()
        .find(|s| s["path"] == "capabilities.answer.preparation.max_attempts_per_work")
        .unwrap();
    assert_eq!(max_att["one_of"][0]["maximum"], 32);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let rubric = dir.path().join("rubric.md");
    fs::write(&rubric, "Compare mechanism, rigor, and constraint fit.").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&rubric, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let rev = file_revision(&path).unwrap();

    // Unknown field inside answer_loop fails closed.
    assert!(
        apply(
            &path,
            &rev,
            br#"{"capabilities":{"answer":{"preparation":{"answer_loop":{"bogus":true}}}}}"#,
            false,
        )
        .is_err()
    );
    // Valid enabled AnswerLoop patch with private rubric succeeds.
    apply(
        &path,
        &rev,
        br#"{"capabilities":{"answer":{"preparation":{"max_attempts_per_work":12,"answer_loop":{"enabled":true,"pitch_count":2,"max_sharpen_rounds":1,"rubric_file":"rubric.md"}}}}}"#,
        false,
    )
    .unwrap();
    let loaded = Config::load(&path).unwrap();
    assert!(loaded.effective_answer_loop().is_some());

    // Anti-exfiltration: rubric_file cannot target config.toml.
    let rev2 = file_revision(&path).unwrap();
    let err = apply(
        &path,
        &rev2,
        br#"{"capabilities":{"answer":{"preparation":{"answer_loop":{"rubric_file":"config.toml"}}}}}"#,
        false,
    )
    .unwrap_err();
    assert_eq!(error_code(&err), Some("admin_unsafe_target"));

    apply(
        &path,
        &rev2,
        br#"{"capabilities":{"answer":{"preparation":{"answer_loop":null}}}}"#,
        false,
    )
    .unwrap();
    let disabled = Config::load(&path).unwrap();
    assert!(disabled.effective_answer_loop().is_none());
}

#[cfg(unix)]
#[test]
fn apply_rejects_reserved_admission_credential_target() {
    let Ok(home) = crate::store::account_home() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let rev = file_revision(&path).unwrap();
    let forbidden = home.join(".agmi-account-locks").join("deadbeef.admission");
    let patch = serde_json::to_vec(&json!({
        "network": {
            "credential_file": forbidden
        }
    }))
    .unwrap();
    let err = apply(&path, &rev, &patch, false).unwrap_err();
    assert_eq!(error_code(&err), Some("admin_unsafe_target"));
}

#[test]
fn guidance_set_validates_all_aliased_roles_escapes_hardlinks_and_cas_atomicity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let shared = dir.path().join("shared.md");
    let initial = b"Shared guidance content for all aliased roles.";
    fs::write(&shared, initial).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.capabilities.answer.model.guidance_file = Some(PathBuf::from("shared.md"));
    config.capabilities.judge.model.core_guidance_file = Some(PathBuf::from("sub/../shared.md"));
    config.capabilities.answer.preparation.max_attempts_per_work =
        crate::config::CountLimit::Bounded(12);
    config.capabilities.answer.preparation.answer_loop = Some(crate::config::AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        rubric_file: Some(PathBuf::from("shared.md")),
        ..crate::config::AnswerLoopConfig::default()
    });
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

    let show = guidance_show(&path, "answer", "user").unwrap();
    let cfg_rev = show["config_file_revision"].as_str().unwrap();
    let guid_rev = show["guidance_revision"].as_str().unwrap();

    assert!(guidance_set(&path, "answer", "user", cfg_rev, guid_rev, b" \n\t ", false).is_err());
    assert_eq!(fs::read(&shared).unwrap(), initial);

    let oversized_stage = vec![b'a'; crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES + 1];
    assert!(
        guidance_set(
            &path,
            "answer",
            "user",
            cfg_rev,
            guid_rev,
            &oversized_stage,
            false
        )
        .is_err()
    );
    assert_eq!(fs::read(&shared).unwrap(), initial);

    let within_stage = vec![b'b'; crate::config::MAX_ANSWERLOOP_GUIDANCE_BYTES];
    assert!(
        guidance_set(
            &path,
            "answer",
            "user",
            cfg_rev,
            "wrong-revision",
            &within_stage,
            false
        )
        .is_err()
    );
    assert_eq!(fs::read(&shared).unwrap(), initial);

    guidance_set(
        &path,
        "answer",
        "user",
        cfg_rev,
        guid_rev,
        &within_stage,
        false,
    )
    .unwrap();
    assert_eq!(fs::read(&shared).unwrap(), within_stage);

    let show2 = guidance_show(&path, "answer", "user").unwrap();
    let cfg_rev2 = show2["config_file_revision"].as_str().unwrap();
    let guid_rev2 = show2["guidance_revision"].as_str().unwrap();
    let hardlink = dir.path().join("hardlink.md");
    fs::hard_link(&shared, &hardlink).unwrap();
    let err = guidance_set(
        &path, "answer", "user", cfg_rev2, guid_rev2, b"valid", false,
    )
    .unwrap_err();
    assert_eq!(error_code(&err), Some("admin_unsafe_file"));
    assert_eq!(fs::read(&shared).unwrap(), within_stage);
    fs::remove_file(&hardlink).unwrap();

    #[cfg(unix)]
    {
        let sym = dir.path().join("sym-rubric.md");
        std::os::unix::fs::symlink(&shared, &sym).unwrap();
        let mut sym_cfg = Config::parse_bytes(&path, &fs::read(&path).unwrap(), false).unwrap();
        sym_cfg
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_mut()
            .unwrap()
            .rubric_file = Some(PathBuf::from("sym-rubric.md"));
        fs::write(&path, toml::to_string(&sym_cfg).unwrap()).unwrap();
        let show3 = guidance_show(&path, "answer", "user").unwrap();
        let err = guidance_set(
            &path,
            "answer",
            "user",
            show3["config_file_revision"].as_str().unwrap(),
            show3["guidance_revision"].as_str().unwrap(),
            b"valid update",
            false,
        )
        .unwrap_err();
        assert_eq!(error_code(&err), Some("admin_unsafe_file"));
        assert_eq!(fs::read(&shared).unwrap(), within_stage);
    }
}

#[test]
fn guidance_set_includes_bundled_answerloop_layers_and_propagates_sibling_read_failures() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let shared = dir.path().join("shared.md");
    let initial = b"Initial aliased answer guidance.";
    fs::write(&shared, initial).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.capabilities.answer.model.guidance_file = Some(PathBuf::from("shared.md"));
    config.capabilities.answer.model.core_guidance_file = Some(PathBuf::from("sub/../shared.md"));
    config.capabilities.answer.preparation.max_attempts_per_work =
        crate::config::CountLimit::Bounded(12);
    config.capabilities.answer.preparation.answer_loop = Some(crate::config::AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        rubric_file: None,
        ..crate::config::AnswerLoopConfig::default()
    });
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

    let show = guidance_show(&path, "answer", "user").unwrap();
    let cfg_rev = show["config_file_revision"].as_str().unwrap();
    let guid_rev = show["guidance_revision"].as_str().unwrap();

    let payload = vec![1u8; 43_689];
    let err =
        guidance_set(&path, "answer", "user", cfg_rev, guid_rev, &payload, false).unwrap_err();
    assert_eq!(error_code(&err), Some("admin_validation"));
    assert_eq!(fs::read(&shared).unwrap(), initial);

    config
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_mut()
        .unwrap()
        .sharpen_guidance_file = Some(PathBuf::from("missing-sharpen.md"));
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let show2 = guidance_show(&path, "answer", "user").unwrap();
    let err_missing = guidance_set(
        &path,
        "answer",
        "user",
        show2["config_file_revision"].as_str().unwrap(),
        show2["guidance_revision"].as_str().unwrap(),
        b"Small valid update.",
        false,
    )
    .unwrap_err();
    assert_eq!(error_code(&err_missing), Some("admin_guidance_missing"));
    assert_eq!(fs::read(&shared).unwrap(), initial);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_sibling = dir.path().join("missing-sharpen.md");
        fs::write(&bad_sibling, b"world-readable sibling").unwrap();
        fs::set_permissions(&bad_sibling, fs::Permissions::from_mode(0o644)).unwrap();
        let err_perm = guidance_set(
            &path,
            "answer",
            "user",
            show2["config_file_revision"].as_str().unwrap(),
            show2["guidance_revision"].as_str().unwrap(),
            b"Small valid update.",
            false,
        )
        .unwrap_err();
        assert_eq!(error_code(&err_perm), Some("admin_unsafe_file"));
        assert_eq!(fs::read(&shared).unwrap(), initial);
    }
}

#[test]
fn origin_policy_admin_enable_patch_conflict_guard_and_disable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let companion = crate::fs_util::origins_companion_path(&path);
    let config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let lane_rev_before = Config::load(&path)
        .unwrap()
        .lane_revision(LaneId::Answer)
        .unwrap();

    // Schema documents origin_policy separately without adding it to config.toml patch_shape.
    let sch = schema();
    assert_eq!(
        sch["origin_policy"]["companion_path"],
        "<config>.origins.toml"
    );

    // Initial state: single-origin, companion missing.
    let before = show(&path).unwrap();
    let rev = before["file_revision"].as_str().unwrap().to_owned();
    assert_eq!(before["origins_file_revision"], "missing");
    assert_eq!(before["origin_policy"]["enabled"], false);

    // Dry-run minepoa-mirror enable writes nothing.
    let dry = apply_minepoa_mirror(&path, true, &rev, "missing", true).unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["changed"], true);
    assert!(!companion.exists());

    // Real minepoa-mirror enable authorizes .org in config.toml AND writes minimal .origins.toml.
    let enabled = apply_minepoa_mirror(&path, true, &rev, "missing", false).unwrap();
    assert_eq!(enabled["origin_policy"]["enabled"], true);
    assert!(companion.exists());
    let rev2 = enabled["file_revision"].as_str().unwrap().to_owned();
    let orig_rev2 = enabled["origins_file_revision"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(orig_rev2, "missing");

    // Stale companion revision conflict returns structured OriginsFile details.
    let stale_err =
        apply_origins(&path, br#"{"sticky_seconds": 60}"#, &rev2, "missing", false).unwrap_err();
    let details = revision_conflict_details(&stale_err).unwrap();
    assert_eq!(details["flag"], "--expected-origins-revision");
    assert_eq!(details["revision_field"], "origins_file_revision");
    assert_eq!(details["current_revision"], orig_rev2);

    // Tuning companion leaves Answer lane_revision untouched.
    let tuned = apply_origins(
        &path,
        br#"{"sticky_seconds": 120, "connect_timeout_seconds": 3, "read_attempt_seconds": 10}"#,
        &rev2,
        &orig_rev2,
        false,
    )
    .unwrap();
    assert_eq!(tuned["origin_policy"]["sticky_seconds"], 120);
    assert_eq!(tuned["origin_policy"]["connect_timeout_seconds"], 3);
    let orig_rev3 = tuned["origins_file_revision"].as_str().unwrap().to_owned();
    assert_eq!(
        Config::load(&path)
            .unwrap()
            .lane_revision(LaneId::Answer)
            .unwrap(),
        lane_rev_before
    );

    // Main config apply MUST refuse untrusting .org while .origins.toml still references it.
    let untrust_err = apply(
        &path,
        &rev2,
        br#"{"network":{"trusted_origins":["https://minepoa.com"]}}"#,
        false,
    )
    .unwrap_err();
    assert_eq!(error_code(&untrust_err), Some("admin_validation"));

    // Minepoa-mirror disable removes companion FIRST and then untrusts .org cleanly.
    let disabled = apply_minepoa_mirror(&path, false, &rev2, &orig_rev3, false).unwrap();
    assert_eq!(disabled["origin_policy"]["enabled"], false);
    assert_eq!(disabled["origins_file_revision"], "missing");
    assert!(!companion.exists());
    let final_cfg = Config::load(&path).unwrap();
    assert_eq!(
        final_cfg.network.trusted_origins,
        vec!["https://minepoa.com".to_owned()]
    );
}

#[test]
fn n_minus_1_credential_aliasing_origins_companion_is_preserved_across_inspection_and_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let companion = crate::fs_util::origins_companion_path(&path);
    let secret = b"pk_n_minus_1_secret_do_not_delete_or_leak\n";
    fs::write(&companion, secret).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&companion, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.network.credential_file = companion.clone();
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

    // 1. Passive companion loading rejects without reading or leaking credential bytes.
    let loaded_cfg = Config::load(&path).unwrap();
    let load_err = loaded_cfg.load_origin_policy(&path).unwrap_err();
    assert_eq!(
        load_err
            .downcast_ref::<crate::config::ConfigDiagnostic>()
            .unwrap()
            .reason(),
        "origin_policy_unsafe_target"
    );
    assert!(!load_err.to_string().contains("pk_n_minus_1_secret"));

    // 2. admin::show and admin::check reject without treating credential as companion or leaking bytes.
    let show_err = show(&path).unwrap_err();
    assert_eq!(error_code(&show_err), Some("admin_unsafe_target"));
    assert!(!show_err.to_string().contains("pk_n_minus_1_secret"));

    let check_err = check(&path).unwrap_err();
    assert_eq!(
        check_err
            .downcast_ref::<crate::config::ConfigDiagnostic>()
            .unwrap()
            .reason(),
        "origin_policy_unsafe_target"
    );
    assert!(!check_err.to_string().contains("pk_n_minus_1_secret"));

    let cfg_rev = file_revision(&path).unwrap();
    let cred_rev = digest(secret);

    // 3. Companion removal (null) with matching AND mismatched revision fails with admin_unsafe_target
    //    (closing both the unlink hazard and the revision-conflict digest oracle).
    let remove_err = apply_origins(&path, b"null", &cfg_rev, &cred_rev, false).unwrap_err();
    assert_eq!(error_code(&remove_err), Some("admin_unsafe_target"));
    assert_eq!(fs::read(&companion).unwrap(), secret);

    let oracle_err = apply_origins(&path, b"null", &cfg_rev, "missing", false).unwrap_err();
    assert_eq!(error_code(&oracle_err), Some("admin_unsafe_target"));
    assert!(revision_conflict_details(&oracle_err).is_none());
    assert_eq!(fs::read(&companion).unwrap(), secret);

    // 4. Companion patch fails with admin_unsafe_target and leaves credential untouched.
    let patch_err = apply_origins(
        &path,
        br#"{"base_url":"https://minepoa.com","chain":"poa-mainnet-1","fallback_origins":[]}"#,
        &cfg_rev,
        &cred_rev,
        false,
    )
    .unwrap_err();
    assert_eq!(error_code(&patch_err), Some("admin_unsafe_target"));
    assert_eq!(fs::read(&companion).unwrap(), secret);

    // 5. MinePOA mirror enable/disable and main config apply also refuse before reading/touching it.
    let mirror_enable_err =
        apply_minepoa_mirror(&path, true, &cfg_rev, &cred_rev, false).unwrap_err();
    assert_eq!(error_code(&mirror_enable_err), Some("admin_unsafe_target"));
    assert_eq!(fs::read(&companion).unwrap(), secret);

    let mirror_disable_err =
        apply_minepoa_mirror(&path, false, &cfg_rev, &cred_rev, false).unwrap_err();
    assert_eq!(error_code(&mirror_disable_err), Some("admin_unsafe_target"));
    assert_eq!(fs::read(&companion).unwrap(), secret);

    let main_apply_err = apply(
        &path,
        &cfg_rev,
        br#"{"runtime":{"shutdown_seconds":25}}"#,
        false,
    )
    .unwrap_err();
    assert_eq!(error_code(&main_apply_err), Some("admin_unsafe_target"));
    assert_eq!(fs::read(&companion).unwrap(), secret);
}

#[test]
fn routing_change_while_account_lock_held_reports_runtime_active() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.network.chain = format!(
        "test-lock-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("unused-credential");
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let loaded = Config::load(&path).unwrap();
    // Initialize state directory and hold the real account writer lock.
    let (_held, _store) = AccountLock::acquire(&loaded).unwrap();

    // Direct stopped lock acquisition returns AccountLockHeldError recognized by is_account_lock_held.
    let Err(second) = AccountLock::stopped(&loaded) else {
        panic!("expected AccountLock::stopped to fail while lock held");
    };
    assert!(crate::store::is_account_lock_held(&second));

    // API routing change while writer lock is held preserves `admin_routing_runtime_active`.
    let rev = file_revision(&path).unwrap();
    let err = apply(
        &path,
        &rev,
        br#"{"network":{"api":{"chain_path":"/v2/{chain}"}}}"#,
        true,
    )
    .unwrap_err();
    assert_eq!(error_code(&err), Some("admin_routing_runtime_active"));
}
