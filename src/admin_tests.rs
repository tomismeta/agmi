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
