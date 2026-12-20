use super::*;

#[test]
fn count_limits_are_explicit_and_preserve_numeric_serialization() {
    for (text, limit) in [
        ("4", CountLimit::Bounded(4)),
        ("\"unbounded\"", CountLimit::Unbounded),
    ] {
        assert_eq!(serde_json::from_str::<CountLimit>(text).unwrap(), limit);
        assert_eq!(serde_json::to_string(&limit).unwrap(), text);
    }
    for text in [
        "0",
        "-1",
        "4294967296",
        "1.5",
        "\"4\"",
        "\"Unlimited\"",
        "null",
    ] {
        assert!(serde_json::from_str::<CountLimit>(text).is_err(), "{text}");
    }
    let finite = CountLimit::Bounded(4);
    assert!(finite.allows(3));
    assert!(!finite.allows(4));
    assert!(CountLimit::Unbounded.allows(u64::MAX));
    assert_eq!(finite.intersect(CountLimit::Unbounded), finite);
    assert_eq!(CountLimit::Unbounded.intersect(finite), finite);
    assert_eq!(finite.intersect(2.into()), CountLimit::Bounded(2));
    assert_eq!(CountLimit::Unbounded.finite(), None);
}

#[test]
fn unbounded_and_uncertain_replacement_defaults_are_independent() {
    let config: Config = toml::from_str("[capabilities.judge.preparation]\nmax_attempts_per_work='unbounded'\n[capabilities.answer.participation]\nmax_unresolved_operations='unbounded'").unwrap();
    config.validate().unwrap();
    assert!(!config.capabilities.judge.preparation.while_blocked);
    assert!(!config.capabilities.judge.preparation.retry_uncertain);
    assert_eq!(
        config
            .capabilities
            .judge
            .preparation
            .max_uncertain_replacements_per_work,
        1
    );
    assert_eq!(
        config.capabilities.answer.participation.mode,
        ParticipationMode::Strict
    );
    let mut preparation = config.capabilities.judge.preparation;
    assert!(
        serde_json::to_value(preparation)
            .unwrap()
            .get("max_uncertain_replacements_per_work")
            .is_none()
    );
    preparation.max_uncertain_replacements_per_work = 0;
    assert_eq!(
        serde_json::to_value(preparation).unwrap()["max_uncertain_replacements_per_work"],
        0
    );
    let mut invalid = config;
    invalid
        .capabilities
        .judge
        .preparation
        .max_uncertain_replacements_per_work = 9;
    assert!(invalid.validate().is_err());
}

#[test]
fn producer_revision_ignores_policy_but_binds_route_and_guidance() {
    let original = Config::default();
    let revision = original.producer_revision(LaneId::Answer).unwrap();
    let mut changed = original.clone();
    changed.capabilities.answer.mode = Mode::Off;
    changed.capabilities.answer.schedule.retry_seconds += 1;
    changed.capabilities.answer.timeouts.model_seconds += 1;
    changed
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = CountLimit::Unbounded;
    changed
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = CountLimit::Unbounded;
    assert_eq!(changed.producer_revision(LaneId::Answer).unwrap(), revision);
    assert_ne!(
        changed.lane_revision(LaneId::Answer).unwrap(),
        original.lane_revision(LaneId::Answer).unwrap()
    );
    changed.capabilities.answer.model.guidance = Arc::from("new guidance");
    assert_ne!(changed.producer_revision(LaneId::Answer).unwrap(), revision);
    changed = original.clone();
    changed
        .capabilities
        .answer
        .model
        .model
        .push_str("-different");
    assert_ne!(changed.producer_revision(LaneId::Answer).unwrap(), revision);
    changed.guidance_loaded = false;
    assert!(changed.producer_revision(LaneId::Answer).is_err());
}

#[test]
fn retired_marker_and_legacy_and_inappropriate_fields_reject() {
    for text in [
        "schema_version=2",
        "schema_version=1",
        "schema_version=3",
        "schema_version='2'",
    ] {
        assert!(toml::from_str::<Config>(text).is_err());
    }
    let defaults: Config = toml::from_str("").unwrap();
    defaults.validate().unwrap();
    for table in [
        "[solver]",
        "[timeouts]",
        "[schedule]",
        "[preparation]",
        "[participation]",
        "[capabilities.mine.model]",
        "[capabilities.mine.preparation]",
        "[capabilities.mine.timeouts]\nmodel_seconds=1",
        "[capabilities.judge.participation]\nretry_uncertain_answers=true",
        "[capabilities.mine.participation]\nmax_historical_unknown_answers=1",
        "[capabilities.answer.participation]\nanswer_reserved_slots=1",
        "[capabilities.answer.participation]\nallow_answer=true",
        "[capabilities.answer.schedule]\ninterval_seconds=1",
        "[capabilities.judge.schedule]\neach_epoch=true",
        "[capabilities]\nanswer='active'",
        "excluded_judging_assignments=[]",
    ] {
        assert!(toml::from_str::<Config>(table).is_err(), "{table}");
    }
}

#[test]
fn defaults_and_partial_tables_preserve_lane_permissions() {
    let config: Config = toml::from_str("[capabilities.judge.preparation]\nmax_attempts_per_work=3\n[capabilities.answer.timeouts]\nhttp_seconds=17").unwrap();
    for kind in LaneId::ALL {
        assert_eq!(config.mode(kind), Mode::ReadOnly);
        assert_eq!(config.participation(kind).mode, ParticipationMode::Strict);
        assert_eq!(
            config.participation(kind).max_unresolved_operations,
            CountLimit::Bounded(4)
        );
        assert_eq!(config.timeouts(kind).read_http_seconds, 90);
        assert_eq!(config.schedule(kind).observation_max_age_seconds, 120);
    }
    assert!(config.capabilities.answer.preparation.while_blocked);
    assert!(!config.capabilities.judge.preparation.while_blocked);
    assert_eq!(
        config.capabilities.judge.preparation.max_attempts_per_work,
        CountLimit::Bounded(3)
    );
    assert!(
        !config
            .capabilities
            .answer
            .participation
            .retry_uncertain_answers
    );
    assert!(!config.capabilities.mine.schedule.each_epoch);
    assert_eq!(config.timeouts(LaneId::Answer).http_seconds, 17);
    assert_eq!(config.timeouts(LaneId::Judge).http_seconds, 90);
    assert!(config.model(LaneId::Mine).is_none());
    assert!(config.preparation(LaneId::Mine).is_none());
}

#[test]
fn independent_policies_and_lane_digests_round_trip() {
    let original = Config::default();
    let mut changed = original.clone();
    changed.capabilities.answer.model.model = "exact-provider/model".into();
    changed.capabilities.answer.timeouts.model_seconds = 42;
    changed.capabilities.answer.schedule.discovery_retry_seconds = Some(7);
    changed
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = 8.into();
    changed.capabilities.answer.participation.mode = ParticipationMode::ParticipationFirst;
    changed
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = 9.into();
    changed.validate().unwrap();
    assert_ne!(
        changed.lane_revision(LaneId::Answer).unwrap(),
        original.lane_revision(LaneId::Answer).unwrap()
    );
    for kind in [LaneId::Judge, LaneId::Mine] {
        assert_eq!(
            changed.lane_revision(kind).unwrap(),
            original.lane_revision(kind).unwrap()
        );
        assert_eq!(changed.schedule(kind), original.schedule(kind));
        assert_eq!(changed.participation(kind), original.participation(kind));
    }
    assert_ne!(changed.revision().unwrap(), original.revision().unwrap());
    let decoded: Config = toml::from_str(&toml::to_string(&changed).unwrap()).unwrap();
    assert_eq!(decoded.capabilities, changed.capabilities);
    changed.identity.retry_seconds = 22;
    changed.runtime.shutdown_seconds = 12;
    assert_eq!(
        changed.lane_revision(LaneId::Mine).unwrap(),
        original.lane_revision(LaneId::Mine).unwrap()
    );
}

#[test]
fn queued_policy_and_all_lane_budget_bounds_validate() {
    let mut config = Config::default();
    for kind in LaneId::ALL {
        assert_eq!(config.schedule(kind).queued_job_polling, None);
    }
    for (initial_seconds, max_seconds) in [(0, 30), (2, 0), (31, 30), (1, u64::MAX)] {
        config.capabilities.judge.schedule.queued_job_polling = Some(QueuedJobPolling {
            initial_seconds,
            max_seconds,
        });
        assert!(config.validate().is_err());
    }
    config.capabilities.judge.schedule.queued_job_polling = Some(QueuedJobPolling {
        initial_seconds: 2,
        max_seconds: 30,
    });
    config.validate().unwrap();
    assert_eq!(config.schedule(LaneId::Answer).queued_job_polling, None);
    assert!(
        toml::from_str::<Config>(
            "[capabilities.mine.schedule.queued_job_polling]\ninitial_seconds=2"
        )
        .is_err()
    );
    for cap in [0, 9] {
        config.capabilities.judge.preparation.max_attempts_per_work = cap.into();
        assert!(config.validate().is_err());
    }
    config.capabilities.judge.preparation.max_attempts_per_work = 2.into();
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = 0.into();
    assert!(config.validate().is_err());
    config
        .capabilities
        .mine
        .participation
        .max_unresolved_operations = 1.into();
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 0;
    assert!(config.validate().is_err());
    config
        .capabilities
        .answer
        .participation
        .max_answer_attempts_per_epoch = 2;
    config.capabilities.answer.schedule.discovery_retry_seconds = Some(0);
    assert!(config.validate().is_err());
    config.capabilities.answer.schedule.discovery_retry_seconds = None;
    config.identity.read_http_seconds = 0;
    assert!(config.validate().is_err());
}
#[test]
fn observation_freshness_is_independent_and_refresh_caps_include_jitter() {
    let mut config = Config::default();
    for kind in LaneId::ALL {
        // Targeted pacing stays clamped at half observation_max_age_seconds.
        assert_eq!(config.discovery_poll_seconds(kind, 30), 60);
        // Ordinary background discovery spreads deterministically across [60, 90] at defaults.
        assert_eq!(config.ordinary_discovery_spread_window(kind), 30);
        assert_eq!(config.ordinary_discovery_cadence(kind, 0).delay, 60);
        assert_eq!(config.ordinary_discovery_cadence(kind, 30).delay, 90);
        // Default policy ceiling = M (90) + E(M=90) (14) = 104.
        assert_eq!(config.ordinary_discovery_max_ceiling_seconds(kind), 104);
    }
    config.capabilities.answer.timeouts.read_http_seconds = 1;
    config.capabilities.answer.schedule.poll_seconds = 30;
    assert_eq!(config.discovery_poll_seconds(LaneId::Answer, 0), 30);
    assert_eq!(config.discovery_poll_seconds(LaneId::Answer, 90), 60);
    assert_eq!(
        config.ordinary_discovery_cadence(LaneId::Answer, 0).delay,
        30
    );
    assert_eq!(
        config.ordinary_discovery_cadence(LaneId::Answer, 30).delay,
        60
    );
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 10;
    assert_eq!(config.discovery_poll_seconds(LaneId::Answer, 90), 5);
    assert_eq!(config.ordinary_discovery_spread_window(LaneId::Answer), 2);
    assert_eq!(
        config.ordinary_discovery_cadence(LaneId::Answer, 90).delay,
        7
    );
    config
        .capabilities
        .answer
        .schedule
        .observation_max_age_seconds = 1;
    assert_eq!(config.discovery_poll_seconds(LaneId::Answer, 90), 1);
    assert_eq!(config.ordinary_discovery_spread_window(LaneId::Answer), 0);
    assert_eq!(
        config.ordinary_discovery_cadence(LaneId::Answer, 90).delay,
        1
    );
    for invalid in [0, u64::MAX] {
        for kind in LaneId::ALL {
            let mut config = Config::default();
            match kind {
                LaneId::Answer => {
                    config
                        .capabilities
                        .answer
                        .schedule
                        .observation_max_age_seconds = invalid;
                }
                LaneId::Judge => {
                    config
                        .capabilities
                        .judge
                        .schedule
                        .observation_max_age_seconds = invalid;
                }
                LaneId::Mine => {
                    config
                        .capabilities
                        .mine
                        .schedule
                        .observation_max_age_seconds = invalid;
                }
            }
            assert!(config.validate().is_err(), "{kind:?}: {invalid}");
        }
    }
}
#[test]
fn judging_exclusions_default_empty_validate_and_change_revision() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "").unwrap();
    let original = Config::load(&path).unwrap();
    assert!(original.capabilities.judge.excluded_assignments.is_empty());
    let id = "aB".repeat(32);
    std::fs::write(
        &path,
        format!("[capabilities.judge]\nexcluded_assignments = ['{id}', '{id}']\n"),
    )
    .unwrap();
    let changed = Config::load(&path).unwrap();
    assert_eq!(
        changed.capabilities.judge.excluded_assignments,
        vec![id.to_ascii_lowercase()]
    );
    assert!(changed.judging_assignment_excluded(&id.to_lowercase()));
    assert!(!changed.judging_assignment_excluded(&"c".repeat(64)));
    assert_ne!(original.revision().unwrap(), changed.revision().unwrap());
    assert_eq!(
        Config::load_metadata(&path).unwrap().revision().unwrap(),
        changed.revision().unwrap()
    );
    for invalid in [
        String::new(),
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        format!("{} ", "a".repeat(63)),
        "é".repeat(32),
        "private-exclusion-canary".into(),
    ] {
        std::fs::write(
            &path,
            format!("[capabilities.judge]\nexcluded_assignments = ['{invalid}']\n"),
        )
        .unwrap();
        let error = Config::load(&path).unwrap_err().to_string();
        assert!(!error.contains(&invalid) || invalid.is_empty());
        assert!(Config::load_metadata(&path).is_err());
    }
    // The existing whole-configuration size bound is the only count limit.
    let mut many = original.clone();
    many.capabilities.judge.excluded_assignments = (0..512).map(|n| format!("{n:064x}")).collect();
    std::fs::write(&path, toml::to_string(&many).unwrap()).unwrap();
    assert_eq!(
        Config::load(&path)
            .unwrap()
            .capabilities
            .judge
            .excluded_assignments
            .len(),
        512
    );
}

#[test]
fn active_requires_identity_and_timings_are_bounded() {
    let mut config = Config::default();
    config.capabilities.answer.mode = Mode::Active;
    assert!(config.validate().is_err());
    config.capabilities.answer.mode = Mode::Off;
    config.capabilities.answer.schedule.poll_seconds = 0;
    assert!(config.validate().is_err());
    config.capabilities.answer.schedule.poll_seconds = 60;
    config.capabilities.answer.timeouts.http_seconds = u64::MAX;
    assert!(config.validate().is_err());
    config.capabilities.answer.timeouts.http_seconds = 86400;
    config.capabilities.answer.timeouts.model_seconds = 86400;
    config.capabilities.mine.schedule.interval_seconds = 365 * 86400;
    assert!(config.validate().is_ok());
}
#[test]
fn unsafe_origins_and_paths_are_rejected() {
    for origin in [
        "http://example.com",
        "https://example.com",
        "https://minepoa.com:8443",
        "https://sub.minepoa.com",
        "https://user:secret@example.com",
        "https://example.com/api",
        "https://example.com?key=secret",
        "https://example.com/#x",
        "https://example.com/../",
    ] {
        assert!(validate_origin(origin).is_err(), "{origin}");
    }
    for origin in [
        "https://minepoa.com",
        "https://minepoa.com:443",
        "http://127.0.0.1:8123",
        "http://[::1]:8123",
    ] {
        assert!(validate_origin(origin).is_ok(), "{origin}");
    }
    assert!(!safe_segment("../mainnet", 64));
    assert!(!valid_address("poa1invalid/path"));
    assert!(valid_address(&format!("poa1{}", "1".repeat(32))));
}
#[test]
fn nested_unknown_fields_fail_and_paths_are_config_relative() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    let mut config = Config {
        state_dir: "data".into(),
        ..Config::default()
    };
    config.network.credential_file = "key".into();
    config.capabilities.answer.model.executable = "./adapter".into();
    let text = toml::to_string(&config).unwrap();
    std::fs::write(&file, &text).unwrap();
    let loaded = Config::load(&file).unwrap();
    assert_eq!(loaded.state_dir, dir.path().join("data"));
    assert_eq!(loaded.network.credential_file, dir.path().join("key"));
    assert_eq!(
        loaded.capabilities.answer.model.executable,
        dir.path().join("adapter")
    );
    std::fs::write(
        &file,
        text.replace("[network]", "[network]\napi_key = 'never-print-this'"),
    )
    .unwrap();
    let error = Config::load(&file).unwrap_err().to_string();
    assert!(!error.contains("never-print-this"));
    assert!(toml::from_str::<Config>("unknown = 1").is_err());
}

#[test]
fn new_account_default_matches_config_resolution_and_relative_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    let parsed = Config::parse_bytes(&file, b"", false).unwrap();
    assert_eq!(default_state_dir_for_config(&file), parsed.state_dir);
    let serialized = toml::to_string(&Config::default()).unwrap();
    assert_eq!(
        default_state_dir_for_config(&file),
        Config::parse_bytes(&file, serialized.as_bytes(), false)
            .unwrap()
            .state_dir
    );
    // The default without a platform data root remains config-relative.
    let fallback = Config::parse_bytes(&file, b"state_dir = './agmi'", false).unwrap();
    assert_eq!(
        fallback.state_dir,
        resolve_path(dir.path(), Path::new("./agmi"))
    );
    assert_eq!(fallback.state_dir, dir.path().join("agmi"));
}

#[test]
fn guidance_edits_change_revision_without_mutating_snapshots_or_exposing_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let guidance = dir.path().join("voice.md");
    let mut config = Config::default();
    config.capabilities.answer.model.guidance_file = Some("voice.md".into());
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    std::fs::write(
        &guidance,
        "private-guidance-canary: emphasize verification costs",
    )
    .unwrap();
    let first = Config::load(&path).unwrap();
    assert_eq!(
        first.capabilities.answer.model.guidance_file.as_ref(),
        Some(&guidance)
    );
    assert!(
        first
            .capabilities
            .answer
            .model
            .guidance
            .contains("verification costs")
    );
    assert!(first.capabilities.judge.model.guidance.is_empty());
    let public = format!("{} {first:?}", serde_json::to_string(&first).unwrap());
    assert!(!public.contains("private-guidance-canary"));
    std::fs::write(&guidance, "emphasize credible failure modes").unwrap();
    let second = Config::load(&path).unwrap();
    assert_ne!(first.revision().unwrap(), second.revision().unwrap());
    assert_ne!(
        first.lane_revision(LaneId::Answer).unwrap(),
        second.lane_revision(LaneId::Answer).unwrap()
    );
    assert_eq!(
        first.lane_revision(LaneId::Judge).unwrap(),
        second.lane_revision(LaneId::Judge).unwrap()
    );
    assert_eq!(
        first.lane_revision(LaneId::Mine).unwrap(),
        second.lane_revision(LaneId::Mine).unwrap()
    );
    assert!(
        first
            .capabilities
            .answer
            .model
            .guidance
            .contains("verification costs")
    );
    assert_eq!(
        &*second.capabilities.answer.model.guidance,
        "emphasize credible failure modes"
    );
    std::fs::write(&guidance, "").unwrap();
    assert!(
        Config::load(&path)
            .unwrap()
            .capabilities
            .answer
            .model
            .guidance
            .is_empty()
    );
    std::fs::remove_file(&guidance).unwrap();
    assert!(Config::load(&path).is_err());
    let metadata = Config::load_metadata(&path).unwrap();
    assert!(metadata.optional_revision().unwrap().is_none());
    assert!(metadata.revision().is_err());
}

#[test]
fn schedule_rejects_unrepresentable_waits_and_allows_disabling_stagger() {
    let mut config = Config::default();
    config.capabilities.answer.schedule.jitter_seconds = 0;
    config.capabilities.answer.schedule.retry_seconds = 1200;
    config.capabilities.answer.schedule.backoff_max_seconds = 900;
    config.validate().unwrap();
    config.capabilities.answer.schedule.jitter_seconds = u64::MAX;
    assert!(config.validate().is_err());
    config.capabilities.answer.schedule.jitter_seconds = 0;
    config.capabilities.answer.schedule.backoff_max_seconds = 0;
    assert!(config.validate().is_err());
}

#[test]
fn core_guidance_requires_active_routes_and_remains_recoverable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = Config::default();
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    assert!(Config::load(&path).is_ok());
    config.capabilities.answer.mode = Mode::Active;
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = "credential".into();
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    assert!(Config::load(&path).is_err());
    assert!(Config::load_metadata(&path).is_ok());
    config.capabilities.answer.model.core_guidance_file = Some("core.md".into());
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    assert!(Config::load(&path).is_err());
    std::fs::write(dir.path().join("core.md"), " \n").unwrap();
    assert!(Config::load(&path).is_err());
    std::fs::write(dir.path().join("core.md"), "Produce an original mechanism.").unwrap();
    assert!(Config::load(&path).is_ok());
    config.capabilities.judge.mode = Mode::Active;
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    assert!(Config::load(&path).is_err());
    assert!(Config::load_metadata(&path).is_ok());
}

#[test]
fn core_edits_reload_both_routes_without_exposing_or_mutating_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = Config::default();
    config.capabilities.answer.model.core_guidance_file = Some("answer-core.md".into());
    config.capabilities.judge.model.core_guidance_file = Some("judge-core.md".into());
    std::fs::write(
        dir.path().join("answer-core.md"),
        "private-answer-core-canary",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("judge-core.md"),
        "private-judge-core-canary",
    )
    .unwrap();
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let first = Config::load(&path).unwrap();
    assert_eq!(
        first.capabilities.answer.model.core_guidance_file,
        Some(dir.path().join("answer-core.md"))
    );
    let public = format!("{} {first:?}", serde_json::to_string(&first).unwrap());
    assert!(!public.contains("private-answer-core-canary"));
    assert!(!public.contains("private-judge-core-canary"));
    std::fs::write(
        dir.path().join("answer-core.md"),
        "Updated answer instructions.",
    )
    .unwrap();
    let second = Config::load(&path).unwrap();
    assert_ne!(first.revision().unwrap(), second.revision().unwrap());
    assert_ne!(
        first.lane_revision(LaneId::Answer).unwrap(),
        second.lane_revision(LaneId::Answer).unwrap()
    );
    assert_eq!(
        first.lane_revision(LaneId::Judge).unwrap(),
        second.lane_revision(LaneId::Judge).unwrap()
    );
    assert_eq!(
        &*first.capabilities.answer.model.core_guidance,
        "private-answer-core-canary"
    );
    std::fs::write(
        dir.path().join("judge-core.md"),
        "Updated judging instructions.",
    )
    .unwrap();
    let third = Config::load(&path).unwrap();
    assert_ne!(second.revision().unwrap(), third.revision().unwrap());
    assert_ne!(
        second.lane_revision(LaneId::Judge).unwrap(),
        third.lane_revision(LaneId::Judge).unwrap()
    );
    assert_eq!(
        second.lane_revision(LaneId::Answer).unwrap(),
        third.lane_revision(LaneId::Answer).unwrap()
    );
    assert_eq!(
        &*second.capabilities.judge.model.core_guidance,
        "private-judge-core-canary"
    );
    assert!(
        Config::load_metadata(&path)
            .unwrap()
            .optional_revision()
            .unwrap()
            .is_none()
    );
}

#[test]
fn guidance_rejects_binary_oversized_and_nonregular_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guidance");
    let cfg = dir.path().join("config.toml");
    let cred = dir.path().join("cred.secret");
    let state = dir.path().join("state");
    let reserved = crate::fs_util::ReservedContext {
        config_path: &cfg,
        credential_file: &cred,
        state_dir: &state,
    };
    std::fs::write(&path, [0xff]).unwrap();
    assert!(read_guidance_checked(&path, LaneId::Answer, "user", &reserved).is_err());
    std::fs::write(&path, vec![b'a'; MAX_GUIDANCE_BYTES + 1]).unwrap();
    assert!(read_guidance_checked(&path, LaneId::Answer, "user", &reserved).is_err());
    assert!(read_guidance_checked(dir.path(), LaneId::Answer, "user", &reserved).is_err());
}

#[test]
fn omp_harness_transition_requires_a_qualified_route_and_local_effort() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    let config = Config {
        state_dir: directory.path().join("state"),
        ..Config::default()
    };
    let before = toml::to_string(&config).unwrap();
    std::fs::write(&path, &before).unwrap();
    let revision = crate::admin::file_revision(&path).unwrap();
    for patch in [
            br#"{"capabilities":{"answer":{"model":{"harness":"omp","executable":"omp"}}}}"#.as_slice(),
            br#"{"capabilities":{"answer":{"model":{"harness":"omp","executable":"omp","model":"opencode-go/glm-5.3","reasoning":"ultra"}}}}"#.as_slice(),
            br#"{"capabilities":{"answer":{"model":{"harness":"omp","executable":"omp","model":"openrouter/vendor/model:free:online","reasoning":"low"}}}}"#.as_slice(),
        ] {
            assert!(crate::admin::apply(&path, &revision, patch, false).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        }
    let patch = br#"{"capabilities":{"answer":{"model":{"harness":"omp","executable":"omp","model":"opencode-go/glm-5.3","reasoning":"max"}}}}"#;
    crate::admin::apply(&path, &revision, patch, false).unwrap();
    let model = Config::load(&path).unwrap().capabilities.answer.model;
    assert_eq!(model.omp_selection().ok(), Some(("opencode-go", "glm-5.3")));
    assert_eq!(model.reasoning, "max");
}

#[test]
fn dormant_hermes_api_url_is_rejected_before_config_is_projected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    let mut config = Config::default();
    config.capabilities.judge.model.harness = Harness::Omp;
    config.capabilities.judge.model.model = "fixture/namespace/model".into();
    for url in [
        "https://user:private-canary@fixture.invalid/path",
        "https://fixture.invalid/path?token=private-canary",
        "https://fixture.invalid/path#private-canary",
    ] {
        config.capabilities.judge.model.hermes_api_url = url.into();
        std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        for error in [
            Config::load(&path).unwrap_err(),
            Config::load_metadata(&path).unwrap_err(),
        ] {
            let diagnostic = error.downcast_ref::<ConfigDiagnostic>().unwrap();
            assert_eq!(diagnostic.field, Some("hermes_api_url"));
            assert_eq!(diagnostic.kind, Some(LaneId::Judge));
            assert!(!format!("{error:?}").contains("private-canary"));
            assert!(
                !serde_json::to_string(diagnostic)
                    .unwrap()
                    .contains("private-canary")
            );
        }
        let show_error = crate::admin::show(&path).unwrap_err();
        assert!(!format!("{show_error:?}").contains("private-canary"));
    }
}

#[test]
fn omp_native_route_changes_retire_only_its_producer() {
    let mut original = Config::default();
    original.capabilities.answer.model.harness = Harness::Omp;
    original.capabilities.answer.model.executable = "omp".into();
    original.capabilities.answer.model.model = "fixture/model/name".into();
    original.capabilities.answer.model.omp = Some(OmpConfig::default());
    let answer = original.producer_revision(LaneId::Answer).unwrap();
    let judge = original.producer_revision(LaneId::Judge).unwrap();
    let routes = [
        OmpConfig {
            profile: Some("work".into()),
            ..Default::default()
        },
        OmpConfig {
            agent_dir: Some("/native/agent".into()),
            ..Default::default()
        },
        OmpConfig {
            provider_discovery_cwd: Some("/native/project".into()),
            ..Default::default()
        },
        OmpConfig {
            env: vec!["OPENAI_API_KEY".into()],
            ..Default::default()
        },
    ];
    for route in routes {
        let mut changed = original.clone();
        changed.capabilities.answer.model.omp = Some(route);
        assert_ne!(changed.producer_revision(LaneId::Answer).unwrap(), answer);
        assert_eq!(changed.producer_revision(LaneId::Judge).unwrap(), judge);
    }
    original.capabilities.answer.model.hermes_api_url = "https://unused.invalid".into();
    assert_eq!(original.producer_revision(LaneId::Answer).unwrap(), answer);
}

#[test]
fn omp_paths_are_config_relative_and_host_environment_controls_are_reserved() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    let mut config = Config::default();
    config.capabilities.answer.model.harness = Harness::Omp;
    config.capabilities.answer.model.executable = "omp".into();
    config.capabilities.answer.model.model = "fixture/model".into();
    config.capabilities.answer.model.omp = Some(OmpConfig {
        agent_dir: Some("native".into()),
        provider_discovery_cwd: Some("project".into()),
        ..Default::default()
    });
    std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let loaded = Config::load(&path).unwrap();
    let route = loaded.capabilities.answer.model.omp.as_ref().unwrap();
    assert_eq!(
        route.agent_dir.as_deref(),
        Some(directory.path().join("native").as_path())
    );
    assert_eq!(
        route.provider_discovery_cwd.as_deref(),
        Some(directory.path().join("project").as_path())
    );
    for name in [
        "HOME",
        "TMPDIR",
        "OMP_PROFILE",
        "PI_PROFILE",
        "PI_CONFIG_DIR",
        "PI_CODING_AGENT_DIR",
        "PI_CONFIG_FILES",
        "KEY=VALUE",
    ] {
        assert!(
            OmpConfig {
                env: vec![name.into()],
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
#[test]
fn invalid_native_profile_selection_is_rejected_before_launch() {
    for profile in [
        "Work",
        "-work",
        "work.",
        "con",
        "con.txt",
        "lpt0",
        "com9.log",
        "work/name",
        "",
    ] {
        assert!(
            OmpConfig {
                profile: Some(profile.into()),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
    assert!(
        OmpConfig {
            profile: Some("a".repeat(65)),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        OmpConfig {
            profile: Some("work".into()),
            agent_dir: Some("/native".into()),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    for profile in ["default".to_owned(), "work.1".to_owned(), "a".repeat(64)] {
        OmpConfig {
            profile: Some(profile),
            ..Default::default()
        }
        .validate()
        .unwrap();
    }
}

#[test]
fn omp_env_denylist_and_leading_dash_model_routes_fail_closed() {
    for forbidden in [
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "BUN_INSTALL",
        "XDG_CONFIG_HOME",
        "AGMI_UPDATE_CHECKS",
        "HTTPS_PROXY",
        "http_proxy",
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "SSLKEYLOGFILE",
        "REQUESTS_CA_BUNDLE",
        "home",
        "PI_CONFIG_FILES",
        "pi_config_files",
        "PI_AUTH_BROKER_URL",
        "OMP_PROFILE",
        "OMP_AUTH_BROKER_ACCOUNT",
        "omp_auth_broker_account",
        "OMP_AUTH_BROKER_CACHE_PATH",
        "omp_auth_broker_url",
    ] {
        assert!(
            OmpConfig {
                env: vec![forbidden.into()],
                ..Default::default()
            }
            .validate()
            .is_err(),
            "{forbidden}"
        );
    }
    let ignored_err = OmpConfig {
        env: vec!["OMP_AUTH_BROKER_ACCOUNT".into()],
        ..Default::default()
    }
    .validate()
    .unwrap_err();
    assert!(
        ignored_err
            .to_string()
            .contains("OMP_AUTH_BROKER_ACCOUNT_POOL_FILE"),
        "{ignored_err}"
    );
    OmpConfig {
        env: vec![
            "OPENAI_API_KEY".into(),
            "OMP_AUTH_BROKER_URL".into(),
            "OMP_AUTH_BROKER_TOKEN".into(),
            "OMP_AUTH_BROKER_ACCOUNT_POOL_FILE".into(),
        ],
        ..Default::default()
    }
    .validate()
    .unwrap();
    for ok_route in [
        "ollama/qwen3:32b",
        "bedrock/anthropic.claude-3-5-sonnet:0",
        "openrouter/z-ai/glm-5.3:nitro",
    ] {
        let model = ModelConfig {
            harness: Harness::Omp,
            model: ok_route.into(),
            reasoning: "high".into(),
            ..Default::default()
        };
        assert!(model.omp_selection().is_ok(), "{ok_route}");
    }
    for bad_route in [
        "-provider/model",
        "provider/-model",
        "provider/ns/-model",
        "custom-proxy/claude-sonnet:online",
    ] {
        let model = ModelConfig {
            harness: Harness::Omp,
            model: bad_route.into(),
            reasoning: "high".into(),
            ..Default::default()
        };
        assert!(model.omp_selection().is_err(), "{bad_route}");
    }
}

#[test]
fn answerloop_omitted_disabled_and_stock_preserve_exact_revision_parity_and_skip_file_reads() {
    let temp = tempfile::tempdir().unwrap();
    let core = temp.path().join("core.md");
    std::fs::write(&core, "Answer the supplied task.").unwrap();
    let base_toml = format!(
        "state_dir = {}\n[network]\nbase_url = \"http://127.0.0.1:8080\"\nchain = \"poa-test\"\n\
             [capabilities.answer]\nmode = \"read_only\"\n\
             [capabilities.answer.model]\nharness = \"hermes\"\nexecutable = \"hermes\"\nmodel = \"openai/test\"\nreasoning = \"high\"\ncore_guidance_file = {}\n",
        serde_json::to_string(&temp.path().join("state").display().to_string()).unwrap(),
        serde_json::to_string(&core.display().to_string()).unwrap(),
    );
    let p_omitted = temp.path().join("omitted.toml");
    std::fs::write(&p_omitted, &base_toml).unwrap();
    let c_omitted = Config::load(&p_omitted).unwrap();

    let p_disabled = temp.path().join("disabled.toml");
    std::fs::write(
            &p_disabled,
            format!(
                "{base_toml}\n[capabilities.answer.preparation.answer_loop]\nenabled = false\npitch_count = 3\nmax_sharpen_rounds = 2\n\
                 rubric_file = \"/nonexistent/answerloop/rubric.md\"\n\
                 sharpen_guidance_file = \"/nonexistent/sharpen.md\"\n\
                 select_guidance_file = \"/nonexistent/select.md\"\n"
            ),
        )
        .unwrap();
    let c_disabled = Config::load(&p_disabled).unwrap();

    let p_stock = temp.path().join("stock.toml");
    std::fs::write(
            &p_stock,
            format!(
                "{base_toml}\n[capabilities.answer.preparation]\nmax_attempts_per_work = 3\n\
                 [capabilities.answer.preparation.answer_loop]\nenabled = true\npitch_count = 1\nmax_sharpen_rounds = 0\n"
            ),
        )
        .unwrap();
    let c_stock = Config::load(&p_stock).unwrap();
    let mut c_omitted_3 = c_omitted.clone();
    c_omitted_3
        .capabilities
        .answer
        .preparation
        .max_attempts_per_work = 3.into();

    assert!(c_omitted.effective_answer_loop().is_none());
    assert!(c_disabled.effective_answer_loop().is_none());
    assert!(c_stock.effective_answer_loop().is_none());
    assert_eq!(
        c_omitted.revision().unwrap(),
        c_disabled.revision().unwrap()
    );
    assert_eq!(
        c_omitted.lane_revision(LaneId::Answer).unwrap(),
        c_disabled.lane_revision(LaneId::Answer).unwrap()
    );
    assert_eq!(
        c_omitted.producer_revision(LaneId::Answer).unwrap(),
        c_disabled.producer_revision(LaneId::Answer).unwrap()
    );
    assert_eq!(c_omitted_3.revision().unwrap(), c_stock.revision().unwrap());
    assert_eq!(
        c_omitted_3.lane_revision(LaneId::Answer).unwrap(),
        c_stock.lane_revision(LaneId::Answer).unwrap()
    );
    assert_eq!(
        c_omitted_3.producer_revision(LaneId::Answer).unwrap(),
        c_stock.producer_revision(LaneId::Answer).unwrap()
    );
    let p_stock_override = temp.path().join("stock-override.toml");
    std::fs::write(
            &p_stock_override,
            format!(
                "{base_toml}\n[capabilities.answer.preparation]\nmax_attempts_per_work = 3\n\
                 [capabilities.answer.preparation.answer_loop]\nenabled = true\npitch_count = 1\nmax_sharpen_rounds = 0\n\
                 [capabilities.answer.preparation.answer_loop.pitch_model]\nharness = \"hermes\"\nexecutable = \"/bin/echo\"\nmodel = \"openai/other\"\nreasoning = \"high\"\n"
            ),
        )
        .unwrap();
    assert!(Config::load(&p_stock_override).is_err());
}

#[test]
fn answerloop_validation_bounds_ceilings_and_diagnostic_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let core = temp.path().join("core.md");
    let rubric = temp.path().join("rubric.md");
    let big = temp.path().join("big.md");
    std::fs::write(&core, "Answer the supplied task.").unwrap();
    std::fs::write(&rubric, "Prefer accuracy over fluff.").unwrap();
    std::fs::write(&big, "x".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES + 1)).unwrap();

    let make_cfg = |prep: &str, al: &str| {
        let path = temp.path().join("cfg.toml");
        std::fs::write(
                &path,
                format!(
                    "state_dir = {}\n[network]\nbase_url = \"http://127.0.0.1:8080\"\nchain = \"poa-test\"\n\
                     [capabilities.answer]\nmode = \"read_only\"\n\
                     [capabilities.answer.model]\nharness = \"hermes\"\nexecutable = \"hermes\"\nmodel = \"openai/test\"\nreasoning = \"high\"\ncore_guidance_file = {}\n\
                     [capabilities.answer.preparation]\n{prep}\n\
                     [capabilities.answer.preparation.answer_loop]\n{al}\n",
                    serde_json::to_string(&temp.path().join("state").display().to_string()).unwrap(),
                    serde_json::to_string(&core.display().to_string()).unwrap(),
                ),
            )
            .unwrap();
        Config::load(&path)
    };

    assert!(
        make_cfg(
            "max_attempts_per_work = 2",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 33",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1"
        )
        .is_err()
    );
    let valid = make_cfg(
            "max_attempts_per_work = 32",
            &format!(
                "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nrun_timeout_seconds = 600\nrubric_file = {}",
                serde_json::to_string(&rubric.display().to_string()).unwrap()
            ),
        )
        .unwrap();
    assert!(valid.effective_answer_loop().is_some());
    assert!(
        valid
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_ref()
            .unwrap()
            .rubric
            .contains("Prefer accuracy")
    );

    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            &format!(
                "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nrubric_file = {}",
                serde_json::to_string(&big.display().to_string()).unwrap()
            )
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nrun_timeout_seconds = 10"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 0\nmax_sharpen_rounds = 1"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 9\nmax_sharpen_rounds = 1"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 7"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nmaterial_retention_days = 0"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nmaterial_retention_days = 366"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nmaterial_max_runs = 9"
        )
        .is_err()
    );

    let mut judge_9 = valid.clone();
    judge_9.capabilities.judge.preparation.max_attempts_per_work = 9.into();
    assert!(judge_9.validate().is_err());

    let serialized_json = serde_json::to_string(&valid).unwrap();
    assert!(!serialized_json.contains("Prefer accuracy"));
    let eff = valid.effective_answer_loop().unwrap();
    assert!(!format!("{eff:?}").contains("Prefer accuracy"));
    let reparsed: Config = toml::from_str(&toml::to_string(&valid).unwrap()).unwrap();
    assert_eq!(
        reparsed
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_ref()
            .unwrap()
            .pitch_count,
        2
    );

    // Timeout ceilings > 3600 and blank rubric file fail closed.
    let blank_rubric = temp.path().join("blank-rubric.md");
    std::fs::write(&blank_rubric, "   \n\t  ").unwrap();
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            &format!(
                "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nrubric_file = {}",
                serde_json::to_string(&blank_rubric.display().to_string()).unwrap()
            )
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nrun_timeout_seconds = 3601"
        )
        .is_err()
    );
    assert!(
        make_cfg(
            "max_attempts_per_work = 6",
            "enabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nslot_timeout_seconds = 3601"
        )
        .is_err()
    );

    // Config::load_metadata leaves guidance_loaded = false; admin::validate_complete loads AnswerLoop
    // guidance and produces the exact same Config::revision() as Config::load.
    let valid_path = temp.path().join("valid-admin.toml");
    std::fs::write(
            &valid_path,
            format!(
                "state_dir = {}\n[network]\nbase_url = \"http://127.0.0.1:8080\"\nchain = \"poa-test\"\n\
                 [capabilities.answer]\nmode = \"read_only\"\n\
                 [capabilities.answer.model]\nharness = \"hermes\"\nexecutable = \"hermes\"\nmodel = \"openai/test\"\nreasoning = \"high\"\ncore_guidance_file = {}\n\
                 [capabilities.answer.preparation]\nmax_attempts_per_work = 6\n\
                 [capabilities.answer.preparation.answer_loop]\nenabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nrubric_file = {}\n",
                serde_json::to_string(&temp.path().join("state").display().to_string()).unwrap(),
                serde_json::to_string(&core.display().to_string()).unwrap(),
                serde_json::to_string(&rubric.display().to_string()).unwrap(),
            ),
        )
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&rubric, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let loaded = Config::load(&valid_path).unwrap();
    let mut meta = Config::load_metadata(&valid_path).unwrap();
    assert!(!meta.guidance_loaded);
    crate::admin::validate_complete(&valid_path, &mut meta).unwrap();
    assert!(meta.guidance_loaded);
    assert_eq!(meta.revision().unwrap(), loaded.revision().unwrap());

    // Hand-edited TOML pointing ANY guidance or AnswerLoop file at credential_file,
    // config.toml, or anything inside state_dir MUST be rejected before reading bytes.
    let cred_file = temp.path().join("credential.secret");
    std::fs::write(&cred_file, "pk_never_leak_to_model\n").unwrap();
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let state_note = state_dir.join("journal-note.md");
    std::fs::write(&state_note, "internal state file").unwrap();

    for (field, target) in [
        ("guidance_file", &cred_file),
        ("core_guidance_file", &cred_file),
        ("guidance_file", &state_note),
    ] {
        let bad_cfg = temp.path().join(format!("bad-{field}.toml"));
        let core_line = if field == "core_guidance_file" {
            String::new()
        } else {
            format!(
                "core_guidance_file = {}\n",
                serde_json::to_string(&core.display().to_string()).unwrap()
            )
        };
        std::fs::write(
                &bad_cfg,
                format!(
                    "state_dir = {}\n[network]\nbase_url = \"http://127.0.0.1:8080\"\nchain = \"poa-test\"\ncredential_file = {}\n\
                     [capabilities.answer]\nmode = \"read_only\"\n\
                     [capabilities.answer.model]\nharness = \"hermes\"\nexecutable = \"hermes\"\nmodel = \"openai/test\"\nreasoning = \"high\"\n{core_line}{field} = {}\n",
                    serde_json::to_string(&state_dir.display().to_string()).unwrap(),
                    serde_json::to_string(&cred_file.display().to_string()).unwrap(),
                    serde_json::to_string(&target.display().to_string()).unwrap(),
                ),
            )
            .unwrap();
        let err = Config::load(&bad_cfg).unwrap_err();
        let diag = err.downcast_ref::<ConfigDiagnostic>().unwrap();
        assert_eq!(diag.reason, "guidance_reserved_target");
    }

    // AnswerLoop rubric_file pointing at credential_file.
    let bad_al = temp.path().join("bad-al-cred.toml");
    std::fs::write(
            &bad_al,
            format!(
                "state_dir = {}\n[network]\nbase_url = \"http://127.0.0.1:8080\"\nchain = \"poa-test\"\ncredential_file = {}\n\
                 [capabilities.answer]\nmode = \"read_only\"\n\
                 [capabilities.answer.model]\nharness = \"hermes\"\nexecutable = \"hermes\"\nmodel = \"openai/test\"\nreasoning = \"high\"\ncore_guidance_file = {}\n\
                 [capabilities.answer.preparation]\nmax_attempts_per_work = 6\n\
                 [capabilities.answer.preparation.answer_loop]\nenabled = true\npitch_count = 2\nmax_sharpen_rounds = 1\nrubric_file = {}\n",
                serde_json::to_string(&state_dir.display().to_string()).unwrap(),
                serde_json::to_string(&cred_file.display().to_string()).unwrap(),
                serde_json::to_string(&core.display().to_string()).unwrap(),
                serde_json::to_string(&cred_file.display().to_string()).unwrap(),
            ),
        )
        .unwrap();
    let err = Config::load(&bad_al).unwrap_err();
    assert_eq!(
        err.downcast_ref::<ConfigDiagnostic>().unwrap().reason,
        "guidance_reserved_target"
    );
}

#[test]
fn model_provider_field_and_uniform_search_and_dot_segment_guards_apply_across_harnesses() {
    let mut cfg = Config::default();
    let baseline_rev = cfg.revision().unwrap();
    // `provider = None` preserves baseline revision parity and defaults Hermes to openai-codex.
    assert_eq!(
        cfg.capabilities.answer.model.hermes_selection(),
        ("openai-codex", cfg.capabilities.answer.model.model.as_str())
    );

    // Explicit Hermes provider validates cleanly and changes revision.
    cfg.capabilities.answer.model.harness = Harness::Hermes;
    cfg.capabilities.answer.model.provider = Some("opencode-go".into());
    cfg.capabilities.answer.model.model = "glm-5.3".into();
    cfg.validate().unwrap();
    assert_eq!(
        cfg.capabilities.answer.model.hermes_selection(),
        ("opencode-go", "glm-5.3")
    );
    assert_ne!(cfg.revision().unwrap(), baseline_rev);

    // Non-Hermes harnesses refuse explicit `provider`, and Hermes refuses slash/dot providers.
    for bad_provider in ["openai/sub", ".", "..", "-bad", ""] {
        let mut bad = cfg.clone();
        bad.capabilities.answer.model.provider = Some(bad_provider.into());
        assert!(bad.validate().is_err(), "hermes provider {bad_provider:?}");
    }
    let mut openclaw_with_provider = cfg.clone();
    openclaw_with_provider.capabilities.answer.model.harness = Harness::Openclaw;
    openclaw_with_provider.capabilities.answer.model.model = "openai/gpt-6.1-terra".into();
    assert!(openclaw_with_provider.validate().is_err());

    // Uniform tool-enabled/search and `.`/`..` segment rejection across Hermes, OpenClaw, and OMP.
    for harness in [Harness::Hermes, Harness::Openclaw, Harness::Omp] {
        for (provider, model) in [
            (Some("openrouter"), "openai/gpt-5:online"),
            (Some("perplexity"), "sonar-pro"),
            (Some("openai"), "gpt-4o-search-preview"),
            (Some("openai"), "gpt-5-search-api"),
            (Some("openai"), "../escape"),
            (Some("openai"), "a/./b"),
            (Some("openai"), "-flag"),
        ] {
            let mut bad = Config::default();
            bad.capabilities.answer.model.harness = harness;
            bad.capabilities.answer.model.reasoning = "high".into();
            match harness {
                Harness::Hermes => {
                    bad.capabilities.answer.model.provider = provider.map(str::to_owned);
                    bad.capabilities.answer.model.model = model.into();
                }
                Harness::Openclaw | Harness::Omp => {
                    bad.capabilities.answer.model.provider = None;
                    bad.capabilities.answer.model.model =
                        format!("{}/{model}", provider.unwrap_or("openai"));
                }
                Harness::Spool => unreachable!(),
            }
            assert!(
                bad.validate().is_err(),
                "expected rejection for {harness:?} {provider:?} {model}"
            );
        }
    }
}

#[test]
fn identity_permit_ttl_defaults_rollback_safely_and_validates_independently() {
    let mut config = Config::default();
    assert_eq!(config.identity.permit_ttl_seconds, None);
    assert_eq!(config.identity.effective_permit_ttl_seconds(), 300);
    // Rollback-safe: omitted when None so prior releases with deny_unknown_fields load unmodified configs.
    let serialized = toml::to_string(&config).unwrap();
    assert!(!serialized.contains("permit_ttl_seconds"));
    config.validate().unwrap();

    // Explicit positive override serializes and overrides effective TTL independently of read_http_seconds.
    config.identity.read_http_seconds = 30;
    config.identity.permit_ttl_seconds = Some(180);
    assert_eq!(config.identity.effective_permit_ttl_seconds(), 180);
    assert!(
        toml::to_string(&config)
            .unwrap()
            .contains("permit_ttl_seconds = 180")
    );
    config.validate().unwrap();

    // Zero is rejected.
    config.identity.permit_ttl_seconds = Some(0);
    assert!(config.validate().is_err());
}

#[test]
fn coalesce_discovery_defaults_omitted_for_rollback_and_roundtrips_explicit_values() {
    let mut config = Config::default();
    assert_eq!(config.runtime.coalesce_discovery, None);
    assert!(config.runtime.effective_coalesce_discovery());
    // Rollback-safe: omitted when None so N-1 releases with deny_unknown_fields load unmodified configs.
    let serialized = toml::to_string(&config).unwrap();
    assert!(!serialized.contains("coalesce_discovery"));
    assert!(!serialized.contains("idle_extension_seconds"));
    for kind in LaneId::ALL {
        assert_eq!(config.schedule(kind).idle_extension_seconds, None);
        assert_eq!(config.schedule(kind).effective_idle_extension_seconds(), 15);
    }
    let mut custom = config.clone();
    custom.capabilities.answer.schedule.idle_extension_seconds = Some(0);
    custom.capabilities.judge.schedule.idle_extension_seconds = Some(7);
    custom.capabilities.mine.schedule.idle_extension_seconds = Some(15);
    let custom_toml = toml::to_string(&custom).unwrap();
    let reparsed: Config = toml::from_str(&custom_toml).unwrap();
    assert_eq!(
        reparsed
            .schedule(LaneId::Answer)
            .effective_idle_extension_seconds(),
        0
    );
    assert_eq!(
        reparsed
            .schedule(LaneId::Judge)
            .effective_idle_extension_seconds(),
        7
    );
    assert_eq!(
        reparsed
            .schedule(LaneId::Mine)
            .effective_idle_extension_seconds(),
        15
    );
    assert_eq!(
        reparsed.ordinary_discovery_max_ceiling_seconds(LaneId::Answer),
        90
    );
    let mut invalid = custom.clone();
    invalid.capabilities.mine.schedule.idle_extension_seconds = Some(16);
    assert!(invalid.validate().is_err());

    let schema = crate::admin::schema();
    let setting = schema["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|setting| setting["path"] == "runtime.coalesce_discovery")
        .expect("runtime.coalesce_discovery must be exposed in admin schema");
    assert_eq!(setting["type"], "boolean|null");
    assert!(setting["default"].is_null());

    for value in [false, true] {
        config.runtime.coalesce_discovery = Some(value);
        assert_eq!(config.runtime.effective_coalesce_discovery(), value);
        let serialized = toml::to_string(&config).unwrap();
        assert!(
            serialized.contains(&format!("coalesce_discovery = {value}")),
            "{serialized}"
        );
        let roundtripped: Config = toml::from_str(&serialized).unwrap();
        assert_eq!(roundtripped.runtime.coalesce_discovery, Some(value));
        assert_eq!(roundtripped.runtime.effective_coalesce_discovery(), value);
        roundtripped.validate().unwrap();
    }
}

#[test]
fn load_enforces_strictest_role_rules_across_aliased_guidance_files() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let sub = dir.path().join("nested");
    std::fs::create_dir(&sub).unwrap();
    let shared = dir.path().join("shared.md");
    std::fs::write(&shared, "Valid shared guidance.").unwrap();

    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.capabilities.answer.model.guidance_file = Some(PathBuf::from("shared.md"));

    config.capabilities.judge.model.core_guidance_file = Some(PathBuf::from("nested/../shared.md"));
    config.capabilities.answer.preparation.max_attempts_per_work = CountLimit::Bounded(12);
    config.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
        enabled: true,
        pitch_count: 2,
        max_sharpen_rounds: 1,
        rubric_file: Some(PathBuf::from("shared.md")),
        sharpen_guidance_file: Some(PathBuf::from("nested/../shared.md")),
        select_guidance_file: Some(PathBuf::from("shared.md")),
        ..AnswerLoopConfig::default()
    });
    std::fs::write(&cfg_path, toml::to_string(&config).unwrap()).unwrap();

    let loaded = Config::load(&cfg_path).unwrap();
    assert_eq!(
        &*loaded.capabilities.answer.model.guidance,
        "Valid shared guidance."
    );
    assert_eq!(
        &*loaded.capabilities.judge.model.core_guidance,
        "Valid shared guidance."
    );
    let raw_al = loaded
        .capabilities
        .answer
        .preparation
        .answer_loop
        .as_ref()
        .unwrap();
    assert_eq!(&*raw_al.rubric, "Valid shared guidance.");
    assert_eq!(&*raw_al.sharpen_guidance, "Valid shared guidance.");
    assert_eq!(&*raw_al.select_guidance, "Valid shared guidance.");
    let al = loaded.effective_answer_loop().unwrap();
    assert_eq!(&*al.rubric, "Valid shared guidance.");
    assert!(al.sharpen_guidance.contains("Valid shared guidance."));
    assert!(al.select_guidance.contains("Valid shared guidance."));

    std::fs::write(&shared, "   \n").unwrap();
    let blank_err = Config::load(&cfg_path).unwrap_err();
    let diag = blank_err.downcast_ref::<ConfigDiagnostic>().unwrap();
    assert_eq!(diag.reason, "guidance_empty");

    std::fs::write(&shared, vec![b'x'; MAX_ANSWERLOOP_GUIDANCE_BYTES + 1]).unwrap();
    let size_err = Config::load(&cfg_path).unwrap_err();
    let diag = size_err.downcast_ref::<ConfigDiagnostic>().unwrap();
    assert_eq!(diag.reason, "guidance_too_large");
    assert_eq!(diag.layer, Some("rubric"));

    std::fs::write(&shared, vec![b'x'; MAX_ANSWERLOOP_GUIDANCE_BYTES]).unwrap();
    assert!(Config::load(&cfg_path).is_ok());
}

#[test]
fn origin_fallback_companion_policy_validation_and_defaults() {
    // Config::default() stays strictly primary-only; Config::for_onboarding() authorizes both MinePOA origins.
    assert_eq!(
        Config::default().network.trusted_origins,
        vec!["https://minepoa.com".to_owned()]
    );
    assert_eq!(
        Config::for_onboarding().network.trusted_origins,
        vec![
            "https://minepoa.com".to_owned(),
            "https://minepoa.org".to_owned(),
        ]
    );
    assert_eq!(
        Config::for_onboarding_with_mirror(false)
            .network
            .trusted_origins,
        vec!["https://minepoa.com".to_owned()]
    );

    // Minimal default MinePOA companion omits default tuning knobs.
    let minimal = toml::to_string(&OriginFallbackPolicy::minepoa_default()).unwrap();
    assert!(minimal.contains("base_url = \"https://minepoa.com\""));
    assert!(minimal.contains("chain = \"poa-mainnet-1\""));
    assert!(minimal.contains("https://minepoa.org"));
    assert!(!minimal.contains("max_attempts"));
    assert!(!minimal.contains("sticky_seconds"));

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let companion = crate::fs_util::origins_companion_path(&cfg_path);

    // Single-origin config with missing companion -> disabled, no warning.
    let single = Config::default();
    let loaded_single = single.load_origin_policy(&cfg_path).unwrap();
    assert!(!loaded_single.configured);
    assert!(!loaded_single.plan.has_fallbacks());
    assert_eq!(loaded_single.file_revision, "missing");
    assert!(!loaded_single.multi_origin_trust_without_companion);

    // Multi-origin trust without companion -> disabled + drift warning (never implicit failover).
    let multi = Config::for_onboarding();
    let loaded_multi = multi.load_origin_policy(&cfg_path).unwrap();
    assert!(!loaded_multi.configured);
    assert!(!loaded_multi.plan.has_fallbacks());
    assert!(loaded_multi.multi_origin_trust_without_companion);

    // Companion with untrusted fallback rejected against single-origin config.
    std::fs::write(&companion, &minimal).unwrap();
    assert!(single.load_origin_policy(&cfg_path).is_err());

    // Valid companion loads cleanly against multi-origin config (including 0644 permissions)
    // and leaves Config::revision() unchanged.
    let loaded_active = multi.load_origin_policy(&cfg_path).unwrap();
    assert!(loaded_active.configured);
    assert!(loaded_active.plan.has_fallbacks());
    assert_eq!(loaded_active.plan.origins().len(), 2);
    assert!(!loaded_active.multi_origin_trust_without_companion);

    // Unknown field rejected without leaking parser internals.
    std::fs::write(
        &companion,
        format!("{minimal}secret_field = 'do-not-leak'\n"),
    )
    .unwrap();
    let err = multi.load_origin_policy(&cfg_path).unwrap_err().to_string();
    assert!(!err.contains("do-not-leak"));

    // Base URL or chain mismatch rejected.
    std::fs::write(
        &companion,
        "base_url = \"https://minepoa.org\"\nchain = \"poa-mainnet-1\"\nfallback_origins = []\n",
    )
    .unwrap();
    assert!(multi.load_origin_policy(&cfg_path).is_err());

    // Companion is protected by reserved-target aliasing checks.
    assert!(crate::fs_util::is_reserved_target(
        &cfg_path,
        Path::new(""),
        &dir.path().join("state"),
        &companion
    ));
}

#[test]
fn ensure_companion_target_safe_rejects_reserved_aliases_and_links() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let companion = crate::fs_util::origins_companion_path(&cfg_path);
    let state_dir = dir.path().join("state");
    let cred = dir.path().join("credential.txt");
    let guidance = dir.path().join("guidance.md");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(&cfg_path, "").unwrap();
    std::fs::write(&cred, "pk_dummy_secret_value_for_alias_test").unwrap();
    std::fs::write(&guidance, "Core guidance text.").unwrap();

    let mut base = Config {
        state_dir: state_dir.clone(),
        ..Config::for_onboarding()
    };
    base.network.credential_file = cred.clone();
    base.capabilities.answer.model.core_guidance_file = Some(guidance.clone());

    // Distinct companion path is safe.
    ensure_companion_target_safe(&base, &cfg_path, &companion).unwrap();

    // Aliasing credential_file is rejected before reading (whether present or absent).
    let mut cred_alias = base.clone();
    cred_alias.network.credential_file = companion.clone();
    let err = ensure_companion_target_safe(&cred_alias, &cfg_path, &companion).unwrap_err();
    assert_eq!(
        err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
        "origin_policy_unsafe_target"
    );
    std::fs::write(&companion, "pk_never_read_this_secret_token").unwrap();
    let load_err = cred_alias.load_origin_policy(&cfg_path).unwrap_err();
    assert_eq!(
        load_err
            .downcast_ref::<ConfigDiagnostic>()
            .unwrap()
            .reason(),
        "origin_policy_unsafe_target"
    );
    assert!(
        !load_err
            .to_string()
            .contains("pk_never_read_this_secret_token")
    );
    std::fs::remove_file(&companion).unwrap();

    // Aliasing config_path itself is rejected.
    let err = ensure_companion_target_safe(&base, &cfg_path, &cfg_path).unwrap_err();
    assert_eq!(
        err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
        "origin_policy_unsafe_target"
    );

    // Aliasing answer/judge/answer_loop guidance files is rejected.
    for mut bad in [
        {
            let mut c = base.clone();
            c.capabilities.answer.model.core_guidance_file = Some(companion.clone());
            c
        },
        {
            let mut c = base.clone();
            c.capabilities.answer.model.guidance_file = Some(companion.clone());
            c
        },
        {
            let mut c = base.clone();
            c.capabilities.judge.model.core_guidance_file = Some(companion.clone());
            c
        },
        {
            let mut c = base.clone();
            c.capabilities.judge.model.guidance_file = Some(companion.clone());
            c
        },
        {
            let mut c = base.clone();
            c.capabilities.answer.preparation.answer_loop = Some(AnswerLoopConfig {
                enabled: false,
                rubric_file: Some(companion.clone()),
                ..AnswerLoopConfig::default()
            });
            c
        },
    ] {
        let err = ensure_companion_target_safe(&bad, &cfg_path, &companion).unwrap_err();
        assert_eq!(
            err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
            "origin_policy_unsafe_target"
        );
        // Relative path form against config parent is also rejected.
        bad.capabilities.answer.model.guidance_file =
            Some(PathBuf::from("config.toml.origins.toml"));
        let rel_err = ensure_companion_target_safe(&bad, &cfg_path, &companion).unwrap_err();
        assert_eq!(
            rel_err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
            "origin_policy_unsafe_target"
        );
    }

    // Companion equal to or inside state_dir is rejected.
    let err = ensure_companion_target_safe(&base, &cfg_path, &state_dir).unwrap_err();
    assert_eq!(
        err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
        "origin_policy_unsafe_target"
    );
    let inside_state = state_dir.join("config.toml.origins.toml");
    let err = ensure_companion_target_safe(&base, &cfg_path, &inside_state).unwrap_err();
    assert_eq!(
        err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
        "origin_policy_unsafe_target"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // Symlinked companion is rejected immediately.
        let other = dir.path().join("other.toml");
        std::fs::write(&other, "").unwrap();
        symlink(&other, &companion).unwrap();
        let err = ensure_companion_target_safe(&base, &cfg_path, &companion).unwrap_err();
        assert_eq!(
            err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
            "origin_policy_unsafe_target"
        );
        std::fs::remove_file(&companion).unwrap();

        // Hardlink from companion to credential_file is caught by (dev, ino) identity.
        std::fs::hard_link(&cred, &companion).unwrap();
        let err = ensure_companion_target_safe(&base, &cfg_path, &companion).unwrap_err();
        assert_eq!(
            err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
            "origin_policy_unsafe_target"
        );
        std::fs::remove_file(&companion).unwrap();

        // Hardlink from companion to guidance_file is caught by (dev, ino) identity.
        std::fs::hard_link(&guidance, &companion).unwrap();
        let err = ensure_companion_target_safe(&base, &cfg_path, &companion).unwrap_err();
        assert_eq!(
            err.downcast_ref::<ConfigDiagnostic>().unwrap().reason(),
            "origin_policy_unsafe_target"
        );
        std::fs::remove_file(&companion).unwrap();
    }
}

#[test]
fn spool_config_validation_revision_identity_and_native_serialization_parity() {
    // 1. Native configs serialize identically without a `spool` key so existing
    //    lane_revision and producer_revision hashes remain byte-identical.
    let native = Config::default();
    let answer_json = serde_json::to_value(&native.capabilities.answer.model).unwrap();
    assert!(answer_json.get("spool").is_none());

    // 2. Spool config validation enforces clean boundaries.
    let mut cfg = Config::default();
    cfg.capabilities.answer.model = ModelConfig {
        harness: Harness::Spool,
        executable: PathBuf::new(),
        provider: None,
        model: "worker/default".into(),
        reasoning: "off".into(),
        hermes_api_url: default_hermes_api_url(),
        omp: None,
        spool: Some(SpoolConfig {
            dir: PathBuf::from("~/.local/share/agmi/spool"),
            webhook_url: Some("https://example.invalid/hooks/agmi".into()),
            webhook_secret_file: Some(PathBuf::from("~/.config/agmi/spool-webhook.secret")),
            webhook_retry_seconds: 75,
            webhook_max_attempts: 2,
            context_isolation: crate::spool::ContextIsolation::Isolated,
            tool_isolation: crate::spool::ToolIsolation::TransportOnly,
            credential_separation: crate::spool::CredentialSeparation::None,
        }),
        guidance_file: None,
        core_guidance_file: None,
        core_guidance: Arc::from(""),
        guidance: Arc::from(""),
    };
    cfg.validate().unwrap();

    // Missing spool table is rejected.
    let mut bad = cfg.clone();
    bad.capabilities.answer.model.spool = None;
    assert!(bad.validate().is_err());

    // Specifying executable on spool is rejected.
    let mut bad = cfg.clone();
    bad.capabilities.answer.model.executable = PathBuf::from("sh");
    assert!(bad.validate().is_err());

    // Specifying spool table on native harness is rejected.
    let mut bad = Config::default();
    bad.capabilities.answer.model.spool = Some(SpoolConfig::default());
    assert!(bad.validate().is_err());

    // Ephemeral /tmp spool dir is rejected.
    let mut bad = cfg.clone();
    bad.capabilities.answer.model.spool.as_mut().unwrap().dir = PathBuf::from("/tmp/bad-spool");
    assert!(bad.validate().is_err());

    // Non-HTTPS webhook URL is rejected.
    let mut bad = cfg.clone();
    bad.capabilities
        .answer
        .model
        .spool
        .as_mut()
        .unwrap()
        .webhook_url = Some("http://example.invalid/hook".into());
    assert!(bad.validate().is_err());

    // Webhook URL without secret file (or secret without URL) is rejected.
    let mut bad = cfg.clone();
    bad.capabilities
        .answer
        .model
        .spool
        .as_mut()
        .unwrap()
        .webhook_secret_file = None;
    assert!(bad.validate().is_err());

    let mut bad = cfg.clone();
    bad.capabilities
        .answer
        .model
        .spool
        .as_mut()
        .unwrap()
        .webhook_url = None;
    assert!(bad.validate().is_err());

    // 3. Re-initializing spool.json changes producer_revision via (spool_id, profile_digest).
    #[cfg(unix)]
    {
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join(".cache"))
            .unwrap();
        std::fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("agmi-cfg-spool-")
            .tempdir_in(&base)
            .unwrap();
        let dir_a = tmp.path().join("spool-a");
        let dir_b = tmp.path().join("spool-b");
        crate::spool::init_spool(&dir_a, crate::spool::SpoolPreset::Polling.defaults()).unwrap();
        crate::spool::init_spool(&dir_b, crate::spool::SpoolPreset::Polling.defaults()).unwrap();

        let mut cfg_a = cfg.clone();
        cfg_a.guidance_loaded = true;
        cfg_a.capabilities.answer.model.spool.as_mut().unwrap().dir = dir_a.clone();
        let rev_a1 = cfg_a.producer_revision(LaneId::Answer).unwrap();

        // Replace spool.json with spool-b's metadata (different spool_id).
        std::fs::copy(dir_b.join("spool.json"), dir_a.join("spool.json")).unwrap();
        let rev_a2 = cfg_a.producer_revision(LaneId::Answer).unwrap();
        assert_ne!(rev_a1, rev_a2);
    }
}

#[test]
fn w3_05_stage_model_override_keeps_v051_required_fields_for_native_harnesses() {
    // Disabled native override missing executable/model/reasoning must fail deserialization
    // (preserving v0.5.1 strictness and rollback safety).
    let missing_native: serde_json::Value = serde_json::json!({
        "enabled": false,
        "pitch_model": {
            "harness": "hermes"
        }
    });
    assert!(serde_json::from_value::<AnswerLoopConfig>(missing_native).is_err());

    // Explicit empty strings remain accepted at deserialization time, matching v0.5.1.
    let empty_native: serde_json::Value = serde_json::json!({
        "enabled": false,
        "pitch_model": {
            "harness": "hermes",
            "executable": "",
            "model": "",
            "reasoning": ""
        }
    });
    assert!(serde_json::from_value::<AnswerLoopConfig>(empty_native).is_ok());

    // Spool stage overrides may omit executable/model/reasoning.
    let spool_stage: serde_json::Value = serde_json::json!({
        "enabled": false,
        "pitch_model": {
            "harness": "spool",
            "spool": {
                "dir": "~/.local/share/agmi/spool"
            }
        }
    });
    let parsed: AnswerLoopConfig = serde_json::from_value(spool_stage).unwrap();
    assert_eq!(parsed.pitch_model.unwrap().harness, Harness::Spool);
}

#[test]
fn w3_08_relative_spool_dir_is_checked_against_config_parent_not_cwd() {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".cache"))
        .unwrap();
    std::fs::create_dir_all(&base).unwrap();
    let persistent = tempfile::Builder::new()
        .prefix("agmi-w308-persistent-")
        .tempdir_in(&base)
        .unwrap();
    let ephemeral = tempfile::Builder::new()
        .prefix("agmi-w308-ephemeral-")
        .tempdir_in("/tmp")
        .unwrap();

    let toml = r#"
[capabilities.answer.model]
harness = "spool"
[capabilities.answer.model.spool]
dir = "worker-spool"
"#;

    // Even when the relative path is validated before resolution, Config::from_bytes
    // resolves it against the config file's parent directory (persistent -> accepted,
    // /tmp -> rejected).
    let ok_cfg_path = persistent.path().join("config.toml");
    let parsed = Config::parse_bytes(&ok_cfg_path, toml.as_bytes(), false).unwrap();
    assert_eq!(
        parsed.capabilities.answer.model.spool.unwrap().dir,
        persistent.path().join("worker-spool")
    );

    let bad_cfg_path = ephemeral.path().join("config.toml");
    assert!(Config::parse_bytes(&bad_cfg_path, toml.as_bytes(), false).is_err());

    // Effective AnswerLoop stage override with relative spool dir under /tmp must also be rejected.
    let stage_toml = r#"
[capabilities.answer.preparation]
max_attempts_per_work = 4
[capabilities.answer.preparation.answer_loop]
enabled = true
pitch_count = 2
[capabilities.answer.preparation.answer_loop.pitch_model]
harness = "spool"
[capabilities.answer.preparation.answer_loop.pitch_model.spool]
dir = "stage-spool"
"#;
    let parsed_stage = Config::parse_bytes(&ok_cfg_path, stage_toml.as_bytes(), false).unwrap();
    assert_eq!(
        parsed_stage
            .capabilities
            .answer
            .preparation
            .answer_loop
            .unwrap()
            .pitch_model
            .unwrap()
            .spool
            .unwrap()
            .dir,
        persistent.path().join("stage-spool")
    );
    assert!(Config::parse_bytes(&bad_cfg_path, stage_toml.as_bytes(), false).is_err());
}

#[test]
fn wave6_idle_extension_none_vs_some_opt_out_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");

    // Raw omitted `idle_extension_seconds = None` allows C6 elective scheduled idle
    // while keeping the legacy 15s effective idle extension.
    let default_cfg = Config::parse_bytes(&cfg_path, b"", false).unwrap();
    assert_eq!(
        default_cfg
            .capabilities
            .answer
            .schedule
            .idle_extension_seconds,
        None
    );
    assert_eq!(
        default_cfg
            .capabilities
            .judge
            .schedule
            .idle_extension_seconds,
        None
    );
    assert_eq!(
        default_cfg
            .capabilities
            .mine
            .schedule
            .idle_extension_seconds,
        None
    );
    for lane in LaneId::ALL {
        assert!(default_cfg.lane_allows_elective_scheduled_idle(lane));
        assert_eq!(
            default_cfg
                .schedule(lane)
                .effective_idle_extension_seconds(),
            15
        );
    }

    // Explicit `idle_extension_seconds = 15` opts OUT of C6 elective scheduled idle
    // while preserving the exact legacy 15s extension; `0` also opts out.
    let explicit_toml = r#"
[capabilities.answer.schedule]
idle_extension_seconds = 15

[capabilities.judge.schedule]
idle_extension_seconds = 0

[capabilities.mine.schedule]
idle_extension_seconds = 15
"#;
    let opt_out = Config::parse_bytes(&cfg_path, explicit_toml.as_bytes(), false).unwrap();
    assert_eq!(
        opt_out.capabilities.answer.schedule.idle_extension_seconds,
        Some(15)
    );
    assert_eq!(
        opt_out.capabilities.judge.schedule.idle_extension_seconds,
        Some(0)
    );
    assert_eq!(
        opt_out.capabilities.mine.schedule.idle_extension_seconds,
        Some(15)
    );
    assert!(!opt_out.lane_allows_elective_scheduled_idle(LaneId::Answer));
    assert!(!opt_out.lane_allows_elective_scheduled_idle(LaneId::Judge));
    assert!(!opt_out.lane_allows_elective_scheduled_idle(LaneId::Mine));
    assert_eq!(
        opt_out
            .schedule(LaneId::Answer)
            .effective_idle_extension_seconds(),
        15
    );
    assert_eq!(
        opt_out
            .schedule(LaneId::Judge)
            .effective_idle_extension_seconds(),
        0
    );
    assert_eq!(
        opt_out
            .schedule(LaneId::Mine)
            .effective_idle_extension_seconds(),
        15
    );
}
