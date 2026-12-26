#[test]
fn prerequisite_actions_progress_without_repeating_the_failed_status_check() {
    for (code, command) in [
        ("config_missing", ["init", "--help"]),
        ("config_location_unavailable", ["init", "--help"]),
        ("config_invalid", ["config", "check"]),
    ] {
        let mut report = crate::diagnostic_prerequisite(code, None);
        diagnostics(&mut report, Some(Path::new("/selected/config.toml")));
        let actions = report["next_actions"].as_array().unwrap();
        assert!(actions.iter().any(|step| step["argv"]
            == json!([
                "agmi",
                "--config",
                "/selected/config.toml",
                command[0],
                command[1]
            ])
            && step["authorization_required"] == false));
        assert!(!actions.iter().any(|step| {
            step["argv"]
                .as_array()
                .and_then(|argv| argv.last())
                .is_some_and(|word| word == "status")
        }));
    }
}

#[test]
fn lane_only_root_resume_requires_its_token_not_a_global_resume() {
    for token in [json!("lane-token"), Value::Null] {
        let mut report = json!({
            "paused":false,"issues":[],
            "intervention":{"status":"operator_required","owner":"judge","reason":"lane_paused","next_action":"resume"},
            "work":{"judge":{"intervention":{"status":"operator_required","reason":"lane_paused","next_action":"resume"}}},
            "lane_controls":{"judge":{"desired":{"paused":true,"control_token":token}}}
        });
        diagnostics(&mut report, Some(Path::new("/selected/config.toml")));
        let root = report["next_actions"].as_array().unwrap();
        assert!(!root.iter().any(|step| {
            step["argv"]
                .as_array()
                .and_then(|argv| argv.last())
                .is_some_and(|word| word == "resume")
        }));
        assert!(root.iter().any(|step| step["argv"]
            == json!([
                "agmi",
                "--config",
                "/selected/config.toml",
                "lane",
                "show",
                "judge"
            ])));
        let mutation = root
            .iter()
            .find(|step| step["authorization_required"] == true);
        if token.is_null() {
            assert!(mutation.is_none());
        } else {
            assert_eq!(
                mutation.unwrap()["argv"],
                json!([
                    "agmi",
                    "--config",
                    "/selected/config.toml",
                    "lane",
                    "resume",
                    "judge",
                    "--expected-control",
                    "lane-token"
                ])
            );
        }
    }
}

#[test]
fn paused_lane_actions_use_its_control_token_not_global_resume() {
    let mut value = json!({"work":{"judge":{"intervention":{"status":"operator_required",
        "next_action":"resume","next_at":null}}},
        "lane_controls":{"judge":{"desired":{"paused":true,"control_token":"journal-lane-token"}}}});
    diagnostics(&mut value, Some(Path::new("/selected/config.toml")));
    let actions = value["work"]["judge"]["next_actions"].as_array().unwrap();
    assert_eq!(
        actions[0]["argv"],
        json!([
            "agmi",
            "--config",
            "/selected/config.toml",
            "lane",
            "show",
            "judge"
        ])
    );
    assert_eq!(
        actions[1]["argv"],
        json!([
            "agmi",
            "--config",
            "/selected/config.toml",
            "lane",
            "resume",
            "judge",
            "--expected-control",
            "journal-lane-token"
        ])
    );
    assert_eq!(actions[1]["authorization_required"], true);
    assert!(
        !actions
            .iter()
            .any(|step| step["argv"]
                == json!(["agmi", "--config", "/selected/config.toml", "resume"]))
    );
}

use super::human::{render_actions, render_wait, sanitized_step};
use super::*;

#[test]
fn identity_errors_preserve_the_selected_install_without_recommending_creation() {
    use clap::Parser;
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "private-content").unwrap();
    let error = agmi::registration::status(&path).unwrap_err();
    for args in [
        &["status"][..],
        &["resume"],
        &["create", "--label", "fixture"],
    ] {
        let args = ["agmi", "identity"].into_iter().chain(args.iter().copied());
        let cli = crate::Cli::try_parse_from(args).unwrap();
        let report = execution_for(&error, Some(&path), &cli.command);
        assert_eq!(
            report["details"],
            json!({"cause":"existing_install_without_attempt"})
        );
        assert_eq!(
            report["next_actions"],
            json!([
                action(Some(&path), &["status"], false),
                action(Some(&path), &["config", "show"], false)
            ])
        );
        assert!(!report.to_string().contains("private-content"));
    }
    let error = agmi::registration::status(&dir.path().join("credential")).unwrap_err();
    let cmd = crate::Command::Identity {
        command: crate::IdentityCommand::Status,
    };
    let report = execution_for(&error, Some(&path), &cmd);
    assert_eq!(
        report["next_actions"],
        json!([action(Some(&path), &["config", "show"], false)])
    );
}

#[test]
fn simulation_output_errors_explain_private_storage_without_disclosing_the_path() {
    let error = Error::new(agmi::simulate::ReportDestinationError).context("/private/report.json");
    let report = execution(&error, None);
    assert_eq!(report["code"], "simulation_output_invalid");
    assert!(report["message"].as_str().unwrap().contains("0700"));
    assert_eq!(
        report["next_actions"][0]["argv"],
        json!(["agmi", "simulate", "answer", "--help"])
    );
    assert!(!report.to_string().contains("/private/report.json"));
}

#[test]
fn service_status_execution_error_points_to_the_prerequisite_not_itself() {
    let error = Error::new(agmi::lifecycle::InstallerError {
        evidence: json!({"failure_code":"missing_prerequisite","stage":"preflight"}),
    });
    let service = |action: &str| crate::Command::Service {
        action: action.to_owned(),
        dry_run: false,
    };
    let report = execution_for(&error, None, &service("status"));
    let mut rendered = String::new();
    render_actions(
        &mut rendered,
        &report["next_actions"],
        &ui::Ui::fixed(1_700_000_000),
    );
    assert!(rendered.contains("systemctl"), "{rendered}");
    assert!(!rendered.contains("agmi service status"), "{rendered}");

    let error = Error::new(agmi::lifecycle::InstallerError {
        evidence: json!({"failure_code":"service_state_unavailable","stage":"status"}),
    });
    let report = execution_for(&error, None, &service("status"));
    assert_eq!(report["next_actions"][0]["kind"], "instruction");
    assert_eq!(
        execution_for(&error, None, &service("start"))["next_actions"][0]["argv"],
        json!(["agmi", "service", "status"])
    );
}

#[test]
fn installer_failures_sanitize_context_and_scope_repair_actions() {
    for reason in [
        "configuration_invalid",
        "unknown",
        "manager_context_mismatch",
    ] {
        let error = Error::new(agmi::lifecycle::InstallerError {
            evidence: json!({"failure_code":reason,"stage":"preflight","activation":"not_started","service":"unknown"}),
        }).context("private-installer-path-and-output");
        let value = execution(&error, Some(Path::new("/selected/config.toml")));
        assert_eq!(value["code"], "installer_failed");
        assert_eq!(value["details"]["failure_code"], reason);
        if reason == "manager_context_mismatch" {
            assert_eq!(value["next_actions"][0]["kind"], "instruction");
            assert!(
                !value["next_actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|action| { action["argv"] == json!(["agmi", "service", "status"]) })
            );
        } else {
            assert_eq!(
                value["next_actions"][0]["argv"],
                json!(["agmi", "service", "status"])
            );
        }
        if reason == "configuration_invalid" {
            assert_eq!(
                value["next_actions"][2]["argv"],
                json!([
                    "agmi",
                    "--config",
                    "/selected/config.toml",
                    "config",
                    "check"
                ])
            );
        }
        assert!(!value.to_string().contains("private-installer"));
    }
}

#[test]
fn diagnostic_actions_use_only_supplied_future_deadlines_and_keep_risk() {
    let mut value = json!({"checked_at":100,"issues":["pending_outcome_uncertain"],
        "risk":{"unresolved_effects":4},"operational":{"status":"clear"},
        "intervention":{"controller":{"owner":"managed","run_mode":"continuous","state":"running","ready":true}},
        "work":{"answer":{"intervention":{"status":"automatic_recovery","next_action":"await_reconciliation","next_at":120}},
            "judge":{"intervention":{"status":"automatic_recovery","next_action":"await_assignments","next_at":null}},
            "mine":{"intervention":{"status":"automatic_recovery","next_action":"observe_challenge","next_at":99}}}});
    diagnostics(&mut value, Some(Path::new("private path/config.toml")));
    assert_eq!(value["risk"]["unresolved_effects"], 4);
    assert_eq!(value["operational"]["status"], "clear");
    let wait = &value["work"]["answer"]["next_actions"][0];
    assert_eq!(wait["kind"], "wait");
    assert_eq!(wait["until"], 120);
    for kind in ["judge", "mine"] {
        assert!(
            value["work"][kind]["next_actions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|action| action["kind"] != "wait")
        );
    }
    assert_eq!(
        value["diagnostics"][0]["next_actions"][0]["authorization_required"],
        false
    );
}

#[test]
fn untyped_errors_never_render_private_context_or_sources() {
    let error = anyhow::anyhow!("private-provider-output").context("private-path-and-credential");
    let value = execution(&error, None);
    assert_eq!(value["code"], "operation_failed");
    assert!(!value.to_string().contains("private-"));
    assert!(value["details"].is_object());
    assert_eq!(value["next_actions"][0]["authorization_required"], false);
}

#[test]
fn recovery_and_resume_suggestions_require_explicit_authorization() {
    let mut value = json!({"issues":["participation_paused","model_execution_unresolved"],
        "work":{"answer":{"intervention":{"status":"operator_required","next_action":"resume","next_at":null}},
            "judge":{"intervention":{"status":"operator_required","next_action":"start_controller","next_at":null}}}});
    diagnostics(&mut value, None);
    assert_eq!(
        value["diagnostics"][0]["next_actions"][0]["authorization_required"],
        true
    );
    assert_eq!(
        value["diagnostics"][1]["next_actions"][0]["argv"],
        json!(["agmi", "operations", "list"])
    );
    assert!(
        value["work"]["answer"]["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step["disposition"] == "change_intent")
    );
    assert!(
        value["work"]["judge"]["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|step| step["disposition"] == "inspect")
    );
}

#[test]
fn workspace_recovery_guidance_never_authorizes_restart_or_abandonment() {
    let actions = intervention_actions(
        &json!({"status":"operator_required","reason":"native_workspace_unavailable",
            "next_action":"inspect_model_workspace"}),
        &[],
        None,
        100,
        true,
        true,
    );
    let actions = actions.as_array().unwrap();
    assert!(
        actions
            .iter()
            .any(|step| step["argv"] == json!(["agmi", "operations", "list"]))
    );
    assert!(
        actions
            .iter()
            .any(|step| step["argv"] == json!(["agmi", "service", "status"]))
    );
    assert!(
        actions
            .iter()
            .all(|step| step["authorization_required"] == false)
    );
    assert!(actions.iter().any(|step| {
        step["message"].as_str().is_some_and(|message| {
            message.contains("stops active model calls")
                && message.contains("Doctor --repair does not repair model workspaces")
        })
    }));
    assert!(actions.iter().all(|step| step["kind"] != "wait"));
}

#[test]
fn doctor_repair_is_an_explicit_opt_in_and_preserves_precise_actions() {
    let mut value = json!({"intervention":{"status":"none_required"},
        "repair_requested":false,"repairs":{"eligible":[{"operation_id":7}]},
        "next_actions":[action(None, &["recover", "resolve", "--help"], false)]});
    diagnostics(&mut value, Some(Path::new("/selected/config.toml")));
    let actions = value["next_actions"].as_array().unwrap();
    assert!(actions.iter().any(|step| step["argv"]
        == json!([
            "agmi",
            "--config",
            "/selected/config.toml",
            "doctor",
            "--repair"
        ])
        && step["authorization_required"] == true));
    assert!(
        actions
            .iter()
            .any(|step| step["argv"] == json!(["agmi", "recover", "resolve", "--help"]))
    );
}

#[test]
fn doctor_gives_sdk_setup_advice_only_for_a_current_openclaw_refusal() {
    for (harness, current_route, uncertain, show_hint) in [
        ("openclaw", true, false, true),
        ("omp", true, false, false),
        ("openclaw", false, false, false),
        ("openclaw", true, true, false),
    ] {
        let (state, reason) = if uncertain {
            ("model_unknown", "native_execution_evidence_mismatch")
        } else {
            ("prelaunch_failed", "native_api_unsupported")
        };
        let intervention = json!({"status":"operator_required","reason":"model_configuration_failed",
            "next_action":"review_model_configuration"});
        let mut report = json!({
            "repair_requested":false,
            "intervention":intervention,
            "effective_capabilities":{"judge":{"model":{"harness":harness}}},
            "work":{"judge":{"intervention":intervention,
                "model":{"state":state,"current_route":current_route,"failure_category":reason}}}
        });
        diagnostics(&mut report, None);
        agmi::health::compact_diagnostics(&mut report);
        let actions = report["work"]["judge"]["next_actions"].as_array().unwrap();
        assert_eq!(
            actions.iter().any(|step| {
                step["authorization_required"] == false
                    && step["message"].as_str().is_some_and(|message| {
                        message.contains("compatible Gateway SDK")
                            && message.contains("not a fixed version")
                    })
            }),
            show_hint,
            "{harness}/{state}/{current_route}/{reason}: {actions:?}"
        );
        assert!(actions.iter().any(|step| {
            step["argv"] == json!(["agmi", "config", "show"])
                && step["authorization_required"] == false
        }));
    }
}

#[test]
fn identity_repair_guidance_explains_limits_without_fabricating_a_wait() {
    let mut value = json!({"checked_at":100,"issues":["hosted_identity_legacy_unknown"],
        "intervention":{"status":"undetermined","reason":"hosted_identity_legacy_unknown",
            "next_action":"inspect_local_evidence"},
        "repair_requested":false,"repairs":{"eligible":[{"kind":"identity",
            "classification":"legacy_identity_evidence_normalization"}]}});
    diagnostics(&mut value, None);
    let actions = value["next_actions"].as_array().unwrap();
    assert!(
        actions
            .iter()
            .any(|step| step["argv"] == json!(["agmi", "doctor", "--repair"])
                && step["authorization_required"] == true)
    );
    assert!(actions.iter().any(|step| {
        step["message"]
            .as_str()
            .is_some_and(|message| message.contains("cannot verify identity"))
    }));
    assert!(actions.iter().all(|step| step["kind"] != "wait"));
}

#[test]
fn stale_or_manual_work_never_gets_a_misleading_wait_action() {
    for status in ["undetermined", "operator_required", "automatic_recovery"] {
        let actions = intervention_actions(
            &json!({"status":status,
            "next_action":"inspect_local_evidence","next_at":200}),
            &[],
            None,
            100,
            false,
            false,
        );
        assert!(
            actions
                .as_array()
                .unwrap()
                .iter()
                .all(|step| step["kind"] != "wait")
        );
    }
}
#[test]
fn missing_retry_deadline_does_not_present_a_timed_wait() {
    let ui = ui::Ui::fixed(1_699_999_940);
    let unknown = render_wait(&Value::Null, &ui);
    assert!(unknown.contains("unknown"));
    assert!(!unknown.contains("null"));
    assert!(!unknown.contains("timestamp"));
    let timed = render_wait(&json!(1_700_000_000), &ui);
    assert!(timed.contains("2023-11-14 22:13:20 UTC"));
    assert!(timed.contains("not a promise of progress"));
    let mut rendered = String::new();
    render_actions(
        &mut rendered,
        &json!([
            {"kind":"wait","until":null},
            {"kind":"wait","until":1_700_000_000}
        ]),
        &ui,
    );
    assert!(rendered.contains("1. Retry time unknown; inspect local evidence."));
    assert!(rendered.contains("2. Retry eligible in 1m · 2023-11-14 22:13:20 UTC"));
    assert!(!rendered.contains("null"));
}

#[test]
fn argv_rendering_quotes_boundaries_without_new_quoting_rules() {
    assert_eq!(shell_quote("health"), "health");
    assert_eq!(shell_quote("--config"), "--config");
    assert_eq!(
        render_argv(&json!([
            "agmi",
            "--config",
            "/path with space/config.toml",
            "health"
        ])),
        "agmi --config '/path with space/config.toml' health"
    );
    assert_eq!(
        render_argv(&json!(["agmi", "lane", "show", "it's"])),
        "agmi lane show 'it'\\''s'"
    );
}

#[test]
fn disk_gate_suppresses_start_resume_retry_and_unconditional_wait() {
    let mut value = json!({"checked_at":100,
        "issues":["state_disk_space_low"],
        "intervention":{"status":"operator_required","reason":"state_disk_space_low",
            "next_action":"inspect_state_filesystem","next_at":null},
        "work":{
            "answer":{"intervention":{"status":"operator_required","next_action":"resume","next_at":null}},
            "judge":{"intervention":{"status":"automatic_recovery","next_action":"await_reconciliation","next_at":120}},
            "mine":{"intervention":{"status":"operator_required","next_action":"start_controller","next_at":null}}},
        "next_actions":[
            {"kind":"command","argv":["agmi","run"],"authorization_required":true},
            {"kind":"wait","until":120,"authorization_required":false},
            {"kind":"command","argv":["agmi","status"],"authorization_required":false}]});
    diagnostics(&mut value, None);
    for lane in ["answer", "judge", "mine"] {
        let actions = value["work"][lane]["next_actions"].as_array().unwrap();
        assert!(
            actions.iter().all(|step| step["kind"] != "wait"),
            "{lane} keeps no unconditional wait under a disk gate"
        );
        assert!(
            !actions.iter().any(|step| step["argv"]
                .as_array()
                .is_some_and(|argv| argv.contains(&json!("run"))
                    || argv.contains(&json!("resume"))
                    || argv.contains(&json!("recover-model")))),
            "{lane} keeps no start/resume/retry under a disk gate"
        );
    }
    let root = value["next_actions"].as_array().unwrap();
    assert!(root.iter().any(|step| {
        step["message"]
            .as_str()
            .is_some_and(|message| message.contains("Preserve the journal"))
    }));
    assert!(root.iter().all(|step| step["kind"] != "wait"));
    assert!(!root.iter().any(|step| {
        step["argv"]
            .as_array()
            .is_some_and(|argv| argv.contains(&json!("run")) || argv.contains(&json!("resume")))
    }));
}

#[test]
fn component_only_reasons_gain_diagnostics_without_changing_health() {
    let mut value = json!({"issues":[],"warnings":[],"operational":{"status":"clear","issues":[]},
        "components":{"controller":{"state":"ok","reasons":["controller_recent"]},
            "answer":{"state":"degraded","reasons":["api_dependency_unavailable"]},
            "judge":{"state":"ok","reasons":["no_eligible_assignments_observed"]},
            "mine":{"state":"disabled","reasons":["capability_off"]}},
        "intervention":{"status":"none_required"},
        "work":{"answer":{"intervention":{"status":"none_required"}},
            "judge":{"intervention":{"status":"none_required"}},
            "mine":{"intervention":{"status":"none_required"}}}});
    let healthy = value["operational"]["status"].clone();
    diagnostics(&mut value, None);
    assert_eq!(value["operational"]["status"], healthy);
    assert!(
        value["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["code"] == "api_dependency_unavailable")
    );
    assert!(
        !value["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["code"] == "controller_recent" || row["code"] == "capability_off")
    );
}

#[test]
fn human_sanitization_replaces_token_commands_with_lane_show() {
    let step = json!({"kind":"command",
        "argv":["agmi","--config","/selected/config.toml","lane","resume","judge",
            "--expected-control","lane-control:secret"],
        "authorization_required":true});
    let sanitized = sanitized_step(&step);
    assert_eq!(
        sanitized["argv"],
        json!([
            "agmi",
            "--config",
            "/selected/config.toml",
            "lane",
            "show",
            "judge"
        ])
    );
    assert_eq!(sanitized["authorization_required"], false);
    assert!(!render_argv(&sanitized["argv"]).contains("lane-control:secret"));
    let plain = json!({"kind":"command",
        "argv":["agmi","--config","/selected/config.toml","lane","show","judge"],
        "authorization_required":false});
    assert_eq!(sanitized_step(&plain), plain);
}

#[test]
fn golden_human_views_render_distinct_scannable_output_without_leaking_tokens() {
    let ui = super::ui::Ui::fixed(1_796_393_500);

    // 1. status: AnswerLoop progress strip + Neon C9 fault + local/relative clock + sanitized token
    let status_data = json!({
        "initialized": true,
        "paused": false,
        "heartbeat_age_seconds": 5,
        "observation_age_seconds": 12,
        "current_epoch": {"epoch": 420, "answered": false},
        "operational": {"status": "clear", "issues": []},
        "components": {
            "controller": {"state": "ok", "reasons": []},
            "answer": {"state": "ok", "mode": "active", "reasons": []},
            "judge": {"state": "ok", "mode": "active", "reasons": []},
            "mine": {"state": "disabled", "mode": "off", "reasons": []}
        },
        "intervention": {
            "status": "none_required",
            "controller": {"ready": true, "status": "none_required", "reason": "controller_recent", "owner": "managed", "run_mode": "continuous", "state": "running"}
        },
        "work": {
            "answer": {
                "progress": "working",
                "admission": {"state": "open"},
                "intervention": {"status": "none_required"},
                "answerloop": {
                    "operation_id": 77,
                    "epoch": 420,
                    "status": "active",
                    "slots_executed": 2,
                    "max_calls_per_run": 5,
                    "current_stage": "sharpen",
                    "has_incumbent": true,
                    "run_deadline_at": 1_796_393_800,
                    "last_prelaunch_fault": "executable_unavailable"
                }
            },
            "judge": {
                "progress": "idle",
                "admission": {"state": "open"},
                "intervention": {"status": "automatic_recovery", "reason": "await_assignments", "next_at": 1_796_393_560}
            },
            "mine": {
                "progress": "disabled",
                "admission": {"state": "closed"},
                "intervention": {"status": "none_required"}
            }
        },
        "risk": {"unresolved_effects": 0, "unresolved_model_attempts": 0},
        "next_actions": [
            {"kind":"command","argv":["agmi","lane","resume","judge","--expected-control","SECRET_TOKEN_XYZ"],"authorization_required":true}
        ]
    });
    let rendered_status = render_human("status", &status_data, &ui);
    assert!(
        rendered_status.contains("Local status: [clear] initialized=true paused=false")
            && rendered_status.contains("epoch 420 (observed answered=false, freshness unknown)")
    );
    assert!(rendered_status.contains("heartbeat 5s ago · observation 12s ago"));
    assert!(rendered_status.contains("AnswerLoop: op #77 · epoch 420 · active · slot 2/5 (sharpen) · incumbent=yes · deadline in 5m · 2026-12-04 14:16:40 UTC · prelaunch_fault=executable_unavailable"));
    assert!(rendered_status.contains("next in 1m · 2026-12-04 14:12:40 UTC"));
    assert!(
        !rendered_status.contains("SECRET_TOKEN_XYZ"),
        "control token must never leak in human output"
    );
    assert!(rendered_status.contains("agmi lane show judge"));
    let rendered_brief = render_human("status_brief", &status_data, &ui);
    assert!(
        !rendered_brief.contains("SECRET_TOKEN_XYZ")
            && !rendered_brief.contains("--expected-control"),
        "status_brief must never leak control tokens: {rendered_brief}"
    );

    // 2. health: 3-axis verdict (Local / Upstream / Retained risk) + Neon C9 + C12/C3 tags
    let health_data = json!({
        "healthy": true,
        "attention_required": true,
        "expect_participation": true,
        "state_free_mib": 4096,
        "operational": {"status": "clear", "issues": []},
        "effective_runtime": {"reload_blocked": false},
        "hosted_identity": {"status": "verified"},
        "request_restrictions_count": 0,
        "components": {
            "controller": {"state": "ok"},
            "api": {"identity": {"state": "ok"}, "lanes": {"answer": {"state": "ok"}, "judge": {"state": "ok"}, "mine": {"state": "disabled"}}},
            "answer": {"state": "ok", "mode": "active"},
            "judge": {"state": "ok", "mode": "active"},
            "mine": {"state": "disabled", "mode": "off"}
        },
        "intervention": {"status": "none_required", "controller": {"ready": true, "status": "none_required", "reason": "controller_recent", "owner": "managed", "run_mode": "continuous", "state": "running"}},
        "work": {
            "answer": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}, "answerloop": {"operation_id": 77, "epoch": 420, "status": "active", "slots_executed": 1, "max_calls_per_run": 5, "current_stage": "pitch", "has_incumbent": false, "last_prelaunch_fault": "native_auth_unavailable"}},
            "judge": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}},
            "mine": {"progress": "disabled", "admission": {"state": "closed"}, "intervention": {"status": "none_required"}}
        },
        "risk": {"unresolved_effects": 1, "unresolved_model_attempts": 0, "background_remote_work": 1},
        "warnings": ["acknowledged_historical_uncertainty", "settlement_window_closed"]
    });
    let rendered_health = render_human("health", &health_data, &ui);
    assert!(rendered_health.contains("Health: clear"));
    assert!(rendered_health.contains("Local:         controller=clear · disk=4096 MiB free · reload=ok · answerloop_prelaunch_fault=native_auth_unavailable"));
    assert!(
        rendered_health.contains("Upstream:      identity=verified · reads=clear · restrictions=0")
    );
    assert!(rendered_health.contains("Tracked: unknown = 1 unresolved remote effects + 0 unresolved model attempts + unknown confirmed without recorded checkpoint finality"));
    assert!(rendered_health.contains(
        "Fresh-work impact (overlapping): 1 nonblocking remote records, not active polls."
    ));
    assert!(rendered_health.contains("Warning: acknowledged_historical_uncertainty"));
    assert!(rendered_health.contains(
        "Warning: settlement_window_closed · receipt polling ended; confirmed is not final"
    ));

    // 3. doctor: linger warning + itemized repair receipt
    let doctor_data = json!({
        "repair_requested": true,
        "repair_outcome": "applied",
        "linger": {"checked": true, "enabled": false, "note": "systemd user linger disabled; run `loginctl enable-linger`"},
        "intervention": {"unattended": true, "controller": {"ready": true}},
        "components": {"controller": {"state": "ok"}, "answer": {"state": "ok"}, "judge": {"state": "ok"}, "mine": {"state": "disabled"}},
        "work": {"answer": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}}, "judge": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}}, "mine": {"progress": "disabled", "admission": {"state": "closed"}, "intervention": {"status": "none_required"}}},
        "risk": {"unresolved_effects": 0, "unresolved_model_attempts": 0},
        "repairs": {
            "counts": {"eligible": 1, "ineligible": 0, "applied": 1, "skipped": 0},
            "failure": null,
            "applied": [{"operation_id": 19, "kind": "judge", "classification": "submit_429_pre_enqueue", "reason": "historical_refusal_retired"}],
            "eligible": [], "skipped": [], "ineligible": []
        }
    });
    let rendered_doctor = render_human("doctor", &doctor_data, &ui);
    assert!(rendered_doctor.contains(
        "Doctor: local assessment (local evidence only); unattended=yes; repair_outcome=applied"
    ));
    assert!(
        rendered_doctor
            .contains("Linger: disabled · review login persistence with the installation owner")
    );
    assert!(rendered_doctor.contains("applied: op #19"));
    assert!(rendered_doctor.contains("historical_refusal_retired"));

    // 4. reads, operations_list, epoch, logs, agents
    let rendered_reads = render_human(
        "reads",
        &json!({"reads_truncated": false, "reads": [{"owner": "answer", "purpose": "discovery", "state": "idle", "status": 200, "failures": 0, "next_at": 1_796_393_530, "last_success_at": 1_796_393_490}]}),
        &ui,
    );
    assert!(rendered_reads.contains("Recorded reads: 1"));
    assert!(rendered_reads.contains(
        "answer/discovery · idle · HTTP 200 · next in 30s · 2026-12-04 14:12:10 UTC · last_ok 10s ago"
    ));

    let rendered_ops = render_human(
        "operations_list",
        &json!({"operations": [{"operation_id": 88, "kind": "answer", "state": "confirmed", "epoch": 420, "updated_at": 1_796_393_440, "has_job_id": true, "has_txid": true, "wait": {}, "reconciliation": {"status": "polling"}}], "next_before": 88}),
        &ui,
    );
    assert!(rendered_ops.contains("#88"));
    assert!(rendered_ops.contains("epoch=420"));
    assert!(rendered_ops.contains("[job, tx, reconcile=polling]"));
    assert!(rendered_ops.contains("job/tx: recorded identifiers"));
    assert!(rendered_ops.contains(
        "rerun with --before 88 (preserving any --config/--kind/--state/--outstanding/--epoch/--since/--unacknowledged/--limit filters)"
    ));

    let rendered_epoch = render_human(
        "epoch",
        &json!({"work_epoch": 420, "close_epoch": 420, "summary": {"graded": 1, "passed": 1, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 0}, "account_close_reward": {"status": "reported", "amount": "12.5"}, "refresh_ok": true, "rows": [{"operation_id": 88, "kind": "answer", "work_epoch": 420, "local_effect": "final", "settlement": {"status": "passed"}, "mining": {}}]}),
        &ui,
    );
    assert!(rendered_epoch.contains("Rows (1):"));
    assert!(rendered_epoch.contains("local=final · settlement=passed"));
    assert!(!rendered_epoch.contains("\"operation_id\""));

    let rendered_logs = render_human(
        "logs",
        &json!([{"at": 1_796_393_500, "event": "config_reloaded", "kind": "answer"}]),
        &ui,
    );
    assert!(rendered_logs.contains("2026-12-04 14:11:40 UTC  answer  config_reloaded"));

    // 5. recovery_inspect (AnswerLoop slot timeline), recovery_ack, releases_list, releases_prune, simulate_answer
    let rendered_inspect = render_human(
        "recovery_inspect",
        &json!({
            "operation_id": 77, "kind": "answer", "state": "generated", "work_key": "answer:420",
            "attempt_started_at": 1_796_393_400, "last_transition_at": 1_796_393_480,
            "job_id": null, "txid": null, "risk_admissions": [],
            "answerloop": {
                "epoch": 420, "status": "committed", "stop_reason": "plan_completed", "winner_slot_id": 3, "run_deadline_at": 1_796_393_800,
                "slots": [
                    {"slot_index": 0, "slot_id": 1, "stage": "pitch", "round": 0, "execution": "completed", "outcome": "captured", "decision": "candidate_valid", "reason_code": "captured", "launch_at": 1_796_393_405, "completed_at": 1_796_393_425, "requested_route": {"harness": "omp", "model": "gpt-5", "reasoning": "high"}},
                    {"slot_index": 2, "slot_id": 3, "stage": "select", "round": 0, "execution": "completed", "outcome": "captured", "decision": "promote_challenger", "reason_code": "better_clarity", "launch_at": 1_796_393_450, "completed_at": 1_796_393_462, "requested_route": {"harness": "omp", "model": "gpt-5"}, "rubric_verdict": {"grade_a": 2, "grade_b": 3}}
                ],
                "materials": [{"material_id": 10, "role": "draft_answer", "byte_len": 512, "redacted_reason": null}]
            }
        }),
        &ui,
    );
    assert!(rendered_inspect.contains("AnswerLoop timeline: epoch 420 · status=committed · stop=plan_completed · winner=slot_id #3"));
    assert!(rendered_inspect.contains("slot 0 (#1) pitch   r0 · completed/captured 20s · decision=candidate_valid · reason=captured · route=omp:gpt-5@high"));
    assert!(rendered_inspect.contains("rubric=A:2/B:3"));

    let rendered_ack = render_human(
        "recovery_ack",
        &json!({"operation_id": 55, "kind": "judge", "state": "unknown", "operator_acknowledged_at": 1_796_393_500, "already_acknowledged": false}),
        &ui,
    );
    assert!(rendered_ack.contains("Acknowledged uncertain operation #55 (judge)"));
    assert!(rendered_ack.contains("ledger_mutated=false, replay_authorized=false"));

    let rendered_releases = render_human(
        "releases_list",
        &json!({"count": 2, "root": "/home/u/.local/share/agmi/releases", "update_in_progress": false, "orphaned_temp_count": 1, "releases": [
            {"id": format!("r-{}", "a".repeat(64)), "version": semver::Version::new(1, 0, 2).to_string(), "target": "x86_64-unknown-linux-musl", "size_bytes": 5_242_880, "modified_at": 1_796_393_500, "current": true, "rollback_target": false, "active_process": true, "unit_or_bin_referenced": true},
            {"id": format!("r-{}", "b".repeat(64)), "version": semver::Version::new(1, 0, 1).to_string(), "target": "x86_64-unknown-linux-musl", "size_bytes": 5_000_000, "modified_at": 1_796_300_000, "current": false, "rollback_target": true, "active_process": false, "unit_or_bin_referenced": false}
        ]}),
        &ui,
    );
    assert!(rendered_releases.contains("Managed releases: 2"));
    assert!(rendered_releases.contains("Orphaned staging entries: 1"));
    assert!(rendered_releases.contains("preserved by `agmi releases prune`"));
    assert!(!rendered_releases.contains("reclaimed on next"));
    assert!(rendered_releases.contains("[current, active_proc]"));
    assert!(rendered_releases.contains("[rollback]"));

    let rendered_prune = render_human(
        "releases_prune",
        &json!({"dry_run": true, "keep": 2, "kept_count": 2, "pruned_count": 1, "reclaimed_bytes": 5_242_880, "orphans_swept": 0, "would_sweep_orphans": 0, "unowned_temp_entries": 2, "pruned": [{"id": format!("r-{}", "c".repeat(64)), "version": semver::Version::new(1, 0, 0).to_string(), "size_bytes": 5_242_880}]}),
        &ui,
    );
    assert!(
        rendered_prune
            .contains("Release prune preview (dry run): keep=2 · kept=2 · would_prune=1 (5.0 MiB)")
    );
    assert!(rendered_prune.contains("Unowned staging entries preserved: 2 (not deleted by prune; inspect and remove manually if blocking a managed rollback/handoff)"));
    assert!(rendered_prune.contains("No files were deleted."));

    let rendered_prune_apply = render_human(
        "releases_prune",
        &json!({"dry_run": false, "keep": 2, "kept_count": 2, "pruned_count": 1, "reclaimed_bytes": 5_242_880, "orphans_swept": 0, "would_sweep_orphans": 0, "unowned_temp_entries": 1, "pruned": [{"id": format!("r-{}", "c".repeat(64)), "version": semver::Version::new(1, 0, 0).to_string(), "size_bytes": 5_242_880}]}),
        &ui,
    );
    assert!(
        rendered_prune_apply
            .contains("Release prune complete: keep=2 · kept=2 · pruned=1 (5.0 MiB)")
    );
    assert!(rendered_prune_apply.contains("Unowned staging entries preserved: 1 (not deleted by prune; inspect and remove manually if blocking a managed rollback/handoff)"));

    let rendered_sim = render_human(
        "simulate_answer",
        &json!({"confirmed": true, "operation_id": 77, "start_from": "fresh", "run_id": "sim-77-1", "stop_reason": "plan_completed", "calls_used": 3, "winner_slot_id": 2, "report_path": "/state/simulations/sim-77-1.json", "simulated_local_comparison": {"preferred": "simulated_winner", "decision": "promote_challenger", "reason_code": "clearer_argument", "requested_route": {"harness": "omp", "model": "gpt-5"}}}),
        &ui,
    );
    assert!(rendered_sim.contains("AnswerLoop simulation complete: op #77 · start_from=fresh"));
    assert!(rendered_sim.contains("Comparison: preferred=simulated_winner · decision=promote_challenger · reason=clearer_argument · route=omp:gpt-5 (local Select, not official; official_grade=false)"));

    // 6. health_summary, recovery_triage, epoch answerloop telemetry, and simulate budget clamping / identical-unassessed
    let rendered_summary = render_human(
        "health_summary",
        &json!({
            "healthy": true,
            "severity": "clear",
            "operator_decision": {"action": "none", "scope": "all", "reason": "clear"},
            "current_epoch": {"epoch": 161, "answered": true},
            "controller": {"state": "running", "heartbeat_age_seconds": 8, "state_free_mib": 4096},
            "participation": {"status": "operational", "hosted_identity": "verified", "lanes": {"answer": {"state": "ok", "progress": "idle"}, "judge": {"state": "ok", "progress": "idle"}, "mine": {"state": "ok", "progress": "idle"}}},
            "historical_reconciliation": {"status": "retained", "unresolved_effects": 3, "unresolved_model_attempts": 1, "background_remote_work": 2},
            "issues": [],
            "warnings": ["acknowledged_historical_uncertainty"]
        }),
        &ui,
    );
    assert!(rendered_summary.contains("Health summary: clear"));
    assert!(rendered_summary.contains("epoch 161 (observed answered=true, freshness unknown)"));
    assert!(
        rendered_summary.contains("Controller:   running · heartbeat 8s ago · disk 4096 MiB free")
    );
    assert!(rendered_summary.contains(
        "Tracked: unknown = 3 unresolved remote effects + 1 unresolved model attempts + unknown confirmed without recorded checkpoint finality"
    ));

    let rendered_triage = render_human(
        "recovery_triage",
        &json!({
            "latest_observed_epoch": 161,
            "total_unresolved": 1,
            "buckets": {
                "historical_unbound_unacknowledged": {
                    "count": 1,
                    "by_lane": {"mine": 1},
                    "oldest_age_seconds": 7200,
                    "sample_operation_ids": [1351],
                    "sample_truncated": false,
                    "recovery_path": "Older epoch without job_id/txid; never replay."
                }
            }
        }),
        &ui,
    );
    assert!(rendered_triage.contains(
        "Uncertainty triage: actionable=unknown · auto_wait=unknown · total_unresolved=1 · latest_epoch=161"
    ));
    assert!(rendered_triage.contains(
        "Historical · unbound & unacknowledged (reviewable · non-reconcilable) count=1 (mine=1) · oldest=2h · ids=[#1351]"
    ));

    let rendered_epoch_loop = render_human(
        "epoch",
        &json!({"work_epoch": 161, "close_epoch": null, "summary": {"graded": 0, "passed": 0, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 0}, "account_close_reward": {"status": "unavailable"}, "rows": [{"operation_id": 88, "kind": "answer", "work_epoch": 161, "local_effect": "final", "settlement": {"status": "unknown"}, "mining": {}, "answerloop": {"slots_executed": 11, "max_calls_per_run": 11, "stages": {"pitch": 4, "sharpen": 2, "select": 5}, "stop_reason": "plan_completed", "duration_seconds": 1620, "validation_rejections": {"answer_duplicate_history": 1}}}]}),
        &ui,
    );
    assert!(rendered_epoch_loop.contains("loop: 11/11 slots (4 pitch, 2 sharpen, 5 select) · stop=plan_completed · 27m · invalid=[1 answer_duplicate_history]"));

    // M9: Exercise REAL producer JSON shape from simulate::simulate_answer preview!
    let rendered_sim_clamped = render_human(
        "simulate_answer",
        &json!({
            "confirmed": false,
            "operation_id": 77,
            "start_from": "fresh",
            "pitch_count": 2,
            "max_sharpen_rounds": 1,
            "loop_max_calls": 2,
            "planned_max_calls": 3,
            "comparison_select_planned": true,
            "budget_override": false,
            "budget_clamped": {
                "clamped": true,
                "derived_calls": 5,
                "effective_loop_max_calls": 2,
            },
            "effective_limits": {
                "derived_calls": 5,
                "loop_max_calls": 2,
                "comparison_select_planned": true,
                "planned_total_calls": 3,
                "run_timeout_seconds": 600
            },
            "stage_routes": {
                "pitch": {"harness": "omp", "model": "gpt-5", "reasoning": "high"},
                "sharpen": {"harness": "omp", "model": "gpt-5", "reasoning": "high"},
                "select": {"harness": "omp", "model": "gpt-5", "reasoning": "medium"}
            }
        }),
        &ui,
    );
    assert!(rendered_sim_clamped.contains(
        "Plan:       pitches=2 · max_sharpen_rounds=1 · loop_calls=2 (derived=5) · total_planned=3 (includes +1 comparison Select) · run_timeout=600s"
    ));
    assert!(
        rendered_sim_clamped
            .contains("Budget:    derived plan needs 5 calls but effective loop cap is 2")
    );
    assert!(rendered_sim_clamped.contains("Route pitch  : omp:gpt-5@high"));

    // M5: Compacted health omitting components.api.lanes must say details_omitted, never reads=clear!
    let compacted_health = render_human(
        "health",
        &json!({
            "healthy": true,
            "attention_required": false,
            "components": {"controller": {"state": "ok"}, "api": {}},
            "hosted_identity": {"status": "verified"},
            "issues": [],
            "warnings": [],
            "risk": {"unresolved_effects": 0, "unresolved_model_attempts": 0, "background_remote_work": 0}
        }),
        &ui,
    );
    assert!(compacted_health.contains("reads=details_omitted"));

    // agents renderer reads producer `stage_routes` and real configuration_state/runtime_application values.
    let rendered_agents = render_human(
        "agents",
        &json!({
            "configuration_state": "desired_saved",
            "runtime_application": "unverified",
            "routes": {"answer": {"harness": "omp", "model": "gpt-5", "reasoning": "high"}},
            "answer_loop": {
                "enabled": true,
                "pitch_count": 3,
                "max_sharpen_rounds": 1,
                "stage_routes": {
                    "pitch": {"harness": "omp", "model": "gpt-5", "reasoning": "high"}
                }
            }
        }),
        &ui,
    );
    assert!(rendered_agents.contains("state=desired_saved · runtime_application=unverified"));
    assert!(rendered_agents.contains("· pitch   omp:gpt-5 (reasoning=high)"));

    let rendered_sim_ident = render_human(
        "simulate_answer",
        &json!({"confirmed": true, "operation_id": 77, "start_from": "fresh", "stop_reason": "plan_completed", "calls_used": 1, "winner_slot_id": 1, "simulated_local_comparison": {"eligibility_assessed": false, "basis": "identical_to_historical_baseline", "preferred": "tie"}}),
        &ui,
    );
    assert!(rendered_sim_ident.contains("identical_unassessed · identical to historical baseline (eligibility not independently assessed"));
}

#[tokio::test]
async fn render_human_exercises_real_simulate_answer_dry_run_preview() {
    let dir = tempfile::tempdir().unwrap();
    let cred_path = dir.path().join("cred.txt");
    std::fs::write(&cred_path, "dummy-secret").unwrap();
    let state_dir = dir.path().join("state");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let addr = format!("poa1{}", "1".repeat(32));
    let chain = format!(
        "sim-render-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    let cfg_path = dir.path().join("config.toml");
    let cfg_toml = format!(
        r#"state_dir = {state_dir:?}

[network]
chain = "{chain}"
address = "{addr}"
credential_file = {cred_path:?}

[capabilities.answer]
mode = "active"

[capabilities.answer.preparation]
max_attempts_per_work = 3

[capabilities.answer.preparation.answer_loop]
enabled = true
pitch_count = 2
max_sharpen_rounds = 1
run_timeout_seconds = 600

[capabilities.judge]
mode = "off"

[capabilities.mine]
mode = "off"
"#
    );
    std::fs::write(&cfg_path, cfg_toml).unwrap();
    let cfg = agmi::config::Config::load_metadata(&cfg_path).unwrap();
    agmi::runtime::pause(&cfg).unwrap();
    let req = json!({
        "epoch": 120,
        "solver": {
            "id": "sim-120",
            "kind": "answer",
            "epoch": 120,
            "min_chars": 10,
            "max_chars": 200,
            "words": ["clarity", "proof"],
            "history": [],
            "core_guidance": "Answer clearly.",
            "user_guidance": ""
        }
    });
    let op_id: i64 = {
        let conn = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
        conn.execute(
            "INSERT INTO operations(kind,work_key,state,request,payload,revision,generation,binding_revision,next_at,created_at,updated_at)
             VALUES ('answer','120:fp-sim','final',?1,NULL,?2,0,1,0,1700000000,1700000000)",
            rusqlite::params![
                serde_json::to_string(&req).unwrap(),
                cfg.lane_revision(agmi::capability::LaneId::Answer).unwrap(),
            ],
        )
        .unwrap();
        conn.last_insert_rowid()
    };

    // 1. Clamped preview from the real producer.
    let preview = agmi::simulate::simulate_answer(
        &cfg_path,
        &cfg,
        &agmi::simulate::SimulateAnswerOptions {
            operation_id: op_id,
            pitch_count: None,
            max_sharpen_rounds: None,
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: agmi::simulate::StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
    )
    .await
    .unwrap();
    let ui = ui::Ui::fixed(1_700_000_000);
    let rendered = render_human("simulate_answer", &preview, &ui);
    assert!(
        rendered
            .contains("Plan:       pitches=2 · max_sharpen_rounds=1 · loop_calls=3 (derived=5)"),
        "rendered real dry-run preview missing plan line: {rendered}"
    );
    assert!(
        rendered.contains("Budget:    derived plan needs 5 calls but effective loop cap is 3"),
        "rendered real dry-run preview missing budget clamp warning: {rendered}"
    );
    assert!(
        rendered.contains("Route pitch  :"),
        "rendered real dry-run preview missing stage routes: {rendered}"
    );

    // 2. CLI override preview from the real producer (`budget_override` is an object, not bool).
    let override_preview = agmi::simulate::simulate_answer(
        &cfg_path,
        &cfg,
        &agmi::simulate::SimulateAnswerOptions {
            operation_id: op_id,
            pitch_count: Some(2),
            max_sharpen_rounds: Some(1),
            model: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            user_guidance_file: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            start_from: agmi::simulate::StartFrom::Fresh,
            max_total_calls: None,
            output: None,
            confirm: false,
        },
    )
    .await
    .unwrap();
    let rendered_override = render_human("simulate_answer", &override_preview, &ui);
    assert!(
        rendered_override
            .contains("Override:   simulation CLI flags override configured call cap."),
        "rendered real override preview missing Override notice: {rendered_override}"
    );
}

#[test]
fn sanitize_for_human_redacts_nested_control_tokens_and_mutation_argv() {
    let raw = json!({
        "lane_controls": {
            "answer": {
                "desired": {
                    "paused": true,
                    "control_token": "secret-cas-token-999"
                }
            }
        },
        "work": {
            "answer": {
                "next_actions": [
                    {
                        "kind": "command",
                        "argv": ["agmi", "lane", "resume", "answer", "--expected-control", "secret-cas-token-999"],
                        "authorization_required": true
                    }
                ]
            }
        }
    });
    let safe = human::sanitize_for_human(&raw);
    let dumped = serde_json::to_string(&safe).unwrap();
    assert!(!dumped.contains("secret-cas-token-999"));
    assert!(!dumped.contains("--expected-control"));
    assert!(dumped.contains("lane"));
    assert!(dumped.contains("show"));
}

#[test]
fn render_human_covers_fleet_ox_enhancements() {
    let ui = ui::Ui::fixed(1_700_000_000);

    // 1. health --summary leading binding axis (local fault vs upstream wait).
    let local_fault = json!({
        "summary": true,
        "healthy": false,
        "attention_required": true,
        "current_epoch": {"epoch": 162, "answered": false},
        "controller": {"state": "stopped", "component_state": "blocked", "heartbeat_age_seconds": 300, "state_free_mib": 1024},
        "participation": {"status": "blocked", "hosted_identity": "verified", "lanes": {}},
        "historical_reconciliation": {"status": "clear", "unresolved_effects": 0, "unresolved_model_attempts": 0, "background_remote_work": 0},
        "operator_decision": {"action": "act", "scope": "controller", "reason": "controller_stopped"},
        "issues": ["controller_stopped"],
        "warnings": [],
        "next_actions": []
    });
    let rendered_local = render_human("health_summary", &local_fault, &ui);
    assert!(
        rendered_local.starts_with("Decision: ACT · controller · controller_stopped · epoch 162"),
        "expected ACT header on line 1:\n{rendered_local}"
    );

    let upstream_wait = json!({
        "summary": true,
        "healthy": false,
        "attention_required": true,
        "current_epoch": {"epoch": 162, "answered": false},
        "controller": {"state": "running", "component_state": "ok", "heartbeat_age_seconds": 4, "state_free_mib": 1024, "reload_blocked": false},
        "participation": {
            "status": "degraded_waiting_automatically",
            "hosted_identity": "verified",
            "lanes": {
                "answer": {"state": "degraded", "progress": "waiting", "next_at": 1_700_000_600}
            }
        },
        "historical_reconciliation": {"status": "clear", "unresolved_effects": 0, "unresolved_model_attempts": 0, "background_remote_work": 0},
        "operator_decision": {"action": "wait", "scope": "answer", "reason": "api_dependency_unavailable", "next_at": 1_700_000_600},
        "issues": ["api_dependency_unavailable"],
        "warnings": [],
        "next_actions": []
    });
    let rendered_wait = render_human("health_summary", &upstream_wait, &ui);
    assert!(
        rendered_wait
            .starts_with("Decision: WAIT · answer · api_dependency_unavailable · epoch 162")
            && rendered_wait.contains("Next: answer eligible"),
        "expected WAIT header on line 1:\n{rendered_wait}"
    );

    // 2. recover inspect richer slot timeline (slots ratio, candidate linkage, route diff, grades).
    let inspect_data = json!({
        "operation_id": 919,
        "kind": "answer",
        "state": "final",
        "job_id": "job-1",
        "txid": "tx-1",
        "answerloop": {
            "epoch": 159,
            "status": "completed_winner",
            "stop_reason": "sharpen_complete",
            "winner_slot_id": 2,
            "plan": {"max_calls_per_run": 5},
            "slots": [
                {
                    "slot_index": 0,
                    "slot_id": 1,
                    "stage": "pitch",
                    "round": 1,
                    "execution": "completed",
                    "outcome": "captured",
                    "launch_at": 1_700_000_000,
                    "completed_at": 1_700_000_012,
                    "requested_route": {"harness": "omp", "model": "gpt-6"},
                    "observed_route": {"provider": "openai", "model": "gpt-6-mini"}
                },
                {
                    "slot_index": 1,
                    "slot_id": 2,
                    "stage": "sharpen",
                    "round": 1,
                    "parent_slot_id": 1,
                    "execution": "completed",
                    "outcome": "captured",
                    "launch_at": 1_700_000_012,
                    "completed_at": 1_700_000_020,
                    "requested_route": {"harness": "omp", "model": "gpt-6"}
                },
                {
                    "slot_index": 2,
                    "slot_id": 3,
                    "stage": "select",
                    "round": 1,
                    "incumbent_slot_id": 1,
                    "challenger_slot_id": 2,
                    "presentation_order": "incumbent_first",
                    "execution": "completed",
                    "outcome": "captured",
                    "decision": "promote_challenger",
                    "requested_route": {"harness": "omp", "model": "gpt-6"},
                    "rubric_verdict": {"grade_a": 7, "grade_b": 9, "preserves_rules_a": false, "preserves_rules_b": true}
                },
                {
                    "slot_index": 3,
                    "slot_id": 4,
                    "stage": "sharpen",
                    "round": 2,
                    "parent_slot_id": 2,
                    "execution": "reserved",
                    "outcome": "pending",
                    "launch_at": 1_700_000_025,
                    "requested_route": {"harness": "omp", "model": "gpt-6"}
                }
            ]
        }
    });
    let rendered_inspect = render_human("recovery_inspect", &inspect_data, &ui);
    assert!(rendered_inspect.contains("slots=4/5"));
    assert!(rendered_inspect.contains("parent=#1"));
    assert!(rendered_inspect.contains("inc=#1 vs chal=#2 (A=inc,B=chal)"));
    assert!(rendered_inspect.contains("route=omp:gpt-6 -> openai:gpt-6-mini"));
    assert!(rendered_inspect.contains("rubric=A:7(rule_fail)/B:9"));

    // 3. Bulk recover ack (dry-run & live) + operations list [acked] badge.
    let ack_preview = json!({
        "batch": true,
        "bucket": "historical_unbound_unacknowledged",
        "dry_run": true,
        "filters": {"lane": "judge", "older_than_seconds": 3600},
        "matched_count": 12,
        "selected_count": 12,
        "applied": 0,
        "truncated": false,
        "operation_ids": [10, 11],
        "ledger_mutated": false,
        "replay_authorized": false
    });
    let rendered_ack = render_human("recovery_ack", &ack_preview, &ui);
    assert!(rendered_ack.contains("Bulk acknowledgement preview (dry run):"));
    assert!(rendered_ack.contains("would_ack=12"));
    assert!(rendered_ack.contains("No journal metadata was modified."));

    let ops_data = json!({
        "operations": [{
            "operation_id": 10,
            "kind": "judge",
            "state": "unknown",
            "epoch": 80,
            "updated_at": 1_700_000_000,
            "has_job_id": false,
            "has_txid": false,
            "acknowledged": true
        }],
        "next_before": 9
    });
    let rendered_ops = render_human("operations_list", &ops_data, &ui);
    assert!(rendered_ops.contains("[acked]"));
    assert!(rendered_ops.contains("--since/--unacknowledged"));

    // 4. recover triage active filters + category_history flip rendering.
    let triage_data = json!({
        "total_unresolved": 1,
        "latest_observed_epoch": 160,
        "filters": {"lane": "answer", "epoch": 120, "unacknowledged": true},
        "buckets": {
            "historical_unbound_unacknowledged": {
                "count": 1,
                "by_lane": {"answer": 1},
                "oldest_age_seconds": 7200,
                "sample_operation_ids": [60],
                "sample_items": [{
                    "operation_id": 60,
                    "last_http_status": 503,
                    "last_error_category": "server_error",
                    "category_history": ["404:not_found", "503:server_error"]
                }],
                "sample_truncated": false,
                "recovery_path": "Inspect or preview bulk ack."
            }
        }
    });
    let rendered_triage = render_human("recovery_triage", &triage_data, &ui);
    assert!(rendered_triage.contains("filters=[lane=answer, epoch=120, unacknowledged=true]"));
    assert!(rendered_triage.contains("diagnostics: #60 (404:not_found -> 503:server_error)"));

    // 5. doctor prelaunch_storms rendering + compact repair line + compact_diagnostics preservation.
    let mut doctor_data = json!({
        "repair_requested": false,
        "repair_outcome": "not_requested",
        "intervention": {"unattended": true, "status": "none_required", "controller": {"ready": true}},
        "operational": {"status": "clear", "issues": []},
        "components": {"controller": {"state": "ok"}},
        "work": {},
        "repairs": {
            "counts": {"eligible": 0, "ineligible": 0, "applied": 0, "skipped": 0},
            "failure": null,
            "restoration": {"manager_action": "none", "runtime": "unchanged", "verified": null}
        },
        "prelaunch_storms": [{
            "kind": "judge",
            "reason": "native_api_unsupported",
            "attempts": 506,
            "first_at": 1_699_900_000,
            "last_at": 1_699_999_000,
            "window_seconds": 86_400
        }]
    });
    let rendered_doc = render_human("doctor", &doctor_data, &ui);
    assert!(rendered_doc.contains("Prelaunch retry storms (last 24h, >= 5):"));
    assert!(rendered_doc.contains("506 attempts · reason=native_api_unsupported"));
    assert!(rendered_doc.contains("Repairs: not requested (0 eligible)."));
    assert!(!rendered_doc.contains("Restoration: runtime=unchanged"));
    agmi::health::compact_diagnostics(&mut doctor_data);
    assert_eq!(doctor_data["prelaunch_storms"][0]["attempts"], 506);
    assert_eq!(doctor_data["prelaunch_storms"][0]["window_seconds"], 86_400);

    // 6. simulate answer batch rendering (confirmed).
    let sim_batch = json!({
        "batch": true,
        "confirmed": true,
        "start_from": "fresh",
        "epoch_range": {"start": 150, "end": 152},
        "epochs_simulated": 2,
        "skipped_epochs": [151],
        "partial": false,
        "all_failed": false,
        "wins": 1,
        "losses": 0,
        "ties": 1,
        "undecided": 0,
        "errors": 0,
        "total_calls": 6,
        "total_duration_seconds": 45,
        "report_path": "/tmp/batch.json",
        "child_report_dir": "/state/simulations",
        "runs": [{
            "epoch": 150,
            "operation_id": 919,
            "verdict": "win",
            "calls_used": 4,
            "duration_seconds": 30,
            "stop_reason": "sharpen_complete",
            "generation_requested_route": {"harness": "omp", "model": "gpt-6"}
        }]
    });
    let rendered_batch = render_human("simulate_answer", &sim_batch, &ui);
    assert!(rendered_batch.contains("AnswerLoop batch simulation complete: epochs 150-152"));
    assert!(rendered_batch.contains(
        "wins=1 losses=0 assessed_ties=1 identical_unassessed=0 undecided=0 errors=0 (local Select, not official)"
    ));
    assert!(rendered_batch.contains("duration=45s"));
    assert!(rendered_batch.contains("Per-epoch:  /state/simulations (private 0600)"));

    // 7. simulate answer batch dry-run prints BOTH aggregate and per-epoch destinations.
    let sim_batch_dry = json!({
        "batch": true,
        "confirmed": false,
        "start_from": "fresh",
        "epoch_range": {"start": 150, "end": 152},
        "epochs_requested": 3,
        "epochs_matched": 2,
        "skipped_epochs": [151],
        "errors": 0,
        "planned_total_calls": 6,
        "aggregate_output": "/tmp/batch-plan.json",
        "child_report_dir": "/state/simulations",
        "runs": [{"epoch": 150, "operation_id": 919, "status": "ready", "planned_max_calls": 3}],
        "next_action": "rerun with --confirm"
    });
    let rendered_dry = render_human("simulate_answer", &sim_batch_dry, &ui);
    assert!(rendered_dry.contains("Report:     /tmp/batch-plan.json (private 0600)"));
    assert!(rendered_dry.contains("Per-epoch:  /state/simulations (private 0600)"));

    // 8. Single-op refused simulation renders failure header + failure_stage instead of "complete".
    let sim_single_refused = json!({
        "confirmed": true,
        "operation_id": 919,
        "start_from": "submitted",
        "execution_disposition": "execution_refused",
        "failure_stage": "native_prelaunch_refused",
        "stop_reason": "plan_completed",
        "calls_used": 0,
        "duration_seconds": 1,
        "winner_slot_id": 1
    });
    let rendered_refused = render_human("simulate_answer", &sim_single_refused, &ui);
    assert!(rendered_refused.contains("AnswerLoop simulation failed: op #919"));
    assert!(rendered_refused.contains("stage=native_prelaunch_refused"));
    assert!(!rendered_refused.contains("simulation complete"));
}

#[test]
fn dirty_state_operator_ux_contracts() {
    use super::ui::Ui;
    use clap::CommandFactory;
    use std::ffi::OsString;
    use std::path::Path;

    // 1. work_evidence_unavailable maps to read-only `reads`, never a `status` self-loop.
    let mut status_data = json!({
        "checked_at": 1_700_000_000,
        "healthy": false,
        "issues": ["work_evidence_unavailable"],
        "warnings": [],
        "components": {
            "controller": {"state": "ok", "reasons": []},
            "answer": {"state": "ok", "reasons": []},
            "judge": {"state": "unknown", "reasons": ["work_evidence_unavailable"]},
            "mine": {"state": "ok", "reasons": []}
        },
        "intervention": {
            "status": "operator_required",
            "reason": "work_evidence_unavailable",
            "next_action": "inspect_local_evidence",
            "controller": {"owner": "managed", "state": "running", "run_mode": "continuous", "ready": true}
        },
        "work": {
            "answer": {"intervention": {"status": "none_required"}},
            "judge": {"intervention": {"status": "operator_required", "reason": "work_evidence_unavailable", "next_action": "inspect_local_evidence"}},
            "mine": {"intervention": {"status": "none_required"}}
        },
        "lane_controls": {}
    });
    super::diagnostics(&mut status_data, Some(Path::new("/tmp/cfg.toml")));
    let actions = status_data["next_actions"].as_array().unwrap();
    assert!(
        actions
            .iter()
            .any(|a| a["argv"] == json!(["agmi", "--config", "/tmp/cfg.toml", "reads"])),
        "work_evidence_unavailable must point to reads: {actions:?}"
    );
    assert!(
        !actions
            .iter()
            .any(|a| a["argv"] == json!(["agmi", "--config", "/tmp/cfg.toml", "status"])),
        "work_evidence_unavailable must not self-loop to status: {actions:?}"
    );

    // 2. health --summary renders automatic upstream wait as `degraded`, anchors both headline
    //    and Wait action to `checked_at` (ignoring a +3s Ui clock skew), and lets local blockers win.
    let skewed_ui = Ui::fixed(1_700_000_003);
    let wait_summary = json!({
        "healthy": false,
        "checked_at": 1_700_000_000,
        "current_epoch": {"epoch": 165, "answered": true},
        "controller": {"state": "running", "component_state": "ok", "heartbeat_age_seconds": 4, "state_free_mib": 4096, "reload_blocked": false},
        "participation": {
            "status": "degraded_waiting_automatically",
            "hosted_identity": "verified",
            "lanes": {
                "answer": {"state": "ok", "progress": "complete", "intervention": "none_required", "next_at": 1_700_000_001},
                "judge": {"state": "degraded", "progress": "waiting", "intervention": "automatic_recovery", "next_at": 1_700_000_016},
                "mine": {"state": "ok", "progress": "complete", "intervention": "none_required", "next_at": null}
            }
        },
        "historical_reconciliation": {"status": "clear", "unresolved_effects": 0, "unresolved_model_attempts": 0, "background_remote_work": 0},
        "operator_decision": {"action": "wait", "scope": "judge", "reason": "api_dependency_unavailable", "next_at": 1_700_000_016},
        "next_actions": [{"kind": "wait", "until": 1_700_000_016, "authorization_required": false}]
    });
    let rendered_wait = render_human("health_summary", &wait_summary, &skewed_ui);
    assert!(
        rendered_wait
            .starts_with("Decision: WAIT · judge · api_dependency_unavailable · epoch 165")
            && rendered_wait.contains("Retry eligible in 16s"),
        "{rendered_wait}"
    );

    let mut mixed_blocker = wait_summary.clone();
    mixed_blocker["controller"]["reload_blocked"] = json!(true);
    mixed_blocker["operator_decision"] =
        json!({"action": "act", "scope": "controller", "reason": "config_reload_blocked"});
    let rendered_mixed = render_human("health_summary", &mixed_blocker, &skewed_ui);
    assert!(
        rendered_mixed
            .starts_with("Decision: ACT · controller · config_reload_blocked · epoch 165"),
        "{rendered_mixed}"
    );

    // 3. Human `commands` prints compact 1-line summary (no pretty-JSON dump).
    let discovery = json!({
        "commands": [
            {"name": "status", "network_reads": false, "network_writes": false, "model_calls": false, "local_writes": false},
            {"name": "simulate answer", "network_reads": false, "network_writes": false, "model_calls": "only with --confirm", "local_writes": "private report file only with --confirm"}
        ]
    });
    let rendered_cmds = render_human("commands", &discovery, &skewed_ui);
    assert!(rendered_cmds.contains("Commands (2):"));
    assert!(rendered_cmds.contains("status") && rendered_cmds.contains("read-only"));
    assert!(
        rendered_cmds.contains("simulate answer")
            && rendered_cmds.contains("model (only with --confirm)")
    );
    assert!(rendered_cmds.contains("agmi --json commands"));
    assert!(!rendered_cmds.contains('{'));

    let lane_show = json!({
        "desired": {"lane_id": "answer", "paused": false, "control_revision": 2, "control_token": "tok-cas-123"},
        "authoritative_closure": {"state": "not_closed", "reasons": []},
        "observed_admission": {"state": "open", "freshness": "stale", "source": "runtime_snapshot", "observed_at": 1, "valid_until": null, "observed_control_revision": 2, "accepted_config_revision": "abcd".repeat(16)},
        "dispatch_uncertainty": {"dispatch_intent_unsettled_count": 0, "dispatch_intent_unsettled_ids": [], "ids_truncated": false, "unresolved_sent_count": 0}
    });
    let rendered_lane = render_human("lane_show", &lane_show, &skewed_ui);
    assert!(rendered_lane.contains("token=redacted") && !rendered_lane.contains("tok-cas-123"));
    assert!(rendered_lane.contains("Journal closure: not closed;"));
    assert!(rendered_lane.contains("snapshot scope; see agmi status for current admission"));
    assert!(rendered_lane.contains("no expiry recorded"));
    assert!(rendered_lane.contains("accepted lane config revision=abcdabcdabcd\n"));

    // 5. Parser errors for recognized subcommands offer `<subcommand> --help` preserving `--config`,
    //    and never echo arbitrary/unrecognized argv tokens.
    let epoch_args: Vec<OsString> = ["agmi", "--config", "/tmp/c.toml", "epoch", "--recent", "0"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let epoch_err = crate::Cli::command()
        .try_get_matches_from(&epoch_args)
        .unwrap_err();
    let parsed_epoch = super::parser(&epoch_err, Some(Path::new("/tmp/c.toml")), &epoch_args);
    assert_eq!(
        parsed_epoch["next_actions"][0]["argv"],
        json!(["agmi", "--config", "/tmp/c.toml", "epoch", "--help"])
    );

    let bogus_args: Vec<OsString> = ["agmi", "evil-injected-token"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let bogus_err = crate::Cli::command()
        .try_get_matches_from(&bogus_args)
        .unwrap_err();
    let parsed_bogus = super::parser(&bogus_err, None, &bogus_args);
    assert_eq!(
        parsed_bogus["next_actions"][0]["argv"],
        json!(["agmi", "--help"])
    );
    assert!(!parsed_bogus.to_string().contains("evil-injected-token"));

    // 6. Completed AnswerLoop strip omits active-looking `deadline` once `stop_reason` is set,
    //    and refused simulate summary renders `select_failure` inline alongside `failure_stage`.
    let mut completed_al = wait_summary.clone();
    completed_al["answerloop"] = json!({
        "operation_id": 2257,
        "epoch": 166,
        "status": "completed_winner",
        "slots_executed": 11,
        "max_calls_per_run": 11,
        "current_stage": "select",
        "has_incumbent": true,
        "run_deadline_at": 1_700_000_500,
        "stop_reason": "plan_completed"
    });
    let rendered_completed_al = render_human("health_summary", &completed_al, &skewed_ui);
    let al_line = rendered_completed_al
        .lines()
        .find(|l| l.starts_with("AnswerLoop:"))
        .expect("AnswerLoop line present");
    assert!(al_line.contains("op #2257 · epoch 166 · completed_winner"));
    assert!(al_line.contains("stop=plan_completed"));
    assert!(
        !al_line.contains("deadline"),
        "completed AnswerLoop must not print a deadline countdown: {al_line}"
    );

    let sim_select_refused = json!({
        "confirmed": true,
        "operation_id": 2257,
        "start_from": "submitted",
        "execution_disposition": "execution_refused",
        "failure_stage": "select_artifact_invalid",
        "select_failure": "rationale_too_long",
        "stop_reason": "invalidated",
        "calls_used": 2,
        "duration_seconds": 90,
        "winner_slot_id": 1
    });
    let rendered_sim_refused = render_human("simulate_answer", &sim_select_refused, &skewed_ui);
    assert!(
        rendered_sim_refused.contains("stage=select_artifact_invalid (rationale_too_long)"),
        "{rendered_sim_refused}"
    );

    let wave2_ui = ui::Ui::fixed(1_700_000_000);
    let reads_data = json!({
        "reads_truncated": false,
        "reads": [
            {"owner": "account", "purpose": "identity", "state": "idle", "status": 200, "failures": 0, "last_success_at": 1_699_999_990},
            {"owner": "answer", "purpose": "job", "operation_id": 101, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 800, "next_at": 1_700_050_000},
            {"owner": "answer", "purpose": "job", "operation_id": 102, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 120, "next_at": 1_700_040_000},
            {"owner": "mine", "purpose": "job", "operation_id": 103, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 50, "next_at": 1_700_060_000},
            {"owner": "judge", "purpose": "receipt", "operation_id": 104, "binding_revision": 1, "dependency": "background_remote_work", "confirmed_finality": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 502, "failures": 3, "failure_category": "server_error", "next_at": 1_700_000_900}
        ]
    });
    let compact_reads = render_human("reads", &reads_data, &wave2_ui);
    assert!(
        compact_reads.contains("Background operation reads:"),
        "{compact_reads}"
    );
    assert!(
        compact_reads.contains("Re-run with --all"),
        "{compact_reads}"
    );
    assert!(
        compact_reads.contains("op #104"),
        "non-404 failing row stays visible:\n{compact_reads}"
    );
    let mut due_reads_data = reads_data.clone();
    due_reads_data["reads"][1]["next_at"] = json!(1_699_999_900);
    let due_compact_reads = render_human("reads", &due_reads_data, &wave2_ui);
    assert!(
        due_compact_reads.contains("next due now"),
        "expired positive floor must report due now:\n{due_compact_reads}"
    );
    let expanded_reads = render_human("reads_all", &reads_data, &wave2_ui);
    assert!(
        expanded_reads.contains("op #101") && expanded_reads.contains("op #103"),
        "{expanded_reads}"
    );

    let epoch_data = json!({
        "work_epoch": 169,
        "close_epoch": null,
        "summary": {"graded": 0, "passed": 0, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 1},
        "account_close_reward": {"status": "unknown"},
        "rows": [
            {"operation_id": 1936, "kind": "answer", "work_epoch": 169, "local_effect": "final", "settlement": {"status": "unknown"}, "mining": {"status": "not_recorded"}, "answerloop": {"slots_executed": 11, "max_calls_per_run": 11, "stages": {"pitch": 3, "sharpen": 3, "select": 5}, "stop_reason": "plan_completed"}},
            {"operation_id": 1937, "kind": "answer", "work_epoch": 169, "local_effect": "final", "settlement": {"status": "unknown"}, "mining": {"status": "not_recorded"}}
        ]
    });
    let rendered_ep = render_human("epoch", &epoch_data, &wave2_ui);
    assert!(
        rendered_ep.contains("mode=answerloop") && rendered_ep.contains("mode=single-shot"),
        "{rendered_ep}"
    );
    assert!(
        rendered_ep.contains("`agmi epoch --refresh`")
            && rendered_ep.contains("--close-epoch <published-close>"),
        "{rendered_ep}"
    );

    let logs_data = json!([
        {"at": 1_700_000_000, "kind": "answer", "operation_id": 1936, "event": "final"}
    ]);
    let rendered_logs = render_human("logs", &logs_data, &wave2_ui);
    assert!(rendered_logs.contains("#1936"), "{rendered_logs}");

    let triage_data = json!({
        "total_unresolved": 6,
        "latest_observed_epoch": 169,
        "filters": {},
        "buckets": {
            "current_bound": {"count": 1},
            "historical_bound": {"count": 2, "missing_job_retired_count": 2},
            "historical_unbound_acknowledged": {"count": 2},
            "historical_model_unknown": {"count": 1}
        }
    });
    let rendered_triage = render_human("recovery_triage", &triage_data, &wave2_ui);
    assert!(
        rendered_triage.contains("actionable=unknown · auto_wait=unknown · total_unresolved=6"),
        "{rendered_triage}"
    );
    assert!(
        rendered_triage.contains("Historical · bound (retained · polling retired:")
            && rendered_triage.contains("retired_404=2"),
        "{rendered_triage}"
    );

    let sustained_upstream = json!({
        "summary": true,
        "healthy": false,
        "checked_at": 1_700_000_000,
        "controller": {"state": "running", "component_state": "ok", "reload_blocked": false},
        "participation": {
            "status": "degraded",
            "hosted_identity": "ok",
            "lanes": {
                "answer": {"state": "degraded"},
                "judge": {"state": "degraded"},
                "mine": {"state": "degraded"}
            }
        },
        "issues": ["api_dependency_unavailable", "challenge_observation_stale"]
    });
    let mut sustained_case = sustained_upstream.clone();
    sustained_case["operator_decision"] =
        json!({"action": "wait", "scope": "participation", "reason": "api_dependency_unavailable"});
    let rendered_sustained = render_human("health_summary", &sustained_case, &wave2_ui);
    assert!(
        rendered_sustained
            .starts_with("Decision: WAIT · participation · api_dependency_unavailable")
            && !rendered_sustained.contains("Local/lane blocker"),
        "{rendered_sustained}"
    );
    let mut partial_inv = sustained_upstream.clone();
    partial_inv["issues"] = json!(["work_evidence_unavailable"]);
    partial_inv["operator_decision"] = json!({"action": "review", "scope": "participation", "reason": "work_evidence_unavailable"});
    let rendered_partial_inv = render_human("health_summary", &partial_inv, &wave2_ui);
    assert!(
        rendered_partial_inv
            .starts_with("Decision: REVIEW · participation · work_evidence_unavailable")
            && !rendered_partial_inv.contains("Sustained upstream outage"),
        "{rendered_partial_inv}"
    );
    let mut blocked_lane_summary = sustained_upstream.clone();
    blocked_lane_summary["participation"]["lanes"]["answer"]["state"] = json!("blocked");
    blocked_lane_summary["operator_decision"] =
        json!({"action": "act", "scope": "answer", "reason": "admission_blocked"});
    let rendered_blocked_lane = render_human("health_summary", &blocked_lane_summary, &wave2_ui);
    assert!(
        rendered_blocked_lane.starts_with("Decision: ACT · answer · admission_blocked")
            && !rendered_blocked_lane.contains("Sustained upstream outage"),
        "{rendered_blocked_lane}"
    );
    let mut mixed_local_fault = sustained_upstream.clone();
    mixed_local_fault["issues"] = json!([
        "api_dependency_unavailable",
        "model_attempt_budget_exhausted"
    ]);
    mixed_local_fault["operator_decision"] =
        json!({"action": "act", "scope": "answer", "reason": "model_attempt_budget_exhausted"});
    let rendered_mixed = render_human("health_summary", &mixed_local_fault, &wave2_ui);
    assert!(
        rendered_mixed.starts_with("Decision: ACT · answer · model_attempt_budget_exhausted")
            && !rendered_mixed.contains("Sustained upstream outage"),
        "{rendered_mixed}"
    );

    let retired_reads = json!({
        "reads_truncated": false,
        "reads": [
            {"owner": "account", "purpose": "identity", "state": "idle", "status": 200, "failures": 0, "last_success_at": 1_699_999_990},
            {"owner": "answer", "purpose": "job", "operation_id": 201, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 500, "next_at": 1_699_999_000, "effective_next_at": null, "cadence_reason": "missing_job_retired"},
            {"owner": "judge", "purpose": "job", "operation_id": 202, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 400, "next_at": 1_699_999_000, "effective_next_at": null, "cadence_reason": "missing_job_retired"},
            {"owner": "judge", "purpose": "job", "operation_id": 203, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 300, "next_at": 1_699_999_000, "effective_next_at": null, "cadence_reason": "missing_job_retired"},
            {"owner": "mine", "purpose": "job", "operation_id": 204, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 200, "next_at": 1_699_999_000, "effective_next_at": null, "cadence_reason": "missing_job_retired"}
        ]
    });
    let rendered_retired_reads = render_human("reads", &retired_reads, &wave2_ui);
    assert!(
        rendered_retired_reads.contains("4 retired (binding age ≥14d; 404 streak 2/2, capped)")
            && rendered_retired_reads.contains("polling retired")
            && !rendered_retired_reads.contains("next due now"),
        "{rendered_retired_reads}"
    );
    let rendered_retired_all = render_human("reads_all", &retired_reads, &wave2_ui);
    assert!(
        rendered_retired_all.contains("polling retired (binding age ≥14d; 404 streak 2/2, capped)")
            && !rendered_retired_all.contains("due now"),
        "{rendered_retired_all}"
    );

    let mut service_linked = json!({
        "plan": {"arguments": ["service", "start"]},
        "stage": "complete",
        "activation": "loaded_verified",
        "service": "command_completed",
        "manager": {
            "controller": {"active": "active", "substate": "running", "unit_file_state": "linked", "pid": 42},
            "health_probe": {"active": "inactive", "substate": "dead", "unit_file_state": "static"},
            "health_timer": {"active": "active", "substate": "waiting", "unit_file_state": "enabled-runtime"}
        }
    });
    service_linked["next_actions"] = service_actions(&service_linked);
    let rendered_svc = render_human("service", &service_linked, &wave2_ui);
    assert!(
        rendered_svc.contains("unit_file_state linked")
            && rendered_svc.contains("unit_file_state enabled-runtime")
            && !rendered_svc.contains("agmi service enable")
            && rendered_svc.contains("1. agmi service status"),
        "{rendered_svc}"
    );

    let epoch_with_usage = json!({
        "work_epoch": 185,
        "close_epoch": null,
        "summary": {"graded": 0, "passed": 0, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 1},
        "account_close_reward": {"status": "unknown"},
        "rows": [
            {
                "operation_id": 1803,
                "kind": "answer",
                "work_epoch": 185,
                "local_effect": "final",
                "settlement": {"status": "unknown"},
                "mining": {"status": "not_recorded"},
                "answerloop": {
                    "slots_executed": 5,
                    "max_calls_per_run": 5,
                    "stages": {"pitch": 2, "sharpen": 1, "select": 2},
                    "stop_reason": "plan_completed",
                    "usage": {"input_tokens": 12000, "output_tokens": 1500, "cache_read_tokens": 4000, "reported_calls": 4, "executed_calls": 5}
                }
            },
            {
                "operation_id": 1804,
                "kind": "answer",
                "work_epoch": 185,
                "local_effect": "final",
                "settlement": {"status": "unknown"},
                "mining": {"status": "not_recorded"},
                "answerloop": {
                    "slots_executed": 3,
                    "max_calls_per_run": 3,
                    "stages": {"pitch": 2, "sharpen": 0, "select": 1},
                    "stop_reason": "plan_completed"
                }
            },
            {
                "operation_id": 1805,
                "kind": "judge",
                "work_epoch": 185,
                "local_effect": "final",
                "settlement": {"status": "unknown"},
                "mining": {"status": "not_recorded"},
                "usage": {"input_tokens": 3000, "output_tokens": 300, "reported_calls": 1, "executed_calls": 1}
            }
        ]
    });
    let rendered_ep_usage = render_human("epoch", &epoch_with_usage, &wave2_ui);
    assert!(
        rendered_ep_usage.contains(
            "Tokens (reported): in=15000 · out=1800 · cache_read=4000 · reported_calls=5"
        ) && !rendered_ep_usage.contains("reported_calls=5/6"),
        "{rendered_ep_usage}"
    );
    assert!(
        rendered_ep_usage
            .contains("usage: in=12000 · out=1500 · cache_read=4000 · reported_calls=4/5"),
        "{rendered_ep_usage}"
    );
    assert!(
        !rendered_ep.contains("Tokens (reported):"),
        "older epochs without usage must omit token line:\n{rendered_ep}"
    );

    let rel_cur = format!("r-{}", "a".repeat(64));
    let rel_old = format!("r-{}", "b".repeat(64));
    let mut status_svc = json!({
        "plan": {"arguments": ["service", "status"]},
        "installation": {"stage": "status", "activation": "not_started", "service": "unknown"},
        "manager": {
            "installed_release": rel_cur,
            "controller": {"active": "active", "substate": "running", "unit_file_state": "enabled", "loaded_release": rel_cur, "pid": 42},
            "health_probe": {"active": "inactive", "substate": "dead", "unit_file_state": "linked", "loaded_release": rel_old, "result": "success", "exit_code": 3},
            "health_timer": {"active": "active", "substate": "waiting", "unit_file_state": "linked", "loaded_release": rel_cur}
        }
    });
    status_svc["next_actions"] = service_actions(&status_svc);
    let rendered_svc = render_human("service", &status_svc, &wave2_ui);
    assert!(
        rendered_svc.contains("Service status: installed_release=r-aaaaaaaaaaaaaa")
            && !rendered_svc.contains("activation="),
        "{rendered_svc}"
    );
    assert!(
        rendered_svc.contains(
            "Controller: active/running; unit_file_state enabled; release r-aaaaaaaaaaaaaa; PID 42"
        ),
        "{rendered_svc}"
    );
    assert!(
        rendered_svc.contains("mismatch vs installed r-aaaaaaaaaaaaaa"),
        "{rendered_svc}"
    );
    assert!(
        rendered_svc.contains(
            "Health timer: active/waiting; unit_file_state linked; release r-aaaaaaaaaaaaaa"
        ) && !rendered_svc.contains("(not enabled for boot")
            && !rendered_svc.contains("agmi service enable"),
        "{rendered_svc}"
    );

    let rendered_rel_totals = render_human(
        "releases_list",
        &json!({
            "count": 4,
            "total_bytes": 40_000_000,
            "reclaimable_count": 2,
            "reclaimable_bytes": 20_000_000,
            "root": "/home/u/.local/share/agmi/releases",
            "update_in_progress": false,
            "orphaned_temp_count": 0,
            "releases": [
                {"id": rel_cur, "version": env!("CARGO_PKG_VERSION"), "target": "x86_64-unknown-linux-musl", "size_bytes": 10_000_000, "modified_at": 1_796_393_500, "current": true, "rollback_target": false, "active_process": true, "unit_or_bin_referenced": true}
            ]
        }),
        &wave2_ui,
    );
    assert!(
        rendered_rel_totals.contains("Managed releases: 4 · 38.1 MiB total"),
        "{rendered_rel_totals}"
    );
    assert!(
        rendered_rel_totals.contains("Reclaimable (--keep 2): 2 releases (19.1 MiB)"),
        "{rendered_rel_totals}"
    );

    let rendered_reads_w4 = render_human(
        "reads",
        &json!({
            "reads": [
                {"owner": "judge", "purpose": "assignment", "resource": "130a0e1bcabbca4b5e7150aedd8c12ab", "state": "idle", "last_success_at": 1_796_393_400},
                {"owner": "judge", "purpose": "assignment", "resource": "9c265d28a96cf70cee8f9b97d90166c0", "state": "idle", "last_success_at": 1_796_393_400},
                {"owner": "answer", "purpose": "job", "operation_id": 165, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 1563, "cadence_reason": "missing_job_retired", "effective_next_at": null, "next_at": 1_796_393_500},
                {"owner": "answer", "purpose": "job", "operation_id": 166, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 1200, "cadence_reason": "missing_job_retired", "effective_next_at": null, "next_at": 1_796_393_500},
                {"owner": "judge", "purpose": "job", "operation_id": 200, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 7, "cadence_reason": "historical_missing_binding", "effective_next_at": 1_796_480_000, "decay_cadence_seconds": 86400, "next_at": 1_796_393_500},
                {"owner": "judge", "purpose": "receipt", "operation_id": 201, "binding_revision": 1, "dependency": "background_remote_work", "confirmed_finality": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 200, "failures": 0, "next_at": 1_796_394_000}
            ],
            "reads_truncated": false
        }),
        &wave2_ui,
    );
    assert!(
        rendered_reads_w4.contains("judge/assignment 130a0e1bcabb…")
            && rendered_reads_w4.contains("judge/assignment 9c265d28a96c…"),
        "{rendered_reads_w4}"
    );
    assert!(
        rendered_reads_w4.contains("1 decay-eligible")
            && rendered_reads_w4.contains("max_failures=7 on op #200"),
        "{rendered_reads_w4}"
    );
}

#[test]
fn wave4_human_truth_missing_unknown_masked_service_and_exact_read_grouping() {
    let ui = ui::Ui::fixed(1_700_000_000);

    let missing_summary = json!({
        "summary": true,
        "healthy": false,
        "controller": {"state": "unknown", "component_state": "unknown"},
        "participation": {"status": "unknown", "hosted_identity": "unknown", "lanes": {}},
        "historical_reconciliation": {
            "status": "unknown",
            "unresolved_effects": null,
            "unresolved_model_attempts": null,
            "background_remote_work": null,
            "uncertainty_summary": {
                "awaiting_checkpoint_finality": null,
                "total_tracked": null
            }
        }
    });
    let rendered_summary = render_human("health_summary", &missing_summary, &ui);
    assert!(
        rendered_summary.contains(
            "Tracked: unknown = unknown unresolved remote effects + unknown unresolved model attempts + unknown confirmed without recorded checkpoint finality"
        ),
        "{rendered_summary}"
    );
    assert!(
        !rendered_summary.contains("retained_background=0")
            && !rendered_summary.contains("background=0"),
        "{rendered_summary}"
    );

    let missing_health = json!({
        "healthy": false,
        "operational": {"status": "unknown"},
        "components": {"controller": {"state": "unknown"}, "api": {"lanes": {}}},
        "hosted_identity": {"status": "unknown"},
        "risk": {"unresolved_effects": null, "unresolved_model_attempts": null, "background_remote_work": null},
        "work": {}
    });
    let rendered_health = render_human("health", &missing_health, &ui);
    assert!(
        rendered_health.contains(
            "Tracked: unknown = unknown unresolved remote effects + unknown unresolved model attempts + unknown confirmed without recorded checkpoint finality"
        ),
        "{rendered_health}"
    );
    assert!(
        rendered_health.contains("restrictions=unknown")
            && !rendered_health.contains("restrictions=0"),
        "{rendered_health}"
    );

    for masked_state in ["masked", "masked-runtime"] {
        let manager = json!({
            "controller": {"active": "active", "substate": "running", "unit_file_state": masked_state},
            "health_probe": {"active": "inactive", "substate": "dead", "unit_file_state": "static"},
            "health_timer": {"active": "active", "substate": "waiting", "unit_file_state": "linked"}
        });
        assert!(!service_status_needs_enable(&manager));
        let rendered = render_human(
            "service",
            &json!({"stage": "status", "manager": manager}),
            &ui,
        );
        assert!(
            !rendered.contains("agmi service enable"),
            "{masked_state} must suppress enable hint across all units: {rendered}"
        );
    }

    let reads_mixed = json!({
        "reads_truncated": false,
        "reads": [
            {"owner": "answer", "purpose": "job", "operation_id": 500, "binding_revision": 2, "dependency": "current_or_unclassified", "state": "idle", "status": 404, "failures": 4, "next_at": 1_700_010_000},
            {"owner": "answer", "purpose": "job", "operation_id": 501, "binding_revision": 1, "state": "idle", "status": 404, "failures": 2, "next_at": 1_700_010_000},
            {"owner": "judge", "purpose": "job", "operation_id": 502, "binding_revision": 1, "dependency": "background_remote_work", "state": "idle", "status": 404, "failures": 5, "next_at": 1_700_010_000},
            {"owner": "answer", "purpose": "job", "operation_id": 101, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 50, "next_at": 1_700_050_000},
            {"owner": "answer", "purpose": "job", "operation_id": 102, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 40, "next_at": 1_700_050_000},
            {"owner": "mine", "purpose": "job", "operation_id": 103, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 30, "next_at": 1_700_050_000},
            {"owner": "judge", "purpose": "receipt", "operation_id": 104, "binding_revision": 1, "dependency": "background_remote_work", "confirmed_finality": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 20, "next_at": 1_700_050_000}
        ]
    });
    let rendered_reads = render_human("reads", &reads_mixed, &ui);
    assert!(
        rendered_reads.contains("op #500"),
        "current 404 must stay visible: {rendered_reads}"
    );
    assert!(
        rendered_reads.contains("op #501"),
        "unclassified 404 must stay visible: {rendered_reads}"
    );
    assert!(
        rendered_reads.contains("op #502"),
        "missing proof flags must stay visible: {rendered_reads}"
    );
    assert!(
        rendered_reads.contains("Background operation reads: (4 idle:"),
        "only the 4 proven background rows may be grouped: {rendered_reads}"
    );
}

#[test]
fn service_enable_advice_requires_usable_pair_and_matches_single_typed_action() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let mut both_disabled = json!({
        "plan": {"arguments": ["service", "status"]},
        "installation": {"stage": "status", "activation": "not_started", "service": "unknown"},
        "manager": {
            "installed_release": "r-test",
            "controller": {"load": "loaded", "loaded_release": "r-test", "active": "active", "substate": "running", "unit_file_state": "disabled", "error": null},
            "health_probe": {"load": "loaded", "loaded_release": "r-test", "active": "inactive", "substate": "dead", "unit_file_state": "static", "error": null},
            "health_timer": {"load": "loaded", "loaded_release": "r-test", "active": "active", "substate": "waiting", "unit_file_state": "disabled", "error": null}
        }
    });
    both_disabled["next_actions"] = service_actions(&both_disabled);
    assert_eq!(
        both_disabled["next_actions"],
        json!([action(None, &["service", "enable"], true)])
    );
    let rendered_both = render_human("service", &both_disabled, &ui);
    assert_eq!(
        rendered_both.matches("agmi service enable").count(),
        1,
        "{rendered_both}"
    );
    assert!(
        rendered_both.contains("1. agmi service enable [explicit authorization required]")
            && !rendered_both.contains("(not enabled for boot")
            && !rendered_both.contains("2. "),
        "{rendered_both}"
    );

    for bad_sibling in [
        json!({"load": "unavailable", "active": "unavailable", "substate": "unavailable", "unit_file_state": "unavailable", "error": "unavailable"}),
        json!({"load": "unavailable", "active": "unavailable", "substate": "unavailable", "unit_file_state": "unavailable", "error": "client_error"}),
        json!({"load": "loaded", "active": "active", "substate": "waiting", "unit_file_state": "disabled", "error": "client_error"}),
        json!({"load": "loaded", "active": "active", "substate": "waiting", "unit_file_state": "unavailable", "error": null}),
        json!({"load": "not-found", "active": "inactive", "substate": "dead", "unit_file_state": "unavailable", "error": "unavailable"}),
    ] {
        for swap_timer in [true, false] {
            let mut data = both_disabled.clone();
            if swap_timer {
                data["manager"]["health_timer"] = bad_sibling.clone();
            } else {
                data["manager"]["controller"] = bad_sibling.clone();
            }
            data["next_actions"] = service_actions(&data);
            assert!(
                !service_status_needs_enable(&data["manager"]),
                "{bad_sibling}"
            );
            assert_eq!(data["next_actions"], json!([]), "{bad_sibling}");
            let rendered = render_human("service", &data, &ui);
            assert!(
                !rendered.contains("agmi service enable")
                    && !rendered.contains("explicit authorization required")
                    && !rendered.contains("1. "),
                "{rendered}"
            );
        }
    }

    for masked in ["masked", "masked-runtime"] {
        for mask_timer in [true, false] {
            let mut data = both_disabled.clone();
            if mask_timer {
                data["manager"]["health_timer"]["unit_file_state"] = json!(masked);
            } else {
                data["manager"]["controller"]["unit_file_state"] = json!(masked);
            }
            data["next_actions"] = service_actions(&data);
            assert!(!service_status_needs_enable(&data["manager"]));
            assert_eq!(data["next_actions"], json!([]));
            let rendered = render_human("service", &data, &ui);
            assert!(!rendered.contains("agmi service enable"), "{rendered}");
        }
    }

    for op in ["start", "restart"] {
        let mut after_cmd = both_disabled.clone();
        after_cmd["plan"] = json!({"arguments": ["service", op]});
        after_cmd["installation"] = json!({"stage": "complete", "activation": "loaded_verified", "service": "command_completed"});
        after_cmd["next_actions"] = service_actions(&after_cmd);
        assert_eq!(
            after_cmd["next_actions"],
            json!([action(None, &["service", "status"], false)])
        );
        let rendered = render_human("service", &after_cmd, &ui);
        assert!(
            rendered.contains("1. agmi service status")
                && !rendered.contains("agmi service enable")
                && !rendered.contains("explicit authorization required")
                && !rendered.contains("2. "),
            "{rendered}"
        );
    }
}

#[test]
fn local_evidence_unavailable_health_report_renders_unknown_restrictions() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("state");
    std::fs::create_dir_all(&config.state_dir).unwrap();
    std::fs::write(config.state_dir.join("state.sqlite3"), b"corrupt-journal").unwrap();
    let cfg_path = dir.path().join("config.toml");
    let raw = agmi::health::check(
        &cfg_path,
        &config,
        agmi::health::Options {
            min_free_mib: 0,
            ..agmi::health::Options::default()
        },
    )
    .unwrap();
    assert_eq!(raw["issues"], json!(["local_evidence_unavailable"]));
    assert_eq!(raw["request_restrictions"], Value::Null);
    let mut compact = raw.clone();
    agmi::health::compact_diagnostics(&mut compact);
    assert_eq!(compact["request_restrictions_count"], Value::Null);
    let ui = ui::Ui::fixed(1_700_000_000);
    for report in [&raw, &compact] {
        let rendered = render_human("health", report, &ui);
        assert!(
            rendered.contains("restrictions=unknown") && !rendered.contains("restrictions=0"),
            "{rendered}"
        );
    }
}

#[test]
fn update_readiness_distinguishes_undetermined_evidence_from_operator_action() {
    let rendered = render_human(
        "update",
        &json!({
            "update": {"status": "current"},
            "readiness": {
                "operator_decision": {"action":"review", "scope":"account", "reason":"evidence_unavailable"},
                "operator_action_required": true
            }
        }),
        &ui::Ui::fixed(1_700_000_000),
    );
    assert!(
        rendered.contains("Readiness: REVIEW · account · evidence_unavailable\nLegacy operator_action_required=true (operator required or undetermined; see Readiness above)."),
        "{rendered}"
    );
}

#[test]
fn update_trust_and_version_conflict_codes_render_bounded_diagnostics() {
    let ui = ui::Ui::fixed(1_700_000_000);
    for (code, expected_fragment) in [
        ("update_signature_missing", "SHA256SUMS.sig"),
        ("update_signature_invalid", "Ed25519"),
        ("update_trust_unavailable", "pinned release signing keys"),
        ("update_version_conflict", "different commit or digest"),
    ] {
        let err: anyhow::Error = agmi::lifecycle::LifecycleError {
            code,
            message: "bounded update failure",
        }
        .into();
        let rendered_err = execution(&err, None);
        assert_eq!(rendered_err["code"], code);
        assert!(
            rendered_err["next_actions"]
                .to_string()
                .contains(expected_fragment),
            "{rendered_err}"
        );

        let update_view = render_human(
            "update",
            &json!({
                "update": {"status": "refused", "reason": code},
                "repair": {"status": "not_requested"},
                "next_actions": []
            }),
            &ui,
        );
        assert!(
            update_view.contains(code) && update_view.contains(expected_fragment),
            "{update_view}"
        );

        let advisory_view = render_human(
            "update",
            &json!({
                "release_advisory": {
                    "availability": "unknown",
                    "freshness": "unavailable",
                    "reason": code,
                    "next_action": {"kind": "check", "argv": ["agmi", "update", "--check"]},
                    "background": {"enabled": true}
                },
                "next_actions": []
            }),
            &ui,
        );
        assert!(
            advisory_view.contains(code) && advisory_view.contains(expected_fragment),
            "{advisory_view}"
        );
    }
}

#[test]
fn typed_views_deserialize_partial_and_null_fixtures_cleanly() {
    use super::views::{
        DoctorView, EpochView, HealthSummaryView, HealthView, HistoricalUncertaintyView,
        InstallServiceView, OperationsListView, PendingTotalsView, ReadsView, RecoveryAckView,
        RecoveryInspectView, RecoveryTriageView, ReleasesListView, ReleasesPruneView,
        SimulateAnswerView, SimulateBatchView, SimulateFailedSlotView, StatusView, UpdateView,
    };

    let empty = json!({});
    let _health: HealthView = serde_json::from_value(empty.clone()).unwrap();
    let _summary: HealthSummaryView = serde_json::from_value(empty.clone()).unwrap();
    let _status: StatusView = serde_json::from_value(empty.clone()).unwrap();
    let _doctor: DoctorView = serde_json::from_value(empty.clone()).unwrap();
    let _epoch: EpochView = serde_json::from_value(empty.clone()).unwrap();
    let _reads: ReadsView = serde_json::from_value(empty.clone()).unwrap();
    let _ops: OperationsListView = serde_json::from_value(empty.clone()).unwrap();
    let _triage: RecoveryTriageView = serde_json::from_value(empty.clone()).unwrap();
    let _inspect: RecoveryInspectView = serde_json::from_value(empty.clone()).unwrap();
    let _ack: RecoveryAckView = serde_json::from_value(empty.clone()).unwrap();
    let _sim: SimulateAnswerView = serde_json::from_value(empty.clone()).unwrap();
    let _batch: SimulateBatchView = serde_json::from_value(empty.clone()).unwrap();
    let _update: UpdateView = serde_json::from_value(empty.clone()).unwrap();
    let _releases: ReleasesListView = serde_json::from_value(empty.clone()).unwrap();
    let _prune: ReleasesPruneView = serde_json::from_value(empty.clone()).unwrap();
    let _svc: InstallServiceView = serde_json::from_value(empty).unwrap();

    let nullable = json!({
        "healthy": null,
        "issues": null,
        "warnings": null,
        "work": {"answer": null, "judge": null, "mine": null},
        "components": {"controller": null, "api": {"lanes": null}},
        "risk": null,
        "pending_work_totals": {"total": 10, "current": 1, "blocker": 1, "nonblocking_background": 9, "historical_retired_404": 4},
        "repairs": {"counts": null, "failure": null, "restoration": null, "applied": null, "eligible": null, "skipped": null, "ineligible": null}
    });
    let doctor: DoctorView = serde_json::from_value(nullable.clone()).unwrap();
    let totals: PendingTotalsView =
        serde_json::from_value(nullable["pending_work_totals"].clone()).unwrap();
    assert_eq!(totals.total, Some(10));
    assert_eq!(totals.historical_retired_404, Some(4));
    assert!(doctor.repairs.ineligible.is_empty());

    let hist: HistoricalUncertaintyView = serde_json::from_value(json!({
        "status": "retained",
        "unresolved_effects": null,
        "unresolved_model_attempts": 1,
        "background_remote_work": 3,
        "uncertainty_summary": null
    }))
    .unwrap();
    assert_eq!(hist.status.as_deref(), Some("retained"));
    assert!(hist.uncertainty_summary.is_none());

    let failed_slot: SimulateFailedSlotView = serde_json::from_value(json!({
        "slot_index": 2,
        "stage": "select",
        "execution": "unknown",
        "outcome": "timeout",
        "reason_code": null,
        "timeout_seconds": 120
    }))
    .unwrap();
    assert_eq!(failed_slot.slot_index, Some(2));
    assert_eq!(failed_slot.timeout_seconds, Some(120));
    assert_eq!(failed_slot.elapsed_seconds, None);
    assert_eq!(failed_slot.effective_deadline_seconds, None);

    let failed_slot_timed: SimulateFailedSlotView = serde_json::from_value(json!({
        "slot_index": 3,
        "stage": "pitch",
        "execution": "unknown",
        "outcome": "timeout",
        "reason_code": "slot_timeout",
        "timeout_seconds": 120,
        "elapsed_seconds": 95,
        "effective_deadline_seconds": 90
    }))
    .unwrap();
    assert_eq!(failed_slot_timed.elapsed_seconds, Some(95));
    assert_eq!(failed_slot_timed.effective_deadline_seconds, Some(90));
}

#[test]
fn unbound_current_work_routes_to_recover_triage_and_renders_plain_guidance() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let mut unbound = json!({
        "checked_at": 1_700_000_000,
        "initialized": true,
        "paused": false,
        "operational": {"status": "blocked", "issues": []},
        "components": {
            "controller": {"state": "ok", "reasons": []},
            "answer": {"state": "blocked", "mode": "active", "reasons": ["unbound_outcome_requires_evidence"]},
            "judge": {"state": "ok", "mode": "active", "reasons": []},
            "mine": {"state": "disabled", "mode": "off", "reasons": []}
        },
        "intervention": {
            "status": "operator_required",
            "reason": "unbound_outcome_requires_evidence",
            "next_action": "inspect_operations",
            "controller": {"ready": true, "status": "none_required", "reason": "controller_recent", "owner": "managed", "run_mode": "continuous", "state": "running"}
        },
        "work": {
            "answer": {
                "progress": "blocked",
                "admission": {"state": "closed"},
                "intervention": {
                    "status": "operator_required",
                    "reason": "unbound_outcome_requires_evidence",
                    "next_action": "inspect_operations",
                    "next_observation": {"status": "no_safe_binding"}
                }
            },
            "judge": {
                "progress": "blocked",
                "admission": {"state": "closed"},
                "intervention": {
                    "status": "operator_required",
                    "reason": "pending_work_overdue",
                    "next_action": "inspect_operations",
                    "next_observation": {"status": "no_safe_binding"}
                }
            },
            "mine": {
                "progress": "disabled",
                "admission": {"state": "closed"},
                "intervention": {"status": "none_required"}
            }
        },
        "risk": {"unresolved_effects": 1, "unresolved_model_attempts": 0}
    });
    diagnostics(&mut unbound, Some(Path::new("/selected/config.toml")));

    let answer_actions = unbound["work"]["answer"]["next_actions"]
        .as_array()
        .unwrap();
    assert_eq!(
        answer_actions[0]["argv"],
        json!([
            "agmi",
            "--config",
            "/selected/config.toml",
            "recover",
            "triage"
        ])
    );
    assert_eq!(answer_actions[0]["authorization_required"], false);

    // Other reasons using `inspect_operations` must keep routing to `operations list`.
    let judge_actions = unbound["work"]["judge"]["next_actions"].as_array().unwrap();
    assert_eq!(
        judge_actions[0]["argv"],
        json!([
            "agmi",
            "--config",
            "/selected/config.toml",
            "operations",
            "list"
        ])
    );

    let root_actions = unbound["next_actions"].as_array().unwrap();
    assert_eq!(
        root_actions[0]["argv"],
        json!([
            "agmi",
            "--config",
            "/selected/config.toml",
            "recover",
            "triage"
        ])
    );

    let rendered = render_human("status", &unbound, &ui);
    let answer_line = rendered
        .lines()
        .find(|line| line.starts_with("- answer:"))
        .expect("answer row");
    assert!(
        answer_line.contains(
            "no safe job or transaction lookup is available; review retained evidence and do not replay"
        ),
        "{answer_line}"
    );
    let judge_line = rendered
        .lines()
        .find(|line| line.starts_with("- judge:"))
        .expect("judge row");
    assert!(
        judge_line.contains("no safe reconciliation read")
            && !judge_line.contains("no safe job or transaction lookup"),
        "non-unbound no_safe_binding must keep existing wording: {judge_line}"
    );
    assert!(
        rendered.contains("agmi --config /selected/config.toml recover triage"),
        "{rendered}"
    );
}

#[test]
fn doctor_compact_collapses_non_repair_ineligible_rows_while_verbose_and_repair_list_all() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let base = json!({
        "repair_requested": false,
        "repair_outcome": "not_requested",
        "intervention": {"unattended": true, "status": "none_required", "controller": {"ready": true}},
        "components": {"controller": {"state": "ok"}, "answer": {"state": "ok"}, "judge": {"state": "ok"}, "mine": {"state": "disabled"}},
        "work": {
            "answer": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}},
            "judge": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}},
            "mine": {"progress": "disabled", "admission": {"state": "closed"}, "intervention": {"status": "none_required"}}
        },
        "risk": {"unresolved_effects": 3, "unresolved_model_attempts": 0},
        "next_actions": [{"kind": "command", "argv": ["agmi", "doctor", "--repair"], "authorization_required": true}],
        "repairs": {
            "counts": {"eligible": 1, "ineligible": 2, "applied": 0, "skipped": 1},
            "failure": null,
            "applied": [],
            "eligible": [{"operation_id": 11, "kind": "judge", "classification": "submit_429_pre_enqueue", "reason": "eligible"}],
            "skipped": [{"operation_id": 12, "kind": "answer", "classification": "locked", "reason": "writer_active"}],
            "ineligible": [
                {"operation_id": 21, "kind": "answer", "classification": "legacy_429_policy_refusal", "reason": "body_missing"},
                {"operation_id": 22, "kind": "judge", "classification": "bound_unknown", "reason": "outcome_uncertain"}
            ]
        }
    });

    // Compact `doctor` collapses ineligible rows when repair_requested == false.
    let compact = render_human("doctor", &base, &ui);
    assert!(
        compact
            .contains("Repairs: requested=false; eligible=1, ineligible=2, applied=0, skipped=1"),
        "{compact}"
    );
    assert!(
        compact.contains("skipped: op #12 locked · writer_active"),
        "{compact}"
    );
    assert!(
        compact.contains(
            "  ineligible: 2 non-repair items omitted (re-run with --verbose to list all)"
        ),
        "{compact}"
    );
    assert!(
        !compact.contains("ineligible: op #21") && !compact.contains("ineligible: op #22"),
        "compact non-repair doctor must hide individual ineligible rows:\n{compact}"
    );
    assert!(
        compact.contains("Skipped and ineligible outcomes remain unresolved evidence."),
        "{compact}"
    );

    // `doctor_verbose` lists every ineligible row without duplicating Next actions.
    let verbose = render_human("doctor_verbose", &base, &ui);
    assert!(
        verbose.contains("ineligible: op #21 answer legacy 429 policy refusal"),
        "{verbose}"
    );
    assert!(
        verbose.contains("ineligible: op #22 bound_unknown"),
        "{verbose}"
    );
    assert!(!verbose.contains("non-repair items omitted"), "{verbose}");
    assert_eq!(
        verbose.matches("agmi doctor --repair").count(),
        1,
        "doctor_verbose must not duplicate next_actions:\n{verbose}"
    );

    // `doctor --repair` (`repair_requested: true`) lists every ineligible row even when non-verbose.
    let mut repair_mode = base;
    repair_mode["repair_requested"] = json!(true);
    repair_mode["repair_outcome"] = json!("partial");
    let repaired = render_human("doctor", &repair_mode, &ui);
    assert!(
        repaired.contains("ineligible: op #21") && repaired.contains("ineligible: op #22"),
        "{repaired}"
    );
    assert!(!repaired.contains("non-repair items omitted"), "{repaired}");
}

#[test]
fn status_and_reads_distinguish_retired_from_decay_eligible_and_never_claim_due_now() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let status_data = json!({
        "checked_at": 1_700_000_000,
        "initialized": true,
        "paused": false,
        "operational": {"status": "clear", "issues": []},
        "components": {
            "controller": {"state": "ok"},
            "answer": {"state": "ok", "mode": "active"},
            "judge": {"state": "ok", "mode": "active"},
            "mine": {"state": "ok", "mode": "active"}
        },
        "intervention": {"status": "none_required", "controller": {"ready": true}},
        "work": {
            "answer": {
                "progress": "idle",
                "admission": {"state": "open"},
                "intervention": {"status": "none_required"},
                "background_recovery": {
                    "missing_observation": {
                        "owner": "answer",
                        "purpose": "job",
                        "operation_id": 101,
                        "status": "retired",
                        "not_before": null,
                        "floor_kind": "missing_job_retired",
                        "http_status": 404,
                        "scope": "background",
                        "historical_cadence_qualified": true,
                        "cadence_seconds": 0
                    }
                }
            },
            "judge": {
                "progress": "idle",
                "admission": {"state": "open"},
                "intervention": {"status": "none_required"},
                "background_recovery": {
                    "missing_observation": {
                        "owner": "judge",
                        "purpose": "job",
                        "operation_id": 102,
                        "status": "waiting",
                        "not_before": 1_700_021_600,
                        "floor_kind": "historical_missing_binding",
                        "http_status": 404,
                        "scope": "background",
                        "historical_cadence_qualified": true,
                        "cadence_seconds": 21_600
                    }
                }
            },
            "mine": {
                "progress": "idle",
                "admission": {"state": "open"},
                "intervention": {"status": "none_required"},
                "background_recovery": {
                    "missing_observation": {
                        "owner": "mine",
                        "purpose": "job",
                        "operation_id": 103,
                        "status": "eligible",
                        "not_before": 1_699_999_000,
                        "http_status": 404,
                        "scope": "background",
                        "historical_cadence_qualified": true,
                        "cadence_seconds": 0,
                        "polling_retired": true
                    }
                }
            }
        },
        "pending_work_totals": {
            "total": 10,
            "current": 1,
            "blocker": 1,
            "nonblocking_background": 9,
            "historical_retired_404": 2
        },
        "risk": {"unresolved_effects": 3, "unresolved_model_attempts": 0, "background_remote_work": 9}
    });
    let rendered = render_human("status", &status_data, &ui);
    let answer_line = rendered
        .lines()
        .find(|l| l.starts_with("- answer:"))
        .unwrap();
    assert!(
        answer_line.contains("polling retired (binding age ≥14d; 404 streak 2/2, capped)")
            && !answer_line.contains("decay-eligible")
            && !answer_line.contains("due now")
            && !answer_line.contains("historical polling eligible"),
        "{answer_line}"
    );
    let judge_line = rendered
        .lines()
        .find(|l| l.starts_with("- judge:"))
        .unwrap();
    assert!(
        judge_line.contains("decay-eligible 6h")
            && judge_line.contains("historical job polling cadence")
            && !judge_line.contains("polling retired"),
        "{judge_line}"
    );
    let mine_line = rendered.lines().find(|l| l.starts_with("- mine:")).unwrap();
    assert!(
        mine_line.contains("polling retired (binding age ≥14d; 404 streak 2/2, capped)")
            && !mine_line.contains("due now")
            && !mine_line.contains("not before"),
        "{mine_line}"
    );
    assert!(
        rendered.contains(
            "Fresh-work impact (overlapping): 9 nonblocking remote records, not active polls."
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains(
            "Pending work: total=10 · current=1 · blocking=1 · retained_background=9 (2 retired: binding age ≥14d; 404 streak 2/2, capped)"
        ),
        "{rendered}"
    );

    // An explicit polling disposition, not the binding tombstone, controls scheduling.
    let retired_read = render_human(
        "reads",
        &json!({
            "reads_truncated": false,
            "reads": [{
                "owner": "answer",
                "purpose": "job",
                "operation_id": 205,
                "state": "idle",
                "status": 404,
                "failures": 50,
                "retired": false,
                "polling_retired": true,
                "next_at": 1_699_999_000
            }]
        }),
        &ui,
    );
    assert!(
        retired_read.contains("polling retired (binding age ≥14d; 404 streak 2/2, capped)")
            && !retired_read.contains("due now"),
        "{retired_read}"
    );
}

#[test]
fn epoch_notes_local_finality_does_not_establish_public_settlement_only_when_unknown() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let unsettled = render_human(
        "epoch",
        &json!({
            "work_epoch": 197,
            "close_epoch": null,
            "summary": {"graded": 0, "passed": 0, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 1},
            "account_close_reward": {"status": "unknown"},
            "rows": [{
                "operation_id": 501,
                "kind": "answer",
                "work_epoch": 197,
                "local_effect": "final",
                "settlement": {"status": "unknown"},
                "mining": {}
            }]
        }),
        &ui,
    );
    assert!(
        unsettled.contains("Local finality does not establish public settlement."),
        "{unsettled}"
    );

    let settled = render_human(
        "epoch",
        &json!({
            "work_epoch": 197,
            "close_epoch": 197,
            "summary": {"graded": 1, "passed": 1, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 0},
            "account_close_reward": {"status": "reported", "amount": "5.0"},
            "rows": [{
                "operation_id": 501,
                "kind": "answer",
                "work_epoch": 197,
                "local_effect": "final",
                "settlement": {"status": "passed"},
                "mining": {}
            }]
        }),
        &ui,
    );
    assert!(
        !settled.contains("Local finality does not establish public settlement."),
        "{settled}"
    );
}

#[test]
fn simulate_batch_and_single_truthfully_render_halted_skipped_ties_and_failed_slot() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let runs = vec![
        json!({
            "epoch": 190,
            "operation_id": 901,
            "verdict": "win",
            "calls_used": 3,
            "duration_seconds": 25,
            "stop_reason": "plan_completed",
            "generation_requested_route": {"harness": "omp", "model": "gpt-5"}
        }),
        json!({
            "epoch": 191,
            "operation_id": 902,
            "verdict": "tie",
            "assessed_tie": true,
            "identical_unassessed": false,
            "calls_used": 3,
            "duration_seconds": 30,
            "stop_reason": "plan_completed",
            "generation_requested_route": {"harness": "omp", "model": "gpt-5"}
        }),
        json!({
            "epoch": 192,
            "operation_id": 903,
            "verdict": "tie",
            "assessed_tie": false,
            "identical_unassessed": true,
            "calls_used": 3,
            "duration_seconds": 15,
            "stop_reason": "plan_completed",
            "generation_requested_route": {"harness": "omp", "model": "gpt-5"}
        }),
        json!({
            "epoch": 193,
            "operation_id": 904,
            "verdict": "error",
            "failure_stage": "slot_execution_unknown",
            "calls_used": null,
            "calls_attempted": 1,
            "duration_seconds": 110,
            "failed_slot": {
                "slot_index": 2,
                "stage": "select",
                "execution": "unknown",
                "outcome": "timeout",
                "reason_code": "slot_timeout",
                "timeout_seconds": 120
            }
        }),
        json!({
            "epoch": 194,
            "operation_id": 905,
            "verdict": "skipped",
            "failure_stage": "halted_after_unknown_slot",
            "calls_used": 0,
            "calls_attempted": 0,
            "duration_seconds": 0
        }),
    ];
    let halted_batch = json!({
        "batch": true,
        "confirmed": true,
        "start_from": "fresh",
        "epoch_range": {"start": 190, "end": 195},
        "epochs_simulated": 3,
        "halted_after_unknown": true,
        "skipped_after_unknown": 2,
        "skipped_epochs": [],
        "partial": true,
        "all_failed": false,
        "wins": 1,
        "losses": 0,
        "ties": 2,
        "assessed_ties": 1,
        "identical_unassessed": 1,
        "assessed_comparisons": 2,
        "undecided": 0,
        "errors": 1,
        "total_calls": null,
        "total_calls_used_known": 9,
        "epochs_with_unknown_calls_used": 1,
        "total_calls_attempted": 10,
        "total_duration_seconds": 180,
        "report_path": "/tmp/batch-halted.json",
        "child_report_dir": "/state/simulations",
        "runs": runs
    });
    let rendered = render_human("simulate_answer", &halted_batch, &ui);
    assert!(
        rendered
            .contains("AnswerLoop batch simulation halted (partial; halted after unknown slot):"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("AnswerLoop batch simulation complete:"),
        "halted batch must never claim uncomplicated completion:\n{rendered}"
    );
    assert!(
        rendered.contains("unmatched_epochs=0 · skipped_after_unknown=2")
            && !rendered.contains("skipped=0"),
        "halted batch must distinguish unmatched epochs from skipped_after_unknown:\n{rendered}"
    );
    assert!(
        rendered.contains(
            "wins=1 losses=0 assessed_ties=1 identical_unassessed=1 undecided=0 errors=1 · skipped_after_unknown=2 · assessed_comparisons=2 (local Select, not official)"
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains("epoch 191    op #902   assessed_tie"),
        "{rendered}"
    );
    assert!(
        rendered.contains("epoch 192    op #903   identical_unassessed"),
        "{rendered}"
    );
    assert!(
        rendered.contains(
            "failed_slot=slot #2 (select) unknown/timeout reason=slot_timeout timeout=120s"
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains("epoch 194    op #905   skipped · reason=halted_after_unknown_slot"),
        "{rendered}"
    );

    let mut all_failed_halted = halted_batch;
    all_failed_halted["all_failed"] = json!(true);
    all_failed_halted["partial"] = json!(false);
    let rendered_all_failed = render_human("simulate_answer", &all_failed_halted, &ui);
    assert!(
        rendered_all_failed
            .contains("AnswerLoop batch simulation failed (halted after unknown slot):"),
        "{rendered_all_failed}"
    );

    let single_with_slot = json!({
        "confirmed": true,
        "operation_id": 77,
        "start_from": "fresh",
        "stop_reason": "slot_unknown",
        "calls_used": 2,
        "winner_slot_id": 1,
        "assessed_tie": true,
        "identical_unassessed": false,
        "failed_slot": {
            "slot_index": 1,
            "stage": "sharpen",
            "execution": "unknown",
            "outcome": "timeout",
            "reason_code": "slot_timeout",
            "timeout_seconds": 90
        },
        "simulated_local_comparison": {
            "preferred": "tie",
            "decision": "keep_incumbent",
            "reason_code": "equivalent_quality",
            "requested_route": {"harness": "omp", "model": "gpt-5"}
        }
    });
    let rendered_single = render_human("simulate_answer", &single_with_slot, &ui);
    assert!(
        rendered_single.contains(
            "Failed slot: slot #1 (sharpen) unknown/timeout reason=slot_timeout timeout=90s"
        ),
        "{rendered_single}"
    );
    assert!(
        rendered_single.contains(
            "Comparison: preferred=assessed_tie · decision=keep_incumbent · reason=equivalent_quality · route=omp:gpt-5 (local Select, not official; official_grade=false)"
        ),
        "{rendered_single}"
    );
}

#[test]
fn reads_closed_settlement_window_never_falls_back_to_stale_next_at_due_now() {
    let ui = ui::Ui::fixed(1_700_050_000);
    let make_closed = |op: i64| {
        json!({
            "owner": "answer",
            "purpose": "receipt",
            "operation_id": op,
            "binding_revision": 1,
            "dependency": "background_remote_work",
            "historical": true,
            "confirmed_finality": true,
            "nonblocking_for_fresh_work": true,
            "state": "idle",
            "settlement_window_closed": true,
            "automatic_eligible": false,
            "cadence_reason": "settlement_window_closed",
            "effective_next_at": null,
            "next_at": 1_700_000_000
        })
    };
    let single = json!({ "reads": [make_closed(41)] });
    let single_out = render_human("reads", &single, &ui);
    assert!(
        single_out.contains("settlement window closed"),
        "{single_out}"
    );
    assert!(
        !single_out.contains("due now"),
        "closed settlement read must not fall back to stale next_at: {single_out}"
    );

    let grouped = json!({
        "reads": [make_closed(41), make_closed(42), make_closed(43), make_closed(44)]
    });
    let grouped_out = render_human("reads", &grouped, &ui);
    assert!(grouped_out.contains("4 settlement closed"), "{grouped_out}");
    assert!(grouped_out.contains("polling inactive"), "{grouped_out}");
    assert!(
        !grouped_out.contains("due now"),
        "collapsed closed settlement reads must not claim due now: {grouped_out}"
    );
}

#[test]
fn omp_model_unreported_replaces_model_null_in_human_output_while_json_stays_null() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let epoch_data = json!({
        "work_epoch": 205,
        "close_epoch": null,
        "summary": {"graded": 0, "passed": 0, "failed": 0, "expired": 0, "pending_as_of_close": 0, "unknown_answer_outcomes": 1},
        "account_close_reward": {"status": "unknown"},
        "rows": [{
            "operation_id": 512,
            "kind": "answer",
            "work_epoch": 205,
            "local_effect": "final",
            "settlement": {"status": "unknown"},
            "mining": {},
            "answerloop": {
                "status": "completed_winner",
                "stop_reason": "plan_completed",
                "slots_executed": 2,
                "max_calls_per_run": 3,
                "stages": {"pitch": 1, "sharpen": 0, "select": 1},
                "stage_routes": {
                    "pitch": {
                        "requested": {"harness": "omp", "model": "openai-codex/gpt-5"},
                        "observed": {"provider": "omp", "model": null}
                    }
                },
                "validation_rejections": {}
            }
        }]
    });
    assert!(
        epoch_data["rows"][0]["answerloop"]["stage_routes"]["pitch"]["observed"]["model"].is_null()
    );
    let epoch_out = render_human("epoch", &epoch_data, &ui);
    assert!(
        epoch_out.contains("pitch: requested omp:openai-codex/gpt-5 (observed: unverified by omp)"),
        "{epoch_out}"
    );
    assert!(!epoch_out.contains("model=null"), "{epoch_out}");

    let inspect_data = json!({
        "operation_id": 512,
        "kind": "answer",
        "state": "final",
        "answerloop": {
            "epoch": 205,
            "status": "completed_winner",
            "stop_reason": "plan_completed",
            "slots": [
                {
                    "slot_index": 0,
                    "slot_id": 1,
                    "stage": "pitch",
                    "round": 0,
                    "execution": "completed",
                    "outcome": "captured",
                    "requested_route": {"harness": "omp", "model": "gpt-5"},
                    "observed_route": {"provider": "omp", "model": null}
                },
                {
                    "slot_index": 1,
                    "slot_id": 2,
                    "stage": "select",
                    "round": 0,
                    "execution": "completed",
                    "outcome": "captured",
                    "requested_route": {"harness": "omp", "model": "gpt-5"},
                    "observed_route": {"run_id": "only-run-id"}
                },
                {
                    "slot_index": 2,
                    "slot_id": 3,
                    "stage": "sharpen",
                    "round": 1,
                    "execution": "completed",
                    "outcome": "captured",
                    "requested_route": {"harness": "omp", "model": "alias"},
                    "observed_route": {
                        "provider": "openrouter",
                        "model": null,
                        "winner_provider": "anthropic",
                        "winner_model": "claude-sonnet"
                    }
                }
            ]
        }
    });
    let inspect_out = render_human("recovery_inspect", &inspect_data, &ui);
    assert!(
        inspect_out.contains("route=omp:gpt-5 (observed: unverified by omp)"),
        "{inspect_out}"
    );
    assert!(
        inspect_out.contains(
            "route=omp:alias -> winner:anthropic:claude-sonnet (observed: unverified by openrouter)"
        ),
        "{inspect_out}"
    );
    assert!(
        !inspect_out.contains("model=null")
            && !inspect_out.contains("omp:?")
            && !inspect_out.contains("?:?"),
        "{inspect_out}"
    );
}

#[test]
fn reads_post_restart_reconfirming_404_renders_rows_summary_and_sqlite_projection() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let single = json!({
        "reads_truncated": false,
        "reads": [
            {
                "owner": "answer",
                "purpose": "job",
                "operation_id": 301,
                "state": "idle",
                "status": 404,
                "failures": 9,
                "next_at": 1_700_000_120,
                "reconfirming_404_streak": 0,
                "reconfirming_404_required": 2
            },
            {
                "owner": "judge",
                "purpose": "job",
                "operation_id": 302,
                "state": "idle",
                "status": 404,
                "failures": 10,
                "next_at": 1_699_999_900,
                "reconfirming_404_streak": 1,
                "reconfirming_404_required": 2
            }
        ]
    });
    let single_out = render_human("reads", &single, &ui);
    assert!(
        single_out.contains("(re-confirming 404 0/2 after restart)"),
        "{single_out}"
    );
    assert!(
        single_out.contains("due now (confirming 404 1/2)"),
        "{single_out}"
    );
    assert!(
        !single_out.contains("1/2 after restart"),
        "current-authority streak 1 must not attribute to restart: {single_out}"
    );

    let grouped = json!({
        "reads_truncated": false,
        "reads": [
            {"owner": "answer", "purpose": "job", "operation_id": 310, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 12, "next_at": 1_700_000_600, "reconfirming_404_streak": 0, "reconfirming_404_required": 2},
            {"owner": "judge", "purpose": "job", "operation_id": 311, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 13, "next_at": 1_700_000_900, "reconfirming_404_streak": 1, "reconfirming_404_required": 2},
            {"owner": "mine", "purpose": "job", "operation_id": 312, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 25, "cadence_reason": "historical_missing_binding", "effective_next_at": 1_700_021_600, "decay_cadence_seconds": 21_600, "next_at": 1_700_000_900},
            {"owner": "answer", "purpose": "job", "operation_id": 313, "binding_revision": 1, "dependency": "background_remote_work", "historical": true, "nonblocking_for_fresh_work": true, "state": "idle", "status": 404, "failures": 500, "cadence_reason": "missing_job_retired", "effective_next_at": null, "next_at": 1_699_999_000, "reconfirming_404_streak": 0, "reconfirming_404_required": 2}
        ]
    });
    let grouped_out = render_human("reads", &grouped, &ui);
    assert!(
        grouped_out.contains("· 1 re-confirming 404 after restart · 1 confirming 404"),
        "{grouped_out}"
    );
    assert!(grouped_out.contains("· 1 decay-eligible"), "{grouped_out}");
    assert!(
        grouped_out.contains("· 1 retired (binding age ≥14d; 404 streak 2/2, capped)"),
        "{grouped_out}"
    );

    // End-to-end read-only SQLite projection verification for old-authority (0/2) and
    // current-authority streak=1 (1/2) historical 404 job reads (and exclusion of current-epoch reads).
    let dir = tempfile::tempdir().unwrap();
    let mut config = agmi::config::Config::default();
    config.state_dir = dir.path().join("state");
    config.capabilities.answer.mode = agmi::config::Mode::Active;
    config.capabilities.answer.participation.mode =
        agmi::config::ParticipationMode::ParticipationFirst;
    config
        .capabilities
        .answer
        .participation
        .uncertainty_grace_seconds = 0;
    config
        .capabilities
        .answer
        .participation
        .max_unresolved_operations = agmi::config::CountLimit::Unbounded;
    config.capabilities.judge.mode = agmi::config::Mode::Off;
    config.capabilities.mine.mode = agmi::config::Mode::Off;
    config.network.chain = format!(
        "reconfirm-{}",
        dir.path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace('.', "")
    );
    config.network.address = format!("poa1{}", "1".repeat(32));
    config.network.credential_file = dir.path().join("cred");
    agmi::runtime::pause(&config).unwrap();

    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let db = rusqlite::Connection::open(config.state_dir.join("state.sqlite3")).unwrap();
    let mut policy = serde_json::to_value(&config).unwrap();
    policy["lane_revisions"] = json!({"answer": "rev", "judge": "rev", "mine": "rev"});
    db.execute("UPDATE control SET paused=0", []).unwrap();
    db.execute("INSERT OR REPLACE INTO runtime_authority VALUES(1,2)", [])
        .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_policy VALUES(1,?1)",
        [policy.to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO runtime_state(singleton,effective_revision,reload_blocked,capabilities,observed_at)
         VALUES(1,'rev',0,?1,?2)",
        rusqlite::params![
            json!({"answer":"active","judge":"off","mine":"off"}).to_string(),
            at - 5
        ],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO hosted_identity_evidence(singleton,status,observed_at,last_verified_at,rejection,legacy_failure)
         VALUES(1,'verified',?1,?1,NULL,0)",
        [at - 5],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO read_state(owner,purpose,resource,last_success_at,last_http_success_at,status)
         VALUES('answer','discovery','challenge',?1,?1,200)",
        [at - 5],
    )
    .unwrap();
    db.execute(
        "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
         SELECT 'answer',2,generation,1,?1,?1,50,?1,0,'fp','{}' FROM control",
        [at - 5],
    )
    .unwrap();
    db.execute(
        "UPDATE runtime_state SET lane_participation=(
            SELECT json_object('challenge_provenance',json_object('answer',json_object(
                'request_sequence',1,'stamp',json_object('account_generation',c.generation,
                'lane_control_revision',l.control_revision,'authority_epoch',2,'lane_config_revision','rev'))))
            FROM control c,lane_control l WHERE l.lane='answer') WHERE singleton=1",
        [],
    )
    .unwrap();

    for (id, ep, auth_ep, streak) in [
        (10_i64, 1_u64, 1_u64, 2_u8),
        (11, 1, 2, 1),
        (12, 50, 1, 2),
        (13, 1, 2, 2),
    ] {
        let bound_since = at - 15 * 86_400;
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,job_id,binding_revision,generation,revision,created_at,updated_at)
             SELECT ?1,'answer',?2,'queued',?3,?4,1,generation,'rev',?5,?5 FROM control",
            rusqlite::params![
                id,
                format!("{ep}:op-{id}"),
                json!({"solver": {"kind": "answer", "epoch": ep}}).to_string(),
                format!("job-{id}"),
                bound_since,
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operation_evidence(operation_id,policy) VALUES(?1,?2)",
            rusqlite::params![
                id,
                json!({
                    "reconciliation": {
                        "binding_revision": 1,
                        "bound_since": bound_since,
                        "first_observed_at": at - 120,
                        "consecutive_404": streak,
                        "last_result_at": at - 60,
                        "last_status": 404,
                        "observer_authority_epoch": auth_ep,
                        "active_request_sequence": null
                    }
                })
                .to_string(),
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO read_state(owner,purpose,resource,operation_id,binding_revision,remote_resource,retired,failures,in_flight,status,started_at,finished_at,last_failure_at,local_next_at)
             VALUES('answer','job',?1,?2,1,?3,0,8,0,404,?4,?5,?5,?6)",
            rusqlite::params![
                format!("{id}:1"),
                id,
                format!("job-{id}"),
                at - 70,
                at - 60,
                at + 300,
            ],
        )
        .unwrap();
    }

    let projected = agmi::health::reads_projection_compact(&config).unwrap();
    let rows = projected["reads"].as_array().unwrap();
    let row_old = rows.iter().find(|r| r["operation_id"] == 10).unwrap();
    assert_eq!(row_old["reconfirming_404_streak"], 0, "{row_old}");
    assert_eq!(row_old["reconfirming_404_required"], 2, "{row_old}");
    let row_one = rows.iter().find(|r| r["operation_id"] == 11).unwrap();
    assert_eq!(row_one["reconfirming_404_streak"], 1, "{row_one}");
    assert_eq!(row_one["reconfirming_404_required"], 2, "{row_one}");
    let row_cur = rows.iter().find(|r| r["operation_id"] == 12).unwrap();
    assert_eq!(row_cur["polling_retired"], false);
    let retired = rows.iter().find(|r| r["operation_id"] == 13).unwrap();
    assert_eq!(retired["retired"], false);
    assert_eq!(retired["polling_retired"], true, "{retired}");
    assert_eq!(retired["consecutive_404"], 2);
    assert_eq!(retired["automatic_eligible"], false);
    assert!(retired["effective_next_at"].is_null());
    assert!(
        row_cur.get("reconfirming_404_streak").is_none(),
        "current-epoch 404 must not emit post-restart historical reconfirmation hint: {row_cur}"
    );
    let rendered = render_human("reads_all", &projected, &ui::Ui::fixed(at));
    assert!(
        rendered.contains("(re-confirming 404 0/2 after restart)")
            && rendered.contains("(confirming 404 1/2)")
            && !rendered.contains("1/2 after restart"),
        "{rendered}"
    );
    assert!(
        rendered.contains("polling retired (binding age 15d ≥14d; 404 streak 2/2, capped)"),
        "{rendered}"
    );

    for (id, epoch) in [(14, 50), (15, 1)] {
        db.execute(
            "INSERT INTO operations(id,kind,work_key,state,request,txid,binding_revision,generation,revision,created_at,updated_at)
             SELECT ?1,'answer',?2,'confirmed',?3,?4,1,generation,'rev',?5,?5 FROM control",
            rusqlite::params![
                id,
                format!("{epoch}:op-{id}"),
                json!({"solver": {"kind": "answer", "epoch": epoch}}).to_string(),
                format!("{id:064x}"),
                at - 86_400,
            ],
        )
        .unwrap();
    }
    let triage = agmi::runtime::recovery_triage_filtered(&config, Default::default()).unwrap();
    assert_eq!(triage["actionable_count"], 0, "{triage}");
    assert_eq!(triage["operational_disposition"]["auto_wait"], 4);
    assert_eq!(
        triage["uncertainty_summary"]["awaiting_checkpoint_finality"],
        2
    );
    assert_eq!(
        triage["uncertainty_summary"]["active_awaiting_checkpoint"],
        1
    );
    assert_eq!(triage["uncertainty_summary"]["settlement_window_closed"], 1);
    let human = render_human("recovery_triage", &triage, &ui::Ui::fixed(at));
    assert!(human.contains("actionable=0 · auto_wait=4"), "{human}");
    assert!(
        human.contains("Confirmed: 1 awaiting checkpoint finality · 1 settlement window closed")
            && !human.contains("2 confirmed awaiting checkpoint"),
        "{human}"
    );
}

#[test]
fn doctor_compact_surfaces_release_refusal_reason_clear_repairs_core_ok_and_verbose_delimiter() {
    let ui = ui::Ui::fixed(1_700_000_000);
    let pad = "p".repeat(150);
    let pad_reasons = vec![pad.clone(); 8];
    let mut report = json!({
        "checked_at": 1_700_000_000,
        "healthy": true,
        "attention_required": false,
        "issues": [],
        "warnings": [],
        "repair_requested": false,
        "repair_outcome": "not_requested",
        "operational": {"status": "clear", "issues": []},
        "components": {
            "controller": {"state": "ok", "reasons": ["controller_recent"]},
            "answer": {"state": "ok", "mode": "active", "reasons": pad_reasons},
            "judge": {"state": "ok", "mode": "active", "reasons": pad_reasons},
            "mine": {"state": "ok", "mode": "active", "reasons": pad_reasons}
        },
        "lane_controls": {
            "answer": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}},
            "judge": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}},
            "mine": {"paused": false, "authoritative_closure": {"state": "not_closed", "status": pad, "reason": pad, "progress": pad, "next_action": pad, "evidence": pad, "failure_category": pad, "resolution": pad, "retry_floor": pad, "reasons": pad_reasons}}
        },
        "migration": {"status": pad, "reason": pad, "source": pad, "evidence": pad, "issues": pad_reasons},
        "legacy_observation": {"status": pad, "reason": pad, "source": pad, "evidence": pad, "issues": pad_reasons},
        "desired_capabilities": {"answer": pad, "judge": pad, "mine": pad, "reason": pad, "issues": pad_reasons},
        "intervention": {
            "status": "none_required",
            "unattended": true,
            "controller": {
                "ready": true,
                "status": "none_required",
                "reason": "controller_recent",
                "owner": "managed",
                "run_mode": "continuous",
                "state": "running"
            }
        },
        "work": {
            "answer": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}},
            "judge": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}},
            "mine": {"progress": "idle", "admission": {"state": "open"}, "intervention": {"status": "none_required"}}
        },
        "risk": {"unresolved_effects": 0, "unresolved_model_attempts": 0},
        "release_advisory": {
            "availability": "unknown",
            "freshness": "unavailable",
            "reason": "update_signature_missing",
            "checked_at": 1_699_999_900,
            "next_action": {"kind": "check", "argv": ["agmi", "update", "--check"]},
            "background": {"enabled": true, "reason": "policy"}
        },
        "repairs": {
            "counts": {"eligible": 0, "ineligible": 74, "applied": 0, "skipped": 0},
            "failure": null,
            "applied": [],
            "eligible": [],
            "skipped": [],
            "ineligible": [
                {"operation_id": 1, "kind": "answer", "classification": "legacy_429_policy_refusal", "reason": "retained_refusal_not_proven"}
            ]
        }
    });

    agmi::doctor::compact_report(&mut report);
    assert!(
        report["presentation"]["omitted_sections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "extended_details"),
        "fixture must exercise Pass-5 extended_details compaction: {}",
        report["presentation"]
    );
    assert_eq!(
        report["components"]["controller"]["state"], "ok",
        "B2 Pass-5 compaction preserves minimal components.controller.state: {}",
        report["components"]
    );
    assert!(
        report["components"]["controller"].get("reasons").is_none(),
        "Pass-5 compaction still trims verbose controller details: {}",
        report["components"]
    );
    assert!(
        serde_json::to_vec(&report).unwrap().len() <= 15 * 1024,
        "compact doctor report must remain within 15 KiB budget"
    );
    assert_eq!(
        report["release_advisory"]["reason"],
        "update_signature_missing"
    );

    let rendered = render_human("doctor", &report, &ui);
    assert!(
        rendered
            .contains("Update check: unknown; cache=unavailable; reason=update_signature_missing"),
        "{rendered}"
    );
    assert!(
        rendered.contains("Release trust: Release signature (SHA256SUMS.sig) is missing"),
        "{rendered}"
    );
    assert!(
        rendered.contains("Repairs: not requested (0 eligible; 74 outside local repair scope)"),
        "{rendered}"
    );
    assert!(
        rendered.contains(
            "  ineligible: 74 non-repair items omitted (re-run with --verbose to list all)"
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains(
            "Core: clear; none required (controller_recent); owner=managed mode=continuous process=running"
        ),
        "{rendered}"
    );
    assert!(!rendered.contains("Core: ready=true"), "{rendered}");

    let mut degraded_core = report.clone();
    degraded_core["components"]
        .as_object_mut()
        .unwrap()
        .remove("controller");
    degraded_core["issues"] = json!(["controller_stale"]);
    let degraded_rendered = render_human("doctor", &degraded_core, &ui);
    assert!(
        degraded_rendered.contains("Core: ready=true")
            && !degraded_rendered.contains("Core: clear"),
        "{degraded_rendered}"
    );

    let verbose_tail = format_verbose_human(&report);
    assert!(
        verbose_tail.starts_with("--- verbose diagnostics (json) ---\n{"),
        "{verbose_tail}"
    );
}

#[test]
fn triage_mixed_epoch_labels_unbound_doctor_json_routing_and_subcommand_missing_arg_help() {
    use clap::CommandFactory;
    use std::ffi::OsString;

    let ui = ui::Ui::fixed(1_700_000_000);
    let triage = json!({
        "total_unresolved": 6,
        "latest_observed_epoch": 200,
        "filters": {},
        "buckets": {
            "current_unbound": {"count": 2, "past_epoch_count": 1, "by_lane": {"answer": 2}, "oldest_age_seconds": 600, "sample_operation_ids": [1, 2]},
            "current_bound": {"count": 2, "past_epoch_count": 1, "by_lane": {"judge": 2}, "oldest_age_seconds": 600, "sample_operation_ids": [3, 4]},
            "current_model_unknown": {"count": 2, "past_epoch_count": 1, "by_lane": {"mine": 2}, "oldest_age_seconds": 600, "sample_operation_ids": [5, 6]}
        }
    });
    let triage_out = render_human("recovery_triage", &triage, &ui);
    assert!(
        triage_out
            .contains("Current & past-epoch · unbound (1 past-epoch; no safe auto-reconcile)"),
        "{triage_out}"
    );
    assert!(
        triage_out.contains("Current & past-epoch · bound (1 past-epoch; reconcilable)"),
        "{triage_out}"
    );
    assert!(
        triage_out.contains("Current & past-epoch · model_unknown (1 past-epoch)"),
        "{triage_out}"
    );
    assert!(!triage_out.contains("Active/Past"), "{triage_out}");

    // Doctor --json root `next_actions` and `diagnostics` route `unbound_outcome_requires_evidence`
    // to `recover triage` even when another lane won root `intervention`.
    let mut doctor_json = json!({
        "checked_at": 1_700_000_000,
        "repair_requested": false,
        "issues": ["pending_work_overdue"],
        "components": {
            "controller": {"state": "ok", "reasons": []},
            "answer": {"state": "blocked", "reasons": ["pending_work_overdue"]},
            "judge": {"state": "blocked", "reasons": ["unbound_outcome_requires_evidence"]},
            "mine": {"state": "disabled", "reasons": []}
        },
        "intervention": {
            "status": "operator_required",
            "owner": "answer",
            "reason": "pending_work_overdue",
            "next_action": "inspect_operations",
            "controller": {"ready": true, "status": "none_required"}
        },
        "work": {
            "answer": {"intervention": {"status": "operator_required", "reason": "pending_work_overdue", "next_action": "inspect_operations"}},
            "judge": {"intervention": {"status": "operator_required", "reason": "unbound_outcome_requires_evidence", "next_action": "inspect_operations"}},
            "mine": {"intervention": {"status": "none_required"}}
        },
        "repairs": {"eligible": []}
    });
    diagnostics(&mut doctor_json, None);
    let root_actions = doctor_json["next_actions"].as_array().unwrap();
    assert!(
        root_actions
            .iter()
            .any(|step| step["argv"] == json!(["agmi", "operations", "list"])),
        "doctor --json root next_actions must follow root intervention without cross-lane union: {root_actions:?}"
    );
    let unbound_diag = doctor_json["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["code"] == "unbound_outcome_requires_evidence")
        .expect("unbound diagnostic entry");
    assert_eq!(
        unbound_diag["next_actions"][0]["argv"],
        json!(["agmi", "recover", "triage"])
    );

    // Missing-arg parser errors preserve subcommand `--help` while keeping `init`/`identity` contracts.
    for (raw, cfg, expected) in [
        (
            vec!["agmi", "lane", "show"],
            None,
            json!(["agmi", "lane", "show", "--help"]),
        ),
        (
            vec!["agmi", "guidance", "show"],
            None,
            json!(["agmi", "guidance", "show", "--help"]),
        ),
        (
            vec!["agmi", "--config", "/tmp/c.toml", "lane", "show"],
            Some(Path::new("/tmp/c.toml")),
            json!(["agmi", "--config", "/tmp/c.toml", "lane", "show", "--help"]),
        ),
        (
            vec!["agmi", "--config", "/tmp/c.toml", "init", "--key-stdin"],
            Some(Path::new("/tmp/c.toml")),
            json!(["agmi", "--config", "/tmp/c.toml", "--help"]),
        ),
        (
            vec![
                "agmi",
                "--config",
                "/tmp/c.toml",
                "identity",
                "create",
                "--label",
                "fixture",
                "--max-pow-bits",
                "private-marker",
            ],
            Some(Path::new("/tmp/c.toml")),
            json!(["agmi", "--config", "/tmp/c.toml", "--help"]),
        ),
    ] {
        let os_args: Vec<OsString> = raw.into_iter().map(OsString::from).collect();
        let err = crate::Cli::command()
            .try_get_matches_from(&os_args)
            .unwrap_err();
        let parsed = parser(&err, cfg, &os_args);
        assert_eq!(parsed["next_actions"][0]["argv"], expected, "{parsed}");
        assert!(!parsed.to_string().contains("private-marker"));
    }
}

#[test]
fn wave5_r1_w5_07_current_work_outcome_unresolved_routes_identically_to_recover_triage() {
    let mut data = json!({
        "checked_at": 1_700_000_000_i64,
        "issues": ["current_work_outcome_unresolved"],
        "warnings": [],
        "intervention": {
            "status": "operator_action_required",
            "reason": "current_work_outcome_unresolved",
            "next_action": "inspect_operations",
            "controller": {"state": "running", "run_mode": "continuous", "ready": true, "owner": "managed"}
        },
        "work": {
            "answer": {
                "intervention": {
                    "status": "operator_action_required",
                    "reason": "current_work_outcome_unresolved",
                    "next_action": "inspect_operations"
                }
            }
        }
    });
    diagnostics(&mut data, None);
    let expected = json!(["agmi", "recover", "triage"]);
    assert_eq!(data["diagnostics"][0]["next_actions"][0]["argv"], expected);
    assert_eq!(data["work"]["answer"]["next_actions"][0]["argv"], expected);
    assert_eq!(data["next_actions"][0]["argv"], expected);
}

#[test]
fn w5a_lane_control_errors_distinguish_continuity_from_stale_token() {
    use agmi::store::LaneControlError;
    let conflict = execution(&anyhow::Error::new(LaneControlError::Conflict), None);
    assert_eq!(conflict["code"], "lane_control_conflict");
    assert!(
        conflict["next_actions"]
            .to_string()
            .contains("desired.control_token")
    );

    for (variant, expected_code) in [
        (LaneControlError::MissingState, "lane_control_state_missing"),
        (LaneControlError::Continuity, "lane_control_continuity"),
    ] {
        let rendered = execution(&anyhow::Error::new(variant), None);
        assert_eq!(rendered["code"], expected_code);
        let text = rendered["next_actions"].to_string();
        assert!(
            !text.contains("desired.control_token"),
            "{expected_code} must not recommend lane token reread: {text}"
        );
        assert!(
            text.contains("Preserve all journal, WAL and lock files"),
            "{text}"
        );
        assert!(
            text.contains("verify externally all writers stopped"),
            "{text}"
        );
        assert!(text.contains("rebind"), "{text}");
    }
}

#[test]
fn w5a_status_brief_and_passive_runtime_revision_rendering() {
    let ui = super::ui::Ui::fixed(1_700_000_100);
    let data = json!({
        "initialized": true,
        "paused": false,
        "heartbeat_age_seconds": 4,
        "sampled_at": 1_700_000_100_i64,
        "operational": {"status": "clear"},
        "current_epoch": {"epoch": 214, "status": "answered"},
        "effective_runtime": {
            "revision": "abcdef0123456789abcdef0123456789",
            "reload_blocked": false
        },
        "components": {
            "controller": {"state": "ok"},
            "answer": {"state": "ok", "mode": "active"},
            "judge": {"state": "ok", "mode": "active"},
            "mine": {"state": "ok", "mode": "active"}
        },
        "work": {
            "answer": {
                "progress": "complete",
                "intent": {"effective_mode": "active"},
                "answerloop": {
                    "operation_id": 2594,
                    "operation_state": "confirmed",
                    "epoch": 214
                }
            },
            "judge": {
                "progress": "idle",
                "last_progress_at": 1_700_000_040_i64,
                "intent": {"effective_mode": "active"}
            },
            "mine": {
                "progress": "complete",
                "intent": {"effective_mode": "active"}
            }
        }
    });
    let full = render_human("status", &data, &ui);
    assert!(
        full.contains("Effective runtime revision: abcdef012345 · reload=ok."),
        "{full}"
    );
    let brief = render_human("status_brief", &data, &ui);
    assert!(brief.contains("Status: [clear] paused=false"), "{brief}");
    assert!(brief.contains("effective config abcdef012345"), "{brief}");
    assert!(brief.contains("op #2594 (confirmed, epoch 214)"), "{brief}");
    assert!(brief.contains("last progress 1m ago"), "{brief}");
    assert!(brief.lines().count() <= 8, "{brief}");
}

#[test]
fn w5a_health_summary_unmanaged_controller_and_no_false_warmup_masking() {
    let ui = super::ui::Ui::fixed(1_700_000_100);
    let summary = json!({
        "healthy": false,
        "attention_required": true,
        "sampled_at": 1_700_000_100_i64,
        "current_epoch": {"epoch": 214, "status": "answered"},
        "controller": {
            "state": "unknown",
            "component_state": "ok",
            "process_reason": "unmanaged_installation",
            "runtime_revision": "11223344556677889900",
            "heartbeat_age_seconds": 3,
            "state_free_mib": 5000,
            "reload_blocked": false
        },
        "participation": {
            "status": "blocked",
            "hosted_identity": "verified",
            "lanes": {
                "answer": {"state": "ok", "progress": "complete", "intervention": "automatic_recovery", "next_at": 1_700_000_125_i64},
                "judge": {"state": "unknown", "progress": "undetermined"},
                "mine": {"state": "ok", "progress": "complete"}
            }
        },
        "historical_reconciliation": {"status": "clear", "unresolved_effects": 0, "unresolved_model_attempts": 0, "background_remote_work": 0},
        "operator_decision": {"action": "review", "scope": "judge", "reason": "work_evidence_unavailable"},
        "issues": ["work_evidence_unavailable"],
        "warnings": [],
        "next_actions": []
    });
    let rendered = render_human("health_summary", &summary, &ui);
    assert!(
        rendered.starts_with("Decision: REVIEW · judge · work_evidence_unavailable · epoch 214"),
        "{rendered}"
    );
    assert!(
        rendered.contains("unmanaged installation · process unverified · heartbeat 3s ago"),
        "{rendered}"
    );
    assert!(
        rendered.contains("· effective config 112233445566"),
        "{rendered}"
    );
    assert!(!rendered.contains("warming up"), "{rendered}");
    assert!(!rendered.contains("no operator action"), "{rendered}");
}

#[test]
fn w5d_health_summary_unmanaged_upstream_stale_evidence_local_faults_and_continuity() {
    let ui = super::ui::Ui::fixed(1_700_000_100);

    // 1. Exact E214 issue pair on unmanaged host with fresh heartbeat: honest stale evidence, never Local/lane blocker.
    let e214_stale = json!({
        "healthy": false,
        "attention_required": true,
        "sampled_at": 1_700_000_100_i64,
        "current_epoch": {"epoch": 214, "status": "answered"},
        "controller": {
            "state": "unknown",
            "component_state": "ok",
            "process_reason": "unmanaged_installation",
            "heartbeat_age_seconds": 4,
            "state_free_mib": 9000,
            "reload_blocked": false
        },
        "participation": {
            "status": "blocked",
            "hosted_identity": "verified",
            "lanes": {
                "answer": {"state": "unknown", "progress": "working"},
                "judge": {"state": "unknown", "progress": "working"},
                "mine": {"state": "unknown", "progress": "working"}
            }
        },
        "historical_reconciliation": {"status": "clear", "unresolved_effects": 0, "unresolved_model_attempts": 0, "background_remote_work": 0},
        "issues": ["challenge_observation_stale", "work_evidence_unavailable"],
        "warnings": [],
        "next_actions": []
    });
    let mut stale_case = e214_stale.clone();
    stale_case["operator_decision"] = json!({"action": "review", "scope": "participation", "reason": "challenge_observation_stale"});
    let stale_out = render_human("health_summary", &stale_case, &ui);
    assert!(
        stale_out.starts_with(
            "Decision: REVIEW · participation · challenge_observation_stale · epoch 214"
        ),
        "{stale_out}"
    );
    assert!(!stale_out.contains("Local/lane blocker"), "{stale_out}");
    assert!(!stale_out.contains("Local fault"), "{stale_out}");
    assert!(!stale_out.contains("no operator action"), "{stale_out}");

    let mut unmanaged_outage = e214_stale.clone();
    unmanaged_outage["issues"] = json!([
        "api_dependency_unavailable",
        "shared_server_restriction",
        "admission_blocked",
        "challenge_observation_stale"
    ]);
    unmanaged_outage["components"] = json!({
        "answer": {"state": "blocked", "reasons": ["shared_server_restriction", "admission_blocked"]},
        "judge": {"state": "blocked", "reasons": ["api_dependency_unavailable", "admission_blocked"]},
        "mine": {"state": "degraded", "reasons": ["api_dependency_unavailable"]}
    });
    unmanaged_outage["participation"]["lanes"]["answer"] = json!({
        "state": "blocked",
        "progress": "waiting",
        "intervention": "automatic_recovery",
        "reason": "shared_server_restriction"
    });
    unmanaged_outage["operator_decision"] =
        json!({"action": "wait", "scope": "answer", "reason": "shared_server_restriction"});
    let outage_out = render_human("health_summary", &unmanaged_outage, &ui);
    assert!(
        outage_out.starts_with("Decision: WAIT · answer · shared_server_restriction · epoch 214"),
        "{outage_out}"
    );
    assert!(!outage_out.contains("Local/lane blocker"), "{outage_out}");
    assert!(
        !outage_out.contains("automatic retry active"),
        "{outage_out}"
    );

    let mut mixed_local = unmanaged_outage.clone();
    mixed_local["participation"]["lanes"]["judge"] = json!({
        "state": "degraded",
        "progress": "blocked",
        "intervention": "operator_required",
        "reason": "read_authentication_failed"
    });
    mixed_local["operator_decision"] =
        json!({"action": "act", "scope": "judge", "reason": "read_authentication_failed"});
    let mixed_out = render_human("health_summary", &mixed_local, &ui);
    assert!(
        mixed_out.starts_with("Decision: ACT · judge · read_authentication_failed · epoch 214"),
        "{mixed_out}"
    );

    let mut dead_ctrl = e214_stale.clone();
    dead_ctrl["controller"]["component_state"] = json!("degraded");
    dead_ctrl["operator_decision"] =
        json!({"action": "act", "scope": "controller", "reason": "controller_degraded"});
    let dead_out = render_human("health_summary", &dead_ctrl, &ui);
    assert!(
        dead_out.starts_with("Decision: ACT · controller · controller_degraded · epoch 214"),
        "{dead_out}"
    );

    let mut continuity = e214_stale.clone();
    continuity["controller"]["component_state"] = json!("unknown");
    continuity["issues"] = json!(["lane_control_state_missing"]);
    continuity["operator_decision"] =
        json!({"action": "act", "scope": "controller", "reason": "lane_control_state_missing"});
    let cont_out = render_human("health_summary", &continuity, &ui);
    assert!(
        cont_out.starts_with("Decision: ACT · controller · lane_control_state_missing · epoch 214"),
        "{cont_out}"
    );

    // 6. W5D-01 + W5D-02: Real `health::summary_report` projection on a one-shot (`run_mode: "once"`)
    //    controller with `model_running` while `components.answer` is blocked by `shared_server_restriction`:
    //    MUST NOT advertise "automatic retry active" and MUST propagate `components.*.reasons` through summary_report!
    let oneshot_full = json!({
        "healthy": false,
        "attention_required": true,
        "checked_at": 1_700_000_100_i64,
        "heartbeat_age_seconds": 3,
        "reload_blocked": false,
        "hosted_identity": {"status": "ok"},
        "process_observation": {"state": "observed_match", "reason": "matched_unmanaged_writer"},
        "intervention": {
            "controller": {
                "state": "running",
                "owner": "foreground",
                "run_mode": "once",
                "ready": true
            }
        },
        "components": {
            "controller": {"state": "ok", "reasons": []},
            "answer": {"mode": "active", "state": "blocked", "reasons": ["shared_server_restriction", "admission_blocked"]},
            "judge": {"mode": "active", "state": "ok", "reasons": []},
            "mine": {"mode": "active", "state": "ok", "reasons": []}
        },
        "work": {
            "answer": {
                "progress": "working",
                "intervention": {"status": "none_required", "reason": "model_running"}
            },
            "judge": {"progress": "ok"},
            "mine": {"progress": "ok"}
        },
        "issues": ["shared_server_restriction", "admission_blocked"],
        "warnings": [],
        "next_actions": []
    });
    let mut oneshot_summary = agmi::health::summary_report(&oneshot_full);
    oneshot_summary["operator_decision"] =
        json!({"action": "review", "scope": "answer", "reason": "shared_server_restriction"});
    let oneshot_out = render_human("health_summary", &oneshot_summary, &ui);
    assert!(
        oneshot_out.contains("shared_server_restriction")
            && oneshot_out.contains("foreground, once")
            && !oneshot_out.contains("automatic retry active"),
        "{oneshot_out}"
    );
    let mut unknown_mode_full = oneshot_full;
    unknown_mode_full["intervention"]["controller"]["run_mode"] = json!("unknown");
    let mut unknown_mode_summary = agmi::health::summary_report(&unknown_mode_full);
    unknown_mode_summary["operator_decision"] =
        json!({"action": "review", "scope": "answer", "reason": "shared_server_restriction"});
    let unknown_mode_out = render_human("health_summary", &unknown_mode_summary, &ui);
    assert!(
        unknown_mode_out.contains("shared_server_restriction")
            && unknown_mode_out.contains("foreground, unknown")
            && !unknown_mode_out.contains("automatic retry active"),
        "{unknown_mode_out}"
    );

    // 7. W5D-03 + W5D-04: Unmanaged host with identity HTTP 503 (`controller.state="unknown"`,
    //    `components.controller.state="unknown"`, `component_reasons=["hosted_identity_unavailable"]`)
    //    AND cold-start `challenge_unobserved` + `answer_evidence_unavailable`:
    //    renders upstream degradation, never Local fault; bare `answer_evidence_unavailable` stays fail-closed!
    let identity_503_full = json!({
        "healthy": false,
        "attention_required": true,
        "checked_at": 1_700_000_100_i64,
        "heartbeat_age_seconds": 3,
        "reload_blocked": false,
        "hosted_identity": {"status": "unavailable"},
        "process_observation": {"state": "unavailable", "reason": "unmanaged_installation"},
        "intervention": {
            "controller": {
                "state": "unknown",
                "owner": "unknown",
                "run_mode": "continuous"
            }
        },
        "components": {
            "controller": {"state": "unknown", "reasons": ["hosted_identity_unavailable"]},
            "answer": {"mode": "active", "state": "unknown", "reasons": ["challenge_unobserved", "answer_evidence_unavailable"]},
            "judge": {"mode": "active", "state": "unknown", "reasons": ["work_evidence_unavailable"]},
            "mine": {"mode": "active", "state": "unknown", "reasons": ["work_evidence_unavailable"]}
        },
        "work": {
            "answer": {"progress": "working"},
            "judge": {"progress": "working"},
            "mine": {"progress": "working"}
        },
        "issues": ["hosted_identity_unavailable", "challenge_unobserved", "answer_evidence_unavailable", "work_evidence_unavailable"],
        "warnings": [],
        "next_actions": []
    });
    let mut id503_summary = agmi::health::summary_report(&identity_503_full);
    id503_summary["operator_decision"] =
        json!({"action": "review", "scope": "controller", "reason": "hosted_identity_unavailable"});
    let id503_out = render_human("health_summary", &id503_summary, &ui);
    assert!(
        id503_out.contains("hosted_identity_unavailable")
            && !id503_out.contains("Local fault")
            && !id503_out.contains("Local/lane blocker"),
        "{id503_out}"
    );
    let mut cold_stale = e214_stale.clone();
    cold_stale["issues"] = json!(["challenge_unobserved", "answer_evidence_unavailable"]);
    cold_stale["operator_decision"] =
        json!({"action": "review", "scope": "answer", "reason": "challenge_unobserved"});
    let cold_out = render_human("health_summary", &cold_stale, &ui);
    assert!(
        cold_out.starts_with("Decision: REVIEW · answer · challenge_unobserved · epoch 214")
            && !cold_out.contains("Local/lane blocker"),
        "{cold_out}"
    );
    let mut bare_ans = e214_stale;
    bare_ans["issues"] = json!(["answer_evidence_unavailable"]);
    bare_ans["operator_decision"] =
        json!({"action": "act", "scope": "answer", "reason": "answer_evidence_unavailable"});
    let bare_out = render_human("health_summary", &bare_ans, &ui);
    assert!(
        bare_out.starts_with("Decision: ACT · answer · answer_evidence_unavailable · epoch 214"),
        "{bare_out}"
    );
}

#[test]
fn profile_and_doctor_human_output_surfaces_pending_switch_and_credential_custody() {
    let ui = super::ui::Ui::fixed(1_700_000_100);
    let list = json!({
        "active_profile": "default",
        "selection_generation": 2,
        "managed_selection_enabled": true,
        "pending_switch": {
            "phase": "draining",
            "source": "default",
            "target": "secondary",
            "cancelled": false
        },
        "profiles": [{
            "name": "default",
            "active": true,
            "account": "poa1test",
            "paused": false,
            "journal_state": "present",
            "control_generation": 7,
            "config_path": "/home/u/.config/agmi/config.toml"
        }]
    });
    let list_out = render_human("profile_list", &list, &ui);
    assert!(list_out.contains("managed_selection=enabled"), "{list_out}");
    assert!(
        list_out.contains(
            "Pending switch: phase=draining source=default target=secondary cancelled=false"
        ),
        "{list_out}"
    );
    assert!(list_out.contains("control_generation=7"), "{list_out}");

    let show = json!({
        "name": "default",
        "active": true,
        "selection_generation": 2,
        "managed_selection_enabled": true,
        "config_path": "/home/u/.config/agmi/config.toml",
        "account": "poa1test",
        "journal_state": "present",
        "journal_initialized": true,
        "paused": false,
        "control_generation": 7,
        "pending_switch": {
            "phase": "draining",
            "source": "default",
            "target": "secondary",
            "cancelled": false
        }
    });
    let show_out = render_human("profile_show", &show, &ui);
    assert!(show_out.contains("managed_selection=enabled"), "{show_out}");
    assert!(show_out.contains("control_generation: 7"), "{show_out}");
    assert!(
        show_out.contains(
            "pending_switch: phase=draining source=default target=secondary cancelled=false"
        ),
        "{show_out}"
    );

    let doctor = json!({
        "sampled_at": 1_700_000_100_i64,
        "repair_requested": false,
        "repair_outcome": "not_requested",
        "credential_custody": {
            "status": "single_uid_fence_only",
            "private_file_verified": true,
            "active_native_harnesses": ["omp"],
            "note": "active native harness children inherit this OS UID"
        },
        "intervention": {"unattended": true}
    });
    let doc_default = render_human("doctor", &doctor, &ui);
    assert!(
        doc_default.contains(
            "Credential custody: single_uid_fence_only · private_file=verified · active_native=omp (same OS UID)"
        ),
        "{doc_default}"
    );
    let doc_verbose = render_human("doctor_verbose", &doctor, &ui);
    assert!(
        doc_verbose.contains("active native harness children inherit this OS UID"),
        "{doc_verbose}"
    );
}
