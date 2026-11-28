#[test]
fn prerequisite_actions_progress_without_repeating_the_failed_status_check() {
    for (code, command) in [
        ("config_missing", ["init", "--help"]),
        ("config_location_unavailable", ["init", "--help"]),
        ("config_invalid", ["config", "check"]),
    ] {
        let mut report = crate::health_prerequisite(code);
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

use super::human::{print_actions, render_wait, sanitized_step};
use super::*;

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
            .is_some_and(|message| message.contains("does not verify identity"))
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
    let unknown = render_wait(&Value::Null);
    assert!(unknown.contains("unknown"));
    assert!(!unknown.contains("null"));
    assert!(!unknown.contains("timestamp"));
    assert!(render_wait(&json!(1_700_000_000)).contains("1700000000"));
    print_actions(&json!([
        {"kind":"wait","until":null},
        {"kind":"wait","until":1_700_000_000}
    ]));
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
