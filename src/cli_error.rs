//! Sanitized CLI presentation. Never render untyped error chains or parser values.
use anyhow::Error;
use clap::{
    CommandFactory,
    error::{ContextKind, ContextValue, ErrorKind},
};
use serde_json::{Value, json};
use std::{borrow::Cow, path::Path};

#[derive(Debug)]
pub(crate) struct BoundaryError(pub &'static str, pub &'static str);
impl std::fmt::Display for BoundaryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.1)
    }
}
impl std::error::Error for BoundaryError {}

pub(crate) fn action(config: Option<&Path>, command: &[&str], authorization: bool) -> Value {
    let mut argv = vec!["agmi".to_owned()];
    if let Some(path) = config {
        let resolved = std::path::absolute(path);
        let Some(path) = resolved.as_ref().ok().and_then(|path| path.to_str()) else {
            return json!({"kind":"instruction","authorization_required":false,
                "message":"Select the same configuration with an absolute UTF-8 --config path before continuing."});
        };
        argv.extend(["--config".into(), path.to_owned()]);
    }
    argv.extend(command.iter().map(|part| (*part).to_owned()));
    let disposition = if command.starts_with(&["doctor", "--repair"]) {
        "repair"
    } else if authorization {
        "change_intent"
    } else {
        "inspect"
    };
    json!({"kind":"command","argv":argv,"authorization_required":authorization,"disposition":disposition})
}
/// Render one argv element with POSIX single-quote escaping when needed.
fn shell_quote(argument: &str) -> Cow<'_, str> {
    if !argument.is_empty()
        && argument
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'))
    {
        return Cow::Borrowed(argument);
    }
    Cow::Owned(format!("'{}'", argument.replace('\'', "'\\''")))
}

/// Render an argv array as a readable POSIX command line.
pub(super) fn render_argv(argv: &Value) -> String {
    let Some(parts) = argv.as_array() else {
        return "Inspect local evidence".to_owned();
    };
    let mut rendered = String::new();
    for part in parts.iter().filter_map(Value::as_str) {
        if !rendered.is_empty() {
            rendered.push(' ');
        }
        rendered.push_str(&shell_quote(part));
    }
    rendered
}

/// A generated action carries a compare-and-swap token when it resumes a lane
/// with `--expected-control <token>`. Human diagnostics must never print the
/// token; they point at `lane show` instead. JSON keeps the exact action.
pub(super) fn token_lane(argv: &Value) -> Option<&str> {
    let parts = argv.as_array()?;
    if !parts.iter().any(|part| part == "--expected-control") {
        return None;
    }
    let position = parts.iter().position(|part| part == "lane")?;
    if !matches!(parts.get(position + 1)?.as_str(), Some("pause" | "resume")) {
        return None;
    }
    let lane = parts.get(position + 2)?.as_str()?;
    agmi::capability::LaneId::NAMES
        .contains(&lane)
        .then_some(lane)
}

fn recognized_epoch_subcommand(args: &[std::ffi::OsString]) -> bool {
    let mut skip_next = false;
    for arg in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        let Some(text) = arg.to_str() else {
            continue;
        };
        if text == "--" {
            break;
        }
        if text == "--config" {
            skip_next = true;
            continue;
        }
        if text.starts_with('-') {
            continue;
        }
        return text == "epoch";
    }
    false
}

pub(crate) fn parser(
    error: &clap::Error,
    config: Option<&Path>,
    args: &[std::ffi::OsString],
) -> Value {
    fn fields(command: &clap::Command, names: &mut Vec<String>) {
        for arg in command.get_arguments() {
            if let Some(long) = arg.get_long() {
                names.push(format!("--{long}"));
            } else {
                names.push(format!("<{}>", arg.get_id().as_str().to_uppercase()));
            }
        }
        for child in command.get_subcommands() {
            fields(child, names);
        }
    }
    let mut known = Vec::new();
    fields(&super::Cli::command(), &mut known);
    known.sort();
    known.dedup();
    let supplied = match error.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(value)) => vec![value.as_str()],
        Some(ContextValue::Strings(values)) => values.iter().map(String::as_str).collect(),
        _ => Vec::new(),
    };
    let fields: Vec<_> = known
        .into_iter()
        .filter(|field| {
            supplied.iter().any(|value| {
                value
                    .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '|'))
                    .any(|part| part == field.trim_matches(['<', '>']))
            })
        })
        .collect();
    let reason = match error.kind() {
        ErrorKind::MissingRequiredArgument => "missing_required_fields",
        ErrorKind::MissingSubcommand => "missing_subcommand",
        ErrorKind::ArgumentConflict => "conflicting_fields",
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => "invalid_field_value",
        _ => "invalid_arguments",
    };
    let help_action = if recognized_epoch_subcommand(args) {
        action(config, &["epoch", "--help"], false)
    } else {
        action(config, &["--help"], false)
    };
    json!({"code":"invalid_arguments","message":"Invalid command arguments.",
        "details":{"reason":reason,"fields":fields,
            "missing_fields":if error.kind() == ErrorKind::MissingRequiredArgument { fields.clone() } else { Vec::new() }},
        "next_actions":[help_action]})
}

pub(crate) fn execution(error: &Error, config: Option<&Path>) -> Value {
    if let Some(reason) = error.downcast_ref::<agmi::protocol::reports::FailureReason>() {
        return json!({
            "code":"epoch_report_unavailable",
            "message":"Public report evidence is unavailable for this authority; no journal outcomes were changed.",
            "details":{"reason":reason.code()},
            "next_actions":[
                action(config, &["epoch", "--help"], false),
                action(config, &["config", "check"], false)
            ]
        });
    }
    if let Some(error) = error.downcast_ref::<agmi::store::LaneControlError>() {
        return json!({
            "code":error.code(),"message":error.message(),"details":{},
            "next_actions":[
                action(config, &["lane", "--help"], false),
                {"kind":"instruction","authorization_required":false,
                 "message":"Reread lane show for the selected lane before retrying with its current desired.control_token. Preserve dispatch uncertainty; neither resume nor a fence acknowledgement authorizes replay."}
            ]
        });
    }
    if let Some(error) = error.downcast_ref::<agmi::store::migration::MigrationError>() {
        return json!({
            "code":error.code(),"message":error.message(),"details":{},
            "next_actions":[action(config, &["config", "migrate", "--help"], false)]
        });
    }
    if let Some(diagnostic) = error.downcast_ref::<agmi::config::ConfigDiagnostic>() {
        if error
            .downcast_ref::<agmi::lifecycle::LifecycleError>()
            .is_some_and(|error| error.code == "initialization_invalid")
        {
            return json!({
                "code":"initialization_invalid",
                "message":diagnostic.to_string(),
                "details":diagnostic,
                "next_actions":[
                    action(config, &["init", "--help"], false),
                    action(config, &["config", "schema"], false),
                    {"kind":"instruction","authorization_required":true,
                     "message":"Correct the reported initialization field in the init arguments or network profile, then repeat init. No identity verification was requested and no onboarding files were written; preserve any existing credentials and journal state."}
                ]
            });
        }
        let mut actions = vec![action(
            config,
            if diagnostic.is_missing() {
                &["init", "--help"]
            } else {
                &["config", "schema"]
            },
            false,
        )];
        if let Some((kind, layer)) = diagnostic.guidance_selector() {
            actions = vec![
                action(config, &["config", "show"], false),
                json!({"kind":"instruction","authorization_required":true,
                    "message":"Repair the selected route's guidance file or configured path. Use a readable UTF-8 regular file of at most 64 KiB; core guidance must be nonempty. Do not disable the route or replace core instructions merely to bypass validation."}),
                action(
                    config,
                    &[
                        "guidance",
                        "set",
                        "--kind",
                        kind.as_str(),
                        "--layer",
                        layer,
                        "--help",
                    ],
                    false,
                ),
            ];
        } else {
            actions.push(json!({"kind":"instruction","authorization_required":true,
                "message":"Inspect the selected configuration locally and repair the reported field, file format or file access. Use the schema for supported names, types and values; preserve account identity, credentials and journal state. Run config check after repair."}));
        }
        return json!({
            "code":if diagnostic.is_missing() { "config_missing" } else { "config_invalid" },
            "message":diagnostic.to_string(),
            "details":diagnostic,
            "next_actions":actions
        });
    }
    if error.is::<agmi::store::RoutingProfileError>() {
        return json!({
            "code":"api_routing_pending",
            "message":"API routing cannot change while unresolved or reusable work remains. Restore network.api from status.network_routing.bound_api; preserve the journal.",
            "details":{},
            "next_actions":[action(config, &["status"], false), action(config, &["operations", "list"], false)]
        });
    }
    if let Some(error) = error.downcast_ref::<agmi::store::RefusalRecoveryError>() {
        let message = match error.0 {
            "refusal_recovery_conflict" => {
                "Refusal preview changed. Preview this operation again before applying its new token."
            }
            "refusal_recovery_ineligible" => {
                "Retained evidence does not permit refusal retirement. Preserve the unknown operation; inspect its refusal preview."
            }
            _ => {
                "Refusal recovery requires an intact adopted journal. Preserve state and inspect recovery prerequisites."
            }
        };
        return json!({
            "code":error.0,"message":message,"details":{},
            "next_actions":[action(config, &["recover", "resolve", "--help"], false)]
        });
    }
    if let Some((code, message, details)) = agmi::registration::error_details(error) {
        return json!({
            "code":code,
            "message":message,
            "details":details,
            "next_actions":[
                action(config, &["identity", "status"], false),
                action(config, &["identity", "create", "--help"], false)
            ]
        });
    }
    let boundary = error.downcast_ref::<BoundaryError>();
    let lifecycle = error.downcast_ref::<agmi::lifecycle::LifecycleError>();
    let admin = agmi::admin::error_details(error);
    let code = boundary
        .map(|e| e.0)
        .or_else(|| lifecycle.map(|e| e.code))
        .or_else(|| admin.map(|(code, _)| code))
        .unwrap_or("operation_failed");
    // Only typed codes and static messages cross this boundary, never outer contexts.
    let message = boundary
        .map(|e| e.1)
        .or_else(|| lifecycle.map(|e| e.message))
        .or_else(|| {
            admin.map(|(code, message)| match code {
                "admin_busy" => "Configuration acquisition deadline reached or directory busy; lane control was not changed. Retry after inspecting the current lane token.",
                "admin_routing_runtime_active" => "Stop the controller before changing API routes; preserve its journal and pause state.",
                _ => message,
            })
        })
        .unwrap_or("Operation failed; inspect local prerequisites before retrying.");
    let command: &[&str] = match code {
        "registration_configuration_invalid" => &["identity", "create", "--help"],
        "admin_routing_runtime_active" => &["status"],
        "admin_busy" => &["lane", "--help"],
        "admin_revision_conflict"
        | "admin_io"
        | "admin_unsafe_file"
        | "admin_unsafe_target"
        | "admin_identity_immutable"
        | "admin_identity_unavailable"
        | "admin_guidance_missing"
        | "admin_migration_blocked" => &["config", "show"],
        "admin_config_missing" => &["init", "--help"],
        "admin_validation" | "admin_input_too_large" => &["config", "schema"],
        "configuration_exists"
        | "initialization_failed"
        | "credential_rotation_failed"
        | "service_config_unsupported" => &["config", "show"],
        "credential_input_unavailable"
        | "credential_input_interrupted"
        | "credential_format_invalid"
        | "identity_verification_prerequisite"
        | "credential_identity_unverified"
        | "credential_rejected"
        | "credential_access_forbidden"
        | "initialization_cancelled"
        | "identity_verification_backoff"
        | "identity_verification_unavailable" => &["init", "--help"],
        "invalid_release_digest" => &["install", "--help"],
        "releases_update_in_progress"
        | "releases_installer_busy"
        | "releases_references_unverifiable"
        | "releases_process_scan_unavailable" => &["releases", "list"],
        "update_deferred_active_answerloop" => &["status"],
        _ => &["health"],
    };
    let action_config = if matches!(
        code,
        "releases_update_in_progress"
            | "releases_installer_busy"
            | "releases_references_unverifiable"
            | "releases_process_scan_unavailable"
    ) {
        None
    } else {
        config
    };
    let mut value = json!({"code":code,"message":message,"details":{},"next_actions":[action(action_config, command, false)]});
    if let Some(details) = agmi::lifecycle::update_deferral_details(error) {
        value["details"] = details;
    }
    if let Some(details) = agmi::admin::revision_conflict_details(error) {
        if details["refresh"] == "guidance"
            && let (Some(kind @ ("answer" | "judge")), Some(layer @ ("core" | "user"))) =
                (details["kind"].as_str(), details["layer"].as_str())
        {
            value["next_actions"] = json!([action(
                config,
                &["guidance", "show", "--kind", kind, "--layer", layer],
                false,
            )]);
        }
        value["details"] = details;
    }
    if let Some(details) = agmi::lifecycle::verification_details(error) {
        value["details"] = details;
        if value["details"]["transient"] == true {
            value["next_actions"] = json!([{
                "kind":"instruction","authorization_required":true,
                "message":"Retry the command after any reported server minimum or local cooldown. You can reuse the existing API key file; do not rotate a key because of a transport or server error."
            }]);
        }
    }
    if code == "admin_routing_runtime_active" {
        value["next_actions"] = json!([
            action(config, &["status"], false),
            {"kind":"instruction","authorization_required":true,
             "message":"Stop the controller that owns this selected configuration before changing API routes. Do not stop a different account's service."},
            action(config, &["config", "show"], false)
        ]);
    }
    if code == "credential_rotation_requires_stop" {
        value["next_actions"] = json!([
            action(config, &["status"], false),
            {"kind":"instruction","authorization_required":true,
             "message":"Stop the controller that owns this selected configuration before retrying credential rotation. Do not stop a different account's service."}
        ]);
    }
    if code == "credential_rotation_requires_pause" {
        value["next_actions"] = json!([
            action(config, &["pause"], true),
            action(config, &["credentials", "rotate", "--help"], false)
        ]);
    }
    if matches!(
        code,
        "invalid_release_digest" | "service_config_unsupported"
    ) {
        value["details"] = json!({"stage":"preflight","staging":"not_started","activation":"not_started","service":"unknown"});
    }
    if code.starts_with("update_") {
        value["next_actions"] = json!([
            action(None, &["update", "--help"], false),
            action(None, &["service", "status"], false),
            {"kind":"instruction","authorization_required":false,
             "message":"Preserve the pinned update record, retained releases and user state. Inspect the reported operation before retrying; failure never authorizes an older-journal restore, stale-intent restart, work replay or uncertainty reset."}
        ]);
    }
    if code.starts_with("logs_") {
        value["next_actions"] = json!([
            action(config, &["logs"], false),
            action(config, &["doctor"], false),
            {"kind":"instruction","authorization_required":false,
             "message":"Following stopped; retained history may be incomplete. Inspect the journal and start a new follow explicitly; do not reset state to restart the cursor."}
        ]);
    }
    if let Some(error) = error.downcast_ref::<agmi::lifecycle::InstallerError>() {
        value["code"] = json!("installer_failed");
        value["message"] =
            json!("Installer did not complete; inspect installation before retrying.");
        value["details"] = error.evidence.clone();
        let reason = error.evidence["failure_code"].as_str().unwrap_or("unknown");
        let repair = match reason {
            "unsupported_platform" => "Use Linux with an available user-systemd manager.",
            "invalid_arguments" => {
                "Inspect install or update help and correct the requested arguments."
            }
            "missing_prerequisite" => {
                "Install the required Linux command dependencies before retrying."
            }
            "candidate_unavailable" => "Select an accessible regular executable release candidate.",
            "candidate_execution_unavailable" => {
                "Inspect candidate execute permissions and access, and use an executable TMPDIR and staging filesystem."
            }
            "digest_mismatch" => {
                "Recheck the candidate against an independently trusted SHA256 digest; do not execute an unverified candidate."
            }
            "installer_busy" => {
                "Inspect the current installer and lock ownership; do not remove a lock held by another installer."
            }
            "preparation_failed" => {
                "Inspect installation directory permissions and filesystem capacity."
            }
            "release_invalid" => "Select a verified release compatible with this host.",
            "configuration_invalid" => {
                "Repair the selected configuration before retrying installation."
            }
            "manager_context_mismatch" => {
                "Use the installation owner's normal HOME and user-systemd session; verify that the manager loads that home's .config/systemd/user directory."
            }
            "service_state_unavailable" => {
                "Inspect user-manager connectivity and wait for runtime/timer transitions to settle before retrying."
            }
            "insufficient_space" => {
                "Free unrelated filesystem capacity; never delete the journal, WAL, retained evidence or credentials."
            }
            "unit_invalid" => {
                "Inspect the user-service unit and overrides before changing installation state."
            }
            "stop_failed"
            | "bootstrap_recovery_failed"
            | "switch_failed"
            | "reload_failed"
            | "start_failed"
            | "service_failed" => {
                "Inspect the installed release, user-service state and unit overrides manually before any retry or rollback."
            }
            _ => {
                "Inspect installation and user-service state manually; the failure reason is unavailable. Do not infer that activation was rolled back."
            }
        };
        value["next_actions"] = json!([
            action(None, &["service", "status"], false),
            {"kind":"instruction","authorization_required":false,"message":repair},
            action(config, if reason == "configuration_invalid" { &["config", "check"] } else { &["install", "--help"] }, false)
        ]);
        if reason == "manager_context_mismatch" {
            value["next_actions"].as_array_mut().unwrap().remove(0);
        }
    }
    if code == "selected_replay_fence_required"
        || value["details"]["failure_code"] == "selected_replay_fence_required"
    {
        if code != "selected_replay_fence_required" {
            value["message"] = json!(
                "Cannot verify bound-job replay protection in the selected managed release. No service intent was changed."
            );
        }
        value["next_actions"] = json!([
            action(None, &["service", "status"], false),
            {"kind":"instruction","authorization_required":true,
             "message":"Roll forward to a digest-verified compatible release before starting or enabling the service or resolving hosted work. If leaving the old release selected, explicitly stop and disable it with the current CLI; existing activity and boot enablement are not changed automatically."},
            action(None, &["update", "--help"], false)
        ]);
    }
    value
}

pub(crate) fn diagnostics(data: &mut Value, config: Option<&Path>) {
    let mut codes: Vec<&str> = Vec::new();
    for code in [
        data.get("issues"),
        data.get("warnings"),
        data["operational"].get("issues"),
    ]
    .into_iter()
    .flatten()
    .flat_map(|value| value.as_array().into_iter().flatten())
    .filter_map(Value::as_str)
    {
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    for name in ["controller", "answer", "judge", "mine"] {
        let component = &data["components"][name];
        let relevant = !matches!(component["state"].as_str(), Some("ok") | Some("disabled"));
        if !relevant {
            continue;
        }
        for reason in component["reasons"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !codes.contains(&reason) {
                codes.push(reason);
            }
        }
    }
    let mut diagnostics: Vec<_> = codes.iter().map(|code| {
        let (command, authorization): (&[&str], bool) = match *code {
            "config_missing" | "config_location_unavailable" => (&["init", "--help"], false),
            "config_invalid" | "no_active_capabilities" | "reload_blocked" => (&["config", "check"], false),
            "participation_paused" => (&["resume"], true),
            "controller_stopped" | "controller_unobserved" | "controller_stale" => (&["status"], false),
            "pending_outcome_uncertain" | "dispatch_outcome_uncertain" | "pending_work_overdue" |
            "model_work_overdue" | "model_execution_unresolved" | "participation_risk_admitted" |
            "admission_blocked" => (&["operations", "list"], false),
            "challenge_unobserved" | "challenge_observation_stale" | "current_epoch_unanswered" |
            "answer_evidence_unavailable" | "work_evidence_unavailable" |
            "hosted_identity_unverified" | "hosted_identity_unobserved" |
            "hosted_identity_unavailable" | "hosted_identity_invalid_response" |
            "hosted_identity_legacy_unknown" | "hosted_identity_authentication_failed" => (&["reads"], false),
            "hosted_identity_mismatch" => (&["config", "show"], false),
            "not_initialized" => (&["run", "--help"], false),
            _ => (&["status"], false),
        };
        let mut actions = vec![action(config, command, authorization)];
        let instruction = match *code {
            "config_location_unavailable" => Some("Select the existing configuration with --config, or choose a private configuration path before initialization."),
            "not_initialized" => Some("A run invocation may perform real work, including with --once. Inspect controller ownership and configured modes before starting it."),
            "assignment_access_unverified" => Some("Inspect the recorded public assignment read and its deadline. This read does not use the account credential."),
            "local_evidence_unavailable" => Some("Inspect local state access and integrity without deleting, replacing or opening a second writer on the journal."),
            "state_disk_space_low" | "state_disk_headroom_low" | "state_disk_space_unavailable" =>
                Some("Inspect state filesystem capacity and access. Preserve the journal, WAL, retained evidence and credentials; do not delete state to free space."),
            "clock_regressed" => Some("Inspect host clock synchronization before trusting age or deadline evidence."),
            "identity_mismatch" => Some("Restore the configuration for this journal's existing identity. Do not replace its account or erase state."),
            "hosted_identity_authentication_failed" => Some("Hosted identity verification recorded an authentication rejection. Review the selected credential without exposing it; any replacement requires the existing paused/stopped same-identity checks. A later timeout does not clear the rejection."),
            "hosted_identity_mismatch" => Some("Hosted identity verification recorded a different identity. Review the bound account and network configuration; preserve the journal and do not replace identity or erase evidence to bypass the mismatch."),
            "hosted_identity_unavailable" | "hosted_identity_invalid_response" =>
                Some("Identity availability or response evidence is inconclusive, not a credential rejection. Follow a reported retry only when the controller has a retained automatic path; do not change credentials to bypass a timeout."),
            "hosted_identity_legacy_unknown" | "hosted_identity_unverified" =>
                Some("Legacy identity evidence does not establish the original failure or current verification. Doctor --repair can normalize an eligible legacy false flag while retaining uncertainty; it cannot verify identity or repair credentials."),
            "api_routing_mismatch" => Some("Restore the bound network.api profile shown by status. Routing changes require a stopped controller and no unresolved or reusable work; never erase evidence to bypass this boundary."),
            "model_execution_unresolved" => Some("Retained model uncertainty is risk evidence, not necessarily a current blocker. Inspect the affected lane before considering stopped-writer recover-model; never reset an unresolved network request."),
            "background_remote_work_retained" => Some("Retained remote outcomes remain risk and reconciliation evidence, not a current participation dependency. Background follow-up does not authorize replay, clear uncertainty or require increasing budgets."),
            "historical_outcome_uncertain" => Some("Historical uncertain operations from older closed epochs remain immutable in the ledger. Review with `agmi recover inspect --operation <id>` and acknowledge with `agmi recover ack --operation <id>` if triaged; acknowledgement never mutates state or permits replay."),
            "acknowledged_historical_uncertainty" => Some("Operator-acknowledged historical uncertain operations remain immutable in the ledger without permitting replay."),
            "settlement_window_closed" => Some("Confirmed transactions from closed epochs past the checkpoint settlement window stop indefinite receipt polling while remaining honestly recorded as 'confirmed' (never fabricated as 'final')."),
            "no_active_capabilities" => Some("Review model authentication, routes, guidance and desired capability modes before explicitly changing configuration."),
            _ => None,
        };
        if let Some(message) = instruction {
            actions.push(json!({"kind":"instruction","message":message,
                "authorization_required":*code == "identity_mismatch"}));
        }
        json!({"code":code,"next_actions":actions})
    }).collect();
    let checked_at = data["checked_at"].as_i64().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    });
    let managed = data["intervention"]["controller"]["owner"] == "managed";
    let controller = &data["intervention"]["controller"];
    let continuous = controller["state"] == "running"
        && controller["run_mode"] == "continuous"
        && controller["ready"] == true;
    for lane in agmi::capability::LaneId::NAMES {
        let detail = &data["work"][lane];
        if !detail.is_object() {
            continue;
        }
        let show_hint = detail["intervention"]["next_action"] == "review_model_configuration"
            && detail["model"]["current_route"] == true
            && detail["model"]["state"] == "prelaunch_failed"
            && detail["model"]["failure_category"] == "native_api_unsupported"
            && data["effective_capabilities"][lane]["model"]["harness"] == "openclaw";
        let detail = &mut data["work"][lane];
        detail["next_actions"] = intervention_actions(
            &detail["intervention"],
            &diagnostics,
            config,
            checked_at,
            managed,
            continuous,
        );
        if show_hint {
            detail["next_actions"]
                .as_array_mut()
                .expect("intervention actions array")
                .insert(0, openclaw_setup_instruction());
        }
        if detail["background_recovery"]["count"].as_u64().unwrap_or(0) > 0 {
            detail["background_recovery"]["next_actions"] = json!([
                action(config, &["operations", "list"], false),
                action(config, &["reads"], false),
            ]);
        }
    }
    for lane in agmi::capability::LaneId::NAMES {
        let control = &data["lane_controls"][lane];
        if control["desired"]["paused"] == true {
            let mut actions = vec![action(config, &["lane", "show", lane], false)];
            if let Some(token) = control["desired"]["control_token"].as_str() {
                actions.push(action(
                    config,
                    &["lane", "resume", lane, "--expected-control", token],
                    true,
                ));
                actions.push(json!({"kind":"instruction","authorization_required":false,
                    "message":"Removes only this lane override; reread token on conflict. Global pause, config, and admission stay independent; no retry authority is created."}));
            }
            if let Some(existing) = data["work"][lane]["next_actions"].as_array_mut() {
                existing.retain(|step| {
                    !step["argv"]
                        .as_array()
                        .and_then(|parts| parts.last())
                        .is_some_and(|word| word == "resume")
                });
                for step in actions {
                    if !existing.contains(&step) {
                        existing.push(step);
                    }
                }
            }
        }
    }
    // Shared inspection prerequisites take precedence over mutation and waiting.
    let gated = inspection_gate(data).is_some();
    if gated {
        for lane in agmi::capability::LaneId::NAMES {
            if let Some(actions) = data["work"][lane]["next_actions"].as_array_mut() {
                actions.retain(|step| !contradicts_inspection_gate(step));
            }
        }
        for diagnostic in &mut diagnostics {
            if let Some(actions) = diagnostic["next_actions"].as_array_mut() {
                actions.retain(|step| !contradicts_inspection_gate(step));
            }
        }
    }
    let mut actions = intervention_actions(
        &data["intervention"],
        &diagnostics,
        config,
        checked_at,
        managed,
        continuous,
    )
    .as_array()
    .cloned()
    .unwrap_or_default();
    if data["intervention"]["reason"] == "lane_paused"
        && data["intervention"]["next_action"] == "resume"
    {
        actions = if let Some(lane) = data["intervention"]["owner"].as_str().filter(|lane| {
            agmi::capability::LaneId::NAMES.contains(lane)
                && data["lane_controls"][*lane]["desired"]["paused"] == true
        }) {
            data["work"][lane]["next_actions"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| vec![action(config, &["lane", "show", lane], false)])
        } else {
            vec![action(config, &["lane", "--help"], false)]
        };
    }
    if data["repair_requested"] == false
        && !gated
        && data["repairs"]["eligible"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    {
        actions.push(action(config, &["doctor", "--repair"], true));
    }
    if ["eligible", "ineligible", "applied", "skipped"]
        .iter()
        .any(|key| {
            data["repairs"][*key]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["kind"] == "identity"))
        })
    {
        actions.push(json!({"kind":"instruction","authorization_required":false,
            "message":"Identity repair is local legacy-evidence normalization only. It retains legacy uncertainty and recorded rejection; it does not verify identity, replace credentials, change read retries or authorize work."}));
    }
    if let Some(existing) = data["next_actions"].as_array().cloned() {
        for step in &existing {
            if gated && contradicts_inspection_gate(step) {
                continue;
            }
            if !actions.contains(step) {
                actions.push(step.clone());
            }
        }
    }
    if gated {
        actions.retain(|step| !contradicts_inspection_gate(step));
    }
    for step in actions.iter_mut().chain(
        diagnostics
            .iter_mut()
            .flat_map(|row| row["next_actions"].as_array_mut().into_iter().flatten()),
    ) {
        set_action_disposition(step);
    }
    for lane in agmi::capability::LaneId::NAMES {
        if let Some(actions) = data["work"][lane]["next_actions"].as_array_mut() {
            actions.iter_mut().for_each(set_action_disposition);
        }
    }
    data["next_actions"] = json!(actions);
    data["diagnostics"] = Value::Array(diagnostics);
}

pub(super) fn set_action_disposition(action: &mut Value) {
    if action.get("disposition").is_none() {
        action["disposition"] = json!(match action["kind"].as_str() {
            Some("wait") => "wait",
            _ if action["authorization_required"] == true => "change_intent",
            _ => "inspect",
        });
    }
}

fn openclaw_setup_instruction() -> Value {
    json!({"kind":"instruction","authorization_required":false,
        "message":"Check the service's Node.js and OpenClaw installation before retrying. agmi requires a compatible Gateway SDK, not a fixed version."})
}

pub(super) fn inspection_gate(data: &Value) -> Option<&'static str> {
    if data["intervention"]["next_action"] == "inspect_state_filesystem"
        || data["components"]["controller"]["reasons"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|reason| {
                matches!(
                    reason.as_str(),
                    Some("state_disk_space_low" | "state_disk_space_unavailable")
                )
            })
    {
        Some("inspect filesystem first")
    } else if data["intervention"]["next_action"] == "inspect_repair_failure" {
        Some("inspect repair failure first")
    } else {
        None
    }
}

pub(super) fn contradicts_inspection_gate(step: &Value) -> bool {
    if step["authorization_required"] == true || step["kind"].as_str() == Some("wait") {
        return true;
    }
    if step["kind"].as_str() == Some("instruction") {
        return step["message"].as_str().is_some_and(|message| {
            message.contains("automatic path; wait for fresh local evidence")
        });
    }
    if step["kind"].as_str() != Some("command") {
        return false;
    }
    let Some(parts) = step["argv"].as_array() else {
        return false;
    };
    parts.iter().any(|part| {
        matches!(
            part.as_str(),
            Some("--expected-control" | "resume" | "recover-model" | "run" | "--repair")
        )
    })
}

fn intervention_actions(
    detail: &Value,
    diagnostics: &[Value],
    config: Option<&Path>,
    checked_at: i64,
    managed: bool,
    continuous: bool,
) -> Value {
    let mut actions = Vec::new();
    match detail["status"].as_str() {
        Some("none_required") => return json!([]),
        Some("automatic_recovery") if !continuous => {
            actions.push(action(config, &["status"], false));
            actions.push(json!({"kind":"instruction","authorization_required":false,
                "message":"A local path is recorded, but a continuing controller was not verified. Inspect current ownership before relying on automatic recovery."}));
        }
        Some("automatic_recovery") => {
            if let Some(deadline) = detail["next_at"].as_i64().filter(|at| *at > checked_at) {
                actions.push(
                    json!({"kind":"wait","until":deadline,"clock":"unix_seconds",
                    "disposition":"wait","authorization_required":false,
                    "evidence":"reported_local_deadline_not_a_success_guarantee"}),
                );
            }
            let message = if detail["resolution"] == "polling_not_guaranteed" {
                "Only re-observation is scheduled. The original outcome remains unknown; do not replay it."
            } else {
                "The configured controller has an automatic path; wait for fresh local evidence. Retry eligibility and upstream success are not guaranteed. Do not replay writes or change policy merely to bypass the wait."
            };
            actions.push(
                json!({"kind":"instruction","authorization_required":false,"message":message}),
            );
            actions.push(action(config, &["health"], false));
        }
        _ => {
            if detail["next_action"] == "inspect_local_evidence"
                && let Some(actions) = diagnostics
                    .iter()
                    .find(|diagnostic| diagnostic["code"] == detail["reason"])
                    .and_then(|diagnostic| diagnostic["next_actions"].as_array())
            {
                return Value::Array(actions.clone());
            }
            if detail["next_action"].as_str() == Some("inspect_state_filesystem") {
                actions.push(json!({"kind":"instruction","authorization_required":false,
                    "message":"Inspect state filesystem capacity and access. Preserve the journal, WAL, retained evidence and credentials; do not delete state to free space."}));
                actions.push(action(config, &["status"], false));
                return json!(actions);
            }
            if detail["next_action"] == "inspect_model_workspace" {
                actions.push(json!({"kind":"instruction","authorization_required":false,
                    "message":"Inspect the controller's model temporary directory, its parent filesystem capacity, quota and permissions. A local workspace failure is not a model-provider or account-credential rejection. Preserve the journal, WAL, credentials and unknown outcomes. Doctor --repair does not repair model workspaces. A service restart can recreate a deleted private temporary namespace, but stops active model calls; assess in-flight work before explicitly restarting. Do not delete active service directories or reset model attempts."}));
                actions.push(action(config, &["operations", "list"], false));
                if managed {
                    actions.push(action(None, &["service", "status"], false));
                } else {
                    actions.push(action(config, &["status"], false));
                }
                return json!(actions);
            }
            if detail["next_action"] == "start_controller"
                || detail["next_action"] == "inspect_managed_service"
            {
                if managed {
                    actions.push(action(None, &["service", "status"], false));
                } else {
                    actions.push(action(config, &["status"], false));
                }
                actions.push(json!({"kind":"instruction","disposition":"inspect","authorization_required":false,
                    "message":"Verify controller ownership before starting a service or foreground writer. A stale or unavailable observation is not proof of a stopped controller."}));
                return json!(actions);
            }
            let command: &[&str] = match detail["next_action"].as_str() {
                Some("resume") if detail["reason"] == "lane_paused" => &["lane", "--help"],
                Some("resume") => &["resume"],
                Some("initialize_controller") => &["run", "--help"],
                Some(
                    "repair_config" | "review_participation_policy" | "review_model_configuration",
                ) => &["config", "show"],
                Some("review_credentials") => &["reads"],
                Some("recover_model") => &["recover-model"],
                Some("authorize") => &["recover", "authorize", "--help"],
                Some("inspect_operations" | "inspect_model_attempts") => &["operations", "list"],
                _ => &["status"],
            };
            if command == ["recover-model"] {
                actions.push(json!({"kind":"instruction","authorization_required":false,
                    "message":"Inspect model evidence and stop controller before model-only abandonment; no refund, regeneration may incur extra model charge, sent requests stay."}));
            }

            actions.push(action(
                config,
                command,
                matches!(command, ["resume"] | ["recover-model"]),
            ));
        }
    }
    json!(actions)
}

pub(crate) fn onboarding(data: &mut Value, config: Option<&Path>) {
    if data["dry_run"] == true {
        data["next_actions"] = json!([{"kind":"instruction","authorization_required":true,
            "message":"Repeat the verified init command without --dry-run to create configuration. No onboarding files were written."}]);
        return;
    }
    data["next_actions"] = json!([action(config, &["config", "check"], false)]);
}

pub(crate) fn release_actions(data: &Value) -> Value {
    let next = &data["release_advisory"]["next_action"];
    match next["kind"].as_str() {
        Some("update") => json!([action(None, &["update"], true)]),
        Some("check") => json!([action(None, &["update", "--check"], false)]),
        Some("inspect_service") => json!([action(None, &["service", "status"], false)]),
        Some("use_install_owner") => json!([{
            "kind":"instruction","authorization_required":false,
            "message":"Use the installation owner to update this unmanaged build; agmi update is not authorized."
        }]),
        Some("unavailable") => json!([{
            "kind":"instruction","authorization_required":false,
            "message":"Release action unavailable. Inspect release evidence, storage and installation ownership; preserve retry floors and unfinished attempts. No retry or installation is authorized."
        }]),
        _ => json!([{
            "kind":"instruction","authorization_required":false,
            "message":"Release action unavailable; inspect the reported release evidence and installation ownership. No installation is authorized."
        }]),
    }
}

mod human;
pub(crate) mod ui;
pub(crate) use human::{
    format_verbose_human, human, human_error, render_human, sanitize_for_human,
};

#[cfg(test)]
mod tests;
