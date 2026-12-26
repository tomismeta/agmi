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

fn instr(message: &str, authorization: bool) -> Value {
    json!({"kind": "instruction", "authorization_required": authorization, "message": message})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionDisposition {
    Inspect,
    Repair,
    Wait,
    ChangeIntent,
}

impl ActionDisposition {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Repair => "repair",
            Self::Wait => "wait",
            Self::ChangeIntent => "change_intent",
        }
    }
}

pub(crate) fn action(config: Option<&Path>, command: &[&str], authorization: bool) -> Value {
    let mut argv = vec!["agmi".to_owned()];
    if let Some(path) = config {
        let resolved = std::path::absolute(path);
        let Some(path) = resolved.as_ref().ok().and_then(|p| p.to_str()) else {
            return instr(
                "Select the same configuration with an absolute UTF-8 --config path before continuing.",
                false,
            );
        };
        argv.extend(["--config".into(), path.to_owned()]);
    }
    argv.extend(command.iter().map(|part| (*part).to_owned()));
    let disposition = if command.starts_with(&["doctor", "--repair"]) {
        ActionDisposition::Repair
    } else if authorization {
        ActionDisposition::ChangeIntent
    } else {
        ActionDisposition::Inspect
    };
    json!({
        "kind": "command",
        "argv": argv,
        "authorization_required": authorization,
        "disposition": disposition.as_str()
    })
}

fn shell_quote(argument: &str) -> Cow<'_, str> {
    if !argument.is_empty()
        && argument.bytes().all(|b| {
            matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-')
        })
    {
        return Cow::Borrowed(argument);
    }
    Cow::Owned(format!("'{}'", argument.replace('\'', "'\\''")))
}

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

pub(super) fn token_lane(argv: &Value) -> Option<&str> {
    let parts = argv.as_array()?;
    if !parts.iter().any(|p| p == "--expected-control") {
        return None;
    }
    let pos = parts.iter().position(|p| p == "lane")?;
    if !matches!(parts.get(pos + 1)?.as_str(), Some("pause" | "resume")) {
        return None;
    }
    let lane = parts.get(pos + 2)?.as_str()?;
    agmi::capability::LaneId::NAMES
        .contains(&lane)
        .then_some(lane)
}

fn recognized_help_subcommand_path(
    args: &[std::ffi::OsString],
    root: &clap::Command,
) -> Vec<String> {
    // Keep top-level `--help` for `init` and `identity` so existing parser
    // contracts remain unchanged while other recognized commands (such as
    // `lane show`, `guidance show`, `epoch`, `recover inspect`) route to their
    // specific subcommand `--help` using only static clap command names.
    const ROOT_HELP_TOP_LEVEL: [&str; 2] = ["init", "identity"];
    let mut current = root;
    let mut path = Vec::new();
    let mut skip_next = false;
    for arg in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        let Some(text) = arg.to_str() else { break };
        if text == "--" {
            break;
        }
        if text == "--config" || text == "--root" {
            skip_next = true;
            continue;
        }
        if text == "--json" || text.starts_with("--config=") || text.starts_with("--root=") {
            continue;
        }
        if text.starts_with('-') {
            break;
        }
        if path.is_empty() && ROOT_HELP_TOP_LEVEL.contains(&text) {
            break;
        }
        let Some(sub) = current
            .get_subcommands()
            .find(|candidate| candidate.get_name() == text)
        else {
            break;
        };
        path.push(sub.get_name().to_owned());
        current = sub;
    }
    path
}

fn expected_subcommands_for_args(args: &[std::ffi::OsString], root: &clap::Command) -> Vec<String> {
    let mut current = root;
    let mut skip_next = false;
    for arg in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        let Some(text) = arg.to_str() else { break };
        if text == "--" {
            break;
        }
        if text == "--config" || text == "--root" {
            skip_next = true;
            continue;
        }
        if text == "--json" || text.starts_with("--config=") || text.starts_with("--root=") {
            continue;
        }
        if text.starts_with('-') {
            break;
        }
        let Some(sub) = current
            .get_subcommands()
            .find(|candidate| candidate.get_name() == text)
        else {
            break;
        };
        current = sub;
    }
    let mut names: Vec<String> = current
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(|sub| sub.get_name().to_owned())
        .collect();
    names.sort();
    names
}

pub(crate) fn parser(
    error: &clap::Error,
    config: Option<&Path>,
    args: &[std::ffi::OsString],
) -> Value {
    fn collect_fields(command: &clap::Command, names: &mut Vec<String>) {
        for arg in command.get_arguments() {
            if let Some(long) = arg.get_long() {
                names.push(format!("--{long}"));
            } else {
                names.push(format!("<{}>", arg.get_id().as_str().to_uppercase()));
            }
        }
        for child in command.get_subcommands() {
            collect_fields(child, names);
        }
    }
    let root = super::Cli::command();
    let mut known = Vec::new();
    collect_fields(&root, &mut known);
    known.sort();
    known.dedup();
    let supplied = match error.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(v)) => vec![v.as_str()],
        Some(ContextValue::Strings(vs)) => vs.iter().map(String::as_str).collect(),
        _ => Vec::new(),
    };
    let fields: Vec<_> = known
        .into_iter()
        .filter(|field| {
            supplied.iter().any(|val| {
                val.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '|'))
                    .any(|part| part == field.trim_matches(['<', '>']))
            })
        })
        .collect();
    let expected_subcommands = if matches!(
        error.kind(),
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        expected_subcommands_for_args(args, &root)
    } else {
        Vec::new()
    };
    let reason = match error.kind() {
        ErrorKind::MissingRequiredArgument => "missing_required_fields",
        ErrorKind::MissingSubcommand => "missing_subcommand",
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand if !expected_subcommands.is_empty() => {
            "missing_subcommand"
        }
        ErrorKind::ArgumentConflict => "conflicting_fields",
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => "invalid_field_value",
        _ => "invalid_arguments",
    };
    let mut help_path = recognized_help_subcommand_path(args, &root);
    help_path.push("--help".to_owned());
    let help_refs: Vec<&str> = help_path.iter().map(String::as_str).collect();
    let help = action(config, &help_refs, false);
    let mut details = json!({
        "reason": reason,
        "fields": fields,
        "missing_fields": if error.kind() == ErrorKind::MissingRequiredArgument { fields.clone() } else { Vec::new() }
    });
    if !expected_subcommands.is_empty() {
        details["expected_subcommands"] = json!(expected_subcommands);
    }
    json!({
        "code": "invalid_arguments",
        "message": "Invalid command arguments.",
        "details": details,
        "next_actions": [help]
    })
}

pub(crate) fn conflicting_selectors_fields(args: &[std::ffi::OsString], fields: &[&str]) -> Value {
    let root = super::Cli::command();
    let mut help_path = recognized_help_subcommand_path(args, &root);
    help_path.push("--help".to_owned());
    let help_refs: Vec<&str> = help_path.iter().map(String::as_str).collect();
    let help = action(None, &help_refs, false);
    let joined = fields.join(" and ");
    json!({
        "code": "invalid_arguments",
        "message": format!("Invalid command arguments: {joined} cannot be used together."),
        "details": {
            "reason": "conflicting_fields",
            "fields": fields,
            "missing_fields": []
        },
        "next_actions": [help]
    })
}

pub(crate) fn invalid_selector(
    field: &'static str,
    message: &'static str,
    args: &[std::ffi::OsString],
) -> Value {
    let root = super::Cli::command();
    let mut help_path = recognized_help_subcommand_path(args, &root);
    help_path.push("--help".to_owned());
    let help_refs: Vec<&str> = help_path.iter().map(String::as_str).collect();
    let help = action(None, &help_refs, false);
    json!({
        "code": "invalid_arguments",
        "message": message,
        "details": {
            "reason": "invalid_field_value",
            "fields": [field],
            "missing_fields": []
        },
        "next_actions": [help]
    })
}

pub(crate) fn execution_for(
    error: &Error,
    config: Option<&Path>,
    command: &crate::Command,
) -> Value {
    use crate::{Command, ConfigCommand, IdentityCommand, RecoveryCommand, ReleasesCommand};

    let ctx = match command {
        Command::Status { .. } => InvocationContext::Status,
        Command::Health { .. } => InvocationContext::Health,
        Command::Doctor { repair: false, .. } => InvocationContext::Doctor,
        Command::Identity { command } => InvocationContext::Exact(match command {
            IdentityCommand::Status => &["identity", "status"],
            IdentityCommand::Resume { .. } => &["identity", "resume"],
            IdentityCommand::Create { .. } => &["identity", "create"],
        }),
        Command::Service { action, .. } if action == "status" => {
            InvocationContext::Exact(&["service", "status"])
        }
        Command::Logs { follow: false, .. } => InvocationContext::Exact(&["logs"]),
        Command::Config {
            command: ConfigCommand::Show,
        } => InvocationContext::Exact(&["config", "show"]),
        Command::Config {
            command: ConfigCommand::Check,
        } => InvocationContext::Exact(&["config", "check"]),
        Command::Releases {
            command: ReleasesCommand::List,
        } => InvocationContext::Exact(&["releases", "list"]),
        Command::Recover {
            command: RecoveryCommand::Rebind { apply: None, .. },
        } => InvocationContext::Exact(&["recover", "rebind"]),
        _ => InvocationContext::Other,
    };
    let mut report = execution(error, config);
    if let Some(actions) = report["next_actions"].as_array_mut() {
        actions.retain(|step| !ctx.repeats(step));
        if actions.is_empty() {
            actions.push(instr(
                "Check the selected configuration, file permissions and reported prerequisites before retrying.",
                false,
            ));
        }
    }
    report
}

pub(crate) fn execution(error: &Error, config: Option<&Path>) -> Value {
    if let Some(reason) = error.downcast_ref::<agmi::protocol::reports::FailureReason>() {
        return json!({
            "code": "epoch_report_unavailable",
            "message": "Public report evidence is unavailable for this authority; no journal outcomes were changed.",
            "details": {"reason": reason.code()},
            "next_actions": [action(config, &["epoch", "--help"], false), action(config, &["config", "check"], false)]
        });
    }
    if let Some(err) = error
        .downcast_ref::<agmi::store::LaneControlError>()
        .or_else(|| {
            error
                .chain()
                .find_map(|cause| cause.downcast_ref::<agmi::store::LaneControlError>())
        })
    {
        use agmi::store::LaneControlError;
        let next_actions = match err {
            LaneControlError::Conflict => vec![
                action(config, &["lane", "--help"], false),
                instr(
                    "Reread lane show for the selected lane before retrying with its current desired.control_token. Preserve dispatch uncertainty; neither resume nor a fence acknowledgement authorizes replay.",
                    false,
                ),
            ],
            LaneControlError::NotInitialized => vec![
                action(config, &["status"], false),
                action(config, &["run", "--help"], false),
                instr(
                    "Journal not initialized; do not re-run agmi init for an existing configuration. Confirm paused intent in status, then initialize the journal with agmi run --once.",
                    false,
                ),
            ],
            LaneControlError::UnsupportedFormat => vec![
                action(config, &["config", "migrate", "--help"], false),
                instr(
                    "Run explicit stopped migration before attempting lane control on an older journal format.",
                    true,
                ),
            ],
            LaneControlError::MissingState | LaneControlError::Continuity => vec![
                action(config, &["health"], false),
                instr(REBIND_SAFETY, false),
                action(config, &["recover", "rebind"], false),
            ],
            LaneControlError::Busy => vec![
                action(config, &["status"], false),
                instr(
                    "Admission gate is currently busy; wait for the active operation to settle and inspect status before retrying.",
                    false,
                ),
            ],
            LaneControlError::CommitUncertain => vec![
                action(config, &["status"], false),
                action(config, &["lane", "--help"], false),
                instr(
                    "Lane control commit outcome was not acknowledged. Reread lane show and status before retrying; never replay uncertain submissions.",
                    false,
                ),
            ],
        };
        return json!({
            "code": err.code(),
            "message": err.message(),
            "details": {},
            "next_actions": next_actions
        });
    }
    if let Some(err) = error.downcast_ref::<agmi::store::RebindError>() {
        let next_actions = match err.code {
            "rebind_use_adopt" => vec![action(config, &["recover", "adopt"], true)],
            "rebind_outcome_uncertain" => vec![
                action(config, &["recover", "rebind"], false),
                action(config, &["health", "--summary"], false),
                instr(REBIND_SAFETY, false),
            ],
            "rebind_lost_witness_ack_required" => vec![
                action(config, &["recover", "rebind"], false),
                instr(
                    "Only acknowledge lost witness after externally verifying all writers stopped and the latest journal + WAL. Preserve all files; review the preview first.",
                    true,
                ),
            ],
            _ => vec![
                action(config, &["recover", "rebind"], false),
                action(config, &["health", "--summary"], false),
            ],
        };
        return json!({
            "code": err.code,
            "message": err.message,
            "details": err.details,
            "next_actions": next_actions
        });
    }
    if let Some(err) = error.downcast_ref::<agmi::store::migration::MigrationError>() {
        return json!({
            "code": err.code(),
            "message": err.message(),
            "details": {},
            "next_actions": [action(config, &["config", "migrate", "--help"], false)]
        });
    }
    if let Some(diag) = error.downcast_ref::<agmi::config::ConfigDiagnostic>() {
        if error
            .downcast_ref::<agmi::lifecycle::LifecycleError>()
            .is_some_and(|e| e.code == "initialization_invalid")
        {
            return json!({
                "code": "initialization_invalid",
                "message": diag.to_string(),
                "details": diag,
                "next_actions": [
                    action(config, &["init", "--help"], false),
                    action(config, &["config", "schema"], false),
                    instr("Correct the reported initialization field in the init arguments or network profile, then repeat init. No identity verification was requested and no onboarding files were written; preserve any existing credentials and journal state.", true)
                ]
            });
        }
        let actions = if let Some((kind, layer)) = diag.guidance_selector() {
            vec![
                action(config, &["config", "show"], false),
                instr(
                    "Repair the selected route's guidance file or configured path. Use a readable UTF-8 regular file of at most 64 KiB; core guidance must be nonempty. Do not disable the route or replace core instructions merely to bypass validation.",
                    true,
                ),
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
            ]
        } else {
            vec![
                action(
                    config,
                    if diag.is_missing() {
                        &["init", "--help"]
                    } else {
                        &["config", "schema"]
                    },
                    false,
                ),
                instr(
                    "Inspect the selected configuration locally and repair the reported field, file format or file access. Use the schema for supported names, types and values; preserve account identity, credentials and journal state. Run config check after repair.",
                    true,
                ),
            ]
        };
        return json!({
            "code": if diag.is_missing() { "config_missing" } else { "config_invalid" },
            "message": diag.to_string(),
            "details": diag,
            "next_actions": actions
        });
    }
    if let Some(err) = error.downcast_ref::<agmi::store::StateDirError>() {
        return json!({
            "code": err.code(),
            "message": err.message(),
            "details": {},
            "next_actions": [
                action(config, &["config", "state-path"], false),
                action(config, &["status"], false),
                instr(
                    "Inspect the state directory path, owner, permissions (0700), and any existing database files without deleting unexplained state.",
                    true
                )
            ]
        });
    }
    if error.is::<agmi::store::AccountLockHeldError>() {
        return json!({
            "code": "account_lock_held",
            "message": "Account writer lock is held by a running agmi controller; stop the controller that owns this selected configuration before running stopped maintenance, then start it again.",
            "details": {},
            "next_actions": [
                action(config, &["status"], false),
                instr(
                    "Stop the controller that owns this selected configuration before running stopped maintenance, then start it again. Do not stop a different account's service.",
                    true
                )
            ]
        });
    }
    if error.is::<agmi::store::RoutingProfileError>() {
        return json!({
            "code": "api_routing_pending",
            "message": "API routing cannot change while unresolved or reusable work remains. Restore network.api from status.network_routing.bound_api; preserve the journal.",
            "details": {},
            "next_actions": [action(config, &["status"], false), action(config, &["operations", "list"], false)]
        });
    }
    if let Some(err) = error.downcast_ref::<agmi::store::RefusalRecoveryError>() {
        let message = match err.0 {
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
        return json!({"code": err.0, "message": message, "details": {}, "next_actions": [action(config, &["recover", "resolve", "--help"], false)]});
    }
    if let Some(err) = error.downcast_ref::<agmi::simulate::ReportDestinationError>() {
        return json!({
            "code":"simulation_output_invalid", "message":err.to_string(), "details":{},
            "next_actions":[action(config, &["simulate", "answer", "--help"], false)]
        });
    }
    if let Some((code, message, details)) = agmi::registration::error_details(error) {
        let actions = match details["cause"].as_str() {
            Some(
                "existing_install_without_attempt"
                | "existing_install_after_rejection"
                | "no_retained_attempt",
            ) => [
                action(config, &["status"], false),
                action(config, &["config", "show"], false),
            ],
            _ if code == "registration_conflict" => [
                action(config, &["identity", "status"], false),
                action(config, &["config", "show"], false),
            ],
            _ => [
                action(config, &["identity", "status"], false),
                action(config, &["identity", "create", "--help"], false),
            ],
        };
        return json!({"code": code, "message": message, "details": details, "next_actions": actions});
    }
    let boundary = error.downcast_ref::<BoundaryError>();
    let lifecycle = error.downcast_ref::<agmi::lifecycle::LifecycleError>();
    let admin = agmi::admin::error_details(error);
    let code = boundary
        .map(|e| e.0)
        .or_else(|| lifecycle.map(|e| e.code))
        .or_else(|| admin.map(|(c, _)| c))
        .unwrap_or("operation_failed");
    let message = boundary
        .map(|e| e.1)
        .or_else(|| lifecycle.map(|e| e.message))
        .or_else(|| {
            admin.map(|(c, msg)| match c {
                "admin_busy" => "Configuration acquisition deadline reached or directory busy; lane control was not changed. Retry after inspecting the current lane token.",
                "admin_routing_runtime_active" => "Stop the controller before changing API routes; preserve its journal and pause state.",
                _ => msg,
            })
        })
        .unwrap_or("Operation failed; inspect local prerequisites before retrying.");
    let installer = error.downcast_ref::<agmi::lifecycle::InstallerError>();
    let rev_details = agmi::admin::revision_conflict_details(error);
    let ver_details = agmi::lifecycle::verification_details(error);
    let mut details = json!({});
    if let Some(d) = agmi::lifecycle::update_deferral_details(error) {
        details = d;
    }
    if let Some(d) = &rev_details {
        details = d.clone();
    }
    if let Some(d) = &ver_details {
        details = d.clone();
    }
    if matches!(
        code,
        "invalid_release_digest" | "service_config_unsupported"
    ) {
        details = json!({"stage": "preflight", "staging": "not_started", "activation": "not_started", "service": "unknown"});
    }
    let (mut final_code, mut final_message) = (code, message);
    if let Some(err) = installer {
        final_code = "installer_failed";
        final_message = "Installer did not complete; inspect installation before retrying.";
        details = err.evidence.clone();
    }
    let replay_fence = code == "selected_replay_fence_required"
        || details["failure_code"] == "selected_replay_fence_required";
    if replay_fence && code != "selected_replay_fence_required" {
        final_message = "Cannot verify bound-job replay protection in the selected managed release. No service intent was changed.";
    }
    let next_actions = if replay_fence {
        json!([
            action(None, &["service", "status"], false),
            instr(
                "Roll forward to a digest-verified compatible release before starting or enabling the service or resolving hosted work. If leaving the old release selected, explicitly stop and disable it with the current CLI; existing activity and boot enablement are not changed automatically.",
                true
            ),
            action(None, &["update", "--help"], false)
        ])
    } else if let Some(err) = installer {
        let reason = err.evidence["failure_code"].as_str().unwrap_or("unknown");
        let repair = match reason {
            "unsupported_platform" => "Use Linux with an available user-systemd manager.",
            "invalid_arguments" => {
                "Inspect install or update help and correct the requested arguments."
            }
            "missing_prerequisite" => {
                "Check that systemctl is available for service commands and systemd-analyze for unit verification before retrying."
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
        let mut steps = Vec::with_capacity(3);
        if !matches!(reason, "manager_context_mismatch" | "missing_prerequisite") {
            steps.push(action(None, &["service", "status"], false));
        }
        steps.push(instr(repair, false));
        steps.push(action(
            config,
            if reason == "configuration_invalid" {
                &["config", "check"]
            } else {
                &["install", "--help"]
            },
            false,
        ));
        Value::Array(steps)
    } else if code.starts_with("logs_") {
        json!([
            action(config, &["logs"], false),
            action(config, &["doctor"], false),
            instr(
                "Following stopped; retained history may be incomplete. Inspect the journal and start a new follow explicitly; do not reset state to restart the cursor.",
                false
            )
        ])
    } else if code.starts_with("update_") {
        let guidance = match code {
            "update_signature_missing" => {
                "Published release is missing SHA256SUMS.sig. Do not activate unverified network artifacts; verify release publication or use an independently verified local --binary --sha256 release."
            }
            "update_signature_invalid" => {
                "Published release signature failed Ed25519 verification against pinned release keys. Reject the artifact and inspect release authenticity before retrying."
            }
            "update_trust_unavailable" => {
                "This build has no pinned release signing keys configured for network discovery. Use an independently verified local --binary --sha256 or retained --release activation."
            }
            "update_version_conflict" => {
                "Published stable release matches the installed version with a different commit or digest. Online same-version replacement is refused; inspect installed identity before taking action."
            }
            "update_source_throttled" => {
                "Release source rate-limited or temporarily throttled the request. Wait before retrying; no release was activated."
            }
            _ => {
                "Preserve the pinned update record, retained releases and user state. Inspect the reported operation before retrying; failure never authorizes an older-journal restore, stale-intent restart, work replay or uncertainty reset."
            }
        };
        json!([
            action(None, &["update", "--help"], false),
            action(None, &["service", "status"], false),
            instr(guidance, false)
        ])
    } else if code == "profile_downgrade_refused" {
        json!([
            action(None, &["profile", "switch", "default"], true),
            action(None, &["profile", "list"], false),
            instr(
                "Switch active selection back to 'default' before activating a profile-unaware prior release.",
                true
            )
        ])
    } else if matches!(
        code,
        "profile_invalid_name"
            | "profile_already_exists"
            | "profile_duplicate_account"
            | "profile_overlap_refused"
    ) {
        json!([
            action(None, &["profile", "list"], false),
            action(None, &["profile", "create", "--help"], false)
        ])
    } else if matches!(
        code,
        "profile_switch_busy"
            | "profile_switch_conflict"
            | "profile_switch_corrupt"
            | "profile_switch_drain_failed"
            | "profile_switch_fenced"
            | "profile_switch_quiesce_failed"
            | "profile_switch_commit_refused"
            | "profile_switch_restore_refused"
            | "profile_switch_verify_failed"
    ) {
        json!([
            action(None, &["profile", "list"], false),
            action(None, &["profile", "switch", "--help"], false)
        ])
    } else if matches!(
        code,
        "profile_not_found"
            | "profile_env_refused"
            | "profile_home_mismatch"
            | "profile_namespace_busy"
            | "profile_selection_changed"
            | "profile_selection_corrupt"
            | "profile_journal_unavailable"
            | "profile_startup_fenced"
    ) {
        json!([action(None, &["profile", "list"], false)])
    } else if code == "service_config_unsupported" && final_message.contains("Profile management") {
        json!([
            action(None, &["profile", "list"], false),
            action(None, &["profile", "--help"], false)
        ])
    } else if code == "service_config_unsupported" && final_message.contains("Managed releases") {
        json!([action(None, &["releases", "list"], false)])
    } else if code == "credential_rotation_requires_pause" {
        json!([
            action(config, &["pause"], true),
            action(config, &["credentials", "rotate", "--help"], false)
        ])
    } else if code == "credential_rotation_requires_stop" {
        json!([
            action(config, &["status"], false),
            instr(
                "Stop the controller that owns this selected configuration before retrying credential rotation. Do not stop a different account's service.",
                true
            )
        ])
    } else if code == "admin_routing_runtime_active" {
        json!([
            action(config, &["status"], false),
            instr(
                "Stop the controller that owns this selected configuration before changing API routes. Do not stop a different account's service.",
                true
            ),
            action(config, &["config", "show"], false)
        ])
    } else if ver_details.as_ref().is_some_and(|d| d["transient"] == true) {
        json!([instr(
            "Retry the command after any reported server minimum or local cooldown. You can reuse the existing API key file; do not rotate a key because of a transport or server error.",
            true
        )])
    } else if let Some(d) = &rev_details
        && d["refresh"] == "guidance"
        && let (Some(kind @ ("answer" | "judge")), Some(layer @ ("core" | "user"))) =
            (d["kind"].as_str(), d["layer"].as_str())
    {
        json!([action(
            config,
            &["guidance", "show", "--kind", kind, "--layer", layer],
            false
        )])
    } else {
        let (action_config, command): (Option<&Path>, &[&str]) = match code {
            "registration_configuration_invalid" => (config, &["identity", "create", "--help"]),
            "admin_busy" => (config, &["lane", "--help"]),
            "admin_revision_conflict"
            | "admin_io"
            | "admin_unsafe_file"
            | "admin_unsafe_target"
            | "admin_identity_immutable"
            | "admin_identity_unavailable"
            | "admin_guidance_missing"
            | "admin_migration_blocked"
            | "configuration_exists"
            | "initialization_failed"
            | "credential_rotation_failed"
            | "service_config_unsupported" => (config, &["config", "show"]),
            "admin_config_missing"
            | "credential_input_unavailable"
            | "credential_input_interrupted"
            | "credential_format_invalid"
            | "identity_verification_prerequisite"
            | "credential_identity_unverified"
            | "credential_rejected"
            | "credential_access_forbidden"
            | "initialization_cancelled"
            | "identity_verification_backoff"
            | "identity_verification_unavailable" => (config, &["init", "--help"]),
            "admin_validation" | "admin_input_too_large" => (config, &["config", "schema"]),
            "invalid_release_digest" => (config, &["install", "--help"]),
            "releases_update_in_progress"
            | "releases_installer_busy"
            | "releases_references_unverifiable"
            | "releases_process_scan_unavailable" => (None, &["releases", "list"]),
            _ => (config, &["health"]),
        };
        json!([action(action_config, command, false)])
    };
    json!({"code": final_code, "message": final_message, "details": details, "next_actions": next_actions})
}

fn routes_to_recover_triage(reason: &str) -> bool {
    matches!(
        reason,
        "unbound_outcome_requires_evidence"
            | "historical_outcome_uncertain"
            | "current_work_outcome_unresolved"
            | "lane_unresolved_capacity"
            | "account_uncertainty"
    )
}

const REBIND_SAFETY: &str = "Authority continuity broken. Preserve all journal, WAL and lock files. Check .binding locks; verify externally all writers stopped and this journal is latest.";
const RESTORE_ORIGINS: &str = "Owner only: restore or replace .origins.toml from a trusted source matching config.toml. Recheck before restart or repair.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvocationContext {
    Status,
    StatusWatch,
    Health,
    HealthSummary,
    Doctor,
    Exact(&'static [&'static str]),
    Other,
}

impl InvocationContext {
    fn repeats(self, step: &Value) -> bool {
        let argv = &step["argv"];
        let index = if argv[1] == "--config" { 3 } else { 1 };
        match self {
            Self::Status | Self::StatusWatch => argv[index] == "status",
            Self::Health | Self::HealthSummary => argv[index] == "health",
            Self::Doctor => argv[index] == "doctor" && argv[index + 1].is_null(),
            Self::Exact(command) => argv
                .as_array()
                .and_then(|args| args.get(index..))
                .is_some_and(|args| args == command),
            Self::Other => false,
        }
    }
}

pub(crate) fn diagnostics(data: &mut Value, config: Option<&Path>) {
    diagnostics_for(data, config, InvocationContext::Other);
}

pub(crate) fn diagnostics_for(data: &mut Value, config: Option<&Path>, ctx: InvocationContext) {
    let mut codes: Vec<&str> = Vec::new();
    for code in [
        data.get("issues"),
        data.get("warnings"),
        data["operational"].get("issues"),
    ]
    .into_iter()
    .flatten()
    .flat_map(|v| v.as_array().into_iter().flatten())
    .filter_map(Value::as_str)
    {
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    for name in ["controller", "answer", "judge", "mine"] {
        let comp = &data["components"][name];
        if !matches!(comp["state"].as_str(), Some("ok" | "disabled")) {
            for r in comp["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !codes.contains(&r) {
                    codes.push(r);
                }
            }
        }
    }
    let mut diagnostics: Vec<Value> = codes
        .iter()
        .map(|&code| {
            let (cmd, auth): (&[&str], bool) = match code {
                "config_missing" | "config_location_unavailable" => (&["init", "--help"], false),
                "config_invalid" | "origin_policy_invalid" | "multi_origin_trust_without_companion"
                | "origin_policy_reload_pending" | "no_active_capabilities" | "reload_blocked" => (&["config", "check"], false),
                "answer_already_accepted" => (&["epoch"], false),
                "participation_paused" => (&["resume"], true),
                "pending_outcome_uncertain" | "dispatch_outcome_uncertain" | "pending_work_overdue"
                | "model_work_overdue" | "model_execution_unresolved" | "participation_risk_admitted"
                | "admission_blocked" => (&["operations", "list"], false),
                code if routes_to_recover_triage(code) => (&["recover", "triage"], false),
                "background_remote_work_retained" => (&["reads"], false),
                "challenge_unobserved" | "challenge_observation_stale" | "current_epoch_unanswered"
                | "answer_evidence_unavailable" | "work_evidence_unavailable" | "hosted_identity_unverified"
                | "hosted_identity_unobserved" | "hosted_identity_unavailable"
                | "hosted_identity_invalid_response" | "hosted_identity_legacy_unknown"
                | "hosted_identity_authentication_failed" => (&["reads"], false),
                "hosted_identity_mismatch" => (&["config", "show"], false),
                "lane_control_state_missing" | "lane_control_continuity" => {
                    (&["recover", "rebind"], false)
                }
                "not_initialized" => (&["run", "--help"], false),
                _ => (&["reads"], false),
            };
            let mut acts = vec![action(config, cmd, auth)];
            let msg = match code {
                "config_location_unavailable" => Some("Select the existing configuration with --config, or choose a private configuration path before initialization."),
                "not_initialized" => Some("A run invocation may perform real work, including with --once. Inspect controller ownership and configured modes before starting it."),
                "assignment_access_unverified" => Some("Inspect the recorded public assignment read and its deadline. This read does not use the account credential."),
                "local_evidence_unavailable" => Some("Inspect local state access and integrity without deleting, replacing or opening a second writer on the journal."),
                "lane_control_state_missing" | "lane_control_continuity" => Some(REBIND_SAFETY),
                "origin_policy_invalid" => Some(RESTORE_ORIGINS),
                "answer_already_accepted" => Some("Acceptance blocks further linked Answer retries. Earlier unknown attempts remain unknown; do not replay."),
                "state_disk_space_low" | "state_disk_headroom_low" | "state_disk_space_unavailable" => Some("Inspect state filesystem capacity and access. Preserve the journal, WAL, retained evidence and credentials; do not delete state to free space."),
                "clock_regressed" => Some("Inspect host clock synchronization before trusting age or deadline evidence."),
                "identity_mismatch" => Some("Restore the configuration for this journal's existing identity. Do not replace its account or erase state."),
                "hosted_identity_authentication_failed" => Some("Rejection persists across timeouts. Review credentials privately; replacement requires paused/stopped same-identity checks."),
                "hosted_identity_mismatch" => Some("Hosted identity differs. Review account and network configuration; do not replace identity or erase evidence."),
                "hosted_identity_unavailable" | "hosted_identity_invalid_response" => Some("Inconclusive identity evidence is not rejection. Do not change credentials to bypass a timeout."),
                "hosted_identity_legacy_unknown" | "hosted_identity_unverified" => Some("Legacy evidence is inconclusive. Local normalization retains uncertainty; it cannot verify identity or repair credentials."),
                "api_routing_mismatch" => Some("Restore the bound network.api profile. Routing changes require a stopped controller and no unresolved or reusable work. Never erase evidence."),
                "model_execution_unresolved" => Some("Inspect the affected lane before considering stopped-writer recover-model. Never reset an unresolved network request."),
                "background_remote_work_retained" => Some("Background follow-up does not block fresh work, authorize replay, clear uncertainty or require larger budgets."),
                "historical_outcome_uncertain" => Some("Review first. With writers stopped, recover ack is an audit-only local write; outcome unchanged; no replay authorization."),
                "acknowledged_historical_uncertainty" => Some("Operator-acknowledged historical uncertain operations remain immutable in the ledger without permitting replay."),
                "settlement_window_closed" => Some("Receipt polling ended outside the settlement window. Confirmed is not checkpoint-final."),
                "no_active_capabilities" => Some("Review model authentication, routes, guidance and desired capability modes before explicitly changing configuration."),
                _ => None,
            };
            if let Some(m) = msg {
                acts.push(instr(m, matches!(code, "identity_mismatch" | "origin_policy_invalid" | "historical_outcome_uncertain" | "api_routing_mismatch")));
            }
            json!({"code": code, "next_actions": acts})
        })
        .collect();
    let checked_at = data["checked_at"].as_i64().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    });
    let ctrl = &data["intervention"]["controller"];
    let managed = ctrl["owner"] == "managed";
    let continuous =
        ctrl["state"] == "running" && ctrl["run_mode"] == "continuous" && ctrl["ready"] == true;
    for lane in agmi::capability::LaneId::NAMES {
        if !data["work"][lane].is_object() {
            continue;
        }
        let detail = &data["work"][lane];
        let show_hint = detail["intervention"]["next_action"] == "review_model_configuration"
            && detail["model"]["current_route"] == true
            && detail["model"]["state"] == "prelaunch_failed"
            && detail["model"]["failure_category"] == "native_api_unsupported"
            && data["effective_capabilities"][lane]["model"]["harness"] == "openclaw";
        let automatic = continuous
            && (!data["operator_decision"].is_object()
                || (detail["continuation"]["state"] == "waiting_automatically"
                    && data["process_observation"]["state"] == "observed_match"
                    && data["intervention"]["controller"]["evidence_fresh"] == true));
        let detail = &mut data["work"][lane];
        detail["next_actions"] = intervention_actions(
            &detail["intervention"],
            &diagnostics,
            config,
            checked_at,
            managed,
            automatic,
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
                action(config, &["reads"], false)
            ]);
        }
    }
    for lane in agmi::capability::LaneId::NAMES {
        let control = &data["lane_controls"][lane];
        if control["desired"]["paused"] == true {
            let mut acts = vec![action(config, &["lane", "show", lane], false)];
            if let Some(token) = control["desired"]["control_token"].as_str() {
                acts.push(action(
                    config,
                    &["lane", "resume", lane, "--expected-control", token],
                    true,
                ));
                acts.push(instr("Removes only this lane override; reread token on conflict. Global pause, config, and admission stay independent; no retry authority is created.", false));
            }
            if let Some(existing) = data["work"][lane]["next_actions"].as_array_mut() {
                existing.retain(|s| {
                    !s["argv"]
                        .as_array()
                        .and_then(|p| p.last())
                        .is_some_and(|w| w == "resume")
                });
                for step in acts {
                    if !existing.contains(&step) {
                        existing.push(step);
                    }
                }
            }
        }
    }
    let gated = inspection_gate(data).is_some();
    if gated {
        for lane in agmi::capability::LaneId::NAMES {
            if let Some(acts) = data["work"][lane]["next_actions"].as_array_mut() {
                acts.retain(|s| !contradicts_inspection_gate(s));
            }
        }
        for d in &mut diagnostics {
            if let Some(acts) = d["next_actions"].as_array_mut() {
                acts.retain(|s| !contradicts_inspection_gate(s));
            }
        }
    }
    let decision = &data["operator_decision"];
    let scope = decision["scope"].as_str().unwrap_or("unknown");
    let lane = agmi::capability::LaneId::NAMES.contains(&scope);
    let root = &data["intervention"];
    let reason = decision["reason"].as_str().or(root["reason"].as_str());
    let scoped = &data["work"][scope]["intervention"];
    let detail = if !gated
        && lane
        && reason.is_some()
        && scoped["reason"] == decision["reason"]
        && scoped.is_object()
    {
        scoped
    } else {
        root
    };
    let invalid_origins =
        data["origin_policy"]["status"] == "invalid" || reason == Some("origin_policy_invalid");
    let mut actions = if invalid_origins {
        vec![
            action(config, &["config", "check"], false),
            instr(RESTORE_ORIGINS, true),
        ]
    } else if !gated && decision["action"] == "none" {
        Vec::new()
    } else if !gated && decision["action"] == "wait" {
        wait_actions(&decision["next_at"], checked_at, detail)
    } else if !gated && reason == Some("answer_already_accepted") {
        vec![
            action(config, &["epoch"], false),
            instr(
                "Acceptance blocks further linked Answer retries. Earlier unknown attempts remain unknown; do not replay.",
                false,
            ),
        ]
    } else if !gated && reason.is_some_and(routes_to_recover_triage) {
        vec![if lane {
            action(config, &["recover", "triage", "--lane", scope], false)
        } else {
            action(config, &["recover", "triage"], false)
        }]
    } else if !gated
        && decision.is_object()
        && (decision["action"] == "monitor"
            || detail["reason"] != decision["reason"]
            || matches!(
                detail["status"].as_str(),
                Some("none_required" | "automatic_recovery")
            ))
    {
        diagnostics
            .iter()
            .find(|d| d["code"] == decision["reason"])
            .and_then(|d| d["next_actions"].as_array())
            .cloned()
            .unwrap_or_else(|| vec![action(config, &["reads"], false)])
    } else {
        intervention_actions(
            detail,
            &diagnostics,
            config,
            checked_at,
            managed,
            continuous,
        )
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default()
    };
    if !invalid_origins && reason == Some("lane_paused") && detail["next_action"] == "resume" {
        actions = if let Some(lane) = lane
            .then_some(scope)
            .or(root["owner"].as_str())
            .filter(|l| {
                agmi::capability::LaneId::NAMES.contains(l)
                    && data["lane_controls"][*l]["desired"]["paused"] == true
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
        && !invalid_origins
        && data["repairs"]["execution_receipt_fits"] != false
        && data["repairs"]["eligible"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
    {
        actions.push(action(config, &["doctor", "--repair"], true));
    }
    let accepts_wait = decision["action"] == "wait";
    if !invalid_origins && let Some(extra) = data["next_actions"].as_array_mut() {
        for step in extra.drain(..) {
            if !actions.contains(&step) && (!is_wait(&step) || accepts_wait) {
                actions.push(step);
            }
        }
    }
    actions.retain(|s| !(ctx.repeats(s) || gated && contradicts_inspection_gate(s)));
    for step in &mut actions {
        set_action_disposition(step);
    }
    for row in &mut diagnostics {
        if let Some(acts) = row["next_actions"].as_array_mut() {
            acts.iter_mut().for_each(set_action_disposition);
        }
    }
    for lane in agmi::capability::LaneId::NAMES {
        if let Some(acts) = data["work"][lane]["next_actions"].as_array_mut() {
            acts.iter_mut().for_each(set_action_disposition);
        }
    }
    data["next_actions"] = Value::Array(actions);
    data["diagnostics"] = Value::Array(diagnostics);
}

pub(super) fn set_action_disposition(action: &mut Value) {
    if action.get("disposition").is_none() {
        let disposition = match action["kind"].as_str() {
            Some("wait") => ActionDisposition::Wait,
            _ if action["authorization_required"] == true => ActionDisposition::ChangeIntent,
            _ => ActionDisposition::Inspect,
        };
        action["disposition"] = json!(disposition.as_str());
    }
}

fn openclaw_setup_instruction() -> Value {
    instr(
        "Check the service's Node.js and OpenClaw installation before retrying. agmi requires a compatible Gateway SDK, not a fixed version.",
        false,
    )
}

pub(super) fn inspection_gate(data: &Value) -> Option<&'static str> {
    if data["intervention"]["next_action"] == "inspect_state_filesystem"
        || data["components"]["controller"]["reasons"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|r| {
                matches!(
                    r.as_str(),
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

fn is_wait(step: &Value) -> bool {
    step["kind"] == "wait" || step["disposition"] == "wait"
}

pub(super) fn contradicts_inspection_gate(step: &Value) -> bool {
    if step["authorization_required"] == true || is_wait(step) {
        return true;
    }
    step["kind"].as_str() == Some("command")
        && step["argv"].as_array().is_some_and(|parts| {
            parts.iter().any(|p| {
                matches!(
                    p.as_str(),
                    Some("--expected-control" | "resume" | "recover-model" | "run" | "--repair")
                )
            })
        })
}

fn wait_actions(next_at: &Value, checked_at: i64, detail: &Value) -> Vec<Value> {
    let mut actions = Vec::new();
    if let Some(deadline) = next_at.as_i64().filter(|at| *at > checked_at) {
        actions.push(json!({"kind": "wait", "until": deadline, "clock": "unix_seconds", "disposition": "wait", "authorization_required": false, "evidence": "reported_local_deadline_not_a_success_guarantee"}));
    }
    let mut guidance = instr(
        if detail["resolution"] == "polling_not_guaranteed" {
            "Only re-observation is scheduled. The original outcome remains unknown; do not replay it."
        } else {
            "Await fresh local evidence. Escalate on rejection, controller loss or missed progress. Success is not guaranteed; never replay writes or bypass policy."
        },
        false,
    );
    guidance["disposition"] = json!("wait");
    actions.push(guidance);
    actions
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
            actions.push(if managed {
                action(None, &["service", "status"], false)
            } else {
                action(config, &["reads"], false)
            });
            actions.push(instr("A local path is recorded, but automatic progress is unverified. Check ownership and current evidence before relying on recovery.", false));
        }
        Some("automatic_recovery") => {
            return Value::Array(wait_actions(&detail["next_at"], checked_at, detail));
        }
        _ => {
            let next = detail["next_action"].as_str();
            if next == Some("inspect_local_evidence")
                && let Some(acts) = diagnostics
                    .iter()
                    .find(|d| d["code"] == detail["reason"])
                    .and_then(|d| d["next_actions"].as_array())
            {
                return Value::Array(acts.clone());
            }
            if next == Some("inspect_state_filesystem") {
                return json!([
                    instr(
                        "Inspect state filesystem capacity and access. Preserve the journal, WAL, retained evidence and credentials; do not delete state to free space.",
                        false
                    ),
                    action(config, &["operations", "list", "--outstanding"], false)
                ]);
            }
            if next == Some("inspect_model_workspace") {
                return json!([
                    instr(
                        "Inspect workspace capacity, quota and permissions. Preserve state, WAL, credentials and active directories. Do not reset model attempts.",
                        false
                    ),
                    instr(
                        "Doctor --repair does not repair model workspaces. A restart stops active model calls; assess in-flight work first.",
                        false
                    ),
                    action(config, &["operations", "list"], false),
                    if managed {
                        action(None, &["service", "status"], false)
                    } else {
                        action(config, &["reads"], false)
                    }
                ]);
            }
            if matches!(next, Some("start_controller" | "inspect_managed_service")) {
                return json!([
                    if managed { action(None, &["service", "status"], false) } else { action(config, &["operations", "list", "--outstanding"], false) },
                    {"kind": "instruction", "disposition": "inspect", "authorization_required": false, "message": "Verify controller ownership before starting a service or foreground writer. A stale or unavailable observation is not proof of a stopped controller."}
                ]);
            }
            let command: &[&str] = match next {
                Some("resume") if detail["reason"] == "lane_paused" => &["lane", "--help"],
                Some("resume") => &["resume"],
                Some("initialize_controller") => &["run", "--help"],
                Some(
                    "repair_config" | "review_participation_policy" | "review_model_configuration",
                ) => &["config", "show"],
                Some("review_credentials") => &["reads"],
                Some("recover_model") => &["recover-model"],
                Some("authorize") => &["recover", "authorize", "--help"],
                Some("inspect_operations")
                    if detail["reason"]
                        .as_str()
                        .is_some_and(routes_to_recover_triage) =>
                {
                    &["recover", "triage"]
                }
                Some("inspect_operations" | "inspect_model_attempts") => &["operations", "list"],
                _ if detail["reason"] == "answer_already_accepted" => &["epoch"],
                _ => &["reads"],
            };
            if command == ["recover-model"] {
                actions.push(instr("Inspect model evidence and stop controller before model-only abandonment; no refund, regeneration may incur extra model charge, sent requests stay.", false));
            }
            actions.push(action(
                config,
                command,
                matches!(command, ["resume"] | ["recover-model"]),
            ));
        }
    }
    Value::Array(actions)
}

pub(crate) fn service_status_needs_enable(manager: &Value) -> bool {
    let Some(installed) = manager["installed_release"]
        .as_str()
        .filter(|id| !id.is_empty())
    else {
        return false;
    };
    let units = ["controller", "health_timer"];
    let usable = |u: &Value| {
        u.is_object()
            && u["error"].is_null()
            && u["loaded_release"] == installed
            && u["load"] == "loaded"
            && matches!(
                u["active"].as_str(),
                Some(
                    "active" | "reloading" | "inactive" | "failed" | "activating" | "deactivating"
                )
            )
            && !matches!(
                u["unit_file_state"].as_str(),
                None | Some("unavailable" | "bad" | "masked" | "masked-runtime")
            )
    };
    if !usable(&manager["health_probe"]) || !units.iter().all(|f| usable(&manager[*f])) {
        return false;
    }
    units.iter().any(|f| {
        let u = &manager[*f];
        u["active"] == "active"
            && matches!(
                u["unit_file_state"].as_str(),
                Some("disabled" | "linked" | "linked-runtime" | "enabled-runtime")
            )
    })
}

pub(crate) fn service_actions(data: &Value) -> Value {
    if data["plan"]["arguments"][1] == "status" {
        if service_status_needs_enable(&data["manager"]) {
            json!([action(None, &["service", "enable"], true)])
        } else {
            json!([])
        }
    } else {
        json!([action(None, &["service", "status"], false)])
    }
}

pub(crate) fn onboarding(data: &mut Value, config: Option<&Path>) {
    data["next_actions"] = if data["dry_run"] == true {
        json!([instr(
            "Repeat the verified init command without --dry-run to create configuration. No onboarding files were written.",
            true
        )])
    } else {
        json!([action(config, &["config", "check"], false)])
    };
}

pub(crate) fn release_actions(data: &Value) -> Value {
    match data["release_advisory"]["next_action"]["kind"].as_str() {
        Some("update") => json!([action(None, &["update"], true)]),
        Some("check") => json!([action(None, &["update", "--check"], false)]),
        Some("inspect_service") => json!([action(None, &["service", "status"], false)]),
        Some("use_install_owner") => json!([instr(
            "Use the installation owner to update this unmanaged build; agmi update is not authorized.",
            false
        )]),
        Some("unavailable") => json!([instr(
            "Release action unavailable. Inspect release evidence, storage and installation ownership; preserve retry floors and unfinished attempts. No retry or installation is authorized.",
            false
        )]),
        _ => json!([instr(
            "Release action unavailable; inspect the reported release evidence and installation ownership. No installation is authorized.",
            false
        )]),
    }
}

mod human;
pub(crate) mod ui;
mod views;
pub(crate) use human::{
    format_verbose_human, human, human_error, render_human, sanitize_for_human,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod update_throttle_tests {
    use super::*;

    #[test]
    fn update_source_throttled_projects_typed_code_and_guidance() {
        let error: anyhow::Error = agmi::lifecycle::LifecycleError {
            code: "update_source_throttled",
            message: "Release source rate-limited or temporarily throttled the request. Wait before retrying; no release was activated.",
        }
        .into();
        let value = execution(&error, None);
        assert_eq!(value["code"], "update_source_throttled");
        assert!(
            value["next_actions"]
                .to_string()
                .contains("rate-limited or temporarily throttled"),
            "{value}"
        );
    }

    #[test]
    fn profile_downgrade_refused_preserves_code_and_switch_back_action() {
        let error: anyhow::Error = agmi::lifecycle::LifecycleError {
            code: "profile_downgrade_refused",
            message: "Cannot activate a profile-unaware release while a named profile is active.",
        }
        .into();
        let value = execution(&error, None);
        assert_eq!(value["code"], "profile_downgrade_refused");
        assert!(
            value["next_actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["argv"] == json!(["agmi", "profile", "switch", "default"]))
        );
    }

    #[test]
    fn all_profile_error_codes_route_to_profile_actions_not_health() {
        for (code, expected_second) in [
            (
                "profile_invalid_name",
                Some(json!(["agmi", "profile", "create", "--help"])),
            ),
            (
                "profile_already_exists",
                Some(json!(["agmi", "profile", "create", "--help"])),
            ),
            (
                "profile_duplicate_account",
                Some(json!(["agmi", "profile", "create", "--help"])),
            ),
            (
                "profile_overlap_refused",
                Some(json!(["agmi", "profile", "create", "--help"])),
            ),
            (
                "profile_switch_busy",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_conflict",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_corrupt",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_drain_failed",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_fenced",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_quiesce_failed",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_commit_refused",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_restore_refused",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            (
                "profile_switch_verify_failed",
                Some(json!(["agmi", "profile", "switch", "--help"])),
            ),
            ("profile_not_found", None),
            ("profile_env_refused", None),
            ("profile_home_mismatch", None),
            ("profile_namespace_busy", None),
            ("profile_selection_changed", None),
            ("profile_selection_corrupt", None),
            ("profile_journal_unavailable", None),
            ("profile_startup_fenced", None),
        ] {
            let err: anyhow::Error = agmi::lifecycle::LifecycleError {
                code,
                message: "profile error",
            }
            .into();
            let value = execution(&err, None);
            let actions = value["next_actions"].as_array().expect("next_actions");
            assert_eq!(
                actions[0]["argv"],
                json!(["agmi", "profile", "list"]),
                "{code}: {value}"
            );
            if let Some(second) = expected_second {
                assert_eq!(actions[1]["argv"], second, "{code}: {value}");
            }
            assert!(
                !actions
                    .iter()
                    .any(|a| a["argv"] == json!(["agmi", "health"])),
                "{code} fell through to health: {value}"
            );
        }

        let profile_unsup: anyhow::Error = BoundaryError(
            "service_config_unsupported",
            "Profile management operates on the account-wide profile namespace; --config, --root, and --profile are unsupported.",
        )
        .into();
        let val = execution(&profile_unsup, None);
        assert_eq!(
            val["next_actions"][0]["argv"],
            json!(["agmi", "profile", "list"])
        );
        assert_eq!(
            val["next_actions"][1]["argv"],
            json!(["agmi", "profile", "--help"])
        );

        let releases_unsup: anyhow::Error = BoundaryError(
            "service_config_unsupported",
            "Managed releases use only ~/.local/share/agmi/releases; --config, --root, --profile, and AGMI_PROFILE are unsupported.",
        )
        .into();
        let rval = execution(&releases_unsup, None);
        assert_eq!(
            rval["next_actions"][0]["argv"],
            json!(["agmi", "releases", "list"])
        );
        assert!(
            REBIND_SAFETY.len() <= 160,
            "REBIND_SAFETY exceeds compact 160-byte instruction cap: {}",
            REBIND_SAFETY.len()
        );
        assert!(
            RESTORE_ORIGINS.len() <= 160,
            "RESTORE_ORIGINS exceeds compact 160-byte instruction cap: {}",
            RESTORE_ORIGINS.len()
        );
    }
}
