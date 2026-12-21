use super::common::{
    fmt_opt_bool, fmt_opt_u64, render_intervention, render_release_notice, short_chars,
    update_reason_note,
};
use super::render_actions;
use crate::cli_error::ui::{self, Ui};
use crate::cli_error::views::{
    self, CommandEffect, CommandsView, InstallServiceView, ReleasesListView, ReleasesPruneView,
    UpdateView,
};
use serde_json::Value;
use std::fmt::Write as _;

pub(super) fn render_update(out: &mut String, data: &Value, ui: &Ui) {
    let view: UpdateView = views::from_value(data);
    if let Some(advisory) = &view.release_advisory {
        render_release_notice(out, advisory, ui);
        let _ = writeln!(
            out,
            "No activation or repair performed. Installability and readiness: not assessed."
        );
        render_actions(out, &data["next_actions"], ui);
        return;
    }
    let reason = view
        .update
        .reason
        .as_deref()
        .unwrap_or("no_reason_reported");
    if reason == "installed_version_newer" && view.update.status.as_deref() == Some("current") {
        out.push_str("Update: installed version is newer than published stable.\n");
    } else {
        let _ = writeln!(
            out,
            "Update: {} ({reason})",
            ui.status_badge(view.update.status.as_deref().unwrap_or("unknown")),
        );
    }
    if let Some(note) = update_reason_note(reason) {
        let _ = writeln!(out, "Trust: {note}");
    }
    for (id, label) in [
        (view.update.current.as_ref(), "Installed"),
        (view.update.published.as_ref(), "Published stable"),
    ] {
        if let Some(id) = id {
            let _ = writeln!(
                out,
                "{label}: {} / {} / {} ({})",
                id.version.as_deref().unwrap_or("unknown"),
                id.commit.as_deref().unwrap_or("unknown"),
                id.source_dirty.as_deref().unwrap_or("unknown"),
                id.target.as_deref().unwrap_or("unknown")
            );
        }
    }
    if let Some(note) = view.repair.evidence_limit.as_deref() {
        let _ = writeln!(out, "Repair evidence: {note}");
    }
    let _ = writeln!(
        out,
        "Repair: {}",
        view.repair.status.as_deref().unwrap_or("not_requested")
    );
    if let Some(reason) = view.repair.reason.as_deref() {
        let _ = writeln!(out, "Repair reason: {reason}");
    }
    let repair = &view.repair;
    if repair.receipt_status.is_some()
        || repair.eligible_count.is_some()
        || repair.applied_count.is_some()
    {
        let _ = writeln!(
            out,
            "Repair receipt: {} · execution={} · eligible={} ineligible={} applied={} skipped={}",
            repair.receipt_status.as_deref().unwrap_or("unknown"),
            repair.execution.as_deref().unwrap_or("unknown"),
            fmt_opt_u64(repair.eligible_count),
            fmt_opt_u64(repair.ineligible_count),
            fmt_opt_u64(repair.applied_count),
            fmt_opt_u64(repair.skipped_count)
        );
    }
    if repair.details_truncated == Some(true) {
        out.push_str("Repair details truncated");
        if let Some(missing) = &repair.omitted {
            let _ = write!(
                out,
                " · omitted: eligible={} ineligible={} applied={} skipped={}",
                fmt_opt_u64(missing.eligible),
                fmt_opt_u64(missing.ineligible),
                fmt_opt_u64(missing.applied),
                fmt_opt_u64(missing.skipped)
            );
        }
        out.push('\n');
    }
    if let Some(rest) = &repair.restoration {
        let _ = write!(
            out,
            "Restoration: runtime={} · manager={} · verified={}",
            rest.runtime.as_deref().unwrap_or("unknown"),
            rest.manager_action.as_deref().unwrap_or("unknown"),
            fmt_opt_bool(rest.verified)
        );
        for (label, field) in [
            ("previous runtime", &rest.prior_runtime),
            ("health timer", &rest.health_timer),
            ("enablement", &rest.enablement),
            ("pause", &rest.pause_state),
            ("reason", &rest.reason),
            ("failure", &rest.failure_code),
        ] {
            if let Some(value) = field {
                let _ = write!(out, " · {label}={value}");
            }
        }
        out.push('\n');
    }
    if let Some(status) = view.update.doctor_status.as_deref() {
        let _ = writeln!(
            out,
            "Doctor: {status}; observed release: {}",
            view.update.doctor_release.as_deref().unwrap_or("unknown")
        );
    }
    if let Some(ev) = &view.installation {
        let _ = writeln!(
            out,
            "Activation: {}; service: {}; failure: {}",
            ev.activation, ev.service, ev.failure_code
        );
    }
    if view.update.dry_run == Some(true) {
        let _ = writeln!(out, "No activation or repair performed.");
    }
    if let Some(readiness) = &view.readiness {
        let decision = &data["readiness"]["operator_decision"];
        if let (Some(action), Some(scope), Some(reason)) = (
            decision["action"].as_str(),
            decision["scope"].as_str(),
            decision["reason"].as_str(),
        ) {
            let _ = writeln!(
                out,
                "Readiness: {} · {scope} · {reason}",
                if action == "none" {
                    "CLEAR".to_owned()
                } else {
                    action.to_ascii_uppercase()
                }
            );
        }
        if let Some(required) = data["readiness"]["operator_action_required"].as_bool() {
            let note = if required {
                " (operator required or undetermined; see Readiness above)"
            } else {
                " (see Readiness above)"
            };
            let _ = writeln!(out, "Legacy operator_action_required={required}{note}.");
        }
        render_intervention(out, readiness, ui);
        super::common::render_action_list(out, &data["readiness"]["next_actions"], Some(ui), true);
    } else {
        let _ = writeln!(out, "Readiness: not assessed.");
    }
    let _ = writeln!(
        out,
        "Update success is separate from readiness; retained uncertainty and upstream waits are not erased."
    );
    render_actions(out, &data["next_actions"], ui);
}

pub(super) fn render_commands(out: &mut String, data: &Value, ui: &Ui) {
    let view: CommandsView = views::from_value(data);
    let _ = writeln!(out, "{} ({}):", ui.bold("Commands"), view.commands.len());
    for cmd in &view.commands {
        let effects: Vec<String> = [
            (cmd.network_reads.as_ref(), "net-read"),
            (cmd.network_writes.as_ref(), "net-write"),
            (cmd.model_calls.as_ref(), "model"),
            (cmd.local_writes.as_ref(), "local-write"),
        ]
        .into_iter()
        .filter_map(|(effect, lbl)| match effect {
            Some(CommandEffect::Flag(true)) => Some(lbl.to_owned()),
            Some(CommandEffect::Conditional(cond)) => Some(format!("{lbl} ({cond})")),
            _ => None,
        })
        .collect();
        let effect_text = if effects.is_empty() {
            "read-only".to_owned()
        } else {
            effects.join(", ")
        };
        let _ = writeln!(
            out,
            "  {:<24} {effect_text}",
            cmd.name.as_deref().unwrap_or("?")
        );
    }
    if let Some(legend) = data["output_contract"]["exit_codes"].as_object() {
        let _ = writeln!(out, "{}", ui.bold("Exit codes:"));
        for (command, codes) in legend {
            if let Some(codes) = codes.as_object() {
                let _ = write!(out, "  {command}:");
                for (index, (code, meaning)) in codes.iter().enumerate() {
                    if index > 0 {
                        out.push(';');
                    }
                    let _ = write!(out, " {code}={}", meaning.as_str().unwrap_or("unknown"));
                }
                out.push('\n');
            }
        }
    }
    let _ = writeln!(
        out,
        "Use `agmi <command> --help` for usage or `agmi --json commands` for full machine metadata."
    );
}

pub(super) fn render_releases_list(out: &mut String, data: &Value, ui: &Ui) {
    let view: ReleasesListView = views::from_value(data);
    let count = view.count.unwrap_or(0);
    let root = view
        .root
        .as_deref()
        .unwrap_or("~/.local/share/agmi/releases");
    if let Some(total) = view.total_bytes {
        let _ = writeln!(
            out,
            "{} {count} · {} total ({root})",
            ui.bold("Managed releases:"),
            ui::format_bytes(total)
        );
    } else {
        let _ = writeln!(out, "{} {count} ({root})", ui.bold("Managed releases:"));
    }
    for (label, verified) in [
        (
            "unit, binary or rollback references",
            view.references_verified,
        ),
        ("running process scan", view.process_scan_verified),
    ] {
        if verified == Some(false) {
            let _ = writeln!(
                out,
                "  Protection evidence unavailable: {label}. Pruning is blocked."
            );
        }
    }
    if view.update_in_progress == Some(true) {
        let _ = writeln!(
            out,
            "  {} update transaction (.update-state.json) in progress; pruning is blocked.",
            ui.warn("Notice:")
        );
    } else if view.references_verified != Some(false)
        && view.process_scan_verified != Some(false)
        && let Some(n) = view.reclaimable_count.filter(|n| *n > 0)
    {
        let sz = ui::format_bytes(view.reclaimable_bytes.unwrap_or(0));
        let noun = if n == 1 { "release" } else { "releases" };
        let _ = writeln!(
            out,
            "  Reclaimable (--keep 2): {n} {noun} ({sz}) — preview with `agmi releases prune --keep 2 --dry-run`"
        );
    }
    if let Some(orphans) = view.orphaned_temp_count.filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "  Orphaned staging entries: {orphans} (preserved by `agmi releases prune`; inspect and remove manually if blocking a managed rollback/handoff)"
        );
    }
    if view.releases.is_empty() {
        let _ = writeln!(out, "  no managed releases found");
        return;
    }
    for row in &view.releases {
        let modified = row
            .modified_at
            .filter(|t| *t > 0)
            .map_or_else(|| "unknown".to_owned(), |t| ui.format_datetime(t));
        let mut tags = Vec::new();
        if row.current == Some(true) {
            tags.push(ui.ok("current"));
        }
        if row.rollback_target == Some(true) {
            tags.push(ui.accent("rollback"));
        }
        if row.active_process == Some(true) {
            tags.push(ui.warn("active_proc"));
        }
        if row.unit_or_bin_referenced == Some(true) && row.current != Some(true) {
            tags.push(ui.warn("referenced"));
        }
        let tag_str = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(", "))
        };
        let _ = writeln!(
            out,
            "  {}  v{:<8} {}  {:>9}  {modified}{tag_str}",
            short_chars(row.id.as_deref().unwrap_or("?"), 16, false),
            row.version.as_deref().unwrap_or("?"),
            row.target.as_deref().unwrap_or("?"),
            ui::format_bytes(row.size_bytes.unwrap_or(0))
        );
    }
}

pub(super) fn render_releases_prune(out: &mut String, data: &Value, ui: &Ui) {
    let view: ReleasesPruneView = views::from_value(data);
    let dry_run = view.dry_run == Some(true);
    let kept = view
        .kept_count
        .or_else(|| view.kept.as_ref().map(|a| a.len() as u64))
        .unwrap_or(0);
    let pruned = view.pruned_count.unwrap_or(view.pruned.len() as u64);
    let _ = writeln!(
        out,
        "{} keep={} · kept={kept} · {}={pruned} ({})",
        if dry_run {
            ui.accent("Release prune preview (dry run):")
        } else {
            ui.ok("Release prune complete:")
        },
        view.keep.unwrap_or(2),
        if dry_run { "would_prune" } else { "pruned" },
        ui::format_bytes(view.reclaimed_bytes.unwrap_or(0))
    );
    let verb = if dry_run { "would remove" } else { "removed" };
    for row in &view.pruned {
        let _ = writeln!(
            out,
            "  - {verb} {} (v{}, {})",
            short_chars(row.id.as_deref().unwrap_or("?"), 16, false),
            row.version.as_deref().unwrap_or("?"),
            ui::format_bytes(row.size_bytes.unwrap_or(0))
        );
    }
    if let Some(unowned) = view.unowned_temp_entries.filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "  Unowned staging entries preserved: {unowned} (not deleted by prune; inspect and remove manually if blocking a managed rollback/handoff)"
        );
    }
    if dry_run {
        let _ = writeln!(out, "No files were deleted.");
    }
}

pub(super) fn render_install_or_service(out: &mut String, kind: &str, data: &Value, ui: &Ui) {
    let view: InstallServiceView = views::from_value(data);
    let (stage, activation, service) = match &view.installation {
        Some(inst) => (&inst.stage, &inst.activation, &inst.service),
        None => (&view.stage, &view.activation, &view.service),
    };
    let is_status = kind == "service"
        && (view.plan.arguments.get(1).map(String::as_str) == Some("status")
            || data["arguments"][1] == "status"
            || stage.as_str() == Some("status"));
    if is_status && view.dry_run == Some(true) {
        out.push_str("Plan only: service status was not queried; run agmi service status.\n");
        return;
    }
    let installed_release = view
        .manager
        .as_ref()
        .and_then(|m| m.installed_release.as_deref());
    if is_status {
        let label =
            installed_release.map_or_else(|| "none".to_owned(), |id| short_chars(id, 16, false));
        let _ = writeln!(
            out,
            "{} installed_release={label}",
            ui.bold("Service status:")
        );
    } else {
        let _ = writeln!(
            out,
            "{kind}: stage={stage}, activation={activation}, service={service}"
        );
    }
    if view.dry_run == Some(true) {
        let _ = writeln!(out, "Dry run: no installer changes.");
    }
    if let Some(manager) = &view.manager {
        for (label, unit) in [
            ("Controller", &manager.controller),
            ("Last health probe", &manager.health_probe),
            ("Health timer", &manager.health_timer),
        ] {
            let _ = write!(
                out,
                "{label}: {}/{}",
                unit.active.as_deref().unwrap_or("unavailable"),
                unit.substate.as_deref().unwrap_or("unavailable")
            );
            if let Some(ufs) = unit
                .unit_file_state
                .as_deref()
                .filter(|s| *s != "unavailable")
            {
                let _ = write!(out, "; unit_file_state {ufs}");
            }
            if let Some(loaded) = unit.loaded_release.as_deref() {
                let _ = write!(out, "; release {}", short_chars(loaded, 16, false));
                if let Some(installed) = installed_release
                    && loaded != installed
                {
                    let _ = write!(
                        out,
                        " ({})",
                        ui.warn(&format!(
                            "mismatch vs installed {}",
                            short_chars(installed, 16, false)
                        ))
                    );
                }
            }
            if let Some(pid) = unit.pid {
                let _ = write!(out, "; PID {pid}");
            }
            if let Some(result) = unit.result.as_deref() {
                let _ = write!(out, "; result {result}");
            }
            if let Some(code) = unit.exit_code {
                let _ = write!(out, "; exit {code}");
            }
            if let Some(error) = unit.error.as_deref() {
                let _ = write!(out, "; {error}");
            }
            let _ = writeln!(out);
        }
    }
    render_actions(out, &data["next_actions"], ui);
}
