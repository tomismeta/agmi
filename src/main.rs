#![deny(unsafe_code)]

mod cli_error;
mod spool_cli;

use agmi::{
    admin,
    capability::LaneId,
    config::{Config, NetworkConfig},
    doctor, epoch, health, lifecycle, logs, profile, registration, runtime, update,
};
use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    path::{Path, PathBuf},
};

const SCHEMA: &str = "agmi.cli.v1";
const PREVIEW_LOCKS: &str = "Legacy or config-only preview may create persistent writer/admission lock files; no configuration or journal conversion.";
const BATCH_EXIT: &str = "With --epochs --confirm, partial=true can exit 0. Inspect partial and per-epoch results. Exit 1 if all_failed, halted_after_unknown, or aggregate report publication or durability failed.";

#[derive(Parser)]
#[command(
    name = "agmi",
    version,
    about = "Agent network harness — Agents Gonna Mine (Make) It",
    long_about = "Agents Gonna Mine (Make) It\n\nAgent network harness. Schedule, submit, recover.\nAnswer and judge on MinePOA with standalone omp, Hermes, or OpenClaw. Mining is model-free.\n\nNew installations are paused; diagnostics never submit work.",
    after_help = "EVERYDAY WORKFLOW\n  agmi health                 Check core and individual lane health\n  agmi status                 Inspect local participation evidence\n  agmi doctor                 Distinguish automatic waits from intervention\n  agmi doctor --repair        Explicitly authorize eligible guarded repairs\n  agmi logs --follow          Follow sanitized local events\n  agmi operations list --outstanding  Inspect non-terminal operations\n  agmi update --check         Network read and passive user-cache write\n  agmi update                 Update, convert if needed, restore prior intent\n  agmi update --repair        Update and authorize guarded repairs\n  agmi update --migrate       Stopped, boot-disabled maintenance only if converting\n\nUpdates preserve identity, configuration, guidance, credentials and participation intent.\nNecessary conversion may advance generation/revisions and invalidate stale grants/captures.\nUnknown submissions are never replayed or erased by maintenance.\nUse agmi <command> --help for examples and agmi --json commands for effects and exit codes."
)]
struct Cli {
    #[arg(help = "Local TOML configuration. Credentials are referenced, never embedded")]
    #[arg(long, global = true, conflicts_with_all = ["root", "profile", "managed_active"])]
    config: Option<PathBuf>,
    #[arg(
        help = "Portable single-directory root (<DIR>/config.toml, <DIR>/state, <DIR>/spool). Mutually exclusive with --config and --profile; account locks remain pinned to OS passwd home"
    )]
    #[arg(long, global = true, conflicts_with_all = ["config", "profile", "managed_active"], value_name = "DIR")]
    root: Option<PathBuf>,
    #[arg(
        help = "Named profile under ~/.local/share/agmi-profiles/<NAME> (or 'default' for ~/.config/agmi/config.toml). Mutually exclusive with --config and --root"
    )]
    #[arg(long, global = true, conflicts_with_all = ["config", "root", "managed_active"], value_name = "NAME")]
    profile: Option<String>,
    #[arg(long, global = true, hide = true, conflicts_with_all = ["config", "root", "profile"])]
    managed_active: bool,
    #[arg(help = "Emit a versioned JSON envelope")]
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

fn hide_profile_target_args(mut sub: clap::Command) -> clap::Command {
    for arg in ["config", "root", "profile"] {
        if sub.get_arguments().any(|a| a.get_id() == arg) {
            sub = sub.mut_arg(arg, |a| a.hide(true));
        }
    }
    let names: Vec<String> = sub
        .get_subcommands()
        .map(|child| child.get_name().to_owned())
        .collect();
    for name in names {
        sub = sub.mut_subcommand(name, hide_profile_target_args);
    }
    sub
}

fn cli_command() -> clap::Command {
    let mut cmd = Cli::command();
    cmd.build();
    cmd.mut_subcommand("profile", hide_profile_target_args)
}

fn render_custom_profile_help(arguments: &[std::ffi::OsString]) -> Option<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut short_help = false;
    let mut iter = arguments.iter().skip(1);
    while let Some(raw) = iter.next() {
        let s = raw.to_string_lossy();
        if s == "-h" {
            short_help = true;
            continue;
        }
        if s == "--help" || s == "--json" {
            continue;
        }
        if matches!(s.as_ref(), "--config" | "--root" | "--profile") {
            let _ = iter.next();
            continue;
        }
        if s.starts_with('-') {
            continue;
        }
        tokens.push(s.into_owned());
    }
    let path: &[String] = match tokens.first().map(String::as_str) {
        Some("help") => &tokens[1..],
        _ => &tokens[..],
    };
    if path.first().map(String::as_str) != Some("profile") {
        return None;
    }
    let mut root = cli_command();
    let mut current: &mut clap::Command = &mut root;
    for segment in path {
        current = current.find_subcommand_mut(segment)?;
    }
    let rendered = if short_help && tokens.first().map(String::as_str) != Some("help") {
        current.render_help()
    } else {
        current.render_long_help()
    };
    Some(rendered.to_string())
}

fn network_options(
    profile: Option<&Path>,
    chain: Option<&str>,
    base_url: Option<&str>,
) -> Result<NetworkConfig> {
    let mut network = profile
        .map(NetworkConfig::read_profile)
        .transpose()?
        .unwrap_or_default();
    if let Some(chain) = chain {
        network.chain = chain.into();
    }
    if let Some(origin) = base_url {
        network.base_url = origin.into();
    }
    network.validate_origin_and_api()?;
    Ok(network)
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Inspect the compiled release identity without loading configuration")]
    BuildInfo {
        #[arg(
            help = "Emit the raw installer manifest even with --json (explicit envelope exception)"
        )]
        #[arg(long)]
        manifest: bool,
        #[arg(help = "Emit the raw installer capability probe without loading configuration")]
        #[arg(long, conflicts_with = "manifest")]
        installer_capabilities: bool,
    },
    #[command(
        about = "Explicitly create a hosted identity, or inspect local registration evidence"
    )]
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    #[command(
        about = "Verify an existing hosted credential and create read-only, paused configuration"
    )]
    Init {
        #[arg(
            help = "Expected public address. Required for --key-stdin and custom networks; auto-discovered from MinePOA for fresh --api-key-file or interactive prompt"
        )]
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        chain: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(
            help = "Network defaults, trust and API route templates; contains no credential value"
        )]
        #[arg(long)]
        network_config: Option<PathBuf>,
        #[arg(help = "Reference an existing private credential; never copy or replace it")]
        #[arg(long, conflicts_with_all = ["key_stdin", "key_prompt"])]
        api_key_file: Option<PathBuf>,
        #[arg(help = "Read a key from stdin, never from a command argument")]
        #[arg(long, requires = "account")]
        key_stdin: bool,
        #[arg(help = "Prompt on the controlling terminal with echo disabled (the default)")]
        #[arg(long, conflicts_with = "key_stdin")]
        key_prompt: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(help = "Configure primary-only MinePOA trust without the official mirror companion")]
        #[arg(long)]
        no_mirror: bool,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(
        about = "Replace a local credential only after paused/stopped and same-identity checks"
    )]
    Credentials {
        #[command(subcommand)]
        command: CredentialCommand,
    },
    #[command(
        about = "Install a fresh stopped release, or only publish a verified release with --stage-only"
    )]
    Install {
        #[arg(long)]
        binary: PathBuf,
        #[arg(help = "Expected digest obtained through an operator-trusted channel")]
        #[arg(long)]
        sha256: String,
        #[arg(help = "Publish a verified release only; never select, enable, stop or start units")]
        #[arg(long)]
        stage_only: bool,
        #[arg(
            help = "Select the current journal format over supported older formats; stays stopped"
        )]
        #[arg(long, conflicts_with = "stage_only")]
        migration_only: bool,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "Update to latest, convert when needed, and restore prior operating intent")]
    #[command(after_help = r#"EXAMPLES
  agmi update --check
  agmi update
  agmi update --drain-seconds 300
  agmi update --repair
  agmi update --dry-run
  agmi update --binary /path/to/agmi --sha256 <trusted-digest>
  agmi update --proposal proposal.json

Default source: published stable releases from tomismeta/agmi, never main.
Checks/dry runs never execute incoming code or assess operational compatibility.
--check needs no configuration or journal. It reads the network and writes passive
release metadata to the private user cache; it never activates, repairs or converts.
Plain update stops cleanly when needed, performs supported policy-preserving
conversion, verifies local structure and restores prior service/timer/boot/pause
intent. Previously stopped or paused participation is never turned on by default.
Incomplete work stays pinned to its verified target.

--migrate leaves services stopped and boot-disabled only when converting; a
compatible target follows ordinary update and may restore activity.
--stopped suppresses runtime/timer restart, not boot activation or participation intent.
--migration-only --stopped selects a bootstrap release without conversion or boot activation.
--proposal FILE|- reads private JSON (64 KiB maximum); only explicit '-' reads stdin.
Preparation is not a dry run: it may stop services and leave a pinned decision.
Use --json and private output files. Review the exact request, release and token.
Changed or unproven risk needs separate explicit --accept-risk-change approval
matching --expected-token. No policy, initial adoption or risk approval is inferred.
Changed revisions may invalidate stale grants/captures, never reset accounting.
Earlier frozen clients lacking latest discovery or newer journal format support
need a one-time trusted new executable invoked directly.
--repair authorizes only guarded refusal recovery, not abandonment or replay.
Managed updates use the default configuration. Remote outages are separate from
installation success. --force bypasses only the active AnswerLoop drain wait;
there is no automatic risk approval or older-journal rollback."#)]
    Update {
        #[arg(help = "Select a retained compatible release instead of downloading")]
        #[arg(long, group = "update_source", conflicts_with_all = ["binary", "sha256"])]
        release: Option<String>,
        #[arg(help = "Select a local binary instead of downloading; requires its trusted digest")]
        #[arg(long, group = "update_source", requires = "sha256")]
        binary: Option<PathBuf>,
        #[arg(long, requires = "binary")]
        sha256: Option<String>,
        #[arg(help = "Internal compare-and-swap fence for incoming verified installer handoff")]
        #[arg(long, hide = true, requires = "update_source", conflicts_with_all = ["check", "repair", "dry_run"])]
        expected_release: Option<String>,
        #[arg(
            help = "Read latest stable over the network and write only passive user-cache evidence"
        )]
        #[arg(long, conflicts_with_all = ["release", "binary", "sha256", "stopped", "dry_run", "repair", "migrate"])]
        check: bool,
        #[arg(
            help = "Authorize guarded refusal repairs and legacy identity normalization after update/no-op"
        )]
        #[arg(long)]
        repair: bool,
        #[arg(help = "Leave runtime and timer stopped after activation; does not disable boot")]
        #[arg(long)]
        stopped: bool,
        #[arg(
            help = "Bootstrap only with --stopped; disables boot activation without converting, starting or repairing"
        )]
        #[arg(long, requires = "stopped", conflicts_with_all = ["check", "repair"])]
        migration_only: bool,
        #[arg(
            help = "Leave stopped and boot-disabled only when converting; compatible targets follow ordinary update"
        )]
        #[arg(long, conflicts_with_all = ["repair", "migration_only"])]
        migrate: bool,
        #[arg(help = "Private JSON (64 KiB); preparation may stop services; only '-' reads stdin")]
        #[arg(long, conflicts_with = "check", value_name = "FILE|-")]
        proposal: Option<PathBuf>,
        #[arg(help = "Apply the exact prepared token; requires an explicit selected-release pin")]
        #[arg(long, requires = "release", conflicts_with_all = ["binary", "sha256"])]
        expected_token: Option<String>,
        #[arg(help = "Explicit risk approval; must equal --expected-token")]
        #[arg(long, requires = "expected_token")]
        accept_risk_change: Option<String>,
        #[arg(
            long,
            requires = "release",
            conflicts_with_all = ["expected_token", "accept_risk_change", "check", "dry_run", "migration_only"],
            help = "Read exact migration approval from a private JSON file"
        )]
        approval_file: Option<PathBuf>,
        #[arg(help = "Show the update/repair plan without applying changes")]
        #[arg(long)]
        dry_run: bool,
        #[arg(
            help = "Wait up to this many seconds for an active AnswerLoop run to finish before stopping"
        )]
        #[arg(long, conflicts_with_all = ["check", "migration_only"], value_parser = clap::value_parser!(u64).range(0..=3600))]
        drain_seconds: Option<u64>,
        #[arg(
            help = "Interrupt any active AnswerLoop run immediately instead of deferring the update"
        )]
        #[arg(long, conflicts_with_all = ["check", "migration_only"])]
        force: bool,
    },
    #[command(about = "Explicit user-systemd controls; never change participation pause")]
    Service {
        #[arg(value_parser = ["status", "start", "stop", "restart", "enable", "disable"])]
        action: String,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(
        about = "Inspect or safely prune retained managed releases under ~/.local/share/agmi/releases"
    )]
    Releases {
        #[command(subcommand)]
        command: ReleasesCommand,
    },
    #[command(
        about = "Manage single-active named profiles under ~/.local/share/agmi-profiles/<name>",
        after_help = "Profile management operates on the account-wide profile namespace\n(~/.local/share/agmi-profiles and 'default' at ~/.config/agmi/config.toml).\nDo not pass --config, --root, or --profile to profile subcommands.\n\nUse `agmi --profile <name> <command>` when targeting a specific profile with\nother commands (for example `agmi --profile secondary status`)."
    )]
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    #[command(about = "Inspect private recovery evidence or reconcile an already-bound request")]
    Recover {
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    #[command(about = "Run the supervised participation loop using the configured modes")]
    Run {
        #[arg(
            help = "Perform one bounded cycle (may call models and submit eligible work) and exit"
        )]
        #[arg(long)]
        once: bool,
    },
    #[command(about = "Inspect local durable state without contacting MinePOA or a model")]
    #[command(
        after_help = "Local snapshot only; no network or model calls. Exit zero means the snapshot was\nread successfully, not that participation is healthy; use health for that check.\nOperational health and retained risk are separate. Historical unknowns do not fail\nan open fresh-work path; actual blockers and unavailable current evidence still do.\nCurrent actions precede background reconciliation. --verbose shows retained detail.\n--watch refreshes the read-only local snapshot periodically until Ctrl-C.\nWith --json, --watch emits one compact agmi.cli.v1 status JSON object per line\non startup and whenever durable status changes (no ANSI escapes)."
    )]
    Status {
        #[arg(
            help = "Include bounded retained diagnostic evidence (use --json --verbose for complete arrays)"
        )]
        #[arg(long, conflicts_with = "brief")]
        verbose: bool,
        #[arg(
            help = "Show a compact multi-line summary (one headline plus one line per lane; no private txids)"
        )]
        #[arg(long, conflicts_with_all = ["verbose", "watch"])]
        brief: bool,
        #[arg(
            help = "Refresh local status periodically (read-only SQLite, no network/model calls)"
        )]
        #[arg(long, conflicts_with = "brief")]
        watch: bool,
        #[arg(help = "Refresh interval in seconds for --watch (1..=300)")]
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=300))]
        interval: u64,
    },
    #[command(
        about = "Diagnose unattended progress; optionally apply guarded local evidence repairs"
    )]
    #[command(
        after_help = "EXAMPLES\n  agmi doctor\n  agmi --json doctor\n  agmi doctor --repair\n\nEXIT CODES\n  0  Unattended path exists and repair (if requested) did not fail\n  1  Operator action required, undetermined path, or repair failed\n  2  Invalid CLI arguments\n\nRead-only by default. Exit zero means an unattended path exists and repair did not\nfail; it is not a healthy or settled outcome. Inspect operational health separately.\n--repair authorizes only evidence-proven refusal recovery and eligible legacy\nidentity normalization. It never clears blanket unknowns, replays uncertain work,\nverifies identity, replaces credentials, raises budgets or changes retry deadlines.\nCurrent blockers take precedence over background reconciliation. Automatic recovery\nis a retained path, not a promise that old outcomes will ever resolve."
    )]
    Doctor {
        #[arg(
            help = "Apply eligible local repairs, briefly stopping/restoring a matching managed runtime if needed"
        )]
        #[arg(long)]
        repair: bool,
        #[arg(
            help = "Include bounded retained diagnostic evidence (use --json --verbose for complete arrays)"
        )]
        #[arg(long)]
        verbose: bool,
    },
    #[command(
        about = "Inspect sanitized read progress, failures and retry deadlines without network access"
    )]
    Reads {
        #[arg(help = "Show every background historical job/receipt read instead of grouping them")]
        #[arg(long)]
        all: bool,
    },
    #[command(
        about = "Inspect sanitized durable operations without exposing bearer IDs or payloads"
    )]
    Operations {
        #[command(subcommand)]
        command: OperationsCommand,
    },
    #[command(
        about = "Inspect local epoch evidence (defaults to latest local work epoch); --refresh reads public reports and writes the private report cache",
        after_help = "Exit 0 means the report succeeded, not that participation is healthy. A failed refresh (refresh_ok=false) exits 1."
    )]
    Epoch {
        #[arg(long, alias = "epoch", conflicts_with = "recent")]
        work_epoch: Option<u64>,
        #[arg(long, conflicts_with = "recent")]
        close_epoch: Option<u64>,
        #[arg(
            help = "Show bounded local overviews for the N most recent distinct local work epochs (1..=20; no network calls)"
        )]
        #[arg(
            long,
            value_name = "N",
            value_parser = clap::value_parser!(u16).range(1..=20),
            conflicts_with_all = ["work_epoch", "close_epoch", "refresh", "raw", "before"]
        )]
        recent: Option<u16>,
        #[arg(
            help = "Public network read without credentials and private report-cache write; without --close-epoch, probe up to 4 candidate closes for a binding match"
        )]
        #[arg(long)]
        refresh: bool,
        #[arg(help = "Also verify and filter the larger raw close record")]
        #[arg(long, requires = "refresh")]
        raw: bool,
        #[arg(help = "Include private answer text, captured history and remote bindings")]
        #[arg(long)]
        private: bool,
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        before: Option<i64>,
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: u16,
    },
    #[command(
        about = "Check sanitized local liveness and participation evidence without side effects"
    )]
    #[command(
        after_help = "EXIT CODES\n  0  Operationally clear under the selected checks\n  1  Unhealthy, blocked, degraded, or local evidence unavailable\n  2  Invalid CLI arguments\n  3  Proven timed or in-flight wait (only with --managed-exit; JSON ok=false)\n\nLocal checks for controller, answer, judge and mine; no network or model calls.\nExit zero means operationally clear under the selected checks, not remote finality.\nRetained unknowns and accepted work awaiting finality can require risk attention\nwhile healthy remains true, under finite or unbounded policy. Actual capacity or\nsame-work blockers, overdue local execution and unavailable current evidence still\nfail the check. Fresh complete empty judging inventory is healthy idle; stale or\npartial inventory is not proof of no work. Unknown outcomes never authorize replay.\n--verbose shows full evidence; model failures describe native completion, not receipt errors."
    )]
    Health {
        #[arg(help = "Include complete retained diagnostic evidence")]
        #[arg(long, conflicts_with = "summary")]
        verbose: bool,
        #[arg(
            help = "Emit a compact 3-axis summary (controller, participation, historical reconciliation)"
        )]
        #[arg(long, conflicts_with = "verbose")]
        summary: bool,
        #[arg(
            help = "Exit 3 for a proven timed or in-flight wait; intended for the managed health unit"
        )]
        #[arg(long)]
        managed_exit: bool,
        #[arg(
            help = "Stale heartbeat/observation limit; raised to the configured cycle timing floor"
        )]
        #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(1..))]
        stale_seconds: u64,
        #[arg(help = "Maximum age of current queued/pending work; excludes background recovery")]
        #[arg(long, default_value_t = 1800, value_parser = clap::value_parser!(u64).range(1..))]
        work_seconds: u64,
        #[arg(
            help = "Grace from first observation of the current epoch before requiring an answer"
        )]
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..))]
        answer_grace_seconds: u64,
        #[arg(
            help = "Require resumed active capabilities; false still requires a live controller"
        )]
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        expect_participation: bool,
        #[arg(help = "Minimum free MiB on the state filesystem; zero disables this guard")]
        #[arg(long, default_value_t = 128)]
        min_free_mib: u64,
    },
    #[command(about = "Discover, inspect, validate or atomically update configuration")]
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    #[command(about = "Privately inspect or update model guidance through stdin")]
    Guidance {
        #[command(subcommand)]
        command: GuidanceCommand,
    },
    #[command(about = "Inspect or fence one lane independently of its configured mode")]
    #[command(
        after_help = "EXAMPLES\n  agmi lane show answer\n  agmi --json lane show answer\n  agmi --json lane pause answer --expected-control <control-token>\n  agmi lane resume answer --expected-control <current-control-token> --wait-seconds 30\n\nRead data.desired.control_token from `agmi --json lane show <lane>` before each\nchange (human `lane show` prints `token=redacted`). This token is not a config file\nrevision. A current-token no-op does not advance control revision.\nPause acknowledges a local admission fence, not remote cancellation or settlement.\nAlready-started native work and remote jobs may continue; dispatch uncertainty is\nreported separately. Resume removes only this lane override, grants no retry right,\nand does not prove admission open. Desired configuration, journal closure and runtime\nobservations are distinct. --wait-seconds bounds lock/write acquisition (1..=300,\ndefault 30), not stalled OS I/O or a remote completion deadline. No model or guidance\nfiles are loaded by lane commands."
    )]
    Lane {
        #[command(subcommand)]
        command: LaneCommand,
    },
    #[command(
        about = "Durably prevent new submissions and model work; optionally drain active work first"
    )]
    Pause {
        #[arg(
            help = "Wait up to this many seconds for active work to settle before pausing (1..=3600). New AnswerLoop launches are held during the wait; single-shot Answer/Judge admission continues until the pause commits and is included in residual verification"
        )]
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        drain_seconds: Option<u64>,
    },
    #[command(about = "Explicitly resume configured capabilities (does not change their modes)")]
    Resume,
    #[command(
        about = "Abandon interrupted model-only work while stopped; never refunds execution exposure or resets sent requests"
    )]
    RecoverModel,
    #[command(about = "Read sanitized local runtime events")]
    #[command(
        after_help = "EXAMPLES\n  agmi logs --limit 50\n  agmi logs --reverse --limit 20\n  agmi logs --follow\n  agmi --json logs --follow\n\nDefault human output prints the retained tail oldest-first to match --follow.\nPass --reverse for newest-first. JSON output preserves newest-first array order.\nJSON following emits one agmi.cli.v1 log_event envelope per line. No credentials,\nguidance or private event detail is read. Ctrl-C or SIGTERM stops following.\nRetention gaps or journal replacement stop the stream rather than silently skipping."
    )]
    Logs {
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
        #[arg(help = "Follow newly recorded sanitized events without network requests")]
        #[arg(long, short, conflicts_with = "reverse")]
        follow: bool,
        #[arg(help = "Print newest events first in human output (cannot combine with --follow)")]
        #[arg(long, conflicts_with = "follow")]
        reverse: bool,
    },
    #[command(about = "Print shell completions; does not install or modify shell files")]
    #[command(
        after_help = "EXAMPLES\n  agmi completions bash\n  agmi completions zsh\n  agmi completions fish\n\nPrints a script to stdout; choose where to install it in your shell configuration.\nWith --json, returns the script in the normal envelope. No configuration is loaded."
    )]
    Completions {
        #[arg(value_parser = ["bash", "zsh", "fish"])]
        shell: String,
    },
    #[command(about = "Show configured model routes without starting a harness")]
    Agents,
    #[command(
        about = "Privately replay a historical answer operation locally without submitting to MinePOA"
    )]
    Simulate {
        #[command(subcommand)]
        command: SimulateCommand,
    },
    #[command(
        about = "Manage a local POSIX spool for external async agents (zero SQLite, network, or key access)"
    )]
    Spool {
        #[command(subcommand)]
        command: spool_cli::SpoolCommand,
    },
    #[command(about = "Discover commands, effects and exit codes")]
    Commands,
}

#[derive(Subcommand)]
enum SimulateCommand {
    #[command(
        about = "Simulate AnswerLoop against a recorded historical answer operation or epoch range (read-only journal, zero submissions)",
        after_help = BATCH_EXIT
    )]
    Answer {
        #[arg(help = "Historical answer operation ID to reconstruct from the local journal")]
        #[arg(long, conflicts_with = "epochs", required_unless_present = "epochs")]
        operation: Option<i64>,
        #[arg(
            help = "Inclusive historical epoch range START-END (max 20 epochs) to batch-simulate sequentially"
        )]
        #[arg(
            long,
            conflicts_with = "operation",
            required_unless_present = "operation",
            value_name = "START-END",
            value_parser = parse_cli_epoch_range
        )]
        epochs: Option<(u64, u64)>,
        #[arg(
            help = "Override number of independent pitches (1..=8; forbidden with --start-from submitted)"
        )]
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=8))]
        pitch_count: Option<u32>,
        #[arg(help = "Override maximum Sharpen+Select rounds (0..=6)")]
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=6))]
        max_sharpen_rounds: Option<u32>,
        #[arg(
            help = "Shorthand override for all stage model routes (e.g. model or harness:model@reasoning)"
        )]
        #[arg(long)]
        model: Option<String>,
        #[arg(help = "Override Pitch model route (e.g. model or harness:model@reasoning)")]
        #[arg(long)]
        pitch_model: Option<String>,
        #[arg(help = "Override Sharpen model route")]
        #[arg(long)]
        sharpen_model: Option<String>,
        #[arg(help = "Override Select model route")]
        #[arg(long)]
        select_model: Option<String>,
        #[arg(help = "Override rubric file (bounded regular UTF-8 file <= 16 KiB)")]
        #[arg(long)]
        rubric_file: Option<PathBuf>,
        #[arg(help = "Override user guidance file (bounded regular UTF-8 file <= 64 KiB)")]
        #[arg(long)]
        user_guidance_file: Option<PathBuf>,
        #[arg(help = "Override Sharpen guidance file (bounded regular UTF-8 file <= 16 KiB)")]
        #[arg(long)]
        sharpen_guidance_file: Option<PathBuf>,
        #[arg(help = "Override Select guidance file (bounded regular UTF-8 file <= 16 KiB)")]
        #[arg(long)]
        select_guidance_file: Option<PathBuf>,
        #[arg(
            help = "Start fresh (blind to submitted answer) or refine the historically submitted answer"
        )]
        #[arg(long, default_value = "fresh", value_parser = ["fresh", "submitted"])]
        start_from: String,
        #[arg(
            help = "Cap planned model calls upfront across the run or batch; refuses before launch if exceeded"
        )]
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        max_total_calls: Option<u64>,
        #[arg(
            help = "Private (0600) report destination path; refuses to overwrite existing files or reserved paths"
        )]
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(
            help = "Execute real local model calls instead of returning a dry-run preview (never submits to MinePOA)"
        )]
        #[arg(long)]
        confirm: bool,
    },
}

fn parse_cli_duration(raw: &str) -> std::result::Result<u64, String> {
    agmi::store::parse_human_duration_seconds(raw).map_err(|err| err.to_string())
}

fn parse_cli_since(raw: &str) -> std::result::Result<String, String> {
    agmi::store::parse_since_timestamp(raw, 0).map_err(|err| err.to_string())?;
    Ok(raw.trim().to_owned())
}

fn parse_cli_epoch_range(raw: &str) -> std::result::Result<(u64, u64), String> {
    agmi::simulate::parse_epoch_range(raw).map_err(|err| err.to_string())
}

fn lane_parser() -> clap::builder::PossibleValuesParser {
    clap::builder::PossibleValuesParser::new(LaneId::ALL.map(LaneId::as_str))
}

fn model_lane_parser() -> clap::builder::PossibleValuesParser {
    clap::builder::PossibleValuesParser::new(
        agmi::capability::DESCRIPTORS
            .iter()
            .filter(|descriptor| descriptor.model_task.is_some())
            .map(|descriptor| descriptor.id.as_str())
            .collect::<Vec<_>>(),
    )
}

#[derive(Subcommand)]
enum LaneCommand {
    #[command(
        about = "Read desired control, authoritative closure and sourced runtime observation",
        long_about = "Read desired control, authoritative closure and sourced runtime observation.\n\nControl/admission evidence only; use status or health for per-lane operational health."
    )]
    Show {
        #[arg(value_parser = lane_parser())]
        lane: String,
    },
    #[command(about = "Commit a local fence against new preflight, inference and effect admission")]
    Pause {
        #[arg(value_parser = lane_parser())]
        lane: String,
        #[arg(
            help = "Opaque data.desired.control_token from `agmi --json lane show <lane>` (redacted in human output); not file_revision"
        )]
        #[arg(long)]
        expected_control: String,
        #[arg(help = "Acquisition deadline only; stalled OS I/O is not a hard wall-clock bound")]
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
        wait_seconds: u64,
    },
    #[command(
        about = "Remove only this override; neither grants retries nor proves admission open"
    )]
    Resume {
        #[arg(value_parser = lane_parser())]
        lane: String,
        #[arg(
            help = "Opaque data.desired.control_token from `agmi --json lane show <lane>` (redacted in human output); not file_revision"
        )]
        #[arg(long)]
        expected_control: String,
        #[arg(help = "Acquisition deadline only; stalled OS I/O is not a hard wall-clock bound")]
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
        wait_seconds: u64,
    },
    #[command(
        about = "Preview or send one signed HTTPS ping to a spool lane's configured webhook endpoint"
    )]
    WebhookTest {
        #[arg(value_parser = model_lane_parser())]
        lane: String,
        #[arg(
            help = "Authorize sending one bounded signed HTTPS ping attempt (preview only without --confirm)"
        )]
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum IdentityCommand {
    #[command(
        about = "Plan without effects; --confirm authorizes bounded proof of work and registration",
        long_about = "Plan without effects; --confirm authorizes bounded proof of work and registration.\n\nThe API key is returned only once. A crash after remote creation but before durable private response capture can permanently lose it. An uncertain attempt is never automatically submitted again."
    )]
    Create {
        #[arg(long)]
        label: String,
        #[arg(long)]
        chain: Option<String>,
        #[arg(help = "Explicitly trusted HTTPS origin, or an isolated loopback fixture")]
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        network_config: Option<PathBuf>,
        #[arg(long)]
        invited_by: Option<String>,
        #[arg(help = "Maximum accepted challenge difficulty; never lowers server difficulty")]
        #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(0..=256))]
        max_pow_bits: u32,
        #[arg(help = "Maximum number of nonce hashes for one attempt")]
        #[arg(long, default_value_t = 67_108_864, value_parser = clap::value_parser!(u64).range(1..))]
        max_pow_hashes: u64,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        pow_seconds: u64,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        http_seconds: u64,
        #[arg(help = "Explicitly accept this exact server algorithm identifier")]
        #[arg(long)]
        expected_pow_algo: Option<String>,
        #[arg(
            help = "Authorize remote creation and acknowledge the irreversible lost-key crash window"
        )]
        #[arg(long)]
        confirm: bool,
        #[arg(help = "Explicit new attempt only after a definitive rejection and its retry floor")]
        #[arg(long, requires = "confirm")]
        retry_rejected: bool,
        #[arg(help = "Configure primary-only MinePOA trust without official mirror failover")]
        #[arg(long)]
        no_mirror: bool,
    },
    #[command(
        about = "Inspect sanitized local registration evidence without network or file writes"
    )]
    Status,
    #[command(
        about = "Plan local recovery of a captured success or rejection; never contacts the network",
        after_help = "Check resume_plan before confirming. No attempt or an unknown outcome is not resumable. A confirmed rejection can exit 0 with created=false and no identity."
    )]
    Resume {
        #[arg(
            help = "Publish retained success files or finalize local rejection evidence; never register again"
        )]
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum CredentialCommand {
    #[command(
        about = "Never issues or revokes a remote key; stdin/file must already hold a replacement"
    )]
    Rotate {
        #[arg(long, conflicts_with_all = ["key_stdin", "key_prompt"], required_unless_present_any = ["key_stdin", "key_prompt"])]
        api_key_file: Option<PathBuf>,
        #[arg(long)]
        key_stdin: bool,
        #[arg(long, conflicts_with = "key_stdin")]
        key_prompt: bool,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum RecoveryCommand {
    #[command(about = "Private output includes captured payload/model text and opaque identifiers")]
    Inspect {
        #[arg(long)]
        operation: i64,
    },
    #[command(about = "Adopt an intact journal while its writer is stopped")]
    Adopt,
    #[command(about = "Grant one risk-admitted dispatch while stopped, in explicit manual mode")]
    Authorize {
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        epoch: u64,
        #[arg(long, value_parser = lane_parser())]
        kind: String,
    },
    #[command(about = "List manual grant history without network or journal writes")]
    Grants {
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        before: Option<i64>,
    },
    #[command(about = "Revoke one unconsumed grant while the writer is stopped; preserves history")]
    Revoke {
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        grant: i64,
    },
    #[command(
        about = "Record an audited operator acknowledgement on immutable 'unknown' operation(s) while stopped (never mutates state or permits replay; bulk --bucket supports --dry-run while running; use recover inspect for single operations)"
    )]
    Ack {
        #[arg(help = "Acknowledge a single specific operation ID")]
        #[arg(
            long,
            conflicts_with_all = ["bucket", "lane", "older_than", "dry_run"],
            required_unless_present = "bucket"
        )]
        operation: Option<i64>,
        #[arg(
            help = "Bulk-acknowledge strictly historical unbound unknowns or polling-retired bindings (binding age ≥14d; 404 streak 2/2, capped). Up to 500 per run"
        )]
        #[arg(
            long,
            value_parser = ["historical_unbound_unacknowledged", "retired_404"],
            conflicts_with = "operation",
            required_unless_present = "operation"
        )]
        bucket: Option<String>,
        #[arg(help = "Optional lane filter when bulk-acknowledging a bucket")]
        #[arg(long, value_parser = lane_parser(), requires = "bucket")]
        lane: Option<String>,
        #[arg(
            help = "Only include operations older than this duration (e.g. 30m, 6h, 7d) when bulk-acknowledging"
        )]
        #[arg(long, requires = "bucket", value_name = "DURATION", value_parser = parse_cli_duration)]
        older_than: Option<u64>,
        #[arg(
            help = "Read-only preview of matching operations without acquiring a writer lock or mutating metadata"
        )]
        #[arg(long, requires = "bucket")]
        dry_run: bool,
    },
    #[command(
        about = "Group unresolved operations by current vs. historical, bound vs. unbound, age, and safe recovery path (read-only)"
    )]
    Triage {
        #[arg(help = "Restrict triage to a single lane")]
        #[arg(long, value_parser = lane_parser())]
        lane: Option<String>,
        #[arg(help = "Restrict triage to operations matching a specific solver work epoch")]
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        epoch: Option<u64>,
        #[arg(help = "Exclude operations that already have an operator acknowledgement note")]
        #[arg(long)]
        unacknowledged: bool,
        #[arg(
            help = "Hide polling-retired bindings (binding age ≥14d; 404 streak 2/2, capped) from samples, preserving totals and replay fences"
        )]
        #[arg(long)]
        hide_retired: bool,
    },
    #[command(
        about = "Verify bound evidence with stopped writer ownership, network reads and local writes; --refusal previews or retires retained evidence locally"
    )]
    Resolve {
        #[arg(long)]
        operation: i64,
        #[arg(long, conflicts_with = "txid")]
        job_id: Option<String>,
        #[arg(long)]
        txid: Option<String>,
        #[arg(
            help = "Local retained-evidence recovery; no network. Defaults to preview, never resubmits"
        )]
        #[arg(long, conflicts_with_all = ["job_id", "txid"])]
        refusal: bool,
        #[arg(
            help = "Explicit nonmutating refusal preview; returns an eligible record's approval token"
        )]
        #[arg(long, requires = "refusal", conflicts_with = "apply")]
        dry_run: bool,
        #[arg(help = "Apply exactly the reviewed refusal preview while the controller is stopped")]
        #[arg(long, requires = "refusal", value_name = "PREVIEW_TOKEN")]
        apply: Option<String>,
    },
    #[command(
        about = "Preview or apply stopped authority rebinding after host/VM replacement, lock loss, or journal relocation"
    )]
    Rebind {
        #[arg(
            help = "Explicit read-only preview (default when --apply is omitted); returns an approval token if eligible"
        )]
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        #[arg(help = "Apply exactly the reviewed preview token while all controllers are stopped")]
        #[arg(long, value_name = "PREVIEW_TOKEN", conflicts_with = "dry_run")]
        apply: Option<String>,
        #[arg(
            help = "Explicitly acknowledge lost independent dispatch-witness risk (required when .binding is absent)"
        )]
        #[arg(long, requires = "apply")]
        acknowledge_lost_witness: bool,
    },
}

#[derive(Subcommand)]
enum ReleasesCommand {
    #[command(
        about = "List retained managed releases, active references, and orphaned staging artifacts"
    )]
    List,
    #[command(
        about = "Prune unprotected older releases while always retaining current + rollback targets (--keep >= 2)"
    )]
    Prune {
        #[arg(help = "Minimum number of newest releases to retain (must be >= 2)")]
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u16).range(2..=100))]
        keep: u16,
        #[arg(help = "Preview what would be pruned without deleting any files")]
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum ProfileCommand {
    #[command(about = "List default and named profiles along with the active service target")]
    List,
    #[command(about = "Inspect one profile (or the active profile if omitted)")]
    Show {
        #[arg(help = "Profile name (or 'default'); defaults to the active profile")]
        name: Option<String>,
    },
    #[command(
        about = "Create a new paused named profile under ~/.local/share/agmi-profiles/<name>"
    )]
    Create {
        #[arg(
            help = "New profile name (lowercase ASCII alphanumeric, '-', '_'; 'default' is reserved)"
        )]
        name: String,
        #[arg(
            help = "Clone capability settings and configured guidance roles only (never state, credentials, or webhook secrets)"
        )]
        #[arg(long)]
        from: Option<String>,
        #[arg(
            help = "Expected public address (required for --key-stdin or custom networks; auto-discovered for fresh --api-key-file on official MinePOA)"
        )]
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        chain: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        network_config: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["key_stdin", "key_prompt"])]
        api_key_file: Option<PathBuf>,
        #[arg(long, requires = "account")]
        key_stdin: bool,
        #[arg(long, conflicts_with = "key_stdin")]
        key_prompt: bool,
        #[arg(long)]
        no_mirror: bool,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(
        about = "Drain the active profile, switch single-active target atomically, and preserve target pause unless --resume is passed",
        after_help = "EXAMPLES\n  agmi profile list\n  agmi profile switch secondary --dry-run\n  agmi profile switch secondary --drain-seconds 120\n  agmi profile switch default --resume --drain-seconds 300\n\nPREREQUISITES & DRAIN SEMANTICS\n  Target must be 'default' or an existing profile created via `agmi profile create`.\n  Switch operates on the account-wide namespace; do not pass --config, --root, or\n  --profile (and unset AGMI_PROFILE). Only one profile runs at a time on this host;\n  operators must ensure the target account is not running on another host.\n\n  Switch pauses the active source profile and waits up to --drain-seconds (1..=3600,\n  default 60) for active in-flight work to settle before stopping the service and\n  atomically updating the single-active target. If draining exceeds --drain-seconds,\n  switch fails with `profile_switch_drain_failed` and leaves active selection unchanged.\n\n  Target pause state is preserved unless --resume is passed explicitly. If a switch\n  is interrupted mid-flight, `agmi profile list` and `agmi profile show` display the\n  pending_switch state; rerun `agmi profile switch <target>` to complete recovery."
    )]
    Switch {
        #[arg(help = "Target profile name (or 'default')")]
        target: String,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
        drain_seconds: u64,
        #[arg(
            help = "Explicitly resume the target profile after switching (default preserves target's paused state)"
        )]
        #[arg(long)]
        resume: bool,
        #[arg(help = "Preview the switch preflight without modifying selection or service state")]
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum OperationsCommand {
    #[command(about = "Newest-first stable pagination; next_before continues the filtered list")]
    List {
        #[arg(long, value_parser = lane_parser())]
        kind: Option<String>,
        #[arg(long, conflicts_with = "outstanding")]
        state: Option<String>,
        #[arg(
            help = "Show only non-terminal operations before pagination; conflicts with --state"
        )]
        #[arg(long, conflicts_with = "state")]
        outstanding: bool,
        #[arg(help = "Filter to operations matching a specific solver work epoch")]
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        epoch: Option<u64>,
        #[arg(
            help = "Filter operations created at or after a Unix timestamp (seconds) or lookback duration (e.g. 30m, 6h, 7d)"
        )]
        #[arg(long, value_name = "UNIX_OR_DURATION", value_parser = parse_cli_since)]
        since: Option<String>,
        #[arg(help = "Exclude operations that already have an operator acknowledgement note")]
        #[arg(long)]
        unacknowledged: bool,
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        before: Option<i64>,
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
    },
}

fn work_kind(kind: &str) -> LaneId {
    LaneId::ALL
        .into_iter()
        .find(|lane| lane.as_str() == kind)
        .expect("clap validates registered lane")
}

#[derive(Subcommand)]
enum ConfigCommand {
    #[command(about = "Discover configurable fields without loading a configuration or journal")]
    Schema,
    #[command(
        about = "Validate and atomically apply a nested JSON merge patch from stdin, or manage origin fallback"
    )]
    Apply {
        #[arg(
            help = "Expected config file revision: use `data.file_revision` from `config check` or `config show` (not `revision` or `effective_revision`)"
        )]
        #[arg(long)]
        expected_revision: String,
        #[arg(
            help = "Target the optional `<config>.origins.toml` companion policy instead of `config.toml`"
        )]
        #[arg(
            long,
            conflicts_with = "minepoa_mirror",
            requires = "expected_origins_revision"
        )]
        origins: bool,
        #[arg(
            help = "Expected SHA-256 of `<config>.origins.toml` (or \"missing\") from `config show` / `config check`"
        )]
        #[arg(long)]
        expected_origins_revision: Option<String>,
        #[arg(
            help = "Explicitly enable or disable official MinePOA mirror failover (requires `--expected-origins-revision`)"
        )]
        #[arg(long, value_parser = ["enable", "disable"], conflicts_with = "origins")]
        minepoa_mirror: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    #[command(about = "Print the absolute configured state location only; never open its journal")]
    StatePath,
    #[command(about = "Create a read-only example configuration; refuses to overwrite a file")]
    Init {
        #[arg(help = "Configure primary-only MinePOA trust without the official mirror companion")]
        #[arg(long)]
        no_mirror: bool,
    },
    #[command(about = "Show nonsecret configuration without reading guidance files")]
    Show,
    #[command(
        about = "Validate configuration and guidance without network requests or model calls"
    )]
    Check,
    #[command(
        about = "Explicit local configuration/journal conversion; preview may create persistent lock files",
        after_help = PREVIEW_LOCKS
    )]
    Migrate {
        #[command(subcommand)]
        command: MigrationCommand,
    },
}

#[derive(Subcommand)]
enum MigrationCommand {
    #[command(about = "Preview a JSON proposal from stdin; retain its request and token for apply")]
    #[command(after_help = r#"INPUT
  {"caps":{"answer":2,"judge":1,"mine":1}}
  {"candidate_toml":"[capabilities.answer]\nmode = \"active\"\n..."}
  {}

These are operator-selected examples, not recommended risk limits.
Legacy initial authority adoption additionally requires "adopt_legacy":true.
An unchanged current-shape configuration with a format-3 or format-4 journal accepts {}.
A per-lane configuration carrying the retired schema_version = 2 marker with a
format-4 journal also accepts {} for explicit marker removal; policy, lane
controls, generation and journal history remain unchanged. Ordinary config
loading rejects the retired marker. Capability candidate TOML is unversioned.
Conversion requires a stopped controller and durable global pause. The preview
token binds target_journal_format; a sealed migration is never silently retargeted.
Keep the returned request and token together. Apply reads that request from stdin;
changed or unproven exposure additionally requires --accept-risk-change TOKEN.
Legacy or config-only preview may create persistent writer/admission lock files.
Preview and apply make no network or model calls; migration never resumes participation."#)]
    Preview,
    #[command(about = "Apply the preview's request JSON from stdin; conversion remains paused")]
    Apply {
        #[arg(long)]
        expected_token: String,
        #[arg(help = "Required only for changed/unproven exposure; must equal the preview token")]
        #[arg(long)]
        accept_risk_change: Option<String>,
    },
    #[command(
        about = "Finish the exact sealed target; historical target 3/4 still needs a separate current-format migration"
    )]
    #[command(
        after_help = "Resume never resumes participation or retargets a seal. A recognized historical target-3 or target-4 seal finishes its original conversion unchanged, remains paused, and reports further_migration_required=true. Then explicitly preview and apply a separate current-format conversion before running. Inspect config migrate status for recovery_supported, recovery_prerequisite and preserved history. Unsupported recovery refuses without rewriting evidence."
    )]
    Resume {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        expected_token: String,
    },
    #[command(
        about = "Inspect recovery support, prerequisites and preserved migration history without loading configuration"
    )]
    Status {
        #[arg(long)]
        state_dir: PathBuf,
    },
    #[command(about = "Print private sealed inputs to stdout for explicit conflict recovery")]
    Export {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        expected_token: String,
    },
}

#[derive(Subcommand)]
enum GuidanceCommand {
    #[command(about = "Private output includes guidance text and revision tokens")]
    Show {
        #[arg(long, value_parser = model_lane_parser())]
        kind: String,
        #[arg(long, default_value = "user", value_parser = ["core", "user"])]
        layer: String,
    },
    #[command(
        about = "Atomically set private UTF-8 guidance from stdin; missing means create-only"
    )]
    Set {
        #[arg(long, value_parser = model_lane_parser())]
        kind: String,
        #[arg(long, default_value = "user", value_parser = ["core", "user"])]
        layer: String,
        #[arg(long)]
        expected_config_revision: String,
        #[arg(long)]
        expected_revision: String,
        #[arg(long)]
        dry_run: bool,
    },
}

fn administration_input() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take((admin::MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .context("cannot read administration input")?;
    Ok(bytes)
}

fn update_proposal(path: &Path) -> Result<Value> {
    let invalid = || {
        cli_error::BoundaryError(
            "update_invalid_proposal",
            "Update proposal must be a private JSON object of at most 64 KiB; only --proposal - reads stdin.",
        )
    };
    let bytes = if path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .lock()
            .take(64 * 1024 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| invalid())?;
        buf
    } else {
        agmi::fs_util::read_bounded_regular(path, 64 * 1024, false).map_err(|_| invalid())?
    };
    anyhow::ensure!(bytes.len() <= 64 * 1024, invalid());
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    anyhow::ensure!(value.is_object(), invalid());
    Ok(value)
}

fn update_decision_guidance(data: &Value) -> Option<&'static str> {
    match data["migration"]["decision_reason"].as_str()? {
        "lane_limits_required" => Some(
            "Choose explicit positive caps for answer, judge and mine in private JSON, then use update --proposal. Run config migrate preview --help for the proposal shape; no quotas are inferred.",
        ),
        "authority_adoption_required" => Some(
            "Review original authority before explicitly including adopt_legacy: true in a private update proposal. Established authority is never recreated. Run config migrate preview --help for this initial-adoption path.",
        ),
        "risk_review_required" => Some(
            "Unchanged exposure, model spending or backlog could not be proved. Supply a private update proposal and inspect its canonical preview; any risk acknowledgment must use its exact token. Run config migrate preview --help.",
        ),
        _ => None,
    }
}

fn update_actions(data: &mut Value, config: Option<&Path>) {
    if data["repair"]["receipt_status"] == "unavailable" {
        data["next_actions"] = json!([
            {"kind":"instruction","disposition":"inspect","authorization_required":false,
                "message":"Repair receipt unavailable. Inspect local state before relying on this diagnosis. If repair may have run, do not infer rollback, no effect, or that it is safe to repeat."},
            cli_error::action(config, &["status"], false),
            cli_error::action(config, &["operations", "list"], false),
        ]);
        return;
    }
    if data["readiness"]["intervention"].is_object() {
        cli_error::diagnostics(&mut data["readiness"], config);
    }
    if data["next_actions"].is_array() {
        return;
    }
    if data["release_advisory"].is_object() {
        data["next_actions"] = cli_error::release_actions(data);
        return;
    }
    if data["update"]["reason"] == "target_replay_fence_required" {
        data["next_actions"] = json!([
            cli_error::action(None, &["service", "status"], false),
            {"kind":"instruction","authorization_required":false,
                "message":"Choose a release that supports bound-job replay protection. The older release can be staged or inspected, but must not be selected or started against this journal."},
        ]);
        return;
    }
    let risk_review = data["migration"]["risk_change_required"] == true
        || data["preview"]["risk_change_required"] == true
        || data["migration"]["decision_reason"] == "risk_review_required";
    let commands: Vec<(&[&str], bool)> = match data["update"]["status"].as_str() {
        Some("migration_required" | "decision_required") => {
            vec![(&["config", "migrate", "preview", "--help"], false)]
        }
        Some("migration_complete_stopped") => vec![
            (&["config", "check"], false),
            (&["status"], false),
            (&["service", "status"], false),
        ],
        Some("updated" | "current") => {
            vec![(&["status"], false), (&["health"], false)]
        }
        Some("recovery_required" | "restoration_incomplete" | "conflict") => {
            let mut steps: Vec<(&[&str], bool)> = vec![
                (&["service", "status"], false),
                (&["config", "migrate", "status", "--help"], false),
                (&["config", "migrate", "export", "--help"], false),
            ];
            if !risk_review {
                steps.insert(0, (&["update"], true));
            }
            steps
        }
        _ if data["migration"]["phase"] == "complete"
            || data["migration"]["phase"] == "failed"
            || data["migration"]["phase"] == "prepared"
            || data["update"]["migrate"] == true =>
        {
            vec![
                (&["service", "status"], false),
                (&["config", "migrate", "status", "--help"], false),
            ]
        }
        _ => vec![(&["update", "--check"], false), (&["doctor"], false)],
    };
    let mut actions: Vec<Value> = commands
        .into_iter()
        .map(|(argv, authorization)| cli_error::action(None, argv, authorization))
        .collect();
    if let Some(message) = update_decision_guidance(data) {
        actions.insert(
            0,
            json!({"kind":"instruction","authorization_required":true,"message":message}),
        );
    }
    let prepared = data["update"]["status"] == "decision_required"
        && (risk_review || (data["private"] == true && data["preview"].is_object()))
        && matches!(
            data["migration"]["phase"].as_str(),
            Some("prepared" | "decision_required")
        );
    if data["migration"]["pending"] == false
        && data["migration"]["recovery_prerequisite"] == "authority_adoption"
    {
        actions.insert(
            0,
            cli_error::action(None, &["recover", "adopt", "--help"], false),
        );
        actions.insert(0, json!({"kind":"instruction","authorization_required":true,
            "message":"The historical seal is complete but proves only writer authority. Keep every controller/native task stopped, inspect admission authority, then separately approve canonical recover adopt. Do not repeat the old token or enable/start participation."}));
    } else if data["migration"]["pending"] == false
        && data["migration"]["further_migration_required"] == true
    {
        if let Some(release) = data["migration"]["release_id"].as_str() {
            let mut argv = vec!["update", "--release", release];
            if data["update"]["migrate"] == true {
                argv.push("--migrate");
            }
            if data["update"]["stopped"] == true {
                argv.push("--stopped");
            }
            actions.insert(0, cli_error::action(None, &argv, true));
        }
        actions.insert(0, json!({"kind":"instruction","authorization_required":false,
            "message":"The original historical seal is complete. Prepare and review a separate current-format conversion with a new request/token; the old approval cannot authorize it. Keep services stopped and boot-disabled."}));
    } else if (prepared
        || (data["update"]["status"] == "recovery_required"
            && data["migration"]["pending"] == true))
        && let (Some(release), Some(token)) = (
            data["migration"]["release_id"].as_str(),
            data["migration"]["token"].as_str(),
        )
    {
        let mut argv = vec!["update", "--release", release];
        if data["update"]["migrate"] == true {
            argv.push("--migrate");
        }
        if data["update"]["stopped"] == true {
            argv.push("--stopped");
        }
        if prepared {
            argv.extend(["--proposal", "request.json"]);
        }
        argv.extend(["--expected-token", token]);
        if risk_review {
            argv.extend(["--accept-risk-change", token]);
            actions.insert(0, json!({"kind":"instruction","authorization_required":true,
                "message":format!("Only after separate review and explicit approval of the private preview's risk change: agmi {}", argv.join(" "))}));
        } else {
            actions.insert(0, cli_error::action(None, &argv, true));
        }
        if prepared {
            actions.insert(0, json!({"kind":"instruction","authorization_required":false,
                "message":"Review the matching private preview and save its exact request as private request.json. If unavailable, repeat proposal preparation without approval before continuing."}));
        }
    }
    data["next_actions"] = Value::Array(actions);
}

fn migration_can_offer_activation(data: &Value) -> bool {
    data["migration"]["phase"] == "complete"
        && data["migration"]["pending"] == false
        && data["migration"]["target_journal_format"].as_i64()
            == Some(agmi::journal::CURRENT_JOURNAL_FORMAT)
        && data["migration"]["further_migration_required"] == false
        && data["migration"].get("recovery_prerequisite") == Some(&Value::Null)
}

fn format_update_consequences(data: &Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    match data["update"]["status"].as_str() {
        Some("updated" | "current") => {
            if data["restoration"]["status"] == "restored"
                && data["restoration"]["verified"] == true
            {
                let _ = writeln!(
                    out,
                    "Prior operating intent verified: runtime={}, timer={}, participation={}. Remote health is reported separately.",
                    data["restoration"]["runtime"].as_str().unwrap_or("unknown"),
                    data["restoration"]["timer"].as_str().unwrap_or("unknown"),
                    data["restoration"]["pause_state"]
                        .as_str()
                        .unwrap_or("unknown"),
                );
            } else if data["restoration"]["status"] == "cancelled" {
                out.push_str("Update complete; a newer operator command cancelled restoration. Earlier runtime, timer and participation intent was not reapplied.\n");
            }
        }
        Some("migration_required") => {
            let _ = writeln!(
                out,
                "{}",
                update_decision_guidance(data).unwrap_or(
                    "Update needs an explicit migration decision. Run config migrate preview --help for supported source and proposal requirements; no private preview or policy defaults are implied."
                )
            );
        }
        Some("decision_required") => {
            let _ = writeln!(
                out,
                "{}",
                update_decision_guidance(data).unwrap_or(
                    "Decision required: supply or review the exact private proposal/request/token pinned to the selected release. Run config migrate preview --help; no automatic risk approval is supplied."
                )
            );
            if data["private"] == true && data["preview"].is_object() {
                out.push_str("Private migration preview (do not publish):\n");
                let _ = writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&data["preview"]).expect("migration preview JSON")
                );
            }
        }
        Some("recovery_required" | "migration_complete_stopped")
            if data["migration"]["pending"] == false
                && data["migration"]["recovery_prerequisite"] == "authority_adoption" =>
        {
            out.push_str("Historical conversion complete; explicit admission-authority adoption is still required. Keep all controllers/native work stopped. Inspect authority and separately approve recover adopt; do not enable/start services or repeat the old token.\n");
        }
        Some("recovery_required" | "migration_complete_stopped")
            if data["migration"]["pending"] == false
                && data["migration"]["further_migration_required"] == true =>
        {
            out.push_str("The original historical seal is complete, not the current-format upgrade. Prepare and approve a separate conversion with a new token. Keep services stopped and boot-disabled; the old approval cannot authorize the next conversion.\n");
        }
        Some("migration_complete_stopped") if !migration_can_offer_activation(data) => {
            out.push_str("Current-format completion and authority prerequisites are not confirmed. Keep participation stopped; inspect canonical migration status before any activation.\n");
        }
        Some("migration_complete_stopped") => {
            out.push_str("Migration complete, not participation readiness: services remain stopped and boot-disabled; migration does not unpause participation. Check configuration and local status; separately enable/start services and review readiness before explicit resume.\n");
        }
        Some("recovery_required" | "restoration_incomplete" | "conflict") => {
            out.push_str("Update recovery or intent restoration is incomplete. Inspect the pinned operation and review any required approval before retrying. Never restart an incompatible old writer or restore an older journal.\n");
        }
        Some("planned") if data["update"]["migration_only"] == true => {
            out.push_str("Bootstrap only: select a verified release stopped and boot-disabled; do not convert state.\n");
        }
        Some("planned") => {
            if data["update"]["migrate"] == true {
                out.push_str("Stopped, boot-disabled maintenance only when converting. A compatible target follows ordinary update and may restore prior activity.\n");
            }
            if data["update"]["stopped"] == true {
                out.push_str("Leave runtime and timer stopped; --stopped alone does not disable boot activation.\n");
            }
            if data["update"]["proposal_preparation"] == true {
                out.push_str("Executing proposal preparation may stop services and leave a pinned decision for private review.\n");
            }
        }
        _ if matches!(
            data["migration"]["phase"].as_str(),
            Some("complete" | "failed")
        ) =>
        {
            out.push_str("Inspect migration and installation phases separately. Failure does not prove rollback or unchanged pause/boot intent; inspect actual state and canonical migration recovery before any start or participation resume.\n");
        }
        Some("failed") if data["update"]["migrate"] == true => {
            out.push_str("Migration did not finish. Inspect the installation evidence before retrying: maintenance may have stopped services or changed durable pause. No automatic rollback, start or participation resume is authorized.\n");
        }
        _ => {}
    }
    out
}

fn update_consequences(data: &Value) -> std::io::Result<()> {
    let text = format_update_consequences(data);
    if text.is_empty() {
        Ok(())
    } else {
        cli_error::ui::write_stdout_safe(&text)
    }
}

fn resolve_root_dir(raw: &Path) -> std::result::Result<PathBuf, &'static str> {
    if raw.as_os_str().is_empty() {
        return Err("--root path cannot be empty.");
    }
    if raw.to_str().is_none() {
        return Err("--root path must be valid UTF-8.");
    }
    let abs = std::path::absolute(raw).map_err(|_| "Cannot resolve --root path.")?;
    let Some(resolved) = agmi::fs_util::canonicalize_existing_prefix(&abs) else {
        return Err("Cannot resolve --root path unambiguously.");
    };
    if resolved
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("Cannot resolve --root path unambiguously.");
    }
    if resolved.to_str().is_none() {
        return Err("Resolved --root path must be valid UTF-8.");
    }
    Ok(resolved)
}

fn validate_config_selector(raw: &Path) -> std::result::Result<(), &'static str> {
    if raw.as_os_str().is_empty() {
        return Err("--config path cannot be empty.");
    }
    if raw.to_str().is_none() {
        return Err("--config path must be valid UTF-8.");
    }
    let abs = std::path::absolute(raw).map_err(|_| "Cannot resolve --config path.")?;
    if abs.to_str().is_none() {
        return Err("Resolved --config path must be valid UTF-8.");
    }
    Ok(())
}

fn explicit_action_config(cli: &Cli) -> Option<PathBuf> {
    if let Some(path) = cli.config.as_deref() {
        return Some(std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()));
    }
    if let Some(root) = cli.root.as_deref() {
        return resolve_root_dir(root)
            .ok()
            .map(|root| root.join("config.toml"));
    }
    if let Some(name) = cli.profile.as_deref() {
        return profile::profile_account_home()
            .ok()
            .and_then(|home| profile::profile_config_in_home(&home, name).ok());
    }
    // Derive next-action scope from AGMI_PROFILE on allowed inspection commands so
    // recommended mutations address the inspected profile rather than default.
    if allows_agmi_profile_env(&cli.command)
        && let Some(env_profile) = std::env::var_os("AGMI_PROFILE").filter(|v| !v.is_empty())
        && let Some(name) = env_profile.to_str()
        && profile::is_valid_profile_selector(name)
    {
        return profile::profile_account_home()
            .ok()
            .and_then(|home| profile::profile_config_in_home(&home, name).ok());
    }
    None
}

fn compact_status_or_health(data: &mut Value) {
    let pending_total = data["pending_work_totals"]["total"].as_u64();
    doctor::compact_diagnostics_with_release_advisory(data);
    if let Some(total) = pending_total
        && data.get("pending_work_count").is_some()
    {
        data["pending_work_count"] = json!(total);
    }
}

fn allows_agmi_profile_env(command: &Command) -> bool {
    matches!(
        command,
        Command::Status { .. }
            | Command::Health { .. }
            | Command::Doctor { repair: false, .. }
            | Command::Reads { .. }
            | Command::Logs { .. }
            | Command::Epoch { refresh: false, .. }
            | Command::Operations { .. }
            | Command::Agents
            | Command::Update { check: true, .. }
            | Command::Config {
                command: ConfigCommand::Show | ConfigCommand::Check | ConfigCommand::StatePath
            }
            | Command::Guidance {
                command: GuidanceCommand::Show { .. }
            }
            | Command::Lane {
                command: LaneCommand::Show { .. }
            }
            | Command::Recover {
                command: RecoveryCommand::Triage { .. }
                    | RecoveryCommand::Grants { .. }
                    | RecoveryCommand::Inspect { .. }
            }
    )
}

fn managed_service_env_requested() -> Result<bool> {
    let Some(val) = std::env::var_os("AGMI_MANAGED_SERVICE").filter(|v| !v.is_empty()) else {
        return Ok(false);
    };
    anyhow::ensure!(
        val == std::ffi::OsStr::new("1"),
        cli_error::BoundaryError(
            "service_config_unsupported",
            "AGMI_MANAGED_SERVICE must be '1' when set by a managed service unit."
        )
    );
    Ok(true)
}

fn resolve_config_target(cli: &Cli) -> Result<(PathBuf, Option<profile::ManagedTarget>)> {
    if managed_service_env_requested()? {
        anyhow::ensure!(
            cli.root.is_none()
                && cli.profile.is_none()
                && !cli.managed_active
                && std::env::var_os("AGMI_PROFILE").is_none_or(|v| v.is_empty()),
            cli_error::BoundaryError(
                "service_config_unsupported",
                "AGMI_MANAGED_SERVICE=1 cannot be combined with --root, --profile, --managed-active, or AGMI_PROFILE."
            )
        );
        anyhow::ensure!(
            matches!(cli.command, Command::Run { .. } | Command::Health { .. }),
            cli_error::BoundaryError(
                "service_config_unsupported",
                "AGMI_MANAGED_SERVICE=1 is supported only for managed `run` and `health` service invocations."
            )
        );
        let home = profile::account_home()?;
        if let Some(path) = &cli.config {
            validate_config_selector(path).map_err(anyhow::Error::msg)?;
            let abs = std::path::absolute(path)?;
            let expected_default = profile::default_config_in_home(&home);
            let same_default = match (
                agmi::fs_util::canonicalize_existing_prefix(&abs),
                agmi::fs_util::canonicalize_existing_prefix(&expected_default),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => abs == expected_default,
            };
            anyhow::ensure!(
                same_default,
                cli_error::BoundaryError(
                    "service_config_unsupported",
                    "AGMI_MANAGED_SERVICE=1 requires the canonical default --config path."
                )
            );
        }
        let target = profile::resolve_managed_target_in_home(&home)?;
        return Ok((std::path::absolute(&target.config_path)?, Some(target)));
    }
    if let Some(path) = &cli.config {
        validate_config_selector(path).map_err(anyhow::Error::msg)?;
        return Ok((std::path::absolute(path)?, None));
    }
    if let Some(root) = &cli.root {
        let resolved = resolve_root_dir(root).map_err(anyhow::Error::msg)?;
        return Ok((resolved.join("config.toml"), None));
    }
    if cli.managed_active {
        let target = profile::resolve_managed_target()?;
        return Ok((std::path::absolute(&target.config_path)?, Some(target)));
    }
    if let Some(name) = cli.profile.as_deref() {
        anyhow::ensure!(
            profile::is_valid_profile_selector(name),
            cli_error::BoundaryError(
                "profile_invalid_name",
                "Invalid --profile name; expected 'default' or 1..=32 lowercase ASCII alphanumeric/'-'/'_' characters."
            )
        );
        let home = profile::profile_account_home()?;
        return Ok((
            std::path::absolute(profile::profile_config_in_home(&home, name)?)?,
            None,
        ));
    }
    if let Some(env_profile) = std::env::var_os("AGMI_PROFILE").filter(|v| !v.is_empty()) {
        let name = env_profile.to_str().ok_or(cli_error::BoundaryError(
            "profile_env_refused",
            "AGMI_PROFILE must be valid UTF-8.",
        ))?;
        anyhow::ensure!(
            allows_agmi_profile_env(&cli.command),
            cli_error::BoundaryError(
                "profile_env_refused",
                "AGMI_PROFILE is permitted only on read-only inspection commands; pass explicit --profile or --config for mutating or service-affecting commands."
            )
        );
        anyhow::ensure!(
            profile::is_valid_profile_selector(name),
            cli_error::BoundaryError("profile_invalid_name", "Invalid AGMI_PROFILE name.")
        );
        let home = profile::profile_account_home()?;
        return Ok((
            std::path::absolute(profile::profile_config_in_home(&home, name)?)?,
            None,
        ));
    }
    #[cfg(unix)]
    {
        if let Ok(acct_home) = profile::account_home() {
            let env_matches = match std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                None => true,
                Some(raw) => {
                    let env_path = PathBuf::from(raw);
                    match (
                        agmi::fs_util::canonicalize_existing_prefix(&env_path),
                        agmi::fs_util::canonicalize_existing_prefix(&acct_home),
                    ) {
                        (Some(a), Some(b)) => a == b,
                        _ => env_path == acct_home,
                    }
                }
            };
            if env_matches {
                let target = profile::resolve_managed_target_in_home(&acct_home)?;
                return Ok((std::path::absolute(&target.config_path)?, Some(target)));
            }
        }
    }
    let home = dirs::home_dir()
        .context("cannot locate home directory; use --config, --root, or --profile")?;
    Ok((
        std::path::absolute(profile::default_config_in_home(&home))?,
        None,
    ))
}

fn config_path(cli: &Cli) -> Result<PathBuf> {
    Ok(resolve_config_target(cli)?.0)
}

fn diagnostic_prerequisite(code: &'static str, repair: Option<bool>) -> Value {
    let mut report = json!({
        "components":health::unknown_components(),
        "healthy":false,"attention_required":true,"issues":[code],"warnings":[],
        "readiness":"prerequisites_missing","evidence":"local_only",
        "assessment_scope":{"evidence":"local_only","state_filesystem":"not_assessed"},
        "operational":{"status":"unknown","issues":[code]},
        "risk":health::unknown_risk(),
        "request_restrictions":Value::Null,
        "initialized":null,"paused":null,"mutations":false,
        "work":health::unknown_work(code),"intervention":health::unknown_intervention(code)
    });
    if let Some(repair) = repair {
        report["repair_requested"] = json!(repair);
        report["repair_outcome"] = json!(if repair { "failed" } else { "not_requested" });
        report["repairs"] = doctor::failed_repairs(code, repair);
    }
    health::finalize_diagnostics(&mut report);
    report
}

fn write_new_private_file(path: &Path, bytes: &[u8], exists_context: &'static str) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path).context(exists_context)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn initialize(
    path: &Path,
    no_mirror: bool,
    portable_root: bool,
    guard: Option<&mut lifecycle::ManagedMutationGuard>,
) -> Result<Value> {
    if path.to_str().is_none() {
        return Err(cli_error::BoundaryError(
            "invalid_arguments",
            "Configuration path must be valid UTF-8.",
        )
        .into());
    }
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("cannot resolve current working directory")?
            .join(path)
    };
    let companion = agmi::fs_util::origins_companion_path(path);
    let abs_companion = agmi::fs_util::origins_companion_path(&abs_path);
    if agmi::fs_util::is_reserved_system_namespace(&abs_path)
        || agmi::fs_util::is_reserved_system_namespace(&abs_companion)
    {
        return Err(cli_error::BoundaryError(
            "admin_unsafe_target",
            "Configuration cannot target reserved account-lock or managed release namespaces.",
        )
        .into());
    }
    let mut config = Config::for_onboarding_with_mirror(!no_mirror);
    if portable_root {
        config.state_dir = PathBuf::from("state");
    }
    let mut resolved = config.clone();
    if let Some(root) = abs_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if resolved.state_dir.is_relative() {
            resolved.state_dir = root.join(&resolved.state_dir);
        }
        if !resolved.network.credential_file.as_os_str().is_empty()
            && resolved.network.credential_file.is_relative()
        {
            resolved.network.credential_file = root.join(&resolved.network.credential_file);
        }
    }
    agmi::config::ensure_companion_target_safe(&resolved, &abs_path, &abs_companion).map_err(
        |_| {
            cli_error::BoundaryError(
                "admin_unsafe_target",
                "Configuration and its origin fallback companion cannot target reserved namespaces, durable state, or credential/guidance files.",
            )
        },
    )?;
    // Acquire shared profile namespace lock & enforce symmetric cross-profile disjointness
    // whenever `config init` targets a registered profile path.
    let mut _profile_ns_lock = None;
    if let Ok(acct_home) = profile::account_home()
        && let Ok(Some(prof_name)) =
            profile::registered_profile_for_config_in_home(&acct_home, &abs_path)
    {
        _profile_ns_lock = Some(profile::ProfileNamespaceLock::acquire(&acct_home)?);
        profile::verify_disjoint_in_home(&acct_home, &prof_name, &abs_path, &resolved)?;
    } else if let Some(env_home) = dirs::home_dir()
        && let Ok(Some(prof_name)) =
            profile::registered_profile_for_config_in_home(&env_home, &abs_path)
    {
        _profile_ns_lock = Some(profile::ProfileNamespaceLock::acquire(&env_home)?);
        profile::verify_disjoint_in_home(&env_home, &prof_name, &abs_path, &resolved)?;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .context("cannot create configuration directory")?;
    }
    let _configuration_guard = admin::lock_config_directory(path)?;
    if !std::fs::symlink_metadata(path)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        anyhow::bail!("cannot create configuration; an existing file is never overwritten");
    }
    let text = toml::to_string_pretty(&config)?;
    let (companion_policy, companion_text) = if !no_mirror {
        let policy = agmi::config::OriginFallbackPolicy::minepoa_default();
        policy.validate_against(&config.network)?;
        let encoded = toml::to_string_pretty(&policy)?;
        (Some(policy), Some(encoded))
    } else {
        (None, None)
    };
    let reuse_existing_companion = match std::fs::symlink_metadata(&companion) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => {
            anyhow::bail!(
                "cannot inspect origin fallback companion; existing files are never overwritten"
            );
        }
        Ok(_) => match (&companion_policy, &companion_text) {
            (Some(expected_policy), Some(expected_text)) => {
                let existing = agmi::fs_util::read_bounded_regular(&companion, 65536, false)
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "cannot create origin fallback companion; an existing file is unsafe or unreadable and is never overwritten"
                        )
                    })?;
                let matches = existing == expected_text.as_bytes()
                    || agmi::config::OriginFallbackPolicy::parse_bytes(&existing)
                        .ok()
                        .as_ref()
                        == Some(expected_policy);
                anyhow::ensure!(
                    matches,
                    "cannot create origin fallback companion; an existing file differs from the requested policy and is never overwritten"
                );
                true
            }
            _ => {
                anyhow::bail!(
                    "an existing origin fallback companion conflicts with --no-mirror; inspect or remove it before retrying"
                );
            }
        },
    };
    if let Some(g) = guard {
        g.cancel_before_effect()?;
    }
    if let Some(companion_text) = &companion_text
        && !reuse_existing_companion
    {
        write_new_private_file(
            &companion,
            companion_text.as_bytes(),
            "cannot create origin fallback companion; an existing file is never overwritten",
        )?;
    }
    write_new_private_file(
        path,
        text.as_bytes(),
        "cannot create configuration; an existing file is never overwritten",
    )?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::File::open(parent).and_then(|dir| dir.sync_all());
    }
    if !no_mirror {
        Ok(json!({
            "path": path,
            "origins_companion_path": companion,
            "created": true,
            "minepoa_mirror_enabled": true,
            "authorized_origins": [admin::MINEPOA_PRIMARY_ORIGIN, admin::MINEPOA_MIRROR_ORIGIN],
            "note": format!(
                "MinePOA failover enabled. Your hosted credential may be sent to {} and {}. Use --no-mirror for primary-only operation. Set your existing account and local credential-file reference. New runtime state starts paused.",
                admin::MINEPOA_PRIMARY_ORIGIN,
                admin::MINEPOA_MIRROR_ORIGIN,
            ),
        }))
    } else {
        Ok(json!({
            "path": path,
            "created": true,
            "minepoa_mirror_enabled": false,
            "authorized_origins": [admin::MINEPOA_PRIMARY_ORIGIN],
            "note": format!(
                "Primary-only MinePOA origin configured ({}). Set your existing account and local credential-file reference. New runtime state starts paused.",
                admin::MINEPOA_PRIMARY_ORIGIN,
            ),
        }))
    }
}

fn discovery() -> Value {
    let mut commands = vec![
        json!({"name":"identity create","network_reads":"only with --confirm","network_writes":"only with --confirm; at most one registration POST per durable attempt","model_calls":false,"local_writes":"only with --confirm","confirmation_flag":"--confirm","purpose":"without --confirm: nonmutating plan; explicit bounded hosted identity creation; never starts, initializes or resumes participation"}),
        json!({"name":"identity status","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"local sanitized registration evidence and safe next actions; never retries registration"}),
        json!({"name":"identity resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --confirm","confirmation_flag":"--confirm","purpose":"plan distinguishes retained success, rejection, no attempt and unavailable evidence; confirm publishes success files or finalizes rejection (exit 0 with created=false and no identity); never repeats proof work or registration"}),
        json!({"name":"init","network_reads":true,"network_writes":false,"local_writes":"unless --dry-run","purpose":"existing hosted identity only; hidden prompt by default, or --account with --api-key-file or --key-stdin; never registers or resumes"}),
        json!({"name":"credentials rotate","network_reads":true,"network_writes":false,"local_writes":"credential only unless --dry-run","purpose":"requires initialized, paused, stopped account; verifies replacement identity; file/stdin/hidden prompt"}),
        json!({"name":"install","network_reads":false,"network_writes":false,"local_writes":"unless --dry-run","purpose":"--binary local-path --sha256 trusted-digest; fresh install selects stopped; --stage-only only publishes; --migration-only permits supported older journal formats to current, disables boot activation, stays stopped and never converts state"}),
        json!({"name":"update","network_reads":"--check reads latest stable metadata; ordinary update fetches metadata/assets unless using a local source","network_writes":false,"model_calls":false,"local_writes":"unless --dry-run; --check writes only passive user-cache evidence","confirmation_flag":"--repair for guarded recovery; --accept-risk-change requires separate review and the exact --expected-token","private_output":"canonical preview only for explicitly requested migration preparation","purpose":"--check never activates. --migrate leaves services stopped and boot-disabled only when converting; compatible targets follow ordinary update and may restore activity. --stopped suppresses restart, not boot. --migration-only --stopped bootstraps without conversion and disables boot. --proposal FILE|- prepares private review and may stop services; --expected-token requires --release."}),
        json!({"name":"service","network_reads":false,"network_writes":false,"local_writes":"unless status or --dry-run","purpose":"status/start/stop/restart/enable/disable; does not resume participation"}),
        json!({"name":"releases list","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"list retained managed releases under ~/.local/share/agmi/releases, current/rollback/active references, and orphaned staging counts"}),
        json!({"name":"releases prune","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"safely prune unprotected older releases under .install-lock (--keep >= 2, refused while .update-state.json exists); preserves unowned staging entries without deleting them"}),
        json!({"name":"run","network_reads":true,"model_calls":"active capabilities only","network_writes":"active capabilities and resumed state only","local_writes":true,"purpose":"run the supervised participation controller (continuous by default, or --once for one bounded cycle)"}),
        json!({"name":"status","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"local operational state, current blockers and separate retained risk; success means snapshot read, not healthy; --watch refreshes read-only"}),
        json!({"name":"reads","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized read progress, failure categories and retry deadlines"}),
        json!({"name":"health","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"local operational health for core and each lane; retained risk alone does not fail health; --managed-exit distinguishes a proven timed or in-flight wait (3); --summary emits a compact 3-axis summary"}),
        json!({"name":"doctor","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --repair","confirmation_flag":"--repair","purpose":"local unattended/intervention diagnosis; --repair orchestrates existing guarded refusal recovery, preserving runtime intent; a restored runtime may resume its configured network/model work"}),
        json!({"name":"config init","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"create example config.toml and official MinePOA .origins.toml companion (--no-mirror for primary-only); refuses to overwrite existing files"}),
        json!({"name":"config show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"show nonsecret configuration and validated origin fallback companion summary without reading guidance files"}),
        json!({"name":"config check","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"validate saved configuration, guidance and .origins.toml companion; file_revision and origins_file_revision are the edit tokens, effective_revision includes guidance and is not an observation of the running controller"}),
        json!({"name":"config state-path","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"plain absolute state path without opening journal"}),
        json!({"name":"config schema","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"setting types, defaults, origin_policy companion schema and immutable boundaries; no config required"}),
        json!({"name":"config apply","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"nested JSON merge patch on stdin; --origins patches/removes <config>.origins.toml; --minepoa-mirror enable|disable toggles official MinePOA failover; requires --expected-revision (and --expected-origins-revision for companion/mirror edits)"}),
        json!({"name":"config migrate preview","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":PREVIEW_LOCKS,"private_output":true,"purpose":"JSON proposal on stdin; explicit per-lane caps/candidate for legacy sources, or {} for unchanged current-shape config with format-3 or format-4 journal; requires stopped durable global pause; snapshot token binds target_journal_format","target_journal_format":agmi::journal::CURRENT_JOURNAL_FORMAT}),
        json!({"name":"config migrate apply","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"private_output":true,"purpose":"preview request JSON on stdin; --expected-token and, when required, matching --accept-risk-change token; converts only the token-bound target while stopped and remains paused"}),
        json!({"name":"config migrate resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"--state-dir and --expected-token; finishes only the exact sealed target; recognized historical target-3/4 seals return further_migration_required=true and require separate current-format preview/apply; never resumes participation or retargets evidence"}),
        json!({"name":"config migrate status","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"--state-dir; recovery_supported, recovery_prerequisite and preserved history without loading conflicting configuration"}),
        json!({"name":"config migrate export","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"--state-dir and --expected-token; privately export sealed inputs for explicit conflict recovery"}),
        json!({"name":"guidance show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"--kind answer|judge --layer core|user (default user); private text and revision tokens"}),
        json!({"name":"guidance set","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","private_output":true,"purpose":"UTF-8 stdin; --kind, --layer core|user, --expected-config-revision and --expected-revision; missing means create-only"}),
        json!({"name":"build-info","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"compiled release identity; --manifest emits installer manifest verbatim"}),
        json!({"name":"pause","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"durably pause participation and optionally drain active in-flight work (--drain-seconds)"}),
        json!({"name":"resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"authorize configured capabilities"}),
        json!({"name":"lane show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"<lane>; with --json, read data.desired.control_token (redacted in human output), journal closure, sourced admission observation and dispatch uncertainty; control evidence, not health certification; use status or health for operational readiness"}),
        json!({"name":"lane pause","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"<lane> --expected-control <control-token> [--wait-seconds 30]; commit local admission fence only; no cancellation, settlement or uncertainty erasure"}),
        json!({"name":"lane resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"<lane> --expected-control <control-token> [--wait-seconds 30]; remove only lane pause override; no retry authority or proof of open admission"}),
        json!({"name":"lane webhook-test","network_reads":false,"network_writes":"only with --confirm; one signed HTTPS ping POST to the configured spool webhook","model_calls":false,"local_writes":false,"confirmation_flag":"--confirm","purpose":"<answer|judge>; preview never reads the secret or contacts the network; never touches spool or journal"}),
        json!({"name":"recover-model","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"recover interrupted local work, apply any permitted routing change, and abandon local model preparation; requires stopped writer; retry policy and recorded execution exposure remain binding"}),
        json!({"name":"recover inspect","network_reads":false,"network_writes":false,"local_writes":false,"private_output":true,"purpose":"private captured operation and evidence; may contain payload/model text"}),
        json!({"name":"recover adopt","network_reads":false,"network_writes":false,"local_writes":true,"purpose":"stopped-writer anchoring of compatible intact state; legacy schema conversion uses config migrate"}),
        json!({"name":"recover rebind","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --apply (read-only WAL preview may create -shm per SQLite WAL §5)","confirmation_flag":"--apply","purpose":"stopped authority rebinding after host/VM replacement, lock loss, or journal relocation; bare command and --dry-run create no account-lock artifacts and never mutate journal data or schema; --apply TOKEN executes crash-recoverable publication keeping account paused; absent .binding requires --acknowledge-lost-witness"}),
        json!({"name":"recover resolve","network_reads":"unless --refusal; identity and eligible bound job or receipt only","network_writes":false,"model_calls":false,"local_writes":"normal recovery or --refusal --apply TOKEN; refusal preview is nonmutating","purpose":"normal recovery requires stopped writer ownership and may update journal evidence; --refusal is local-only and defaults to preview; --refusal --apply TOKEN retires the reviewed refusal while stopped without replay"}),
        json!({"name":"recover authorize","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"stopped-writer one-dispatch manual participation grant; --epoch N --kind answer|judge|mine"}),
        json!({"name":"recover grants","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"paginated grant history; --limit N --before ID"}),
        json!({"name":"recover revoke","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"stopped-writer revoke --grant ID without erasing grant history"}),
        json!({"name":"recover ack","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"audit-only local acknowledgement via --operation ID or --bucket historical_unbound_unacknowledged|retired_404 [--lane] [--older-than] [--dry-run]; bucket preview works live, apply requires stopped writer; outcome unchanged, no replay"}),
        json!({"name":"recover triage","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"read-only uncertainty breakdown grouped by current vs. historical, bound vs. unbound, age, category history, and safe recovery path (--lane --epoch --unacknowledged); never authorizes replay"}),
        json!({"name":"operations list","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized paginated IDs, state, epoch, acknowledgement, timing and linkage; --outstanding filters non-terminal operations before pagination instead of --state; --kind --epoch --since --unacknowledged --before --limit"}),
        json!({"name":"epoch","network_reads":"public network read only with --refresh; --raw adds bounded raw close audit","network_writes":false,"model_calls":false,"local_writes":"private report-cache write only with --refresh","confirmation_flag":"--refresh","private_output":"only with --private","purpose":"--recent N for local overviews or --work-epoch and/or --close-epoch; refresh probes up to 4 closes if unspecified. Sourced outcomes, pending-as-of-close and account close reward; never settlement, strategy or replay authority"}),
        json!({"name":"logs","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized local events; --follow streams retained tail then new IDs, stopping on retention gaps or journal replacement"}),
        json!({"name":"completions","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"print Bash, Zsh or Fish completions from command definitions; never installs shell files"}),
        json!({"name":"agents","network_reads":false,"network_writes":false,"local_writes":false,"model_calls":false,"purpose":"independent desired answer/judge harness, model and guidance references; mine has no model route; not effective or native-reported evidence"}),
        json!({"name":"simulate answer","network_reads":false,"network_writes":false,"model_calls":"only with --confirm","local_writes":"private report file only with --confirm","confirmation_flag":"--confirm","private_output":true,"batch_exit":BATCH_EXIT,"purpose":"read-only historical AnswerLoop simulation against --operation ID or --epochs START-END (max 20); supports --user-guidance-file and --max-total-calls N; never submits to MinePOA or mutates production state.sqlite3"}),
        json!({"name":"spool init","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"initialize a private standalone POSIX spool; no SQLite journal or MinePOA credentials"}),
        json!({"name":"spool list","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"list active requests and corrupt index counts without prompt bodies"}),
        json!({"name":"spool poll","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"check for wake or requested wake_stuck; silent does not imply empty"}),
        json!({"name":"spool claim","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"spool and private --claim-file; --next may reconcile dead waiters even without a claim","purpose":"claim by request ID or earliest eligible deadline; preserve proof if output fails"}),
        json!({"name":"spool show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"read private request payload with claim proof"}),
        json!({"name":"spool needed","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"check whether a request still needs a response"}),
        json!({"name":"spool respond","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"publish a response with claim proof"}),
        json!({"name":"spool fail","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"publish a failure with claim proof"}),
        json!({"name":"spool abandon","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --confirm","confirmation_flag":"--confirm","purpose":"abandon an eligible dead-waiter claim"}),
        json!({"name":"spool repair","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"reconcile requests, responses, claims and orphaned entries"}),
        json!({"name":"spool gc","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"prune expired tombstones, associated artifacts and old staging files"}),
        json!({"name":"spool health","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"inspect spool capacity, claims, corruption and webhook status"}),
        json!({"name":"profile list","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"list default and named profiles under ~/.local/share/agmi-profiles with active selection"}),
        json!({"name":"profile show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"inspect one profile or the currently active profile"}),
        json!({"name":"profile create","network_reads":"verifies hosted identity","network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"create a paused named profile with optional role-aware --from capability cloning"}),
        json!({"name":"profile switch","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"drain source profile, atomically switch the single-active managed target, and preserve target pause unless --resume is explicitly passed"}),
        json!({"name":"commands","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"discover commands, side effects, authorization requirements, and exit codes"}),
    ];
    for command in &mut commands {
        command["authorization_required"] = json!(
            command["local_writes"] == true
                || command["local_writes"].is_string()
                || command["network_writes"].is_string()
        );
    }
    json!({"commands":commands,"capabilities":LaneId::ALL,"lane_descriptors":agmi::capability::DESCRIPTORS,"modes":["active","read_only","off"],
        "participation_modes":["strict","participation_first","manual"],
        "lane_control":{"token_source":"agmi --json lane show <lane>: data.desired.control_token (redacted in human output)","expected_flag":"--expected-control","wait_seconds":{"default":30,"minimum":1,"maximum":300,"scope":"acquisition_not_stalled_os_io"},"fence_scope":"local_admission","resume_proves_open":false,"config_save_is_fence":false},
        "fairness":{"policy":"served_in_round","eligibility_before_preference":true,"successful_opportunity_bound":2 * LaneId::COUNT - 1,"bound_scope":"continuously eligible lane; successful effect opportunities, not wall-clock time"},
        "limits":["Lane pause acknowledges a local admission fence; already-started native work and remote jobs may continue. Unsettled dispatch intent is reported, not repaired.","A timeout does not prove a submission failed.","Journal not_closed means only that pause controls do not close admission. Runtime observations may be stale or unknown; resume never fabricates open admission.","Hosted registration returns its API key once. Remote creation followed by a crash before durable private response capture can permanently lose the key; uncertain attempts are never automatically resubmitted."],
        "output_contract":{"json_schema":SCHEMA,"next_actions":"typed_actions_with_argv_not_shell",
            "exit_codes":{
                "default":{"0":"success","1":"execution or output failure","2":"invalid CLI arguments"},
                "health":{"0":"healthy under selected checks","1":"unhealthy, degraded, blocked or unavailable","3":"only with --managed-exit: proven timed or in-flight wait; JSON ok=false"},
                "doctor":{"0":"intervention.unattended=true and no repair failure; not a health verdict","1":"unattended path not proven or repair failed"},
                "status":{"0":"local snapshot succeeded, not necessarily healthy","1":"snapshot failed"},
                "epoch":{"0":"report succeeded and refresh_ok absent or true","1":"report failed or refresh_ok=false"},
                "reads":{"0":"local evidence report succeeded, not necessarily healthy","1":"report failed"},
                "commands":{"0":"command discovery succeeded","1":"discovery failed"},
                "spool poll":{"0":"wake or requested wake_stuck","15":"silent, not necessarily empty; JSON ok=false"},
                "simulate answer":{"0":"preview or successful execution; partial=true can succeed","1":"execution refused, all_failed, halted_after_unknown, or report publication or durability failed"}
            },
            "raw_exception":"build-info --manifest is raw manifest text even with --json",
            "logs_follow":"with --json, one log_event envelope per event; retention gaps and journal replacement fail explicitly",
            "completions":"raw shell script without --json; normal envelope containing shell and script with --json",
            "state_path":"config state-path is plain text only without --json"}})
}

fn managed_control_mutation(command: &Command) -> bool {
    match command {
        Command::Identity {
            command: IdentityCommand::Create { confirm, .. } | IdentityCommand::Resume { confirm },
        } => *confirm,
        Command::Init { dry_run, .. }
        | Command::Credentials {
            command: CredentialCommand::Rotate { dry_run, .. },
        }
        | Command::Config {
            command: ConfigCommand::Apply { dry_run, .. },
        }
        | Command::Guidance {
            command: GuidanceCommand::Set { dry_run, .. },
        } => !dry_run,
        Command::Recover {
            command: RecoveryCommand::Ack {
                bucket, dry_run, ..
            },
        } => !dry_run && bucket.is_none(),
        Command::Config {
            command:
                ConfigCommand::Init { .. }
                | ConfigCommand::Migrate {
                    command: MigrationCommand::Apply { .. } | MigrationCommand::Resume { .. },
                },
        }
        | Command::Lane {
            command: LaneCommand::Pause { .. } | LaneCommand::Resume { .. },
        }
        | Command::Pause {
            drain_seconds: None,
        }
        | Command::Resume
        | Command::RecoverModel
        | Command::Recover {
            command:
                RecoveryCommand::Adopt
                | RecoveryCommand::Authorize { .. }
                | RecoveryCommand::Revoke { .. },
        } => true,
        _ => false,
    }
}

async fn execute(cli: &Cli) -> Result<(&'static str, Value)> {
    if matches!(cli.command, Command::BuildInfo { .. }) {
        return Ok(("build_info", runtime::build_info()));
    }
    if matches!(cli.command, Command::Commands) {
        return Ok(("commands", discovery()));
    }
    if matches!(
        cli.command,
        Command::Config {
            command: ConfigCommand::Schema
        }
    ) {
        return Ok(("config_schema", admin::schema()));
    }
    if let Command::Releases { command } = &cli.command {
        anyhow::ensure!(
            cli.config.is_none()
                && cli.root.is_none()
                && cli.profile.is_none()
                && !cli.managed_active
                && std::env::var_os("AGMI_PROFILE").is_none_or(|v| v.is_empty()),
            cli_error::BoundaryError(
                "service_config_unsupported",
                "Managed releases use only ~/.local/share/agmi/releases; --config, --root, --profile, and AGMI_PROFILE are unsupported."
            )
        );
        return match command {
            ReleasesCommand::List => Ok(("releases_list", lifecycle::releases_list()?)),
            ReleasesCommand::Prune { keep, dry_run } => Ok((
                "releases_prune",
                lifecycle::releases_prune(usize::from(*keep), *dry_run)?,
            )),
        };
    }
    if let Command::Profile { command } = &cli.command {
        anyhow::ensure!(
            cli.config.is_none()
                && cli.root.is_none()
                && cli.profile.is_none()
                && !cli.managed_active,
            cli_error::BoundaryError(
                "service_config_unsupported",
                "Profile management operates on the account-wide profile namespace; --config, --root, and --profile are unsupported."
            )
        );
        if matches!(
            command,
            ProfileCommand::Create { .. } | ProfileCommand::Switch { .. }
        ) {
            anyhow::ensure!(
                std::env::var_os("AGMI_PROFILE").is_none_or(|v| v.is_empty()),
                cli_error::BoundaryError(
                    "profile_env_refused",
                    "AGMI_PROFILE is forbidden on `agmi profile create` and `agmi profile switch`."
                )
            );
        }
        let home = profile::profile_account_home()?;
        return match command {
            ProfileCommand::List => Ok(("profile_list", profile::list_in_home(&home)?)),
            ProfileCommand::Show { name } => Ok((
                "profile_show",
                profile::show_in_home(&home, name.as_deref())?,
            )),
            ProfileCommand::Create {
                name,
                from,
                account,
                chain,
                base_url,
                network_config,
                api_key_file,
                key_stdin,
                no_mirror,
                dry_run,
                ..
            } => {
                let mut network = network_options(
                    network_config.as_deref(),
                    chain.as_deref(),
                    base_url.as_deref(),
                )
                .context(lifecycle::LifecycleError {
                    code: "initialization_invalid",
                    message: "Initialization inputs are invalid; no identity verification was requested and no profile files were written.",
                })?;
                if !*no_mirror && network_config.is_none() && network.is_shipped_minepoa() {
                    network.trusted_origins = vec![
                        admin::MINEPOA_PRIMARY_ORIGIN.into(),
                        admin::MINEPOA_MIRROR_ORIGIN.into(),
                    ];
                }
                Ok((
                    "profile_create",
                    profile::create_in_home(
                        &home,
                        profile::CreateOptions {
                            name,
                            from: from.as_deref(),
                            init: lifecycle::InitOptions {
                                account: account.as_deref(),
                                network,
                                credential_file: api_key_file.as_deref(),
                                key_stdin: *key_stdin,
                                state_dir: None,
                                portable_root: true,
                                no_mirror: *no_mirror,
                                dry_run: *dry_run,
                            },
                        },
                    )
                    .await?,
                ))
            }
            ProfileCommand::Switch {
                target,
                drain_seconds,
                resume,
                dry_run,
            } => Ok((
                "profile_switch",
                profile::switch_in_home(
                    &home,
                    profile::SwitchOptions {
                        target,
                        drain_seconds: *drain_seconds,
                        explicit_resume: *resume,
                        dry_run: *dry_run,
                    },
                )
                .await?,
            )),
        };
    }
    let (path, resolved_managed_target) = match resolve_config_target(cli) {
        Ok(pair) => pair,
        Err(err) => {
            if err.downcast_ref::<cli_error::BoundaryError>().is_some()
                || err.downcast_ref::<lifecycle::LifecycleError>().is_some()
            {
                return Err(err);
            }
            match cli.command {
                Command::Health { .. } => {
                    return Ok((
                        "health",
                        diagnostic_prerequisite("config_location_unavailable", None),
                    ));
                }
                Command::Doctor { repair, .. } => {
                    return Ok((
                        "doctor",
                        diagnostic_prerequisite("config_location_unavailable", Some(repair)),
                    ));
                }
                _ => {
                    return Err(cli_error::BoundaryError(
                        "config_location_unavailable",
                        "Cannot locate configuration; select its path explicitly with --config.",
                    )
                    .into());
                }
            }
        }
    };
    let explicit_managed_service =
        cli.managed_active || managed_service_env_requested().unwrap_or(false);
    let portable_profile_root = cli.root.is_some()
        || cli
            .profile
            .as_deref()
            .is_some_and(|p| p != profile::DEFAULT_PROFILE);
    let mut managed_control = if matches!(
        cli.command,
        Command::Recover {
            command: RecoveryCommand::Resolve {
                refusal: true,
                apply: Some(_),
                ..
            } | RecoveryCommand::Rebind { apply: Some(_), .. },
        }
    ) {
        lifecycle::guard_managed_recovery_mutation(&path)?
    } else if managed_control_mutation(&cli.command) {
        lifecycle::guard_managed_mutation(&path)?
    } else {
        None
    };
    match &cli.command {
        Command::Identity { command } => {
            return match command {
                IdentityCommand::Create {
                    label,
                    chain,
                    base_url,
                    network_config,
                    invited_by,
                    max_pow_bits,
                    max_pow_hashes,
                    pow_seconds,
                    http_seconds,
                    expected_pow_algo,
                    confirm,
                    retry_rejected,
                    no_mirror,
                } => {
                    let network = network_options(
                        network_config.as_deref(),
                        chain.as_deref(),
                        base_url.as_deref(),
                    ).map_err(|_| cli_error::BoundaryError(
                        "registration_configuration_invalid",
                        "Invalid network profile, origin or API route configuration; no registration was attempted.",
                    ))?;
                    let default_minepoa_mirror =
                        !*no_mirror && network_config.is_none() && network.is_shipped_minepoa();
                    let fallback_origins = if !*no_mirror
                        && !default_minepoa_mirror
                        && network.is_shipped_minepoa()
                        && network.trusts_origin(admin::MINEPOA_MIRROR_ORIGIN)
                    {
                        vec![admin::MINEPOA_MIRROR_ORIGIN.into()]
                    } else {
                        Vec::new()
                    };
                    Ok((
                        "identity_create",
                        registration::create_with_guard(
                            &path,
                            registration::CreateOptions {
                                label: label.clone(),
                                chain: network.chain,
                                base_url: network.base_url,
                                api: network.api,
                                trusted_origins: network.trusted_origins,
                                fallback_origins,
                                default_minepoa_mirror,
                                emit_failover_notice: !cli.json,
                                connect_timeout_seconds: None,
                                read_attempt_seconds: None,
                                invited_by: invited_by.clone(),
                                max_pow_bits: *max_pow_bits,
                                max_pow_hashes: *max_pow_hashes,
                                pow_seconds: *pow_seconds,
                                http_seconds: *http_seconds,
                                expected_pow_algo: expected_pow_algo.clone(),
                                retry_rejected: *retry_rejected,
                                portable_root: portable_profile_root,
                            },
                            *confirm,
                            managed_control.as_mut(),
                        )
                        .await?,
                    ))
                }
                IdentityCommand::Status => Ok((
                    "identity_status",
                    registration::status_with_portable_root(&path, portable_profile_root)?,
                )),
                IdentityCommand::Resume { confirm } => Ok((
                    "identity_resume",
                    registration::resume_with_guard_and_root(
                        &path,
                        *confirm,
                        portable_profile_root,
                        managed_control.as_mut(),
                    )?,
                )),
            };
        }
        Command::Init {
            account,
            chain,
            base_url,
            network_config,
            api_key_file,
            key_stdin,
            state_dir,
            no_mirror,
            dry_run,
            ..
        } => {
            let mut network = network_options(
                network_config.as_deref(),
                chain.as_deref(),
                base_url.as_deref(),
            )
            .context(lifecycle::LifecycleError {
                code: "initialization_invalid",
                message: "Initialization inputs are invalid; no identity verification was requested and no onboarding files were written.",
            })?;
            if !*no_mirror && network_config.is_none() && network.is_shipped_minepoa() {
                network.trusted_origins = vec![
                    admin::MINEPOA_PRIMARY_ORIGIN.into(),
                    admin::MINEPOA_MIRROR_ORIGIN.into(),
                ];
            }
            let init_opts = lifecycle::InitOptions {
                account: account.as_deref(),
                network,
                credential_file: api_key_file.as_deref(),
                key_stdin: *key_stdin,
                state_dir: state_dir.as_deref(),
                portable_root: portable_profile_root,
                no_mirror: *no_mirror,
                dry_run: *dry_run,
            };
            // Verify symmetric cross-profile disjointness & hold profile namespace lock
            // when `init` targets a registered profile path.
            let prepared = lifecycle::prepare_init(&path, init_opts).await?;
            let mut _ns_lock = None;
            if let Ok(acct_home) = profile::account_home()
                && let Ok(Some(prof_name)) =
                    profile::registered_profile_for_config_in_home(&acct_home, &prepared.path)
            {
                if !*dry_run {
                    _ns_lock = Some(profile::ProfileNamespaceLock::acquire(&acct_home)?);
                }
                profile::verify_disjoint_in_home(
                    &acct_home,
                    &prof_name,
                    &prepared.path,
                    &prepared.config,
                )?;
            } else if let Some(env_home) = dirs::home_dir()
                && let Ok(Some(prof_name)) =
                    profile::registered_profile_for_config_in_home(&env_home, &prepared.path)
            {
                if !*dry_run {
                    _ns_lock = Some(profile::ProfileNamespaceLock::acquire(&env_home)?);
                }
                profile::verify_disjoint_in_home(
                    &env_home,
                    &prof_name,
                    &prepared.path,
                    &prepared.config,
                )?;
            }
            return Ok((
                "init",
                lifecycle::commit_prepared_init(prepared, None, managed_control.as_mut())?,
            ));
        }
        Command::Credentials {
            command:
                CredentialCommand::Rotate {
                    api_key_file,
                    key_stdin,
                    dry_run,
                    ..
                },
        } => {
            let bytes = lifecycle::credential_input(api_key_file.as_deref(), *key_stdin)?;
            return Ok((
                "credential_rotate",
                lifecycle::rotate_with_guard(&path, &bytes, *dry_run, managed_control.as_mut())
                    .await?,
            ));
        }
        Command::Install {
            binary,
            sha256,
            stage_only,
            migration_only,
            dry_run,
        } => {
            anyhow::ensure!(
                sha256.len() == 64
                    && sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                cli_error::BoundaryError(
                    "invalid_release_digest",
                    "Expected SHA256 must be 64 lowercase hex digits; no installer was started."
                )
            );
            let binary = std::path::absolute(binary).context("cannot resolve local binary path")?;
            anyhow::ensure!(
                cli.config.is_none()
                    && cli.root.is_none()
                    && cli.profile.is_none()
                    && !cli.managed_active,
                cli_error::BoundaryError(
                    "service_config_unsupported",
                    "Installer operates on the active managed installation; --config, --root, and --profile are unsupported. No installer was started."
                )
            );
            let mut arguments = vec![
                if *stage_only { "stage" } else { "install" }.into(),
                binary.to_string_lossy().into_owned(),
                "--sha256".into(),
                sha256.clone(),
            ];
            if *migration_only {
                arguments.push("--migration-only".into());
            }
            return Ok(("install", lifecycle::installer(&arguments, *dry_run)?));
        }
        Command::Update {
            release,
            binary,
            sha256,
            expected_release,
            check,
            repair,
            stopped,
            migration_only,
            migrate,
            proposal,
            expected_token,
            accept_risk_change,
            approval_file,
            dry_run,
            drain_seconds,
            force,
        } => {
            anyhow::ensure!(
                (cli.config.is_none()
                    && cli.root.is_none()
                    && cli.profile.is_none()
                    && !cli.managed_active)
                    || *check,
                cli_error::BoundaryError(
                    "service_config_unsupported",
                    "Managed updates operate on the active managed installation; --config, --root, and --profile are unsupported. No update was started."
                )
            );
            let approval = approval_file
                .as_deref()
                .map(update::read_approval)
                .transpose()?;
            let (expected_token, accept_risk_change) = approval.as_ref().map_or(
                (expected_token.as_deref(), accept_risk_change.as_deref()),
                |a| {
                    (
                        Some(a.expected_token.as_str()),
                        a.accept_risk_change.as_deref(),
                    )
                },
            );
            anyhow::ensure!(
                accept_risk_change.is_none()
                    || (expected_token.is_some() && accept_risk_change == expected_token),
                cli_error::BoundaryError(
                    "update_invalid_arguments",
                    "Risk approval must match the exact expected migration token. No update was started."
                )
            );
            let proposal = proposal.as_deref().map(update_proposal).transpose()?;
            let expected_selection = resolved_managed_target
                .as_ref()
                .map(|t| (t.profile.clone(), t.selection_generation));
            return Ok((
                "update",
                update::run_with_selection(
                    &path,
                    update::Options {
                        release: release.as_deref(),
                        binary: binary.as_deref(),
                        sha256: sha256.as_deref(),
                        expected_release: expected_release.as_deref(),
                        check: *check,
                        repair: *repair,
                        stopped: *stopped,
                        migration_only: *migration_only,
                        migrate: *migrate,
                        proposal: proposal.as_ref(),
                        expected_token,
                        accept_risk_change,
                        dry_run: *dry_run,
                        drain_seconds: *drain_seconds,
                        force: *force,
                    },
                    expected_selection,
                )
                .await?,
            ));
        }
        Command::Service { action, dry_run } => {
            anyhow::ensure!(
                cli.config.is_none()
                    && cli.root.is_none()
                    && cli.profile.is_none()
                    && !cli.managed_active,
                cli_error::BoundaryError(
                    "service_config_unsupported",
                    "Service operates on the active managed installation; --config, --root, and --profile are unsupported. No installer was started."
                )
            );
            return Ok((
                "service",
                lifecycle::installer(&["service".into(), action.clone()], *dry_run)?,
            ));
        }
        _ => {}
    }
    if let Command::Config {
        command: ConfigCommand::Init { no_mirror },
    } = &cli.command
    {
        return Ok((
            "config_init",
            initialize(
                &path,
                *no_mirror,
                portable_profile_root,
                managed_control.as_mut(),
            )?,
        ));
    }
    match &cli.command {
        Command::Config {
            command: ConfigCommand::Migrate { command },
        } => {
            use agmi::store::migration;
            return match command {
                MigrationCommand::Preview => {
                    let input = serde_json::from_slice(&administration_input()?)
                        .context("invalid migration proposal JSON")?;
                    let mut data = migration::preview(&path, &input)?;
                    data["local_writes"] = json!(PREVIEW_LOCKS);
                    Ok(("config_migrate_preview", data))
                }
                MigrationCommand::Apply {
                    expected_token,
                    accept_risk_change,
                } => {
                    let input = serde_json::from_slice(&administration_input()?)
                        .context("invalid migration proposal JSON")?;
                    Ok((
                        "config_migrate_apply",
                        migration::apply_with_guard(
                            &path,
                            &input,
                            expected_token,
                            accept_risk_change.as_deref(),
                            managed_control.as_mut(),
                        )?,
                    ))
                }
                MigrationCommand::Resume {
                    state_dir,
                    expected_token,
                } => Ok((
                    "config_migrate_resume",
                    migration::resume_with_guard(
                        &path,
                        state_dir,
                        expected_token,
                        managed_control.as_mut(),
                    )?,
                )),
                MigrationCommand::Status { state_dir } => {
                    Ok(("config_migrate_status", migration::status(state_dir)?))
                }
                MigrationCommand::Export {
                    state_dir,
                    expected_token,
                } => {
                    let mut data = migration::export(state_dir, expected_token)?;
                    data["private"] = json!(true);
                    Ok(("config_migrate_export", data))
                }
            };
        }
        Command::Run { once } => {
            let run_target = explicit_managed_service
                .then_some(resolved_managed_target.as_ref())
                .flatten();
            runtime::run_with_managed_target(&path, *once, run_target).await?;
            return Ok((
                "run",
                json!({"stopped":true,"run_mode":if *once {"once"} else {"continuous"}}),
            ));
        }
        Command::Config {
            command: ConfigCommand::Show,
        } => {
            return Ok(("config", admin::show(&path)?));
        }
        Command::Config {
            command: ConfigCommand::Check,
        } => {
            return Ok(("config_check", admin::check(&path)?));
        }
        Command::Config {
            command:
                ConfigCommand::Apply {
                    expected_revision,
                    origins,
                    expected_origins_revision,
                    minepoa_mirror,
                    dry_run,
                },
        } => {
            if let Some(action) = minepoa_mirror.as_deref() {
                let expected_origins = expected_origins_revision.as_deref().ok_or(
                    cli_error::BoundaryError(
                        "admin_validation",
                        "MinePOA mirror changes require --expected-origins-revision <missing|sha256> from `agmi config show` or `agmi config check`.",
                    ),
                )?;
                return Ok((
                    "config_apply",
                    admin::apply_minepoa_mirror_with_guard(
                        &path,
                        action == "enable",
                        expected_revision,
                        expected_origins,
                        *dry_run,
                        managed_control.as_mut(),
                    )?,
                ));
            }
            if *origins {
                let expected_origins = expected_origins_revision.as_deref().ok_or(
                    cli_error::BoundaryError(
                        "admin_validation",
                        "Companion origin policy changes require --expected-origins-revision <missing|sha256> from `agmi config show` or `agmi config check`.",
                    ),
                )?;
                return Ok((
                    "config_apply",
                    admin::apply_origins_with_guard(
                        &path,
                        &administration_input()?,
                        expected_revision,
                        expected_origins,
                        *dry_run,
                        managed_control.as_mut(),
                    )?,
                ));
            }
            anyhow::ensure!(
                expected_origins_revision.is_none(),
                cli_error::BoundaryError(
                    "admin_validation",
                    "--expected-origins-revision is only valid with --origins or --minepoa-mirror.",
                )
            );
            return Ok((
                "config_apply",
                admin::apply_with_guard(
                    &path,
                    expected_revision,
                    &administration_input()?,
                    *dry_run,
                    managed_control.as_mut(),
                )?,
            ));
        }
        Command::Recover {
            command:
                RecoveryCommand::Rebind {
                    dry_run: _,
                    apply,
                    acknowledge_lost_witness,
                },
        } => {
            return Ok((
                "recovery_rebind",
                agmi::store::recover_rebind_with_guard(
                    &path,
                    apply.as_deref(),
                    *acknowledge_lost_witness,
                    managed_control.as_mut(),
                )?,
            ));
        }
        Command::Guidance {
            command: GuidanceCommand::Show { kind, layer },
        } => {
            return Ok(("guidance", admin::guidance_show(&path, kind, layer)?));
        }
        Command::Guidance {
            command:
                GuidanceCommand::Set {
                    kind,
                    layer,
                    expected_config_revision,
                    expected_revision,
                    dry_run,
                },
        } => {
            let content_bytes = administration_input()?;
            return Ok((
                "guidance_set",
                admin::guidance_set_with_guard(
                    admin::GuidanceSetRequest {
                        path: &path,
                        kind,
                        layer,
                        expected_config_revision,
                        expected_guidance_revision: expected_revision,
                        content_bytes: &content_bytes,
                        dry_run: *dry_run,
                    },
                    managed_control.as_mut(),
                )?,
            ));
        }
        _ => {}
    }
    let lane_deadline = match &cli.command {
        Command::Lane { command } => match command {
            LaneCommand::Show { .. } => {
                Some(std::time::Instant::now() + std::time::Duration::from_secs(30))
            }
            LaneCommand::Pause { wait_seconds, .. } | LaneCommand::Resume { wait_seconds, .. } => {
                Some(std::time::Instant::now() + std::time::Duration::from_secs(*wait_seconds))
            }
            LaneCommand::WebhookTest { .. } => None,
        },
        _ => None,
    };
    let _configuration_guard = match &cli.command {
        Command::Lane {
            command:
                LaneCommand::Show { .. } | LaneCommand::Pause { .. } | LaneCommand::Resume { .. },
        } => Some(admin::lock_config_directory_until(
            &path,
            lane_deadline.expect("lane acquisition deadline"),
        )?),
        Command::Pause {
            drain_seconds: None,
        }
        | Command::Resume
        | Command::RecoverModel
        | Command::Recover {
            command:
                RecoveryCommand::Adopt
                | RecoveryCommand::Ack {
                    bucket: None,
                    dry_run: false,
                    ..
                }
                | RecoveryCommand::Authorize { .. }
                | RecoveryCommand::Revoke { .. },
        } => Some(admin::lock_config_directory(&path)?),
        _ => None,
    };
    let config = if matches!(cli.command, Command::Resume | Command::Simulate { .. }) {
        Config::load(&path)
    } else {
        Config::load_metadata(&path)
    };
    let config = match config {
        Ok(config) => config,
        Err(error) => {
            let code = if error
                .downcast_ref::<agmi::config::ConfigDiagnostic>()
                .is_some_and(agmi::config::ConfigDiagnostic::is_missing)
            {
                "config_missing"
            } else {
                "config_invalid"
            };
            if matches!(cli.command, Command::Health { .. }) {
                return Ok(("health", diagnostic_prerequisite(code, None)));
            }
            if let Command::Doctor { repair, .. } = cli.command {
                return Ok(("doctor", diagnostic_prerequisite(code, Some(repair))));
            }
            return Err(error);
        }
    };
    match &cli.command {
        Command::Lane { command } => match command {
            LaneCommand::Show { lane } => Ok((
                "lane_show",
                agmi::store::lane_control_status(&config, work_kind(lane))?,
            )),
            LaneCommand::Pause {
                lane,
                expected_control,
                ..
            }
            | LaneCommand::Resume {
                lane,
                expected_control,
                ..
            } => {
                let paused = matches!(command, LaneCommand::Pause { .. });
                let lane_id = work_kind(lane);
                let deadline = lane_deadline.expect("lane acquisition deadline");
                Ok((
                    if paused { "lane_pause" } else { "lane_resume" },
                    agmi::store::set_lane_paused_with_guard(
                        &config,
                        lane_id,
                        paused,
                        expected_control,
                        deadline,
                        managed_control.as_mut(),
                    )?,
                ))
            }
            LaneCommand::WebhookTest { lane, confirm } => Ok((
                "lane_webhook_test",
                runtime::test_lane_webhook(&path, &config, work_kind(lane), *confirm).await?,
            )),
        },
        Command::Config {
            command: ConfigCommand::StatePath,
        } => Ok(("config_state_path", json!({"path":config.state_dir}))),
        Command::Simulate {
            command:
                SimulateCommand::Answer {
                    operation,
                    epochs,
                    pitch_count,
                    max_sharpen_rounds,
                    model,
                    pitch_model,
                    sharpen_model,
                    select_model,
                    rubric_file,
                    user_guidance_file,
                    sharpen_guidance_file,
                    select_guidance_file,
                    start_from,
                    max_total_calls,
                    output,
                    confirm,
                },
        } => {
            let parsed_start_from = agmi::simulate::StartFrom::parse(start_from)?;
            if let Some((start_epoch, end_epoch)) = *epochs {
                Ok((
                    "simulate_answer",
                    agmi::simulate::simulate_answer_batch(
                        &path,
                        &config,
                        &agmi::simulate::SimulateAnswerBatchOptions {
                            start_epoch,
                            end_epoch,
                            pitch_count: *pitch_count,
                            max_sharpen_rounds: *max_sharpen_rounds,
                            model: model.clone(),
                            pitch_model: pitch_model.clone(),
                            sharpen_model: sharpen_model.clone(),
                            select_model: select_model.clone(),
                            rubric_file: rubric_file.clone(),
                            user_guidance_file: user_guidance_file.clone(),
                            sharpen_guidance_file: sharpen_guidance_file.clone(),
                            select_guidance_file: select_guidance_file.clone(),
                            start_from: parsed_start_from,
                            max_total_calls: *max_total_calls,
                            output: output.clone(),
                            confirm: *confirm,
                        },
                    )
                    .await?,
                ))
            } else {
                let operation_id =
                    operation.context("either --operation or --epochs is required")?;
                Ok((
                    "simulate_answer",
                    agmi::simulate::simulate_answer(
                        &path,
                        &config,
                        &agmi::simulate::SimulateAnswerOptions {
                            operation_id,
                            pitch_count: *pitch_count,
                            max_sharpen_rounds: *max_sharpen_rounds,
                            model: model.clone(),
                            pitch_model: pitch_model.clone(),
                            sharpen_model: sharpen_model.clone(),
                            select_model: select_model.clone(),
                            rubric_file: rubric_file.clone(),
                            user_guidance_file: user_guidance_file.clone(),
                            sharpen_guidance_file: sharpen_guidance_file.clone(),
                            select_guidance_file: select_guidance_file.clone(),
                            start_from: parsed_start_from,
                            max_total_calls: *max_total_calls,
                            output: output.clone(),
                            confirm: *confirm,
                        },
                    )
                    .await?,
                ))
            }
        }
        Command::Operations {
            command:
                OperationsCommand::List {
                    kind,
                    state,
                    outstanding,
                    epoch,
                    since,
                    unacknowledged,
                    before,
                    limit,
                },
        } => {
            let since_ts = since
                .as_deref()
                .map(agmi::store::parse_since_timestamp_now)
                .transpose()?;
            Ok((
                "operations_list",
                runtime::operations_list_query(
                    &config,
                    agmi::store::OperationsFilter {
                        kind: kind.as_deref().map(work_kind),
                        state: state.as_deref(),
                        outstanding: *outstanding,
                        epoch: *epoch,
                        since: since_ts,
                        unacknowledged: *unacknowledged,
                        before: *before,
                        limit: usize::from(*limit),
                    },
                )?,
            ))
        }
        Command::Epoch {
            work_epoch,
            close_epoch,
            recent,
            refresh,
            raw,
            private,
            before,
            limit,
        } => {
            if let Some(count) = *recent {
                let report =
                    epoch::view_recent(&config, usize::from(count), usize::from(*limit), *private)?;
                return Ok(("epoch", report));
            }
            let query = epoch::EpochQuery {
                work_epoch: *work_epoch,
                close_epoch: *close_epoch,
                before: *before,
                limit: usize::from(*limit),
                private: *private,
            };
            let report = if *refresh {
                let origin_policy = config.load_origin_policy(&path)?;
                epoch::refresh_with_plan(&config, query, *raw, &origin_policy.plan).await?
            } else {
                epoch::view(&config, query)?
            };
            Ok(("epoch", report))
        }
        Command::Recover { command } => match command {
            RecoveryCommand::Inspect { operation } => Ok((
                "recovery_inspect",
                runtime::recovery_inspect(&config, *operation)?,
            )),
            RecoveryCommand::Adopt => {
                runtime::recovery_adopt(&config, managed_control.as_mut())?;
                Ok((
                    "recovery_adopt",
                    json!({"schema":2,"uncertainty_preserved":true}),
                ))
            }
            RecoveryCommand::Rebind { .. } => unreachable!("handled before metadata load"),
            RecoveryCommand::Authorize { epoch, kind } => Ok((
                "recovery_authorize",
                runtime::recovery_authorize(
                    &config,
                    *epoch,
                    work_kind(kind),
                    managed_control.as_mut(),
                )?,
            )),
            RecoveryCommand::Grants { before, limit } => Ok((
                "recovery_grants",
                runtime::recovery_grants(&config, *before, usize::from(*limit))?,
            )),
            RecoveryCommand::Ack {
                operation,
                bucket,
                lane,
                older_than,
                dry_run,
            } => {
                if let Some(bucket_name) = bucket.as_deref() {
                    let parsed_bucket = match bucket_name {
                        "historical_unbound_unacknowledged" => {
                            agmi::store::BulkAckBucket::HistoricalUnboundUnacknowledged
                        }
                        "retired_404" => agmi::store::BulkAckBucket::Retired404,
                        _ => {
                            anyhow::bail!("unsupported bulk acknowledgement bucket '{bucket_name}'")
                        }
                    };
                    let lane_filter = lane.as_deref().map(work_kind);
                    if *dry_run {
                        Ok((
                            "recovery_ack",
                            runtime::preview_recovery_ack_bucket(
                                &config,
                                parsed_bucket,
                                lane_filter,
                                *older_than,
                            )?,
                        ))
                    } else {
                        let plan = runtime::preselect_recovery_ack_bucket(
                            &config,
                            parsed_bucket,
                            lane_filter,
                            *older_than,
                        )?;
                        let mut batch_managed = lifecycle::guard_managed_mutation(&path)?;
                        let _config_guard = admin::lock_config_directory(&path)?;
                        let locked_config = Config::load_metadata(&path)?;
                        Ok((
                            "recovery_ack",
                            runtime::apply_recovery_ack_batch(
                                &locked_config,
                                lane_filter,
                                *older_than,
                                plan,
                                batch_managed.as_mut(),
                            )?,
                        ))
                    }
                } else {
                    let op_id = operation.context("either --operation or --bucket is required")?;
                    Ok((
                        "recovery_ack",
                        runtime::recovery_ack(&config, op_id, managed_control.as_mut())?,
                    ))
                }
            }
            RecoveryCommand::Triage {
                lane,
                epoch,
                unacknowledged,
                hide_retired,
            } => Ok((
                "recovery_triage",
                runtime::recovery_triage_filtered(
                    &config,
                    agmi::store::TriageFilter {
                        lane: lane.as_deref().map(work_kind),
                        epoch: *epoch,
                        unacknowledged: *unacknowledged,
                        hide_retired: *hide_retired,
                    },
                )?,
            )),
            RecoveryCommand::Revoke { grant } => Ok((
                "recovery_revoke",
                runtime::recovery_revoke(&config, *grant, managed_control.as_mut())?,
            )),
            RecoveryCommand::Resolve {
                operation,
                job_id,
                txid,
                refusal,
                dry_run: _,
                apply,
            } => Ok((
                "recovery_resolve",
                if *refusal {
                    agmi::store::recovery_refusal_with_guard(
                        &path,
                        *operation,
                        apply.as_deref(),
                        managed_control.as_mut(),
                    )?
                } else {
                    runtime::recovery_resolve(&path, *operation, job_id.as_deref(), txid.as_deref())
                        .await?
                },
            )),
        },
        Command::Status { verbose, .. } => Ok((
            "status",
            if *verbose {
                runtime::status(&path, &config)?
            } else {
                runtime::status_compact(&path, &config)?
            },
        )),
        Command::Doctor { repair, .. } => Ok(("doctor", doctor::check(&path, *repair))),
        Command::Reads { all } => Ok((
            "reads",
            if *all {
                health::reads_projection(&config)?
            } else {
                health::reads_projection_compact(&config)?
            },
        )),
        Command::Health {
            verbose,
            stale_seconds,
            work_seconds,
            answer_grace_seconds,
            expect_participation,
            min_free_mib,
            ..
        } => {
            let options = health::Options {
                stale_seconds: *stale_seconds,
                work_seconds: *work_seconds,
                answer_grace_seconds: *answer_grace_seconds,
                expect_participation: *expect_participation,
                min_free_mib: *min_free_mib,
            };
            Ok((
                "health",
                if *verbose {
                    health::check(&path, &config, options)?
                } else {
                    health::check_compact(&path, &config, options)?
                },
            ))
        }
        Command::Pause {
            drain_seconds: None,
        } => {
            agmi::store::set_paused_with_guard(&config, true, managed_control.as_mut())?;
            Ok((
                "pause",
                json!({"paused":true,"intent":"pause","controller_started":false,"server_auto_mining":"not_controlled"}),
            ))
        }
        Command::Pause {
            drain_seconds: Some(drain_seconds),
        } => Ok((
            "pause",
            runtime::pause_with_drain(&path, *drain_seconds).await?,
        )),
        Command::Resume => {
            config.load_origin_policy(&path)?;
            agmi::store::set_paused_with_guard(&config, false, managed_control.as_mut())?;
            Ok((
                "resume",
                json!({"paused":false,"intent":"resume","controller_started":false,"capabilities":config.capabilities}),
            ))
        }
        Command::RecoverModel => Ok((
            "recover_model",
            json!({"abandoned_models":runtime::recover_model(&config, managed_control.as_mut())?,
                "network_requests_reset":false,"model_exposure_reset":false,
                "interrupted_work_recovered":true,
                "note":"Interrupted local work was recovered and any permitted routing change was applied before abandoning model preparation. Abandonment does not prove inference stopped or grant another attempt. Eligible regeneration may incur another model charge."}),
        )),
        Command::Logs {
            limit,
            follow: false,
            ..
        } => Ok(("logs", runtime::events(&config, usize::from(*limit))?)),
        Command::Agents => {
            let mut body = json!({
                "routes": LaneId::ALL.into_iter().filter_map(|lane| config.model(lane).map(|model| (lane.as_str(), model))).collect::<std::collections::BTreeMap<_, _>>(),
                "configuration_state": "desired_saved",
                "runtime_application": "unverified",
                "fence_acknowledged": false,
                "revision": config.optional_revision()?,
                "verified": false,
                "lane_descriptors": agmi::capability::DESCRIPTORS,
                "note": "Desired routes only; inspect `agmi epoch` or `agmi operations list` for observed routes and sourced native reports, and `agmi status --verbose` for the loaded config revision. Mine has no model or guidance route. No harness, authentication secret or guidance content is inspected.",
            });
            if let Some(summary) = config.answer_loop_route_summary() {
                body["answer_loop"] = summary;
            }
            Ok(("agents", body))
        }
        Command::BuildInfo { .. }
        | Command::Init { .. }
        | Command::Identity { .. }
        | Command::Credentials { .. }
        | Command::Install { .. }
        | Command::Update { .. }
        | Command::Service { .. }
        | Command::Releases { .. }
        | Command::Profile { .. }
        | Command::Run { .. }
        | Command::Spool { .. }
        | Command::Commands
        | Command::Completions { .. }
        | Command::Logs { follow: true, .. }
        | Command::Guidance { .. }
        | Command::Config {
            command:
                ConfigCommand::Schema
                | ConfigCommand::Show
                | ConfigCommand::Apply { .. }
                | ConfigCommand::Migrate { .. },
        }
        | Command::Config {
            command: ConfigCommand::Init { .. } | ConfigCommand::Check,
        } => unreachable!(),
    }
}

const MANAGED_WAIT_EXIT: i32 = 3;

fn render_status_watch_frame(
    data: &Value,
    interval_seconds: u64,
    verbose: bool,
    is_tty: bool,
    first: bool,
    ui: &cli_error::ui::Ui,
) -> String {
    let body = cli_error::render_human("status", data, ui);
    let mut frame = String::new();
    if is_tty && ui.color {
        frame.push_str("\x1b[H\x1b[J");
    } else if !first {
        frame.push_str("---\n");
    }
    frame.push_str(&format!(
        "{} · every {}s · {}\n",
        ui.bold("agmi status --watch"),
        interval_seconds,
        ui.dim(&format!(
            "read-only · updated {} · Ctrl-C to stop",
            ui.format_clock(ui.now_unix)
        ))
    ));
    frame.push_str(&body);
    if verbose {
        frame.push_str(&cli_error::format_verbose_human(data));
    }
    frame
}

fn sanitize_status_watch_json(data: &Value) -> Value {
    cli_error::sanitize_for_human(data)
}

#[cfg(test)]
fn status_watch_transition_key(value: &Value) -> Value {
    status_watch_transition_key_with_context(value, value)
}

fn status_watch_transition_key_with_context(value: &Value, provenance_source: &Value) -> Value {
    let checked_at = provenance_source
        .get("checked_at")
        .and_then(Value::as_i64)
        .or_else(|| {
            provenance_source
                .pointer("/health/checked_at")
                .and_then(Value::as_i64)
        })
        .or_else(|| value.get("checked_at").and_then(Value::as_i64))
        .or_else(|| value.pointer("/health/checked_at").and_then(Value::as_i64));
    let mut closed_component_clocks: std::collections::HashMap<
        String,
        (i64, std::collections::HashSet<String>),
    > = std::collections::HashMap::new();
    for lanes_root in [
        provenance_source.get("lane_controls"),
        provenance_source.pointer("/health/lane_controls"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(lanes) = lanes_root.as_object() {
            for (lane_name, lane) in lanes {
                let Some(closure) = lane.get("authoritative_closure") else {
                    continue;
                };
                if closure.get("state").and_then(Value::as_str) != Some("closed") {
                    continue;
                }
                let Some(ts) = closure.get("observed_at").and_then(Value::as_i64) else {
                    continue;
                };
                let has_reason = |code: &str| {
                    closure
                        .get("reasons")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| arr.iter().any(|r| r.as_str() == Some(code)))
                };
                let expected_primary = if has_reason("global_paused") {
                    "admission_paused"
                } else if has_reason("lane_paused") {
                    "lane_paused"
                } else {
                    "admission_blocked"
                };
                let comp = provenance_source
                    .pointer(&format!("/components/{lane_name}"))
                    .or_else(|| {
                        provenance_source.pointer(&format!("/health/components/{lane_name}"))
                    });
                let Some(comp_obj) = comp.and_then(Value::as_object) else {
                    continue;
                };
                if comp_obj.get("mode").and_then(Value::as_str) != Some("active") {
                    continue;
                }
                if comp_obj.get("observed_at").and_then(Value::as_i64) != Some(ts) {
                    continue;
                }
                let Some(reasons_arr) = comp_obj.get("reasons").and_then(Value::as_array) else {
                    continue;
                };
                if reasons_arr.first().and_then(Value::as_str) != Some(expected_primary) {
                    continue;
                }
                let derived_reasons: std::collections::HashSet<String> = reasons_arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                closed_component_clocks.insert(lane_name.clone(), (ts, derived_reasons));
            }
        }
    }

    let mut due_lane_deadlines: std::collections::HashMap<String, std::collections::HashSet<i64>> =
        std::collections::HashMap::new();
    let mut synthetic_intervention_clocks: std::collections::HashMap<String, i64> =
        std::collections::HashMap::new();
    if let Some(at) = checked_at {
        for (work_root, comp_root) in [
            (
                provenance_source.get("work"),
                provenance_source.get("components"),
            ),
            (
                provenance_source.pointer("/health/work"),
                provenance_source.pointer("/health/components"),
            ),
        ] {
            if let Some(lanes) = work_root.and_then(Value::as_object) {
                for (lane_name, lane_val) in lanes {
                    if matches!(lane_name.as_str(), "answer" | "judge" | "mine") {
                        if let Some(ts) = lane_val.get("next_at").and_then(Value::as_i64)
                            && ts <= at
                        {
                            due_lane_deadlines
                                .entry(lane_name.clone())
                                .or_default()
                                .insert(ts);
                        }
                        if let Some(ts) = lane_val.pointer("/retry/next_at").and_then(Value::as_i64)
                            && ts <= at
                        {
                            due_lane_deadlines
                                .entry(lane_name.clone())
                                .or_default()
                                .insert(ts);
                        }
                        let component = comp_root
                            .and_then(|c| c.get(lane_name))
                            .or_else(|| lane_val.get("operational"))
                            .unwrap_or(&Value::Null);
                        if let Some(intv) = lane_val.get("intervention")
                            && agmi::health::lane_intervention_uses_synthetic_checked_at(
                                component, intv, at,
                            )
                        {
                            synthetic_intervention_clocks.insert(lane_name.clone(), at);
                        }
                    }
                }
            }
        }
    }

    fn strip_in(
        value: &Value,
        grandparent: Option<&str>,
        parent: Option<&str>,
        current_lane: Option<&str>,
        closed_component_clocks: &std::collections::HashMap<
            String,
            (i64, std::collections::HashSet<String>),
        >,
        due_lane_deadlines: &std::collections::HashMap<String, std::collections::HashSet<i64>>,
        synthetic_intervention_clocks: &std::collections::HashMap<String, i64>,
    ) -> Value {
        match value {
            Value::Object(map) => {
                let is_synthetic_finding_clock = grandparent == Some("findings")
                    && parent == Some("items")
                    && map.get("target").and_then(Value::as_str) == Some("lane")
                    && current_lane.is_some_and(|lane| {
                        closed_component_clocks.get(lane).is_some_and(
                            |(closure_ts, derived_reasons)| {
                                map.get("observed_at").and_then(Value::as_i64) == Some(*closure_ts)
                                    && map
                                        .get("reason")
                                        .and_then(Value::as_str)
                                        .is_some_and(|r| derived_reasons.contains(r))
                            },
                        )
                    });
                let is_synthetic_component_clock = grandparent == Some("components")
                    && parent.is_some_and(|lane| {
                        closed_component_clocks
                            .get(lane)
                            .is_some_and(|(closure_ts, _)| {
                                map.get("mode").and_then(Value::as_str) == Some("active")
                                    && map.get("observed_at").and_then(Value::as_i64)
                                        == Some(*closure_ts)
                            })
                    });
                let is_work_lane_obj = grandparent == Some("work")
                    && matches!(parent, Some("answer" | "judge" | "mine"));
                let is_lane_retry_obj = parent == Some("retry")
                    && matches!(grandparent, Some("answer" | "judge" | "mine"));
                let is_lane_intervention_obj = parent == Some("intervention")
                    && matches!(grandparent, Some("answer" | "judge" | "mine"));
                let is_lane_continuation_obj = parent == Some("continuation")
                    && matches!(grandparent, Some("answer" | "judge" | "mine"));
                let is_root_intervention_obj =
                    parent == Some("intervention") && matches!(grandparent, None | Some("health"));
                let is_synthetic_lane_intervention_clock = is_lane_intervention_obj
                    && current_lane.is_some_and(|lane| {
                        synthetic_intervention_clocks.get(lane).is_some_and(|ts| {
                            map.get("observed_at").and_then(Value::as_i64) == Some(*ts)
                        })
                    });
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if matches!(
                        k.as_str(),
                        "checked_at"
                            | "inspected_at"
                            | "sampled_at"
                            | "heartbeat_age_seconds"
                            | "observation_age_seconds"
                            | "credential_age_seconds"
                            | "age_seconds"
                            | "binding_age_seconds"
                            | "blocked_seconds"
                            | "pending_age_seconds"
                            | "epoch_observed_age_seconds"
                            | "oldest_unresolved_age_seconds"
                            | "progress_age_seconds"
                            | "due_in_seconds"
                            | "effective_due_in_seconds"
                            | "as_of"
                    ) {
                        continue;
                    }
                    if k == "observed_at"
                        && (matches!(parent, Some("authoritative_closure" | "wait"))
                            || is_synthetic_finding_clock
                            || is_synthetic_component_clock
                            || is_synthetic_lane_intervention_clock)
                    {
                        continue;
                    }
                    if parent == Some("wait")
                        && matches!(
                            k.as_str(),
                            "generation_age_seconds"
                                | "unsent_since_capture_seconds"
                                | "queued_age_seconds"
                                | "effect_age_seconds"
                        )
                    {
                        continue;
                    }
                    let is_due_for = |lane: &str, ts: i64| {
                        due_lane_deadlines
                            .get(lane)
                            .is_some_and(|set| set.contains(&ts))
                    };
                    if is_work_lane_obj
                        && k == "next_at"
                        && let (Some(lane), Some(ts)) = (parent, v.as_i64())
                        && is_due_for(lane, ts)
                    {
                        out.insert(k.clone(), json!("due_now"));
                        continue;
                    }
                    if is_lane_retry_obj
                        && k == "next_at"
                        && let (Some(lane), Some(ts)) = (current_lane, v.as_i64())
                        && is_due_for(lane, ts)
                    {
                        out.insert(k.clone(), json!("due_now"));
                        continue;
                    }
                    if is_lane_intervention_obj
                        && k == "next_at"
                        && let (Some(lane), Some(ts)) = (current_lane, v.as_i64())
                        && is_due_for(lane, ts)
                    {
                        out.insert(k.clone(), json!("due_now"));
                        continue;
                    }
                    if is_lane_continuation_obj
                        && k == "not_before"
                        && let (Some(lane), Some(ts)) = (current_lane, v.as_i64())
                        && is_due_for(lane, ts)
                    {
                        out.insert(k.clone(), json!("due_now"));
                        continue;
                    }
                    if is_root_intervention_obj
                        && k == "next_at"
                        && let (Some(owner), Some(ts)) =
                            (map.get("owner").and_then(Value::as_str), v.as_i64())
                        && is_due_for(owner, ts)
                    {
                        out.insert(k.clone(), json!("due_now"));
                        continue;
                    }
                    let next_lane = if matches!(parent, Some("work" | "components"))
                        && matches!(k.as_str(), "answer" | "judge" | "mine")
                    {
                        Some(k.as_str())
                    } else if parent.is_none() {
                        None
                    } else {
                        current_lane
                    };
                    out.insert(
                        k.clone(),
                        strip_in(
                            v,
                            parent,
                            Some(k.as_str()),
                            next_lane,
                            closed_component_clocks,
                            due_lane_deadlines,
                            synthetic_intervention_clocks,
                        ),
                    );
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|v| {
                        strip_in(
                            v,
                            grandparent,
                            parent,
                            current_lane,
                            closed_component_clocks,
                            due_lane_deadlines,
                            synthetic_intervention_clocks,
                        )
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    let mut key = strip_in(
        value,
        None,
        None,
        None,
        &closed_component_clocks,
        &due_lane_deadlines,
        &synthetic_intervention_clocks,
    );
    if let Some(at) = checked_at {
        for path in [
            "/operator_decision/next_at",
            "/health/operator_decision/next_at",
        ] {
            if let Some(next) = key.pointer_mut(path)
                && next.as_i64().is_some_and(|ts| ts <= at)
            {
                *next = json!("due_now");
            }
        }
    }
    key
}

fn format_status_watch_ndjson(data: &Value) -> Result<String> {
    let mut line = serde_json::to_string(&json!({
        "schema": SCHEMA,
        "ok": true,
        "type": "status",
        "data": data,
    }))?;
    line.push('\n');
    Ok(line)
}

async fn status_watch(
    path: &Path,
    action_config: Option<&Path>,
    interval_seconds: u64,
    verbose: bool,
    json_mode: bool,
) -> Result<()> {
    use std::io::IsTerminal;
    let is_tty = std::io::stdout().is_terminal();
    let interval = std::time::Duration::from_secs(interval_seconds.max(1));
    #[cfg(unix)]
    let (mut sigint, mut sigterm) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::interrupt())?,
            signal(SignalKind::terminate())?,
        )
    };
    let mut first = true;
    let mut last_transition_key: Option<Value> = None;
    loop {
        let config = Config::load_metadata(path)?;
        let mut data = if verbose {
            runtime::status(path, &config)?
        } else {
            runtime::status_compact(path, &config)?
        };
        cli_error::diagnostics_for(
            &mut data,
            action_config,
            cli_error::InvocationContext::StatusWatch,
        );
        if json_mode {
            let full_safe = sanitize_status_watch_json(&data);
            if !verbose {
                compact_status_or_health(&mut data);
            }
            let emitted_safe = if verbose {
                full_safe.clone()
            } else {
                sanitize_status_watch_json(&data)
            };
            let key = status_watch_transition_key_with_context(&emitted_safe, &full_safe);
            if last_transition_key.as_ref() != Some(&key) {
                let line = format_status_watch_ndjson(&emitted_safe)?;
                if !cli_error::ui::write_stdout_open(&line)? {
                    break;
                }
                last_transition_key = Some(key);
            }
        } else {
            if !verbose {
                compact_status_or_health(&mut data);
            }
            let ui = cli_error::ui::Ui::detect();
            let frame =
                render_status_watch_frame(&data, interval_seconds, verbose, is_tty, first, &ui);
            if !cli_error::ui::write_stdout_open(&frame)? {
                break;
            }
        }
        first = false;
        #[cfg(unix)]
        {
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = sigint.recv() => break,
                _ = sigterm.recv() => break,
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = tokio::signal::ctrl_c() => break,
            }
        }
    }
    Ok(())
}

fn simulate_answer_cli_ok(data: &Value) -> bool {
    if data["confirmed"] != true {
        return true;
    }
    if data["batch"] == true {
        data["all_failed"] != true
            && data["halted_after_unknown"] != true
            && data["aggregate_report_published"] != false
            && data["aggregate_durability_confirmed"] != false
    } else {
        data["execution_disposition"] != "execution_refused"
            && data["report_durability_confirmed"] != false
    }
}

fn install_redacted_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let mut stderr = std::io::stderr().lock();
        if let Some(loc) = info.location() {
            let _ = writeln!(
                stderr,
                "agmi internal panic at {}:{} (payload redacted)",
                loc.file(),
                loc.line()
            );
        } else {
            let _ = writeln!(stderr, "agmi internal panic (payload redacted)");
        }
    }));
}

fn main() {
    runtime::disable_core_dumps();
    install_redacted_panic_hook();
    agmi::ensure_crypto_provider();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(512 * 1024)
        .enable_all()
        .max_blocking_threads(4)
        .thread_keep_alive(std::time::Duration::from_secs(5))
        .build()
        .expect("tokio compact runtime initialization");
    runtime.block_on(async_main());
}

async fn async_main() {
    let arguments: Vec<_> = std::env::args_os().collect();
    let json_requested = arguments.iter().any(|argument| argument == "--json");
    let raw_config_arg = arguments
        .windows(2)
        .find(|pair| pair[0] == "--config" && !pair[1].to_string_lossy().starts_with('-'))
        .map(|pair| PathBuf::from(&pair[1]))
        .or_else(|| {
            arguments.iter().find_map(|argument| {
                argument
                    .to_str()
                    .and_then(|value| value.strip_prefix("--config="))
                    .map(PathBuf::from)
            })
        });
    let raw_root_arg = arguments
        .windows(2)
        .find(|pair| pair[0] == "--root" && !pair[1].to_string_lossy().starts_with('-'))
        .map(|pair| PathBuf::from(&pair[1]))
        .or_else(|| {
            arguments.iter().find_map(|argument| {
                argument
                    .to_str()
                    .and_then(|value| value.strip_prefix("--root="))
                    .map(PathBuf::from)
            })
        });
    let parser_config = match (raw_config_arg, raw_root_arg) {
        (Some(_), Some(_)) => None,
        (Some(cfg), None) => cfg.to_str().is_some().then_some(cfg),
        (None, Some(root)) => resolve_root_dir(&root).ok().map(|r| r.join("config.toml")),
        (None, None) => None,
    };
    let mut cli = match Cli::try_parse_from(&arguments) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            if error.kind() == clap::error::ErrorKind::DisplayHelp
                && let Some(rendered) = render_custom_profile_help(&arguments)
            {
                print!("{rendered}");
                std::process::exit(0);
            }
            error.exit()
        }
        Err(error) => {
            let error = cli_error::parser(&error, parser_config.as_deref(), &arguments);
            if json_requested {
                eprintln!(
                    "{}",
                    json!({"schema":SCHEMA,"ok":false,"type":"error","error":error})
                );
            } else {
                cli_error::human_error(&error);
            }
            std::process::exit(2);
        }
    };
    let exit_usage_error = |error: Value| -> ! {
        if cli.json {
            eprintln!(
                "{}",
                json!({"schema":SCHEMA,"ok":false,"type":"error","error":error})
            );
        } else {
            cli_error::human_error(&error);
        }
        std::process::exit(2);
    };
    // Enforce cross-level exclusivity across all four selectors after global propagation.
    let mut active_selectors: Vec<&str> = Vec::new();
    if cli.config.is_some() {
        active_selectors.push("--config");
    }
    if cli.root.is_some() {
        active_selectors.push("--root");
    }
    if cli.profile.is_some() {
        active_selectors.push("--profile");
    }
    if cli.managed_active {
        active_selectors.push("--managed-active");
    }
    if active_selectors.len() > 1 {
        exit_usage_error(cli_error::conflicting_selectors_fields(
            &arguments,
            &active_selectors,
        ));
    }
    if let Some(cfg) = cli.config.as_deref()
        && let Err(msg) = validate_config_selector(cfg)
    {
        exit_usage_error(cli_error::invalid_selector("--config", msg, &arguments));
    }
    if let Some(root) = cli.root.as_deref() {
        match resolve_root_dir(root) {
            Ok(resolved) => cli.root = Some(resolved),
            Err(msg) => exit_usage_error(cli_error::invalid_selector("--root", msg, &arguments)),
        }
    }
    if let Command::Spool { command } = &cli.command {
        // Reject unsupported profile/service selectors before early standalone spool dispatch.
        if cli.profile.is_some()
            || cli.managed_active
            || std::env::var_os("AGMI_PROFILE").is_some_and(|v| !v.is_empty())
            || std::env::var_os("AGMI_MANAGED_SERVICE").is_some_and(|v| !v.is_empty())
        {
            let err: anyhow::Error = cli_error::BoundaryError(
                "service_config_unsupported",
                "Standalone spool commands do not accept --profile, --managed-active, AGMI_PROFILE, or AGMI_MANAGED_SERVICE; use --root or --dir explicitly.",
            )
            .into();
            let diagnostic = cli_error::execution(&err, None);
            if cli.json {
                eprintln!(
                    "{}",
                    json!({"schema":SCHEMA,"ok":false,"type":"error","error":diagnostic})
                );
            } else {
                cli_error::human_error(&diagnostic);
            }
            std::process::exit(1);
        }
        let root_spool = cli.root.as_deref().map(|r| r.join("spool"));
        let code = spool_cli::run(command, cli.json, root_spool.as_deref());
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    if matches!(cli.command, Command::BuildInfo { manifest: true, .. }) {
        if let Err(err) =
            cli_error::ui::write_stdout_safe(include_str!(env!("AGMI_BUILD_MANIFEST_PATH")))
        {
            eprintln!("stdout write failed: {err}");
            std::process::exit(1);
        }
        return;
    }
    if matches!(
        cli.command,
        Command::BuildInfo {
            installer_capabilities: true,
            ..
        }
    ) {
        if let Err(err) = cli_error::ui::write_stdout_safe("bound_dispute_fence=1\n") {
            eprintln!("stdout write failed: {err}");
            std::process::exit(1);
        }
        return;
    }
    if let Command::Completions { shell } = &cli.command {
        let generator = match shell.as_str() {
            "bash" => clap_complete::Shell::Bash,
            "zsh" => clap_complete::Shell::Zsh,
            "fish" => clap_complete::Shell::Fish,
            _ => unreachable!("validated shell"),
        };
        let mut script = Vec::new();
        clap_complete::generate(generator, &mut cli_command(), "agmi", &mut script);
        let result = if cli.json {
            writeln!(
                std::io::stdout().lock(),
                "{}",
                json!({"schema":SCHEMA,"ok":true,
                "type":"completions","data":{"shell":shell,"script":String::from_utf8(script).expect("completion UTF-8")}})
            )
        } else {
            std::io::stdout().lock().write_all(&script)
        };
        if let Err(error) = result
            && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            eprintln!("agmi: cannot write completion output");
            std::process::exit(1);
        }
        return;
    }
    let action_config = explicit_action_config(&cli);
    if let Command::Status {
        verbose,
        brief: _,
        watch: true,
        interval,
    } = cli.command
    {
        let result = async {
            let path = config_path(&cli)?;
            status_watch(&path, action_config.as_deref(), interval, verbose, cli.json).await
        }
        .await;
        if let Err(error) = result {
            let diagnostic = cli_error::execution(&error, action_config.as_deref());
            if cli.json {
                eprintln!(
                    "{}",
                    json!({"schema":SCHEMA,"ok":false,"type":"error","error":diagnostic})
                );
            } else {
                cli_error::human_error(&diagnostic);
            }
            std::process::exit(1);
        }
        return;
    }
    if let Command::Logs {
        limit,
        follow: true,
        ..
    } = cli.command
    {
        let result = async {
            let path = config_path(&cli)?;
            let config = Config::load_metadata(&path)?;
            logs::follow(&config, usize::from(limit), cli.json).await
        }
        .await;
        if let Err(error) = result {
            let diagnostic = cli_error::execution(&error, action_config.as_deref());
            if cli.json {
                eprintln!(
                    "{}",
                    json!({"schema":SCHEMA,"ok":false,"type":"error","error":diagnostic})
                );
            } else {
                eprintln!("agmi: {} [{}]", diagnostic["message"], diagnostic["code"]);
            }
            std::process::exit(1);
        }
        return;
    }
    match execute(&cli).await {
        Ok((kind, mut data)) => {
            if kind == "config_state_path" && !cli.json {
                if let Err(err) = cli_error::ui::write_stdout_safe(&format!(
                    "{}\n",
                    data["path"].as_str().expect("state path is UTF-8")
                )) {
                    eprintln!("stdout write failed: {err}");
                    std::process::exit(1);
                }
                return;
            }
            if kind == "init" {
                cli_error::onboarding(&mut data, action_config.as_deref());
            }
            if matches!(kind, "health" | "status" | "doctor") {
                let context = match cli.command {
                    Command::Status { .. } => cli_error::InvocationContext::Status,
                    Command::Health { summary: true, .. } => {
                        cli_error::InvocationContext::HealthSummary
                    }
                    Command::Health { .. } => cli_error::InvocationContext::Health,
                    Command::Doctor { .. } => cli_error::InvocationContext::Doctor,
                    _ => cli_error::InvocationContext::Other,
                };
                cli_error::diagnostics_for(&mut data, action_config.as_deref(), context);
            }
            if kind == "recovery_rebind" {
                let config = action_config.as_deref();
                if data["applied"] == true {
                    data["next_actions"] = json!([
                        cli_error::action(config, &["health", "--summary"], false),
                        cli_error::action(config, &["status"], false)
                    ]);
                } else if data["eligible"] == true
                    && let Some(token) = data["preview_token"].as_str()
                {
                    let mut argv = vec!["recover", "rebind", "--apply", token];
                    if data["requires_acknowledge_lost_witness"] == true {
                        argv.push("--acknowledge-lost-witness");
                    }
                    data["next_actions"] = json!([cli_error::action(config, &argv, true)]);
                } else if data["classification"] == "use_existing_adopt" {
                    data["next_actions"] =
                        json!([cli_error::action(config, &["recover", "adopt"], true)]);
                }
            }
            if kind == "update" {
                update_actions(&mut data, action_config.as_deref());
            }
            if kind == "install" {
                data["next_actions"] =
                    json!([cli_error::action(None, &["service", "status"], false)]);
            } else if kind == "service" {
                data["next_actions"] = cli_error::service_actions(&data);
            }
            if let Command::Identity {
                command:
                    IdentityCommand::Create { confirm, .. } | IdentityCommand::Resume { confirm },
            }
            | Command::Simulate {
                command: SimulateCommand::Answer { confirm, .. },
            } = &cli.command
            {
                data["authorization"] = json!({
                    "required": true,
                    "source": if *confirm { "explicit_confirmation" } else { "not_confirmed" },
                    "confirmed": confirm,
                    "dry_run": !confirm,
                    "applies_to": if *confirm { "mutation_request" } else { "mutation_when_executed" }
                });
            }
            if let Command::Lane {
                command: LaneCommand::WebhookTest { confirm, .. },
            } = &cli.command
            {
                data["authorization"] = json!({
                    "required": true,
                    "source": if *confirm { "explicit_confirmation" } else { "not_confirmed" },
                    "confirmed": confirm,
                    "dry_run": !confirm,
                    "applies_to": if *confirm { "network_request" } else { "network_when_executed" }
                });
            }
            if matches!(
                cli.command,
                Command::Pause { .. }
                    | Command::Resume
                    | Command::Doctor { repair: true, .. }
                    | Command::Run { .. }
                    | Command::Init { .. }
                    | Command::Install { .. }
                    | Command::Update { check: false, .. }
                    | Command::Epoch { refresh: true, .. }
                    | Command::Lane {
                        command: LaneCommand::Pause { .. } | LaneCommand::Resume { .. },
                    }
                    | Command::Credentials { .. }
                    | Command::RecoverModel
                    | Command::Recover {
                        command: RecoveryCommand::Adopt
                            | RecoveryCommand::Ack { .. }
                            | RecoveryCommand::Authorize { .. }
                            | RecoveryCommand::Revoke { .. }
                            | RecoveryCommand::Resolve { .. }
                            | RecoveryCommand::Rebind { apply: Some(_), .. }
                    }
                    | Command::Config {
                        command: ConfigCommand::Init { .. }
                            | ConfigCommand::Apply { .. }
                            | ConfigCommand::Migrate {
                                command: MigrationCommand::Preview
                                    | MigrationCommand::Apply { .. }
                                    | MigrationCommand::Resume { .. },
                            }
                    }
                    | Command::Guidance {
                        command: GuidanceCommand::Set { .. }
                    }
                    | Command::Releases {
                        command: ReleasesCommand::Prune { .. }
                    }
                    | Command::Profile {
                        command: ProfileCommand::Create { .. } | ProfileCommand::Switch { .. }
                    }
            ) || matches!(&cli.command, Command::Service { action, .. } if action != "status")
            {
                let is_dry_run = data["dry_run"]
                    .as_bool()
                    .or_else(|| data["update"]["dry_run"].as_bool())
                    .or_else(|| data["plan"]["dry_run"].as_bool())
                    .unwrap_or(false);
                data["authorization"] = json!({
                    "required": true,
                    "source": "explicit_command",
                    "dry_run": is_dry_run,
                    "applies_to": if is_dry_run { "mutation_when_executed" } else { "mutation_request" }
                });
            }
            let ok = match kind {
                "health" => data["healthy"].as_bool() == Some(true),
                "doctor" => {
                    data["intervention"]["unattended"] == true
                        && data["repairs"]["failure"].is_null()
                }
                "update" => data["success"] == true,
                "epoch" => data.get("refresh_ok").is_none_or(|value| value == true),
                "simulate_answer" => simulate_answer_cli_ok(&data),
                "pause" => data.get("drained").is_none_or(|value| value == true),
                "lane_webhook_test" => data["confirmed"] != true || data["accepted"] == true,
                _ => true,
            };
            let managed_wait = !ok
                && kind == "health"
                && matches!(
                    cli.command,
                    Command::Health {
                        managed_exit: true,
                        ..
                    }
                )
                && health::managed_health_wait(&data);
            let verbose = matches!(
                cli.command,
                Command::Status { verbose: true, .. }
                    | Command::Health { verbose: true, .. }
                    | Command::Doctor { verbose: true, .. }
            );
            let health_summary = matches!(cli.command, Command::Health { summary: true, .. });
            if health_summary && kind == "health" {
                data = health::summary_report(&data);
            } else if !verbose {
                match kind {
                    "doctor" => doctor::compact_report(&mut data),
                    "status" | "health" => compact_status_or_health(&mut data),
                    _ => {}
                }
            }
            let value = json!({"schema":SCHEMA,"ok":ok,"type":kind,"data":data});
            let write_result = if cli.json {
                cli_error::ui::write_stdout_safe(&format!("{value}\n"))
            } else {
                let human_kind = if health_summary && kind == "health" {
                    "health_summary"
                } else if matches!(cli.command, Command::Status { brief: true, .. })
                    && kind == "status"
                {
                    "status_brief"
                } else if matches!(cli.command, Command::Reads { all: true }) && kind == "reads" {
                    "reads_all"
                } else if matches!(cli.command, Command::Logs { reverse: true, .. })
                    && kind == "logs"
                {
                    "logs_reverse"
                } else if verbose && kind == "doctor" {
                    "doctor_verbose"
                } else {
                    kind
                };
                let mut res = cli_error::human(human_kind, &value["data"]);
                if res.is_ok() && kind == "update" {
                    res = update_consequences(&value["data"]);
                }
                if res.is_ok() && verbose {
                    res = cli_error::ui::write_stdout_safe(&cli_error::format_verbose_human(
                        &value["data"],
                    ));
                }
                res
            };
            if let Err(err) = write_result {
                eprintln!("stdout write failed: {err}");
                std::process::exit(1);
            }
            if !ok {
                std::process::exit(if managed_wait { MANAGED_WAIT_EXIT } else { 1 });
            }
        }
        Err(error) => {
            let error = cli_error::execution_for(&error, action_config.as_deref(), &cli.command);
            if cli.json {
                eprintln!(
                    "{}",
                    json!({"schema":SCHEMA,"ok":false,"type":"error","error":error})
                );
            } else {
                cli_error::human_error(&error);
            }
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;

#[cfg(test)]
mod config_init_tests {
    use super::*;

    #[test]
    fn config_init_refuses_orphaned_companion_under_no_mirror_and_resumes_matching_companion() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let companion = agmi::fs_util::origins_companion_path(&cfg_path);
        let default_bytes =
            toml::to_string_pretty(&agmi::config::OriginFallbackPolicy::minepoa_default())
                .unwrap()
                .into_bytes();

        std::fs::write(&companion, &default_bytes).unwrap();

        assert!(initialize(&cfg_path, true, false, None).is_err());
        assert_eq!(std::fs::read(&companion).unwrap(), default_bytes);
        assert!(!cfg_path.exists());

        #[cfg(unix)]
        let before_id = {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&companion).unwrap();
            (meta.dev(), meta.ino())
        };
        let out = initialize(&cfg_path, false, false, None).unwrap();
        assert_eq!(out["created"], true);
        assert_eq!(out["minepoa_mirror_enabled"], true);
        assert!(cfg_path.exists());
        assert_eq!(std::fs::read(&companion).unwrap(), default_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&companion).unwrap();
            assert_eq!((meta.dev(), meta.ino()), before_id);
        }

        let dir2 = tempfile::tempdir().unwrap();
        let cfg_path2 = dir2.path().join("config.toml");
        let companion2 = agmi::fs_util::origins_companion_path(&cfg_path2);
        let custom = b"base_url = \"https://minepoa.com\"\nchain = \"poa-mainnet-1\"\nfallback_origins = []\n";
        std::fs::write(&companion2, custom).unwrap();
        assert!(initialize(&cfg_path2, false, false, None).is_err());
        assert_eq!(std::fs::read(&companion2).unwrap(), custom);
        assert!(!cfg_path2.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dir3 = tempfile::tempdir().unwrap();
            let cfg_path3 = dir3.path().join("config.toml");
            let companion3 = agmi::fs_util::origins_companion_path(&cfg_path3);
            let target = dir3.path().join("target.toml");
            std::fs::write(&target, &default_bytes).unwrap();
            symlink(&target, &companion3).unwrap();
            assert!(initialize(&cfg_path3, true, false, None).is_err());
            assert!(initialize(&cfg_path3, false, false, None).is_err());
            assert!(!cfg_path3.exists());
        }
    }

    #[test]
    fn config_init_rejects_target_inside_default_state_dir_in_both_mirror_modes() {
        let state_dir = Config::for_onboarding().state_dir;
        let inside_state = state_dir.join("d1-regression-probe").join("config.toml");
        let inside_companion = agmi::fs_util::origins_companion_path(&inside_state);
        assert!(initialize(&inside_state, false, false, None).is_err());
        assert!(initialize(&inside_state, true, false, None).is_err());
        assert!(!inside_state.exists());
        assert!(!inside_companion.exists());
        assert!(!inside_state.parent().unwrap().exists());
    }
}
