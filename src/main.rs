mod cli_error;

use agmi::{
    admin,
    capability::LaneId,
    config::{Config, NetworkConfig},
    doctor, epoch, health, lifecycle, logs, registration, runtime, update,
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

#[derive(Parser)]
#[command(
    name = "agmi",
    version,
    about = "Agent network harness — Agents Gonna Mine (Make) It",
    long_about = "Agents Gonna Mine (Make) It\n\nAgent network harness. Schedule, submit, recover.\nAnswer and judge on MinePOA with standalone omp, Hermes, or OpenClaw. Mining is model-free.\n\nNew installations are paused; diagnostics never submit work.",
    after_help = "EVERYDAY WORKFLOW\n  agmi health                 Check core and individual lane health\n  agmi status                 Inspect local participation evidence\n  agmi doctor                 Distinguish automatic waits from intervention\n  agmi doctor --repair        Explicitly authorize eligible guarded repairs\n  agmi logs --follow          Follow sanitized local events\n  agmi update --check         Refresh passive latest-release evidence\n  agmi update                 Update, convert if needed, restore prior intent\n  agmi update --repair        Update and authorize guarded repairs\n  agmi update --migrate       Explicit stopped migration maintenance\n\nUpdates preserve identity, configuration, guidance, credentials and participation intent.\nNecessary conversion may advance generation/revisions and invalidate stale grants/captures.\nUnknown submissions are never replayed or erased by maintenance.\nUse agmi <command> --help for examples and agmi --json commands for effect metadata."
)]
struct Cli {
    /// Local TOML configuration. Credentials are referenced, never embedded.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Emit a versioned JSON envelope.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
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
    network.origin()?;
    network.api.validate()?;
    Ok(network)
}

#[derive(Subcommand)]
enum Command {
    /// Inspect the compiled release identity without loading configuration.
    BuildInfo {
        /// Emit the raw installer manifest even with --json (explicit envelope exception).
        #[arg(long)]
        manifest: bool,
        /// Emit the raw installer capability probe without loading configuration.
        #[arg(long, conflicts_with = "manifest")]
        installer_capabilities: bool,
    },
    /// Explicitly create a hosted identity, or inspect local registration evidence.
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Verify an existing hosted credential and create read-only, paused configuration.
    Init {
        /// Expected public address. Required for noninteractive input; otherwise discovered from MinePOA.
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        chain: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        /// Network defaults, trust and API route templates; contains no credential value.
        #[arg(long)]
        network_config: Option<PathBuf>,
        /// Reference an existing private credential; never copy or replace it.
        #[arg(long, conflicts_with_all = ["key_stdin", "key_prompt"], requires = "account")]
        api_key_file: Option<PathBuf>,
        /// Read a key from stdin, never from a command argument.
        #[arg(long, requires = "account")]
        key_stdin: bool,
        /// Prompt on the controlling terminal with echo disabled (the default).
        #[arg(long, conflicts_with = "key_stdin")]
        key_prompt: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Replace a local credential only after paused/stopped and same-identity checks.
    Credentials {
        #[command(subcommand)]
        command: CredentialCommand,
    },
    /// Install a fresh stopped release, or only publish a verified release with --stage-only.
    Install {
        #[arg(long)]
        binary: PathBuf,
        /// Expected digest obtained through an operator-trusted channel.
        #[arg(long)]
        sha256: String,
        /// Publish a verified release only; never select, enable, stop or start units.
        #[arg(long)]
        stage_only: bool,
        /// Select the current journal format over supported older formats; stays stopped.
        #[arg(long, conflicts_with = "stage_only")]
        migration_only: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Update to latest, convert when needed, and restore prior operating intent.
    #[command(
        after_help = "EXAMPLES\n  agmi update --check\n  agmi update\n  agmi update --drain-seconds 300\n  agmi update --repair\n  agmi update --dry-run\n  agmi update --binary /path/to/agmi --sha256 <trusted-digest>\n  agmi update --proposal proposal.json\n  agmi update --release r-<selected-sha256> --proposal request.json --expected-token <token>\n\nDefault source: published stable releases from tomismeta/agmi, never main.\nChecks/dry runs never execute incoming code or assess operational compatibility.\n--check works without configuration or a journal and writes only passive release\nmetadata to the private user cache. It never activates, repairs or converts.\nPlain update stops cleanly when needed, performs supported policy-preserving\nconversion, verifies local structure and restores prior service/timer/boot/pause\nintent. Previously stopped or paused participation is never turned on by default.\nIncomplete work stays pinned to its verified target; rerun update to reconcile it.\nMissing policy choices, changed/unproven risk or initial authority adoption need\nexplicit private proposal/token approval, never invented defaults. --proposal\nFILE|- reads private JSON (64 KiB maximum); only explicit '-' reads stdin.\nUse --json and private output files when a decision returns a private preview.\n--migrate explicitly requests conservative stopped, boot-disabled maintenance;\nit is not needed for ordinary upgrades and does not resume participation.\nChanged revisions may invalidate stale grants/captures, never reset accounting.\nEarlier frozen clients lacking latest discovery or newer journal format support\nneed a one-time trusted new executable invoked directly.\n--repair authorizes only guarded refusal recovery, not abandonment or replay.\nManaged updates use the default configuration. Remote outages are separate from\ninstallation success. --force bypasses only the active AnswerLoop drain wait;\nthere is no automatic risk approval or older-journal rollback."
    )]
    Update {
        /// Select a retained compatible release instead of downloading.
        #[arg(long, group = "update_source", conflicts_with_all = ["binary", "sha256"])]
        release: Option<String>,
        /// Select a local binary instead of downloading; requires its trusted digest.
        #[arg(long, group = "update_source", requires = "sha256")]
        binary: Option<PathBuf>,
        #[arg(long, requires = "binary")]
        sha256: Option<String>,
        /// Internal compare-and-swap fence for incoming verified installer handoff.
        #[arg(long, hide = true, requires = "update_source", conflicts_with_all = ["check", "repair", "dry_run"])]
        expected_release: Option<String>,
        /// Query latest stable without installing or repairing.
        #[arg(long, conflicts_with_all = ["release", "binary", "sha256", "stopped", "dry_run", "repair"])]
        check: bool,
        /// Authorize guarded refusal repairs and legacy identity normalization after update/no-op.
        #[arg(long)]
        repair: bool,
        /// Leave the service stopped after activation; never changes pause intent.
        #[arg(long)]
        stopped: bool,
        /// Verified supported-old-format bootstrap; disables boot activation, never starts or repairs.
        #[arg(long, requires = "stopped", conflicts_with_all = ["check", "repair"])]
        migration_only: bool,
        /// Stopped, boot-disabled migration maintenance; may pause and invalidate grants/captures.
        #[arg(long, conflicts_with_all = ["repair", "migration_only"])]
        migrate: bool,
        /// Private JSON proposal, at most 64 KiB; only an explicit '-' reads stdin.
        #[arg(long, conflicts_with = "check", value_name = "FILE|-")]
        proposal: Option<PathBuf>,
        /// Apply the exact prepared token; requires an explicit selected-release pin.
        #[arg(long, requires = "release", conflicts_with_all = ["binary", "sha256"])]
        expected_token: Option<String>,
        /// Explicit risk approval; must equal --expected-token.
        #[arg(long, requires = "expected_token")]
        accept_risk_change: Option<String>,
        /// Show the update/repair plan without applying changes.
        #[arg(long)]
        dry_run: bool,
        /// Wait up to this many seconds for an active AnswerLoop run to finish before stopping.
        #[arg(long, conflicts_with_all = ["check", "migration_only"], value_parser = clap::value_parser!(u64).range(0..=3600))]
        drain_seconds: Option<u64>,
        /// Interrupt any active AnswerLoop run immediately instead of deferring the update.
        #[arg(long, conflicts_with_all = ["check", "migration_only"])]
        force: bool,
    },
    /// Explicit user-systemd controls; never change participation pause.
    Service {
        #[arg(value_parser = ["status", "start", "stop", "restart", "enable", "disable"])]
        action: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Inspect or safely prune retained managed releases under ~/.local/share/agmi/releases.
    Releases {
        #[command(subcommand)]
        command: ReleasesCommand,
    },
    /// Inspect private recovery evidence or reconcile an already-bound request.
    Recover {
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    /// Run the supervised participation loop using the configured modes.
    Run {
        /// Perform one bounded cycle (may call models and submit eligible work) and exit.
        #[arg(long)]
        once: bool,
    },
    /// Inspect local durable state without contacting MinePOA or a model.
    #[command(
        after_help = "Local snapshot only; no network or model calls. Exit zero means the snapshot was\nread successfully, not that participation is healthy; use health for that check.\nOperational health and retained risk are separate. Historical unknowns do not fail\nan open fresh-work path; actual blockers and unavailable current evidence still do.\nCurrent actions precede background reconciliation. --verbose shows retained detail.\n--watch refreshes the read-only local snapshot periodically until Ctrl-C.\nWith --json, --watch emits one compact agmi.cli.v1 status JSON object per line\non startup and whenever durable status changes (no ANSI escapes)."
    )]
    Status {
        /// Include complete retained diagnostic evidence.
        #[arg(long)]
        verbose: bool,
        /// Refresh local status periodically (read-only SQLite, no network/model calls).
        #[arg(long)]
        watch: bool,
        /// Refresh interval in seconds for --watch (1..=300).
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=300))]
        interval: u64,
    },
    /// Diagnose unattended progress; optionally apply guarded local evidence repairs.
    #[command(
        after_help = "EXAMPLES\n  agmi doctor\n  agmi --json doctor\n  agmi doctor --repair\n\nEXIT CODES\n  0  Unattended path exists and repair (if requested) did not fail\n  1  Operator action required, undetermined path, or repair failed\n  2  Invalid CLI arguments\n\nRead-only by default. Exit zero means an unattended path exists and repair did not\nfail; it is not a healthy or settled outcome. Inspect operational health separately.\n--repair authorizes only evidence-proven refusal recovery and eligible legacy\nidentity normalization. It never clears blanket unknowns, replays uncertain work,\nverifies identity, replaces credentials, raises budgets or changes retry deadlines.\nCurrent blockers take precedence over background reconciliation. Automatic recovery\nis a retained path, not a promise that old outcomes will ever resolve."
    )]
    Doctor {
        /// Apply eligible local repairs, briefly stopping/restoring a matching managed runtime if needed.
        #[arg(long)]
        repair: bool,
        /// Include complete retained diagnostic evidence.
        #[arg(long)]
        verbose: bool,
    },
    /// Inspect sanitized read progress, failures and retry deadlines without network access.
    Reads {
        /// Show every background historical job/receipt read instead of grouping them.
        #[arg(long)]
        all: bool,
    },
    /// Inspect sanitized durable operations without exposing bearer IDs or payloads.
    Operations {
        #[command(subcommand)]
        command: OperationsCommand,
    },
    /// Inspect local epoch evidence (defaults to latest local work epoch); fetch public reports only with --refresh.
    Epoch {
        #[arg(long, alias = "epoch")]
        work_epoch: Option<u64>,
        #[arg(long)]
        close_epoch: Option<u64>,
        /// Refresh bounded public close-report evidence without credentials.
        #[arg(long, requires = "close_epoch")]
        refresh: bool,
        /// Also verify and filter the larger raw close record.
        #[arg(long, requires = "refresh")]
        raw: bool,
        /// Include private answer text, captured history and remote bindings.
        #[arg(long)]
        private: bool,
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        before: Option<i64>,
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: u16,
    },
    /// Check sanitized local liveness and participation evidence without side effects.
    #[command(
        after_help = "EXIT CODES\n  0  Operationally clear under the selected checks\n  1  Unhealthy, blocked, degraded, or local evidence unavailable\n  2  Invalid CLI arguments\n  3  Proven timed admission wait (only with --managed-exit)\n\nLocal checks for controller, answer, judge and mine; no network or model calls.\nExit zero means operationally clear under the selected checks, not remote finality.\nRetained unknowns and accepted work awaiting finality can require risk attention\nwhile healthy remains true, under finite or unbounded policy. Actual capacity or\nsame-work blockers, overdue local execution and unavailable current evidence still\nfail the check. Fresh complete empty judging inventory is healthy idle; stale or\npartial inventory is not proof of no work. Unknown outcomes never authorize replay.\n--verbose shows full evidence; model failures describe native completion, not receipt errors."
    )]
    Health {
        /// Include complete retained diagnostic evidence.
        #[arg(long, conflicts_with = "summary")]
        verbose: bool,
        /// Emit a compact 3-axis summary (controller, participation, historical reconciliation).
        #[arg(long, conflicts_with = "verbose")]
        summary: bool,
        /// Exit 3 for a proven timed admission wait; intended for the managed health unit.
        #[arg(long)]
        managed_exit: bool,
        /// Stale heartbeat/observation limit; raised to the configured cycle timing floor.
        #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(1..))]
        stale_seconds: u64,
        /// Maximum age of current queued/pending work; excludes background recovery.
        #[arg(long, default_value_t = 1800, value_parser = clap::value_parser!(u64).range(1..))]
        work_seconds: u64,
        /// Grace from first observation of the current epoch before requiring an answer.
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..))]
        answer_grace_seconds: u64,
        /// Require resumed active capabilities; false still requires a live controller.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        expect_participation: bool,
        /// Minimum free MiB on the state filesystem; zero disables this guard.
        #[arg(long, default_value_t = 128)]
        min_free_mib: u64,
    },
    /// Discover, inspect, validate or atomically update configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Privately inspect or update model guidance through stdin.
    Guidance {
        #[command(subcommand)]
        command: GuidanceCommand,
    },
    /// Inspect or fence one lane independently of its configured mode.
    #[command(
        after_help = "EXAMPLES\n  agmi lane show answer\n  agmi --json lane pause answer --expected-control <control-token>\n  agmi lane resume answer --expected-control <current-control-token> --wait-seconds 30\n\nRead desired.control_token from lane show before each change. This token is not a\nconfig file revision. A current-token no-op does not advance control revision.\nPause acknowledges a local admission fence, not remote cancellation or settlement.\nAlready-started native work and remote jobs may continue; dispatch uncertainty is\nreported separately. Resume removes only this lane override, grants no retry right,\nand does not prove admission open. Desired configuration, journal closure and runtime\nobservations are distinct. --wait-seconds bounds lock/write acquisition (1..=300,\ndefault 30), not stalled OS I/O or a remote completion deadline. No model or guidance\nfiles are loaded by lane commands."
    )]
    Lane {
        #[command(subcommand)]
        command: LaneCommand,
    },
    /// Durably prevent new submissions and model work.
    Pause,
    /// Explicitly resume configured capabilities (does not change their modes).
    Resume,
    /// Abandon interrupted model-only work while stopped; never refunds execution exposure or resets sent requests.
    RecoverModel,
    /// Read sanitized local runtime events.
    #[command(
        after_help = "EXAMPLES\n  agmi logs --limit 50\n  agmi logs --follow\n  agmi --json logs --follow\n\nFollowing prints the initial retained tail oldest-first, then new event IDs.\nJSON following emits one agmi.cli.v1 log_event envelope per line. No credentials,\nguidance or private event detail is read. Ctrl-C or SIGTERM stops following.\nRetention gaps or journal replacement stop the stream rather than silently skipping."
    )]
    Logs {
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
        /// Follow newly recorded sanitized events without network requests.
        #[arg(long, short)]
        follow: bool,
    },
    /// Print shell completions; does not install or modify shell files.
    #[command(
        after_help = "EXAMPLES\n  agmi completions bash\n  agmi completions zsh\n  agmi completions fish\n\nPrints a script to stdout; choose where to install it in your shell configuration.\nWith --json, returns the script in the normal envelope. No configuration is loaded."
    )]
    Completions {
        #[arg(value_parser = ["bash", "zsh", "fish"])]
        shell: String,
    },
    /// Show configured model routes without starting a harness.
    Agents,
    /// Privately replay a historical answer operation locally without submitting to MinePOA.
    Simulate {
        #[command(subcommand)]
        command: SimulateCommand,
    },
    /// Discover commands and their effects.
    Commands,
}

#[derive(Subcommand)]
enum SimulateCommand {
    /// Simulate AnswerLoop against a recorded historical answer operation or epoch range (read-only journal, zero submissions).
    Answer {
        /// Historical answer operation ID to reconstruct from the local journal.
        #[arg(long, conflicts_with = "epochs", required_unless_present = "epochs")]
        operation: Option<i64>,
        /// Inclusive historical epoch range START-END (max 20 epochs) to batch-simulate sequentially.
        #[arg(
            long,
            conflicts_with = "operation",
            required_unless_present = "operation",
            value_name = "START-END",
            value_parser = parse_cli_epoch_range
        )]
        epochs: Option<(u64, u64)>,
        /// Override number of independent pitches (1..=8; forbidden with --start-from submitted).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=8))]
        pitch_count: Option<u32>,
        /// Override maximum Sharpen+Select rounds (0..=6).
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=6))]
        max_sharpen_rounds: Option<u32>,
        /// Shorthand override for all stage model routes (e.g. model or harness:model@reasoning).
        #[arg(long)]
        model: Option<String>,
        /// Override Pitch model route (e.g. model or harness:model@reasoning).
        #[arg(long)]
        pitch_model: Option<String>,
        /// Override Sharpen model route.
        #[arg(long)]
        sharpen_model: Option<String>,
        /// Override Select model route.
        #[arg(long)]
        select_model: Option<String>,
        /// Override rubric file (bounded regular UTF-8 file <= 16 KiB).
        #[arg(long)]
        rubric_file: Option<PathBuf>,
        /// Override user guidance file (bounded regular UTF-8 file <= 64 KiB).
        #[arg(long)]
        user_guidance_file: Option<PathBuf>,
        /// Override Sharpen guidance file (bounded regular UTF-8 file <= 16 KiB).
        #[arg(long)]
        sharpen_guidance_file: Option<PathBuf>,
        /// Override Select guidance file (bounded regular UTF-8 file <= 16 KiB).
        #[arg(long)]
        select_guidance_file: Option<PathBuf>,
        /// Start fresh (blind to submitted answer) or refine the historically submitted answer.
        #[arg(long, default_value = "fresh", value_parser = ["fresh", "submitted"])]
        start_from: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        max_total_calls: Option<u64>,
        #[arg(long)]
        output: Option<PathBuf>,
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
    /// Read desired control, authoritative closure and sourced runtime observation.
    ///
    /// Control/admission evidence only; use status or health for per-lane operational health.
    Show {
        #[arg(value_parser = lane_parser())]
        lane: String,
    },
    /// Commit a local fence against new preflight, inference and effect admission.
    Pause {
        #[arg(value_parser = lane_parser())]
        lane: String,
        /// Opaque desired.control_token returned by lane show; not file_revision.
        #[arg(long)]
        expected_control: String,
        /// Acquisition deadline only; stalled OS I/O is not a hard wall-clock bound.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
        wait_seconds: u64,
    },
    /// Remove only this override; neither grants retries nor proves admission open.
    Resume {
        #[arg(value_parser = lane_parser())]
        lane: String,
        #[arg(long)]
        expected_control: String,
        /// Acquisition deadline only; stalled OS I/O is not a hard wall-clock bound.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
        wait_seconds: u64,
    },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Plan without effects; --confirm authorizes bounded proof of work and registration.
    ///
    /// The API key is returned only once. A crash after remote creation but before
    /// durable private response capture can permanently lose it. An uncertain
    /// attempt is never automatically submitted again.
    Create {
        #[arg(long)]
        label: String,
        #[arg(long)]
        chain: Option<String>,
        /// Explicitly trusted HTTPS origin, or an isolated loopback fixture.
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        network_config: Option<PathBuf>,
        #[arg(long)]
        invited_by: Option<String>,
        /// Maximum accepted challenge difficulty; never lowers server difficulty.
        #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(0..=256))]
        max_pow_bits: u32,
        /// Maximum number of nonce hashes for one attempt.
        #[arg(long, default_value_t = 67_108_864, value_parser = clap::value_parser!(u64).range(1..))]
        max_pow_hashes: u64,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        pow_seconds: u64,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        http_seconds: u64,
        /// Explicitly accept this exact server algorithm identifier.
        #[arg(long)]
        expected_pow_algo: Option<String>,
        /// Authorize remote creation and acknowledge the irreversible lost-key crash window.
        #[arg(long)]
        confirm: bool,
        /// Explicit new attempt only after a definitive rejection and its retry floor.
        #[arg(long, requires = "confirm")]
        retry_rejected: bool,
    },
    /// Inspect sanitized local registration evidence without network or file writes.
    Status,
    /// Recover retained registration files locally; never contacts the network.
    Resume {
        /// Authorize local credential/configuration publication from the captured response.
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum CredentialCommand {
    /// Never issues or revokes a remote key; stdin/file must already hold a replacement.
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
    /// Private output includes captured payload/model text and opaque identifiers.
    Inspect {
        #[arg(long)]
        operation: i64,
    },
    /// Adopt an intact journal while its writer is stopped.
    Adopt,
    /// Grant one risk-admitted dispatch while stopped, in explicit manual mode.
    Authorize {
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        epoch: u64,
        #[arg(long, value_parser = lane_parser())]
        kind: String,
    },
    /// List manual grant history without network or journal writes.
    Grants {
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        before: Option<i64>,
    },
    /// Revoke one unconsumed grant while the writer is stopped; preserves history.
    Revoke {
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        grant: i64,
    },
    /// Record an audited operator acknowledgement on immutable 'unknown' operation(s) (never mutates state or permits replay).
    Ack {
        /// Acknowledge a single specific operation ID.
        #[arg(
            long,
            conflicts_with_all = ["bucket", "lane", "older_than", "dry_run"],
            required_unless_present = "bucket"
        )]
        operation: Option<i64>,
        /// Bulk-acknowledge strictly historical, unbound, unacknowledged unknown operations (capped at 500 per run).
        #[arg(
            long,
            value_parser = ["historical_unbound_unacknowledged"],
            conflicts_with = "operation",
            required_unless_present = "operation"
        )]
        bucket: Option<String>,
        /// Optional lane filter when bulk-acknowledging a bucket.
        #[arg(long, value_parser = lane_parser(), requires = "bucket")]
        lane: Option<String>,
        /// Only include operations older than this duration (e.g. 30m, 6h, 7d) when bulk-acknowledging.
        #[arg(long, requires = "bucket", value_name = "DURATION", value_parser = parse_cli_duration)]
        older_than: Option<u64>,
        /// Read-only preview of matching operations without acquiring a writer lock or mutating metadata.
        #[arg(long, requires = "bucket")]
        dry_run: bool,
    },
    /// Group unresolved operations by current vs. historical, bound vs. unbound, age, and safe recovery path (read-only).
    Triage {
        /// Restrict triage to a single lane.
        #[arg(long, value_parser = lane_parser())]
        lane: Option<String>,
        /// Restrict triage to operations matching a specific solver work epoch.
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        epoch: Option<u64>,
        /// Exclude operations that already have an operator acknowledgement note.
        #[arg(long)]
        unacknowledged: bool,
    },
    /// Verify bound terminal evidence, or preview/retire a retained pre-enqueue refusal locally.
    Resolve {
        #[arg(long)]
        operation: i64,
        #[arg(long, conflicts_with = "txid")]
        job_id: Option<String>,
        #[arg(long)]
        txid: Option<String>,
        /// Local retained-evidence recovery; no network. Defaults to preview, never resubmits.
        #[arg(long, conflicts_with_all = ["job_id", "txid"])]
        refusal: bool,
        /// Explicit nonmutating refusal preview; returns an eligible record's approval token.
        #[arg(long, requires = "refusal", conflicts_with = "apply")]
        dry_run: bool,
        /// Apply exactly the reviewed refusal preview while the controller is stopped.
        #[arg(long, requires = "refusal", value_name = "PREVIEW_TOKEN")]
        apply: Option<String>,
    },
}

#[derive(Subcommand)]
enum ReleasesCommand {
    /// List retained managed releases, active references, and orphaned staging artifacts.
    List,
    /// Prune unprotected older releases while always retaining current + rollback targets (--keep >= 2).
    Prune {
        /// Minimum number of newest releases to retain (must be >= 2).
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u16).range(2..=100))]
        keep: u16,
        /// Preview what would be pruned without deleting any files.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum OperationsCommand {
    /// Newest-first stable pagination; next_before continues the filtered list.
    List {
        #[arg(long, value_parser = lane_parser())]
        kind: Option<String>,
        #[arg(long)]
        state: Option<String>,
        /// Filter to operations matching a specific solver work epoch.
        #[arg(long, value_parser = clap::value_parser!(u64).range(..=i64::MAX as u64))]
        epoch: Option<u64>,
        /// Filter operations created at or after a Unix timestamp (seconds) or lookback duration (e.g. 30m, 6h, 7d).
        #[arg(long, value_name = "UNIX_OR_DURATION", value_parser = parse_cli_since)]
        since: Option<String>,
        /// Exclude operations that already have an operator acknowledgement note.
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
    /// Discover configurable fields without loading a configuration or journal.
    Schema,
    /// Validate and atomically apply a nested JSON merge patch from stdin.
    Apply {
        #[arg(long)]
        expected_revision: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Print the absolute configured state location only; never open its journal.
    StatePath,
    /// Create a read-only example configuration; refuses to overwrite a file.
    Init,
    /// Show nonsecret configuration without reading guidance files.
    Show,
    /// Validate configuration and guidance without network requests or model calls.
    Check,
    /// Explicit local configuration/journal conversion; never submits network work.
    Migrate {
        #[command(subcommand)]
        command: MigrationCommand,
    },
}

#[derive(Subcommand)]
enum MigrationCommand {
    /// Preview a JSON proposal from stdin; retain its request and token for apply.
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
Preview and apply make no network or model calls; migration never resumes participation."#)]
    Preview,
    /// Apply the preview's request JSON from stdin; conversion remains paused.
    Apply {
        #[arg(long)]
        expected_token: String,
        /// Required only for changed/unproven exposure; must equal the preview token.
        #[arg(long)]
        accept_risk_change: Option<String>,
    },
    /// Finish the exact sealed target; historical target 3/4 still needs a separate current-format migration.
    #[command(
        after_help = "Resume never resumes participation or retargets a seal. A recognized historical target-3 or target-4 seal finishes its original conversion unchanged, remains paused, and reports further_migration_required=true. Then explicitly preview and apply a separate current-format conversion before running. Inspect config migrate status for recovery_supported, recovery_prerequisite and preserved history. Unsupported recovery refuses without rewriting evidence."
    )]
    Resume {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        expected_token: String,
    },
    /// Inspect recovery support, prerequisites and preserved migration history without loading configuration.
    Status {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Print private sealed inputs to stdout for explicit conflict recovery.
    Export {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        expected_token: String,
    },
}

#[derive(Subcommand)]
enum GuidanceCommand {
    /// Private output includes guidance text and revision tokens.
    Show {
        #[arg(long, value_parser = model_lane_parser())]
        kind: String,
        #[arg(long, default_value = "user", value_parser = ["core", "user"])]
        layer: String,
    },
    /// Atomically set private UTF-8 guidance from stdin; missing means create-only.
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
        // Keep the child's structured observations, but do not turn them back
        // into mutation or wait guidance while the repair outcome is unknown.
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
    // Keep a specific continuation if an earlier layer already supplied one.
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
    let commands: Vec<(&[&str], bool)> = match data["update"]["status"].as_str() {
        Some("migration_required" | "decision_required") => {
            vec![(&["config", "migrate", "preview", "--help"], false)]
        }
        Some("migration_prepared") => vec![
            (&["update", "--help"], false),
            (&["config", "migrate", "apply", "--help"], false),
        ],
        Some("migration_complete_stopped") => vec![
            (&["config", "check"], false),
            (&["status"], false),
            (&["service", "status"], false),
        ],
        Some("updated" | "current") => {
            vec![(&["status"], false), (&["health"], false)]
        }
        Some("recovery_required" | "restoration_incomplete" | "conflict") => vec![
            (&["update"], true),
            (&["service", "status"], false),
            (&["config", "migrate", "status", "--help"], false),
            (&["config", "migrate", "export", "--help"], false),
        ],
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
    let prepared = data["update"]["status"] == "migration_prepared"
        || (data["update"]["status"] == "decision_required"
            && data["private"] == true
            && data["preview"].is_object()
            && matches!(
                data["migration"]["phase"].as_str(),
                Some("prepared" | "decision_required")
            ));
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
        if prepared {
            argv.extend(["--proposal", "request.json"]);
        }
        argv.extend(["--expected-token", token]);
        actions.insert(0, cli_error::action(None, &argv, true));
        if prepared {
            actions.insert(0, json!({"kind":"instruction","authorization_required":false,
                "message":"Review the private preview and save its exact request as private request.json before executing the pinned continuation."}));
        }
        if data["migration"]["risk_change_required"] == true {
            actions.push(json!({"kind":"instruction","authorization_required":true,
                "message":"The pinned continuation also needs --accept-risk-change with the exact expected token, only after separate review and explicit approval of the preview's risk change."}));
        }
    }
    data["next_actions"] = Value::Array(actions);
}

fn migration_can_offer_activation(data: &Value) -> bool {
    data["migration"]["phase"] == "complete"
        && data["migration"]["pending"] == false
        && data["migration"]["target_journal_format"]
            .as_u64()
            .is_some_and(|target| target > 0 && target <= u64::from(u32::MAX))
        && data["migration"]["further_migration_required"] == false
        && data["migration"].get("recovery_prerequisite") == Some(&Value::Null)
}

fn update_consequences(data: &Value) {
    match data["update"]["status"].as_str() {
        Some("updated" | "current") => {
            if data["restoration"]["status"] == "restored"
                && data["restoration"]["verified"] == true
            {
                println!(
                    "Prior operating intent verified: runtime={}, timer={}, participation={}. Remote health is reported separately.",
                    data["restoration"]["runtime"].as_str().unwrap_or("unknown"),
                    data["restoration"]["timer"].as_str().unwrap_or("unknown"),
                    data["restoration"]["pause_state"]
                        .as_str()
                        .unwrap_or("unknown"),
                );
            } else if data["restoration"]["status"] == "cancelled" {
                println!(
                    "Update complete; a newer operator command cancelled restoration. Earlier runtime, timer and participation intent was not reapplied."
                );
            }
        }
        Some("migration_required") => println!(
            "{}",
            update_decision_guidance(data).unwrap_or(
                "Update needs an explicit migration decision. Run config migrate preview --help for supported source and proposal requirements; no private preview or policy defaults are implied."
            )
        ),
        Some("migration_prepared" | "decision_required") => {
            println!(
                "{}",
                update_decision_guidance(data).unwrap_or(
                    "Decision required: supply or review the exact private proposal/request/token pinned to the selected release. Run config migrate preview --help; no automatic risk approval is supplied."
                )
            );
            if data["private"] == true && data["preview"].is_object() {
                println!("Private migration preview (do not publish):");
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data["preview"]).expect("migration preview JSON")
                );
            }
        }
        Some("recovery_required" | "migration_complete_stopped")
            if data["migration"]["pending"] == false
                && data["migration"]["recovery_prerequisite"] == "authority_adoption" =>
        {
            println!(
                "Historical conversion complete; explicit admission-authority adoption is still required. Keep all controllers/native work stopped. Inspect authority and separately approve recover adopt; do not enable/start services or repeat the old token."
            )
        }
        Some("recovery_required" | "migration_complete_stopped")
            if data["migration"]["pending"] == false
                && data["migration"]["further_migration_required"] == true =>
        {
            println!(
                "The original historical seal is complete, not the current-format upgrade. Prepare and approve a separate conversion with a new token. Keep services stopped and boot-disabled; the old approval cannot authorize the next conversion."
            )
        }
        Some("migration_complete_stopped") if !migration_can_offer_activation(data) => println!(
            "Current-format completion and authority prerequisites are not confirmed. Keep participation stopped; inspect canonical migration status before any activation."
        ),
        Some("migration_complete_stopped") => println!(
            "Migration complete, not participation readiness: services remain stopped and boot-disabled; migration does not unpause participation. Check configuration and local status; separately enable/start services and review readiness before explicit resume."
        ),
        Some("recovery_required" | "restoration_incomplete" | "conflict") => println!(
            "Update recovery or intent restoration is incomplete. Rerun update to inspect its pinned operation; conflicting authority or policy needs an explicit decision. Never restart an incompatible old writer or restore an older journal."
        ),
        _ if matches!(
            data["migration"]["phase"].as_str(),
            Some("complete" | "failed")
        ) =>
        {
            println!(
                "Inspect migration and installation phases separately. Failure does not prove rollback or unchanged pause/boot intent; inspect actual state and canonical migration recovery before any start or participation resume."
            )
        }
        Some("failed") if data["update"]["migrate"] == true => println!(
            "Migration did not finish. Inspect the installation evidence before retrying: maintenance may have stopped services or changed durable pause. No automatic rollback, start or participation resume is authorized."
        ),
        _ => {}
    }
}

fn config_path(cli: &Cli) -> Result<PathBuf> {
    if let Some(path) = &cli.config {
        return Ok(std::path::absolute(path)?);
    }
    Ok(std::path::absolute(
        dirs::home_dir()
            .context("cannot locate home directory; use --config")?
            .join(".config/agmi/config.toml"),
    )?)
}

fn health_prerequisite(code: &'static str) -> Value {
    json!({
        "components":health::unknown_components(),
        "healthy":false,"attention_required":true,"issues":[code],"warnings":[],
        "readiness":"prerequisites_missing","evidence":"local_only",
        "assessment_scope":{"evidence":"local_only","state_filesystem":"not_assessed"},
        "operational":{"status":"unknown","issues":[code]},
        "risk":health::unknown_risk(),
        "initialized":null,"paused":null,"mutations":false,
        "work":health::unknown_work(code),"intervention":health::unknown_intervention(code)
    })
}

fn doctor_prerequisite(code: &'static str, repair: bool) -> Value {
    let mut report = health_prerequisite(code);
    report["repair_requested"] = json!(repair);
    report["repair_outcome"] = json!(if repair { "failed" } else { "not_requested" });
    report["repairs"] = doctor::failed_repairs(code, repair);
    report
}

fn initialize(path: &Path, guard: Option<&mut lifecycle::ManagedMutationGuard>) -> Result<Value> {
    if agmi::fs_util::is_reserved_system_namespace(path) {
        return Err(cli_error::BoundaryError(
            "admin_unsafe_target",
            "Configuration cannot target reserved account-lock or managed release namespaces.",
        )
        .into());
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
    if std::fs::symlink_metadata(path).is_ok() {
        anyhow::bail!("cannot create configuration; an existing file is never overwritten");
    }
    let text = toml::to_string_pretty(&Config::for_onboarding())?;
    if let Some(g) = guard {
        g.cancel_before_effect()?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options
        .open(path)
        .context("cannot create configuration; an existing file is never overwritten")?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::File::open(parent).and_then(|dir| dir.sync_all());
    }
    Ok(
        json!({"path":path,"created":true,"note":"Set your existing account and local credential-file reference. New runtime state starts paused."}),
    )
}

fn discovery() -> Value {
    let mut commands = vec![
        json!({"name":"identity create","network_reads":"only with --confirm","network_writes":"only with --confirm; at most one registration POST per durable attempt","model_calls":false,"local_writes":"only with --confirm","confirmation_flag":"--confirm","purpose":"without --confirm: nonmutating plan; explicit bounded hosted identity creation; never starts, initializes or resumes participation"}),
        json!({"name":"identity status","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"local sanitized registration evidence and safe next actions; never retries registration"}),
        json!({"name":"identity resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --confirm","confirmation_flag":"--confirm","purpose":"nonmutating plan or explicit local-only publication from retained successful registration evidence; never repeats proof work or registration"}),
        json!({"name":"init","network_reads":true,"network_writes":false,"local_writes":"unless --dry-run","purpose":"existing hosted identity only; hidden prompt by default, or --account with --api-key-file or --key-stdin; never registers or resumes"}),
        json!({"name":"credentials rotate","network_reads":true,"network_writes":false,"local_writes":"credential only unless --dry-run","purpose":"requires initialized, paused, stopped account; verifies replacement identity; file/stdin/hidden prompt"}),
        json!({"name":"install","network_reads":false,"network_writes":false,"local_writes":"unless --dry-run","purpose":"--binary local-path --sha256 trusted-digest; fresh install selects stopped; --stage-only only publishes; --migration-only permits supported older journal formats to current, disables boot activation, stays stopped and never converts state"}),
        json!({"name":"update","network_reads":"latest stable metadata/assets unless explicit local source","network_writes":false,"model_calls":false,"local_writes":"unless --dry-run; --check writes only passive user-cache evidence","confirmation_flag":"--repair for guarded recovery; --migrate for stopped migration maintenance","private_output":"canonical preview only for explicitly requested migration preparation","purpose":"ordinary compatible update preserves configuration, guidance, credentials, pause/generation and runtime intent, then doctor; --check works without configuration/journal and never activates; --migrate disables boot activation, stops and may pause, prepares private conversion approval or completes exact marker-only conversion, never resumes participation; --expected-token requires --release; --proposal FILE|- is private JSON, never argv JSON; --migration-only is stopped bootstrap without conversion"}),
        json!({"name":"service","network_reads":false,"network_writes":false,"local_writes":"unless status or --dry-run","purpose":"status/start/stop/restart/enable/disable; does not resume participation"}),
        json!({"name":"releases list","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"list retained managed releases under ~/.local/share/agmi/releases, current/rollback/active references, and orphaned staging counts"}),
        json!({"name":"releases prune","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"safely prune unprotected older releases under .install-lock (--keep >= 2, refused while .update-state.json exists) and sweep orphaned staging entries"}),
        json!({"name":"run","network_reads":true,"model_calls":"active capabilities only","network_writes":"active capabilities and resumed state only","local_writes":true}),
        json!({"name":"status","network_reads":false,"network_writes":false,"purpose":"local operational state, current blockers and separate retained risk; success means snapshot read, not healthy; --watch refreshes read-only"}),
        json!({"name":"reads","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized read progress, failure categories and retry deadlines"}),
        json!({"name":"health","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"local operational health for core and each lane; retained risk alone does not fail health; unhealthy exits nonzero; --managed-exit distinguishes a proven timed admission wait (3); --summary emits a compact 3-axis summary"}),
        json!({"name":"doctor","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --repair","confirmation_flag":"--repair","purpose":"local unattended/intervention diagnosis; --repair orchestrates existing guarded refusal recovery, preserving runtime intent; a restored runtime may resume its configured network/model work"}),
        json!({"name":"config init","network_writes":false,"local_writes":true}),
        json!({"name":"config show","network_writes":false,"local_writes":false}),
        json!({"name":"config check","network_writes":false,"local_writes":false,"purpose":"validate saved configuration and guidance; file_revision is the edit token, effective_revision includes guidance and is not an observation of the running controller"}),
        json!({"name":"config state-path","network_writes":false,"local_writes":false,"purpose":"plain absolute state path without opening journal"}),
        json!({"name":"config schema","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"setting types, defaults and immutable boundaries; no config required"}),
        json!({"name":"config apply","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"nested JSON merge patch on stdin; --expected-revision from config check.file_revision or config show.file_revision"}),
        json!({"name":"config migrate preview","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"JSON proposal on stdin; explicit per-lane caps/candidate for legacy sources, or {} for unchanged current-shape config with format-3 or format-4 journal; requires stopped durable global pause; snapshot token binds target_journal_format","target_journal_format":agmi::journal::CURRENT_JOURNAL_FORMAT}),
        json!({"name":"config migrate apply","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"private_output":true,"purpose":"preview request JSON on stdin; --expected-token and, when required, matching --accept-risk-change token; converts only the token-bound target while stopped and remains paused"}),
        json!({"name":"config migrate resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"--state-dir and --expected-token; finishes only the exact sealed target; recognized historical target-3/4 seals return further_migration_required=true and require separate current-format preview/apply; never resumes participation or retargets evidence"}),
        json!({"name":"config migrate status","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"--state-dir; recovery_supported, recovery_prerequisite and preserved history without loading conflicting configuration"}),
        json!({"name":"config migrate export","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"--state-dir and --expected-token; privately export sealed inputs for explicit conflict recovery"}),
        json!({"name":"guidance show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"--kind answer|judge --layer core|user (default user); private text and revision tokens"}),
        json!({"name":"guidance set","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","private_output":true,"purpose":"UTF-8 stdin; --kind, --layer core|user, --expected-config-revision and --expected-revision; missing means create-only"}),
        json!({"name":"build-info","network_writes":false,"local_writes":false,"purpose":"compiled release identity; --manifest emits installer manifest verbatim"}),
        json!({"name":"pause","network_writes":false,"local_writes":true}),
        json!({"name":"resume","network_writes":false,"local_writes":true,"purpose":"authorize configured capabilities"}),
        json!({"name":"lane show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"<lane>; read desired.control_token, journal closure, sourced admission observation and dispatch uncertainty; control evidence, not health certification; use status or health for operational readiness"}),
        json!({"name":"lane pause","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"<lane> --expected-control <control-token> [--wait-seconds 30]; commit local admission fence only; no cancellation, settlement or uncertainty erasure"}),
        json!({"name":"lane resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"<lane> --expected-control <control-token> [--wait-seconds 30]; remove only lane pause override; no retry authority or proof of open admission"}),
        json!({"name":"recover-model","network_writes":false,"local_writes":true,"purpose":"abandon local model preparation; requires stopped writer; retry policy and recorded execution exposure remain binding"}),
        json!({"name":"recover inspect","network_reads":false,"network_writes":false,"local_writes":false,"purpose":"private captured operation and evidence; may contain payload/model text"}),
        json!({"name":"recover adopt","network_reads":false,"network_writes":false,"local_writes":true,"purpose":"stopped-writer anchoring of compatible intact state; legacy schema conversion uses config migrate"}),
        json!({"name":"recover resolve","network_reads":true,"network_writes":false,"local_writes":true,"purpose":"verify already-bound terminal evidence; --operation ID --refusal --dry-run is local-only and nonmutating; --refusal --apply TOKEN retires the reviewed refusal while stopped without network calls or replay"}),
        json!({"name":"recover authorize","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"stopped-writer one-dispatch manual participation grant; --epoch N --kind answer|judge|mine"}),
        json!({"name":"recover grants","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"paginated grant history; --limit N --before ID"}),
        json!({"name":"recover revoke","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"stopped-writer revoke --grant ID without erasing grant history"}),
        json!({"name":"recover ack","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"record an audited operator acknowledgement on immutable 'unknown' operation(s) via --operation ID or safe --bucket historical_unbound_unacknowledged [--lane] [--older-than] [--dry-run] without mutating ledger state or permitting replay"}),
        json!({"name":"recover triage","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"read-only uncertainty breakdown grouped by current vs. historical, bound vs. unbound, age, category history, and safe recovery path (--lane --epoch --unacknowledged); never authorizes replay"}),
        json!({"name":"operations list","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized paginated operation IDs, state, epoch, acknowledgement, timing and linkage; --kind --state --epoch --since --unacknowledged --before --limit"}),
        json!({"name":"epoch","network_reads":"only with --refresh; --raw adds bounded raw close audit","network_writes":false,"model_calls":false,"local_writes":"private report cache only with --refresh","confirmation_flag":"--refresh","private_output":"only with --private","purpose":"--work-epoch and/or --close-epoch; sourced outcomes, pending-as-of-close, private captured mechanism history and node-reported account close reward; never settlement, strategy or replay authority"}),
        json!({"name":"logs","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized local events; --follow streams retained tail then new IDs, stopping on retention gaps or journal replacement"}),
        json!({"name":"completions","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"print Bash, Zsh or Fish completions from command definitions; never installs shell files"}),
        json!({"name":"agents","network_reads":false,"network_writes":false,"local_writes":false,"model_calls":false,"purpose":"independent desired answer/judge harness, model and guidance references; mine has no model route; not effective or native-reported evidence"}),
        json!({"name":"simulate answer","network_reads":false,"network_writes":false,"model_calls":"only with --confirm","local_writes":"private report file only with --confirm","confirmation_flag":"--confirm","private_output":true,"purpose":"read-only historical AnswerLoop simulation against --operation ID or --epochs START-END (max 20); supports --user-guidance-file and --max-total-calls N; never submits to MinePOA or mutates production state.sqlite3"}),
        json!({"name":"commands","network_writes":false,"local_writes":false}),
    ];
    for command in &mut commands {
        command["authorization_required"] =
            json!(command["local_writes"] == true || command["local_writes"].is_string());
    }
    json!({"commands":commands,"capabilities":LaneId::ALL,"lane_descriptors":agmi::capability::DESCRIPTORS,"modes":["active","read_only","off"],
        "participation_modes":["strict","participation_first","manual"],
        "lane_control":{"token_source":"lane show <lane>: desired.control_token","expected_flag":"--expected-control","wait_seconds":{"default":30,"minimum":1,"maximum":300,"scope":"acquisition_not_stalled_os_io"},"fence_scope":"local_admission","resume_proves_open":false,"config_save_is_fence":false},
        "fairness":{"policy":"served_in_round","eligibility_before_preference":true,"successful_opportunity_bound":2 * LaneId::COUNT - 1,"bound_scope":"continuously eligible lane; successful effect opportunities, not wall-clock time"},
        "limits":["Lane pause acknowledges a local admission fence; already-started native work and remote jobs may continue. Unsettled dispatch intent is reported, not repaired.","A timeout does not prove a submission failed.","Journal not_closed means only that pause controls do not close admission. Runtime observations may be stale or unknown; resume never fabricates open admission.","Hosted registration returns its API key once. Remote creation followed by a crash before durable private response capture can permanently lose the key; uncertain attempts are never automatically resubmitted."],
        "output_contract":{"json_schema":SCHEMA,"next_actions":"typed_actions_with_argv_not_shell",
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
                ConfigCommand::Init
                | ConfigCommand::Migrate {
                    command: MigrationCommand::Apply { .. } | MigrationCommand::Resume { .. },
                },
        }
        | Command::Lane {
            command: LaneCommand::Pause { .. } | LaneCommand::Resume { .. },
        }
        | Command::Pause
        | Command::Resume
        | Command::RecoverModel
        | Command::Recover {
            command:
                RecoveryCommand::Adopt
                | RecoveryCommand::Authorize { .. }
                | RecoveryCommand::Revoke { .. },
        } => true,
        // Installer/service/repair and detached hosted recovery take their own leases.
        // An outer lease would also block installer handoff.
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
            cli.config.is_none(),
            cli_error::BoundaryError(
                "service_config_unsupported",
                "Managed releases use only ~/.local/share/agmi/releases; --config is unsupported."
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
    let path = match config_path(cli) {
        Ok(path) => path,
        Err(_) => match cli.command {
            Command::Health { .. } => {
                return Ok(("health", health_prerequisite("config_location_unavailable")));
            }
            Command::Doctor { repair, .. } => {
                return Ok((
                    "doctor",
                    doctor_prerequisite("config_location_unavailable", repair),
                ));
            }
            _ => {
                return Err(cli_error::BoundaryError(
                    "config_location_unavailable",
                    "Cannot locate configuration; select its path explicitly with --config.",
                )
                .into());
            }
        },
    };
    let mut managed_control = if matches!(
        cli.command,
        Command::Recover {
            command: RecoveryCommand::Resolve {
                refusal: true,
                apply: Some(_),
                ..
            },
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
                } => {
                    let network = network_options(
                        network_config.as_deref(),
                        chain.as_deref(),
                        base_url.as_deref(),
                    ).map_err(|_| cli_error::BoundaryError(
                        "registration_configuration_invalid",
                        "Invalid network profile, origin or API route configuration; no registration was attempted.",
                    ))?;
                    if *confirm && let Some(g) = managed_control.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    Ok((
                        "identity_create",
                        registration::create(
                            &path,
                            registration::CreateOptions {
                                label: label.clone(),
                                chain: network.chain,
                                base_url: network.base_url,
                                api: network.api,
                                trusted_origins: network.trusted_origins,
                                invited_by: invited_by.clone(),
                                max_pow_bits: *max_pow_bits,
                                max_pow_hashes: *max_pow_hashes,
                                pow_seconds: *pow_seconds,
                                http_seconds: *http_seconds,
                                expected_pow_algo: expected_pow_algo.clone(),
                                retry_rejected: *retry_rejected,
                            },
                            *confirm,
                        )
                        .await?,
                    ))
                }
                IdentityCommand::Status => Ok(("identity_status", registration::status(&path)?)),
                IdentityCommand::Resume { confirm } => {
                    if *confirm && let Some(g) = managed_control.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    Ok(("identity_resume", registration::resume(&path, *confirm)?))
                }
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
            dry_run,
            ..
        } => {
            let network = network_options(
                network_config.as_deref(),
                chain.as_deref(),
                base_url.as_deref(),
            )?;
            if !*dry_run && let Some(g) = managed_control.as_mut() {
                g.cancel_before_effect()?;
            }
            return Ok((
                "init",
                lifecycle::init(
                    &path,
                    lifecycle::InitOptions {
                        account: account.as_deref(),
                        network,
                        credential_file: api_key_file.as_deref(),
                        key_stdin: *key_stdin,
                        state_dir: state_dir.as_deref(),
                        dry_run: *dry_run,
                    },
                )
                .await?,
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
            if !*dry_run && let Some(g) = managed_control.as_mut() {
                g.cancel_before_effect()?;
            }
            return Ok((
                "credential_rotate",
                lifecycle::rotate(&path, &bytes, *dry_run).await?,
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
                cli.config.is_none(),
                cli_error::BoundaryError(
                    "service_config_unsupported",
                    "Installer uses only ~/.config/agmi/config.toml; --config is unsupported. No installer was started."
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
            dry_run,
            drain_seconds,
            force,
        } => {
            anyhow::ensure!(
                cli.config.is_none() || *check,
                cli_error::BoundaryError(
                    "service_config_unsupported",
                    "Managed updates use only ~/.config/agmi/config.toml; --config is unsupported. No update was started."
                )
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
            return Ok((
                "update",
                update::run(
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
                        expected_token: expected_token.as_deref(),
                        accept_risk_change: accept_risk_change.as_deref(),
                        dry_run: *dry_run,
                        drain_seconds: *drain_seconds,
                        force: *force,
                    },
                )
                .await?,
            ));
        }
        Command::Service { action, dry_run } => {
            anyhow::ensure!(
                cli.config.is_none(),
                cli_error::BoundaryError(
                    "service_config_unsupported",
                    "Service uses only ~/.config/agmi/config.toml; --config is unsupported. No installer was started."
                )
            );
            return Ok((
                "service",
                lifecycle::installer(&["service".into(), action.clone()], *dry_run)?,
            ));
        }
        _ => {}
    }
    if matches!(
        cli.command,
        Command::Config {
            command: ConfigCommand::Init
        }
    ) {
        return Ok(("config_init", initialize(&path, managed_control.as_mut())?));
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
                    Ok(("config_migrate_preview", migration::preview(&path, &input)?))
                }
                MigrationCommand::Apply {
                    expected_token,
                    accept_risk_change,
                } => {
                    let input = serde_json::from_slice(&administration_input()?)
                        .context("invalid migration proposal JSON")?;
                    if let Some(g) = managed_control.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    Ok((
                        "config_migrate_apply",
                        migration::apply(
                            &path,
                            &input,
                            expected_token,
                            accept_risk_change.as_deref(),
                        )?,
                    ))
                }
                MigrationCommand::Resume {
                    state_dir,
                    expected_token,
                } => {
                    if let Some(g) = managed_control.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    Ok((
                        "config_migrate_resume",
                        migration::resume(&path, state_dir, expected_token)?,
                    ))
                }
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
            runtime::run(&path, *once).await?;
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
            let (config, file_revision) = Config::load_with_file_revision(&path)?;
            let effective_revision = config.revision()?;
            return Ok((
                "config_check",
                json!({"valid":true,"file_revision":file_revision,
                    "revision":effective_revision,"effective_revision":effective_revision,
                    "network_verified":false,"auth_verified":false}),
            ));
        }
        Command::Config {
            command:
                ConfigCommand::Apply {
                    expected_revision,
                    dry_run,
                },
        } => {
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
            return Ok((
                "guidance_set",
                admin::guidance_set_with_guard(
                    &path,
                    kind,
                    layer,
                    expected_config_revision,
                    expected_revision,
                    &administration_input()?,
                    *dry_run,
                    managed_control.as_mut(),
                )?,
            ));
        }
        _ => {}
    }
    // Use the same lock order as config apply: source directory, then admission.
    // Keep the source snapshot stable until a control command establishes binding.
    let lane_deadline = match &cli.command {
        Command::Lane { command } => {
            let seconds = match command {
                LaneCommand::Show { .. } => 30,
                LaneCommand::Pause { wait_seconds, .. }
                | LaneCommand::Resume { wait_seconds, .. } => *wait_seconds,
            };
            Some(std::time::Instant::now() + std::time::Duration::from_secs(seconds))
        }
        _ => None,
    };
    let _configuration_guard = match &cli.command {
        Command::Lane { .. } => Some(admin::lock_config_directory_until(
            &path,
            lane_deadline.expect("lane acquisition deadline"),
        )?),
        Command::Pause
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
                return Ok(("health", health_prerequisite(code)));
            }
            if let Command::Doctor { repair, .. } = cli.command {
                return Ok(("doctor", doctor_prerequisite(code, repair)));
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
                let current_status = agmi::store::lane_control_status(&config, lane_id)?;
                if current_status["desired"]["control_token"].as_str()
                    != Some(expected_control.as_str())
                {
                    return Err(agmi::store::set_lane_paused(
                        &config,
                        lane_id,
                        paused,
                        expected_control,
                        lane_deadline.expect("lane acquisition deadline"),
                    )
                    .unwrap_err());
                }
                if let Some(g) = managed_control.as_mut() {
                    g.cancel_before_effect()?;
                }
                let deadline = lane_deadline.expect("lane acquisition deadline");
                Ok((
                    if paused { "lane_pause" } else { "lane_resume" },
                    agmi::store::set_lane_paused(
                        &config,
                        lane_id,
                        paused,
                        expected_control,
                        deadline,
                    )?,
                ))
            }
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
            refresh,
            raw,
            private,
            before,
            limit,
        } => {
            let query = epoch::EpochQuery {
                work_epoch: *work_epoch,
                close_epoch: *close_epoch,
                before: *before,
                limit: usize::from(*limit),
                private: *private,
            };
            let report = if *refresh {
                epoch::refresh(&config, query, *raw).await?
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
                if let Some(g) = managed_control.as_mut() {
                    g.cancel_before_effect()?;
                }
                runtime::recovery_adopt(&config)?;
                Ok((
                    "recovery_adopt",
                    json!({"schema":2,"uncertainty_preserved":true}),
                ))
            }
            RecoveryCommand::Authorize { epoch, kind } => {
                if let Some(g) = managed_control.as_mut() {
                    g.cancel_before_effect()?;
                }
                Ok((
                    "recovery_authorize",
                    runtime::recovery_authorize(&config, *epoch, work_kind(kind))?,
                ))
            }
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
                    anyhow::ensure!(
                        bucket_name == "historical_unbound_unacknowledged",
                        "unsupported bulk acknowledgement bucket '{bucket_name}'"
                    );
                    let lane_filter = lane.as_deref().map(work_kind);
                    if *dry_run {
                        Ok((
                            "recovery_ack",
                            runtime::recovery_ack_batch(&config, lane_filter, *older_than, true)?,
                        ))
                    } else {
                        // Pre-select candidate IDs + verified file-identity/data_version
                        // observer BEFORE acquiring the managed mutation lease and
                        // configuration-directory lock, then acquire both in the established
                        // order (managed lease -> config-dir lock -> account/writer locks)
                        // and reload config so sparse scans never block pause/lane controls.
                        let plan = runtime::preselect_recovery_ack_batch(
                            &config,
                            lane_filter,
                            *older_than,
                        )?;
                        let mut batch_managed = lifecycle::guard_managed_mutation(&path)?;
                        let _config_guard = admin::lock_config_directory(&path)?;
                        let locked_config = Config::load_metadata(&path)?;
                        if let Some(g) = batch_managed.as_mut() {
                            g.cancel_before_effect()?;
                        }
                        Ok((
                            "recovery_ack",
                            runtime::apply_recovery_ack_batch(
                                &locked_config,
                                lane_filter,
                                *older_than,
                                plan,
                            )?,
                        ))
                    }
                } else {
                    let op_id = operation.context("either --operation or --bucket is required")?;
                    if let Some(g) = managed_control.as_mut() {
                        g.cancel_before_effect()?;
                    }
                    Ok(("recovery_ack", runtime::recovery_ack(&config, op_id)?))
                }
            }
            RecoveryCommand::Triage {
                lane,
                epoch,
                unacknowledged,
            } => Ok((
                "recovery_triage",
                runtime::recovery_triage_filtered(
                    &config,
                    agmi::store::TriageFilter {
                        lane: lane.as_deref().map(work_kind),
                        epoch: *epoch,
                        unacknowledged: *unacknowledged,
                    },
                )?,
            )),
            RecoveryCommand::Revoke { grant } => {
                if let Some(g) = managed_control.as_mut() {
                    g.cancel_before_effect()?;
                }
                Ok((
                    "recovery_revoke",
                    runtime::recovery_revoke(&config, *grant)?,
                ))
            }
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
                    if let Some(token) = apply.as_deref() {
                        let preview = agmi::store::recovery_refusal(&path, *operation, None)?;
                        if preview["preview_token"].as_str() == Some(token)
                            && let Some(g) = managed_control.as_mut()
                        {
                            g.cancel_before_effect()?;
                        }
                    }
                    agmi::store::recovery_refusal(&path, *operation, apply.as_deref())?
                } else {
                    runtime::recovery_resolve(&path, *operation, job_id.as_deref(), txid.as_deref())
                        .await?
                },
            )),
        },
        Command::Status { .. } => Ok(("status", runtime::status(&path, &config)?)),
        Command::Doctor { repair, .. } => Ok(("doctor", doctor::check(&path, *repair))),
        Command::Reads { .. } => Ok(("reads", runtime::reads(&config)?)),
        Command::Health {
            stale_seconds,
            work_seconds,
            answer_grace_seconds,
            expect_participation,
            min_free_mib,
            ..
        } => Ok((
            "health",
            health::check(
                &path,
                &config,
                health::Options {
                    stale_seconds: *stale_seconds,
                    work_seconds: *work_seconds,
                    answer_grace_seconds: *answer_grace_seconds,
                    expect_participation: *expect_participation,
                    min_free_mib: *min_free_mib,
                },
            )?,
        )),
        Command::Pause => {
            if let Some(g) = managed_control.as_mut() {
                g.cancel_before_effect()?;
            }
            runtime::pause(&config)?;
            Ok((
                "pause",
                json!({"paused":true,"intent":"pause","controller_started":false,"server_auto_mining":"not_controlled"}),
            ))
        }
        Command::Resume => {
            if let Some(g) = managed_control.as_mut() {
                g.cancel_before_effect()?;
            }
            runtime::resume(&config)?;
            Ok((
                "resume",
                json!({"paused":false,"intent":"resume","controller_started":false,"capabilities":config.capabilities}),
            ))
        }
        Command::RecoverModel => {
            if let Some(g) = managed_control.as_mut() {
                g.cancel_before_effect()?;
            }
            Ok((
                "recover_model",
                json!({"abandoned_models":runtime::recover_model(&config)?,
                    "network_requests_reset":false,"model_exposure_reset":false,
                    "note":"Abandonment does not prove inference stopped or grant another attempt. Eligible regeneration may incur another model charge."}),
            ))
        }
        Command::Logs {
            limit,
            follow: false,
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
                "note": "Desired routes only; inspect status for effective loaded routes and operations for sourced native reports. Mine has no model or guidance route. No harness, authentication secret or guidance content is inspected.",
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
        | Command::Run { .. }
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
            command: ConfigCommand::Init | ConfigCommand::Check,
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

/// Apply watch-stream disclosure projection (redacting CAS `control_token` fields and
/// replacing `--expected-control` mutation argv with `lane show`) BEFORE both transition
/// deduplication and NDJSON serialization so fleet watch streams never publish control tokens.
fn sanitize_status_watch_json(data: &Value) -> Value {
    cli_error::sanitize_for_human(data)
}

/// Strip strictly wall-clock-advancing fields (`checked_at`, `inspected_at`, `*_age_seconds`,
/// `blocked_seconds`, `wait` elapsed renderings, already-due `work.<lane>.next_at` and its
/// derived `intervention`/`continuation` deadline copies, and per-lane closed active-mode
/// `authoritative_closure` clocks) by exact producer provenance while preserving durable lane,
/// read, inventory, runtime, and identity observation timestamps and real future deadlines so
/// `status --watch --json` emits a new NDJSON line whenever durable evidence or status changes.
#[cfg(test)]
fn status_watch_transition_key(value: &Value) -> Value {
    status_watch_transition_key_with_context(value, value)
}

/// Compute a transition-detection key for `status --watch --json` using `provenance_source`
/// (the pre-compaction sanitized payload) to identify volatile synthetic clocks, already-due
/// lane/retry deadlines, and closed active-mode `authoritative_closure` findings even when
/// `value` was compacted by `health::compact_diagnostics`.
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
    // Collect ONLY lanes where `authoritative_closure.state == "closed"`, `components.<lane>.mode`
    // is EXPLICITLY `"active"` (missing mode fails closed), `components.<lane>.reasons[0]` matches
    // that lane's primary closure reason, AND `components.<lane>.observed_at == closure_ts`.
    // In that exact producer case (`src/health.rs:1796-1815` + `src/health/assessment.rs:379-389`),
    // health copies that single synthetic closure clock onto `components.<lane>` AND onto every
    // `target == "lane"` finding emitted from `components.<lane>.reasons`.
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

    // Collect already-due per-lane deadlines (`work.<lane>.next_at` AND `work.<lane>.retry.next_at`
    // where `<= checked_at`) and synthetic `qualify_operational` lane intervention clocks
    // (`work.<lane>.intervention.observed_at == checked_at` for synthetic operational reasons)
    // from the pre-compaction source so BOTH full and compacted frames normalize exact derived
    // copies without touching future deadlines or durable observation timestamps.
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
                // Only `work.<lane>.intervention.observed_at` can inherit synthetic `checked_at`
                // from `qualify_operational`; root `intervention.observed_at` stays owned by
                // `effective_runtime.observed_at` (heartbeat) and must never be stripped.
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
                            | "heartbeat_age_seconds"
                            | "observation_age_seconds"
                            | "age_seconds"
                            | "binding_age_seconds"
                            | "blocked_seconds"
                            | "pending_age_seconds"
                            | "epoch_observed_age_seconds"
                            | "oldest_unresolved_age_seconds"
                            | "progress_age_seconds"
                            | "due_in_seconds"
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
                    // Normalize already-due `work.<lane>.next_at`, `work.<lane>.retry.next_at`,
                    // and exact derived copies (`work.<lane>.intervention.next_at`,
                    // `work.<lane>.continuation.not_before`, and root `intervention.next_at` when
                    // owned by that lane) to `"due_now"`, while preserving future deadlines.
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
    strip_in(
        value,
        None,
        None,
        None,
        &closed_component_clocks,
        &due_lane_deadlines,
        &synthetic_intervention_clocks,
    )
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
        let mut data = runtime::status(path, &config)?;
        cli_error::diagnostics(&mut data, Some(path));
        if json_mode {
            let full_safe = sanitize_status_watch_json(&data);
            if !verbose {
                health::compact_diagnostics(&mut data);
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
                health::compact_diagnostics(&mut data);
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
            && data["aggregate_report_published"] != false
            && data["aggregate_durability_confirmed"] != false
    } else {
        data["execution_disposition"] != "execution_refused"
            && data["report_durability_confirmed"] != false
    }
}

#[tokio::main]
async fn main() {
    let arguments: Vec<_> = std::env::args_os().collect();
    let json_requested = arguments.iter().any(|argument| argument == "--json");
    let parser_config = arguments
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
    let cli = match Cli::try_parse_from(&arguments) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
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
        clap_complete::generate(generator, &mut Cli::command(), "agmi", &mut script);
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
    let action_config = config_path(&cli).ok();
    if let Command::Status {
        verbose,
        watch: true,
        interval,
    } = cli.command
    {
        let result = async {
            let path = config_path(&cli)?;
            status_watch(&path, interval, verbose, cli.json).await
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
                let _ = cli_error::ui::write_stdout_safe(&format!(
                    "{}\n",
                    data["path"].as_str().expect("state path is UTF-8")
                ));
                return;
            }
            if kind == "init" {
                cli_error::onboarding(&mut data, action_config.as_deref());
            }
            if matches!(kind, "health" | "status" | "doctor") {
                cli_error::diagnostics(&mut data, action_config.as_deref());
            }
            if kind == "update" {
                update_actions(&mut data, action_config.as_deref());
            }
            if kind == "install" {
                data["next_actions"] =
                    json!([cli_error::action(None, &["service", "status"], false)]);
            } else if kind == "service" {
                if data["plan"]["arguments"][1] == "status" {
                    let any_masked = ["controller", "health_timer"].iter().any(|field| {
                        data["manager"][*field]["unit_file_state"]
                            .as_str()
                            .is_some_and(|ufs| matches!(ufs, "masked" | "masked-runtime"))
                    });
                    let needs_enable = !any_masked
                        && ["controller", "health_timer"].iter().any(|field| {
                            let unit = &data["manager"][*field];
                            unit["active"] == "active"
                                && unit["unit_file_state"]
                                    .as_str()
                                    .is_some_and(|ufs| !matches!(ufs, "enabled" | "unavailable"))
                        });
                    data["next_actions"] = if needs_enable {
                        json!([cli_error::action(None, &["service", "enable"], false)])
                    } else {
                        json!([])
                    };
                } else {
                    data["next_actions"] =
                        json!([cli_error::action(None, &["service", "status"], false)]);
                }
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
                    "required":true,
                    "source":if *confirm { "explicit_confirmation" } else { "not_confirmed" },
                    "confirmed":confirm,
                    "dry_run":!confirm
                });
            }
            if matches!(
                cli.command,
                Command::Pause
                    | Command::Resume
                    | Command::Doctor { repair: true, .. }
                    | Command::Run { .. }
                    | Command::Init { .. }
                    | Command::Install { .. }
                    | Command::Update { check: false, .. }
                    | Command::Epoch { refresh: true, .. }
                    | Command::Credentials { .. }
                    | Command::RecoverModel
                    | Command::Recover {
                        command: RecoveryCommand::Adopt
                            | RecoveryCommand::Ack { .. }
                            | RecoveryCommand::Authorize { .. }
                            | RecoveryCommand::Revoke { .. }
                            | RecoveryCommand::Resolve { .. }
                    }
                    | Command::Config {
                        command: ConfigCommand::Init
                            | ConfigCommand::Apply { .. }
                            | ConfigCommand::Migrate {
                                command: MigrationCommand::Apply { .. }
                                    | MigrationCommand::Resume { .. },
                            }
                    }
                    | Command::Guidance {
                        command: GuidanceCommand::Set { .. }
                    }
                    | Command::Releases {
                        command: ReleasesCommand::Prune { .. }
                    }
            ) || matches!(&cli.command, Command::Service { action, .. } if action != "status")
            {
                data["authorization"] = json!({"required":true,"source":"explicit_command",
                    "dry_run":data["dry_run"].as_bool().or_else(|| data["update"]["dry_run"].as_bool()).or_else(|| data["plan"]["dry_run"].as_bool()).unwrap_or(false)});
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
                    "status" | "health" => health::compact_diagnostics(&mut data),
                    _ => {}
                }
            }
            let value = json!({"schema":SCHEMA,"ok":ok,"type":kind,"data":data});
            let write_result = if cli.json {
                cli_error::ui::write_stdout_safe(&format!("{value}\n"))
            } else {
                let human_kind = if health_summary && kind == "health" {
                    "health_summary"
                } else if matches!(cli.command, Command::Reads { all: true }) && kind == "reads" {
                    "reads_all"
                } else {
                    kind
                };
                let mut res = cli_error::human(human_kind, &value["data"]);
                if res.is_ok() && kind == "update" {
                    update_consequences(&value["data"]);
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
            let error = cli_error::execution(&error, action_config.as_deref());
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
mod tests {
    use super::*;

    #[test]
    fn canonical_check_report_actions_do_not_fall_back_to_doctor_or_repeat_check() {
        for (kind, argv, authorization) in [
            ("update", json!(["agmi", "update"]), true),
            ("check", json!(["agmi", "update", "--check"]), false),
            (
                "inspect_service",
                json!(["agmi", "service", "status"]),
                false,
            ),
        ] {
            let mut report = json!({
                "success":true, "discovery_success":true,
                "update":{"check":true,"status":"available","reason":"verified"},
                "release_advisory":{"availability":"available","freshness":"fresh",
                    "next_action":{"kind":kind,"argv":argv},"installability":"not_assessed"}
            });
            update_actions(&mut report, None);
            assert_eq!(
                report["next_actions"],
                json!([cli_error::action(
                    None,
                    match kind {
                        "update" => &["update"][..],
                        "check" => &["update", "--check"][..],
                        _ => &["service", "status"][..],
                    },
                    authorization,
                )])
            );
            assert_eq!(report["next_actions"][0]["argv"], argv);
        }
        for kind in ["use_install_owner", "unavailable"] {
            let mut report = json!({"update":{"check":true,"status":"unknown"},
                "release_advisory":{"next_action":{"kind":kind}}});
            update_actions(&mut report, None);
            assert_eq!(report["next_actions"][0]["kind"], "instruction");
            assert_eq!(report["next_actions"][0]["authorization_required"], false);
            assert!(report["next_actions"][0]["argv"].is_null());
        }
    }

    #[test]
    fn unavailable_update_repair_does_not_rebind_readiness_actions() {
        let readiness = json!({
            "checked_at":100,
            "intervention":{"status":"operator_required","next_action":"resume",
                "controller":{"owner":"managed","state":"running","run_mode":"continuous","ready":true}},
            "work":{"judge":{"intervention":{"status":"automatic_recovery","next_at":120}}}
        });
        let mut report = json!({"update":{"status":"updated"},
            "repair":{"receipt_status":"unavailable","outcome":"unknown"},
            "readiness":readiness});

        let mut complete = report.clone();
        complete["repair"]["receipt_status"] = json!("complete");
        update_actions(&mut complete, None);
        assert_eq!(
            complete["readiness"]["next_actions"][0]["argv"],
            json!(["agmi", "resume"])
        );
        assert_eq!(
            complete["readiness"]["work"]["judge"]["next_actions"][0]["kind"],
            "wait"
        );

        let config = Path::new("/etc/agmi/operator.toml");
        update_actions(&mut report, Some(config));
        assert_eq!(report["readiness"], readiness);
        let actions = report["next_actions"].as_array().unwrap();
        assert_eq!(actions[0]["kind"], "instruction");
        assert!(
            actions[0]["message"]
                .as_str()
                .unwrap()
                .contains("Repair receipt unavailable")
        );
        assert_eq!(
            actions[1],
            cli_error::action(Some(config), &["status"], false)
        );
        assert_eq!(
            actions[2],
            cli_error::action(Some(config), &["operations", "list"], false)
        );
        assert!(
            actions
                .iter()
                .all(|action| action["disposition"] == "inspect")
        );
    }

    #[test]
    fn update_continuations_preserve_exact_approval_without_automatic_risk_consent() {
        for status in ["migration_prepared", "recovery_required"] {
            let release = format!("r-{}", "a".repeat(64));
            let token = format!("agmi.atomic-migration.v1:{}", "b".repeat(64));
            let mut report = json!({"update":{"status":status},
                "migration":{"phase":if status == "migration_prepared" {"prepared"} else {"recovery_required"},
                    "release_id":release,"token":token,"risk_change_required":true,
                    "pending":status == "recovery_required"}});
            update_actions(&mut report, None);
            let action = report["next_actions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|action| {
                    action["kind"] == "command" && action["authorization_required"] == true
                })
                .unwrap();
            let argv = action["argv"].as_array().unwrap();
            assert!(
                argv.windows(2)
                    .any(|pair| pair == [json!("--release"), json!(release)])
            );
            assert!(
                argv.windows(2)
                    .any(|pair| pair == [json!("--expected-token"), json!(token)])
            );
            assert_eq!(
                argv.contains(&json!("--proposal")),
                status == "migration_prepared"
            );
            assert!(!argv.contains(&json!("--accept-risk-change")));
        }
    }

    #[test]
    fn expected_release_accepts_either_explicit_update_source() {
        let release = format!("r-{}", "a".repeat(64));
        for source in [
            vec!["--release", release.as_str()],
            vec!["--binary", "/candidate", "--sha256", &release[2..]],
        ] {
            let mut arguments = vec!["agmi", "update", "--expected-release", release.as_str()];
            arguments.extend(source);
            let cli = Cli::try_parse_from(arguments).unwrap();
            assert!(matches!(
                cli.command,
                Command::Update { expected_release: Some(expected), .. } if expected == release
            ));
        }
    }

    #[test]
    fn completed_historical_recovery_never_repeats_old_approval_or_offers_activation() {
        let release = format!("r-{}", "a".repeat(64));
        let token = format!("agmi.atomic-migration.v1:{}", "b".repeat(64));
        for adoption in [false, true] {
            let mut report = json!({"update":{"status":"recovery_required"},
                "migration":{"phase":"complete","pending":false,"release_id":release,"token":token,
                    "target_journal_format":if adoption {4} else {3},
                    "further_migration_required":!adoption,
                    "recovery_prerequisite":if adoption {Some("authority_adoption")} else {None}}});
            update_actions(&mut report, None);
            assert!(!migration_can_offer_activation(&report));
            let actions = report["next_actions"].as_array().unwrap();
            assert!(
                !actions
                    .iter()
                    .filter_map(|action| action["argv"].as_array())
                    .any(|argv| argv.contains(&json!("--expected-token")))
            );
            if adoption {
                assert!(
                    actions
                        .iter()
                        .any(|action| action["argv"]
                            == json!(["agmi", "recover", "adopt", "--help"]))
                );
            } else {
                assert!(actions.iter().any(
                    |action| action["argv"] == json!(["agmi", "update", "--release", release])
                ));
            }
        }
        let mut completed = json!({"migration":{"phase":"complete","pending":false,
            "target_journal_format":agmi::journal::CURRENT_JOURNAL_FORMAT,
            "further_migration_required":false,"recovery_prerequisite":null}});
        assert!(migration_can_offer_activation(&completed));
        completed["migration"]
            .as_object_mut()
            .unwrap()
            .remove("recovery_prerequisite");
        assert!(!migration_can_offer_activation(&completed));
    }

    #[test]
    fn compact_diagnostics_preserves_essentials_without_mutating_internal_evidence() {
        let full = json!({
            "last_reported_build":{"version":"fixture"},
            "writer_authority":{"status":"valid"},
            "effective_runtime":{"policy":{"capabilities":{"answer":{"preparation":{"max_attempts_per_work":"unbounded"}}}}},
            "observations":{"answer":{"epoch":7}},
            "work":{"answer":{"phase":"observing","admission":{"allowed":true,"own_count":2000,"own_limit":"unbounded","blocker_ids":[1,2],"historical_unknown_answers":[1,2]}}},
            "intervention":{"unattended":true},
            "pending_work":[{"model_attempt":{"producer":{"requested":{}}}}],
            "captured_work":[],
            "reads":[{},{}]
        });
        let mut compact = full.clone();
        health::compact_diagnostics(&mut compact);
        assert_eq!(compact["last_reported_build"]["version"], "fixture");
        assert_eq!(compact["writer_authority"]["status"], "valid");
        assert_eq!(compact["observations"]["answer"]["epoch"], 7);
        assert_eq!(compact["intervention"]["unattended"], true);
        assert!(compact["effective_runtime"].get("policy").is_none());
        assert_eq!(compact["pending_work_count"], 1);
        assert_eq!(compact["reads_count"], 2);
        assert!(compact.get("pending_work").is_none());
        let admission = &compact["work"]["answer"]["admission"];
        assert_eq!(admission["blocker_ids"], json!([1, 2]));
        assert!(admission.get("historical_unknown_answers").is_none());
        assert_eq!(compact["work"]["answer"]["admission"]["own_count"], 2000);
        assert!(full["pending_work"][0]["model_attempt"].is_object());
    }

    #[test]
    fn refusal_resolution_requires_explicit_preview_approval_and_excludes_bound_recovery() {
        for arguments in [
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--refusal",
            ],
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--refusal",
                "--dry-run",
            ],
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--refusal",
                "--apply",
                "token",
            ],
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--job-id",
                "bound",
            ],
        ] {
            assert!(Cli::try_parse_from(arguments).is_ok());
        }
        for arguments in [
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--apply",
                "token",
            ],
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--dry-run",
            ],
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--refusal",
                "--dry-run",
                "--apply",
                "token",
            ],
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--refusal",
                "--job-id",
                "bound",
            ],
            vec![
                "agmi",
                "recover",
                "resolve",
                "--operation",
                "1",
                "--refusal",
                "--txid",
                "bound",
            ],
        ] {
            assert!(Cli::try_parse_from(arguments).is_err());
        }
    }

    #[test]
    fn operator_cli_flags_validate_bounds_and_conflicts() {
        // status --watch and --interval (both human and --json NDJSON mode)
        let cli = Cli::try_parse_from(["agmi", "status", "--watch", "--interval", "5"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Status {
                watch: true,
                interval: 5,
                ..
            }
        ));
        let cli_before = Cli::try_parse_from(["agmi", "--json", "status", "--watch"]).unwrap();
        assert!(cli_before.json);
        assert!(matches!(
            cli_before.command,
            Command::Status { watch: true, .. }
        ));
        let cli_after = Cli::try_parse_from(["agmi", "status", "--watch", "--json"]).unwrap();
        assert!(cli_after.json);
        assert!(matches!(
            cli_after.command,
            Command::Status { watch: true, .. }
        ));
        // interval bounds
        assert!(Cli::try_parse_from(["agmi", "status", "--watch", "--interval", "0"]).is_err());
        assert!(Cli::try_parse_from(["agmi", "status", "--watch", "--interval", "301"]).is_err());

        // operations list --epoch, --since, --unacknowledged
        let cli = Cli::try_parse_from([
            "agmi",
            "operations",
            "list",
            "--epoch",
            "420",
            "--since",
            "6h",
            "--unacknowledged",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Operations {
                command: OperationsCommand::List {
                    epoch: Some(420),
                    since: Some(_),
                    unacknowledged: true,
                    ..
                }
            }
        ));

        // releases list & prune bounds (--keep >= 2)
        assert!(Cli::try_parse_from(["agmi", "releases", "list"]).is_ok());
        assert!(Cli::try_parse_from(["agmi", "releases", "prune", "--keep", "1"]).is_err());
        let cli =
            Cli::try_parse_from(["agmi", "releases", "prune", "--keep", "3", "--dry-run"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Releases {
                command: ReleasesCommand::Prune {
                    keep: 3,
                    dry_run: true
                }
            }
        ));

        // simulate answer --operation vs --epochs mutual exclusion
        let cli = Cli::try_parse_from([
            "agmi",
            "simulate",
            "answer",
            "--operation",
            "7",
            "--user-guidance-file",
            "/tmp/voice.md",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Simulate {
                command: SimulateCommand::Answer {
                    operation: Some(7),
                    epochs: None,
                    user_guidance_file: Some(_),
                    ..
                }
            }
        ));
        let cli =
            Cli::try_parse_from(["agmi", "simulate", "answer", "--epochs", "150-160"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Simulate {
                command: SimulateCommand::Answer {
                    operation: None,
                    epochs: Some((150, 160)),
                    ..
                }
            }
        ));
        let cli_cap = Cli::try_parse_from([
            "agmi",
            "simulate",
            "answer",
            "--operation",
            "7",
            "--max-total-calls",
            "12",
        ])
        .unwrap();
        assert!(matches!(
            cli_cap.command,
            Command::Simulate {
                command: SimulateCommand::Answer {
                    operation: Some(7),
                    max_total_calls: Some(12),
                    ..
                }
            }
        ));
        assert!(
            Cli::try_parse_from([
                "agmi",
                "simulate",
                "answer",
                "--operation",
                "7",
                "--max-total-calls",
                "0",
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["agmi", "simulate", "answer"]).is_err());
        assert!(
            Cli::try_parse_from(["agmi", "simulate", "answer", "--epochs", "160-150"]).is_err(),
            "reversed --epochs range must fail at CLI parse (exit 2)"
        );
        assert!(
            Cli::try_parse_from(["agmi", "simulate", "answer", "--epochs", "100-120"]).is_err(),
            "oversized --epochs range must fail at CLI parse (exit 2)"
        );
        assert!(
            Cli::try_parse_from(["agmi", "operations", "list", "--since", "bad"]).is_err(),
            "invalid --since syntax must fail at CLI parse (exit 2)"
        );
        assert!(
            Cli::try_parse_from([
                "agmi",
                "operations",
                "list",
                "--epoch",
                &u64::MAX.to_string(),
            ])
            .is_err(),
            "out-of-range --epoch must fail at CLI parse (exit 2)"
        );
        assert!(
            Cli::try_parse_from([
                "agmi",
                "recover",
                "ack",
                "--bucket",
                "historical_unbound_unacknowledged",
                "--older-than",
                "0h",
            ])
            .is_err(),
            "invalid --older-than must fail at CLI parse (exit 2)"
        );
        assert!(
            Cli::try_parse_from([
                "agmi",
                "simulate",
                "answer",
                "--operation",
                "7",
                "--epochs",
                "150-160",
            ])
            .is_err()
        );

        // recover ack (single-op vs strictly safe historical bulk bucket) & recover triage filters
        let cli = Cli::try_parse_from(["agmi", "recover", "ack", "--operation", "9"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Recover {
                command: RecoveryCommand::Ack {
                    operation: Some(9),
                    bucket: None,
                    dry_run: false,
                    ..
                }
            }
        ));
        assert!(managed_control_mutation(&cli.command));
        let cli_dry = Cli::try_parse_from([
            "agmi",
            "recover",
            "ack",
            "--bucket",
            "historical_unbound_unacknowledged",
            "--lane",
            "judge",
            "--older-than",
            "6h",
            "--dry-run",
        ])
        .unwrap();
        assert!(!managed_control_mutation(&cli_dry.command));
        let cli_live = Cli::try_parse_from([
            "agmi",
            "recover",
            "ack",
            "--bucket",
            "historical_unbound_unacknowledged",
        ])
        .unwrap();
        // Live `--bucket` bulk ack acquires the managed mutation lease AFTER preselection so
        // sparse read-only scans never block managed pause/lane controls; single-op `--operation`
        // ack still takes the outer managed mutation lease.
        assert!(!managed_control_mutation(&cli_live.command));
        let cli_single_ack =
            Cli::try_parse_from(["agmi", "recover", "ack", "--operation", "9"]).unwrap();
        assert!(managed_control_mutation(&cli_single_ack.command));
        // Unsafe buckets and conflicting flags must be rejected by CLI parser
        assert!(Cli::try_parse_from(["agmi", "recover", "ack"]).is_err());
        assert!(
            Cli::try_parse_from(["agmi", "recover", "ack", "--bucket", "current_unbound"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["agmi", "recover", "ack", "--bucket", "historical_bound"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "agmi",
                "recover",
                "ack",
                "--operation",
                "9",
                "--bucket",
                "historical_unbound_unacknowledged",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["agmi", "recover", "ack", "--operation", "9", "--dry-run"])
                .is_err()
        );
        let cli_triage = Cli::try_parse_from([
            "agmi",
            "recover",
            "triage",
            "--lane",
            "answer",
            "--epoch",
            "120",
            "--unacknowledged",
        ])
        .unwrap();
        assert!(matches!(
            cli_triage.command,
            Command::Recover {
                command: RecoveryCommand::Triage {
                    lane: Some(_),
                    epoch: Some(120),
                    unacknowledged: true,
                }
            }
        ));
        assert!(Cli::try_parse_from(["agmi", "recover", "triage"]).is_ok());

        // health --summary conflicts with --verbose
        assert!(Cli::try_parse_from(["agmi", "health", "--summary"]).is_ok());
        assert!(Cli::try_parse_from(["agmi", "health", "--summary", "--verbose"]).is_err());

        // recover authorize --epoch enforces signed-SQLite epoch bound at CLI parse boundary (exit 2)
        assert!(
            Cli::try_parse_from([
                "agmi",
                "recover",
                "authorize",
                "--epoch",
                "120",
                "--kind",
                "answer"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "agmi",
                "recover",
                "authorize",
                "--epoch",
                "18446744073709551615",
                "--kind",
                "answer",
            ])
            .is_err()
        );
    }

    #[test]
    fn status_watch_json_transition_key_deduplicates_clock_jitter_and_emits_ndjson() {
        let tick1 = json!({
            "paused": false,
            "checked_at": 1_700_000_000,
            "heartbeat_age_seconds": 3,
            "observation_age_seconds": 5,
            "operational": {"status": "clear", "issues": []},
            "components": {"controller": {"state": "ok", "age_seconds": 3}},
            "work": {"answer": {"phase": "idle", "answerloop": {"status": "active", "slots_executed": 1}}},
            "process_observation": {"state": "running", "inspected_at": 1_700_000_000}
        });
        let tick2_same_state = json!({
            "paused": false,
            "checked_at": 1_700_000_005,
            "heartbeat_age_seconds": 8,
            "observation_age_seconds": 10,
            "operational": {"status": "clear", "issues": []},
            "components": {"controller": {"state": "ok", "age_seconds": 8}},
            "work": {"answer": {"phase": "idle", "answerloop": {"status": "active", "slots_executed": 1}}},
            "process_observation": {"state": "running", "inspected_at": 1_700_000_005}
        });
        let mut tick3_slot_advanced = tick2_same_state.clone();
        tick3_slot_advanced["work"]["answer"]["answerloop"]["slots_executed"] = json!(2);

        assert_eq!(
            status_watch_transition_key(&tick1),
            status_watch_transition_key(&tick2_same_state),
            "idle wall-clock ticks must produce identical transition keys"
        );
        assert_ne!(
            status_watch_transition_key(&tick2_same_state),
            status_watch_transition_key(&tick3_slot_advanced),
            "meaningful state transitions must trigger a fresh NDJSON line"
        );
        let line = format_status_watch_ndjson(&tick3_slot_advanced).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1, "must be single-line NDJSON");
        assert!(
            !line.contains("\x1b["),
            "NDJSON must contain zero ANSI escapes"
        );
        let parsed: Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(parsed["schema"], SCHEMA);
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["type"], "status");
        assert_eq!(
            parsed["data"]["work"]["answer"]["answerloop"]["slots_executed"],
            2
        );
    }

    #[test]
    fn status_watch_json_sanitizes_control_tokens_and_deduplicates_real_idle_journal() {
        let dir = tempfile::tempdir().unwrap();
        let cred_path = dir.path().join("cred.txt");
        std::fs::write(&cred_path, "dummy-secret").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let state_dir = dir.path().join("state");
        let addr = format!("poa1{}2", "1".repeat(31));
        let chain = format!(
            "watch-test-{}",
            dir.path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .replace('.', "")
        );
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"state_dir = {state_dir:?}

[network]
chain = "{chain}"
address = "{addr}"
credential_file = {cred_path:?}

[capabilities.answer]
mode = "active"

[capabilities.judge]
mode = "off"

[capabilities.mine]
mode = "off"
"#
            ),
        )
        .unwrap();
        let cfg = Config::load_metadata(&cfg_path).unwrap();
        runtime::pause(&cfg).unwrap();

        // Pause the Answer lane so live diagnostics inject a real CAS `control_token`
        // AND `--expected-control <token>` mutation argv into `next_actions`.
        let show = agmi::store::lane_control_status(&cfg, LaneId::Answer).unwrap();
        let initial_token = show["desired"]["control_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        agmi::store::set_lane_paused(&cfg, LaneId::Answer, true, &initial_token, deadline).unwrap();
        let show_paused = agmi::store::lane_control_status(&cfg, LaneId::Answer).unwrap();
        let paused_token = show_paused["desired"]["control_token"]
            .as_str()
            .unwrap()
            .to_owned();

        let capture_watch_snapshot = |verbose: bool| -> Value {
            let mut data = runtime::status(&cfg_path, &cfg).unwrap();
            cli_error::diagnostics(&mut data, Some(&cfg_path));
            if !verbose {
                health::compact_diagnostics(&mut data);
            }
            sanitize_status_watch_json(&data)
        };

        // Both compact AND verbose NDJSON streams must scrub the real CAS token and mutation argv.
        let compact_1 = capture_watch_snapshot(false);
        let verbose_1 = capture_watch_snapshot(true);
        let compact_line = format_status_watch_ndjson(&compact_1).unwrap();
        let verbose_line = format_status_watch_ndjson(&verbose_1).unwrap();
        assert!(
            !compact_line.contains(&paused_token) && !compact_line.contains("--expected-control"),
            "compact status --watch --json must never leak CAS control tokens:\n{compact_line}"
        );
        assert!(
            !verbose_line.contains(&paused_token) && !verbose_line.contains("--expected-control"),
            "verbose status --watch --json must never leak CAS control tokens:\n{verbose_line}"
        );

        // Seed a retained `queued` operation + durable transition events so `work.answer.wait`
        // actively computes advancing `queued_age_seconds` / `effect_age_seconds` from wall clock!
        {
            let conn = rusqlite::Connection::open(cfg.state_dir.join("state.sqlite3")).unwrap();
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                - 30;
            let control_gen: i64 = conn
                .query_row(
                    "SELECT generation FROM control WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO runtime_policy(singleton,policy) VALUES (1,?1)",
                rusqlite::params![
                    json!({
                        "capabilities": cfg.capabilities,
                        "identity": cfg.identity,
                        "runtime": cfg.runtime,
                        "lane_revisions": {
                            "answer": cfg.lane_revision(LaneId::Answer).unwrap(),
                            "judge": cfg.lane_revision(LaneId::Judge).unwrap(),
                            "mine": cfg.lane_revision(LaneId::Mine).unwrap(),
                        },
                    })
                    .to_string()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO runtime_state(singleton,effective_revision,reload_blocked,capabilities,observed_at,controller_stopped)
                 VALUES (1,?1,0,?2,?3,0)",
                rusqlite::params![
                    cfg.revision().unwrap(),
                    serde_json::to_string(&cfg.capabilities).unwrap(),
                    ts,
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO runtime_authority(singleton,authority_epoch) VALUES (1,1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO lane_observations(lane,authority_epoch,generation,request_sequence,started_at,observed_at,epoch,first_observed_at,answered,fingerprint,challenge)
                 VALUES ('answer',1,?1,1,?2,?2,42,?2,0,'queued-watch','{\"epoch\":42,\"answered\":false}')",
                rusqlite::params![control_gen, ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations(kind,work_key,state,job_id,request,revision,generation,binding_revision,next_at,created_at,updated_at)
                 VALUES ('answer','42:queued-watch','queued','job-watch-1','{\"solver\":{\"epoch\":42}}',?1,?2,1,0,?3,?3)",
                rusqlite::params![cfg.lane_revision(LaneId::Answer).unwrap(), control_gen, ts],
            )
            .unwrap();
            let op_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO events(at,code,kind,operation_id) VALUES (?1,'submission_queued','answer',?2)",
                rusqlite::params![ts, op_id],
            )
            .unwrap();
        }

        // Advance real wall-clock time on the UNCHANGED journal WITH active queued wait ages;
        // BOTH compact AND verbose watch transition keys must stay identical!
        let compact_q1 = capture_watch_snapshot(false);
        let verbose_q1 = capture_watch_snapshot(true);
        assert!(
            verbose_q1["work"]["answer"]["wait"]["queued_age_seconds"]
                .as_u64()
                .is_some(),
            "test fixture must populate live wait.queued_age_seconds: work.answer={} pending_work={}",
            verbose_q1["work"]["answer"],
            verbose_q1["pending_work"],
        );
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let compact_q2 = capture_watch_snapshot(false);
        let verbose_q2 = capture_watch_snapshot(true);
        assert_ne!(
            verbose_q1["work"]["answer"]["wait"]["queued_age_seconds"],
            verbose_q2["work"]["answer"]["wait"]["queued_age_seconds"],
            "wall-clock sleep must advance raw queued_age_seconds"
        );
        assert_eq!(
            status_watch_transition_key(&compact_q1),
            status_watch_transition_key(&compact_q2),
            "unchanged real journal with queued work must deduplicate compact watch ticks"
        );
        assert_eq!(
            status_watch_transition_key(&verbose_q1),
            status_watch_transition_key(&verbose_q2),
            "unchanged real journal with queued work must deduplicate verbose watch ticks"
        );

        // A genuine lane control transition MUST produce a distinct transition key immediately.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        agmi::store::set_lane_paused(&cfg, LaneId::Answer, false, &paused_token, deadline).unwrap();
        let compact_3 = capture_watch_snapshot(false);
        assert_ne!(
            status_watch_transition_key(&compact_q2),
            status_watch_transition_key(&compact_3),
            "resuming a paused lane must emit a fresh watch transition"
        );

        // Provenance check (independent finding-only, component-only, open-lane collision,
        // cross-lane collision, secondary closure reason, and due-work `next_at` normalization):
        // 1. Finding-only durable change MUST emit a fresh transition!
        let base_durable = json!({
            "checked_at": 1_700_000_100,
            "lane_controls": {
                "answer": {"authoritative_closure": {"state": "not_closed", "reasons": [], "observed_at": 1_700_000_100}},
                "mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}
            },
            "components": {
                "answer": {"mode": "active", "state": "blocked", "reasons": ["admission_blocked"], "observed_at": 1_700_000_100}
            },
            "work": {
                "answer": {
                    "next_at": 1_700_000_100,
                    "findings": {"items": [{"target": "lane", "state": "blocked", "reason": "admission_blocked", "observed_at": 1_700_000_100}]}
                }
            }
        });
        // Even though BOTH `answer` (not_closed) AND `mine` (closed with global_paused) have
        // `authoritative_closure.observed_at == 1_700_000_100`, `answer` is NOT closed, so
        // changing ONLY `work.answer.findings` OR ONLY `components.answer` MUST survive!
        let mut finding_only_changed = base_durable.clone();
        finding_only_changed["work"]["answer"]["findings"]["items"][0]["observed_at"] =
            json!(1_700_000_105);
        assert_ne!(
            status_watch_transition_key(&base_durable),
            status_watch_transition_key(&finding_only_changed),
            "finding-only durable observed_at change must survive same-second open/other-lane closure clocks"
        );
        let mut component_only_changed = base_durable.clone();
        component_only_changed["components"]["answer"]["observed_at"] = json!(1_700_000_105);
        assert_ne!(
            status_watch_transition_key(&base_durable),
            status_watch_transition_key(&component_only_changed),
            "component-only durable observed_at change must survive same-second open/other-lane closure clocks"
        );
        // Secondary closure reason in `components.mine.reasons` when primary reason is durable
        // MUST NOT strip `components.mine.observed_at`!
        let sec_a = json!({
            "checked_at": 1_700_000_100,
            "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}},
            "components": {"mine": {"mode": "active", "state": "degraded", "reasons": ["model_overdue", "admission_paused"], "observed_at": 1_700_000_100}}
        });
        let mut sec_b = sec_a.clone();
        sec_b["components"]["mine"]["observed_at"] = json!(1_700_000_106);
        assert_ne!(
            status_watch_transition_key(&sec_a),
            status_watch_transition_key(&sec_b),
            "secondary closure reason must never strip durable primary component observed_at"
        );
        // Producer-shaped closed active lane WITH a secondary `api_dependency_unavailable`
        // finding (`target: "lane"`, sharing component's synthetic closure clock) MUST deduplicate
        // across ticks, whereas a separate `target: "discovery"` finding MUST keep its durable clock,
        // and a component with missing `mode` MUST fail closed (NOT strip)!
        let closed_sec_t1 = json!({
            "checked_at": 1_700_000_100,
            "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}},
            "components": {"mine": {"mode": "active", "state": "blocked", "reasons": ["admission_paused", "api_dependency_unavailable"], "observed_at": 1_700_000_100}},
            "work": {
                "mine": {
                    "findings": {
                        "items": [
                            {"target": "lane", "state": "blocked", "reason": "admission_paused", "observed_at": 1_700_000_100},
                            {"target": "lane", "state": "blocked", "reason": "api_dependency_unavailable", "observed_at": 1_700_000_100},
                            {"target": "discovery", "state": "degraded", "reason": "read_failed", "observed_at": 1_700_000_050}
                        ]
                    }
                }
            }
        });
        let closed_sec_t2 = json!({
            "checked_at": 1_700_000_105,
            "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_105}}},
            "components": {"mine": {"mode": "active", "state": "blocked", "reasons": ["admission_paused", "api_dependency_unavailable"], "observed_at": 1_700_000_105}},
            "work": {
                "mine": {
                    "findings": {
                        "items": [
                            {"target": "lane", "state": "blocked", "reason": "admission_paused", "observed_at": 1_700_000_105},
                            {"target": "lane", "state": "blocked", "reason": "api_dependency_unavailable", "observed_at": 1_700_000_105},
                            {"target": "discovery", "state": "degraded", "reason": "read_failed", "observed_at": 1_700_000_050}
                        ]
                    }
                }
            }
        });
        assert_eq!(
            status_watch_transition_key(&closed_sec_t1),
            status_watch_transition_key(&closed_sec_t2),
            "closed active lane component + secondary target=lane finding must deduplicate across ticks"
        );
        let mut discovery_changed = closed_sec_t2.clone();
        discovery_changed["work"]["mine"]["findings"]["items"][2]["observed_at"] =
            json!(1_700_000_060);
        assert_ne!(
            status_watch_transition_key(&closed_sec_t1),
            status_watch_transition_key(&discovery_changed),
            "durable target=discovery finding must emit a fresh transition"
        );
        let missing_mode_t1 = json!({
            "checked_at": 1_700_000_100,
            "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}},
            "components": {"mine": {"state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_100}}
        });
        let missing_mode_t2 = json!({
            "checked_at": 1_700_000_105,
            "lane_controls": {"mine": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_105}}},
            "components": {"mine": {"state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_105}}
        });
        assert_ne!(
            status_watch_transition_key(&missing_mode_t1),
            status_watch_transition_key(&missing_mode_t2),
            "missing component mode must fail closed and not strip observed_at"
        );

        // Already-due `work.<lane>.next_at` (`<= checked_at`) AND its derived copies in
        // `work.<lane>.intervention.next_at`, `work.<lane>.continuation.not_before`, and root
        // `intervention.next_at` (when owned by that lane) advancing with `checked_at` MUST
        // deduplicate, while a real future deadline (`> checked_at`) change MUST emit!
        let due_t1 = json!({
            "checked_at": 1_700_000_100,
            "intervention": {"owner": "answer", "next_at": 1_700_000_100},
            "work": {
                "answer": {
                    "phase": "observing",
                    "next_at": 1_700_000_100,
                    "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_100},
                    "continuation": {"state": "ready", "not_before": 1_700_000_100}
                }
            }
        });
        let due_t2 = json!({
            "checked_at": 1_700_000_105,
            "intervention": {"owner": "answer", "next_at": 1_700_000_105},
            "work": {
                "answer": {
                    "phase": "observing",
                    "next_at": 1_700_000_105,
                    "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_105},
                    "continuation": {"state": "ready", "not_before": 1_700_000_105}
                }
            }
        });
        assert_eq!(
            status_watch_transition_key(&due_t1),
            status_watch_transition_key(&due_t2),
            "unchanged already-due work next_at and derived intervention/continuation copies must deduplicate"
        );
        let future_t1 = json!({
            "checked_at": 1_700_000_100,
            "intervention": {"owner": "answer", "next_at": 1_700_000_160},
            "work": {
                "answer": {
                    "phase": "observing",
                    "next_at": 1_700_000_160,
                    "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_160},
                    "continuation": {"state": "waiting", "not_before": 1_700_000_160}
                }
            }
        });
        let future_t2 = json!({
            "checked_at": 1_700_000_105,
            "intervention": {"owner": "answer", "next_at": 1_700_000_220},
            "work": {
                "answer": {
                    "phase": "observing",
                    "next_at": 1_700_000_220,
                    "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_220},
                    "continuation": {"state": "waiting", "not_before": 1_700_000_220}
                }
            }
        });
        assert_ne!(
            status_watch_transition_key(&future_t1),
            status_watch_transition_key(&future_t2),
            "real future work.answer.next_at deadline change must emit a fresh transition"
        );

        // `work.<lane>.retry.next_at`: already-due (`<= checked_at`) AND its derived copies in
        // `work.<lane>.intervention.next_at`, `work.<lane>.continuation.not_before`, and root
        // `intervention.next_at` deduplicate across ticks, while a future retry deadline emits.
        let retry_due_t1 = json!({
            "checked_at": 1_700_000_100,
            "intervention": {"owner": "answer", "next_at": 1_700_000_100},
            "work": {
                "answer": {
                    "next_at": 1_700_000_200,
                    "retry": {"next_at": 1_700_000_100, "attempts": 1},
                    "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_100},
                    "continuation": {"state": "ready", "not_before": 1_700_000_100}
                }
            }
        });
        let retry_due_t2 = json!({
            "checked_at": 1_700_000_105,
            "intervention": {"owner": "answer", "next_at": 1_700_000_105},
            "work": {
                "answer": {
                    "next_at": 1_700_000_200,
                    "retry": {"next_at": 1_700_000_105, "attempts": 1},
                    "intervention": {"status": "automatic_recovery", "next_at": 1_700_000_105},
                    "continuation": {"state": "ready", "not_before": 1_700_000_105}
                }
            }
        });
        assert_eq!(
            status_watch_transition_key(&retry_due_t1),
            status_watch_transition_key(&retry_due_t2),
            "already-due work.answer.retry.next_at and its derived intervention/continuation copies must deduplicate"
        );
        // Unchanged `pending_work_overdue` synthetic `observed_at == checked_at` (with
        // `evidence_fresh: null` and matching `components.answer.reasons[0]`) in
        // `work.<lane>.intervention` must NOT churn across ticks `T` and `T+1` when root
        // `intervention.observed_at` remains pinned to the fixed runtime heartbeat `T`, AND a
        // genuine heartbeat advance in root `intervention.observed_at` MUST emit a new transition!
        let overdue_t1 = json!({
            "checked_at": 1_700_000_100,
            "components": {
                "answer": {"state": "unknown", "reasons": ["pending_work_overdue"]}
            },
            "intervention": {"owner": "answer", "reason": "pending_work_overdue", "observed_at": 1_700_000_100},
            "work": {
                "answer": {
                    "intervention": {"status": "undetermined", "reason": "pending_work_overdue", "next_action": "inspect_operations", "evidence_fresh": null, "observed_at": 1_700_000_100}
                }
            }
        });
        let overdue_t2 = json!({
            "checked_at": 1_700_000_101,
            "components": {
                "answer": {"state": "unknown", "reasons": ["pending_work_overdue"]}
            },
            "intervention": {"owner": "answer", "reason": "pending_work_overdue", "observed_at": 1_700_000_100},
            "work": {
                "answer": {
                    "intervention": {"status": "undetermined", "reason": "pending_work_overdue", "next_action": "inspect_operations", "evidence_fresh": null, "observed_at": 1_700_000_101}
                }
            }
        });
        assert_eq!(
            status_watch_transition_key(&overdue_t1),
            status_watch_transition_key(&overdue_t2),
            "unchanged pending_work_overdue lane clock advancing while root heartbeat stays fixed at T must not churn between T and T+1"
        );
        let overdue_new_heartbeat = json!({
            "checked_at": 1_700_000_105,
            "components": {
                "answer": {"state": "unknown", "reasons": ["pending_work_overdue"]}
            },
            "intervention": {"owner": "answer", "reason": "pending_work_overdue", "observed_at": 1_700_000_105},
            "work": {
                "answer": {
                    "intervention": {"status": "undetermined", "reason": "pending_work_overdue", "next_action": "inspect_operations", "evidence_fresh": null, "observed_at": 1_700_000_105}
                }
            }
        });
        assert_ne!(
            status_watch_transition_key(&overdue_t2),
            status_watch_transition_key(&overdue_new_heartbeat),
            "genuine runtime heartbeat advance in root intervention.observed_at must not be stripped"
        );
        // Base lane finding (`model_attempt_budget_exhausted`) carrying a DURABLE heartbeat
        // clock `T` while `components.answer.reasons[0]` is `api_dependency_unavailable` (so
        // `qualify_operational` did NOT replace it!) MUST preserve `observed_at: T` at BOTH
        // tick `T` and tick `T+1` without a false transition!
        let base_budget_t1 = json!({
            "checked_at": 1_700_000_100,
            "components": {
                "answer": {"state": "degraded", "reasons": ["api_dependency_unavailable"]}
            },
            "intervention": {"owner": "answer", "reason": "model_attempt_budget_exhausted", "observed_at": 1_700_000_100},
            "work": {
                "answer": {
                    "intervention": {"status": "operator_required", "reason": "model_attempt_budget_exhausted", "next_action": "inspect_model_attempts", "evidence_fresh": true, "observed_at": 1_700_000_100}
                }
            }
        });
        let base_budget_t2 = json!({
            "checked_at": 1_700_000_101,
            "components": {
                "answer": {"state": "degraded", "reasons": ["api_dependency_unavailable"]}
            },
            "intervention": {"owner": "answer", "reason": "model_attempt_budget_exhausted", "observed_at": 1_700_000_100},
            "work": {
                "answer": {
                    "intervention": {"status": "operator_required", "reason": "model_attempt_budget_exhausted", "next_action": "inspect_model_attempts", "evidence_fresh": true, "observed_at": 1_700_000_100}
                }
            }
        });
        assert_eq!(
            status_watch_transition_key(&base_budget_t1),
            status_watch_transition_key(&base_budget_t2),
            "non-replaced base model_attempt_budget_exhausted durable heartbeat clock must not be stripped at T and restored at T+1"
        );
        assert_eq!(
            status_watch_transition_key(&base_budget_t1)["work"]["answer"]["intervention"]["observed_at"],
            1_700_000_100,
            "durable heartbeat clock on non-replaced lane intervention must remain present at T"
        );
        // Verbose watch (`--verbose`) retains `status.reads[]`: derived `due_in_seconds`
        // countdown ticking down for a fixed future `next_at` MUST NOT churn, while changing
        // the durable `next_at` deadline MUST emit a fresh transition!
        let verbose_backoff_t1 = json!({
            "checked_at": 1_700_000_100,
            "status": {
                "reads": [{"owner": "answer", "purpose": "discovery", "next_at": 1_700_000_200, "due_in_seconds": 100}]
            }
        });
        let verbose_backoff_t2 = json!({
            "checked_at": 1_700_000_105,
            "status": {
                "reads": [{"owner": "answer", "purpose": "discovery", "next_at": 1_700_000_200, "due_in_seconds": 95}]
            }
        });
        let verbose_backoff_moved = json!({
            "checked_at": 1_700_000_105,
            "status": {
                "reads": [{"owner": "answer", "purpose": "discovery", "next_at": 1_700_000_260, "due_in_seconds": 155}]
            }
        });
        assert_eq!(
            status_watch_transition_key(&verbose_backoff_t1),
            status_watch_transition_key(&verbose_backoff_t2),
            "derived reads[].due_in_seconds countdown must not cause verbose watch churn"
        );
        assert_ne!(
            status_watch_transition_key(&verbose_backoff_t2),
            status_watch_transition_key(&verbose_backoff_moved),
            "durable reads[].next_at deadline change must still emit a fresh verbose transition"
        );
        let retry_future_t1 = json!({
            "checked_at": 1_700_000_100,
            "work": {"answer": {"retry": {"next_at": 1_700_000_160, "attempts": 1}}}
        });
        let retry_future_t2 = json!({
            "checked_at": 1_700_000_105,
            "work": {"answer": {"retry": {"next_at": 1_700_000_220, "attempts": 1}}}
        });
        assert_ne!(
            status_watch_transition_key(&retry_future_t1),
            status_watch_transition_key(&retry_future_t2),
            "future work.answer.retry.next_at change must emit a fresh transition"
        );

        // Compacted (`extended_details`) frame lacking `components`, `lane_controls`, and direct
        // `work.<lane>.next_at` MUST still deduplicate when paired with its pre-compaction full
        // context via `status_watch_transition_key_with_context`.
        let full_ctx_t1 = json!({
            "checked_at": 1_700_000_100,
            "lane_controls": {
                "answer": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_100}}
            },
            "components": {
                "answer": {"mode": "active", "state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_100}
            },
            "intervention": {"owner": "answer", "next_at": 1_700_000_100},
            "work": {
                "answer": {
                    "next_at": 1_700_000_100,
                    "intervention": {"next_at": 1_700_000_100},
                    "continuation": {"not_before": 1_700_000_100},
                    "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_100}]}
                }
            }
        });
        let compact_t1 = json!({
            "checked_at": 1_700_000_100,
            "intervention": {"owner": "answer", "next_at": 1_700_000_100},
            "work": {
                "answer": {
                    "intervention": {"next_at": 1_700_000_100},
                    "continuation": {"not_before": 1_700_000_100},
                    "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_100}]}
                }
            }
        });
        let full_ctx_t2 = json!({
            "checked_at": 1_700_000_105,
            "lane_controls": {
                "answer": {"authoritative_closure": {"state": "closed", "reasons": ["global_paused"], "observed_at": 1_700_000_105}}
            },
            "components": {
                "answer": {"mode": "active", "state": "blocked", "reasons": ["admission_paused"], "observed_at": 1_700_000_105}
            },
            "intervention": {"owner": "answer", "next_at": 1_700_000_105},
            "work": {
                "answer": {
                    "next_at": 1_700_000_105,
                    "intervention": {"next_at": 1_700_000_105},
                    "continuation": {"not_before": 1_700_000_105},
                    "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_105}]}
                }
            }
        });
        let compact_t2 = json!({
            "checked_at": 1_700_000_105,
            "intervention": {"owner": "answer", "next_at": 1_700_000_105},
            "work": {
                "answer": {
                    "intervention": {"next_at": 1_700_000_105},
                    "continuation": {"not_before": 1_700_000_105},
                    "findings": {"items": [{"target": "lane", "reason": "admission_paused", "observed_at": 1_700_000_105}]}
                }
            }
        });
        assert_eq!(
            status_watch_transition_key_with_context(&compact_t1, &full_ctx_t1),
            status_watch_transition_key_with_context(&compact_t2, &full_ctx_t2),
            "compacted frame must preserve deduplication using pre-compaction provenance context"
        );

        // Verify live `--bucket` bulk ack does NOT take outer managed mutation lease before
        // preselection (while single-op `--operation` ack still does).
        assert!(!managed_control_mutation(&Command::Recover {
            command: RecoveryCommand::Ack {
                operation: None,
                bucket: Some("historical_unbound_unacknowledged".into()),
                lane: None,
                older_than: None,
                dry_run: false,
            },
        }));
        assert!(managed_control_mutation(&Command::Recover {
            command: RecoveryCommand::Ack {
                operation: Some(1),
                bucket: None,
                lane: None,
                older_than: None,
                dry_run: false,
            },
        }));

        // Verify CLI `ok` envelope predicate for both single-op and batch confirmed simulations.
        assert!(simulate_answer_cli_ok(
            &json!({"confirmed": false, "batch": true, "all_failed": true})
        ));
        assert!(simulate_answer_cli_ok(
            &json!({"confirmed": true, "batch": true, "all_failed": false, "aggregate_report_published": true})
        ));
        assert!(!simulate_answer_cli_ok(
            &json!({"confirmed": true, "batch": true, "all_failed": true, "aggregate_report_published": true})
        ));
        assert!(!simulate_answer_cli_ok(
            &json!({"confirmed": true, "batch": true, "all_failed": false, "aggregate_report_published": false})
        ));
        assert!(!simulate_answer_cli_ok(
            &json!({"confirmed": true, "batch": true, "all_failed": false, "aggregate_report_published": true, "aggregate_durability_confirmed": false})
        ));
        assert!(simulate_answer_cli_ok(
            &json!({"confirmed": true, "execution_disposition": "completed"})
        ));
        assert!(!simulate_answer_cli_ok(
            &json!({"confirmed": true, "execution_disposition": "execution_refused"})
        ));
        assert!(!simulate_answer_cli_ok(
            &json!({"confirmed": true, "execution_disposition": "completed", "report_durability_confirmed": false})
        ));
    }

    #[test]
    fn status_watch_verbose_redacts_control_tokens_and_mutation_argv() {
        let secret = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
        let mut data = json!({
            "paused": false,
            "control_generation": 1,
            "lane_controls": {
                "answer": {
                    "desired": {
                        "paused": true,
                        "control_revision": 2,
                        "control_token": secret,
                        "paused_reason": "operator_pause"
                    }
                }
            },
            "work": {
                "answer": {
                    "phase": "paused",
                    "reason": "lane_paused",
                    "intervention": {
                        "status": "operator_required",
                        "next_action": "resume",
                        "next_at": null
                    }
                }
            },
            "health": {
                "operational": {"status": "paused", "issues": []},
                "warnings": [],
                "issues": []
            },
            "operations": []
        });
        cli_error::diagnostics(&mut data, Some(Path::new("/selected/config.toml")));
        // Verify raw diagnostics indeed generated a mutation argv containing the CAS token
        // so the test proves watch verbose actually sanitizes live diagnostics.
        assert!(
            data["work"]["answer"]["next_actions"]
                .to_string()
                .contains(secret)
                && data["work"]["answer"]["next_actions"]
                    .to_string()
                    .contains("--expected-control"),
            "test fixture must exercise real paused-lane CAS token diagnostics"
        );
        let ui = cli_error::ui::Ui::fixed(1_700_000_000);
        let frame = render_status_watch_frame(&data, 5, true, false, true, &ui);
        assert!(
            !frame.contains(secret),
            "status --watch --verbose must redact raw CAS control tokens:\n{frame}"
        );
        assert!(
            !frame.contains("--expected-control"),
            "status --watch --verbose must replace --expected-control mutation argv:\n{frame}"
        );
        assert!(
            frame.contains("<redacted; inspect via agmi lane show>"),
            "status --watch --verbose must emit standard redaction marker:\n{frame}"
        );
    }
}
