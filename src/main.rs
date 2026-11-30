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
        after_help = "EXAMPLES\n  agmi update --check\n  agmi update\n  agmi update --repair\n  agmi update --dry-run\n  agmi update --binary /path/to/agmi --sha256 <trusted-digest>\n  agmi update --proposal proposal.json\n  agmi update --release r-<selected-sha256> --proposal request.json --expected-token <token>\n\nDefault source: published stable releases from tomismeta/agmi, never main.\nChecks/dry runs never execute incoming code or assess operational compatibility.\n--check works without configuration or a journal and writes only passive release\nmetadata to the private user cache. It never activates, repairs or converts.\nPlain update stops cleanly when needed, performs supported policy-preserving\nconversion, verifies local structure and restores prior service/timer/boot/pause\nintent. Previously stopped or paused participation is never turned on by default.\nIncomplete work stays pinned to its verified target; rerun update to reconcile it.\nMissing policy choices, changed/unproven risk or initial authority adoption need\nexplicit private proposal/token approval, never invented defaults. --proposal\nFILE|- reads private JSON (64 KiB maximum); only explicit '-' reads stdin.\nUse --json and private output files when a decision returns a private preview.\n--migrate explicitly requests conservative stopped, boot-disabled maintenance;\nit is not needed for ordinary upgrades and does not resume participation.\nChanged revisions may invalidate stale grants/captures, never reset accounting.\nPublished 0.1.0 lacks latest discovery; 0.1.1 cannot discover a newer journal format.\nThese frozen clients need a one-time trusted new executable invoked directly.\n--repair authorizes only guarded refusal recovery, not abandonment or replay.\nManaged updates use the default configuration. Remote outages are separate from\ninstallation success. No force, automatic risk approval or older-journal rollback."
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
    },
    /// Explicit user-systemd controls; never change participation pause.
    Service {
        #[arg(value_parser = ["status", "start", "stop", "restart", "enable", "disable"])]
        action: String,
        #[arg(long)]
        dry_run: bool,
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
        after_help = "Local snapshot only; no network or model calls. Exit zero means the snapshot was\nread successfully, not that participation is healthy; use health for that check.\nOperational health and retained risk are separate. Historical unknowns do not fail\nan open fresh-work path; actual blockers and unavailable current evidence still do.\nCurrent actions precede background reconciliation. --verbose shows retained detail."
    )]
    Status {
        /// Include complete retained diagnostic evidence.
        #[arg(long)]
        verbose: bool,
    },
    /// Diagnose unattended progress; optionally apply guarded local evidence repairs.
    #[command(
        after_help = "EXAMPLES\n  agmi doctor\n  agmi --json doctor\n  agmi doctor --repair\n\nRead-only by default. Exit zero means an unattended path exists and repair did not\nfail; it is not a healthy or settled outcome. Inspect operational health separately.\n--repair authorizes only evidence-proven refusal recovery and eligible legacy\nidentity normalization. It never clears blanket unknowns, replays uncertain work,\nverifies identity, replaces credentials, raises budgets or changes retry deadlines.\nCurrent blockers take precedence over background reconciliation. Automatic recovery\nis a retained path, not a promise that old outcomes will ever resolve."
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
    Reads,
    /// Inspect sanitized durable operations without exposing bearer IDs or payloads.
    Operations {
        #[command(subcommand)]
        command: OperationsCommand,
    },
    /// Inspect local epoch evidence; fetch public reports only with --refresh.
    Epoch {
        #[arg(long, required_unless_present = "close_epoch")]
        work_epoch: Option<u64>,
        #[arg(long, required_unless_present = "work_epoch")]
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
        after_help = "Local checks for controller, answer, judge and mine; no network or model calls.\nExit zero means operationally clear under the selected checks, not remote finality.\nRetained unknowns and accepted work awaiting finality can require risk attention\nwhile healthy remains true, under finite or unbounded policy. Actual capacity or\nsame-work blockers, overdue local execution and unavailable current evidence still\nfail the check. Fresh complete empty judging inventory is healthy idle; stale or\npartial inventory is not proof of no work. Unknown outcomes never authorize replay.\n--verbose shows full evidence; model failures describe native completion, not receipt errors."
    )]
    Health {
        /// Include complete retained diagnostic evidence.
        #[arg(long)]
        verbose: bool,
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
    /// Simulate AnswerLoop against a recorded historical answer operation (read-only journal, zero submissions).
    Answer {
        /// Historical answer operation ID to reconstruct from the local journal.
        #[arg(long)]
        operation: i64,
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
        /// Override Sharpen guidance file (bounded regular UTF-8 file <= 16 KiB).
        #[arg(long)]
        sharpen_guidance_file: Option<PathBuf>,
        /// Override Select guidance file (bounded regular UTF-8 file <= 16 KiB).
        #[arg(long)]
        select_guidance_file: Option<PathBuf>,
        /// Start fresh (blind to submitted answer) or refine the historically submitted answer.
        #[arg(long, default_value = "fresh", value_parser = ["fresh", "submitted"])]
        start_from: String,
        /// Optional private output path for the simulation report JSON (default: <state_dir>/simulations/<run_id>.json).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Authorize local model calls for this simulation (never submits to MinePOA or mutates state.sqlite3).
        #[arg(long)]
        confirm: bool,
    },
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
        #[arg(long)]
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
enum OperationsCommand {
    /// Newest-first stable pagination; next_before continues the filtered list.
    List {
        #[arg(long, value_parser = lane_parser())]
        kind: Option<String>,
        #[arg(long)]
        state: Option<String>,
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

fn initialize(path: &Path) -> Result<Value> {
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
    let text = toml::to_string_pretty(&Config::for_onboarding())?;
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
    let mut value = json!({"commands":[
        {"name":"identity create","network_reads":"only with --confirm","network_writes":"only with --confirm; at most one registration POST per durable attempt","model_calls":false,"local_writes":"only with --confirm","confirmation_flag":"--confirm","purpose":"without --confirm: nonmutating plan; explicit bounded hosted identity creation; never starts, initializes or resumes participation"},
        {"name":"identity status","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"local sanitized registration evidence and safe next actions; never retries registration"},
        {"name":"identity resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --confirm","confirmation_flag":"--confirm","purpose":"nonmutating plan or explicit local-only publication from retained successful registration evidence; never repeats proof work or registration"},
        {"name":"init","network_reads":true,"network_writes":false,"local_writes":"unless --dry-run","purpose":"existing hosted identity only; hidden prompt by default, or --account with --api-key-file or --key-stdin; never registers or resumes"},
        {"name":"credentials rotate","network_reads":true,"network_writes":false,"local_writes":"credential only unless --dry-run","purpose":"requires initialized, paused, stopped account; verifies replacement identity; file/stdin/hidden prompt"},
        {"name":"install","network_reads":false,"network_writes":false,"local_writes":"unless --dry-run","purpose":"--binary local-path --sha256 trusted-digest; fresh install selects stopped; --stage-only only publishes; --migration-only permits supported older journal formats to current, disables boot activation, stays stopped and never converts state"},
        {"name":"update","network_reads":"latest stable metadata/assets unless explicit local source","network_writes":false,"model_calls":false,"local_writes":"unless --dry-run; --check writes only passive user-cache evidence","confirmation_flag":"--repair for guarded recovery; --migrate for stopped migration maintenance","private_output":"canonical preview only for explicitly requested migration preparation","purpose":"ordinary compatible update preserves configuration, guidance, credentials, pause/generation and runtime intent, then doctor; --check works without configuration/journal and never activates; --migrate disables boot activation, stops and may pause, prepares private conversion approval or completes exact marker-only conversion, never resumes participation; --expected-token requires --release; --proposal FILE|- is private JSON, never argv JSON; --migration-only is stopped bootstrap without conversion"},
        {"name":"service","network_reads":false,"network_writes":false,"local_writes":"unless status or --dry-run","purpose":"status/start/stop/restart/enable/disable; does not resume participation"},
        {"name":"run","network_reads":true,"model_calls":"active capabilities only","network_writes":"active capabilities and resumed state only","local_writes":true},
        {"name":"status","network_reads":false,"network_writes":false,"purpose":"local operational state, current blockers and separate retained risk; success means snapshot read, not healthy"},
        {"name":"reads","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized read progress, failure categories and retry deadlines"},
        {"name":"health","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"local operational health for core and each lane; retained risk alone does not fail health; unhealthy exits nonzero; --managed-exit distinguishes a proven timed admission wait (3)"},
        {"name":"doctor","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"only with --repair","confirmation_flag":"--repair","purpose":"local unattended/intervention diagnosis; --repair orchestrates existing guarded refusal recovery, preserving runtime intent; a restored runtime may resume its configured network/model work"},
        {"name":"config init","network_writes":false,"local_writes":true},
        {"name":"config show","network_writes":false,"local_writes":false},
        {"name":"config check","network_writes":false,"local_writes":false,"purpose":"validate saved configuration and guidance; file_revision is the edit token, effective_revision includes guidance and is not an observation of the running controller"},
        {"name":"config state-path","network_writes":false,"local_writes":false,"purpose":"plain absolute state path without opening journal"},
        {"name":"config schema","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"setting types, defaults and immutable boundaries; no config required"},
        {"name":"config apply","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","purpose":"nested JSON merge patch on stdin; --expected-revision from config check.file_revision or config show.file_revision"},
        {"name":"config migrate preview","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"JSON proposal on stdin; explicit per-lane caps/candidate for legacy sources, or {} for unchanged current-shape config with format-3 or format-4 journal; requires stopped durable global pause; snapshot token binds target_journal_format","target_journal_format":agmi::journal::CURRENT_JOURNAL_FORMAT},
        {"name":"config migrate apply","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"private_output":true,"purpose":"preview request JSON on stdin; --expected-token and, when required, matching --accept-risk-change token; converts only the token-bound target while stopped and remains paused"},
        {"name":"config migrate resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"--state-dir and --expected-token; finishes only the exact sealed target; recognized historical target-3/4 seals return further_migration_required=true and require separate current-format preview/apply; never resumes participation or retargets evidence"},
        {"name":"config migrate status","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"--state-dir; recovery_supported, recovery_prerequisite and preserved history without loading conflicting configuration"},
        {"name":"config migrate export","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"--state-dir and --expected-token; privately export sealed inputs for explicit conflict recovery"},
        {"name":"guidance show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"private_output":true,"purpose":"--kind answer|judge --layer core|user (default user); private text and revision tokens"},
        {"name":"guidance set","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":"unless --dry-run","private_output":true,"purpose":"UTF-8 stdin; --kind, --layer core|user, --expected-config-revision and --expected-revision; missing means create-only"},
        {"name":"build-info","network_writes":false,"local_writes":false,"purpose":"compiled release identity; --manifest emits installer manifest verbatim"},
        {"name":"pause","network_writes":false,"local_writes":true},
        {"name":"resume","network_writes":false,"local_writes":true,"purpose":"authorize configured capabilities"},
        {"name":"lane show","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"<lane>; read desired.control_token, journal closure, sourced admission observation and dispatch uncertainty; control evidence, not health certification; use status or health for operational readiness"},
        {"name":"lane pause","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"<lane> --expected-control <control-token> [--wait-seconds 30]; commit local admission fence only; no cancellation, settlement or uncertainty erasure"},
        {"name":"lane resume","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"<lane> --expected-control <control-token> [--wait-seconds 30]; remove only lane pause override; no retry authority or proof of open admission"},
        {"name":"recover-model","network_writes":false,"local_writes":true,"purpose":"abandon local model preparation; requires stopped writer; retry policy and recorded execution exposure remain binding"},
        {"name":"recover inspect","network_reads":false,"network_writes":false,"local_writes":false,"purpose":"private captured operation and evidence; may contain payload/model text"},
        {"name":"recover adopt","network_reads":false,"network_writes":false,"local_writes":true,"purpose":"stopped-writer anchoring of compatible intact state; legacy schema conversion uses config migrate"},
        {"name":"recover resolve","network_reads":true,"network_writes":false,"local_writes":true,"purpose":"verify already-bound terminal evidence; --operation ID --refusal --dry-run is local-only and nonmutating; --refusal --apply TOKEN retires the reviewed refusal while stopped without network calls or replay"},
        {"name":"recover authorize","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"stopped-writer one-dispatch manual participation grant; --epoch N --kind answer|judge|mine"},
        {"name":"recover grants","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"paginated grant history; --limit N --before ID"},
        {"name":"recover revoke","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":true,"purpose":"stopped-writer revoke --grant ID without erasing grant history"},
        {"name":"operations list","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized paginated operation IDs, state, epoch, timing and linkage; --kind --state --before --limit"},
        {"name":"epoch","network_reads":"only with --refresh; --raw adds bounded raw close audit","network_writes":false,"model_calls":false,"local_writes":"private report cache only with --refresh","confirmation_flag":"--refresh","private_output":"only with --private","purpose":"--work-epoch and/or --close-epoch; sourced outcomes, pending-as-of-close, private captured mechanism history and node-reported account close reward; never settlement, strategy or replay authority"},
        {"name":"logs","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"sanitized local events; --follow streams retained tail then new IDs, stopping on retention gaps or journal replacement"},
        {"name":"completions","network_reads":false,"network_writes":false,"model_calls":false,"local_writes":false,"purpose":"print Bash, Zsh or Fish completions from command definitions; never installs shell files"},
        {"name":"agents","network_reads":false,"network_writes":false,"local_writes":false,"model_calls":false,"purpose":"independent desired answer/judge harness, model and guidance references; mine has no model route; not effective or native-reported evidence"},
        {"name":"simulate answer","network_reads":false,"network_writes":false,"model_calls":"only with --confirm","local_writes":"private report file only with --confirm","confirmation_flag":"--confirm","private_output":true,"purpose":"read-only historical AnswerLoop simulation against a recorded answer operation; never submits to MinePOA or mutates production state.sqlite3"},
        {"name":"commands","network_writes":false,"local_writes":false}
    ],"capabilities":LaneId::ALL,"lane_descriptors":agmi::capability::DESCRIPTORS,"modes":["active","read_only","off"],
        "participation_modes":["strict","participation_first","manual"],
        "lane_control":{"token_source":"lane show <lane>: desired.control_token","expected_flag":"--expected-control","wait_seconds":{"default":30,"minimum":1,"maximum":300,"scope":"acquisition_not_stalled_os_io"},"fence_scope":"local_admission","resume_proves_open":false,"config_save_is_fence":false},
        "fairness":{"policy":"served_in_round","eligibility_before_preference":true,"successful_opportunity_bound":2 * LaneId::COUNT - 1,"bound_scope":"continuously eligible lane; successful effect opportunities, not wall-clock time"},
        "limits":["Lane pause acknowledges a local admission fence; already-started native work and remote jobs may continue. Unsettled dispatch intent is reported, not repaired.","A timeout does not prove a submission failed.","Journal not_closed means only that pause controls do not close admission. Runtime observations may be stale or unknown; resume never fabricates open admission.","Hosted registration returns its API key once. Remote creation followed by a crash before durable private response capture can permanently lose the key; uncertain attempts are never automatically resubmitted."],
        "output_contract":{"json_schema":SCHEMA,"next_actions":"typed_actions_with_argv_not_shell",
            "raw_exception":"build-info --manifest is raw manifest text even with --json",
            "logs_follow":"with --json, one log_event envelope per event; retention gaps and journal replacement fail explicitly",
            "completions":"raw shell script without --json; normal envelope containing shell and script with --json",
            "state_path":"config state-path is plain text only without --json"}});
    for command in value["commands"]
        .as_array_mut()
        .expect("discovery commands")
    {
        command["authorization_required"] =
            json!(command["local_writes"] == true || command["local_writes"].is_string());
    }
    value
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
    let path = match config_path(cli) {
        Ok(path) => path,
        Err(_) if matches!(cli.command, Command::Health { .. }) => {
            return Ok(("health", health_prerequisite("config_location_unavailable")));
        }
        Err(_) if matches!(cli.command, Command::Doctor { .. }) => {
            let Command::Doctor { repair, .. } = cli.command else {
                unreachable!()
            };
            return Ok((
                "doctor",
                doctor_prerequisite("config_location_unavailable", repair),
            ));
        }
        Err(_) => {
            return Err(cli_error::BoundaryError(
                "config_location_unavailable",
                "Cannot locate configuration; select its path explicitly with --config.",
            )
            .into());
        }
    };
    let _managed_control = if matches!(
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
        return Ok(("config_init", initialize(&path)?));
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
                } => Ok((
                    "config_migrate_resume",
                    migration::resume(&path, state_dir, expected_token)?,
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
                admin::apply(&path, expected_revision, &administration_input()?, *dry_run)?,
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
                admin::guidance_set(
                    &path,
                    kind,
                    layer,
                    expected_config_revision,
                    expected_revision,
                    &administration_input()?,
                    *dry_run,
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
                let deadline = lane_deadline.expect("lane acquisition deadline");
                Ok((
                    if paused { "lane_pause" } else { "lane_resume" },
                    agmi::store::set_lane_paused(
                        &config,
                        work_kind(lane),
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
                    pitch_count,
                    max_sharpen_rounds,
                    model,
                    pitch_model,
                    sharpen_model,
                    select_model,
                    rubric_file,
                    sharpen_guidance_file,
                    select_guidance_file,
                    start_from,
                    output,
                    confirm,
                },
        } => Ok((
            "simulate_answer",
            agmi::simulate::simulate_answer(
                &path,
                &config,
                &agmi::simulate::SimulateAnswerOptions {
                    operation_id: *operation,
                    pitch_count: *pitch_count,
                    max_sharpen_rounds: *max_sharpen_rounds,
                    model: model.clone(),
                    pitch_model: pitch_model.clone(),
                    sharpen_model: sharpen_model.clone(),
                    select_model: select_model.clone(),
                    rubric_file: rubric_file.clone(),
                    sharpen_guidance_file: sharpen_guidance_file.clone(),
                    select_guidance_file: select_guidance_file.clone(),
                    start_from: agmi::simulate::StartFrom::parse(start_from)?,
                    output: output.clone(),
                    confirm: *confirm,
                },
            )
            .await?,
        )),
        Command::Operations {
            command:
                OperationsCommand::List {
                    kind,
                    state,
                    before,
                    limit,
                },
        } => Ok((
            "operations_list",
            runtime::operations_list(
                &config,
                kind.as_deref().map(work_kind),
                state.as_deref(),
                *before,
                usize::from(*limit),
            )?,
        )),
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
                runtime::recovery_adopt(&config)?;
                Ok((
                    "recovery_adopt",
                    json!({"schema":2,"uncertainty_preserved":true}),
                ))
            }
            RecoveryCommand::Authorize { epoch, kind } => Ok((
                "recovery_authorize",
                runtime::recovery_authorize(&config, *epoch, work_kind(kind))?,
            )),
            RecoveryCommand::Grants { before, limit } => Ok((
                "recovery_grants",
                runtime::recovery_grants(&config, *before, usize::from(*limit))?,
            )),
            RecoveryCommand::Revoke { grant } => Ok((
                "recovery_revoke",
                runtime::recovery_revoke(&config, *grant)?,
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
                    agmi::store::recovery_refusal(&path, *operation, apply.as_deref())?
                } else {
                    runtime::recovery_resolve(&path, *operation, job_id.as_deref(), txid.as_deref())
                        .await?
                },
            )),
        },
        Command::Status { .. } => Ok(("status", runtime::status(&path, &config)?)),
        Command::Doctor { repair, .. } => Ok(("doctor", doctor::check(&path, *repair))),
        Command::Reads => Ok(("reads", runtime::reads(&config)?)),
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
            runtime::pause(&config)?;
            Ok((
                "pause",
                json!({"paused":true,"intent":"pause","controller_started":false,"server_auto_mining":"not_controlled"}),
            ))
        }
        Command::Resume => {
            runtime::resume(&config)?;
            Ok((
                "resume",
                json!({"paused":false,"intent":"resume","controller_started":false,"capabilities":config.capabilities}),
            ))
        }
        Command::RecoverModel => Ok((
            "recover_model",
            json!({"abandoned_models":runtime::recover_model(&config)?,
                "network_requests_reset":false,"model_exposure_reset":false,
                "note":"Abandonment does not prove inference stopped or grant another attempt. Eligible regeneration may incur another model charge."}),
        )),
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
    let cli = match Cli::try_parse_from(arguments) {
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
            let error = cli_error::parser(&error, parser_config.as_deref());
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
        print!("{}", include_str!(env!("AGMI_BUILD_MANIFEST_PATH")));
        return;
    }
    if matches!(
        cli.command,
        Command::BuildInfo {
            installer_capabilities: true,
            ..
        }
    ) {
        println!("bound_dispute_fence=1");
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
                println!("{}", data["path"].as_str().expect("state path is UTF-8"));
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
            if matches!(kind, "install" | "service") {
                data["next_actions"] =
                    json!([cli_error::action(None, &["service", "status"], false)]);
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
                Command::Status { verbose: true }
                    | Command::Health { verbose: true, .. }
                    | Command::Doctor { verbose: true, .. }
            );
            if !verbose {
                match kind {
                    "doctor" => doctor::compact_report(&mut data),
                    "status" | "health" => health::compact_diagnostics(&mut data),
                    _ => {}
                }
            }
            let value = json!({"schema":SCHEMA,"ok":ok,"type":kind,"data":data});
            if cli.json {
                println!("{value}");
            } else {
                cli_error::human(kind, &value["data"]);
                if kind == "update" {
                    update_consequences(&value["data"]);
                }
                if verbose {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&value["data"]).expect("diagnostic JSON")
                    );
                }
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
}
