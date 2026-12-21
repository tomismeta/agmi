use crate::SCHEMA;
use agmi::spool::{
    self, ClaimSelector, ContextIsolation, CredentialSeparation, DEFAULT_TOMBSTONE_MAX_RETAINED,
    DEFAULT_TOMBSTONE_RETENTION_DAYS, InitSettings, MAX_ARTIFACT_BYTES, SlotOnTimeout, SpoolDir,
    SpoolError, SpoolExit, SpoolPreset, SpoolTask, TMP_GC_MIN_AGE_SECONDS, ToolIsolation,
};
use clap::Subcommand;
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub(crate) enum SpoolCommand {
    #[command(
        about = "Initialize a persistent local spool directory and immutable spool.json metadata"
    )]
    Init {
        #[arg(
            help = "Persistent local spool directory (default <root>/spool when --root is set, else ~/.local/share/agmi/spool)"
        )]
        #[arg(long)]
        spool_dir: Option<PathBuf>,
        #[arg(help = "Declarative default preset (`webhook` or `polling`)")]
        #[arg(long, value_parser = ["webhook", "polling"])]
        preset: Option<String>,
        #[arg(
            help = "Maximum concurrent in-flight slots (1..=64; default 1; use --slots 2 for shared Answer+Judge spools with concurrent workers)"
        )]
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=64))]
        slots: Option<u32>,
        #[arg(help = "Minimum viable attempt budget in seconds")]
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        min_budget_seconds: Option<u64>,
        #[arg(help = "Minimum remaining time in seconds required to claim a request")]
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        min_claim_seconds: Option<u64>,
        #[arg(help = "Declared context isolation (`isolated` or `procedural`)")]
        #[arg(long, value_parser = ["isolated", "procedural"])]
        context_isolation: Option<String>,
        #[arg(help = "Declared tool isolation (`disabled`, `transport_only`, or `none`)")]
        #[arg(long, value_parser = ["disabled", "transport_only", "none"])]
        tool_isolation: Option<String>,
        #[arg(help = "Declared credential separation (`os_enforced` or `none`)")]
        #[arg(long, value_parser = ["os_enforced", "none"])]
        credential_separation: Option<String>,
        #[arg(help = "Slot behavior on claim timeout (`free` or `hold`)")]
        #[arg(long, value_parser = ["free", "hold"])]
        slot_on_timeout: Option<String>,
    },
    #[command(
        about = "List active spool requests from body-free index metadata (never opens prompt bodies)"
    )]
    List {
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(
        about = "Check once: exit 0 for wake or requested wake_stuck; 15 for silent (not necessarily empty; JSON ok=false)"
    )]
    Poll {
        #[arg(long)]
        spool_dir: Option<PathBuf>,
        #[arg(help = "Exit 0 with `wake_stuck` if an expired dead-waiter claim is holding a slot")]
        #[arg(long)]
        wake_on_stuck: bool,
    },
    #[command(
        about = "Claim a request and write its private 0600 proof to --claim-file; --next can reconcile dead waiters even without a claim"
    )]
    Claim {
        #[arg(help = "Specific canonical UUIDv4 request ID (mutually exclusive with --next)")]
        #[arg(conflicts_with = "next", required_unless_present = "next")]
        id: Option<String>,
        #[arg(help = "Claim the earliest-deadline eligible request")]
        #[arg(long, conflicts_with = "id", required_unless_present = "id")]
        next: bool,
        #[arg(
            help = "Optional task filter when using --next (`answer`, `judge`, `sharpen`, `select`)"
        )]
        #[arg(long, requires = "next", value_parser = ["answer", "judge", "sharpen", "select"])]
        task: Option<String>,
        #[arg(
            help = "Private 0600 file to store the claim proof (never printed to stdout or argv)"
        )]
        #[arg(long)]
        claim_file: PathBuf,
        #[arg(help = "Optional worker provenance label recorded in claims/<id>")]
        #[arg(long, default_value = "worker")]
        worker: String,
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(
        about = "Print immutable request JSON only after verifying ownership via --claim-file"
    )]
    Show {
        id: String,
        #[arg(long)]
        claim_file: PathBuf,
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(
        about = "Check whether agmi is still waiting on this request (exits 0 iff active and wanted)"
    )]
    Needed {
        id: String,
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(
        about = "Publish a write-once artifact response (idempotent on canonical semantic replay)"
    )]
    Respond {
        id: String,
        #[arg(long)]
        claim_file: PathBuf,
        #[arg(help = "File containing the exact raw model output, or `-` to read from stdin")]
        #[arg(long)]
        response_file: PathBuf,
        #[arg(help = "Declare whether inference-time tools (excluding `agmi spool`) were invoked")]
        #[arg(long)]
        tools_used: bool,
        #[arg(help = "Optional safe run identifier reported by the worker")]
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(about = "Publish a write-once typed failure response and release the slot cleanly")]
    Fail {
        id: String,
        #[arg(long)]
        claim_file: PathBuf,
        #[arg(long, default_value = "model_failed")]
        reason: String,
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(
        about = "Explicitly abandon a stuck or corrupt claim and free its slot (requires --confirm)"
    )]
    Abandon {
        id: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(
        about = "Reconcile orphan responses, dead-waiter unclaimed requests, and expired freeable claims"
    )]
    Repair {
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(about = "Prune expired tombstones and retired artifacts in safe reverse order")]
    Gc {
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
    #[command(about = "Inspect passive read-only spool health and metadata")]
    Health {
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
}

fn resolve_dir(
    explicit: Option<&PathBuf>,
    default_root_spool: Option<&Path>,
) -> Result<PathBuf, SpoolError> {
    match explicit {
        Some(p) => spool::expand_spool_dir(p),
        None => match default_root_spool {
            Some(p) => spool::expand_spool_dir(p),
            None => spool::default_spool_dir(),
        },
    }
}

fn parse_context_isolation(s: &str) -> Result<ContextIsolation, SpoolError> {
    match s {
        "isolated" => Ok(ContextIsolation::Isolated),
        "procedural" => Ok(ContextIsolation::Procedural),
        _ => Err(SpoolError::invalid(
            "spool_invalid_arg",
            "invalid context_isolation",
        )),
    }
}

fn parse_tool_isolation(s: &str) -> Result<ToolIsolation, SpoolError> {
    match s {
        "disabled" => Ok(ToolIsolation::Disabled),
        "transport_only" => Ok(ToolIsolation::TransportOnly),
        "none" => Ok(ToolIsolation::None),
        _ => Err(SpoolError::invalid(
            "spool_invalid_arg",
            "invalid tool_isolation",
        )),
    }
}

fn parse_credential_separation(s: &str) -> Result<CredentialSeparation, SpoolError> {
    match s {
        "os_enforced" => Ok(CredentialSeparation::OsEnforced),
        "none" => Ok(CredentialSeparation::None),
        _ => Err(SpoolError::invalid(
            "spool_invalid_arg",
            "invalid credential_separation",
        )),
    }
}

fn parse_slot_on_timeout(s: &str) -> Result<SlotOnTimeout, SpoolError> {
    match s {
        "free" => Ok(SlotOnTimeout::Free),
        "hold" => Ok(SlotOnTimeout::Hold),
        _ => Err(SpoolError::invalid(
            "spool_invalid_arg",
            "invalid slot_on_timeout",
        )),
    }
}

fn read_response_file(path: &PathBuf, spool_root: &Path) -> Result<String, SpoolError> {
    let mut buf = Vec::new();
    let max_read = (MAX_ARTIFACT_BYTES as u64).saturating_add(1);
    if path.as_os_str() == "-" {
        io::stdin()
            .take(max_read)
            .read_to_end(&mut buf)
            .map_err(|e| SpoolError::internal("spool_stdin_failed", format!("read stdin: {e}")))?;
    } else {
        if agmi::spool::is_protected_worker_path(path, Some(spool_root)) {
            return Err(SpoolError::new(
                SpoolExit::Conflict,
                "spool_response_file_protected",
                "refusing to read a protected controller, spool, or lock artifact path as --response-file",
            ));
        }
        let f = std::fs::File::open(path).map_err(|e| {
            SpoolError::invalid(
                "spool_response_file_unreadable",
                format!("cannot open response file '{}': {e}", path.display()),
            )
        })?;
        f.take(max_read).read_to_end(&mut buf).map_err(|e| {
            SpoolError::internal("spool_read_failed", format!("read response: {e}"))
        })?;
    }
    if buf.len() > MAX_ARTIFACT_BYTES {
        return Err(SpoolError::invalid(
            "spool_artifact_too_large",
            format!("response exceeds {MAX_ARTIFACT_BYTES} bytes"),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        SpoolError::invalid(
            "spool_response_not_utf8",
            "response content must be valid UTF-8",
        )
    })
}

fn write_stdout(
    write: impl FnOnce(&mut io::StdoutLock<'_>) -> io::Result<()>,
) -> Result<i32, SpoolError> {
    let mut out = io::stdout().lock();
    write(&mut out).and_then(|()| out.flush()).map_err(|err| {
        SpoolError::internal("spool_stdout_failed", format!("stdout failed: {err}"))
    })?;
    Ok(SpoolExit::Ok.code())
}

fn write_line(line: std::fmt::Arguments<'_>) -> Result<i32, SpoolError> {
    write_stdout(|out| writeln!(out, "{line}"))
}

fn write_json_envelope(kind: &str, ok: bool, data: Value) -> Result<i32, SpoolError> {
    let out = json!({"schema": SCHEMA, "ok": ok, "type": kind, "data": data});
    write_line(format_args!("{out}"))
}

fn emit_error(err: &SpoolError, json_mode: bool) -> i32 {
    if json_mode {
        let payload = json!({
            "schema": SCHEMA,
            "ok": false,
            "type": "error",
            "error": {
                "code": err.reason,
                "exit": err.exit.label(),
                "exit_code": err.exit.code(),
                "message": err.message,
            }
        });
        let _ = writeln!(io::stderr().lock(), "{payload}");
    } else {
        let _ = writeln!(
            io::stderr().lock(),
            "agmi spool: {} [{}]",
            err.message,
            err.reason
        );
    }
    err.exit.code()
}

pub(crate) fn run(
    command: &SpoolCommand,
    json_mode: bool,
    default_root_spool: Option<&Path>,
) -> i32 {
    #[cfg(not(unix))]
    {
        let _ = (command, json_mode, default_root_spool);
        let err = SpoolError::invalid("spool_unsupported_os", "spool requires Unix POSIX locking");
        return emit_error(&err, json_mode);
    }
    #[cfg(unix)]
    match run_unix(command, json_mode, default_root_spool) {
        Ok(code) => code,
        Err(err) => emit_error(&err, json_mode),
    }
}

#[cfg(unix)]
fn run_unix(
    command: &SpoolCommand,
    json_mode: bool,
    default_root_spool: Option<&Path>,
) -> Result<i32, SpoolError> {
    match command {
        SpoolCommand::Init {
            spool_dir,
            preset,
            slots,
            min_budget_seconds,
            min_claim_seconds,
            context_isolation,
            tool_isolation,
            credential_separation,
            slot_on_timeout,
        } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let mut settings = match preset.as_deref() {
                Some(raw) => SpoolPreset::parse(raw)
                    .ok_or_else(|| SpoolError::invalid("spool_invalid_preset", "invalid preset"))?
                    .defaults(),
                None => InitSettings::default(),
            };
            if let Some(n) = slots {
                settings.slots = NonZeroU32::new(*n).ok_or_else(|| {
                    SpoolError::invalid("spool_invalid_arg", "slots must be >= 1")
                })?;
            }
            if let Some(s) = min_budget_seconds {
                settings.min_budget_seconds = *s;
            }
            if let Some(s) = min_claim_seconds {
                settings.min_claim_seconds = *s;
            }
            if let Some(raw) = context_isolation.as_deref() {
                settings.context_isolation = parse_context_isolation(raw)?;
            }
            if let Some(raw) = tool_isolation.as_deref() {
                settings.tool_isolation = parse_tool_isolation(raw)?;
            }
            if let Some(raw) = credential_separation.as_deref() {
                settings.credential_separation = parse_credential_separation(raw)?;
            }
            if let Some(raw) = slot_on_timeout.as_deref() {
                settings.slot_on_timeout = parse_slot_on_timeout(raw)?;
            }
            let meta = spool::init_spool(&dir, settings)?;
            if json_mode {
                write_json_envelope(
                    "spool_init",
                    true,
                    json!({"spool_dir": dir.display().to_string(), "meta": meta}),
                )
            } else {
                write_line(format_args!(
                    "Initialized spool at {} (spool_id={}, slots={}, slot_on_timeout={})",
                    dir.display(),
                    meta.spool_id,
                    meta.slots,
                    meta.slot_on_timeout.as_str()
                ))
            }
        }
        SpoolCommand::List { spool_dir } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let report = spool.list()?;
            if json_mode {
                return write_json_envelope("spool_list", true, json!(report));
            }
            write_stdout(|out| {
                if report.requests.is_empty() {
                    if report.corrupt_entries > 0 {
                        return writeln!(
                            out,
                            "No readable active spool requests (claimed={}/{}, corrupt_entries={}).",
                            report.active_claimed, report.slots, report.corrupt_entries
                        );
                    }
                    return writeln!(
                        out,
                        "No active spool requests (claimed={}/{}).",
                        report.active_claimed, report.slots
                    );
                }
                for item in &report.requests {
                    writeln!(
                        out,
                        "{}  {:<7}  {:<18}  remaining={}s",
                        item.request_id,
                        item.task.as_str(),
                        item.state,
                        item.remaining_ms / 1000
                    )?;
                }
                if report.corrupt_entries > 0 {
                    writeln!(out, "Warning: corrupt_entries={}", report.corrupt_entries)?;
                }
                Ok(())
            })
        }
        SpoolCommand::Poll {
            spool_dir,
            wake_on_stuck,
        } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let (exit, report) = spool.poll(*wake_on_stuck)?;
            if json_mode {
                write_json_envelope("spool_poll", exit == SpoolExit::Ok, json!(report))?;
            } else if exit == SpoolExit::Ok {
                if report.action == "wake" {
                    write_line(format_args!(
                        "wake request_id={} task={} remaining_ms={} corrupt_entries={}",
                        report.request_id.as_deref().unwrap_or(""),
                        report.task.map_or("unknown", SpoolTask::as_str),
                        report.remaining_ms.unwrap_or(0),
                        report.corrupt_entries
                    ))?;
                } else {
                    write_line(format_args!(
                        "wake_stuck stuck_claims={} corrupt_entries={}",
                        report.stuck_claims, report.corrupt_entries
                    ))?;
                }
            } else if report.corrupt_entries > 0 {
                let _ = writeln!(
                    io::stderr().lock(),
                    "spool corrupt_entries={}",
                    report.corrupt_entries
                );
            }
            Ok(exit.code())
        }
        SpoolCommand::Claim {
            id,
            next,
            task,
            claim_file,
            worker,
            spool_dir,
        } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let selector = if *next {
                let parsed_task = match task.as_deref() {
                    Some(t) => Some(SpoolTask::parse(t).ok_or_else(|| {
                        SpoolError::invalid("spool_invalid_task", "invalid task filter")
                    })?),
                    None => None,
                };
                ClaimSelector::Next { task: parsed_task }
            } else {
                ClaimSelector::Id(id.clone().ok_or_else(|| {
                    SpoolError::invalid("spool_invalid_arg", "either <id> or --next is required")
                })?)
            };
            let report = spool.claim(selector, claim_file, worker)?;
            let result = if json_mode {
                write_json_envelope("spool_claim", true, json!(report))
            } else {
                write_stdout(|out| {
                    serde_json::to_writer(&mut *out, &report).map_err(io::Error::other)?;
                    writeln!(out)
                })
            };
            result.map_err(|mut err| {
                err.message.push_str(&format!(
                    "; a published claim may already exist for {}. Keep the claim file and check spool list before retrying.",
                    report.request_id
                ));
                err
            })
        }
        SpoolCommand::Show {
            id,
            claim_file,
            spool_dir,
        } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let bytes = spool.show(id, claim_file)?;
            if json_mode {
                let val: Value = serde_json::from_slice(&bytes).map_err(|e| {
                    SpoolError::internal("spool_request_corrupt", format!("parse request: {e}"))
                })?;
                write_json_envelope("spool_show", true, val)
            } else {
                write_stdout(|out| {
                    out.write_all(&bytes)?;
                    writeln!(out)
                })
            }
        }
        SpoolCommand::Needed { id, spool_dir } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            spool.needed(id)?;
            if json_mode {
                write_json_envelope(
                    "spool_needed",
                    true,
                    json!({"request_id": id, "needed": true}),
                )
            } else {
                Ok(SpoolExit::Ok.code())
            }
        }
        SpoolCommand::Respond {
            id,
            claim_file,
            response_file,
            tools_used,
            run_id,
            spool_dir,
        } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            spool.verify_claim(id, claim_file)?;
            let artifact = read_response_file(response_file, &dir)?;
            let record = spool.respond(id, claim_file, artifact, *tools_used, run_id.clone())?;
            if json_mode {
                write_json_envelope(
                    "spool_respond",
                    true,
                    json!({
                        "request_id": record.request_id,
                        "payload_sha256": record.payload_sha256,
                        "response_sha256": record.response_sha256,
                        "tools_used": record.tools_used,
                    }),
                )
            } else {
                write_line(format_args!(
                    "Recorded response for {} (sha256={})",
                    record.request_id, record.response_sha256
                ))
            }
        }
        SpoolCommand::Fail {
            id,
            claim_file,
            reason,
            spool_dir,
        } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let record = spool.fail(id, claim_file, reason.clone())?;
            if json_mode {
                write_json_envelope(
                    "spool_fail",
                    true,
                    json!({
                        "request_id": record.request_id,
                        "fail_reason": record.fail_reason,
                        "response_sha256": record.response_sha256,
                    }),
                )
            } else {
                write_line(format_args!(
                    "Recorded failure for {} (reason={})",
                    record.request_id,
                    record.fail_reason.as_deref().unwrap_or("")
                ))
            }
        }
        SpoolCommand::Abandon {
            id,
            confirm,
            spool_dir,
        } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let tomb = spool.abandon(id, *confirm)?;
            if json_mode {
                write_json_envelope("spool_abandon", true, json!(tomb))
            } else {
                write_line(format_args!("Abandoned spool request {id}."))
            }
        }
        SpoolCommand::Repair { spool_dir } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let report = spool.repair()?;
            if json_mode {
                write_json_envelope("spool_repair", true, json!(report))
            } else {
                write_line(format_args!(
                    "Spool repair complete (responses={}, voids={}, unclaimed={}, abandoned={}, repaired_orphans={}, corrupt_entries={}).",
                    report.terminalized_responses,
                    report.terminalized_voids,
                    report.voided_unclaimed,
                    report.expired_abandoned,
                    report.repaired_orphans,
                    report.corrupt_entries
                ))
            }
        }
        SpoolCommand::Gc { spool_dir } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let report = spool.gc(
                DEFAULT_TOMBSTONE_RETENTION_DAYS,
                DEFAULT_TOMBSTONE_MAX_RETAINED,
                TMP_GC_MIN_AGE_SECONDS,
            )?;
            if json_mode {
                write_json_envelope("spool_gc", true, json!(report))
            } else {
                write_line(format_args!(
                    "Spool GC complete (pruned_ids={}, pruned_tmp={}, retained_tombstones={}).",
                    report.pruned_ids, report.pruned_tmp, report.retained_tombstones
                ))
            }
        }
        SpoolCommand::Health { spool_dir } => {
            let dir = resolve_dir(spool_dir.as_ref(), default_root_spool)?;
            let spool = SpoolDir::open(&dir)?;
            let report = spool.health()?;
            if json_mode {
                write_json_envelope("spool_health", true, json!(report))
            } else {
                let unclaimed_suffix = if report.oldest_unclaimed_age_s.is_empty() {
                    String::new()
                } else {
                    let parts: Vec<String> = report
                        .oldest_unclaimed_age_s
                        .iter()
                        .map(|(task, age)| format!("{task}={age}s"))
                        .collect();
                    format!(", oldest_unclaimed={}", parts.join(" "))
                };
                write_line(format_args!(
                    "Spool {} (slots={}, active_requests={}, active_claims={}, stuck_claims={}, corrupt={}{})",
                    report.spool_id,
                    report.slots,
                    report.active_requests,
                    report.active_claims,
                    report.stuck_claims,
                    report.corrupt_entries,
                    unclaimed_suffix
                ))
            }
        }
    }
}
