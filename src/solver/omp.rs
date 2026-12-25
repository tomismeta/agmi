//! Black-box OMP client over `omp auth-gateway stdio` (`GET /v1/pi/models` +
//! `POST /v1/pi/stream` with `stream: false`). No TypeScript bridge, no API
//! allowlist/denylist, and one `OwnedChild` carried from preflight to dispatch.
use super::contract::*;
use super::*;
use crate::config::OmpConfig;
use EvidenceSource::{AdapterContract, NativeEnvelope};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout, timeout_at};

const OVERLAY_YAML: &[u8] = b"retry:\n  enabled: false\n  modelFallback: false\nproviders:\n  cacheWarming: off\nstartup:\n  checkUpdate: false\nupdate:\n  auto: false\n";
const INVALID_ENVELOPE: &str = "native_envelope_invalid";
const API_UNSUPPORTED: &str = "native_api_unsupported";
const PIPE_FAILED: &str = "native_pipe_failed";
const OUTPUT_LIMIT: &str = "native_output_limit";
const STREAM_FAILED: &str = "native_stream_failed";

const STDERR_OK: u8 = 0;
const STDERR_OUTPUT_LIMIT: u8 = 1;
const STDERR_PIPE_FAILED: u8 = 2;

fn native_failure(code: &'static str) -> anyhow::Error {
    NativeFailure(code).into()
}

fn not_started(code: &'static str) -> anyhow::Error {
    SolverNotStarted(code).into()
}

fn ensure_failure(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(native_failure(code))
    }
}

fn required_str(value: &Value) -> Result<&str> {
    value
        .as_str()
        .ok_or_else(|| native_failure(INVALID_ENVELOPE))
}

fn reported_value(value: &str, source: EvidenceSource) -> Option<Reported<String>> {
    Some(Reported {
        value: value.to_owned(),
        source,
    })
}

async fn within_deadline<T>(
    at: Instant,
    fut: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match timeout_at(at, fut).await {
        Ok(res) if Instant::now() < at => res,
        _ => Err(native_failure("model_deadline_exceeded")),
    }
}

pub(super) struct OmpSession {
    child: OwnedChild,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr: Option<JoinHandle<Result<()>>>,
    stderr_failure: Arc<AtomicU8>,
    dispatch_line: Vec<u8>,
}

fn check_stderr_flag(flag: &AtomicU8) -> Result<()> {
    match flag.load(Ordering::Acquire) {
        STDERR_OK => Ok(()),
        STDERR_OUTPUT_LIMIT => Err(native_failure(OUTPUT_LIMIT)),
        _ => Err(native_failure(PIPE_FAILED)),
    }
}

impl OmpSession {
    fn check_stderr_failure(&self) -> Result<()> {
        check_stderr_flag(&self.stderr_failure)
    }

    pub(super) fn is_healthy(&self) -> bool {
        self.stderr_failure.load(Ordering::Acquire) == STDERR_OK
            && matches!(self.child.exited_unreaped(), Ok(false))
    }

    pub(super) fn request_kill(&mut self) {
        self.stdin.take();
        self.child.kill_child();
        if let Some(task) = self.stderr.take() {
            task.abort();
        }
    }

    pub(super) async fn stop_and_observe(&mut self) {
        self.stdin.take();
        if !self.child.stop_and_observe().await {
            eprintln!("agmi: could not confirm OMP process exit after termination");
        }
        if let Some(task) = self.stderr.take() {
            task.abort();
        }
    }

    async fn read_line(&mut self, limit: usize, eof_code: &'static str) -> Result<Vec<u8>> {
        let line = with_stderr(
            &mut self.stderr,
            read_bounded_line(&mut self.stdout, limit, eof_code),
        )
        .await?;
        self.check_stderr_failure()?;
        Ok(line)
    }
}

impl Drop for OmpSession {
    fn drop(&mut self) {
        if let Some(task) = self.stderr.take() {
            task.abort();
        }
    }
}

pub(super) enum DispatchOutcome {
    Terminal(ReceivedTerminal),
    ErrorFrame(&'static str),
}

pub(super) struct ReceivedTerminal {
    body: Value,
    provider: String,
    model_id: String,
    invocation_id: String,
    reasoning: String,
}

impl ReceivedTerminal {
    pub(super) fn verify(
        self,
        model: String,
        reported: &mut NativeReportedEvidence,
    ) -> Result<(String, String, String, String)> {
        let out = self.verify_message(reported)?;
        Ok((self.provider, model, self.invocation_id, out))
    }

    fn verify_message(&self, reported: &mut NativeReportedEvidence) -> Result<String> {
        reported.run_id = reported_value(&self.invocation_id, AdapterContract);
        reported.reasoning_effort = reported_value(&self.reasoning, AdapterContract);
        reported.model = None;
        let msg = &self.body["message"];
        ensure_failure(msg["role"].as_str() == Some("assistant"), INVALID_ENVELOPE)?;
        reported.usage = msg
            .get("usage")
            .and_then(|u| super::contract::parse_usage(u, Some("call")));
        let optional_id = |key: &str| match msg.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(val)) if safe_identifier(val) => {
                Ok(reported_value(val, NativeEnvelope))
            }
            _ => Err(native_failure(INVALID_ENVELOPE)),
        };
        reported.winner_provider = optional_id("upstreamProvider")?;
        reported.winner_model = optional_id("upstreamModel")?;
        let msg_provider = required_str(&msg["provider"])?;
        let msg_model = required_str(&msg["model"])?;
        if msg_provider != self.provider || msg_model != self.model_id {
            if safe_identifier(msg_provider) {
                reported.provider = reported_value(msg_provider, NativeEnvelope);
            }
            return Err(native_failure("native_provenance_mismatch"));
        }
        reported.provider = reported_value(&self.provider, AdapterContract);
        ensure_failure(
            matches!(msg.get("errorMessage"), None | Some(Value::Null)),
            STREAM_FAILED,
        )?;
        if let Some(details) = msg.get("stopDetails").filter(|v| !v.is_null()) {
            ensure_failure(
                !matches!(required_str(&details["type"])?, "pause_turn" | "compaction"),
                INVALID_ENVELOPE,
            )?;
        }
        match msg["stopReason"].as_str() {
            Some("stop") => extract_text(msg),
            Some("toolUse") => Err(native_failure(API_UNSUPPORTED)),
            Some("aborted" | "error") => Err(native_failure(STREAM_FAILED)),
            _ => Err(native_failure(INVALID_ENVELOPE)),
        }
    }
}

fn write_readonly_scratch_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o400))?;
    Ok(())
}

fn stage_broker_pool_file(raw_path: &std::ffi::OsStr, scratch: &Path) -> Result<PathBuf> {
    let bytes = read_trusted_private_file_bounded(Path::new(raw_path), 256 * 1024)?;
    let text = std::str::from_utf8(&bytes)?;
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text);
    crate::protocol::decode_unique_object(trimmed.as_bytes())
        .map_err(|_| anyhow::anyhow!("invalid broker account pool file"))?;
    let staged = scratch.join("omp-account-pool.json");
    write_readonly_scratch_file(&staged, &bytes)?;
    Ok(staged)
}

pub(super) fn spawn(executable: &Path, scratch: &Path, route: &OmpConfig) -> Result<OmpSession> {
    let invalid_setup = || not_started("invalid_solver_setup");
    let home = dirs::home_dir().ok_or_else(invalid_setup)?;
    let cwd = route.provider_discovery_cwd.as_deref().unwrap_or(scratch);
    if !scratch.is_absolute() || !cwd.is_absolute() || route.validate().is_err() {
        return Err(invalid_setup());
    }
    let tmp = scratch.join("tmp");
    private_directory(&tmp).map_err(|_| invalid_setup())?;
    let overlay = scratch.join("omp-overlay.yml");
    write_readonly_scratch_file(&overlay, OVERLAY_YAML).map_err(|_| invalid_setup())?;

    let mut cmd = Command::new(executable);
    let safe_path =
        sanitized_child_path(std::env::var_os("PATH").as_deref()).map_err(|_| invalid_setup())?;
    cmd.args(["auth-gateway", "stdio"])
        .current_dir(cwd)
        .env_clear()
        .envs([
            ("HOME", home.as_os_str()),
            ("PATH", safe_path.as_os_str()),
            ("TMPDIR", tmp.as_os_str()),
            ("PI_CONFIG_FILES", overlay.as_os_str()),
        ])
        .env("LANG", "C.UTF-8");
    let mut staged_pool: Option<PathBuf> = None;
    for name in &route.env {
        // Never forward systemd supervisor or profile env vars to model children,
        // even if carried over from a prior release config.
        let upper = name.to_ascii_uppercase();
        if matches!(upper.as_str(), "NOTIFY_SOCKET" | "CREDENTIALS_DIRECTORY")
            || upper.starts_with("AGMI_")
        {
            return Err(invalid_setup());
        }
        // Fail closed when a configured broker/provider var is missing or empty.
        let val = std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .ok_or_else(invalid_setup)?;
        if name == "OMP_AUTH_BROKER_ACCOUNT_POOL_FILE" {
            let pool_copy = match &staged_pool {
                Some(existing) => existing.clone(),
                None => {
                    let copy =
                        stage_broker_pool_file(&val, scratch).map_err(|_| invalid_setup())?;
                    staged_pool = Some(copy.clone());
                    copy
                }
            };
            cmd.env(name, pool_copy);
        } else {
            cmd.env(name, val);
        }
    }
    match &route.agent_dir {
        Some(dir) => cmd.env("PI_CODING_AGENT_DIR", dir),
        None => cmd.env("OMP_PROFILE", route.profile.as_deref().unwrap_or("default")),
    };
    let mut child = spawn_owned(cmd)?;
    Ok(OmpSession {
        stdin: Some(child.child.stdin.take().ok_or_else(invalid_setup)?),
        stdout: BufReader::new(child.child.stdout.take().ok_or_else(invalid_setup)?),
        child,
        stderr: None,
        stderr_failure: Arc::new(AtomicU8::new(STDERR_OK)),
        dispatch_line: Vec::new(),
    })
}

async fn drain_stderr(mut reader: impl AsyncRead + Unpin, failure: Arc<AtomicU8>) -> Result<()> {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        let (flag, code) = match reader.read(&mut buf).await {
            Ok(0) => return Ok(()),
            Ok(n) => {
                total = total.saturating_add(n);
                if total <= 256 * 1024 {
                    continue;
                }
                (STDERR_OUTPUT_LIMIT, OUTPUT_LIMIT)
            }
            Err(_) => (STDERR_PIPE_FAILED, PIPE_FAILED),
        };
        failure.store(flag, Ordering::Release);
        return Err(native_failure(code));
    }
}

async fn write_line(stdin: &mut ChildStdin, bytes: &[u8]) -> Result<()> {
    stdin
        .write_all(bytes)
        .await
        .map_err(|_| native_failure(PIPE_FAILED))?;
    stdin.flush().await.map_err(|_| native_failure(PIPE_FAILED))
}

async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    limit: usize,
    eof_code: &'static str,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|_| native_failure(PIPE_FAILED))?;
        if buf.is_empty() {
            ensure_failure(!out.is_empty(), eof_code)?;
            return Ok(out);
        }
        let (chunk, done) = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or((buf, false), |i| (&buf[..i], true));
        ensure_failure(out.len().saturating_add(chunk.len()) <= limit, OUTPUT_LIMIT)?;
        out.extend_from_slice(chunk);
        let consumed = chunk.len() + usize::from(done);
        reader.consume(consumed);
        if done {
            out.pop_if(|b| *b == b'\r');
            return Ok(out);
        }
    }
}

async fn with_stderr<T, F: std::future::Future<Output = Result<T>>>(
    stderr: &mut Option<JoinHandle<Result<()>>>,
    fut: F,
) -> Result<T> {
    tokio::pin!(fut);
    loop {
        tokio::select! {
            res = &mut fut => return res,
            res = async { stderr.as_mut().expect("guarded").await }, if stderr.is_some() => {
                *stderr = None;
                res.map_err(|_| native_failure("native_process_failed"))??;
            }
        }
    }
}

fn openrouter_base_model<'a>(provider: &str, model_id: &'a str) -> Option<&'a str> {
    if provider != "openrouter" {
        return None;
    }
    for suffix in [":nitro", ":floor", ":exacto"] {
        if let Some(base) = model_id.strip_suffix(suffix)
            && !base.is_empty()
        {
            return Some(base);
        }
    }
    None
}

fn find_unique_catalog_model<'a>(
    models: &'a [Value],
    provider: &str,
    target_id: &str,
) -> Result<Option<&'a Value>> {
    let mut hits = models.iter().filter(|m| {
        m["provider"].as_str() == Some(provider) && m["id"].as_str() == Some(target_id)
    });
    let Some(entry) = hits.next() else {
        return Ok(None);
    };
    if hits.next().is_some() {
        return Err(not_started(API_UNSUPPORTED));
    }
    Ok(Some(entry))
}

fn qualify_catalog_model(
    models: &[Value],
    provider: &str,
    model_id: &str,
    reasoning: &str,
) -> Result<u64> {
    let provider_present = || {
        models
            .iter()
            .any(|m| m["provider"].as_str() == Some(provider))
    };
    let entry = match find_unique_catalog_model(models, provider, model_id)? {
        Some(entry) => entry,
        None => {
            if let Some(base_id) = openrouter_base_model(provider, model_id)
                && let Some(entry) = find_unique_catalog_model(models, provider, base_id)?
            {
                entry
            } else if provider_present() {
                return Err(not_started(API_UNSUPPORTED));
            } else {
                return Err(not_started("native_auth_unavailable"));
            }
        }
    };
    let is_chat = matches!(entry.get("kind"), None | Some(Value::Null))
        || entry.get("kind").and_then(Value::as_str) == Some("chat");
    if !is_chat {
        return Err(not_started(API_UNSUPPORTED));
    }
    if reasoning != "off" {
        let dialect_unverified = entry["thinking"]["dialectUnverified"].as_bool() == Some(true);
        let supported = entry["reasoning"].as_bool() == Some(true)
            && !dialect_unverified
            && entry["thinking"]["efforts"]
                .as_array()
                .is_some_and(|list| list.iter().any(|e| e.as_str() == Some(reasoning)));
        if !supported {
            return Err(not_started(API_UNSUPPORTED));
        }
    }
    let cap = (MAX_OUTPUT / 4) as u64;
    Ok(entry["maxTokens"]
        .as_u64()
        .filter(|&n| n > 0)
        .map_or(cap, |n| n.min(cap)))
}

pub(super) async fn preflight(
    session: &mut OmpSession,
    model: &ModelConfig,
    policy: &str,
    prompt: &str,
    invocation_id: &str,
    deadline: Instant,
) -> Result<()> {
    let (provider, model_id) = model
        .omp_selection()
        .map_err(|_| not_started("invalid_solver_setup"))?;
    if !safe_identifier(invocation_id) || invocation_id == "preflight" {
        return Err(not_started("invalid_solver_setup"));
    }
    if session.stderr.is_none()
        && let Some(pipe) = session.child.child.stderr.take()
    {
        session.stderr = Some(tokio::spawn(drain_stderr(
            pipe,
            Arc::clone(&session.stderr_failure),
        )));
    }
    let op = async {
        let ready_line = session.read_line(64 * 1024, API_UNSUPPORTED).await?;
        let ready: Value = crate::protocol::decode_unique_object(&ready_line)
            .map_err(|_| native_failure(API_UNSUPPORTED))?;
        ensure_failure(ready["ready"] == Value::Bool(true), API_UNSUPPORTED)?;
        let stdin = session
            .stdin
            .as_mut()
            .ok_or_else(|| native_failure(PIPE_FAILED))?;
        let req = b"{\"id\":\"preflight\",\"method\":\"GET\",\"path\":\"/v1/pi/models\"}\n";
        with_stderr(&mut session.stderr, write_line(stdin, req)).await?;
        let raw = session.read_line(16 * 1024 * 1024, API_UNSUPPORTED).await?;
        let frame: Value = crate::protocol::decode_unique_object(&raw)
            .map_err(|_| native_failure(INVALID_ENVELOPE))?;
        ensure_failure(frame["id"].as_str() == Some("preflight"), INVALID_ENVELOPE)?;
        ensure_failure(frame["status"].as_u64() == Some(200), API_UNSUPPORTED)?;
        let models = frame["body"]["models"]
            .as_array()
            .ok_or_else(|| native_failure(INVALID_ENVELOPE))?;
        let max_tokens = qualify_catalog_model(models, provider, model_id, &model.reasoning)?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let reasoning_off = model.reasoning == "off";
        let mut body = json!({
            "id": invocation_id,
            "method": "POST",
            "path": "/v1/pi/stream",
            "body": {
                "model": format!("{provider}/{model_id}"),
                "context": {
                    "systemPrompt": [policy],
                    "messages": [{"role": "user", "content": prompt, "timestamp": now_ms}],
                    "tools": [],
                },
                "options": {
                    // Use `forceReasoningOff` without `disableReasoning` to avoid
                    // multi-request off-switch thinking probes on custom
                    // openai-completions endpoints while requesting best-effort
                    // reasoning suppression on the adapter.
                    "disableReasoning": false,
                    "forceReasoningOff": reasoning_off,
                    "toolChoice": "none",
                    "maxHttpAttempts": 1,
                    "acceptEmptyResponse": true,
                    "maxTokens": max_tokens,
                    "sessionId": invocation_id,
                    "storeResponses": false,
                },
                "stream": false,
            },
        });
        if !reasoning_off {
            body["body"]["options"]["reasoning"] = json!(model.reasoning);
        }
        let mut line =
            serde_json::to_vec(&body).map_err(|_| not_started("invalid_solver_setup"))?;
        line.push(b'\n');
        ensure_failure(line.len() <= 2 * 1024 * 1024, "invalid_solver_setup")?;
        session.check_stderr_failure()?;
        ensure_failure(session.is_healthy(), "native_process_failed")?;
        session.dispatch_line = line;
        Ok(())
    };
    within_deadline(deadline, op).await.map_err(|err| {
        if err.is::<SolverNotStarted>() {
            err
        } else {
            not_started(failure_code(&err))
        }
    })
}

pub(super) async fn dispatch(
    session: &mut OmpSession,
    model: &ModelConfig,
    invocation_id: &str,
    deadline: ExecutionDeadline,
    admit_before: Option<std::time::Instant>,
    guards: impl Send,
) -> Result<DispatchOutcome> {
    let (provider_ref, model_ref) = model
        .omp_selection()
        .map_err(|_| native_failure(INVALID_ENVELOPE))?;
    let provider = provider_ref.to_owned();
    let model_id = model_ref.to_owned();
    let reasoning = model.reasoning.clone();
    let op = async {
        let stdin = session
            .stdin
            .as_mut()
            .ok_or_else(|| native_failure(PIPE_FAILED))?;
        let write_fut = async {
            let _guards = guards;
            let write = write_line(stdin, &session.dispatch_line);
            let Some(before) = admit_before else {
                return write.await;
            };
            if std::time::Instant::now() >= before {
                return Err(not_started("model_launch_no_longer_current"));
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(before.into()) => Err(native_failure("model_launch_no_longer_current")),
                result = write => result,
            }
        };
        let read_fut = read_bounded_line(&mut session.stdout, 2 * 1024 * 1024, PIPE_FAILED);
        tokio::pin!(write_fut, read_fut);
        let mut write_done = false;
        let mut write_failed = false;
        let line = loop {
            tokio::select! {
                res = &mut write_fut, if !write_done => {
                    write_done = true;
                    if let Err(error) = res {
                        if failure_code(&error) != PIPE_FAILED {
                            return Err(error);
                        }
                        write_failed = true;
                    }
                }
                res = &mut read_fut => break res?,
                res = async { session.stderr.as_mut().expect("guarded").await }, if session.stderr.is_some() => {
                    session.stderr = None;
                    res.map_err(|_| native_failure("native_process_failed"))??;
                }
            }
        };
        let Ok(mut frame) = crate::protocol::decode_unique_object(&line) else {
            return Ok(DispatchOutcome::ErrorFrame(INVALID_ENVELOPE));
        };
        if frame["id"].as_str() != Some(invocation_id) {
            return Ok(DispatchOutcome::ErrorFrame("native_run_binding_mismatch"));
        }
        match frame["status"].as_u64() {
            Some(200) => {
                ensure_failure(!write_failed, PIPE_FAILED)?;
                if !write_done {
                    with_stderr(&mut session.stderr, write_fut).await?;
                }
                check_stderr_flag(&session.stderr_failure)?;
                let Some(body) = frame.get_mut("body").map(Value::take) else {
                    return Ok(DispatchOutcome::ErrorFrame(INVALID_ENVELOPE));
                };
                Ok(DispatchOutcome::Terminal(ReceivedTerminal {
                    body,
                    provider,
                    model_id,
                    invocation_id: invocation_id.to_owned(),
                    reasoning,
                }))
            }
            Some(401 | 403) => Ok(DispatchOutcome::ErrorFrame("native_auth_unavailable")),
            Some(_) => Ok(DispatchOutcome::ErrorFrame(STREAM_FAILED)),
            None => Ok(DispatchOutcome::ErrorFrame(INVALID_ENVELOPE)),
        }
    };
    within_deadline(deadline.at, op).await
}

pub(super) async fn cleanup(mut session: OmpSession, deadline: ExecutionDeadline) {
    session.stdin.take();
    let grace =
        Duration::from_millis(250).min(deadline.at.saturating_duration_since(Instant::now()));
    if grace.is_zero() || !matches!(timeout(grace, session.child.wait()).await, Ok(Ok(_))) {
        session.stop_and_observe().await;
    }
    drop(session);
}

fn parse_phase(val: Option<&Value>) -> Result<Option<(String, String)>> {
    let Some(Value::String(sig)) = val else {
        return ensure_failure(val.is_none_or(Value::is_null), INVALID_ENVELOPE).map(|()| None);
    };
    if !sig
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with('{')
    {
        return Ok(None);
    }
    let parsed: Value = crate::protocol::decode_unique_object(sig.as_bytes())
        .map_err(|_| native_failure(INVALID_ENVELOPE))?;

    let id = required_str(&parsed["id"])?;
    ensure_failure(
        parsed["v"].as_u64() == Some(1) && !id.is_empty(),
        INVALID_ENVELOPE,
    )?;
    match parsed.get("phase") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(phase)) => Ok(Some((id.to_owned(), phase.clone()))),
        _ => Err(native_failure(INVALID_ENVELOPE)),
    }
}

fn extract_text(msg: &Value) -> Result<String> {
    let content = msg["content"]
        .as_array()
        .ok_or_else(|| native_failure(INVALID_ENVELOPE))?;
    ensure_failure(content.len() <= 4096, OUTPUT_LIMIT)?;
    let mut total = 0usize;
    let mut has_phased = false;
    let mut parts = Vec::new();
    for part in content {
        ensure_failure(part.is_object(), INVALID_ENVELOPE)?;
        match part["type"].as_str() {
            Some("thinking") => {
                total = total.saturating_add(required_str(&part["thinking"])?.len());
            }
            Some("redactedThinking") => {
                total = total.saturating_add(required_str(&part["data"])?.len());
            }
            Some("text") => {
                let text = required_str(&part["text"])?;
                total = total.saturating_add(text.len());
                let phased = parse_phase(part.get("textSignature"))?;
                has_phased |= phased.is_some();
                parts.push((text, phased));
            }
            Some(_) => return Err(native_failure(API_UNSUPPORTED)),
            None => return Err(native_failure(INVALID_ENVELOPE)),
        }
        ensure_failure(total <= MAX_OUTPUT, OUTPUT_LIMIT)?;
    }
    let mut output = String::new();
    let mut final_id: Option<String> = None;
    for (text, phased) in parts {
        match (has_phased, phased) {
            (false, _) => output.push_str(text),
            (true, None) => ensure_failure(text.trim().is_empty(), INVALID_ENVELOPE)?,
            (true, Some((_, phase)))
                if matches!(phase.as_str(), "commentary" | "partial_answer") =>
            {
                ensure_failure(final_id.is_none(), INVALID_ENVELOPE)?;
            }
            (true, Some((id, phase))) if phase == "final_answer" => {
                ensure_failure(*final_id.get_or_insert(id.clone()) == id, INVALID_ENVELOPE)?;
                output.push_str(text);
            }
            _ => return Err(native_failure(INVALID_ENVELOPE)),
        }
    }
    ensure_failure(!has_phased || final_id.is_some(), INVALID_ENVELOPE)?;
    ensure_failure(!output.trim().is_empty(), INVALID_ENVELOPE)?;
    ensure_failure(output.len() <= MAX_OUTPUT, OUTPUT_LIMIT)?;
    Ok(output)
}

#[cfg(test)]
#[path = "omp_tests.rs"]
mod tests;
