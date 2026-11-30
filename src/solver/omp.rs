//! Black-box OMP client over `omp auth-gateway stdio` (`GET /v1/pi/models` +
//! `POST /v1/pi/stream` with `stream: false`). No TypeScript bridge, no API
//! allowlist/denylist, and one `OwnedChild` carried from preflight to dispatch.
use super::contract::*;
use super::*;
use crate::config::OmpConfig;
use EvidenceSource::{AdapterContract, NativeEnvelope};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout, timeout_at};

const OVERLAY_YAML: &[u8] = b"retry:\n  enabled: false\n  modelFallback: false\nproviders:\n  cacheWarming: off\nstartup:\n  checkUpdate: false\nupdate:\n  auto: false\n";
const INV: &str = "native_envelope_invalid";
const UNSUP: &str = "native_api_unsupported";
const PIPE: &str = "native_pipe_failed";
const LIM: &str = "native_output_limit";
const STREAM: &str = "native_stream_failed";

fn nf(code: &'static str) -> anyhow::Error {
    NativeFailure(code).into()
}
fn ns(code: &'static str) -> anyhow::Error {
    SolverNotStarted(code).into()
}
fn check(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(nf(code)) }
}
fn str_of(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| nf(INV))
}
fn rep(v: &str, source: EvidenceSource) -> Option<Reported<String>> {
    Some(Reported {
        value: v.to_owned(),
        source,
    })
}
async fn timed<T>(at: Instant, fut: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    match timeout_at(at, fut).await {
        Ok(res) if Instant::now() < at => res,
        _ => Err(nf("model_deadline_exceeded")),
    }
}

pub(super) struct OmpSession {
    child: OwnedChild,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr: Option<JoinHandle<Result<()>>>,
    stderr_failed: Arc<AtomicBool>,
    dispatch_line: Vec<u8>,
}
impl OmpSession {
    pub(super) fn is_healthy(&self) -> bool {
        !self.stderr_failed.load(Ordering::Acquire)
            && matches!(self.child.exited_unreaped(), Ok(false))
    }
    pub(super) async fn stop_and_observe(&mut self) -> bool {
        self.stdin.take();
        let stopped = self.child.stop_and_observe().await;
        if let Some(task) = self.stderr.take() {
            task.abort();
        }
        stopped
    }
    async fn read_line(&mut self, limit: usize, eof: &'static str) -> Result<Vec<u8>> {
        with_stderr(
            &mut self.stderr,
            read_bounded_line(&mut self.stdout, limit, eof),
        )
        .await
    }
}
impl Drop for OmpSession {
    fn drop(&mut self) {
        if let Some(task) = self.stderr.take() {
            task.abort();
        }
    }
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
        reported.run_id = rep(&self.invocation_id, AdapterContract);
        reported.reasoning_effort = rep(&self.reasoning, AdapterContract);
        reported.model = None;
        let msg = &self.body["message"];
        check(msg["role"].as_str() == Some("assistant"), INV)?;
        let opt_id = |k: &str| match msg.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(v)) if safe_identifier(v) => Ok(rep(v, NativeEnvelope)),
            _ => Err(nf(INV)),
        };
        reported.winner_provider = opt_id("upstreamProvider")?;
        reported.winner_model = opt_id("upstreamModel")?;
        let (msg_prov, msg_model) = (str_of(&msg["provider"])?, str_of(&msg["model"])?);
        if msg_prov != self.provider || msg_model != self.model_id {
            if safe_identifier(msg_prov) {
                reported.provider = rep(msg_prov, NativeEnvelope);
            }
            return Err(nf("native_provenance_mismatch"));
        }
        reported.provider = rep(&self.provider, AdapterContract);
        check(
            matches!(msg.get("errorMessage"), None | Some(Value::Null)),
            STREAM,
        )?;
        if let Some(d) = msg.get("stopDetails").filter(|v| !v.is_null()) {
            check(
                !matches!(str_of(&d["type"])?, "pause_turn" | "compaction"),
                INV,
            )?;
        }
        match msg["stopReason"].as_str() {
            Some("stop") => extract_text(msg),
            Some("toolUse") => Err(nf(UNSUP)),
            Some("aborted" | "error") => Err(nf(STREAM)),
            _ => Err(nf(INV)),
        }
    }
}

pub(super) fn spawn(executable: &Path, scratch: &Path, route: &OmpConfig) -> Result<OmpSession> {
    let setup = || ns("invalid_solver_setup");
    let home = dirs::home_dir().ok_or_else(setup)?;
    let cwd = route.provider_discovery_cwd.as_deref().unwrap_or(scratch);
    if !scratch.is_absolute() || !cwd.is_absolute() || route.validate().is_err() {
        return Err(setup());
    }
    let tmp = scratch.join("tmp");
    private_directory(&tmp).map_err(|_| setup())?;
    let overlay = scratch.join("omp-overlay.yml");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&overlay).map_err(|_| setup())?;
    f.write_all(OVERLAY_YAML).map_err(|_| setup())?;
    #[cfg(unix)]
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o400))
        .map_err(|_| setup())?;
    let mut cmd = Command::new(executable);
    let path = std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    cmd.args(["auth-gateway", "stdio"])
        .current_dir(cwd)
        .env_clear()
        .envs([
            ("HOME", home.as_os_str()),
            ("PATH", &path),
            ("TMPDIR", tmp.as_os_str()),
            ("PI_CONFIG_FILES", overlay.as_os_str()),
        ])
        .env("LANG", "C.UTF-8");
    for name in &route.env {
        // Fail closed when a configured broker/provider var is missing or empty.
        let val = std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .ok_or_else(setup)?;
        cmd.env(name, val);
    }
    match &route.agent_dir {
        Some(d) => cmd.env("PI_CODING_AGENT_DIR", d),
        None => cmd.env("OMP_PROFILE", route.profile.as_deref().unwrap_or("default")),
    };
    let mut child = spawn_owned(cmd)?;
    Ok(OmpSession {
        stdin: Some(child.child.stdin.take().ok_or_else(setup)?),
        stdout: BufReader::new(child.child.stdout.take().ok_or_else(setup)?),
        child,
        stderr: None,
        stderr_failed: Arc::new(AtomicBool::new(false)),
        dispatch_line: Vec::new(),
    })
}

async fn drain_stderr(mut reader: impl AsyncRead + Unpin, failed: Arc<AtomicBool>) -> Result<()> {
    let (mut buf, mut total) = ([0u8; 8192], 0usize);
    loop {
        let code = match reader.read(&mut buf).await {
            Ok(0) => return Ok(()),
            Ok(n)
                if {
                    total = total.saturating_add(n);
                    total <= 256 * 1024
                } =>
            {
                continue;
            }
            Ok(_) => LIM,
            Err(_) => PIPE,
        };
        failed.store(true, Ordering::Release);
        return Err(nf(code));
    }
}

async fn write_line(stdin: &mut ChildStdin, bytes: &[u8]) -> Result<()> {
    stdin.write_all(bytes).await.map_err(|_| nf(PIPE))?;
    stdin.flush().await.map_err(|_| nf(PIPE))
}

async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    limit: usize,
    eof: &'static str,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await.map_err(|_| nf(PIPE))?;
        if buf.is_empty() {
            check(!out.is_empty(), eof)?;
            return Ok(out);
        }
        let (chunk, done) = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or((buf, false), |i| (&buf[..i], true));
        check(out.len().saturating_add(chunk.len()) <= limit, LIM)?;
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
                res.map_err(|_| nf("native_process_failed"))??;
            }
        }
    }
}

fn qualify_catalog_model(
    models: &[Value],
    provider: &str,
    model_id: &str,
    reasoning: &str,
) -> Result<u64> {
    let mut hits = models
        .iter()
        .filter(|m| m["provider"].as_str() == Some(provider) && m["id"].as_str() == Some(model_id));
    let entry = hits.next().ok_or_else(|| ns("native_auth_unavailable"))?;
    let is_chat = matches!(entry.get("kind"), None | Some(Value::Null))
        || entry.get("kind").and_then(Value::as_str) == Some("chat");
    if hits.next().is_some() || !is_chat {
        return Err(ns(UNSUP));
    }
    if reasoning != "off" {
        let ok = entry["reasoning"].as_bool() == Some(true)
            && entry["thinking"]["efforts"]
                .as_array()
                .is_some_and(|list| list.iter().any(|e| e.as_str() == Some(reasoning)));
        if !ok {
            return Err(ns(UNSUP));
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
        .map_err(|_| ns("invalid_solver_setup"))?;
    if !safe_identifier(invocation_id) || invocation_id == "preflight" {
        return Err(ns("invalid_solver_setup"));
    }
    if session.stderr.is_none()
        && let Some(pipe) = session.child.child.stderr.take()
    {
        session.stderr = Some(tokio::spawn(drain_stderr(
            pipe,
            Arc::clone(&session.stderr_failed),
        )));
    }
    let op = async {
        let ready: Value = serde_json::from_slice(&session.read_line(64 * 1024, UNSUP).await?)
            .map_err(|_| nf(UNSUP))?;
        check(ready["ready"] == Value::Bool(true), UNSUP)?;
        let stdin = session.stdin.as_mut().ok_or_else(|| nf(PIPE))?;
        let req = b"{\"id\":\"preflight\",\"method\":\"GET\",\"path\":\"/v1/pi/models\"}\n";
        with_stderr(&mut session.stderr, write_line(stdin, req)).await?;
        let raw = session.read_line(16 * 1024 * 1024, UNSUP).await?;
        let frame: Value = serde_json::from_slice(&raw).map_err(|_| nf(INV))?;
        check(frame["id"].as_str() == Some("preflight"), INV)?;
        check(frame["status"].as_u64() == Some(200), UNSUP)?;
        let models = frame["body"]["models"].as_array().ok_or_else(|| nf(INV))?;
        let max_tokens = qualify_catalog_model(models, provider, model_id, &model.reasoning)?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let off = model.reasoning == "off";
        let mut body = json!({
            "id": invocation_id, "method": "POST", "path": "/v1/pi/stream",
            "body": {
                "model": format!("{provider}/{model_id}"),
                "context": {
                    "systemPrompt": [policy],
                    "messages": [{"role": "user", "content": prompt, "timestamp": now_ms}],
                    "tools": [],
                },
                "options": {
                    "disableReasoning": off, "forceReasoningOff": off, "toolChoice": "none",
                    "maxHttpAttempts": 1, "acceptEmptyResponse": true, "maxTokens": max_tokens,
                    "sessionId": invocation_id, "storeResponses": false,
                },
                "stream": false,
            },
        });
        if !off {
            body["body"]["options"]["reasoning"] = json!(model.reasoning);
        }
        let mut line = serde_json::to_vec(&body).map_err(|_| ns("invalid_solver_setup"))?;
        line.push(b'\n');
        check(line.len() <= 2 * 1024 * 1024, "invalid_solver_setup")?;
        check(session.is_healthy(), "native_process_failed")?;
        session.dispatch_line = line;
        Ok(())
    };
    timed(deadline, op).await.map_err(|e| {
        if e.is::<SolverNotStarted>() {
            e
        } else {
            ns(failure_code(&e))
        }
    })
}

pub(super) async fn dispatch(
    session: &mut OmpSession,
    model: &ModelConfig,
    invocation_id: &str,
    deadline: ExecutionDeadline,
) -> Result<ReceivedTerminal> {
    let (p, m) = model.omp_selection().map_err(|_| nf(INV))?;
    let (provider, model_id, reasoning) = (p.to_owned(), m.to_owned(), model.reasoning.clone());
    let op = async {
        let stdin = session.stdin.as_mut().ok_or_else(|| nf(PIPE))?;
        let (write_fut, read_fut) = (
            write_line(stdin, &session.dispatch_line),
            read_bounded_line(&mut session.stdout, 2 * 1024 * 1024, PIPE),
        );
        tokio::pin!(write_fut, read_fut);
        let (mut write_done, mut write_failed) = (false, false);
        let line = loop {
            tokio::select! {
                res = &mut write_fut, if !write_done => { write_done = true; write_failed = res.is_err(); }
                res = &mut read_fut => break res?,
                res = async { session.stderr.as_mut().expect("guarded").await }, if session.stderr.is_some() => {
                    session.stderr = None;
                    res.map_err(|_| nf("native_process_failed"))??;
                }
            }
        };
        let mut frame: Value = serde_json::from_slice(&line).map_err(|_| nf(INV))?;
        check(
            frame["id"].as_str() == Some(invocation_id),
            "native_run_binding_mismatch",
        )?;
        match frame["status"].as_u64() {
            Some(200) => {
                check(!write_failed, PIPE)?;
                if !write_done {
                    with_stderr(&mut session.stderr, write_fut).await?;
                }
                let body = frame
                    .get_mut("body")
                    .map(Value::take)
                    .ok_or_else(|| nf(INV))?;
                Ok(ReceivedTerminal {
                    body,
                    provider,
                    model_id,
                    invocation_id: invocation_id.to_owned(),
                    reasoning,
                })
            }
            Some(499) if Instant::now() >= deadline.at => Err(nf("model_deadline_exceeded")),
            Some(401 | 403) => Err(nf("native_auth_unavailable")),
            Some(_) => Err(nf(STREAM)),
            None => Err(nf(INV)),
        }
    };
    timed(deadline.at, op).await
}

pub(super) async fn cleanup(mut session: OmpSession, deadline: ExecutionDeadline) {
    session.stdin.take();
    let grace =
        Duration::from_millis(250).min(deadline.at.saturating_duration_since(Instant::now()));
    if grace.is_zero() || !matches!(timeout(grace, session.child.wait()).await, Ok(Ok(_))) {
        let _ = session.stop_and_observe().await;
    }
    drop(session);
}

fn parse_phase(val: Option<&Value>) -> Result<Option<(String, String)>> {
    let Some(Value::String(sig)) = val else {
        return check(val.is_none_or(Value::is_null), INV).map(|()| None);
    };
    if !sig.starts_with('{') {
        return Ok(None);
    }
    let v: Value = serde_json::from_str(sig).map_err(|_| nf(INV))?;
    let id = str_of(&v["id"])?;
    check(v["v"].as_u64() == Some(1) && !id.is_empty(), INV)?;
    match v.get("phase") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(p)) => Ok(Some((id.to_owned(), p.clone()))),
        _ => Err(nf(INV)),
    }
}

fn extract_text(msg: &Value) -> Result<String> {
    let content = msg["content"].as_array().ok_or_else(|| nf(INV))?;
    check(content.len() <= 4096, LIM)?;
    let (mut total, mut has_phased, mut parts) = (0usize, false, Vec::new());
    for part in content {
        check(part.is_object(), INV)?;
        match part["type"].as_str() {
            Some("thinking") => total = total.saturating_add(str_of(&part["thinking"])?.len()),
            Some("redactedThinking") => total = total.saturating_add(str_of(&part["data"])?.len()),
            Some("text") => {
                let text = str_of(&part["text"])?;
                total = total.saturating_add(text.len());
                let phased = parse_phase(part.get("textSignature"))?;
                has_phased |= phased.is_some();
                parts.push((text, phased));
            }
            Some(_) => return Err(nf(UNSUP)),
            None => return Err(nf(INV)),
        }
        check(total <= MAX_OUTPUT, LIM)?;
    }
    let (mut output, mut final_id) = (String::new(), None::<String>);
    for (text, phased) in parts {
        match (has_phased, phased) {
            (false, _) => output.push_str(text),
            (true, None) => check(text.trim().is_empty(), INV)?,
            (true, Some((_, p))) if matches!(p.as_str(), "commentary" | "partial_answer") => {
                check(final_id.is_none(), INV)?
            }
            (true, Some((id, p))) if p == "final_answer" => {
                check(*final_id.get_or_insert(id.clone()) == id, INV)?;
                output.push_str(text);
            }
            _ => return Err(nf(INV)),
        }
    }
    check(!has_phased || final_id.is_some(), INV)?;
    check(!output.trim().is_empty(), INV)?;
    check(output.len() <= MAX_OUTPUT, LIM)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog_entry(
        provider: &str,
        id: &str,
        kind: Option<&str>,
        reasoning: Option<bool>,
        efforts: Option<&[&str]>,
        max_tokens: Option<u64>,
    ) -> Value {
        json!({
            "provider": provider,
            "id": id,
            "kind": kind,
            "reasoning": reasoning,
            "thinking": efforts.map(|e| json!({"efforts": e})),
            "maxTokens": max_tokens,
        })
    }

    fn verify_message(
        body: &Value,
        (provider, model_id, invocation_id, reasoning): (&str, &str, &str, &str),
        reported: &mut NativeReportedEvidence,
    ) -> Result<String> {
        ReceivedTerminal {
            body: body.clone(),
            provider: provider.into(),
            model_id: model_id.into(),
            invocation_id: invocation_id.into(),
            reasoning: reasoning.into(),
        }
        .verify_message(reported)
    }

    fn base_message(content: Value) -> Value {
        json!({
            "message": {
                "role": "assistant",
                "provider": "opencode-go",
                "model": "glm-5.3",
                "stopReason": "stop",
                "content": content,
            }
        })
    }

    #[test]
    fn catalog_qualification_checks_uniqueness_kind_and_reasoning() {
        let models = vec![
            catalog_entry(
                "google",
                "gemini-2.5-flash",
                None,
                Some(true),
                Some(&["low", "medium", "high"]),
                Some(8192),
            ),
            catalog_entry(
                "google",
                "gemini-2.5-flash-image",
                Some("image"),
                Some(false),
                None,
                None,
            ),
            catalog_entry("custom", "dup", Some("chat"), Some(false), None, None),
            catalog_entry("custom", "dup", Some("chat"), Some(false), None, None),
        ];

        assert_eq!(
            qualify_catalog_model(&models, "google", "gemini-2.5-flash", "off").unwrap(),
            8192
        );
        assert_eq!(
            qualify_catalog_model(&models, "google", "gemini-2.5-flash", "high").unwrap(),
            8192
        );
        let err = qualify_catalog_model(&models, "google", "gemini-2.5-flash", "max").unwrap_err();
        assert_eq!(failure_code(&err), "native_api_unsupported");
        assert!(!execution_may_have_started(&err));
        let err =
            qualify_catalog_model(&models, "google", "gemini-2.5-flash-image", "off").unwrap_err();
        assert_eq!(failure_code(&err), "native_api_unsupported");
        assert!(!execution_may_have_started(&err));
        let err = qualify_catalog_model(&models, "google", "missing", "off").unwrap_err();
        assert_eq!(failure_code(&err), "native_auth_unavailable");
        assert!(!execution_may_have_started(&err));
        let err = qualify_catalog_model(&models, "custom", "dup", "off").unwrap_err();
        assert_eq!(failure_code(&err), "native_api_unsupported");
        assert!(!execution_may_have_started(&err));
    }

    #[test]
    fn verifies_honest_provenance_and_upstream_fields() {
        let mut body = base_message(json!([{"type": "text", "text": "{\"answer\":\"ok\"}"}]));
        body["message"]["upstreamProvider"] = json!("upstream-prov");
        body["message"]["upstreamModel"] = json!("claude-sonnet-4-5");
        let mut reported = NativeReportedEvidence::default();
        let output = verify_message(
            &body,
            ("opencode-go", "glm-5.3", "inv-1", "high"),
            &mut reported,
        )
        .unwrap();
        assert_eq!(output, "{\"answer\":\"ok\"}");
        assert_eq!(reported.provider.as_ref().unwrap().value, "opencode-go");
        assert_eq!(
            reported.provider.as_ref().unwrap().source,
            EvidenceSource::AdapterContract
        );
        assert!(reported.model.is_none());
        assert_eq!(
            reported.winner_provider.as_ref().unwrap().value,
            "upstream-prov"
        );
        assert_eq!(
            reported.winner_provider.as_ref().unwrap().source,
            EvidenceSource::NativeEnvelope
        );
        assert_eq!(
            reported.winner_model.as_ref().unwrap().value,
            "claude-sonnet-4-5"
        );
        assert_eq!(reported.run_id.as_ref().unwrap().value, "inv-1");
        assert_eq!(reported.reasoning_effort.as_ref().unwrap().value, "high");

        let mut wrong = base_message(json!([{"type": "text", "text": "x"}]));
        wrong["message"]["provider"] = json!("fallback-provider");
        let mut mismatch_rep = NativeReportedEvidence::default();
        let err = verify_message(
            &wrong,
            ("opencode-go", "glm-5.3", "inv-2", "high"),
            &mut mismatch_rep,
        )
        .unwrap_err();
        assert_eq!(failure_code(&err), "native_provenance_mismatch");
        assert_eq!(
            mismatch_rep.provider.as_ref().unwrap().value,
            "fallback-provider"
        );
        assert_eq!(
            mismatch_rep.provider.as_ref().unwrap().source,
            EvidenceSource::NativeEnvelope
        );

        let mut bad_upstream = base_message(json!([{"type": "text", "text": "x"}]));
        bad_upstream["message"]["upstreamModel"] = json!("bad model with spaces!");
        let err = verify_message(
            &bad_upstream,
            ("opencode-go", "glm-5.3", "inv-3", "high"),
            &mut Default::default(),
        )
        .unwrap_err();
        assert_eq!(failure_code(&err), "native_envelope_invalid");
    }

    #[test]
    fn enforces_phase_and_content_variant_rules() {
        let sig = |id: &str, phase: &str| {
            serde_json::to_string(&json!({"v": 1, "id": id, "phase": phase})).unwrap()
        };
        let good = base_message(json!([
            {"type": "thinking", "thinking": "scratchpad"},
            {"type": "redactedThinking", "data": "opaque-encrypted-blob"},
            {"type": "text", "text": "let me think", "textSignature": sig("m1", "commentary")},
            {"type": "text", "text": "{\"ans", "textSignature": sig("m2", "final_answer")},
            {"type": "text", "text": "wer\":\"ok\"}", "textSignature": sig("m2", "final_answer")},
        ]));
        let output = verify_message(
            &good,
            ("opencode-go", "glm-5.3", "inv-1", "high"),
            &mut Default::default(),
        )
        .unwrap();
        assert_eq!(output, "{\"answer\":\"ok\"}");

        let commentary_only = base_message(json!([
            {"type": "text", "text": "still thinking", "textSignature": sig("m1", "commentary")},
        ]));
        assert_eq!(
            failure_code(
                &verify_message(
                    &commentary_only,
                    ("opencode-go", "glm-5.3", "inv-2", "high"),
                    &mut Default::default(),
                )
                .unwrap_err()
            ),
            "native_envelope_invalid"
        );

        let mixed = base_message(json!([
            {"type": "text", "text": "stray"},
            {"type": "text", "text": "final", "textSignature": sig("m1", "final_answer")},
        ]));
        assert_eq!(
            failure_code(
                &verify_message(
                    &mixed,
                    ("opencode-go", "glm-5.3", "inv-3", "high"),
                    &mut Default::default(),
                )
                .unwrap_err()
            ),
            "native_envelope_invalid"
        );

        let missing_data = base_message(json!([
            {"type": "redactedThinking"},
            {"type": "text", "text": "ok"},
        ]));
        assert_eq!(
            failure_code(
                &verify_message(
                    &missing_data,
                    ("opencode-go", "glm-5.3", "inv-4", "high"),
                    &mut Default::default(),
                )
                .unwrap_err()
            ),
            "native_envelope_invalid"
        );
        let huge_redacted = base_message(json!([
            {"type": "redactedThinking", "data": "x".repeat(MAX_OUTPUT + 1)},
            {"type": "text", "text": "ok"},
        ]));
        assert_eq!(
            failure_code(
                &verify_message(
                    &huge_redacted,
                    ("opencode-go", "glm-5.3", "inv-5", "high"),
                    &mut Default::default(),
                )
                .unwrap_err()
            ),
            "native_output_limit"
        );

        let tool_call = base_message(json!([{"type": "toolCall", "name": "bash"}]));
        assert_eq!(
            failure_code(
                &verify_message(
                    &tool_call,
                    ("opencode-go", "glm-5.3", "inv-6", "high"),
                    &mut Default::default(),
                )
                .unwrap_err()
            ),
            "native_api_unsupported"
        );
        let mut pause_turn = base_message(json!([{"type": "text", "text": "ok"}]));
        pause_turn["message"]["stopDetails"] = json!({"type": "pause_turn"});
        assert_eq!(
            failure_code(
                &verify_message(
                    &pause_turn,
                    ("opencode-go", "glm-5.3", "inv-7", "high"),
                    &mut Default::default(),
                )
                .unwrap_err()
            ),
            "native_envelope_invalid"
        );
    }

    #[test]
    fn missing_configured_env_fails_closed_before_launch() {
        let dir = tempfile::tempdir().unwrap();
        let route = OmpConfig {
            env: vec!["AGMI_DEFINITELY_MISSING_TEST_BROKER_VAR".into()],
            ..Default::default()
        };
        let err = spawn(Path::new("/bin/true"), dir.path(), &route)
            .err()
            .unwrap();
        assert_eq!(failure_code(&err), "invalid_solver_setup");
        assert!(!execution_may_have_started(&err));
    }
}
