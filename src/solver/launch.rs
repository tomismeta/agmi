use super::contract::*;
use super::*;

pub(crate) struct PendingLaunch {
    model: ModelConfig,
    request: NativeRequest,
    invocation_id: String,
    input: Vec<u8>,
    executable: PathBuf,
    args: Vec<String>,
    protocol: NativeProtocol,
    omp_qualification: Option<std::sync::Arc<omp::qualification::Qualified>>,
    scratch: Scratch,
    deadline: ExecutionDeadline,
    preflight_started_at: i64,
}
#[derive(Clone, Copy)]
pub(crate) struct ExecutionDeadline {
    pub at: tokio::time::Instant,
    pub unix_seconds: i64,
}

impl ExecutionDeadline {
    pub(super) fn unix_millis(self) -> u64 {
        // Only the monotonic deadline controls local execution. For native
        // bridges, project its remaining budget onto the wall clock without
        // rounding up to another second or reusing a preflight duration.
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let remaining = self
            .at
            .saturating_duration_since(tokio::time::Instant::now());
        u64::try_from(wall.saturating_add(remaining).as_millis()).unwrap_or(u64::MAX)
    }
}
pub(crate) enum PreflightStart {
    Started(PreflightFlight),
    Finished(NativeCompletion),
}
pub(crate) enum PreflightCompletion {
    Pending(PendingLaunch),
    Finished(NativeCompletion),
}
pub(crate) enum InferenceStart {
    Started(Box<InferenceFlight>),
    Finished(Box<NativeCompletion>),
}
pub(crate) struct PreflightFlight {
    child: Option<OwnedChild>,
    model: ModelConfig,
    request: NativeRequest,
    invocation_id: String,
    prompt: String,
    executable: PathBuf,
    scratch: Scratch,
    deadline: tokio::time::Instant,
    execution_deadline: ExecutionDeadline,
    started_at: i64,
}
pub(crate) struct InferenceFlight {
    child: OwnedChild,
    pending: PendingLaunch,
    spawned_at: i64,
}

pub(crate) struct ReceivedInference(Received);

enum Received {
    Finished(NativeCompletion),
    Omp {
        terminal: Result<omp::ReceivedTerminal>,
        model: String,
        request: NativeRequest,
        evidence: NativeAttemptCompletion,
    },
}

impl ReceivedInference {
    pub(crate) fn finish(self) -> NativeCompletion {
        match self.0 {
            Received::Finished(completion) => completion,
            Received::Omp {
                terminal,
                model,
                request,
                mut evidence,
            } => {
                // The receiving controller is the sole owner that can validate
                // a delivered omp terminal or classify its absence on shutdown.
                let envelope = terminal.and_then(|item| item.verify(model, &mut evidence.reported));
                if !envelope.as_ref().is_err_and(execution_may_have_started) {
                    evidence.cancellation.remote_run_stop = RemoteRunStop::NotRequested;
                }
                let result = envelope.and_then(|output| validated_result(&request, output));
                inference_completion(result, evidence)
            }
        }
    }
}

fn validated_result(
    request: &NativeRequest,
    (provider, model, run_id, output): (String, String, String, String),
) -> Result<NativeArtifact> {
    ensure!(
        safe_identifier(&run_id),
        NativeFailure("native_run_binding_mismatch")
    );
    match request {
        NativeRequest::Answer(task) => {
            let artifact = validate_artifact(&output, task.request())?;
            Ok(NativeArtifact::validated(
                request,
                SolverResult {
                    answer: artifact.answer,
                    score: artifact.score,
                    reasoning: artifact.reasoning,
                    provider,
                    model,
                    run_id,
                },
            ))
        }
        NativeRequest::Grade(task) => {
            let artifact = validate_artifact(&output, task.request())?;
            Ok(NativeArtifact::validated(
                request,
                SolverResult {
                    answer: artifact.answer,
                    score: artifact.score,
                    reasoning: artifact.reasoning,
                    provider,
                    model,
                    run_id,
                },
            ))
        }
        NativeRequest::Sharpen(task) => {
            let artifact = validate_sharpen_artifact(&output, task.request())?;
            Ok(NativeArtifact::validated(
                request,
                SolverResult {
                    answer: artifact.answer,
                    score: artifact.score,
                    reasoning: artifact.reasoning,
                    provider,
                    model,
                    run_id,
                },
            ))
        }
        NativeRequest::Select(_) => {
            let artifact = validate_select_artifact(&output)?;
            Ok(NativeArtifact::Select(SelectArtifact {
                choice: artifact.choice,
                reason_code: artifact.reason_code,
                grade_a: artifact.grade_a,
                grade_b: artifact.grade_b,
                preserves_rules_a: artifact.preserves_rules_a,
                preserves_rules_b: artifact.preserves_rules_b,
                rationale: artifact.rationale,
                provider,
                model,
                run_id,
            }))
        }
    }
}

fn inference_completion(
    result: Result<NativeArtifact>,
    mut facts: NativeAttemptCompletion,
) -> NativeCompletion {
    match result {
        Ok(artifact) => {
            facts.execution = NativeExecution::Completed;
            facts.outcome = NativeOutcome::Captured;
            facts.reason_code = NativeReasonCode::Captured;
            facts.phase = NativePhase::ArtifactValidation;
            facts.collected_at = Some(now());
            NativeCompletion {
                result: Ok(artifact),
                evidence: facts,
            }
        }
        Err(error) => failed(error, facts),
    }
}

pub(crate) fn new_invocation_id() -> Result<String> {
    #[cfg(not(target_env = "musl"))]
    use libc::getentropy;
    // libc omits this declaration on musl, which exports the same POSIX ABI.
    #[cfg(target_env = "musl")]
    unsafe extern "C" {
        fn getentropy(buffer: *mut libc::c_void, length: libc::size_t) -> libc::c_int;
    }
    let mut bytes = [0_u8; 16];
    // SAFETY: the buffer is writable for its full length, below getentropy's limit.
    if unsafe { getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let value = u128::from_be_bytes(bytes);
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        value >> 96,
        (value >> 80) & 0xffff,
        (value >> 64) & 0xffff,
        (value >> 48) & 0xffff,
        value & 0xffff_ffff_ffff,
    ))
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}
fn evidence(
    phase: NativePhase,
    started: Option<i64>,
    spawned: Option<i64>,
) -> NativeAttemptCompletion {
    NativeAttemptCompletion {
        phase,
        execution: NativeExecution::NotStarted,
        outcome: NativeOutcome::NotStarted,
        reason_code: NativeReasonCode::InvalidSolverSetup,
        grade_failure: None,
        collected_at: Some(now()),
        preflight_started_at: started,
        inference_spawned_at: spawned,
        reported: Default::default(),
        cancellation: Default::default(),
    }
}
fn failed(error: anyhow::Error, mut facts: NativeAttemptCompletion) -> NativeCompletion {
    let code = NativeReasonCode::from_error(&error);
    facts.reason_code = code;
    facts.grade_failure = error.downcast_ref::<GradeFailure>().copied();
    facts.collected_at = Some(now());
    if facts.inference_spawned_at.is_some() && execution_may_have_started(&error) {
        facts.execution = NativeExecution::Unknown;
        facts.outcome = NativeOutcome::Unknown;
        if completed_artifact_invalid(&error) {
            facts.phase = NativePhase::ArtifactValidation;
            facts.execution = NativeExecution::Completed;
            facts.outcome = NativeOutcome::Invalid;
        }
    }
    if facts.cancellation.local_process_stop == LocalProcessStop::NotRequested
        && matches!(
            code,
            NativeReasonCode::ModelDeadlineExceeded
                | NativeReasonCode::NativeProcessCancelled
                | NativeReasonCode::HermesTimeout
                | NativeReasonCode::HermesCancelled
                | NativeReasonCode::OpenclawTimeout
                | NativeReasonCode::OpenclawAborted
        )
    {
        facts.cancellation = CancellationEvidence {
            requested_at: (code == NativeReasonCode::ModelDeadlineExceeded).then(now),
            local_process_stop: LocalProcessStop::Unknown,
            remote_run_stop: if facts.execution == NativeExecution::Unknown {
                RemoteRunStop::Unknown
            } else {
                RemoteRunStop::NotRequested
            },
        };
    }
    NativeCompletion {
        result: Err(code),
        evidence: facts,
    }
}
/// Allocate private preflight state and start any immediate native discovery.
pub(crate) fn start_preflight(
    request: NativeRequest,
    selection: ModelSelection,
    total_budget: Duration,
) -> PreflightStart {
    start_preflight_with_invocation(request, selection, total_budget, None)
}

pub(crate) fn start_preflight_with_invocation(
    request: NativeRequest,
    selection: ModelSelection,
    total_budget: Duration,
    invocation_id: Option<String>,
) -> PreflightStart {
    let started = tokio::time::Instant::now();
    let setup = || -> Result<PreflightFlight> {
        let deadline = started
            .checked_add(total_budget)
            .filter(|_| !total_budget.is_zero())
            .context(SolverNotStarted("model_deadline_exceeded"))?;
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_add(total_budget);
        let execution_deadline = ExecutionDeadline {
            at: deadline,
            unix_seconds: i64::try_from(wall.as_secs())
                .unwrap_or(i64::MAX)
                .saturating_add(i64::from(wall.subsec_nanos() != 0)),
        };
        let model = selection.config();
        ensure!(
            ModelSelection::new(&model)? == selection,
            SolverNotStarted("invalid_solver_setup")
        );
        let invocation_id = match invocation_id {
            Some(id) => {
                ensure!(
                    safe_identifier(&id),
                    SolverNotStarted("invalid_solver_setup")
                );
                id
            }
            None => new_invocation_id()?,
        };
        let prompt = match model.harness {
            Harness::Omp => String::new(),
            Harness::Openclaw => request.prompt_envelope_for(true)?,
            Harness::Hermes => {
                // Non-OpenAI Hermes providers (e.g. opencode-go, openrouter)
                // may use chat_completions without strict json_schema overrides;
                // include the trailing output_requirement inside the envelope.
                let (provider, _) = model.hermes_selection();
                let needs_recency = provider != "openai-codex" && provider != "openai";
                request.prompt_envelope_for(needs_recency)?
            }
        };
        let scratch = Scratch::new()?;
        let executable = resolve_executable(&model.executable)
            .map_err(|e| e.context(SolverNotStarted("executable_unavailable")))?;
        ensure!(
            tokio::time::Instant::now() < deadline,
            SolverNotStarted("model_deadline_exceeded")
        );
        let child = match model.harness {
            Harness::Hermes => Some(spawn_native(
                &executable,
                &["--print-runtime-command".into()],
                &scratch.0,
            )?),
            Harness::Openclaw | Harness::Omp => None,
        };
        let started_at = now();
        Ok(PreflightFlight {
            child,
            model,
            request,
            invocation_id,
            prompt,
            executable,
            scratch,
            deadline,
            execution_deadline,
            started_at,
        })
    };
    match setup() {
        Ok(flight) => PreflightStart::Started(flight),
        Err(error) => {
            PreflightStart::Finished(failed(error, evidence(NativePhase::Preflight, None, None)))
        }
    }
}
impl PreflightFlight {
    pub fn preflight_started_at(&self) -> i64 {
        self.started_at
    }
    pub async fn collect(mut self) -> PreflightCompletion {
        let facts = evidence(NativePhase::Preflight, Some(self.started_at), None);
        let deadline = self.deadline;
        let operation = async {
            let bytes = if let Some(child) = &mut self.child {
                collect_native_evidence(
                    child,
                    Vec::new(),
                    NativeProtocol::Discovery,
                    None,
                    &mut Default::default(),
                )
                .await?
            } else {
                Vec::new()
            };
            let mut omp_qualification = None;
            let (executable, mut args, protocol) = match self.model.harness {
                Harness::Hermes => {
                    let runtime: Vec<String> = serde_json::from_slice(&bytes)
                        .map_err(|_| NativeFailure("native_envelope_invalid"))?;
                    ensure!(
                        runtime.len() == 4
                            && runtime[1] == "-I"
                            && runtime[2] == "-c"
                            && Path::new(&runtime[0]).is_absolute(),
                        NativeFailure("native_envelope_invalid")
                    );
                    (
                        PathBuf::from(&runtime[0]),
                        vec![
                            "-I".into(),
                            "-c".into(),
                            HERMES_BRIDGE.into(),
                            runtime[3].clone(),
                        ],
                        NativeProtocol::Hermes,
                    )
                }
                Harness::Openclaw => {
                    let node = resolve_executable(Path::new("node"))
                        .map_err(|e| e.context(SolverNotStarted("executable_unavailable")))?;
                    (
                        node,
                        vec![
                            "--input-type=module".into(),
                            "-e".into(),
                            OPENCLAW_BRIDGE.into(),
                            path_string(&self.executable)?,
                        ],
                        NativeProtocol::Openclaw,
                    )
                }
                Harness::Omp => {
                    omp_qualification = omp::qualification::qualify(
                        &self.model,
                        &self.executable,
                        self.execution_deadline,
                    )
                    .await?;
                    (self.executable.clone(), Vec::new(), NativeProtocol::Omp)
                }
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let seconds = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() != 0));
            let policy = self.request.policy_prompt();
            let input = match protocol {
                NativeProtocol::Hermes => {
                    let (hermes_provider, hermes_model) = self.model.hermes_selection();
                    let (schema_name, schema_body) = self.request.output_schema();
                    let mut body = json!({
                        "invocation_id": self.invocation_id,
                        "output_schema": {
                            "name": schema_name,
                            "schema": schema_body,
                        },
                        "model": hermes_model,
                        "reasoning": self.model.reasoning,
                        "hermes_api_url": self.model.hermes_api_url,
                        "timeout_seconds": seconds,
                        "deadline_unix_ms": self.execution_deadline.unix_millis(),
                        "policy": policy,
                        "prompt": self.prompt,
                    });
                    if hermes_provider != "openai-codex" {
                        body["provider"] = json!(hermes_provider);
                        if self.model.hermes_api_url != crate::config::default_hermes_api_url() {
                            body["hermes_api_url_explicit"] = json!(true);
                        }
                    }
                    serde_json::to_vec(&body)?
                }
                NativeProtocol::Openclaw => encode_openclaw_input(
                    &self.model,
                    self.execution_deadline.unix_millis(),
                    policy,
                    &self.prompt,
                    &self.invocation_id,
                )?,
                NativeProtocol::Omp => {
                    let prepared = omp::prepare(
                        &self.model,
                        &self.request,
                        &self.invocation_id,
                        &self.scratch.0,
                        self.execution_deadline,
                    )?;
                    args = prepared.args;
                    prepared.input
                }
                NativeProtocol::Discovery => unreachable!(),
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            ensure!(
                !remaining.is_zero(),
                SolverNotStarted("model_deadline_exceeded")
            );
            Ok((executable, args, protocol, input, omp_qualification))
        };
        let result = tokio::time::timeout_at(deadline, operation).await;
        // The child/process group is stopped before its workspace is handed off,
        // including when collection fails. Cancellation drops self in field order.
        drop(self.child);
        match result {
            Ok(Ok((executable, args, protocol, input, omp_qualification))) => {
                PreflightCompletion::Pending(PendingLaunch {
                    model: self.model,
                    request: self.request,
                    invocation_id: self.invocation_id,
                    input,
                    executable,
                    args,
                    protocol,
                    omp_qualification,
                    scratch: self.scratch,
                    deadline: self.execution_deadline,
                    preflight_started_at: self.started_at,
                })
            }
            Ok(Err(error)) => PreflightCompletion::Finished(failed(error, facts)),
            Err(_) => PreflightCompletion::Finished(failed(
                NativeFailure("model_deadline_exceeded").into(),
                facts,
            )),
        }
    }
}
impl PendingLaunch {
    pub(crate) fn remaining_execution_budget(&self) -> Duration {
        self.deadline
            .at
            .saturating_duration_since(tokio::time::Instant::now())
    }
    pub(crate) fn execution_deadline(&self) -> ExecutionDeadline {
        self.deadline
    }
    pub fn start(self, deadline: ExecutionDeadline) -> InferenceStart {
        let facts = evidence(
            NativePhase::Inference,
            Some(self.preflight_started_at),
            None,
        );
        let current = tokio::time::Instant::now();
        if deadline.at <= current
            || deadline.at != self.deadline.at
            || deadline.unix_seconds != self.deadline.unix_seconds
        {
            return InferenceStart::Finished(Box::new(failed(
                SolverNotStarted("model_deadline_exceeded").into(),
                facts,
            )));
        }
        let spawned = if self.model.harness == Harness::Omp {
            self.omp_qualification
                .as_deref()
                .map_or(
                    Ok(self.executable.as_path()),
                    omp::qualification::Qualified::executable,
                )
                .and_then(|executable| {
                    omp::spawn(
                        executable,
                        &self.args,
                        &self.scratch.0,
                        self.model.omp.as_ref().unwrap_or(&Default::default()),
                    )
                })
        } else {
            spawn_native(&self.executable, &self.args, &self.scratch.0)
        };
        match spawned {
            Ok(child) => InferenceStart::Started(Box::new(InferenceFlight {
                child,
                pending: self,
                spawned_at: now(),
            })),
            Err(error) => InferenceStart::Finished(Box::new(failed(error, facts))),
        }
    }
    pub fn preflight_started_at(&self) -> i64 {
        self.preflight_started_at
    }
}
impl InferenceFlight {
    pub fn inference_spawned_at(&self) -> i64 {
        self.spawned_at
    }
    #[cfg(test)]
    pub async fn collect(self) -> NativeCompletion {
        self.receive().await.finish()
    }

    pub(crate) async fn receive(mut self) -> ReceivedInference {
        let mut facts = evidence(
            NativePhase::Inference,
            Some(self.pending.preflight_started_at),
            Some(self.spawned_at),
        );
        let deadline = self.pending.deadline;
        if deadline.at <= tokio::time::Instant::now() {
            return ReceivedInference(Received::Finished(failed(
                NativeFailure("model_deadline_exceeded").into(),
                facts,
            )));
        }
        facts.reported.prompt_channel = Some(Reported {
            value: match self.pending.model.harness {
                Harness::Hermes | Harness::Omp => "privileged_policy",
                Harness::Openclaw => "shared_gateway_message",
            }
            .into(),
            source: EvidenceSource::AdapterContract,
        });
        let p = &mut self.pending;
        let input = std::mem::take(&mut p.input);
        if matches!(p.protocol, NativeProtocol::Omp) {
            let terminal = omp::collect(
                &mut self.child,
                input,
                deadline,
                &mut facts,
                p.omp_qualification.as_deref(),
            )
            .await;
            let PendingLaunch { model, request, .. } = self.pending;
            return ReceivedInference(Received::Omp {
                terminal,
                model: model.model,
                request,
                evidence: facts,
            });
        }
        let operation = async {
            let bytes = collect_native_evidence(
                &mut self.child,
                input,
                p.protocol,
                Some(p.invocation_id.as_str()),
                &mut facts.reported,
            )
            .await?;
            let value = serde_json::from_slice(&bytes)
                .map_err(|_| NativeFailure("native_envelope_invalid"))?;
            let output = match p.model.harness {
                Harness::Hermes => {
                    let result: HermesOutput = serde_json::from_value(value)
                        .map_err(|_| NativeFailure("native_envelope_invalid"))?;
                    let (expected_provider, expected_model) = p.model.hermes_selection();
                    let expected_effort = if p.model.reasoning == "none" {
                        "off"
                    } else {
                        p.model.reasoning.as_str()
                    };
                    ensure!(
                        result.provider == expected_provider
                            && result.model == expected_model
                            && result.reasoning_effort == expected_effort
                            && result.fallback_used != Some(true)
                            && result.tool_count.is_none_or(|count| count == 0),
                        NativeFailure("native_provenance_mismatch")
                    );
                    ensure!(
                        result.run_id == p.invocation_id
                            && valid_native_turn(&result.native_turn_id, &p.invocation_id),
                        NativeFailure("native_run_binding_mismatch")
                    );
                    (result.provider, result.model, result.run_id, result.output)
                }
                Harness::Openclaw => {
                    if let Some(error) = openclaw_failure(&value) {
                        return Err(error.into());
                    }
                    ensure!(
                        value.get("ok") == Some(&Value::Bool(true))
                            && value.get("status").and_then(Value::as_str) == Some("ok")
                            && value.get("error").is_none(),
                        NativeFailure("native_envelope_invalid")
                    );
                    let (provider, model) = p
                        .model
                        .model
                        .split_once('/')
                        .context(NativeFailure("native_provenance_mismatch"))?;
                    ensure!(
                        value.get("provider").and_then(Value::as_str) == Some(provider)
                            && value.get("model").and_then(Value::as_str) == Some(model),
                        NativeFailure("native_provenance_mismatch")
                    );
                    validate_gateway_evidence(&value, &p.model, &p.invocation_id)?;
                    let output = value
                        .get("final")
                        .and_then(Value::as_str)
                        .context(NativeFailure("native_envelope_invalid"))?
                        .to_owned();
                    let run = value
                        .get("runId")
                        .and_then(Value::as_str)
                        .context(NativeFailure("native_run_binding_mismatch"))?
                        .to_owned();
                    (provider.to_owned(), p.model.model.clone(), run, output)
                }
                Harness::Omp => unreachable!("omp terminal collected separately"),
            };
            validated_result(&p.request, output)
        };
        let result = tokio::time::timeout_at(deadline.at, operation)
            .await
            .unwrap_or_else(|_| Err(NativeFailure("model_deadline_exceeded").into()));
        drop(self.child);
        drop(self.pending.scratch);
        ReceivedInference(Received::Finished(inference_completion(result, facts)))
    }
}
