use super::contract::*;
use super::*;

enum PreflightProcess {
    Hermes(OwnedChild),
    Omp(Box<omp::OmpSession>),
    Openclaw,
    Spool,
}

enum NativePayload {
    Hermes { policy: String, prompt: String },
    Openclaw { policy: String, prompt: String },
}

enum PendingTransport {
    Native {
        executable: PathBuf,
        arg0: Option<PathBuf>,
        args: Vec<String>,
        protocol: NativeProtocol,
        payload: NativePayload,
    },
    Omp(Box<omp::OmpSession>),
    Spool(Box<spool::PendingSpool>),
}

pub(crate) struct PendingLaunch {
    // Keep any live session strictly before `scratch` so Drop tears it down before TMPDIR removal.
    transport: PendingTransport,
    model: ModelConfig,
    request: NativeRequest,
    invocation_id: String,
    scratch: Scratch,
    deadline: ExecutionDeadline,
    preflight_started_at: i64,
}
#[derive(Clone, Copy)]
pub(crate) struct ExecutionDeadline {
    pub at: tokio::time::Instant,
    pub unix_seconds: i64,
    pub controlling_limit: ControllingTimeoutLimit,
}

impl ExecutionDeadline {
    #[cfg(test)]
    pub(crate) fn from_budget_capped(budget: Duration, max_unix_seconds: i64) -> Option<Self> {
        if budget.is_zero() || max_unix_seconds <= 0 {
            return None;
        }
        let now_instant = tokio::time::Instant::now();
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let cap_wall = Duration::from_secs(u64::try_from(max_unix_seconds).ok()?);
        let remaining_cap = cap_wall.checked_sub(wall_now)?;
        let slot_ns = u64::try_from(budget.as_nanos()).unwrap_or(u64::MAX);
        let wall_ns = u64::try_from(remaining_cap.as_nanos()).unwrap_or(u64::MAX);
        let effective_ns = crate::decision::answer_loop::clamp(slot_ns, wall_ns, u64::MAX)?;
        let controlling_limit = if slot_ns <= wall_ns {
            ControllingTimeoutLimit::SlotTimeout
        } else {
            ControllingTimeoutLimit::WallHeadroom
        };
        let effective = Duration::from_nanos(effective_ns);
        let at = now_instant.checked_add(effective)?;
        let target_wall = wall_now.saturating_add(effective);
        let unix_seconds = i64::try_from(target_wall.as_secs())
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(target_wall.subsec_nanos() != 0))
            .min(max_unix_seconds);
        Some(Self {
            at,
            unix_seconds,
            controlling_limit,
        })
    }

    pub(crate) fn from_run_deadlines(
        slot_timeout: Duration,
        run_deadline_at: i64,
        run_deadline_instant: tokio::time::Instant,
    ) -> Option<Self> {
        if run_deadline_at <= 0 {
            return None;
        }
        let now_instant = tokio::time::Instant::now();
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let remaining_mono = run_deadline_instant.checked_duration_since(now_instant)?;
        let cap_wall = Duration::from_secs(u64::try_from(run_deadline_at).ok()?);
        let remaining_wall = cap_wall.checked_sub(wall_now)?;
        let slot_ns = u64::try_from(slot_timeout.as_nanos()).unwrap_or(u64::MAX);
        let wall_ns = u64::try_from(remaining_wall.as_nanos()).unwrap_or(u64::MAX);
        let mono_ns = u64::try_from(remaining_mono.as_nanos()).unwrap_or(u64::MAX);
        let effective_ns = crate::decision::answer_loop::clamp(slot_ns, wall_ns, mono_ns)?;
        let controlling_limit = if slot_ns <= wall_ns && slot_ns <= mono_ns {
            ControllingTimeoutLimit::SlotTimeout
        } else if wall_ns <= mono_ns {
            ControllingTimeoutLimit::WallHeadroom
        } else {
            ControllingTimeoutLimit::MonotonicHeadroom
        };
        let effective = Duration::from_nanos(effective_ns);
        let at = now_instant.checked_add(effective)?;
        let target_wall = wall_now.saturating_add(effective);
        let unix_seconds = i64::try_from(target_wall.as_secs())
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(target_wall.subsec_nanos() != 0))
            .min(run_deadline_at);
        Some(Self {
            at,
            unix_seconds,
            controlling_limit,
        })
    }

    pub(crate) fn expired_limit(self) -> ControllingTimeoutLimit {
        let instant = tokio::time::Instant::now();
        let mono_expired = self
            .at
            .checked_duration_since(instant)
            .filter(|d| !d.is_zero())
            .is_none();
        if mono_expired {
            return self.controlling_limit;
        }
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let wall_expired = u64::try_from(self.unix_seconds)
            .ok()
            .and_then(|s| Duration::from_secs(s).checked_sub(wall_now))
            .filter(|d| !d.is_zero())
            .is_none();
        if wall_expired {
            ControllingTimeoutLimit::WallHeadroom
        } else {
            self.controlling_limit
        }
    }

    pub(super) fn remaining_before_spawn(self) -> Option<(Duration, u64)> {
        if self.unix_seconds <= 0 {
            return None;
        }
        let instant = tokio::time::Instant::now();
        let remaining_mono = self
            .at
            .checked_duration_since(instant)
            .filter(|d| !d.is_zero())?;
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let cap_wall = Duration::from_secs(u64::try_from(self.unix_seconds).ok()?);
        let remaining_wall = cap_wall.checked_sub(wall_now).filter(|d| !d.is_zero())?;
        let remaining = remaining_mono.min(remaining_wall);
        let deadline_ms =
            u64::try_from(wall_now.saturating_add(remaining).as_millis()).unwrap_or(u64::MAX);
        Some((remaining, deadline_ms))
    }
}

#[cfg(test)]
thread_local! {
    static PRE_SPAWN_DELAY: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct PreSpawnDelayGuard;

#[cfg(test)]
impl Drop for PreSpawnDelayGuard {
    fn drop(&mut self) {
        PRE_SPAWN_DELAY.with(|slot| slot.set(None));
    }
}

#[cfg(test)]
pub(crate) fn install_pre_spawn_delay_for_test(delay: Duration) -> PreSpawnDelayGuard {
    PRE_SPAWN_DELAY.with(|slot| slot.set(Some(delay)));
    PreSpawnDelayGuard
}

#[cfg(test)]
fn take_pre_spawn_delay_for_test() -> Option<Duration> {
    PRE_SPAWN_DELAY.with(|slot| slot.take())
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
    // Keep child processes strictly before `scratch` so Drop stops them before TMPDIR removal.
    process: PreflightProcess,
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
enum FlightProcess {
    Native {
        child: Box<OwnedChild>,
        protocol: NativeProtocol,
        input: Vec<u8>,
    },
    Omp(Box<omp::OmpSession>, Option<std::time::Instant>),
    Spool(Box<spool::ActiveSpool>),
}
pub(crate) struct InferenceFlight {
    // Keep the running process strictly before `scratch` so Drop tears it down before TMPDIR removal.
    process: FlightProcess,
    model: ModelConfig,
    request: NativeRequest,
    invocation_id: String,
    scratch: Scratch,
    deadline: ExecutionDeadline,
    preflight_started_at: i64,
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
        deadline: ExecutionDeadline,
    },
    #[cfg(unix)]
    Spool {
        terminal: Result<spool::ReceivedSpool>,
        request: NativeRequest,
        evidence: NativeAttemptCompletion,
        deadline: ExecutionDeadline,
    },
}

fn request_stage_name(request: &NativeRequest) -> &'static str {
    match request {
        NativeRequest::Answer(_) => "answer",
        NativeRequest::Grade(_) => "judge",
        NativeRequest::Sharpen(_) => "sharpen",
        NativeRequest::Select(_) => "select",
    }
}

fn is_timeout_reason(code: NativeReasonCode) -> bool {
    matches!(
        code,
        NativeReasonCode::ModelDeadlineExceeded
            | NativeReasonCode::HermesTimeout
            | NativeReasonCode::OpenclawTimeout
    )
}

fn attach_timeout_attribution(
    mut comp: NativeCompletion,
    deadline: ExecutionDeadline,
    harness: Harness,
    request: &NativeRequest,
) -> NativeCompletion {
    if is_timeout_reason(comp.evidence.reason_code) {
        comp.diagnostics.timeout_attribution = Some(TimeoutAttribution {
            controlling_limit: deadline.expired_limit(),
            adapter: super::contract::harness_label(harness),
            stage: request_stage_name(request),
        });
    }
    comp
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
                deadline,
            } => {
                // The receiving controller is the sole owner that can validate
                // a delivered omp terminal or classify its absence on shutdown.
                let envelope = terminal.and_then(|item| item.verify(model, &mut evidence.reported));
                if !envelope.as_ref().is_err_and(execution_may_have_started) {
                    evidence.cancellation.remote_run_stop = RemoteRunStop::NotRequested;
                }
                let result = envelope.and_then(|output| validated_result(&request, output));
                let comp = inference_completion(result, evidence);
                attach_timeout_attribution(comp, deadline, Harness::Omp, &request)
            }
            #[cfg(unix)]
            Received::Spool {
                terminal,
                request,
                mut evidence,
                deadline,
            } => {
                let envelope = terminal.and_then(|item| item.verify(&mut evidence.reported));
                let result = envelope.and_then(|output| validated_result(&request, output));
                let comp = inference_completion(result, evidence);
                attach_timeout_attribution(comp, deadline, Harness::Spool, &request)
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
            let artifact =
                validate_answer_artifact(&output, task.request(), task.allow_prose_invalid())?;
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
                diagnostics: Default::default(),
            }
        }
        Err(error) => failed(error, facts),
    }
}

pub(crate) fn new_invocation_id() -> Result<String> {
    let mut bytes = [0_u8; 16];
    crate::os::account::fill_entropy(&mut bytes)?;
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
    crate::fs_util::now_unix_seconds()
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
        select_failure: None,
        process_failure: None,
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
    facts.select_failure = error.downcast_ref::<SelectFailure>().copied();
    facts.process_failure = error.downcast_ref::<ProcessFailureEvidence>().copied();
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
    let rationale_detail = error.downcast_ref::<SelectRationaleLengthDetail>().copied();
    NativeCompletion {
        result: Err(code),
        evidence: facts,
        diagnostics: NativeCompletionDiagnostics {
            timeout_attribution: None,
            select_rationale_chars: rationale_detail.map(|d| d.chars),
            select_rationale_limit: rationale_detail.map(|d| d.limit),
        },
    }
}
/// Allocate private preflight state and start any immediate native discovery.
pub(crate) fn start_preflight(
    request: NativeRequest,
    selection: ModelSelection,
    total_budget: Duration,
) -> PreflightStart {
    let harness = selection.config().harness;
    let stage = request_stage_name(&request);
    let started = tokio::time::Instant::now();
    let Some(deadline) = started
        .checked_add(total_budget)
        .filter(|_| !total_budget.is_zero())
    else {
        let mut comp = failed(
            SolverNotStarted("model_deadline_exceeded").into(),
            evidence(NativePhase::Preflight, None, None),
        );
        comp.diagnostics.timeout_attribution = Some(TimeoutAttribution {
            controlling_limit: ControllingTimeoutLimit::SlotTimeout,
            adapter: super::contract::harness_label(harness),
            stage,
        });
        return PreflightStart::Finished(comp);
    };
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(total_budget);
    let execution_deadline = ExecutionDeadline {
        at: deadline,
        unix_seconds: i64::try_from(wall.as_secs())
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(wall.subsec_nanos() != 0)),
        controlling_limit: ControllingTimeoutLimit::SlotTimeout,
    };
    start_preflight_with_deadline(request, selection, execution_deadline, None)
}

pub(crate) fn start_preflight_with_deadline(
    request: NativeRequest,
    selection: ModelSelection,
    execution_deadline: ExecutionDeadline,
    invocation_id: Option<String>,
) -> PreflightStart {
    let harness = selection.config().harness;
    let stage = request_stage_name(&request);
    let deadline = execution_deadline.at;
    let setup = || -> Result<PreflightFlight> {
        let model = selection.config();
        ensure!(
            ModelSelection::new(&model)? == selection,
            SolverNotStarted("invalid_solver_setup")
        );
        let invocation_id = match invocation_id {
            Some(id) => {
                ensure!(
                    safe_identifier(&id) && id != "preflight",
                    SolverNotStarted("invalid_solver_setup")
                );
                if model.harness == Harness::Spool {
                    ensure!(
                        crate::spool::is_strict_uuid_v4(&id),
                        SolverNotStarted("invalid_solver_setup")
                    );
                }
                id
            }
            None => new_invocation_id()?,
        };
        let prompt = match model.harness {
            Harness::Openclaw | Harness::Omp | Harness::Spool => {
                request.prompt_envelope_for(true)?
            }
            Harness::Hermes => {
                // Non-OpenAI Hermes providers (e.g. opencode-go, openrouter)
                // may use chat_completions without strict json_schema overrides;
                // include the trailing output_requirement inside the envelope.
                let (provider, _) = model.hermes_selection();
                let needs_recency = provider != "openai-codex" && provider != "openai";
                request.prompt_envelope_for(needs_recency)?
            }
        };
        ensure!(
            execution_deadline.remaining_before_spawn().is_some(),
            SolverNotStarted("model_deadline_exceeded")
        );
        let scratch = Scratch::new()?;
        let executable = match model.harness {
            Harness::Spool => PathBuf::new(),
            Harness::Hermes | Harness::Openclaw | Harness::Omp => {
                resolve_executable(&model.executable)
                    .map_err(|e| e.context(SolverNotStarted("executable_unavailable")))?
            }
        };
        ensure!(
            execution_deadline.remaining_before_spawn().is_some(),
            SolverNotStarted("model_deadline_exceeded")
        );
        let process = match model.harness {
            Harness::Hermes => PreflightProcess::Hermes(spawn_native(
                &executable,
                None,
                &["--print-runtime-command".into()],
                &scratch.0,
            )?),
            Harness::Omp => PreflightProcess::Omp(Box::new(omp::spawn(
                &executable,
                &scratch.0,
                model.omp.as_ref().unwrap_or(&Default::default()),
            )?)),
            Harness::Openclaw => PreflightProcess::Openclaw,
            Harness::Spool => PreflightProcess::Spool,
        };
        let started_at = now();
        Ok(PreflightFlight {
            process,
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
            let mut comp = failed(error, evidence(NativePhase::Preflight, None, None));
            if is_timeout_reason(comp.evidence.reason_code) {
                comp.diagnostics.timeout_attribution = Some(TimeoutAttribution {
                    controlling_limit: execution_deadline.expired_limit(),
                    adapter: super::contract::harness_label(harness),
                    stage,
                });
            }
            PreflightStart::Finished(comp)
        }
    }
}
impl PreflightFlight {
    pub fn preflight_started_at(&self) -> i64 {
        self.started_at
    }
    pub async fn collect(self) -> PreflightCompletion {
        self.collect_with_reserved(None).await
    }

    pub(crate) fn collect_for_host(
        self,
        config_path: &Path,
        config: &crate::config::Config,
    ) -> impl Future<Output = PreflightCompletion> + use<> {
        let paths = matches!(self.process, PreflightProcess::Spool).then(|| {
            (
                config_path.to_owned(),
                config.network.credential_file.clone(),
                config.state_dir.clone(),
            )
        });
        async move {
            let reserved = paths
                .as_ref()
                .map(
                    |(config_path, credential_file, state_dir)| crate::fs_util::ReservedContext {
                        config_path,
                        credential_file,
                        state_dir,
                    },
                );
            self.collect_with_reserved(reserved.as_ref()).await
        }
    }

    pub(super) async fn collect_with_reserved(
        mut self,
        reserved: Option<&crate::fs_util::ReservedContext<'_>>,
    ) -> PreflightCompletion {
        let facts = evidence(NativePhase::Preflight, Some(self.started_at), None);
        let deadline = self.deadline;
        let policy = self.request.policy_prompt();
        let operation = async {
            let transport = match &mut self.process {
                PreflightProcess::Hermes(child) => {
                    let bytes = collect_native_evidence(
                        child,
                        Vec::new(),
                        NativeProtocol::Discovery,
                        None,
                        &mut Default::default(),
                    )
                    .await?;
                    let runtime: Vec<String> = serde_json::from_slice(&bytes)
                        .map_err(|_| NativeFailure("native_envelope_invalid"))?;
                    ensure!(
                        runtime.len() == 4
                            && runtime[1] == "-I"
                            && runtime[2] == "-c"
                            && Path::new(&runtime[0]).is_absolute(),
                        NativeFailure("native_envelope_invalid")
                    );
                    let lexical_python = PathBuf::from(&runtime[0]);
                    let python = resolve_executable(&lexical_python)
                        .map_err(|e| e.context(SolverNotStarted("executable_unavailable")))?;
                    let _ = sanitized_child_path(std::env::var_os("PATH").as_deref())
                        .map_err(|_| SolverNotStarted("invalid_solver_setup"))?;
                    // Execute the canonical trust-verified binary while keeping argv[0]
                    // at the venv launcher path so Python resolves pyvenv.cfg/sys.executable
                    // without triggering hermes_bootstrap's os.execv re-exec.
                    Some(PendingTransport::Native {
                        executable: python,
                        arg0: Some(lexical_python),
                        args: vec![
                            "-I".into(),
                            "-c".into(),
                            HERMES_BRIDGE.into(),
                            runtime[3].clone(),
                        ],
                        protocol: NativeProtocol::Hermes,
                        payload: NativePayload::Hermes {
                            policy: policy.to_owned(),
                            prompt: self.prompt.clone(),
                        },
                    })
                }
                PreflightProcess::Openclaw => {
                    let node = resolve_executable(Path::new("node"))
                        .map_err(|e| e.context(SolverNotStarted("executable_unavailable")))?;
                    let _ = sanitized_child_path(std::env::var_os("PATH").as_deref())
                        .map_err(|_| SolverNotStarted("invalid_solver_setup"))?;
                    // Validate input size during preflight with worst-case timestamp width
                    // so re-encoding with the final execution deadline cannot exceed bounds.
                    let _ = encode_openclaw_input(
                        &self.model,
                        u64::MAX,
                        policy,
                        &self.prompt,
                        &self.invocation_id,
                    )?;
                    Some(PendingTransport::Native {
                        executable: node,
                        arg0: None,
                        args: vec![
                            "--input-type=module".into(),
                            "-e".into(),
                            OPENCLAW_BRIDGE.into(),
                            path_string(&self.executable)?,
                        ],
                        protocol: NativeProtocol::Openclaw,
                        payload: NativePayload::Openclaw {
                            policy: policy.to_owned(),
                            prompt: self.prompt.clone(),
                        },
                    })
                }
                PreflightProcess::Omp(session) => {
                    omp::preflight(
                        session,
                        &self.model,
                        policy,
                        &self.prompt,
                        &self.invocation_id,
                        deadline,
                    )
                    .await?;
                    None
                }
                PreflightProcess::Spool => {
                    let pending = spool::preflight(
                        &self.model,
                        &self.request,
                        policy,
                        &self.prompt,
                        &self.invocation_id,
                        self.execution_deadline,
                        reserved,
                    )?;
                    Some(PendingTransport::Spool(Box::new(pending)))
                }
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            ensure!(
                !remaining.is_zero(),
                SolverNotStarted("model_deadline_exceeded")
            );
            Ok(transport)
        };
        let result = tokio::time::timeout_at(deadline, operation).await;
        match result {
            Ok(Ok(native_transport)) => {
                let transport = match (native_transport, self.process) {
                    (Some(native), PreflightProcess::Hermes(child)) => {
                        drop(child);
                        native
                    }
                    (Some(native), PreflightProcess::Openclaw) => native,
                    (Some(spool_transport), PreflightProcess::Spool) => spool_transport,
                    (None, PreflightProcess::Omp(session)) => PendingTransport::Omp(session),
                    _ => unreachable!("preflight process/transport mismatch"),
                };
                PreflightCompletion::Pending(PendingLaunch {
                    transport,
                    model: self.model,
                    request: self.request,
                    invocation_id: self.invocation_id,
                    scratch: self.scratch,
                    deadline: self.execution_deadline,
                    preflight_started_at: self.started_at,
                })
            }
            outcome => {
                match self.process {
                    PreflightProcess::Hermes(child) => drop(child),
                    PreflightProcess::Omp(mut session) => {
                        if tokio::time::Instant::now() < deadline {
                            session.stop_and_observe().await;
                        }
                        drop(session);
                    }
                    PreflightProcess::Openclaw | PreflightProcess::Spool => {}
                }
                drop(self.scratch);
                match outcome {
                    Ok(Err(error)) => PreflightCompletion::Finished(attach_timeout_attribution(
                        failed(error, facts),
                        self.execution_deadline,
                        self.model.harness,
                        &self.request,
                    )),
                    Err(_) => PreflightCompletion::Finished(attach_timeout_attribution(
                        failed(SolverNotStarted("model_deadline_exceeded").into(), facts),
                        self.execution_deadline,
                        self.model.harness,
                        &self.request,
                    )),
                    Ok(Ok(_)) => unreachable!(),
                }
            }
        }
    }
}
fn encode_hermes_input(
    model: &ModelConfig,
    request: &NativeRequest,
    invocation_id: &str,
    policy: &str,
    prompt: &str,
    remaining: Duration,
    deadline_unix_ms: u64,
) -> Result<Vec<u8>> {
    let seconds = remaining
        .as_secs()
        .saturating_add(u64::from(remaining.subsec_nanos() != 0))
        .max(1);
    let (hermes_provider, hermes_model) = model.hermes_selection();
    let (schema_name, schema_body) = request.output_schema();
    let mut body = json!({
        "invocation_id": invocation_id,
        "output_schema": {
            "name": schema_name,
            "schema": schema_body,
        },
        "model": hermes_model,
        "reasoning": model.reasoning,
        "hermes_api_url": model.hermes_api_url,
        "timeout_seconds": seconds,
        "deadline_unix_ms": deadline_unix_ms,
        "policy": policy,
        "prompt": prompt,
    });
    if hermes_provider != "openai-codex" {
        body["provider"] = json!(hermes_provider);
        if model.hermes_api_url != crate::config::default_hermes_api_url() {
            body["hermes_api_url_explicit"] = json!(true);
        }
    }
    Ok(serde_json::to_vec(&body)?)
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
    pub(crate) fn session_healthy(&self) -> bool {
        match &self.transport {
            PendingTransport::Omp(session) => session.is_healthy(),
            PendingTransport::Native { .. } | PendingTransport::Spool(_) => true,
        }
    }
    pub(crate) fn has_live_preflight_child(&self) -> bool {
        matches!(self.transport, PendingTransport::Omp(_))
    }
    #[cfg(test)]
    pub fn start(self, deadline: ExecutionDeadline) -> InferenceStart {
        self.start_inner(deadline, true, None)
    }
    pub(crate) fn start_before(
        self,
        deadline: ExecutionDeadline,
        admit_before: std::time::Instant,
    ) -> InferenceStart {
        self.start_inner(deadline, true, Some(admit_before))
    }
    pub fn start_with_launch_deadline(self, deadline: ExecutionDeadline) -> InferenceStart {
        self.start_inner(deadline, false, None)
    }
    pub(crate) fn start_with_launch_deadline_before(
        self,
        deadline: ExecutionDeadline,
        admit_before: std::time::Instant,
    ) -> InferenceStart {
        self.start_inner(deadline, false, Some(admit_before))
    }
    fn start_inner(
        self,
        deadline: ExecutionDeadline,
        require_pending_match: bool,
        admit_before: Option<std::time::Instant>,
    ) -> InferenceStart {
        let PendingLaunch {
            transport,
            model,
            request,
            invocation_id,
            scratch,
            deadline: pending_deadline,
            preflight_started_at,
        } = self;
        let deadline_mismatch = require_pending_match
            && (deadline.at != pending_deadline.at
                || deadline.unix_seconds != pending_deadline.unix_seconds);
        match transport {
            PendingTransport::Omp(session) => {
                let spawned_at = now();
                let post_admit = evidence(
                    NativePhase::Inference,
                    Some(preflight_started_at),
                    Some(spawned_at),
                );
                if deadline.remaining_before_spawn().is_none() || deadline_mismatch {
                    drop(session);
                    drop(scratch);
                    return InferenceStart::Finished(Box::new(attach_timeout_attribution(
                        failed(NativeFailure("model_deadline_exceeded").into(), post_admit),
                        deadline,
                        model.harness,
                        &request,
                    )));
                }
                if !session.is_healthy() {
                    drop(session);
                    drop(scratch);
                    return InferenceStart::Finished(Box::new(failed(
                        NativeFailure("native_process_failed").into(),
                        post_admit,
                    )));
                }
                InferenceStart::Started(Box::new(InferenceFlight {
                    process: FlightProcess::Omp(session, admit_before),
                    model,
                    request,
                    invocation_id,
                    scratch,
                    deadline,
                    preflight_started_at,
                    spawned_at,
                }))
            }
            PendingTransport::Spool(pending) => {
                let facts = evidence(NativePhase::Inference, Some(preflight_started_at), None);
                if deadline_mismatch || deadline.remaining_before_spawn().is_none() {
                    drop(pending);
                    drop(scratch);
                    return InferenceStart::Finished(Box::new(attach_timeout_attribution(
                        failed(SolverNotStarted("model_deadline_exceeded").into(), facts),
                        deadline,
                        model.harness,
                        &request,
                    )));
                }
                #[cfg(unix)]
                {
                    match spool::publish(*pending, &request, &invocation_id, deadline, admit_before)
                    {
                        Ok(active) => InferenceStart::Started(Box::new(InferenceFlight {
                            process: FlightProcess::Spool(Box::new(active)),
                            model,
                            request,
                            invocation_id,
                            scratch,
                            deadline,
                            preflight_started_at,
                            spawned_at: now(),
                        })),
                        Err(error) => {
                            let post_facts = if execution_may_have_started(&error) {
                                evidence(
                                    NativePhase::Inference,
                                    Some(preflight_started_at),
                                    Some(now()),
                                )
                            } else {
                                facts
                            };
                            drop(scratch);
                            InferenceStart::Finished(Box::new(attach_timeout_attribution(
                                failed(error, post_facts),
                                deadline,
                                model.harness,
                                &request,
                            )))
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    drop(pending);
                    drop(scratch);
                    InferenceStart::Finished(Box::new(failed(
                        SolverNotStarted("invalid_solver_setup").into(),
                        facts,
                    )))
                }
            }
            PendingTransport::Native {
                executable,
                arg0,
                args,
                protocol,
                payload,
            } => {
                let facts = evidence(NativePhase::Inference, Some(preflight_started_at), None);
                if deadline_mismatch || deadline.remaining_before_spawn().is_none() {
                    return InferenceStart::Finished(Box::new(attach_timeout_attribution(
                        failed(SolverNotStarted("model_deadline_exceeded").into(), facts),
                        deadline,
                        model.harness,
                        &request,
                    )));
                }
                if !is_executable_file(&executable) {
                    return InferenceStart::Finished(Box::new(failed(
                        SolverNotStarted("executable_unavailable").into(),
                        facts,
                    )));
                }
                if let Some(arg0) = &arg0
                    && resolve_executable(arg0).ok().as_ref() != Some(&executable)
                {
                    return InferenceStart::Finished(Box::new(failed(
                        SolverNotStarted("executable_unavailable").into(),
                        facts,
                    )));
                }
                let Some((remaining, deadline_unix_ms)) = deadline.remaining_before_spawn() else {
                    return InferenceStart::Finished(Box::new(attach_timeout_attribution(
                        failed(SolverNotStarted("model_deadline_exceeded").into(), facts),
                        deadline,
                        model.harness,
                        &request,
                    )));
                };
                let encoded = match payload {
                    NativePayload::Hermes { policy, prompt } => encode_hermes_input(
                        &model,
                        &request,
                        &invocation_id,
                        &policy,
                        &prompt,
                        remaining,
                        deadline_unix_ms,
                    ),
                    NativePayload::Openclaw { policy, prompt } => encode_openclaw_input(
                        &model,
                        deadline_unix_ms,
                        &policy,
                        &prompt,
                        &invocation_id,
                    ),
                };
                let input = match encoded {
                    Ok(input) => input,
                    Err(error) => {
                        return InferenceStart::Finished(Box::new(failed(error, facts)));
                    }
                };
                #[cfg(test)]
                if let Some(delay) = take_pre_spawn_delay_for_test() {
                    std::thread::sleep(delay);
                }
                if deadline.remaining_before_spawn().is_none() {
                    return InferenceStart::Finished(Box::new(attach_timeout_attribution(
                        failed(SolverNotStarted("model_deadline_exceeded").into(), facts),
                        deadline,
                        model.harness,
                        &request,
                    )));
                }
                match spawn_native_before(
                    &executable,
                    arg0.as_deref(),
                    &args,
                    &scratch.0,
                    admit_before,
                ) {
                    Ok(child) => InferenceStart::Started(Box::new(InferenceFlight {
                        process: FlightProcess::Native {
                            child: Box::new(child),
                            protocol,
                            input,
                        },
                        model,
                        request,
                        invocation_id,
                        scratch,
                        deadline,
                        preflight_started_at,
                        spawned_at: now(),
                    })),
                    Err(error) => InferenceStart::Finished(Box::new(failed(error, facts))),
                }
            }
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

    pub(crate) async fn receive(self) -> ReceivedInference {
        let (sender, mut receiver) = tokio::sync::oneshot::channel();
        let wake = tokio::sync::Notify::new();
        self.receive_into(sender, &wake, ()).await;
        receiver.try_recv().expect("receive_into always publishes")
    }

    pub(crate) fn spawn_receiver(
        self,
        sender: tokio::sync::oneshot::Sender<ReceivedInference>,
        wake: std::sync::Arc<tokio::sync::Notify>,
        guards: impl Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let handoff = matches!(self.process, FlightProcess::Omp(..)).then_some(guards);
        tokio::spawn(async move {
            self.receive_into(sender, &wake, handoff).await;
        })
    }

    async fn receive_into(
        self,
        sender: tokio::sync::oneshot::Sender<ReceivedInference>,
        wake: &tokio::sync::Notify,
        guards: impl Send,
    ) {
        let InferenceFlight {
            process,
            model,
            request,
            invocation_id,
            scratch,
            deadline,
            preflight_started_at,
            spawned_at,
        } = self;
        let mut facts = evidence(
            NativePhase::Inference,
            Some(preflight_started_at),
            Some(spawned_at),
        );
        facts.reported.prompt_channel = Some(Reported {
            value: match model.harness {
                Harness::Hermes | Harness::Omp => "privileged_policy",
                Harness::Openclaw => "shared_gateway_message",
                Harness::Spool => "spool_request_payload",
            }
            .into(),
            source: EvidenceSource::AdapterContract,
        });
        match process {
            FlightProcess::Spool(mut active) => {
                #[cfg(unix)]
                {
                    let (provider_label, _) = model.spool_selection();
                    let provider_label = provider_label.to_owned();
                    let model_label = model.model.clone();
                    let request_id = active.request_id().to_owned();
                    let expected_payload_sha256 = active.payload_sha256().to_owned();
                    facts.reported.spool_id = Some(active.spool_id().to_owned());
                    facts.reported.spool_profile_digest = Some(active.profile_digest().to_owned());
                    let terminal = spool::dispatch(&mut active, deadline).await.map(|record| {
                        spool::ReceivedSpool {
                            record,
                            expected_payload_sha256,
                            request_id,
                            provider: provider_label,
                            model: model_label,
                        }
                    });
                    let _ = sender.send(ReceivedInference(Received::Spool {
                        terminal,
                        request,
                        evidence: facts,
                        deadline,
                    }));
                    wake.notify_one();
                    drop(active);
                    drop(scratch);
                }
                #[cfg(not(unix))]
                {
                    drop(active);
                    drop(scratch);
                    let _ = sender.send(ReceivedInference(Received::Finished(failed(
                        SolverNotStarted("invalid_solver_setup").into(),
                        facts,
                    ))));
                    wake.notify_one();
                }
            }
            FlightProcess::Omp(mut session, admit_before) => {
                if deadline.remaining_before_spawn().is_none() {
                    let requested_at = now();
                    session.request_kill();
                    drop(guards);
                    facts.cancellation = CancellationEvidence {
                        requested_at: Some(requested_at),
                        local_process_stop: LocalProcessStop::Unknown,
                        remote_run_stop: RemoteRunStop::Unknown,
                    };
                    // Publish BEFORE awaiting process reap so shutdown cannot replace
                    // `model_deadline_exceeded` with `interrupted`.
                    let _ = sender.send(ReceivedInference(Received::Finished(
                        attach_timeout_attribution(
                            failed(NativeFailure("model_deadline_exceeded").into(), facts),
                            deadline,
                            model.harness,
                            &request,
                        ),
                    )));
                    wake.notify_one();
                    session.stop_and_observe().await;
                    drop(session);
                    drop(scratch);
                    return;
                }
                match omp::dispatch(
                    &mut session,
                    &model,
                    &invocation_id,
                    deadline,
                    admit_before,
                    guards,
                )
                .await
                {
                    Ok(omp::DispatchOutcome::Terminal(received)) => {
                        // Publish the immutable terminal BEFORE awaiting bounded cleanup so
                        // shutdown during child exit can never lose an already-received answer.
                        let _ = sender.send(ReceivedInference(Received::Omp {
                            terminal: Ok(received),
                            model: model.model,
                            request,
                            evidence: facts,
                            deadline,
                        }));
                        wake.notify_one();
                        omp::cleanup(*session, deadline).await;
                        drop(scratch);
                    }
                    Ok(omp::DispatchOutcome::ErrorFrame(code)) => {
                        // Publish classified OMP error frames BEFORE awaiting bounded cleanup
                        // so shutdown cannot overwrite a known failure reason with `interrupted`.
                        let _ = sender.send(ReceivedInference(Received::Omp {
                            terminal: Err(NativeFailure(code).into()),
                            model: model.model,
                            request,
                            evidence: facts,
                            deadline,
                        }));
                        wake.notify_one();
                        omp::cleanup(*session, deadline).await;
                        drop(scratch);
                    }
                    Err(error) => {
                        let requested_at = now();
                        session.request_kill();
                        if !execution_may_have_started(&error) {
                            facts.inference_spawned_at = None;
                        }
                        facts.cancellation = CancellationEvidence {
                            requested_at: Some(requested_at),
                            local_process_stop: LocalProcessStop::Unknown,
                            remote_run_stop: RemoteRunStop::Unknown,
                        };
                        // Publish locally classified failures (deadline, stderr overflow, pipe)
                        // BEFORE awaiting process reap so shutdown never overwrites them with `interrupted`.
                        let _ = sender.send(ReceivedInference(Received::Omp {
                            terminal: Err(error),
                            model: model.model,
                            request,
                            evidence: facts,
                            deadline,
                        }));
                        wake.notify_one();
                        session.stop_and_observe().await;
                        drop(session);
                        drop(scratch);
                    }
                }
            }
            FlightProcess::Native {
                mut child,
                protocol,
                input,
            } => {
                if deadline.remaining_before_spawn().is_none() {
                    drop(child);
                    drop(scratch);
                    let _ = sender.send(ReceivedInference(Received::Finished(
                        attach_timeout_attribution(
                            failed(NativeFailure("model_deadline_exceeded").into(), facts),
                            deadline,
                            model.harness,
                            &request,
                        ),
                    )));
                    wake.notify_one();
                    return;
                }
                let operation = async {
                    let bytes = collect_native_evidence(
                        &mut child,
                        input,
                        protocol,
                        Some(invocation_id.as_str()),
                        &mut facts.reported,
                    )
                    .await?;
                    let value = serde_json::from_slice(&bytes)
                        .map_err(|_| NativeFailure("native_envelope_invalid"))?;
                    let output = match model.harness {
                        Harness::Hermes => {
                            let result: HermesOutput = serde_json::from_value(value)
                                .map_err(|_| NativeFailure("native_envelope_invalid"))?;
                            let (expected_provider, expected_model) = model.hermes_selection();
                            let expected_effort = if model.reasoning == "none" {
                                "off"
                            } else {
                                model.reasoning.as_str()
                            };
                            ensure!(
                                result.provider == expected_provider
                                    && result.model == expected_model
                                    && result.reasoning_effort == expected_effort
                                    && result.fallback_used == Some(false)
                                    && result.tool_count == Some(0),
                                NativeFailure("native_provenance_mismatch")
                            );
                            ensure!(
                                result.run_id == invocation_id
                                    && valid_native_turn(&result.native_turn_id, &invocation_id),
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
                            let (provider, expected_model) = model
                                .model
                                .split_once('/')
                                .context(NativeFailure("native_provenance_mismatch"))?;
                            ensure!(
                                value.get("provider").and_then(Value::as_str) == Some(provider)
                                    && value.get("model").and_then(Value::as_str)
                                        == Some(expected_model),
                                NativeFailure("native_provenance_mismatch")
                            );
                            validate_gateway_evidence(&value, &model, &invocation_id)?;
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
                            (provider.to_owned(), model.model.clone(), run, output)
                        }
                        Harness::Omp | Harness::Spool => {
                            unreachable!("omp and spool terminals collected separately")
                        }
                    };
                    validated_result(&request, output)
                };
                let result = tokio::time::timeout_at(deadline.at, operation)
                    .await
                    .unwrap_or_else(|_| Err(NativeFailure("model_deadline_exceeded").into()));
                drop(child);
                drop(scratch);
                let _ = sender.send(ReceivedInference(Received::Finished(
                    attach_timeout_attribution(
                        inference_completion(result, facts),
                        deadline,
                        model.harness,
                        &request,
                    ),
                )));
                wake.notify_one();
            }
        }
    }
}
