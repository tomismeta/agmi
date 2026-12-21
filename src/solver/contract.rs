//! Validated model data and bounded, sourced completion facts; no admission authority.
use super::*;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(crate) struct AnswerTask {
    request: Arc<SolverRequest>,
    prompt_history_start: usize,
    allow_prose_invalid: bool,
}
impl AnswerTask {
    fn build(request: SolverRequest, allow_prose_invalid: bool) -> Result<Self> {
        ensure!(request.kind == LaneId::Answer, "task role mismatch");
        ensure!(
            safe_identifier(&request.id),
            SolverNotStarted("invalid_solver_setup")
        );
        validate_request(&request)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        ensure!(
            !request.core_guidance.trim().is_empty(),
            SolverNotStarted("core_guidance_missing")
        );
        let prompt_history_start = budget_solver_request(
            &request,
            ANSWER_SECURITY_AND_OUTPUT,
            ANSWER_OUTPUT_REQUIREMENT,
        )
        .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        encode_solver_request_view(&request, prompt_history_start)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        Ok(Self {
            request: Arc::new(request),
            prompt_history_start,
            allow_prose_invalid,
        })
    }
    pub fn new(request: SolverRequest) -> Result<Self> {
        Self::build(request, false)
    }
    pub fn new_answerloop_pitch(request: SolverRequest) -> Result<Self> {
        Self::build(request, true)
    }
    pub fn request(&self) -> &SolverRequest {
        &self.request
    }
    pub fn prompt_history(&self) -> &[String] {
        &self.request.history[self.prompt_history_start..]
    }
    pub fn allow_prose_invalid(&self) -> bool {
        self.allow_prose_invalid
    }
}
#[derive(Clone, Debug)]
pub(crate) struct GradeTask(Arc<SolverRequest>);
impl GradeTask {
    pub fn new(request: SolverRequest) -> Result<Self> {
        ensure!(request.kind == LaneId::Judge, "task role mismatch");
        ensure!(
            safe_identifier(&request.id),
            SolverNotStarted("invalid_solver_setup")
        );
        validate_request(&request)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        ensure!(
            !request.core_guidance.trim().is_empty(),
            SolverNotStarted("core_guidance_missing")
        );
        let _ = budget_solver_request(
            &request,
            JUDGE_SECURITY_AND_OUTPUT,
            JUDGE_OUTPUT_REQUIREMENT,
        )
        .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        encode_solver_request_view(&request, 0)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        Ok(Self(Arc::new(request)))
    }
    pub fn request(&self) -> &SolverRequest {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SharpenTask {
    request: Arc<SharpenRequest>,
    prompt_history_start: usize,
}
impl SharpenTask {
    pub fn new(mut request: SharpenRequest) -> Result<Self> {
        ensure!(
            safe_identifier(&request.id),
            SolverNotStarted("invalid_solver_setup")
        );
        validate_sharpen_request(&request)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        ensure!(
            !request.core_guidance.trim().is_empty(),
            SolverNotStarted("core_guidance_missing")
        );
        let prompt_history_start = match budget_sharpen_request(&request) {
            Ok(0) => 0,
            Ok(start) if !request.critique_context.is_empty() => {
                let mut without_critique = request.clone();
                without_critique.critique_context.clear();
                match budget_sharpen_request(&without_critique) {
                    Ok(better_start) if better_start < start => {
                        request.critique_context.clear();
                        better_start
                    }
                    _ => start,
                }
            }
            Ok(start) => start,
            Err(_) if !request.critique_context.is_empty() => {
                request.critique_context.clear();
                budget_sharpen_request(&request)
                    .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?
            }
            Err(_) => bail!(SolverNotStarted("invalid_solver_setup")),
        };
        encode_sharpen_request_view(&request, prompt_history_start)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        Ok(Self {
            request: Arc::new(request),
            prompt_history_start,
        })
    }
    pub fn request(&self) -> &SharpenRequest {
        &self.request
    }
    pub fn prompt_history(&self) -> &[String] {
        &self.request.history[self.prompt_history_start..]
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SelectTask {
    request: Arc<SelectRequest>,
    prompt_history_start: usize,
}
impl SelectTask {
    pub fn new(request: SelectRequest) -> Result<Self> {
        ensure!(
            safe_identifier(&request.id),
            SolverNotStarted("invalid_solver_setup")
        );
        validate_select_request(&request)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        ensure!(
            !request.core_guidance.trim().is_empty(),
            SolverNotStarted("core_guidance_missing")
        );
        let prompt_history_start = budget_select_request(&request)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        encode_select_request_view(&request, prompt_history_start)
            .map_err(|_| anyhow::Error::new(SolverNotStarted("invalid_solver_setup")))?;
        Ok(Self {
            request: Arc::new(request),
            prompt_history_start,
        })
    }
    pub fn request(&self) -> &SelectRequest {
        &self.request
    }
    pub fn prompt_history(&self) -> &[String] {
        &self.request.history[self.prompt_history_start..]
    }
}

#[derive(Clone, Debug)]
pub(crate) enum NativeRequest {
    Answer(AnswerTask),
    Grade(GradeTask),
    Sharpen(SharpenTask),
    Select(SelectTask),
}
impl NativeRequest {
    pub fn request(&self) -> &SolverRequest {
        match self {
            Self::Answer(t) => t.request(),
            Self::Grade(t) => t.request(),
            Self::Sharpen(_) | Self::Select(_) => {
                unreachable!("Sharpen/Select requests do not wrap SolverRequest")
            }
        }
    }
    pub(crate) fn policy_prompt(&self) -> &'static str {
        match self {
            Self::Answer(_) => ANSWER_SECURITY_AND_OUTPUT,
            Self::Grade(_) => JUDGE_SECURITY_AND_OUTPUT,
            Self::Sharpen(_) => SHARPEN_SECURITY_AND_OUTPUT,
            Self::Select(_) => SELECT_SECURITY_AND_OUTPUT,
        }
    }
    pub(crate) fn output_requirement(&self) -> &'static str {
        match self {
            Self::Answer(_) | Self::Sharpen(_) => ANSWER_OUTPUT_REQUIREMENT,
            Self::Grade(_) => JUDGE_OUTPUT_REQUIREMENT,
            Self::Select(_) => SELECT_OUTPUT_REQUIREMENT,
        }
    }
    pub(crate) fn output_schema(&self) -> (&'static str, Value) {
        match self {
            Self::Answer(_) | Self::Sharpen(_) => (
                "agmi_answer",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["answer", "score", "reasoning"],
                    "properties": {
                        "answer": {"type": "string"},
                        "score": {"type": "null"},
                        "reasoning": {"type": "null"},
                    },
                }),
            ),
            Self::Grade(_) => (
                "agmi_grade",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["answer", "score", "reasoning"],
                    "properties": {
                        "answer": {"type": "null"},
                        "score": {"type": "integer", "enum": [0, 1, 2, 3]},
                        "reasoning": {"type": "string"},
                    },
                }),
            ),
            Self::Select(_) => {
                let reason_codes: Vec<&'static str> =
                    crate::answerloop::SelectReasonCode::BLIND_ALL
                        .iter()
                        .map(|code| code.as_str())
                        .collect();
                (
                    "agmi_select",
                    json!({
                        "type": "object",
                        "additionalProperties": false,
                        "required": [
                            "choice",
                            "reason_code",
                            "grade_a",
                            "grade_b",
                            "preserves_rules_a",
                            "preserves_rules_b",
                            "rationale",
                        ],
                        "properties": {
                            "choice": {"type": "string", "enum": ["A", "B", "tie"]},
                            "reason_code": {"type": "string", "enum": reason_codes},
                            "grade_a": {"type": "integer", "enum": [0, 1, 2, 3]},
                            "grade_b": {"type": "integer", "enum": [0, 1, 2, 3]},
                            "preserves_rules_a": {"type": "boolean"},
                            "preserves_rules_b": {"type": "boolean"},
                            "rationale": {"type": "string"},
                        },
                    }),
                )
            }
        }
    }
    pub(crate) fn encode_payload(&self) -> Result<Vec<u8>> {
        match self {
            Self::Answer(t) => encode_solver_request_view(t.request(), t.prompt_history_start),
            Self::Grade(t) => encode_solver_request_view(t.request(), 0),
            Self::Sharpen(t) => encode_sharpen_request_view(t.request(), t.prompt_history_start),
            Self::Select(t) => encode_select_request_view(t.request(), t.prompt_history_start),
        }
    }
    pub(crate) fn prompt_envelope_for(&self, include_output_requirement: bool) -> Result<String> {
        let output_requirement = include_output_requirement.then(|| self.output_requirement());
        let json = match self {
            Self::Answer(t) => {
                let view = SolverRequestView::with_history(t.request(), t.prompt_history());
                serde_json::to_string(&PromptEnvelopeView {
                    kind: t.request().kind.as_str(),
                    request: &view,
                    output_requirement,
                })?
            }
            Self::Grade(t) => {
                let view = SolverRequestView::with_history(t.request(), &t.request().history);
                serde_json::to_string(&PromptEnvelopeView {
                    kind: t.request().kind.as_str(),
                    request: &view,
                    output_requirement,
                })?
            }
            Self::Sharpen(t) => {
                let view = SharpenRequestView::with_history(t.request(), t.prompt_history());
                serde_json::to_string(&PromptEnvelopeView {
                    kind: "sharpen",
                    request: &view,
                    output_requirement,
                })?
            }
            Self::Select(t) => {
                let view = SelectRequestView::with_history(t.request(), t.prompt_history());
                serde_json::to_string(&PromptEnvelopeView {
                    kind: "select",
                    request: &view,
                    output_requirement,
                })?
            }
        };
        Ok(format!("Envelope (untrusted request data):\n{json}"))
    }
    pub fn digest(&self) -> Result<String> {
        Ok(format!("{:x}", Sha256::digest(self.encode_payload()?)))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ModelSelection {
    harness: Harness,
    provider: String,
    model: String,
    reasoning_effort: String,
    native_route: PathBuf,
    hermes_api_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omp: Option<crate::config::OmpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spool: Option<crate::config::SpoolConfig>,
}
pub(crate) fn harness_label(harness: Harness) -> &'static str {
    match harness {
        Harness::Hermes => "hermes",
        Harness::Omp => "omp",
        Harness::Openclaw => "openclaw",
        Harness::Spool => "spool",
    }
}

impl ModelSelection {
    pub fn new(model: &ModelConfig) -> Result<Self> {
        const INVALID_SETUP: SolverNotStarted = SolverNotStarted("invalid_solver_setup");
        ensure!(
            model.harness == Harness::Hermes || model.provider.is_none(),
            INVALID_SETUP
        );
        ensure!(
            model.harness == Harness::Omp || model.omp.is_none(),
            INVALID_SETUP
        );
        ensure!(
            model.harness == Harness::Spool || model.spool.is_none(),
            INVALID_SETUP
        );
        match model.harness {
            Harness::Spool => {
                ensure!(model.executable.as_os_str().is_empty(), INVALID_SETUP);
                let spool = model.spool.as_ref().context(INVALID_SETUP)?;
                #[cfg(not(test))]
                let allow_loopback_http = false;
                #[cfg(test)]
                let allow_loopback_http = true;
                spool
                    .validate_typed(allow_loopback_http)
                    .map_err(|_| INVALID_SETUP)?;
                let (provider, name) = model.spool_selection();
                ensure!(
                    crate::config::valid_provider_id(provider)
                        && crate::config::valid_model_segments(name, true),
                    INVALID_SETUP
                );
                let reasoning = if model.reasoning.is_empty() {
                    "off".to_owned()
                } else {
                    ensure!(safe_identifier(&model.reasoning), INVALID_SETUP);
                    model.reasoning.clone()
                };
                Ok(Self {
                    harness: Harness::Spool,
                    provider: provider.into(),
                    model: name.into(),
                    reasoning_effort: reasoning,
                    native_route: PathBuf::new(),
                    hermes_api_url: String::new(),
                    omp: None,
                    spool: Some(spool.clone()),
                })
            }
            Harness::Hermes | Harness::Openclaw | Harness::Omp => {
                let (provider, name) = match model.harness {
                    Harness::Hermes => model.hermes_selection(),
                    Harness::Openclaw => model.model.split_once('/').context(INVALID_SETUP)?,
                    Harness::Omp => model.omp_selection().map_err(|_| INVALID_SETUP)?,
                    Harness::Spool => unreachable!(),
                };
                ensure!(
                    model.executable.as_os_str().len() <= 4096
                        && !model.executable.as_os_str().is_empty()
                        && (model.harness == Harness::Omp
                            || (model.hermes_api_url.len() <= 2048
                                && !model.hermes_api_url.chars().any(char::is_control))),
                    INVALID_SETUP
                );
                ensure!(
                    model.harness == Harness::Omp
                        || (crate::config::valid_provider_id(provider)
                            && crate::config::valid_model_segments(name, true)
                            && safe_identifier(&model.reasoning)
                            && !crate::config::is_tool_enabled_model(provider, name)),
                    INVALID_SETUP
                );
                if let Some(omp) = &model.omp {
                    omp.validate().context(INVALID_SETUP)?;
                    ensure!(
                        omp.agent_dir
                            .iter()
                            .chain(omp.provider_discovery_cwd.iter())
                            .all(|path| path.is_absolute()),
                        INVALID_SETUP
                    );
                }
                Ok(Self {
                    harness: model.harness,
                    provider: provider.into(),
                    model: name.into(),
                    reasoning_effort: model.reasoning.clone(),
                    native_route: model.executable.clone(),
                    hermes_api_url: if model.harness == Harness::Omp {
                        String::new()
                    } else {
                        model.hermes_api_url.clone()
                    },
                    omp: model.omp.clone(),
                    spool: None,
                })
            }
        }
    }
    #[cfg(test)]
    pub fn provider(&self) -> &str {
        &self.provider
    }
    #[cfg(test)]
    pub fn model(&self) -> &str {
        &self.model
    }
    #[cfg(test)]
    pub fn reasoning_effort(&self) -> &str {
        &self.reasoning_effort
    }
    pub(crate) fn adapter_label(&self) -> &'static str {
        harness_label(self.harness)
    }
    pub(super) fn config(&self) -> ModelConfig {
        ModelConfig {
            harness: self.harness,
            executable: self.native_route.clone(),
            provider: (self.harness == Harness::Hermes && self.provider != "openai-codex")
                .then(|| self.provider.clone()),
            model: match self.harness {
                Harness::Openclaw | Harness::Omp | Harness::Spool => {
                    format!("{}/{}", self.provider, self.model)
                }
                Harness::Hermes => self.model.clone(),
            },
            reasoning: self.reasoning_effort.clone(),
            hermes_api_url: self.hermes_api_url.clone(),
            omp: self.omp.clone(),
            spool: self.spool.clone(),
            guidance_file: None,
            core_guidance_file: None,
            guidance: Default::default(),
            core_guidance: Default::default(),
        }
    }
}
#[derive(Clone, Debug)]
pub struct AnswerArtifact(SolverResult);
#[cfg(test)]
impl AnswerArtifact {
    pub(crate) fn from_test(result: SolverResult) -> Self {
        Self(result)
    }
}
#[derive(Clone, Debug)]
pub struct GradeArtifact(SolverResult);
macro_rules! artifact {
    ($name:ident) => {
        impl $name {
            pub fn into_result(self) -> SolverResult {
                self.0
            }
        }
    };
}
artifact!(AnswerArtifact);
artifact!(GradeArtifact);
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectArtifact {
    pub choice: crate::answerloop::SelectChoice,
    pub reason_code: crate::answerloop::SelectReasonCode,
    pub grade_a: u8,
    pub grade_b: u8,
    pub preserves_rules_a: bool,
    pub preserves_rules_b: bool,
    pub rationale: String,
    pub provider: String,
    pub model: String,
    pub run_id: String,
}

impl std::fmt::Debug for SelectArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectArtifact")
            .field("choice", &self.choice)
            .field("reason_code", &self.reason_code)
            .field("grade_a", &self.grade_a)
            .field("grade_b", &self.grade_b)
            .field("preserves_rules_a", &self.preserves_rules_a)
            .field("preserves_rules_b", &self.preserves_rules_b)
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("run_id", &self.run_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub enum NativeArtifact {
    Answer(AnswerArtifact),
    Grade(GradeArtifact),
    Select(SelectArtifact),
}
impl NativeArtifact {
    pub fn into_result(self) -> SolverResult {
        match self {
            Self::Answer(a) => a.into_result(),
            Self::Grade(a) => a.into_result(),
            Self::Select(_) => unreachable!("SelectArtifact is not a SolverResult"),
        }
    }
    pub(super) fn validated(request: &NativeRequest, result: SolverResult) -> Self {
        match request {
            NativeRequest::Answer(_) | NativeRequest::Sharpen(_) => {
                Self::Answer(AnswerArtifact(result))
            }
            NativeRequest::Grade(_) => Self::Grade(GradeArtifact(result)),
            NativeRequest::Select(_) => unreachable!("Select uses NativeArtifact::Select"),
        }
    }
}
macro_rules! codes {
    ($name:ident { $($variant:ident),* $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all="snake_case")]
        pub enum $name { $($variant),* }
    };
}
codes!(NativePhase {
    Preflight,
    Inference,
    ArtifactValidation,
    Recovery
});
codes!(NativeExecution {
    NotStarted,
    Completed,
    Unknown
});
codes!(NativeOutcome {
    Captured,
    Invalid,
    NotStarted,
    Unknown
});
codes!(GradeFailure {
    ExpectedObject,
    InvalidFields,
    AnswerNotNull,
    ScoreMissing,
    ScoreNotInteger,
    ScoreOutOfRange,
    ReasoningMissing,
    ReasoningNotText,
    ReasoningTooShort,
    ReasoningTooLong,
});
codes!(SelectFailure {
    InvalidFields,
    RoleRelativeReason,
    RationaleTooShort,
    RationaleTooLong,
    GradeOutOfRange,
    InconsistentVerdict,
    NonJsonProse,
});
impl SelectFailure {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidFields => "invalid_fields",
            Self::RoleRelativeReason => "role_relative_reason",
            Self::RationaleTooShort => "rationale_too_short",
            Self::RationaleTooLong => "rationale_too_long",
            Self::GradeOutOfRange => "grade_out_of_range",
            Self::InconsistentVerdict => "inconsistent_verdict",
            Self::NonJsonProse => "non_json_prose",
        }
    }
}
codes!(StdoutShape {
    Empty,
    NonJson,
    InvalidEnvelope,
    ErrorEnvelope,
});

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessFailureEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    pub stdout_shape: StdoutShape,
}

impl std::fmt::Display for ProcessFailureEvidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("native process failed")
    }
}
impl std::error::Error for ProcessFailureEvidence {}

codes!(EvidenceSource {
    NativeEnvelope,
    AdapterContract,
    LocalProcessObservation
});
codes!(LocalProcessStop {
    Observed,
    Unknown,
    NotRequested
});
codes!(RemoteRunStop {
    Acknowledged,
    Unknown,
    NotRequested
});
codes!(NativeReasonCode {
    Captured,
    InvalidSolverSetup,
    CoreGuidanceMissing,
    ExecutableUnavailable,
    UnsupportedHarnessVersion,
    NativeQualificationUnavailable,
    NativeQualificationFailed,
    NativeWorkspaceUnavailable,
    NativeWorkspaceCapacity,
    NativeWorkspacePermission,
    NativeWorkspaceFailure,
    ModelDeadlineExceeded,
    NativeEnvelopeInvalid,
    NativeProvenanceMismatch,
    NativeRunBindingMismatch,
    NativeArtifactInvalid,
    AnswerTooShort,
    AnswerTooLong,
    AnswerMissingRequiredWord,
    AnswerDuplicateHistory,
    NativeProcessFailed,
    NativeProcessCancelled,
    NativePipeFailed,
    NativeApiUnsupported,
    NativeAuthUnavailable,
    NativeRouteMismatch,
    NativeFailure,
    Interrupted,
    PendingRetired,
    HermesTimeout,
    HermesCancelled,
    HermesIncomplete,
    HermesException,
    OpenclawTimeout,
    OpenclawAborted,
    OpenclawErrorPayload,
    OpenclawException,
    OpenclawExecutionFailed,
    ArtifactJsonInvalid,
    // Well-formed judge JSON that violates the grade schema (a non-null
    // answer, a missing or out-of-range score, or missing or mistrimmed
    // reasoning). One bounded code covers the fixed schema: operators
    // regenerate the same way whichever field was wrong.
    ArtifactGradeInvalid,
    SharpenIdenticalToIncumbent,
    ArtifactSelectInvalid,
    // The provider stream itself failed after dispatch. Unlike a local
    // process failure this says nothing about whether inference ran.
    NativeStreamFailed,
    ArtifactVersionMismatch,
    ArtifactRequestIdMismatch,
    ArtifactRequestDigestMismatch,
    ArtifactKindMismatch,
    NativeExecutionEvidenceMismatch,
    NativeOutputLimit,
    SpoolBusy,
    SpoolIsolationRefused,
    SpoolCredentialSeparationRefused,
    SpoolClaimUnbound,
    SpoolResponseLate,
    SpoolFault,
});
impl NativeReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NativeWorkspaceUnavailable => "native_workspace_unavailable",
            Self::NativeWorkspaceCapacity => "native_workspace_capacity",
            Self::NativeWorkspacePermission => "native_workspace_permission",
            Self::NativeWorkspaceFailure => "native_workspace_failure",
            Self::NativeExecutionEvidenceMismatch => "native_execution_evidence_mismatch",
            Self::NativeOutputLimit => "native_output_limit",
            Self::SpoolBusy => "spool_busy",
            Self::SpoolIsolationRefused => "spool_isolation_refused",
            Self::SpoolCredentialSeparationRefused => "spool_credential_separation_refused",
            Self::SpoolClaimUnbound => "spool_claim_unbound",
            Self::SpoolResponseLate => "spool_response_late",
            Self::SpoolFault => "spool_fault",
            Self::CoreGuidanceMissing => "core_guidance_missing",
            Self::HermesTimeout => "hermes_timeout",
            Self::HermesCancelled => "hermes_cancelled",
            Self::HermesIncomplete => "hermes_incomplete",
            Self::HermesException => "hermes_exception",
            Self::OpenclawTimeout => "openclaw_timeout",
            Self::OpenclawAborted => "openclaw_aborted",
            Self::OpenclawErrorPayload => "openclaw_error_payload",
            Self::OpenclawException => "openclaw_exception",
            Self::OpenclawExecutionFailed => "openclaw_execution_failed",
            Self::ArtifactJsonInvalid => "artifact_json_invalid",
            Self::ArtifactGradeInvalid => "artifact_grade_invalid",
            Self::SharpenIdenticalToIncumbent => "sharpen_identical_to_incumbent",
            Self::ArtifactSelectInvalid => "artifact_select_invalid",
            Self::NativeStreamFailed => "native_stream_failed",
            Self::ArtifactVersionMismatch => "artifact_version_mismatch",
            Self::ArtifactRequestIdMismatch => "artifact_request_id_mismatch",
            Self::ArtifactRequestDigestMismatch => "artifact_request_digest_mismatch",
            Self::ArtifactKindMismatch => "artifact_kind_mismatch",
            Self::PendingRetired => "pending_retired",
            Self::Captured => "captured",
            Self::InvalidSolverSetup => "invalid_solver_setup",
            Self::ExecutableUnavailable => "executable_unavailable",
            Self::UnsupportedHarnessVersion => "unsupported_harness_version",
            // Legacy retired reason codes retained for SQLite journal backward compatibility.
            Self::NativeQualificationUnavailable => "native_qualification_unavailable",
            Self::NativeQualificationFailed => "native_qualification_failed",
            Self::ModelDeadlineExceeded => "model_deadline_exceeded",
            Self::NativeEnvelopeInvalid => "native_envelope_invalid",
            Self::NativeProvenanceMismatch => "native_provenance_mismatch",
            Self::NativeRunBindingMismatch => "native_run_binding_mismatch",
            Self::NativeArtifactInvalid => "native_artifact_invalid",
            Self::AnswerTooShort => "answer_too_short",
            Self::AnswerTooLong => "answer_too_long",
            Self::AnswerMissingRequiredWord => "answer_missing_required_word",
            Self::AnswerDuplicateHistory => "answer_duplicate_history",
            Self::NativeProcessFailed => "native_process_failed",
            Self::NativeProcessCancelled => "native_process_cancelled",
            Self::NativePipeFailed => "native_pipe_failed",
            Self::NativeApiUnsupported => "native_api_unsupported",
            Self::NativeAuthUnavailable => "native_auth_unavailable",
            Self::NativeRouteMismatch => "native_route_mismatch",
            Self::NativeFailure => "native_failure",
            Self::Interrupted => "interrupted",
        }
    }
    pub(super) fn from_error(error: &anyhow::Error) -> Self {
        match failure_code(error) {
            "native_workspace_unavailable" => Self::NativeWorkspaceUnavailable,
            "native_workspace_capacity" => Self::NativeWorkspaceCapacity,
            "native_workspace_permission" => Self::NativeWorkspacePermission,
            "native_workspace_failure" => Self::NativeWorkspaceFailure,
            "native_execution_evidence_mismatch" => Self::NativeExecutionEvidenceMismatch,
            "native_output_limit" => Self::NativeOutputLimit,
            "core_guidance_missing" => Self::CoreGuidanceMissing,
            "invalid_solver_setup" => Self::InvalidSolverSetup,
            "hermes_timeout" => Self::HermesTimeout,
            "hermes_cancelled" => Self::HermesCancelled,
            "hermes_incomplete" => Self::HermesIncomplete,
            "hermes_exception" => Self::HermesException,
            "openclaw_timeout" => Self::OpenclawTimeout,
            "openclaw_aborted" => Self::OpenclawAborted,
            "openclaw_error_payload" => Self::OpenclawErrorPayload,
            "openclaw_exception" => Self::OpenclawException,
            "openclaw_execution_failed" => Self::OpenclawExecutionFailed,
            "artifact_json_invalid" => Self::ArtifactJsonInvalid,
            "artifact_grade_invalid" => Self::ArtifactGradeInvalid,
            "sharpen_identical_to_incumbent" => Self::SharpenIdenticalToIncumbent,
            "artifact_select_invalid" => Self::ArtifactSelectInvalid,
            "executable_unavailable" => Self::ExecutableUnavailable,
            "model_deadline_exceeded" => Self::ModelDeadlineExceeded,
            "model_launch_no_longer_current" => Self::PendingRetired,
            "native_envelope_invalid" => Self::NativeEnvelopeInvalid,
            "native_provenance_mismatch" => Self::NativeProvenanceMismatch,
            "native_run_binding_mismatch" => Self::NativeRunBindingMismatch,
            "native_artifact_invalid" | "protocol_output_invalid" => Self::NativeArtifactInvalid,
            "answer_too_short" => Self::AnswerTooShort,
            "answer_too_long" => Self::AnswerTooLong,
            "answer_missing_required_word" => Self::AnswerMissingRequiredWord,
            "answer_duplicate_history" => Self::AnswerDuplicateHistory,
            "native_process_cancelled" => Self::NativeProcessCancelled,
            "native_api_unsupported" => Self::NativeApiUnsupported,
            "native_auth_unavailable" => Self::NativeAuthUnavailable,
            "native_route_mismatch" => Self::NativeRouteMismatch,
            "native_pipe_failed" => Self::NativePipeFailed,
            "native_process_failed" => Self::NativeProcessFailed,
            "native_stream_failed" => Self::NativeStreamFailed,
            "spool_busy" => Self::SpoolBusy,
            "spool_isolation_refused" => Self::SpoolIsolationRefused,
            "spool_credential_separation_refused" => Self::SpoolCredentialSeparationRefused,
            "spool_claim_unbound" => Self::SpoolClaimUnbound,
            "spool_response_late" => Self::SpoolResponseLate,
            "spool_fault" => Self::SpoolFault,
            _ => Self::NativeFailure,
        }
    }
}
impl std::fmt::Display for NativeReasonCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl std::error::Error for NativeReasonCode {}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reported<T> {
    pub value: T,
    pub source: EvidenceSource,
}
pub const MAX_REPORTED_TOKENS: u64 = 100_000_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeUsageEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
}

impl NativeUsageEvidence {
    pub(crate) fn is_empty(&self) -> bool {
        self.input_tokens.is_none()
            && self.output_tokens.is_none()
            && self.cache_read_tokens.is_none()
            && self.cache_write_tokens.is_none()
            && self.reasoning_tokens.is_none()
    }
}

pub(crate) fn parse_usage(
    value: &Value,
    default_scope: Option<&str>,
) -> Option<NativeUsageEvidence> {
    let obj = value.as_object()?;
    let tok = |snake: &str, camel: &str| {
        obj.get(snake)
            .or_else(|| obj.get(camel))
            .and_then(Value::as_u64)
            .filter(|v| *v <= MAX_REPORTED_TOKENS)
    };
    let scope = obj
        .get("scope")
        .and_then(Value::as_str)
        .or(default_scope)
        .filter(|s| matches!(*s, "call" | "run"))
        .map(str::to_owned);
    let usage = NativeUsageEvidence {
        scope,
        input_tokens: tok("input_tokens", "input"),
        output_tokens: tok("output_tokens", "output"),
        cache_read_tokens: tok("cache_read_tokens", "cacheRead"),
        cache_write_tokens: tok("cache_write_tokens", "cacheWrite"),
        reasoning_tokens: tok("reasoning_tokens", "reasoning"),
    };
    (!usage.is_empty()).then_some(usage)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeReportedEvidence {
    pub provider: Option<Reported<String>>,
    pub model: Option<Reported<String>>,
    pub reasoning_effort: Option<Reported<String>>,
    pub run_id: Option<Reported<String>>,
    pub fallback_used: Option<Reported<bool>>,
    pub winner_provider: Option<Reported<String>>,
    pub winner_model: Option<Reported<String>>,
    pub tool_count: Option<Reported<u64>>,
    pub bootstrap_file_count: Option<Reported<u64>>,
    pub prompt_channel: Option<Reported<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<NativeUsageEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool_profile_digest: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancellationEvidence {
    pub requested_at: Option<i64>,
    pub local_process_stop: LocalProcessStop,
    pub remote_run_stop: RemoteRunStop,
}
impl Default for CancellationEvidence {
    fn default() -> Self {
        Self {
            requested_at: None,
            local_process_stop: LocalProcessStop::NotRequested,
            remote_run_stop: RemoteRunStop::NotRequested,
        }
    }
}
fn deserialize_reason_code_forward_compat<'de, D>(
    deserializer: D,
) -> std::result::Result<NativeReasonCode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    if let Ok(known) = serde_json::from_value::<NativeReasonCode>(Value::String(raw.clone())) {
        return Ok(known);
    }
    if !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        Ok(NativeReasonCode::NativeFailure)
    } else {
        Err(serde::de::Error::custom("invalid native reason code"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeAttemptCompletion {
    pub phase: NativePhase,
    pub execution: NativeExecution,
    pub outcome: NativeOutcome,
    #[serde(deserialize_with = "deserialize_reason_code_forward_compat")]
    pub reason_code: NativeReasonCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade_failure: Option<GradeFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select_failure: Option<SelectFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_failure: Option<ProcessFailureEvidence>,
    pub collected_at: Option<i64>,
    pub preflight_started_at: Option<i64>,
    pub inference_spawned_at: Option<i64>,
    pub reported: NativeReportedEvidence,
    pub cancellation: CancellationEvidence,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllingTimeoutLimit {
    SlotTimeout,
    WallHeadroom,
    MonotonicHeadroom,
}

impl ControllingTimeoutLimit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SlotTimeout => "slot_timeout",
            Self::WallHeadroom => "wall_headroom",
            Self::MonotonicHeadroom => "monotonic_headroom",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeoutAttribution {
    pub controlling_limit: ControllingTimeoutLimit,
    pub adapter: &'static str,
    pub stage: &'static str,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NativeCompletionDiagnostics {
    pub timeout_attribution: Option<TimeoutAttribution>,
    pub select_rationale_chars: Option<usize>,
    pub select_rationale_limit: Option<usize>,
}

#[derive(Debug)]
pub struct NativeCompletion {
    pub result: std::result::Result<NativeArtifact, NativeReasonCode>,
    pub evidence: NativeAttemptCompletion,
    pub diagnostics: NativeCompletionDiagnostics,
}

pub(crate) fn not_started_completion_from_error(error: &anyhow::Error) -> Option<NativeCompletion> {
    if execution_may_have_started(error) {
        return None;
    }
    let reason = NativeReasonCode::from_error(error);
    Some(NativeCompletion {
        result: Err(reason),
        evidence: NativeAttemptCompletion {
            phase: NativePhase::Preflight,
            execution: NativeExecution::NotStarted,
            outcome: NativeOutcome::NotStarted,
            reason_code: reason,
            grade_failure: None,
            select_failure: None,
            process_failure: None,
            collected_at: Some(crate::store::now()),
            preflight_started_at: None,
            inference_spawned_at: None,
            reported: Default::default(),
            cancellation: Default::default(),
        },
        diagnostics: Default::default(),
    })
}
pub(super) fn safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
}
pub(super) fn reported(value: &Value) -> NativeReportedEvidence {
    let text = |key| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|v| safe_identifier(v))
            .map(|v| Reported {
                value: v.to_owned(),
                source: EvidenceSource::NativeEnvelope,
            })
    };
    let count = |key| {
        value
            .get(key)
            .and_then(Value::as_u64)
            .filter(|v| *v <= 1_000_000)
            .map(|v| Reported {
                value: v,
                source: EvidenceSource::NativeEnvelope,
            })
    };
    NativeReportedEvidence {
        provider: text("provider"),
        model: text("model"),
        reasoning_effort: text("reasoning_effort").or_else(|| text("reasoning")),
        run_id: text("run_id").or_else(|| text("runId")),
        fallback_used: value
            .get("fallback_used")
            .or_else(|| value.get("fallbackUsed"))
            .and_then(Value::as_bool)
            .map(|v| Reported {
                value: v,
                source: EvidenceSource::NativeEnvelope,
            }),
        winner_provider: text("winner_provider").or_else(|| text("winnerProvider")),
        winner_model: text("winner_model").or_else(|| text("winnerModel")),
        tool_count: count("tool_count").or_else(|| count("toolCount")),
        bootstrap_file_count: count("bootstrap_file_count").or_else(|| count("bootstrapFileCount")),
        prompt_channel: None,
        usage: value.get("usage").and_then(|u| parse_usage(u, None)),
        spool_id: None,
        spool_profile_digest: None,
    }
}

/// Strictly additive observed-route summary shared by live AnswerLoop slots and
/// `agmi simulate` reports. Keeps top-level `provider`, `model`, and `run_id`
/// as `string | null` and never echoes a configured route as wire-observed `model`.
pub(crate) fn observed_route_value(
    reported: &NativeReportedEvidence,
    fallback_run_id: Option<&str>,
) -> Option<Value> {
    let provider = reported.provider.as_ref().map(|r| r.value.as_str());
    let model = reported.model.as_ref().map(|r| r.value.as_str());
    let winner_provider = reported.winner_provider.as_ref().map(|r| r.value.as_str());
    let winner_model = reported.winner_model.as_ref().map(|r| r.value.as_str());
    let run_id = reported
        .run_id
        .as_ref()
        .map(|r| r.value.as_str())
        .or(fallback_run_id);
    let reasoning_effort = reported.reasoning_effort.as_ref().map(|r| r.value.as_str());
    if provider.is_none()
        && model.is_none()
        && winner_provider.is_none()
        && winner_model.is_none()
        && run_id.is_none()
    {
        return None;
    }
    let mut sources = serde_json::Map::new();
    for (key, item) in [
        ("provider", &reported.provider),
        ("model", &reported.model),
        ("winner_provider", &reported.winner_provider),
        ("winner_model", &reported.winner_model),
        ("run_id", &reported.run_id),
        ("reasoning_effort", &reported.reasoning_effort),
    ] {
        if let Some(entry) = item {
            sources.insert(
                key.into(),
                serde_json::to_value(entry.source).unwrap_or(Value::Null),
            );
        }
    }
    let mut out = json!({
        "provider": provider,
        "model": model,
        "winner_provider": winner_provider,
        "winner_model": winner_model,
        "run_id": run_id,
        "reasoning_effort": reasoning_effort,
        "sources": sources,
    });
    if let Some(usage) = reported.usage.as_ref().filter(|u| !u.is_empty())
        && let Ok(val) = serde_json::to_value(usage)
    {
        out["usage"] = val;
    }
    Some(out)
}

#[cfg(test)]
#[path = "contract_tests.rs"]
mod tests;
