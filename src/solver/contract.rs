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
}
impl ModelSelection {
    pub fn new(model: &ModelConfig) -> Result<Self> {
        const INVALID_SETUP: SolverNotStarted = SolverNotStarted("invalid_solver_setup");
        ensure!(
            model.harness == Harness::Hermes || model.provider.is_none(),
            INVALID_SETUP
        );
        let (provider, name) = match model.harness {
            Harness::Hermes => model.hermes_selection(),
            Harness::Openclaw => model.model.split_once('/').context(INVALID_SETUP)?,
            Harness::Omp => model.omp_selection().map_err(|_| INVALID_SETUP)?,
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
        ensure!(
            model.harness == Harness::Omp || model.omp.is_none(),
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
        })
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
    pub(super) fn config(&self) -> ModelConfig {
        ModelConfig {
            harness: self.harness,
            executable: self.native_route.clone(),
            provider: (self.harness == Harness::Hermes && self.provider != "openai-codex")
                .then(|| self.provider.clone()),
            model: match self.harness {
                Harness::Openclaw | Harness::Omp => format!("{}/{}", self.provider, self.model),
                Harness::Hermes => self.model.clone(),
            },
            reasoning: self.reasoning_effort.clone(),
            hermes_api_url: self.hermes_api_url.clone(),
            omp: self.omp.clone(),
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
#[derive(Debug)]
pub struct NativeCompletion {
    pub result: std::result::Result<NativeArtifact, NativeReasonCode>,
    pub evidence: NativeAttemptCompletion,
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
mod tests {
    use super::*;

    #[test]
    fn historical_selection_identity_survives_launch_recipe_round_trip() {
        let recorded = r#"{"harness":"openclaw","provider":"openai","model":"fixture","reasoning_effort":"high","native_route":"/native/fixture","hermes_api_url":"https://example.invalid"}"#;
        let selection: ModelSelection = serde_json::from_str(recorded).unwrap();
        let reconstructed = ModelSelection::new(&selection.config()).unwrap();
        assert_eq!(serde_json::to_string(&reconstructed).unwrap(), recorded);
    }

    #[test]
    fn omp_selection_and_config_share_route_grammar_and_effort_vocabulary() {
        let mut config = crate::config::Config::default();
        let route = &mut config.capabilities.answer.model;
        route.harness = Harness::Omp;
        route.executable = "omp".into();
        route.model = "openrouter/z-ai/glm-5.3:nitro".into();
        for effort in ["off", "minimal", "low", "medium", "high", "xhigh", "max"] {
            config.capabilities.answer.model.reasoning = effort.into();
            config.validate().unwrap();
            let selected = ModelSelection::new(&config.capabilities.answer.model).unwrap();
            assert_eq!(selected.provider(), "openrouter");
            assert_eq!(selected.model(), "z-ai/glm-5.3:nitro");
            assert_eq!(selected.reasoning_effort(), effort);
            assert_eq!(ModelSelection::new(&selected.config()).unwrap(), selected);
        }
        for (model, effort) in [
            ("glm-5.3", "max"),
            ("/glm-5.3", "max"),
            ("fixture/", "max"),
            ("fixture//glm-5.3", "max"),
            ("fixture/namespace/model/", "max"),
            ("fixture:alternate/glm-5.3", "max"),
            ("fixture/glm 5.3", "max"),
            ("fixture/glm-5.3?token=private-canary", "max"),
            ("fixture/glm-5.3", "ultra"),
            ("fixture/glm-5.3", "MAX"),
        ] {
            config.capabilities.answer.model.model = model.into();
            config.capabilities.answer.model.reasoning = effort.into();
            assert!(config.validate().is_err());
            let error = ModelSelection::new(&config.capabilities.answer.model).unwrap_err();
            assert_eq!(
                NativeReasonCode::from_error(&error),
                NativeReasonCode::InvalidSolverSetup
            );
            assert!(!format!("{error:?}").contains("private-canary"));
        }
    }

    #[test]
    fn grade_and_stream_failures_map_to_distinct_codes() {
        for (code, expected) in [
            (
                "artifact_json_invalid",
                NativeReasonCode::ArtifactJsonInvalid,
            ),
            (
                "artifact_grade_invalid",
                NativeReasonCode::ArtifactGradeInvalid,
            ),
            ("answer_too_short", NativeReasonCode::AnswerTooShort),
            ("answer_too_long", NativeReasonCode::AnswerTooLong),
            (
                "answer_missing_required_word",
                NativeReasonCode::AnswerMissingRequiredWord,
            ),
            (
                "answer_duplicate_history",
                NativeReasonCode::AnswerDuplicateHistory,
            ),
            ("native_stream_failed", NativeReasonCode::NativeStreamFailed),
            (
                "native_process_failed",
                NativeReasonCode::NativeProcessFailed,
            ),
            (
                "native_envelope_invalid",
                NativeReasonCode::NativeEnvelopeInvalid,
            ),
        ] {
            let error = anyhow::Error::new(NativeFailure(code));
            assert_eq!(NativeReasonCode::from_error(&error), expected);
            assert_eq!(expected.as_str(), code);
            assert_eq!(
                serde_json::from_str::<NativeReasonCode>(
                    &serde_json::to_string(&expected).unwrap()
                )
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn sharpen_and_select_tasks_validate_redact_debug_and_fit_prompt_budgets() {
        let sharpen_req = SharpenRequest {
            id: "sharpen-op-1-slot-2".into(),
            epoch: 42,
            words: vec!["state".into(), "journal".into()],
            min_chars: 10,
            max_chars: 500,
            history: vec!["old history answer with state and journal".into()],
            incumbent_draft: "incumbent-canary state and journal text".into(),
            round: 1,
            rubric: "rubric-canary evaluate precision".into(),
            guidance: "user-canary concise voice".into(),
            core_guidance: "core-canary answer the task".into(),
            sharpen_guidance: "sharpen-canary fix one weakness".into(),
            critique_context: "critique-canary fix triplet wording".into(),
        };
        let sharpen_task = SharpenTask::new(sharpen_req.clone()).unwrap();
        let sharpen_dbg = format!("{sharpen_task:?}");
        for secret in [
            "incumbent-canary",
            "rubric-canary",
            "user-canary",
            "core-canary",
            "sharpen-canary",
            "critique-canary",
        ] {
            assert!(!sharpen_dbg.contains(secret), "leaked {secret}");
        }
        assert_eq!(sharpen_task.request().id, "sharpen-op-1-slot-2");
        let native_sharpen = NativeRequest::Sharpen(sharpen_task);
        assert!(native_sharpen.digest().unwrap().len() == 64);
        let sharpen_env = native_sharpen.prompt_envelope_for(true).unwrap();
        assert!(sharpen_env.contains("\"kind\":\"sharpen\""));
        assert!(
            sharpen_env.find("\"request\":").unwrap()
                < sharpen_env.find("\"output_requirement\":").unwrap(),
            "output_requirement must serialize after request"
        );

        let mut tight_req = sharpen_req.clone();
        tight_req.critique_context.clear();
        tight_req.history.clear();
        let empty_len = encode_sharpen_request_view(&tight_req, 0)
            .expect("empty-history sharpen request must fit")
            .len();
        let guidance_excluded = (json_size(&tight_req.guidance).unwrap() - 2)
            + (json_size(&tight_req.core_guidance).unwrap() - 2)
            + (json_size(&tight_req.rubric).unwrap() - 2)
            + (json_size(&tight_req.sharpen_guidance).unwrap() - 2);
        let empty_task_len = empty_len.saturating_sub(guidance_excluded);
        let pad_len = MAX_TASK_INPUT
            .saturating_sub(empty_task_len)
            .saturating_sub(260);
        tight_req.history.push("a".repeat(pad_len));
        let tight_base = SharpenTask::new(tight_req.clone())
            .expect("adjusted near-budget sharpen request must fit");
        assert_eq!(tight_base.prompt_history().len(), 1);
        tight_req.critique_context = "x".repeat(1000);
        let fitted =
            SharpenTask::new(tight_req).expect("optional critique overflow must drop cleanly");
        assert!(fitted.request().critique_context.is_empty());
        assert_eq!(fitted.prompt_history().len(), 1);

        // Rejects identical-to-incumbent as Completed/Invalid (`sharpen_identical_to_incumbent`).
        let identical_out = json!({
            "answer": sharpen_req.incumbent_draft,
            "score": null,
            "reasoning": null
        })
        .to_string();
        let err = validate_sharpen_artifact(&identical_out, &sharpen_req)
            .err()
            .unwrap();
        assert!(completed_artifact_invalid(&err));
        assert_eq!(
            NativeReasonCode::from_error(&err),
            NativeReasonCode::SharpenIdenticalToIncumbent
        );

        // Valid sharpened draft passes.
        let improved_out = json!({
            "answer": "improved state and journal mechanism explanation",
            "score": null,
            "reasoning": null
        })
        .to_string();
        let parsed = validate_sharpen_artifact(&improved_out, &sharpen_req).unwrap();
        assert_eq!(
            parsed.answer.as_deref(),
            Some("improved state and journal mechanism explanation")
        );

        // SelectTask validation + Debug redaction + SelectArtifact strict parsing.
        let select_req = SelectRequest {
            id: "select-op-1-slot-3".into(),
            epoch: 42,
            words: vec!["state".into(), "journal".into()],
            min_chars: 10,
            max_chars: 500,
            history: vec!["history-canary prior epoch answer".into()],
            candidate_a: "cand-a-canary state and journal".into(),
            candidate_b: "cand-b-canary state and journal".into(),
            rubric: "rubric-canary compare blindly".into(),
            guidance: "user-guidance-canary avoid cliches".into(),
            core_guidance: "core-canary instructions".into(),
            select_guidance: "select-canary pairwise".into(),
        };
        let select_task = SelectTask::new(select_req).unwrap();
        let select_dbg = format!("{select_task:?}");
        for secret in [
            "history-canary",
            "cand-a-canary",
            "cand-b-canary",
            "rubric-canary",
            "user-guidance-canary",
            "core-canary",
            "select-canary",
        ] {
            assert!(!select_dbg.contains(secret), "leaked {secret}");
        }
        assert_eq!(select_task.request().id, "select-op-1-slot-3");
        let native_select = NativeRequest::Select(select_task);
        let select_env = native_select.prompt_envelope_for(true).unwrap();
        assert!(select_env.contains("\"kind\":\"select\""));
        assert!(select_env.contains("history-canary prior epoch answer"));
        assert!(select_env.contains("user-guidance-canary avoid cliches"));
        assert!(
            select_env.find("\"request\":").unwrap()
                < select_env.find("\"output_requirement\":").unwrap(),
            "output_requirement must serialize after request"
        );
        assert!(
            !native_select
                .prompt_envelope_for(false)
                .unwrap()
                .contains("\"output_requirement\":")
        );

        let valid_select = json!({
            "choice": "B",
            "reason_code": "stronger_mechanism",
            "grade_a": 2,
            "grade_b": 3,
            "preserves_rules_a": true,
            "preserves_rules_b": true,
            "rationale": "Candidate B explains the concrete causal mechanism clearly."
        })
        .to_string();
        let sel = validate_select_artifact(&valid_select).unwrap();
        assert_eq!(sel.choice, crate::answerloop::SelectChoice::B);
        assert_eq!(
            sel.reason_code,
            crate::answerloop::SelectReasonCode::StrongerMechanism
        );
        assert_eq!((sel.grade_a, sel.grade_b), (2, 3));
        assert!(sel.preserves_rules_a && sel.preserves_rules_b);

        // High #2: Eligibility-first verdicts — grade-2 compliant draft beats grade-3 rule violation,
        // and two rule-violating drafts legally tie even with differing numeric grades.
        for legal in [
            r#"{"choice":"B","reason_code":"better_constraint_fit","grade_a":3,"grade_b":2,"preserves_rules_a":false,"preserves_rules_b":true,"rationale":"Candidate A violates hard rules; B complies."}"#,
            r#"{"choice":"A","reason_code":"better_constraint_fit","grade_a":2,"grade_b":3,"preserves_rules_a":true,"preserves_rules_b":false,"rationale":"Candidate B violates hard rules; A complies."}"#,
            r#"{"choice":"tie","reason_code":"insufficient_evidence","grade_a":3,"grade_b":1,"preserves_rules_a":false,"preserves_rules_b":false,"rationale":"Neither draft preserves mandatory rules."}"#,
        ] {
            assert!(validate_select_artifact(legal).is_ok(), "{legal}");
        }

        // Unknown field, bad choice, contradictory reason/grade/rule verdicts, or short rationale -> Completed/Invalid.
        for bad in [
            r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Valid length rationale text.","extra":1}"#,
            r#"{"choice":"C","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Valid length rationale text."}"#,
            r#"{"choice":"A","reason_code":"made_up_reason","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Valid length rationale text."}"#,
            r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"too short"}"#,
            // Contradictory winner choice with insufficient_evidence or tie_equivalent.
            r#"{"choice":"B","reason_code":"insufficient_evidence","grade_a":2,"grade_b":3,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory insufficient evidence verdict."}"#,
            r#"{"choice":"A","reason_code":"tie_equivalent","grade_a":2,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory tie reason on winner choice."}"#,
            // Contradictory tie with winner reason or unequal grades.
            r#"{"choice":"tie","reason_code":"stronger_mechanism","grade_a":2,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory winner reason on tie choice."}"#,
            r#"{"choice":"tie","reason_code":"tie_equivalent","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Contradictory unequal grades on tie choice."}"#,
            // Winner has lower grade or fails rule preservation, or grade out of 0..=3 range.
            r#"{"choice":"B","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Winner has lower grade than loser."}"#,
            r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":3,"grade_b":2,"preserves_rules_a":false,"preserves_rules_b":true,"rationale":"Winner dropped mandatory enforcement rule."}"#,
            r#"{"choice":"A","reason_code":"stronger_mechanism","grade_a":4,"grade_b":2,"preserves_rules_a":true,"preserves_rules_b":true,"rationale":"Grade exceeds MinePOA 0..=3 scale."}"#,
        ] {
            let err = validate_select_artifact(bad).err().unwrap();
            assert!(completed_artifact_invalid(&err), "{bad}");
            assert_eq!(
                NativeReasonCode::from_error(&err),
                NativeReasonCode::ArtifactSelectInvalid,
                "{bad}"
            );
        }
        // Truncated JSON -> Unknown (`artifact_json_invalid`, NOT completed_artifact_invalid).
        let broken = validate_select_artifact("{\"choice\":\"A\"").err().unwrap();
        assert!(!completed_artifact_invalid(&broken));
        assert_eq!(
            NativeReasonCode::from_error(&broken),
            NativeReasonCode::ArtifactJsonInvalid
        );

        // Max-sized realistic 4-layer guidance + two 10,000-char drafts fits cleanly inside MAX_INPUT & OpenClaw!
        let large_select = SelectTask::new(SelectRequest {
            id: "select-large".into(),
            epoch: 1,
            words: vec!["state".into()],
            min_chars: 10,
            max_chars: 10_000,
            history: vec!["prior answer with state".into()],
            candidate_a: "a".repeat(10_000),
            candidate_b: "b".repeat(10_000),
            rubric: "r".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES),
            guidance: "u".repeat(MAX_GUIDANCE_BYTES),
            core_guidance: "c".repeat(MAX_GUIDANCE_BYTES),
            select_guidance: "s".repeat(MAX_ANSWERLOOP_GUIDANCE_BYTES),
        })
        .unwrap();
        let nat = NativeRequest::Select(large_select);
        let encoded = nat.encode_payload().unwrap();
        assert!(encoded.len() <= MAX_INPUT);
        let openclaw = encode_openclaw_input(
            &ModelConfig::default(),
            12345,
            nat.policy_prompt(),
            &nat.prompt_envelope_for(true).unwrap(),
            "inv-large",
        )
        .unwrap();
        assert!(openclaw.len() <= MAX_OPENCLAW_INPUT);

        // Negative bounds on SelectTask::new: >100 history entries or >MAX_GUIDANCE_BYTES guidance.
        assert!(
            SelectTask::new(SelectRequest {
                id: "select-too-many-history".into(),
                epoch: 1,
                words: vec!["state".into()],
                min_chars: 10,
                max_chars: 500,
                history: vec!["h".into(); 101],
                candidate_a: "Candidate A state explanation.".into(),
                candidate_b: "Candidate B state explanation.".into(),
                rubric: "rubric".into(),
                guidance: String::new(),
                core_guidance: String::new(),
                select_guidance: String::new(),
            })
            .is_err()
        );
        assert!(
            SelectTask::new(SelectRequest {
                id: "select-oversized-guidance".into(),
                epoch: 1,
                words: vec!["state".into()],
                min_chars: 10,
                max_chars: 500,
                history: vec![],
                candidate_a: "Candidate A state explanation.".into(),
                candidate_b: "Candidate B state explanation.".into(),
                rubric: "rubric".into(),
                guidance: "g".repeat(MAX_GUIDANCE_BYTES + 1),
                core_guidance: String::new(),
                select_guidance: String::new(),
            })
            .is_err()
        );
    }

    #[test]
    fn observed_route_value_is_null_honest_and_preserves_additive_upstream_fields() {
        // 1. All fields absent + no fallback -> None.
        assert!(observed_route_value(&NativeReportedEvidence::default(), None).is_none());

        // 2. Fallback run_id alone -> Some with run_id set and excluded from sources.
        let fallback_only =
            observed_route_value(&NativeReportedEvidence::default(), Some("fallback-run")).unwrap();
        assert_eq!(fallback_only["provider"], Value::Null);
        assert_eq!(fallback_only["model"], Value::Null);
        assert_eq!(fallback_only["run_id"], "fallback-run");
        assert_eq!(fallback_only["sources"], json!({}));

        // 3. Winner-only evidence still produces Some (never silently dropped).
        let winner_only = NativeReportedEvidence {
            winner_model: Some(Reported {
                value: "upstream-model-id".into(),
                source: EvidenceSource::NativeEnvelope,
            }),
            ..Default::default()
        };
        let winner_val = observed_route_value(&winner_only, None).unwrap();
        assert_eq!(winner_val["model"], Value::Null);
        assert_eq!(winner_val["winner_model"], "upstream-model-id");
        assert_eq!(winner_val["sources"]["winner_model"], "native_envelope");

        // 4. Full OMP evidence keeps model null while emitting provider, upstream winner, effort, and sources.
        let omp_reported = NativeReportedEvidence {
            provider: Some(Reported {
                value: "openrouter".into(),
                source: EvidenceSource::NativeEnvelope,
            }),
            winner_provider: Some(Reported {
                value: "anthropic".into(),
                source: EvidenceSource::NativeEnvelope,
            }),
            winner_model: Some(Reported {
                value: "claude-sonnet-4-5".into(),
                source: EvidenceSource::NativeEnvelope,
            }),
            reasoning_effort: Some(Reported {
                value: "high".into(),
                source: EvidenceSource::AdapterContract,
            }),
            run_id: Some(Reported {
                value: "inv-123".into(),
                source: EvidenceSource::NativeEnvelope,
            }),
            ..Default::default()
        };
        let omp_val = observed_route_value(&omp_reported, Some("unused-fallback")).unwrap();
        assert_eq!(omp_val["provider"], "openrouter");
        assert_eq!(omp_val["model"], Value::Null);
        assert_eq!(omp_val["run_id"], "inv-123");
        assert_eq!(omp_val["winner_provider"], "anthropic");
        assert_eq!(omp_val["winner_model"], "claude-sonnet-4-5");
        assert_eq!(omp_val["reasoning_effort"], "high");
        assert_eq!(omp_val["sources"]["provider"], "native_envelope");
        assert_eq!(omp_val["sources"]["winner_provider"], "native_envelope");
        assert_eq!(omp_val["sources"]["winner_model"], "native_envelope");
        assert_eq!(omp_val["sources"]["reasoning_effort"], "adapter_contract");
        assert_eq!(omp_val["sources"]["run_id"], "native_envelope");
    }

    #[test]
    fn c13_completion_reason_code_deserializes_future_snake_case_without_relaxing_writes() {
        let future_json = json!({
            "phase": "inference",
            "execution": "unknown",
            "outcome": "unknown",
            "reason_code": "future_provider_quota_exceeded",
            "collected_at": 100,
            "preflight_started_at": 90,
            "inference_spawned_at": 95,
            "reported": {},
            "cancellation": {
                "requested_at": null,
                "local_process_stop": "not_requested",
                "remote_run_stop": "not_requested"
            }
        });
        let parsed: NativeAttemptCompletion = serde_json::from_value(future_json).unwrap();
        assert_eq!(parsed.reason_code, NativeReasonCode::NativeFailure);

        // Standalone NativeReasonCode deserialization remains strict.
        assert!(
            serde_json::from_str::<NativeReasonCode>("\"future_provider_quota_exceeded\"").is_err()
        );

        // Malformed / control-character reason codes are still rejected.
        let malformed = json!({
            "phase": "inference",
            "execution": "unknown",
            "outcome": "unknown",
            "reason_code": "Bad Code!\n",
            "collected_at": 100,
            "preflight_started_at": 90,
            "inference_spawned_at": 95,
            "reported": {},
            "cancellation": {
                "requested_at": null,
                "local_process_stop": "not_requested",
                "remote_run_stop": "not_requested"
            }
        });
        assert!(serde_json::from_value::<NativeAttemptCompletion>(malformed).is_err());
    }

    #[test]
    fn native_usage_evidence_enforces_bounds_omits_absent_and_roundtrips_for_v043_rollback() {
        // Empty, non-object, boolean, negative, or out-of-range fields are dropped without fabricating zeros.
        assert!(parse_usage(&json!({}), Some("call")).is_none());
        assert!(
            parse_usage(
                &json!({"input": true, "output": -1, "cacheRead": 100_000_001}),
                Some("call")
            )
            .is_none()
        );

        let parsed = parse_usage(
            &json!({"input": 1200, "output": 340, "cacheRead": 900, "reasoning": 150, "scope": "invalid"}),
            Some("call"),
        )
        .unwrap();
        assert_eq!(parsed.scope, None);
        assert_eq!(parsed.input_tokens, Some(1200));
        assert_eq!(parsed.output_tokens, Some(340));
        assert_eq!(parsed.cache_read_tokens, Some(900));
        assert_eq!(parsed.cache_write_tokens, None);
        assert_eq!(parsed.reasoning_tokens, Some(150));

        // Absent usage omits the JSON key completely on NativeReportedEvidence and observed_route_value.
        let without_usage =
            reported(&json!({"provider": "openai", "model": "gpt-test", "run_id": "run-1"}));
        let serialized_without = serde_json::to_value(&without_usage).unwrap();
        assert!(serialized_without.get("usage").is_none());
        let route_without = observed_route_value(&without_usage, None).unwrap();
        assert!(route_without.get("usage").is_none());

        // Present usage round-trips and stays readable by the v0.4.3 NativeReportedEvidence shape.
        let with_usage = reported(&json!({
            "provider": "opencode-go",
            "model": "deepseek-v4.1-flash",
            "run_id": "run-2",
            "usage": {"scope": "call", "input_tokens": 5000, "output_tokens": 420}
        }));
        assert_eq!(with_usage.usage.as_ref().unwrap().input_tokens, Some(5000));
        let route_with = observed_route_value(&with_usage, None).unwrap();
        assert_eq!(route_with["usage"]["output_tokens"], 420);

        #[derive(Deserialize)]
        struct V043NativeReportedEvidence {
            provider: Option<Reported<String>>,
            model: Option<Reported<String>>,
            run_id: Option<Reported<String>>,
        }
        let encoded = serde_json::to_vec(&with_usage).unwrap();
        let v043_read: V043NativeReportedEvidence = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(v043_read.provider.unwrap().value, "opencode-go");
        assert_eq!(v043_read.model.unwrap().value, "deepseek-v4.1-flash");
        assert_eq!(v043_read.run_id.unwrap().value, "run-2");
    }
}
