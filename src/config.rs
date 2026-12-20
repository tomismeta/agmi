use crate::capability::LaneId;
use crate::endpoints::{ApiEndpoints, network_defaults};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub(crate) fn default_hermes_api_url() -> String {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Defaults {
        hermes_api_url: String,
    }
    static DEFAULTS: std::sync::LazyLock<Defaults> = std::sync::LazyLock::new(|| {
        toml::from_str(include_str!("../defaults/model.toml"))
            .expect("valid bundled model defaults")
    });
    DEFAULTS.hermes_api_url.clone()
}

pub(crate) const MAX_GUIDANCE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_ANSWERLOOP_GUIDANCE_BYTES: usize = 16 * 1024;
pub(crate) const MAX_ANSWERLOOP_ESCAPED_GUIDANCE_BYTES: usize = 512 * 1024;

pub(crate) fn compose_answer_loop_guidance(
    rubric_configured: bool,
    rubric: Arc<str>,
    sharpen: &str,
    select: &str,
) -> (Arc<str>, Arc<str>, Arc<str>) {
    let rubric = if rubric_configured {
        rubric
    } else {
        Arc::from(crate::answerloop::BUNDLED_RUBRIC)
    };
    let sharpen_guidance: Arc<str> = crate::answerloop::layer_stage_guidance(
        crate::answerloop::BUNDLED_SHARPEN_GUIDANCE,
        sharpen,
    )
    .into();
    let select_guidance: Arc<str> =
        crate::answerloop::layer_stage_guidance(crate::answerloop::BUNDLED_SELECT_GUIDANCE, select)
            .into();
    (rubric, sharpen_guidance, select_guidance)
}

pub(crate) fn validate_answer_loop_escaped_budget(
    core: &str,
    user: &str,
    rubric_configured: bool,
    rubric: Arc<str>,
    sharpen: &str,
    select: &str,
) -> Result<()> {
    let (eff_rubric, eff_sharpen, eff_select) =
        compose_answer_loop_guidance(rubric_configured, rubric, sharpen, select);
    let escaped_len = serde_json::to_vec(&(core, user, &*eff_rubric, &*eff_sharpen, &*eff_select))
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    if escaped_len > MAX_ANSWERLOOP_ESCAPED_GUIDANCE_BYTES {
        return Err(ConfigDiagnostic::new(
            "invalid_config",
            "Combined JSON-escaped AnswerLoop guidance layers exceed prompt budget.",
        )
        .into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GuidanceRoleSpec {
    pub kind: LaneId,
    pub layer: &'static str,
    pub max_bytes: usize,
    pub require_nonblank: bool,
}

/// Only source-defined selectors and messages may cross the CLI error boundary.
/// Parser errors, file paths and configuration values are deliberately excluded.
#[derive(Debug, Serialize)]
pub struct ConfigDiagnostic {
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<LaneId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    layer: Option<&'static str>,
    #[serde(skip)]
    message: &'static str,
}

impl ConfigDiagnostic {
    fn new(reason: &'static str, message: &'static str) -> Self {
        Self {
            reason,
            field: None,
            kind: None,
            layer: None,
            message,
        }
    }

    fn model(kind: LaneId, field: &'static str, message: &'static str) -> Self {
        Self {
            kind: Some(kind),
            ..Self::field(field, message)
        }
    }

    pub fn field(field: &'static str, message: &'static str) -> Self {
        Self {
            field: Some(field),
            ..Self::new("field_invalid", message)
        }
    }

    fn guidance(
        reason: &'static str,
        kind: LaneId,
        layer: &'static str,
        message: &'static str,
    ) -> Self {
        Self {
            kind: Some(kind),
            layer: Some(layer),
            ..Self::new(reason, message)
        }
    }

    pub fn is_missing(&self) -> bool {
        self.reason == "file_missing"
    }

    pub fn reason(&self) -> &'static str {
        self.reason
    }

    pub fn guidance_selector(&self) -> Option<(LaneId, &'static str)> {
        self.kind.zip(self.layer)
    }
}

impl std::fmt::Display for ConfigDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}
impl std::error::Error for ConfigDiagnostic {}

/// A finite count policy or an explicit absence of a cumulative count ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountLimit {
    Bounded(u32),
    Unbounded,
}

impl CountLimit {
    pub fn finite(self) -> Option<u32> {
        match self {
            Self::Bounded(value) => Some(value),
            Self::Unbounded => None,
        }
    }

    pub(crate) fn allows(self, used: u64) -> bool {
        self.finite().is_none_or(|limit| used < u64::from(limit))
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bounded(a), Self::Bounded(b)) => Self::Bounded(a.min(b)),
            (Self::Unbounded, limit) | (limit, Self::Unbounded) => limit,
        }
    }
}

impl From<u32> for CountLimit {
    fn from(value: u32) -> Self {
        Self::Bounded(value)
    }
}

impl Serialize for CountLimit {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Bounded(0) => Err(serde::ser::Error::custom("count limit must be positive")),
            Self::Bounded(value) => serializer.serialize_u32(*value),
            Self::Unbounded => serializer.serialize_str("unbounded"),
        }
    }
}

impl<'de> Deserialize<'de> for CountLimit {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = CountLimit;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a positive u32 or \"unbounded\"")
            }
            fn visit_u64<E: serde::de::Error>(
                self,
                value: u64,
            ) -> std::result::Result<Self::Value, E> {
                u32::try_from(value)
                    .ok()
                    .filter(|value| *value > 0)
                    .map(CountLimit::Bounded)
                    .ok_or_else(|| E::custom("count limit must be a positive u32"))
            }
            fn visit_i64<E: serde::de::Error>(
                self,
                value: i64,
            ) -> std::result::Result<Self::Value, E> {
                self.visit_u64(
                    u64::try_from(value).map_err(|_| E::custom("count limit must be positive"))?,
                )
            }
            fn visit_str<E: serde::de::Error>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E> {
                if value == "unbounded" {
                    Ok(CountLimit::Unbounded)
                } else {
                    Err(E::custom("expected \"unbounded\""))
                }
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Active,
    #[default]
    ReadOnly,
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Harness {
    Hermes,
    Openclaw,
    Omp,
    Spool,
}

pub fn default_spool_dir_path() -> PathBuf {
    PathBuf::from("~/.local/share/agmi/spool")
}

pub fn default_spool_webhook_retry_seconds() -> u64 {
    75
}

pub fn default_spool_webhook_max_attempts() -> u32 {
    2
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpoolConfig {
    pub dir: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_secret_file: Option<PathBuf>,
    pub webhook_retry_seconds: u64,
    pub webhook_max_attempts: u32,
    pub context_isolation: crate::spool::ContextIsolation,
    pub tool_isolation: crate::spool::ToolIsolation,
    pub credential_separation: crate::spool::CredentialSeparation,
}

impl Default for SpoolConfig {
    fn default() -> Self {
        Self {
            dir: default_spool_dir_path(),
            webhook_url: None,
            webhook_secret_file: None,
            webhook_retry_seconds: default_spool_webhook_retry_seconds(),
            webhook_max_attempts: default_spool_webhook_max_attempts(),
            context_isolation: crate::spool::ContextIsolation::default(),
            tool_isolation: crate::spool::ToolIsolation::default(),
            credential_separation: crate::spool::CredentialSeparation::default(),
        }
    }
}

impl SpoolConfig {
    pub(crate) fn validate_typed(
        &self,
        allow_loopback_http: bool,
    ) -> std::result::Result<(), (&'static str, &'static str)> {
        if self.dir.as_os_str().is_empty()
            || self.dir.as_os_str().len() > 4096
            || self
                .dir
                .to_str()
                .is_none_or(|s| s.chars().any(char::is_control))
        {
            return Err((
                "spool.dir",
                "Spool directory must be a nonempty path without control characters.",
            ));
        }
        if (self.dir.is_absolute() || self.dir.starts_with("~"))
            && crate::spool::reject_ephemeral_path(&self.dir, false).is_err()
        {
            return Err((
                "spool.dir",
                "Spool directory must reside on persistent local storage (never /tmp, /var/tmp, or /dev/shm).",
            ));
        }
        if !(1..=3600).contains(&self.webhook_retry_seconds) {
            return Err((
                "spool.webhook_retry_seconds",
                "Spool webhook_retry_seconds must be between 1 and 3600.",
            ));
        }
        if !(1..=10).contains(&self.webhook_max_attempts) {
            return Err((
                "spool.webhook_max_attempts",
                "Spool webhook_max_attempts must be between 1 and 10.",
            ));
        }
        match (&self.webhook_url, &self.webhook_secret_file) {
            (Some(raw_url), Some(secret_file)) => {
                if raw_url.is_empty()
                    || raw_url.len() > 2048
                    || raw_url.chars().any(|c| c.is_whitespace() || c.is_control())
                    || raw_url.contains('\\')
                {
                    return Err(("spool.webhook_url", "Spool webhook_url is invalid."));
                }
                let parsed = reqwest::Url::parse(raw_url).map_err(|_| {
                    (
                        "spool.webhook_url",
                        "Spool webhook_url must be a valid URL.",
                    )
                })?;
                let scheme_ok = parsed.scheme() == "https"
                    || (allow_loopback_http
                        && parsed.scheme() == "http"
                        && crate::net::is_loopback(&parsed));
                if !scheme_ok
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.fragment().is_some()
                    || parsed.host_str().is_none()
                {
                    return Err((
                        "spool.webhook_url",
                        "Spool webhook_url requires HTTPS without embedded credentials or fragments.",
                    ));
                }
                if secret_file.as_os_str().is_empty()
                    || secret_file.as_os_str().len() > 4096
                    || secret_file
                        .to_str()
                        .is_none_or(|s| s.chars().any(char::is_control))
                {
                    return Err((
                        "spool.webhook_secret_file",
                        "Spool webhook_secret_file must be a nonempty path without control characters.",
                    ));
                }
            }
            (Some(_), None) => {
                return Err((
                    "spool.webhook_secret_file",
                    "Spool webhook_url requires webhook_secret_file for HMAC signing.",
                ));
            }
            (None, Some(_)) => {
                return Err((
                    "spool.webhook_secret_file",
                    "Spool webhook_secret_file cannot be set without webhook_url.",
                ));
            }
            (None, None) => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OmpConfig {
    pub profile: Option<String>,
    pub agent_dir: Option<PathBuf>,
    pub provider_discovery_cwd: Option<PathBuf>,
    /// Native environment variable names, never credential values.
    pub env: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OmpConfigError {
    IgnoredBrokerAccount,
    Invalid,
}

impl OmpConfig {
    pub(crate) fn validate_typed(&self) -> std::result::Result<(), OmpConfigError> {
        if self.profile.is_some() && self.agent_dir.is_some() {
            return Err(OmpConfigError::Invalid);
        }
        if !self.profile.as_ref().is_none_or(|profile| {
            let base = profile.split('.').next().unwrap_or("");
            let reserved = matches!(base, "con" | "prn" | "aux" | "nul")
                || (base.len() == 4
                    && (base.starts_with("com") || base.starts_with("lpt"))
                    && base.as_bytes()[3].is_ascii_digit());
            !profile.is_empty()
                && profile.len() <= 64
                && !profile.ends_with('.')
                && (profile.as_bytes()[0].is_ascii_lowercase()
                    || profile.as_bytes()[0].is_ascii_digit())
                && profile
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
                && !reserved
        }) {
            return Err(OmpConfigError::Invalid);
        }
        for path in [&self.agent_dir, &self.provider_discovery_cwd]
            .into_iter()
            .flatten()
        {
            if path.as_os_str().is_empty()
                || path.starts_with("~")
                || path.as_os_str().len() > 4096
                || path
                    .to_str()
                    .is_none_or(|path| path.chars().any(char::is_control))
            {
                return Err(OmpConfigError::Invalid);
            }
        }
        if self.env.len() > 64 {
            return Err(OmpConfigError::Invalid);
        }
        for name in &self.env {
            let upper = name.to_ascii_uppercase();
            if upper == "OMP_AUTH_BROKER_ACCOUNT" {
                return Err(OmpConfigError::IgnoredBrokerAccount);
            }
            let allowed_broker = matches!(
                name.as_str(),
                "OMP_AUTH_BROKER_URL"
                    | "OMP_AUTH_BROKER_TOKEN"
                    | "OMP_AUTH_BROKER_ACCOUNT_POOL_FILE"
            );
            let ok = !name.is_empty()
                && name.len() <= 128
                && name.bytes().enumerate().all(|(index, b)| {
                    b.is_ascii_alphabetic() || b == b'_' || (index > 0 && b.is_ascii_digit())
                })
                && !matches!(
                    upper.as_str(),
                    "HOME"
                        | "PATH"
                        | "LANG"
                        | "TMPDIR"
                        | "TMP"
                        | "TEMP"
                        | "SSL_CERT_FILE"
                        | "SSL_CERT_DIR"
                        | "CURL_CA_BUNDLE"
                        | "SSLKEYLOGFILE"
                        | "REQUESTS_CA_BUNDLE"
                )
                && !(upper.starts_with("LD_")
                    || upper.starts_with("DYLD_")
                    || upper.starts_with("NODE_")
                    || upper.starts_with("BUN_")
                    || upper.starts_with("XDG_")
                    || upper.starts_with("AGMI_")
                    || upper.ends_with("_PROXY")
                    || (!allowed_broker
                        && (upper.starts_with("PI_") || upper.starts_with("OMP_"))));
            if !ok {
                return Err(OmpConfigError::Invalid);
            }
        }
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<()> {
        match self.validate_typed() {
            Ok(()) => Ok(()),
            Err(OmpConfigError::IgnoredBrokerAccount) => anyhow::bail!(
                "OMP_AUTH_BROKER_ACCOUNT is ignored by omp; use OMP_AUTH_BROKER_ACCOUNT_POOL_FILE or broker-side scoping"
            ),
            Err(OmpConfigError::Invalid) => anyhow::bail!("invalid omp native route"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    pub harness: Harness,
    #[serde(default)]
    pub executable: PathBuf,
    /// Optional explicit provider for Hermes (e.g. `xai-oauth`, `opencode-go`,
    /// `openai`, `openrouter`). Omitted / `None` defaults to `openai-codex`.
    /// Must be `None` for OpenClaw, OMP, and Spool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub reasoning: String,
    #[serde(default = "default_hermes_api_url")]
    pub hermes_api_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omp: Option<OmpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool: Option<SpoolConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_guidance_file: Option<PathBuf>,
    #[serde(skip)]
    pub(crate) core_guidance: Arc<str>,
    #[serde(skip)]
    pub(crate) guidance: Arc<str>,
}
pub(crate) enum OmpSelectionError {
    Route,
    Effort,
    ToolEnabled,
}

/// Returns true if a model identifier enables built-in web search or external
/// retrieval tools (OpenRouter `:online` modifier or known search-intrinsic IDs).
pub(crate) fn is_tool_enabled_model(provider: &str, model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    let mut parts = lower.split(':');
    let base = parts.next().unwrap_or("");
    let is_openrouter = provider.is_empty() || provider.eq_ignore_ascii_case("openrouter");
    if is_openrouter && parts.any(|m| m == "online") {
        return true;
    }
    let leaf = base.rsplit('/').next().unwrap_or(base);
    matches!(
        leaf,
        "sonar" | "sonar-pro" | "sonar-reasoning" | "sonar-reasoning-pro" | "sonar-deep-research"
    ) || leaf.starts_with("sonar-")
        && (leaf.starts_with("sonar-pro-")
            || leaf.starts_with("sonar-reasoning-")
            || leaf.starts_with("sonar-deep-research-")
            || leaf.strip_prefix("sonar-").is_some_and(|rest| {
                rest.len() == 10 && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
            }))
        || leaf.starts_with("llama-3.1-sonar-")
        || leaf == "gpt-4o-search-preview"
        || leaf.starts_with("gpt-4o-search-preview-")
        || leaf == "gpt-4o-mini-search-preview"
        || leaf.starts_with("gpt-4o-mini-search-preview-")
        || leaf == "gpt-5-search-api"
        || leaf.starts_with("gpt-5-search-api-")
}

pub(crate) fn valid_model_segments(model: &str, allow_colon: bool) -> bool {
    let id_char = |byte: u8| {
        byte.is_ascii_alphanumeric() || b"-_.".contains(&byte) || (allow_colon && byte == b':')
    };
    !model.is_empty()
        && model.len() <= 256
        && model.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && !segment.starts_with('-')
                && segment.bytes().all(id_char)
        })
}

pub(crate) fn valid_provider_id(provider: &str) -> bool {
    let id_char = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
    !provider.is_empty()
        && provider.len() <= 256
        && provider != "."
        && provider != ".."
        && !provider.starts_with('-')
        && provider.bytes().all(id_char)
}

impl ModelConfig {
    /// Resolve `(provider, model)` for the Hermes harness.
    /// Explicit `provider = "..."` selects that Hermes runtime provider;
    /// omitting `provider` defaults to `openai-codex`.
    pub(crate) fn hermes_selection(&self) -> (&str, &str) {
        (
            self.provider.as_deref().unwrap_or("openai-codex"),
            self.model.as_str(),
        )
    }

    /// Validate local syntax only. The installed omp runtime owns catalog lookup, model-specific
    /// effort support and authentication. Split only the provider prefix; IDs may be namespaced.
    pub(crate) fn omp_selection(&self) -> std::result::Result<(&str, &str), OmpSelectionError> {
        let (provider, model) = self.model.split_once('/').ok_or(OmpSelectionError::Route)?;
        if self.model.len() > 256
            || !valid_provider_id(provider)
            || !valid_model_segments(model, true)
        {
            return Err(OmpSelectionError::Route);
        }
        let has_online_suffix = model
            .to_ascii_lowercase()
            .split(':')
            .skip(1)
            .any(|suffix| suffix == "online");
        if has_online_suffix || is_tool_enabled_model(provider, model) {
            return Err(OmpSelectionError::ToolEnabled);
        }
        // Local reasoning vocabulary; the runtime validates per-model support.
        if !matches!(
            self.reasoning.as_str(),
            "off" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
        ) {
            return Err(OmpSelectionError::Effort);
        }
        Ok((provider, model))
    }
    pub(crate) fn spool_selection(&self) -> (&str, &str) {
        if self.model.is_empty() {
            return ("spool", "default");
        }
        match self.model.split_once('/') {
            Some((provider, name)) => (provider, name),
            None => ("spool", self.model.as_str()),
        }
    }
}

impl std::fmt::Debug for ModelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelConfig")
            .field("harness", &self.harness)
            .field("executable", &self.executable)
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("reasoning", &self.reasoning)
            .field("omp", &self.omp)
            .field("spool", &self.spool)
            .field("guidance_file", &self.guidance_file)
            .field("core_guidance_file", &self.core_guidance_file)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    pub base_url: String,
    pub chain: String,
    pub address: String,
    pub credential_file: PathBuf,
    pub trusted_origins: Vec<String>,
    pub api: ApiEndpoints,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        let defaults = network_defaults();
        Self {
            base_url: defaults.base_url.clone(),
            chain: defaults.chain.clone(),
            address: String::new(),
            credential_file: PathBuf::new(),
            trusted_origins: defaults.trusted_origins.clone(),
            api: defaults.api.clone(),
        }
    }
}
impl NetworkConfig {
    pub fn origin(&self) -> Result<reqwest::Url> {
        validate_origin_with_trust(&self.base_url, &self.trusted_origins)
    }

    pub fn is_shipped_minepoa(&self) -> bool {
        let defaults = network_defaults();
        parse_origin(&self.base_url).is_ok_and(|url| {
            url.origin().ascii_serialization() == crate::net::MINEPOA_PRIMARY_ORIGIN
        }) && self.chain == defaults.chain
            && self.api == defaults.api
    }

    pub fn trusts_origin(&self, target: &str) -> bool {
        let Ok(target_url) = parse_origin(target) else {
            return false;
        };
        let target_origin = target_url.origin();
        self.trusted_origins
            .iter()
            .any(|allowed| parse_origin(allowed).is_ok_and(|url| url.origin() == target_origin))
    }

    pub fn normalized_trusted_origin_count(&self) -> usize {
        let mut origins: Vec<String> = self
            .trusted_origins
            .iter()
            .filter_map(|o| {
                parse_origin(o)
                    .ok()
                    .map(|u| u.origin().ascii_serialization())
            })
            .collect();
        origins.sort_unstable();
        origins.dedup();
        origins.len()
    }

    /// A reusable network-only profile, or the network table from full configuration.
    pub fn read_profile(path: &Path) -> Result<Self> {
        let bytes =
            crate::fs_util::read_bounded_shared(path, 65536).map_err(|error| match error {
                crate::fs_util::RegularReadError::TooLarge => {
                    anyhow::anyhow!("network configuration exceeds 64 KiB")
                }
                _ => anyhow::anyhow!("cannot read network configuration"),
            })?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| anyhow::anyhow!("cannot read network configuration"))?;
        let value: toml::Value =
            toml::from_str(text).map_err(|_| anyhow::anyhow!("invalid network configuration"))?;
        let network: Self = value
            .get("network")
            .cloned()
            .unwrap_or(value)
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid network configuration"))?;
        network.validate_origin_and_api()?;
        Ok(network)
    }

    pub fn validate_origin_and_api(&self) -> Result<()> {
        if self.origin().is_err() {
            let msg = if parse_origin(&self.base_url).is_err() {
                "Invalid base_url: use an HTTPS or loopback HTTP origin without a path, credentials, query, or fragment."
            } else {
                "The selected base URL is not explicitly trusted. Pass --network-config with an authorized trusted_origins entry; --base-url alone does not authorize sending credentials to a new origin."
            };
            return Err(ConfigDiagnostic::field("network.base_url", msg).into());
        }
        self.api.validate().map_err(|_| {
            ConfigDiagnostic::field(
                "network.api",
                "Invalid API endpoint paths; inspect the endpoint schema.",
            )
        })?;
        ensure!(
            safe_segment(&self.chain, 64),
            ConfigDiagnostic::field("network.chain", "Invalid network chain.")
        );
        Ok(())
    }
}
fn default_origin_connect_timeout() -> u64 {
    crate::net::origins::DEFAULT_CONNECT_TIMEOUT_SECONDS
}
fn is_default_origin_connect_timeout(value: &u64) -> bool {
    *value == crate::net::origins::DEFAULT_CONNECT_TIMEOUT_SECONDS
}
fn default_origin_read_attempt() -> u64 {
    crate::net::origins::DEFAULT_READ_ATTEMPT_SECONDS
}
fn is_default_origin_read_attempt(value: &u64) -> bool {
    *value == crate::net::origins::DEFAULT_READ_ATTEMPT_SECONDS
}
fn default_origin_sticky() -> u64 {
    crate::net::origins::DEFAULT_STICKY_SECONDS
}
fn is_default_origin_sticky(value: &u64) -> bool {
    *value == crate::net::origins::DEFAULT_STICKY_SECONDS
}

/// Optional strict companion file (`<config>.origins.toml`) configuring ordered
/// delivery mirrors and bounded attempt/timeout/stickiness settings without modifying
/// the main `config.toml` schema (preserving full bidirectional v0.4.4 rollback).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginFallbackPolicy {
    pub base_url: String,
    pub chain: String,
    #[serde(default)]
    pub fallback_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u8>,
    #[serde(
        default = "default_origin_connect_timeout",
        skip_serializing_if = "is_default_origin_connect_timeout"
    )]
    pub connect_timeout_seconds: u64,
    #[serde(
        default = "default_origin_read_attempt",
        skip_serializing_if = "is_default_origin_read_attempt"
    )]
    pub read_attempt_seconds: u64,
    #[serde(
        default = "default_origin_sticky",
        skip_serializing_if = "is_default_origin_sticky"
    )]
    pub sticky_seconds: u64,
}

impl OriginFallbackPolicy {
    pub fn minepoa_default() -> Self {
        Self {
            base_url: crate::net::MINEPOA_PRIMARY_ORIGIN.into(),
            chain: network_defaults().chain.clone(),
            fallback_origins: vec![crate::net::MINEPOA_MIRROR_ORIGIN.into()],
            max_attempts: None,
            connect_timeout_seconds: default_origin_connect_timeout(),
            read_attempt_seconds: default_origin_read_attempt(),
            sticky_seconds: default_origin_sticky(),
        }
    }

    pub fn parse_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= 65536,
            ConfigDiagnostic::new(
                "origin_policy_too_large",
                "Origin fallback companion exceeds 64 KiB.",
            )
        );
        let text = std::str::from_utf8(bytes).map_err(|_| {
            ConfigDiagnostic::new(
                "origin_policy_not_utf8",
                "Origin fallback companion must be UTF-8.",
            )
        })?;
        toml::from_str(text).map_err(|_| {
            ConfigDiagnostic::new(
                "origin_policy_invalid",
                "Invalid origin fallback companion syntax, field names, or types.",
            )
            .into()
        })
    }

    pub fn validate_against(
        &self,
        network: &NetworkConfig,
    ) -> Result<crate::net::origins::OriginPlan> {
        let primary = network.origin().map_err(|_| {
            ConfigDiagnostic::field(
                "network.base_url",
                "Inspect base_url and trusted_origins before configuring origin fallback.",
            )
        })?;
        let companion_primary = parse_origin(&self.base_url).map_err(|_| {
            ConfigDiagnostic::field(
                "origin_policy.base_url",
                "Companion base_url must be a valid origin matching network.base_url.",
            )
        })?;
        ensure!(
            companion_primary.origin() == primary.origin(),
            ConfigDiagnostic::field(
                "origin_policy.base_url",
                "Companion base_url must match network.base_url; update or remove the .origins.toml companion with `agmi config apply --origins`.",
            )
        );
        ensure!(
            self.chain == network.chain,
            ConfigDiagnostic::field(
                "origin_policy.chain",
                "Companion chain must match network.chain; update or remove the .origins.toml companion with `agmi config apply --origins`.",
            )
        );
        let mut fallbacks = Vec::with_capacity(self.fallback_origins.len());
        for raw in &self.fallback_origins {
            let url = parse_origin(raw).map_err(|_| {
                ConfigDiagnostic::field(
                    "origin_policy.fallback_origins",
                    "Fallback origins must be valid HTTPS origins (or loopback HTTP for loopback fixtures) without paths, credentials, query, or fragment.",
                )
            })?;
            ensure!(
                network.trusts_origin(url.as_str()),
                ConfigDiagnostic::field(
                    "origin_policy.fallback_origins",
                    "Every fallback origin must be explicitly listed in network.trusted_origins before enabling fallback.",
                )
            );
            fallbacks.push(url);
        }
        crate::net::origins::OriginPlan::validated(
            primary,
            fallbacks,
            self.max_attempts,
            self.connect_timeout_seconds,
            self.read_attempt_seconds,
            self.sticky_seconds,
            true,
        )
        .map_err(|_| {
            ConfigDiagnostic::field(
                "origin_policy",
                "Invalid origin fallback policy: use 0..=3 distinct trusted fallbacks, max_attempts in N..=min(N+1,5), connect_timeout_seconds in 1..=15, read_attempt_seconds in 1..=60, sticky_seconds in 0..=3600.",
            )
            .into()
        })
    }
}

#[derive(Clone, Debug)]
pub struct LoadedOriginPolicy {
    pub companion_path: PathBuf,
    pub configured: bool,
    pub policy: Option<OriginFallbackPolicy>,
    pub plan: crate::net::origins::OriginPlan,
    pub file_revision: String,
    pub effective_revision: String,
    pub multi_origin_trust_without_companion: bool,
}

impl LoadedOriginPolicy {
    pub fn primary_only(config: &Config, config_path: &Path) -> Result<Self> {
        let primary = config.network.origin()?;
        let plan = crate::net::origins::OriginPlan::primary_only(primary);
        let effective_revision = plan.effective_revision().to_owned();
        let multi_origin_trust_without_companion =
            config.network.normalized_trusted_origin_count() > 1;
        Ok(Self {
            companion_path: crate::fs_util::origins_companion_path(config_path),
            configured: false,
            policy: None,
            plan,
            file_revision: "missing".into(),
            effective_revision,
            multi_origin_trust_without_companion,
        })
    }

    pub fn from_optional_bytes(
        config: &Config,
        config_path: &Path,
        bytes: Option<&[u8]>,
    ) -> Result<Self> {
        let Some(bytes) = bytes else {
            return Self::primary_only(config, config_path);
        };
        let policy = OriginFallbackPolicy::parse_bytes(bytes)?;
        let plan = policy.validate_against(&config.network)?;
        let file_revision = crate::fs_util::sha256_hex(bytes);
        let effective_revision = plan.effective_revision().to_owned();
        Ok(Self {
            companion_path: crate::fs_util::origins_companion_path(config_path),
            configured: true,
            policy: Some(policy),
            plan,
            file_revision,
            effective_revision,
            multi_origin_trust_without_companion: false,
        })
    }

    pub fn read_summary_json(&self, include_origins: bool) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "configured": self.configured,
            "enabled": self.plan.has_fallbacks(),
            "fallback_count": self.plan.origins().len().saturating_sub(1),
            "max_attempts": self.plan.max_attempts(),
            "connect_timeout_seconds": self.plan.connect_timeout_seconds(),
            "read_attempt_seconds": self.plan.read_attempt_seconds(),
            "sticky_seconds": self.plan.sticky_seconds(),
            "file_revision": self.file_revision,
            "effective_revision": self.effective_revision,
            "multi_origin_trust_without_companion": self.multi_origin_trust_without_companion,
        });
        if include_origins {
            let fallbacks: Vec<String> = self
                .plan
                .origins()
                .iter()
                .skip(1)
                .map(|url| url.origin().ascii_serialization())
                .collect();
            obj["fallback_origins"] = serde_json::json!(fallbacks);
        }
        obj
    }
}

/// Reject `<config>.origins.toml` targets that alias configuration, credentials,
/// guidance/rubric files, registration evidence, durable state, symlinks, or
/// reserved system namespaces before reading, hashing, replacing, or unlinking.
pub fn ensure_companion_target_safe(
    config: &Config,
    config_path: &Path,
    companion_path: &Path,
) -> Result<()> {
    let absolute_config = if config_path.is_absolute() {
        config_path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(config_path)
    } else {
        config_path.to_path_buf()
    };
    let root = absolute_config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let state_dir = resolve_path(root, &config.state_dir);
    let cred_file = if config.network.credential_file.as_os_str().is_empty() {
        PathBuf::new()
    } else {
        resolve_path(root, &config.network.credential_file)
    };
    let guidance_paths: Vec<PathBuf> = config
        .configured_guidance_roles(true)
        .into_iter()
        .filter(|(_, path)| !path.as_os_str().is_empty() && !path.starts_with("~"))
        .map(|(_, path)| resolve_path(root, path))
        .collect();
    let guidance_refs: Vec<&Path> = guidance_paths.iter().map(PathBuf::as_path).collect();
    if crate::fs_util::is_companion_target_reserved(
        &absolute_config,
        &cred_file,
        &state_dir,
        &guidance_refs,
        companion_path,
    ) {
        return Err(ConfigDiagnostic::new(
            "origin_policy_unsafe_target",
            "Origin fallback companion cannot target configuration, credentials, guidance, registration evidence, durable state, symlinks, or reserved system namespaces.",
        )
        .into());
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capabilities {
    pub answer: AnswerConfig,
    pub judge: JudgeConfig,
    pub mine: MineConfig,
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self {
            harness: Harness::Hermes,
            executable: PathBuf::from("hermes"),
            provider: None,
            model: "gpt-6.1-sol".into(),
            reasoning: "high".into(),
            hermes_api_url: default_hermes_api_url(),
            guidance_file: None,
            omp: None,
            spool: None,
            core_guidance_file: None,
            core_guidance: Arc::from(""),
            guidance: Arc::from(""),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnswerConfig {
    pub mode: Mode,
    pub model: ModelConfig,
    pub timeouts: ModelTimeouts,
    pub schedule: Schedule,
    pub preparation: AnswerPreparation,
    pub participation: AnswerParticipation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JudgeConfig {
    pub mode: Mode,
    pub model: ModelConfig,
    pub timeouts: ModelTimeouts,
    pub schedule: Schedule,
    #[serde(deserialize_with = "deserialize_judge_preparation")]
    pub preparation: Preparation,
    pub participation: Participation,
    pub excluded_assignments: Vec<String>,
}
impl Default for JudgeConfig {
    fn default() -> Self {
        Self {
            mode: Mode::ReadOnly,
            model: ModelConfig::default(),
            timeouts: ModelTimeouts::default(),
            schedule: Schedule::default(),
            preparation: Preparation {
                while_blocked: false,
                ..Preparation::default()
            },
            participation: Participation::default(),
            excluded_assignments: Vec::new(),
        }
    }
}

// Judge's partial preparation table must not inherit answer's cost permission.
fn deserialize_judge_preparation<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Preparation, D::Error> {
    #[derive(Deserialize)]
    #[serde(default, deny_unknown_fields)]
    struct JudgePreparation {
        while_blocked: bool,
        retry_uncertain: bool,
        max_attempts_per_work: CountLimit,
        max_uncertain_replacements_per_work: u32,
    }
    impl Default for JudgePreparation {
        fn default() -> Self {
            Self {
                while_blocked: false,
                retry_uncertain: false,
                max_attempts_per_work: CountLimit::Bounded(2),
                max_uncertain_replacements_per_work: 1,
            }
        }
    }
    let value = JudgePreparation::deserialize(deserializer)?;
    Ok(Preparation {
        while_blocked: value.while_blocked,
        retry_uncertain: value.retry_uncertain,
        max_attempts_per_work: value.max_attempts_per_work,
        max_uncertain_replacements_per_work: value.max_uncertain_replacements_per_work,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MineConfig {
    pub mode: Mode,
    pub(crate) timeouts: HttpTimeouts,
    pub schedule: MineSchedule,
    pub participation: Participation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimePolicy {
    pub shutdown_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coalesce_discovery: Option<bool>,
}
impl RuntimePolicy {
    pub fn effective_coalesce_discovery(&self) -> bool {
        self.coalesce_discovery.unwrap_or(true)
    }
}
impl Default for RuntimePolicy {
    fn default() -> Self {
        Self {
            shutdown_seconds: 30,
            coalesce_discovery: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityPolicy {
    pub read_http_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_ttl_seconds: Option<u64>,
    pub retry_seconds: u64,
    pub backoff_max_seconds: u64,
    pub jitter_seconds: u64,
}
impl IdentityPolicy {
    pub const DEFAULT_PERMIT_TTL_SECONDS: u64 = 300;

    pub fn effective_permit_ttl_seconds(&self) -> u64 {
        self.permit_ttl_seconds
            .unwrap_or(Self::DEFAULT_PERMIT_TTL_SECONDS)
    }
}
impl Default for IdentityPolicy {
    fn default() -> Self {
        Self {
            read_http_seconds: 90,
            permit_ttl_seconds: None,
            retry_seconds: 180,
            backoff_max_seconds: 900,
            jitter_seconds: 30,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct HttpTimeouts {
    pub read_http_seconds: u64,
    pub http_seconds: u64,
}
impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            read_http_seconds: 90,
            http_seconds: 90,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelTimeouts {
    pub read_http_seconds: u64,
    pub http_seconds: u64,
    pub model_seconds: u64,
}
impl Default for ModelTimeouts {
    fn default() -> Self {
        Self {
            read_http_seconds: 90,
            http_seconds: 90,
            model_seconds: 300,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Schedule {
    pub poll_seconds: u64,
    pub observation_max_age_seconds: u64,
    pub retry_seconds: u64,
    pub backoff_max_seconds: u64,
    pub jitter_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_retry_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_backoff_max_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) queued_job_polling: Option<QueuedJobPolling>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_extension_seconds: Option<u64>,
}
impl Schedule {
    pub fn effective_idle_extension_seconds(&self) -> u64 {
        self.idle_extension_seconds
            .unwrap_or(crate::decision::pacing::MAX_IDLE_EXTENSION_SECONDS)
    }

    /// Raw `idle_extension_seconds = None` allows the runtime-only C6 elective
    /// scheduled-idle overlay; any explicit `Some(v)` (including `Some(15)`) opts out.
    pub(crate) fn allows_elective_scheduled_idle(&self) -> bool {
        self.idle_extension_seconds.is_none()
    }
}
impl Default for Schedule {
    fn default() -> Self {
        Self {
            poll_seconds: 120,
            observation_max_age_seconds: 120,
            retry_seconds: 180,
            backoff_max_seconds: 900,
            jitter_seconds: 30,
            discovery_retry_seconds: None,
            discovery_backoff_max_seconds: None,
            queued_job_polling: None,
            idle_extension_seconds: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MineSchedule {
    pub poll_seconds: u64,
    pub observation_max_age_seconds: u64,
    pub retry_seconds: u64,
    pub backoff_max_seconds: u64,
    pub jitter_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_retry_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_backoff_max_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) queued_job_polling: Option<QueuedJobPolling>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_extension_seconds: Option<u64>,
    pub interval_seconds: u64,
    pub each_epoch: bool,
}
impl Default for MineSchedule {
    fn default() -> Self {
        Self {
            poll_seconds: 120,
            observation_max_age_seconds: 120,
            retry_seconds: 180,
            backoff_max_seconds: 900,
            jitter_seconds: 30,
            discovery_retry_seconds: None,
            discovery_backoff_max_seconds: None,
            queued_job_polling: None,
            idle_extension_seconds: None,
            interval_seconds: 86400,
            each_epoch: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueuedJobPolling {
    pub initial_seconds: u64,
    pub max_seconds: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preparation {
    pub while_blocked: bool,
    pub retry_uncertain: bool,
    pub max_attempts_per_work: CountLimit,
    #[serde(skip_serializing_if = "is_one")]
    pub max_uncertain_replacements_per_work: u32,
}
impl Default for Preparation {
    fn default() -> Self {
        Self {
            while_blocked: true,
            retry_uncertain: false,
            max_attempts_per_work: CountLimit::Bounded(2),
            max_uncertain_replacements_per_work: 1,
        }
    }
}

fn is_one(value: &u32) -> bool {
    *value == 1
}

fn default_pitch_count() -> u32 {
    1
}

fn default_material_retention_days() -> u32 {
    30
}

fn default_material_max_runs() -> u32 {
    500
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStageModelOverride {
    harness: Harness,
    #[serde(default)]
    executable: Option<PathBuf>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    reasoning: Option<String>,
    #[serde(default = "default_hermes_api_url")]
    hermes_api_url: String,
    #[serde(default)]
    omp: Option<OmpConfig>,
    #[serde(default)]
    spool: Option<SpoolConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawStageModelOverride")]
pub(crate) struct StageModelOverride {
    pub harness: Harness,
    pub executable: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub model: String,
    pub reasoning: String,
    #[serde(default = "default_hermes_api_url")]
    pub hermes_api_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omp: Option<OmpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool: Option<SpoolConfig>,
}

impl TryFrom<RawStageModelOverride> for StageModelOverride {
    type Error = &'static str;

    fn try_from(raw: RawStageModelOverride) -> std::result::Result<Self, Self::Error> {
        let (executable, model, reasoning) = match raw.harness {
            Harness::Spool => (
                raw.executable.unwrap_or_default(),
                raw.model.unwrap_or_default(),
                raw.reasoning.unwrap_or_default(),
            ),
            Harness::Omp | Harness::Hermes | Harness::Openclaw => (
                raw.executable.ok_or("missing executable")?,
                raw.model.ok_or("missing model")?,
                raw.reasoning.ok_or("missing reasoning")?,
            ),
        };
        Ok(Self {
            harness: raw.harness,
            executable,
            provider: raw.provider,
            model,
            reasoning,
            hermes_api_url: raw.hermes_api_url,
            omp: raw.omp,
            spool: raw.spool,
        })
    }
}

impl StageModelOverride {
    pub(crate) fn to_model_config(&self, base: &ModelConfig) -> ModelConfig {
        ModelConfig {
            harness: self.harness,
            executable: self.executable.clone(),
            provider: self.provider.clone(),
            model: self.model.clone(),
            reasoning: self.reasoning.clone(),
            hermes_api_url: self.hermes_api_url.clone(),
            omp: self.omp.clone(),
            spool: self.spool.clone(),
            guidance_file: base.guidance_file.clone(),
            core_guidance_file: base.core_guidance_file.clone(),
            core_guidance: Arc::clone(&base.core_guidance),
            guidance: Arc::clone(&base.guidance),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnswerLoopConfig {
    pub enabled: bool,
    #[serde(default = "default_pitch_count")]
    pub pitch_count: u32,
    pub max_sharpen_rounds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls_per_run: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pitch_model: Option<StageModelOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sharpen_model: Option<StageModelOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) select_model: Option<StageModelOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rubric_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sharpen_guidance_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select_guidance_file: Option<PathBuf>,
    #[serde(default = "default_material_retention_days")]
    pub material_retention_days: u32,
    #[serde(default = "default_material_max_runs")]
    pub material_max_runs: u32,
    #[serde(skip)]
    pub(crate) rubric: Arc<str>,
    #[serde(skip)]
    pub(crate) sharpen_guidance: Arc<str>,
    #[serde(skip)]
    pub(crate) select_guidance: Arc<str>,
}

impl Default for AnswerLoopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pitch_count: 1,
            max_sharpen_rounds: 0,
            max_calls_per_run: None,
            slot_timeout_seconds: None,
            run_timeout_seconds: None,
            pitch_model: None,
            sharpen_model: None,
            select_model: None,
            rubric_file: None,
            sharpen_guidance_file: None,
            select_guidance_file: None,
            material_retention_days: 30,
            material_max_runs: 500,
            rubric: Arc::from(""),
            sharpen_guidance: Arc::from(""),
            select_guidance: Arc::from(""),
        }
    }
}

impl std::fmt::Debug for AnswerLoopConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnswerLoopConfig")
            .field("enabled", &self.enabled)
            .field("pitch_count", &self.pitch_count)
            .field("max_sharpen_rounds", &self.max_sharpen_rounds)
            .field("max_calls_per_run", &self.max_calls_per_run)
            .field("slot_timeout_seconds", &self.slot_timeout_seconds)
            .field("run_timeout_seconds", &self.run_timeout_seconds)
            .field("pitch_model", &self.pitch_model)
            .field("sharpen_model", &self.sharpen_model)
            .field("select_model", &self.select_model)
            .field("rubric_file", &self.rubric_file)
            .field("sharpen_guidance_file", &self.sharpen_guidance_file)
            .field("select_guidance_file", &self.select_guidance_file)
            .field("material_retention_days", &self.material_retention_days)
            .field("material_max_runs", &self.material_max_runs)
            .finish_non_exhaustive()
    }
}

impl AnswerLoopConfig {
    pub(crate) fn has_overrides(&self) -> bool {
        self.pitch_model.is_some()
            || self.sharpen_model.is_some()
            || self.select_model.is_some()
            || self.rubric_file.is_some()
            || self.sharpen_guidance_file.is_some()
            || self.select_guidance_file.is_some()
    }

    /// Stock 1-pitch / 0-sharpen without overrides normalizes to the native single-shot path.
    pub(crate) fn is_effective(&self) -> bool {
        self.enabled
            && !(self.pitch_count == 1 && self.max_sharpen_rounds == 0 && !self.has_overrides())
    }

    pub(crate) fn derived_max_calls(&self) -> u32 {
        self.max_calls_per_run.unwrap_or_else(|| {
            self.pitch_count
                .saturating_mul(2)
                .saturating_sub(1)
                .saturating_add(self.max_sharpen_rounds.saturating_mul(2))
                .clamp(1, 32)
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EffectiveAnswerLoop {
    pub pitch_count: u32,
    pub max_sharpen_rounds: u32,
    pub max_calls_per_run: u32,
    pub slot_timeout_seconds: u64,
    pub run_timeout_seconds: u64,
    pub pitch_model: ModelConfig,
    pub sharpen_model: ModelConfig,
    pub select_model: ModelConfig,
    pub rubric: Arc<str>,
    pub sharpen_guidance: Arc<str>,
    pub select_guidance: Arc<str>,
    pub material_retention_days: u32,
    pub material_max_runs: u32,
}

impl std::fmt::Debug for EffectiveAnswerLoop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectiveAnswerLoop")
            .field("pitch_count", &self.pitch_count)
            .field("max_sharpen_rounds", &self.max_sharpen_rounds)
            .field("max_calls_per_run", &self.max_calls_per_run)
            .field("slot_timeout_seconds", &self.slot_timeout_seconds)
            .field("run_timeout_seconds", &self.run_timeout_seconds)
            .field("pitch_model", &self.pitch_model)
            .field("sharpen_model", &self.sharpen_model)
            .field("select_model", &self.select_model)
            .field("material_retention_days", &self.material_retention_days)
            .field("material_max_runs", &self.material_max_runs)
            .finish_non_exhaustive()
    }
}

impl EffectiveAnswerLoop {
    fn append_route(digest: &mut Sha256, model: &ModelConfig) -> Result<()> {
        match model.harness {
            Harness::Omp => {
                let bytes = serde_json::to_vec(&(
                    model.harness,
                    &model.executable,
                    &model.model,
                    &model.reasoning,
                    &model.omp,
                ))?;
                digest.update((bytes.len() as u64).to_le_bytes());
                digest.update(&bytes);
            }
            Harness::Spool => {
                let canonical_spool = serde_json::to_value(&model.spool)?;
                let bytes = serde_json::to_vec(&(
                    model.harness,
                    &model.model,
                    &model.reasoning,
                    canonical_spool,
                ))?;
                digest.update((bytes.len() as u64).to_le_bytes());
                digest.update(&bytes);
                if let Some((spool_id, profile_digest)) = model
                    .spool
                    .as_ref()
                    .and_then(|s| crate::spool::read_spool_identity_if_present(&s.dir))
                {
                    digest.update(b"agmi.spool.identity");
                    digest.update((spool_id.len() as u64).to_le_bytes());
                    digest.update(spool_id.as_bytes());
                    digest.update((profile_digest.len() as u64).to_le_bytes());
                    digest.update(profile_digest.as_bytes());
                }
            }
            Harness::Hermes | Harness::Openclaw => {
                let bytes = serde_json::to_vec(&(
                    model.harness,
                    &model.executable,
                    &model.model,
                    &model.reasoning,
                    &model.hermes_api_url,
                ))?;
                digest.update((bytes.len() as u64).to_le_bytes());
                digest.update(&bytes);
                if let Some(provider) = &model.provider {
                    digest.update(b"agmi.model.provider");
                    digest.update((provider.len() as u64).to_le_bytes());
                    digest.update(provider.as_bytes());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn append_digest(&self, digest: &mut Sha256) -> Result<()> {
        digest.update(b"agmi.answerloop.effective");
        digest.update(self.pitch_count.to_le_bytes());
        digest.update(self.max_sharpen_rounds.to_le_bytes());
        digest.update(self.max_calls_per_run.to_le_bytes());
        digest.update(self.slot_timeout_seconds.to_le_bytes());
        digest.update(self.run_timeout_seconds.to_le_bytes());
        Self::append_route(digest, &self.pitch_model)?;
        Self::append_route(digest, &self.sharpen_model)?;
        Self::append_route(digest, &self.select_model)?;
        for text in [&self.rubric, &self.sharpen_guidance, &self.select_guidance] {
            digest.update((text.len() as u64).to_le_bytes());
            digest.update(text.as_bytes());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnswerPreparation {
    pub while_blocked: bool,
    pub retry_uncertain: bool,
    pub max_attempts_per_work: CountLimit,
    #[serde(skip_serializing_if = "is_one")]
    pub max_uncertain_replacements_per_work: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_loop: Option<AnswerLoopConfig>,
}

impl Default for AnswerPreparation {
    fn default() -> Self {
        let base = Preparation::default();
        Self {
            while_blocked: base.while_blocked,
            retry_uncertain: base.retry_uncertain,
            max_attempts_per_work: base.max_attempts_per_work,
            max_uncertain_replacements_per_work: base.max_uncertain_replacements_per_work,
            answer_loop: None,
        }
    }
}

impl AnswerPreparation {
    pub(crate) fn base(&self) -> Preparation {
        Preparation {
            while_blocked: self.while_blocked,
            retry_uncertain: self.retry_uncertain,
            max_attempts_per_work: self.max_attempts_per_work,
            max_uncertain_replacements_per_work: self.max_uncertain_replacements_per_work,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipationMode {
    #[default]
    Strict,
    ParticipationFirst,
    Manual,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalAnswerCapacity {
    #[default]
    Bounded,
    AcceptedLinked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Participation {
    pub mode: ParticipationMode,
    pub uncertainty_grace_seconds: u64,
    pub max_unresolved_operations: CountLimit,
}
impl Default for Participation {
    fn default() -> Self {
        Self {
            mode: ParticipationMode::Strict,
            uncertainty_grace_seconds: 300,
            max_unresolved_operations: CountLimit::Bounded(4),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnswerParticipation {
    pub mode: ParticipationMode,
    pub uncertainty_grace_seconds: u64,
    pub max_unresolved_operations: CountLimit,
    pub retry_uncertain_answers: bool,
    pub uncertain_answer_retry_seconds: u64,
    pub max_answer_attempts_per_epoch: u32,
    pub max_historical_unknown_answers: u32,
    pub historical_unknown_answer_capacity: HistoricalAnswerCapacity,
}
impl Default for AnswerParticipation {
    fn default() -> Self {
        Self {
            mode: ParticipationMode::Strict,
            uncertainty_grace_seconds: 300,
            max_unresolved_operations: CountLimit::Bounded(4),
            retry_uncertain_answers: false,
            uncertain_answer_retry_seconds: 600,
            max_answer_attempts_per_epoch: 2,
            max_historical_unknown_answers: 0,
            historical_unknown_answer_capacity: HistoricalAnswerCapacity::Bounded,
        }
    }
}

fn default_state_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("agmi")
}

/// Resolve a new account's default exactly as a stored configuration does.
/// Callers pass the selected absolute configuration path.
pub(crate) fn default_state_dir_for_config(config: &Path) -> PathBuf {
    resolve_path(
        config
            .parent()
            .expect("absolute configuration has a parent"),
        &default_state_dir(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default)]
    pub runtime: RuntimePolicy,
    #[serde(default)]
    pub identity: IdentityPolicy,
    #[serde(default)]
    pub capabilities: Capabilities,
    #[serde(skip)]
    pub(crate) guidance_loaded: bool,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            network: NetworkConfig::default(),
            state_dir: default_state_dir(),
            runtime: RuntimePolicy::default(),
            identity: IdentityPolicy::default(),
            capabilities: Capabilities::default(),
            guidance_loaded: true,
        }
    }
}
impl Config {
    /// Set policy explicitly for new configurations without changing how older files load.
    pub fn for_onboarding() -> Self {
        Self::for_onboarding_with_mirror(true)
    }

    /// Fresh-onboarding profile with optional official MinePOA mirror trust authorization.
    pub fn for_onboarding_with_mirror(minepoa_mirror: bool) -> Self {
        let mut config = Self::default();
        if minepoa_mirror && config.network.is_shipped_minepoa() {
            config.network.trusted_origins = vec![
                crate::net::MINEPOA_PRIMARY_ORIGIN.into(),
                crate::net::MINEPOA_MIRROR_ORIGIN.into(),
            ];
        }
        let read_http_seconds = 120;
        config.identity.read_http_seconds = read_http_seconds;
        config.identity.retry_seconds = 30;
        config.identity.backoff_max_seconds = 120;
        let lanes = &mut config.capabilities;
        let participation = Participation {
            mode: ParticipationMode::ParticipationFirst,
            max_unresolved_operations: CountLimit::Unbounded,
            ..Participation::default()
        };
        lanes.answer.participation = AnswerParticipation {
            mode: participation.mode,
            max_unresolved_operations: participation.max_unresolved_operations,
            retry_uncertain_answers: true,
            max_historical_unknown_answers: 2,
            historical_unknown_answer_capacity: HistoricalAnswerCapacity::AcceptedLinked,
            ..AnswerParticipation::default()
        };
        lanes.judge.participation = participation;
        lanes.mine.participation = participation;

        let schedule = Schedule {
            discovery_retry_seconds: Some(30),
            discovery_backoff_max_seconds: Some(120),
            queued_job_polling: Some(QueuedJobPolling {
                initial_seconds: 15,
                max_seconds: 120,
            }),
            ..Schedule::default()
        };
        lanes.answer.schedule = schedule;
        lanes.judge.schedule = schedule;
        lanes.mine.schedule = MineSchedule {
            discovery_retry_seconds: schedule.discovery_retry_seconds,
            discovery_backoff_max_seconds: schedule.discovery_backoff_max_seconds,
            queued_job_polling: schedule.queued_job_polling,
            each_epoch: true,
            ..lanes.mine.schedule
        };

        let model_timeouts = ModelTimeouts {
            read_http_seconds,
            model_seconds: 600,
            ..ModelTimeouts::default()
        };
        lanes.answer.timeouts = model_timeouts;
        lanes.judge.timeouts = model_timeouts;
        lanes.mine.timeouts.read_http_seconds = read_http_seconds;
        lanes.answer.preparation.retry_uncertain = true;
        lanes.judge.preparation = lanes.answer.preparation.base();
        config
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::parse_bytes(path, &Self::read_file_bytes(path)?, true)
    }

    /// Validate the saved configuration and hash the exact TOML bytes used to load it.
    pub fn load_with_file_revision(path: &Path) -> Result<(Self, String)> {
        let bytes = Self::read_file_bytes(path)?;
        let config = Self::parse_bytes(path, &bytes, true)?;
        config.validate()?;
        Ok((config, format!("{:x}", Sha256::digest(&bytes))))
    }

    /// Local controls must not depend on optional model-input files being usable.
    pub fn load_metadata(path: &Path) -> Result<Self> {
        Self::parse_bytes(path, &Self::read_file_bytes(path)?, false)
    }

    /// Load and validate the optional `<config>.origins.toml` companion alongside this config.
    pub fn load_origin_policy(&self, config_path: &Path) -> Result<LoadedOriginPolicy> {
        let companion = crate::fs_util::origins_companion_path(config_path);
        ensure_companion_target_safe(self, config_path, &companion)?;
        match crate::fs_util::read_bounded_regular(&companion, 65536, false) {
            Ok(bytes) => LoadedOriginPolicy::from_optional_bytes(self, config_path, Some(&bytes)),
            Err(crate::fs_util::RegularReadError::NotFound) => {
                LoadedOriginPolicy::primary_only(self, config_path)
            }
            Err(crate::fs_util::RegularReadError::TooLarge) => Err(ConfigDiagnostic::new(
                "origin_policy_too_large",
                "Origin fallback companion exceeds 64 KiB.",
            )
            .into()),
            Err(
                crate::fs_util::RegularReadError::UnsafeFile
                | crate::fs_util::RegularReadError::ReservedTarget
                | crate::fs_util::RegularReadError::Io,
            ) => Err(ConfigDiagnostic::new(
                "origin_policy_unreadable",
                "Cannot open origin fallback companion; ensure it is an owned regular file without symlinks or extra hardlinks.",
            )
            .into()),
        }
    }

    pub(crate) fn read_file_bytes(path: &Path) -> Result<Vec<u8>> {
        crate::fs_util::read_bounded_regular(path, 65536, false).map_err(|error| {
            match error {
                crate::fs_util::RegularReadError::NotFound => ConfigDiagnostic::new(
                    "file_missing",
                    "Cannot open configuration; inspect the selected file and its access permissions.",
                ),
                crate::fs_util::RegularReadError::TooLarge => {
                    ConfigDiagnostic::new("file_too_large", "Configuration exceeds 64 KiB.")
                }
                crate::fs_util::RegularReadError::UnsafeFile
                | crate::fs_util::RegularReadError::ReservedTarget
                | crate::fs_util::RegularReadError::Io => ConfigDiagnostic::new(
                    "file_unreadable",
                    "Cannot open configuration; inspect the selected file and its access permissions.",
                ),
            }
            .into()
        })
    }

    pub(crate) fn parse_bytes(path: &Path, bytes: &[u8], load_guidance: bool) -> Result<Self> {
        ensure!(
            bytes.len() <= 65536,
            ConfigDiagnostic::new("file_too_large", "Configuration exceeds 64 KiB.")
        );
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ConfigDiagnostic::new("file_not_utf8", "Configuration must be UTF-8."))?;
        // Never expose parser diagnostics: even unknown field names may contain secrets.
        let mut config: Self = toml::from_str(text).map_err(|_| {
            ConfigDiagnostic::new(
                "parse_invalid",
                "Invalid configuration syntax, field names, types or enum values.",
            )
        })?;
        config.validate_fields(load_guidance)?;
        for id in &mut config.capabilities.judge.excluded_assignments {
            id.make_ascii_lowercase();
        }
        config.capabilities.judge.excluded_assignments.sort();
        config.capabilities.judge.excluded_assignments.dedup();
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|_| {
                    ConfigDiagnostic::new(
                        "location_unavailable",
                        "Cannot resolve the configuration directory.",
                    )
                })?
                .join(path)
        };
        let root = absolute.parent().ok_or_else(|| {
            ConfigDiagnostic::new(
                "location_unavailable",
                "Configuration has no parent directory.",
            )
        })?;
        config.state_dir = resolve_path(root, &config.state_dir);
        if !config.network.credential_file.as_os_str().is_empty() {
            config.network.credential_file = resolve_path(root, &config.network.credential_file);
        }
        for (kind, model) in [
            (LaneId::Answer, &mut config.capabilities.answer.model),
            (LaneId::Judge, &mut config.capabilities.judge.model),
        ] {
            // Bare entrypoints intentionally use PATH; explicit relative paths are config-relative.
            if model.executable.components().count() > 1 {
                model.executable = resolve_path(root, &model.executable);
            }
            if let Some(omp) = &mut model.omp {
                for path in [&mut omp.agent_dir, &mut omp.provider_discovery_cwd]
                    .into_iter()
                    .flatten()
                {
                    *path = resolve_path(root, path);
                }
            }
            if let Some(spool) = &mut model.spool {
                resolve_spool_paths(root, spool);
                if crate::spool::reject_ephemeral_path(&spool.dir, false).is_err() {
                    return Err(ConfigDiagnostic::model(
                        kind,
                        "spool.dir",
                        "Spool directory must reside on persistent local storage (never /tmp, /var/tmp, or /dev/shm).",
                    )
                    .into());
                }
            }
            for path in [&mut model.guidance_file, &mut model.core_guidance_file]
                .into_iter()
                .flatten()
            {
                if !path.as_os_str().is_empty() && !path.starts_with("~") {
                    *path = resolve_path(root, path);
                }
            }
        }
        if let Some(loop_cfg) = &mut config.capabilities.answer.preparation.answer_loop {
            let loop_effective = loop_cfg.is_effective();
            for stage in [
                &mut loop_cfg.pitch_model,
                &mut loop_cfg.sharpen_model,
                &mut loop_cfg.select_model,
            ]
            .into_iter()
            .flatten()
            {
                if stage.executable.components().count() > 1 {
                    stage.executable = resolve_path(root, &stage.executable);
                }
                if let Some(omp) = &mut stage.omp {
                    for path in [&mut omp.agent_dir, &mut omp.provider_discovery_cwd]
                        .into_iter()
                        .flatten()
                    {
                        *path = resolve_path(root, path);
                    }
                }
                if let Some(spool) = &mut stage.spool {
                    resolve_spool_paths(root, spool);
                    if loop_effective
                        && crate::spool::reject_ephemeral_path(&spool.dir, false).is_err()
                    {
                        return Err(ConfigDiagnostic::model(
                            LaneId::Answer,
                            "spool.dir",
                            "Spool directory must reside on persistent local storage (never /tmp, /var/tmp, or /dev/shm).",
                        )
                        .into());
                    }
                }
            }
            for path in [
                &mut loop_cfg.rubric_file,
                &mut loop_cfg.sharpen_guidance_file,
                &mut loop_cfg.select_guidance_file,
            ]
            .into_iter()
            .flatten()
            {
                if !path.as_os_str().is_empty() && !path.starts_with("~") {
                    *path = resolve_path(root, path);
                }
            }
        }
        let loop_needs_files = config
            .capabilities
            .answer
            .preparation
            .answer_loop
            .as_ref()
            .is_some_and(|loop_cfg| {
                loop_cfg.is_effective()
                    && (loop_cfg.rubric_file.is_some()
                        || loop_cfg.sharpen_guidance_file.is_some()
                        || loop_cfg.select_guidance_file.is_some())
            });
        config.guidance_loaded = !loop_needs_files
            && [
                &config.capabilities.answer.model,
                &config.capabilities.judge.model,
            ]
            .iter()
            .all(|model| model.guidance_file.is_none() && model.core_guidance_file.is_none());
        if load_guidance {
            let cred_file = config.network.credential_file.clone();
            let state_dir = config.state_dir.clone();
            let reserved = crate::fs_util::ReservedContext {
                config_path: &absolute,
                credential_file: &cred_file,
                state_dir: &state_dir,
            };
            let mut cached: Vec<(PathBuf, Vec<u8>)> = Vec::new();
            let mut load_role = |path: &Path, role: GuidanceRoleSpec| -> Result<Arc<str>> {
                let canonical = std::fs::symlink_metadata(path)
                    .ok()
                    .filter(|meta| {
                        if meta.file_type().is_symlink() {
                            return false;
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            if meta.is_file() && meta.nlink() != 1 {
                                return false;
                            }
                        }
                        true
                    })
                    .and_then(|_| std::fs::canonicalize(path).ok());
                if let Some(canon) = canonical.as_ref()
                    && let Some((_, bytes)) = cached.iter().find(|(p, _)| p == canon)
                {
                    return validate_guidance_bytes_for_role(bytes, role);
                }
                let bytes = read_guidance_raw_bounded_checked(
                    path,
                    role.kind,
                    role.layer,
                    role.max_bytes,
                    &reserved,
                )?;
                let text = validate_guidance_bytes_for_role(&bytes, role)?;
                if let Some(canon) = canonical {
                    cached.push((canon, bytes));
                }
                Ok(text)
            };
            for (kind, model) in [
                (LaneId::Answer, &mut config.capabilities.answer.model),
                (LaneId::Judge, &mut config.capabilities.judge.model),
            ] {
                if let Some(path) = &model.guidance_file {
                    model.guidance = load_role(
                        path,
                        GuidanceRoleSpec {
                            kind,
                            layer: "user",
                            max_bytes: MAX_GUIDANCE_BYTES,
                            require_nonblank: false,
                        },
                    )?;
                }
                if let Some(path) = &model.core_guidance_file {
                    model.core_guidance = load_role(
                        path,
                        GuidanceRoleSpec {
                            kind,
                            layer: "core",
                            max_bytes: MAX_GUIDANCE_BYTES,
                            require_nonblank: true,
                        },
                    )?;
                }
            }
            if let Some(loop_cfg) = &mut config.capabilities.answer.preparation.answer_loop
                && loop_cfg.is_effective()
            {
                if let Some(path) = &loop_cfg.rubric_file {
                    loop_cfg.rubric = load_role(
                        path,
                        GuidanceRoleSpec {
                            kind: LaneId::Answer,
                            layer: "rubric",
                            max_bytes: MAX_ANSWERLOOP_GUIDANCE_BYTES,
                            require_nonblank: true,
                        },
                    )?;
                }
                if let Some(path) = &loop_cfg.sharpen_guidance_file {
                    loop_cfg.sharpen_guidance = load_role(
                        path,
                        GuidanceRoleSpec {
                            kind: LaneId::Answer,
                            layer: "sharpen",
                            max_bytes: MAX_ANSWERLOOP_GUIDANCE_BYTES,
                            require_nonblank: false,
                        },
                    )?;
                }
                if let Some(path) = &loop_cfg.select_guidance_file {
                    loop_cfg.select_guidance = load_role(
                        path,
                        GuidanceRoleSpec {
                            kind: LaneId::Answer,
                            layer: "select",
                            max_bytes: MAX_ANSWERLOOP_GUIDANCE_BYTES,
                            require_nonblank: false,
                        },
                    )?;
                }
            }
            config.validate_core_guidance()?;
            config.guidance_loaded = true;
        }
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        self.validate_fields(true)
    }

    fn validate_fields(&self, check_guidance_paths: bool) -> Result<()> {
        for kind in LaneId::ALL {
            ensure!(
                self.participation(kind).max_unresolved_operations.finite() != Some(0),
                ConfigDiagnostic::model(
                    kind,
                    "participation.max_unresolved_operations",
                    "Participation limits must be positive."
                )
            );
            if let Some(preparation) = self.preparation(kind) {
                let max_finite = if kind == LaneId::Answer { 32 } else { 8 };
                ensure!(
                    preparation
                        .max_attempts_per_work
                        .finite()
                        .is_none_or(|limit| (1..=max_finite).contains(&limit)),
                    ConfigDiagnostic::model(
                        kind,
                        "preparation.max_attempts_per_work",
                        if kind == LaneId::Answer {
                            "Preparation attempts must be between 1 and 32 or unbounded."
                        } else {
                            "Preparation attempts must be between 1 and 8 or unbounded."
                        }
                    )
                );
                ensure!(
                    preparation.max_uncertain_replacements_per_work <= 8,
                    ConfigDiagnostic::model(
                        kind,
                        "preparation.max_uncertain_replacements_per_work",
                        "Uncertain replacements must be between 0 and 8."
                    )
                );
            }
        }
        if let Some(loop_cfg) = &self.capabilities.answer.preparation.answer_loop {
            ensure!(
                (1..=8).contains(&loop_cfg.pitch_count),
                ConfigDiagnostic::model(
                    LaneId::Answer,
                    "preparation.answer_loop.pitch_count",
                    "AnswerLoop pitch_count must be between 1 and 8."
                )
            );
            ensure!(
                loop_cfg.max_sharpen_rounds <= 6,
                ConfigDiagnostic::model(
                    LaneId::Answer,
                    "preparation.answer_loop.max_sharpen_rounds",
                    "AnswerLoop max_sharpen_rounds must be between 0 and 6."
                )
            );
            ensure!(
                loop_cfg
                    .max_calls_per_run
                    .is_none_or(|limit| (1..=32).contains(&limit)),
                ConfigDiagnostic::model(
                    LaneId::Answer,
                    "preparation.answer_loop.max_calls_per_run",
                    "AnswerLoop max_calls_per_run must be between 1 and 32."
                )
            );
            ensure!(
                (1..=365).contains(&loop_cfg.material_retention_days),
                ConfigDiagnostic::model(
                    LaneId::Answer,
                    "preparation.answer_loop.material_retention_days",
                    "AnswerLoop material_retention_days must be between 1 and 365."
                )
            );
            ensure!(
                (10..=10_000).contains(&loop_cfg.material_max_runs),
                ConfigDiagnostic::model(
                    LaneId::Answer,
                    "preparation.answer_loop.material_max_runs",
                    "AnswerLoop material_max_runs must be between 10 and 10000."
                )
            );
            ensure!(
                !(loop_cfg.enabled
                    && loop_cfg.pitch_count == 1
                    && loop_cfg.max_sharpen_rounds == 0
                    && loop_cfg.has_overrides()),
                ConfigDiagnostic::model(
                    LaneId::Answer,
                    "preparation.answer_loop",
                    "Stock 1-pitch/0-sharpen AnswerLoop cannot specify stage overrides; disable AnswerLoop or configure multi-step counts."
                )
            );
            if loop_cfg.is_effective() {
                let effective_max_calls = self
                    .capabilities
                    .answer
                    .preparation
                    .max_attempts_per_work
                    .finite()
                    .map_or(loop_cfg.derived_max_calls(), |work_cap| {
                        loop_cfg.derived_max_calls().min(work_cap)
                    });
                ensure!(
                    effective_max_calls >= 3,
                    ConfigDiagnostic::model(
                        LaneId::Answer,
                        "preparation.max_attempts_per_work",
                        "Enabled AnswerLoop requires at least 3 calls (intersected max_attempts_per_work and max_calls_per_run)."
                    )
                );
                let slot_timeout = loop_cfg
                    .slot_timeout_seconds
                    .unwrap_or(self.capabilities.answer.timeouts.model_seconds);
                validate_duration(
                    "capabilities.answer.preparation.answer_loop.slot_timeout_seconds",
                    slot_timeout,
                    false,
                )?;
                ensure!(
                    slot_timeout <= 3600,
                    ConfigDiagnostic::model(
                        LaneId::Answer,
                        "preparation.answer_loop.slot_timeout_seconds",
                        "AnswerLoop slot_timeout_seconds must be at most 3600."
                    )
                );
                if let Some(run_timeout) = loop_cfg.run_timeout_seconds {
                    validate_duration(
                        "capabilities.answer.preparation.answer_loop.run_timeout_seconds",
                        run_timeout,
                        false,
                    )?;
                    ensure!(
                        run_timeout >= slot_timeout && run_timeout <= 3600,
                        ConfigDiagnostic::model(
                            LaneId::Answer,
                            "preparation.answer_loop.run_timeout_seconds",
                            "AnswerLoop run_timeout_seconds must be at least slot_timeout_seconds and at most 3600."
                        )
                    );
                }
                for stage in [
                    &loop_cfg.pitch_model,
                    &loop_cfg.sharpen_model,
                    &loop_cfg.select_model,
                ]
                .into_iter()
                .flatten()
                {
                    let resolved = stage.to_model_config(&self.capabilities.answer.model);
                    validate_model_route(LaneId::Answer, &resolved)?;
                }
                if check_guidance_paths {
                    for (layer, path) in [
                        ("rubric", &loop_cfg.rubric_file),
                        ("sharpen", &loop_cfg.sharpen_guidance_file),
                        ("select", &loop_cfg.select_guidance_file),
                    ] {
                        let Some(path) = path else { continue };
                        ensure!(
                            !path.as_os_str().is_empty()
                                && !path.starts_with("~")
                                && !path
                                    .as_os_str()
                                    .to_string_lossy()
                                    .chars()
                                    .any(char::is_control),
                            ConfigDiagnostic::guidance(
                                "guidance_path_invalid",
                                LaneId::Answer,
                                layer,
                                "Guidance paths must be nonempty absolute or config-relative paths without control characters or a tilde."
                            )
                        );
                    }
                }
            }
        }
        ensure!(
            self.capabilities
                .answer
                .participation
                .max_answer_attempts_per_epoch
                > 0,
            ConfigDiagnostic::field(
                "capabilities.answer.participation.max_answer_attempts_per_epoch",
                "Participation limits must be positive."
            )
        );
        ensure!(
            self.capabilities
                .judge
                .excluded_assignments
                .iter()
                .all(|id| id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())),
            ConfigDiagnostic::field(
                "capabilities.judge.excluded_assignments",
                "Excluded assignments must be 64-character hexadecimal transaction IDs."
            )
        );
        self.network.origin().map_err(|_| ConfigDiagnostic::field("network.base_url", "Inspect base_url and trusted_origins: use explicitly trusted HTTPS or loopback HTTP origins without paths, credentials, query or fragment."))?;
        self.network.api.validate().map_err(|_| {
            ConfigDiagnostic::field(
                "network.api",
                "Invalid API endpoint paths; inspect the endpoint schema.",
            )
        })?;
        ensure!(
            safe_segment(&self.network.chain, 64),
            ConfigDiagnostic::field("network.chain", "Invalid network chain.")
        );
        ensure!(
            self.network.address.is_empty() || valid_address(&self.network.address),
            ConfigDiagnostic::field("network.address", "Invalid account address.")
        );
        ensure!(
            !self.state_dir.as_os_str().is_empty(),
            ConfigDiagnostic::field("state_dir", "State directory is empty.")
        );
        for (field, path) in [
            ("state_dir", &self.state_dir),
            ("network.credential_file", &self.network.credential_file),
            (
                "capabilities.answer.model.executable",
                &self.capabilities.answer.model.executable,
            ),
            (
                "capabilities.judge.model.executable",
                &self.capabilities.judge.model.executable,
            ),
        ] {
            ensure!(
                !path
                    .as_os_str()
                    .to_string_lossy()
                    .chars()
                    .any(char::is_control),
                ConfigDiagnostic::field(field, "Path contains control characters.")
            );
            ensure!(
                !path.starts_with("~"),
                ConfigDiagnostic::field(
                    field,
                    "Use an absolute or config-relative path, not a tilde."
                )
            );
        }
        for (kind, model) in [
            (LaneId::Answer, &self.capabilities.answer.model),
            (LaneId::Judge, &self.capabilities.judge.model),
        ] {
            validate_model_route(kind, model)?;
            if check_guidance_paths {
                for (layer, path) in [
                    ("user", &model.guidance_file),
                    ("core", &model.core_guidance_file),
                ] {
                    let Some(path) = path else { continue };
                    ensure!(
                        !path.as_os_str().is_empty()
                            && !path.starts_with("~")
                            && !path
                                .as_os_str()
                                .to_string_lossy()
                                .chars()
                                .any(char::is_control),
                        ConfigDiagnostic::guidance(
                            "guidance_path_invalid",
                            kind,
                            layer,
                            "Guidance paths must be nonempty absolute or config-relative paths without control characters or a tilde."
                        )
                    );
                }
            }
        }
        for kind in LaneId::ALL {
            let schedule = self.schedule(kind);
            let timeouts = self.timeouts(kind);
            if let Some(policy) = schedule.queued_job_polling {
                ensure!(
                    policy.initial_seconds <= policy.max_seconds,
                    ConfigDiagnostic::model(
                        kind,
                        "schedule.queued_job_polling",
                        "Queued job polling initial interval must not exceed its maximum."
                    )
                );
            }
            if let Some(ext) = schedule.idle_extension_seconds {
                ensure!(
                    ext <= crate::decision::pacing::MAX_IDLE_EXTENSION_SECONDS,
                    ConfigDiagnostic::model(
                        kind,
                        "schedule.idle_extension_seconds",
                        "Idle extension must be between 0 and 15 seconds."
                    )
                );
            }
            for (field, seconds, allow_zero) in [
                ("timeouts.http_seconds", timeouts.http_seconds, false),
                (
                    "timeouts.read_http_seconds",
                    timeouts.read_http_seconds,
                    false,
                ),
                (
                    "timeouts.model_seconds",
                    self.model_seconds(kind).unwrap_or(1),
                    false,
                ),
                (
                    "participation.uncertainty_grace_seconds",
                    self.participation(kind).uncertainty_grace_seconds,
                    true,
                ),
                ("schedule.poll_seconds", schedule.poll_seconds, false),
                (
                    "schedule.observation_max_age_seconds",
                    schedule.observation_max_age_seconds,
                    false,
                ),
                ("schedule.retry_seconds", schedule.retry_seconds, false),
                (
                    "schedule.backoff_max_seconds",
                    schedule.backoff_max_seconds,
                    false,
                ),
                (
                    "schedule.discovery_retry_seconds",
                    schedule
                        .discovery_retry_seconds
                        .unwrap_or(schedule.retry_seconds),
                    false,
                ),
                (
                    "schedule.discovery_backoff_max_seconds",
                    schedule
                        .discovery_backoff_max_seconds
                        .unwrap_or(schedule.backoff_max_seconds),
                    false,
                ),
                (
                    "schedule.queued_job_polling.initial_seconds",
                    schedule.queued_job_polling.map_or(1, |p| p.initial_seconds),
                    false,
                ),
                (
                    "schedule.queued_job_polling.max_seconds",
                    schedule.queued_job_polling.map_or(1, |p| p.max_seconds),
                    false,
                ),
                ("schedule.jitter_seconds", schedule.jitter_seconds, true),
                (
                    "schedule",
                    schedule
                        .poll_seconds
                        .saturating_add(schedule.jitter_seconds),
                    false,
                ),
                (
                    "schedule",
                    schedule
                        .backoff_max_seconds
                        .max(schedule.retry_seconds)
                        .saturating_add(schedule.jitter_seconds),
                    false,
                ),
                (
                    "schedule",
                    schedule
                        .discovery_backoff_max_seconds
                        .unwrap_or(schedule.backoff_max_seconds)
                        .max(
                            schedule
                                .discovery_retry_seconds
                                .unwrap_or(schedule.retry_seconds),
                        )
                        .saturating_add(schedule.jitter_seconds),
                    false,
                ),
                (
                    "schedule.queued_job_polling",
                    schedule
                        .queued_job_polling
                        .map_or(1, |p| p.max_seconds)
                        .saturating_add(schedule.jitter_seconds),
                    false,
                ),
            ] {
                validate_duration(field, seconds, allow_zero).map_err(|_| ConfigDiagnostic::model(
                    kind, field, "Lane duration must be positive and representable; jitter and uncertainty grace may be zero."
                ))?;
            }
        }
        for (field, seconds, allow_zero) in [
            (
                "runtime.shutdown_seconds",
                self.runtime.shutdown_seconds,
                false,
            ),
            (
                "identity.read_http_seconds",
                self.identity.read_http_seconds,
                false,
            ),
            (
                "identity.permit_ttl_seconds",
                self.identity.effective_permit_ttl_seconds(),
                false,
            ),
            ("identity.retry_seconds", self.identity.retry_seconds, false),
            (
                "identity.backoff_max_seconds",
                self.identity.backoff_max_seconds,
                false,
            ),
            (
                "identity.jitter_seconds",
                self.identity.jitter_seconds,
                true,
            ),
            (
                "identity",
                self.identity
                    .retry_seconds
                    .max(self.identity.backoff_max_seconds)
                    .saturating_add(self.identity.jitter_seconds),
                false,
            ),
            (
                "capabilities.mine.schedule.interval_seconds",
                self.capabilities.mine.schedule.interval_seconds,
                false,
            ),
            (
                "capabilities.mine.schedule",
                self.capabilities
                    .mine
                    .schedule
                    .interval_seconds
                    .saturating_add(self.capabilities.mine.schedule.jitter_seconds),
                false,
            ),
            (
                "capabilities.answer.participation.uncertain_answer_retry_seconds",
                self.capabilities
                    .answer
                    .participation
                    .uncertain_answer_retry_seconds,
                true,
            ),
        ] {
            validate_duration(field, seconds, allow_zero)?;
        }
        if LaneId::ALL
            .iter()
            .any(|&kind| self.mode(kind) == Mode::Active)
        {
            ensure!(
                !self.network.address.is_empty(),
                ConfigDiagnostic::field(
                    "network.address",
                    "Active capabilities require an account address."
                )
            );
            ensure!(
                !self.network.credential_file.as_os_str().is_empty(),
                ConfigDiagnostic::field(
                    "network.credential_file",
                    "Active capabilities require a credential file."
                )
            );
        }
        Ok(())
    }
    pub(crate) fn configured_guidance_roles(
        &self,
        include_inactive_answer_loop: bool,
    ) -> Vec<(GuidanceRoleSpec, &Path)> {
        let mut roles = Vec::new();
        for (kind, model) in [
            (LaneId::Answer, &self.capabilities.answer.model),
            (LaneId::Judge, &self.capabilities.judge.model),
        ] {
            if let Some(path) = model.guidance_file.as_deref() {
                roles.push((
                    GuidanceRoleSpec {
                        kind,
                        layer: "user",
                        max_bytes: MAX_GUIDANCE_BYTES,
                        require_nonblank: false,
                    },
                    path,
                ));
            }
            if let Some(path) = model.core_guidance_file.as_deref() {
                roles.push((
                    GuidanceRoleSpec {
                        kind,
                        layer: "core",
                        max_bytes: MAX_GUIDANCE_BYTES,
                        require_nonblank: true,
                    },
                    path,
                ));
            }
        }
        if let Some(loop_cfg) = &self.capabilities.answer.preparation.answer_loop
            && (include_inactive_answer_loop || loop_cfg.is_effective())
        {
            for (layer, path, require_nonblank) in [
                ("rubric", loop_cfg.rubric_file.as_deref(), true),
                ("sharpen", loop_cfg.sharpen_guidance_file.as_deref(), false),
                ("select", loop_cfg.select_guidance_file.as_deref(), false),
            ] {
                if let Some(path) = path {
                    roles.push((
                        GuidanceRoleSpec {
                            kind: LaneId::Answer,
                            layer,
                            max_bytes: MAX_ANSWERLOOP_GUIDANCE_BYTES,
                            require_nonblank,
                        },
                        path,
                    ));
                }
            }
        }
        roles
    }

    pub(crate) fn validate_core_guidance(&self) -> Result<()> {
        for (kind, model) in [
            (LaneId::Answer, &self.capabilities.answer.model),
            (LaneId::Judge, &self.capabilities.judge.model),
        ] {
            ensure!(
                self.mode(kind) != Mode::Active
                    || (model.core_guidance_file.is_some()
                        && !model.core_guidance.trim().is_empty()),
                ConfigDiagnostic::guidance(
                    "guidance_required",
                    kind,
                    "core",
                    "Active model routes require a nonempty core_guidance_file."
                )
            );
        }
        if let Some(loop_cfg) = &self.capabilities.answer.preparation.answer_loop
            && loop_cfg.is_effective()
        {
            validate_answer_loop_escaped_budget(
                &self.capabilities.answer.model.core_guidance,
                &self.capabilities.answer.model.guidance,
                loop_cfg.rubric_file.is_some(),
                Arc::clone(&loop_cfg.rubric),
                &loop_cfg.sharpen_guidance,
                &loop_cfg.select_guidance,
            )?;
        }
        Ok(())
    }
    /// Shared effective AnswerLoop limits `(max_calls_per_run, slot_timeout_seconds, run_timeout_seconds)`
    /// used identically by live `effective_answer_loop()` and offline `simulate`.
    pub(crate) fn answerloop_effective_limits(
        &self,
        derived_calls: u32,
        configured_max_calls: Option<u32>,
        slot_timeout_override: Option<u64>,
        run_timeout_override: Option<u64>,
    ) -> (u32, u64, u64) {
        let loop_cap = configured_max_calls.unwrap_or(derived_calls);
        let max_calls_per_run = self
            .capabilities
            .answer
            .preparation
            .max_attempts_per_work
            .finite()
            .map_or(loop_cap, |work_cap| loop_cap.min(work_cap))
            .max(1);
        let slot_timeout_seconds = slot_timeout_override
            .unwrap_or(self.capabilities.answer.timeouts.model_seconds)
            .min(3600);
        let run_timeout_seconds = run_timeout_override.unwrap_or_else(|| {
            slot_timeout_seconds
                .saturating_mul(u64::from(max_calls_per_run))
                .min(1800)
                .max(slot_timeout_seconds)
        });
        (max_calls_per_run, slot_timeout_seconds, run_timeout_seconds)
    }

    pub(crate) fn configured_spool_dirs(&self) -> Vec<PathBuf> {
        let mut seen = std::collections::BTreeSet::new();
        let mut push_model = |model: &ModelConfig| {
            if model.harness == Harness::Spool
                && let Some(spool) = &model.spool
                && !spool.dir.as_os_str().is_empty()
            {
                seen.insert(spool.dir.clone());
            }
        };
        push_model(&self.capabilities.answer.model);
        push_model(&self.capabilities.judge.model);
        if let Some(loop_cfg) = &self.capabilities.answer.preparation.answer_loop {
            let base = &self.capabilities.answer.model;
            for stage in [
                loop_cfg.pitch_model.as_ref(),
                loop_cfg.sharpen_model.as_ref(),
                loop_cfg.select_model.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                push_model(&stage.to_model_config(base));
            }
        }
        seen.into_iter().collect()
    }

    pub(crate) fn effective_answer_loop(&self) -> Option<EffectiveAnswerLoop> {
        let loop_cfg = self.capabilities.answer.preparation.answer_loop.as_ref()?;
        if !loop_cfg.is_effective() {
            return None;
        }
        let (max_calls_per_run, slot_timeout_seconds, run_timeout_seconds) = self
            .answerloop_effective_limits(
                loop_cfg.derived_max_calls(),
                loop_cfg.max_calls_per_run,
                loop_cfg.slot_timeout_seconds,
                loop_cfg.run_timeout_seconds,
            );
        let base_model = &self.capabilities.answer.model;
        let pitch_model = loop_cfg
            .pitch_model
            .as_ref()
            .map_or_else(|| base_model.clone(), |s| s.to_model_config(base_model));
        let sharpen_model = loop_cfg
            .sharpen_model
            .as_ref()
            .map_or_else(|| base_model.clone(), |s| s.to_model_config(base_model));
        let select_model = loop_cfg
            .select_model
            .as_ref()
            .map_or_else(|| base_model.clone(), |s| s.to_model_config(base_model));
        let (rubric, sharpen_guidance, select_guidance) = compose_answer_loop_guidance(
            loop_cfg.rubric_file.is_some(),
            Arc::clone(&loop_cfg.rubric),
            &loop_cfg.sharpen_guidance,
            &loop_cfg.select_guidance,
        );
        Some(EffectiveAnswerLoop {
            pitch_count: loop_cfg.pitch_count,
            max_sharpen_rounds: loop_cfg.max_sharpen_rounds,
            max_calls_per_run,
            slot_timeout_seconds,
            run_timeout_seconds,
            pitch_model,
            sharpen_model,
            select_model,
            rubric,
            sharpen_guidance,
            select_guidance,
            material_retention_days: loop_cfg.material_retention_days,
            material_max_runs: loop_cfg.material_max_runs,
        })
    }

    /// Public sanitized route summary for `agmi agents` when AnswerLoop is effective.
    /// Never exposes private rubric or stage guidance content.
    pub fn answer_loop_route_summary(&self) -> Option<serde_json::Value> {
        let eff = self.effective_answer_loop()?;
        let stage_route = |m: &ModelConfig| {
            let mut obj = serde_json::json!({
                "harness": m.harness,
                "executable": m.executable,
                "model": m.model,
                "reasoning": m.reasoning,
            });
            if let Some(provider) = &m.provider {
                obj["provider"] = serde_json::json!(provider);
            }
            obj
        };
        Some(serde_json::json!({
            "enabled": true,
            "pitch_count": eff.pitch_count,
            "max_sharpen_rounds": eff.max_sharpen_rounds,
            "max_calls_per_run": eff.max_calls_per_run,
            "stage_routes": {
                "pitch": stage_route(&eff.pitch_model),
                "sharpen": stage_route(&eff.sharpen_model),
                "select": stage_route(&eff.select_model),
            },
        }))
    }

    pub fn revision(&self) -> Result<String> {
        ensure!(self.guidance_loaded, "model guidance has not been loaded");
        let mut digest = Sha256::new();
        let effective_loop = self.effective_answer_loop();
        if effective_loop.is_none() && self.capabilities.answer.preparation.answer_loop.is_some() {
            let mut normalized = self.clone();
            normalized.capabilities.answer.preparation.answer_loop = None;
            digest.update(serde_json::to_vec(&normalized)?);
        } else {
            digest.update(serde_json::to_vec(self)?);
        }
        for model in [
            &self.capabilities.answer.model,
            &self.capabilities.judge.model,
        ] {
            digest.update((model.guidance.len() as u64).to_le_bytes());
            digest.update(model.guidance.as_bytes());
            digest.update((model.core_guidance.len() as u64).to_le_bytes());
            digest.update(model.core_guidance.as_bytes());
        }
        if let Some(eff) = &effective_loop {
            eff.append_digest(&mut digest)?;
        }
        Ok(format!("{:x}", digest.finalize()))
    }
    pub fn optional_revision(&self) -> Result<Option<String>> {
        self.guidance_loaded.then(|| self.revision()).transpose()
    }
    pub(crate) fn judging_assignment_excluded(&self, id: &str) -> bool {
        self.capabilities
            .judge
            .excluded_assignments
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(id))
    }
    pub fn mode(&self, kind: LaneId) -> Mode {
        match kind {
            LaneId::Answer => self.capabilities.answer.mode,
            LaneId::Judge => self.capabilities.judge.mode,
            LaneId::Mine => self.capabilities.mine.mode,
        }
    }
    pub fn model(&self, kind: LaneId) -> Option<&ModelConfig> {
        match kind {
            LaneId::Answer => Some(&self.capabilities.answer.model),
            LaneId::Judge => Some(&self.capabilities.judge.model),
            LaneId::Mine => None,
        }
    }
    pub(crate) fn timeouts(&self, kind: LaneId) -> HttpTimeouts {
        let model = match kind {
            LaneId::Answer => self.capabilities.answer.timeouts,
            LaneId::Judge => self.capabilities.judge.timeouts,
            LaneId::Mine => return self.capabilities.mine.timeouts,
        };
        HttpTimeouts {
            read_http_seconds: model.read_http_seconds,
            http_seconds: model.http_seconds,
        }
    }
    pub fn model_seconds(&self, kind: LaneId) -> Option<u64> {
        match kind {
            LaneId::Answer => Some(self.capabilities.answer.timeouts.model_seconds),
            LaneId::Judge => Some(self.capabilities.judge.timeouts.model_seconds),
            LaneId::Mine => None,
        }
    }
    pub fn schedule(&self, kind: LaneId) -> Schedule {
        match kind {
            LaneId::Answer => self.capabilities.answer.schedule,
            LaneId::Judge => self.capabilities.judge.schedule,
            LaneId::Mine => {
                let mine = self.capabilities.mine.schedule;
                Schedule {
                    poll_seconds: mine.poll_seconds,
                    observation_max_age_seconds: mine.observation_max_age_seconds,
                    retry_seconds: mine.retry_seconds,
                    backoff_max_seconds: mine.backoff_max_seconds,
                    jitter_seconds: mine.jitter_seconds,
                    discovery_retry_seconds: mine.discovery_retry_seconds,
                    discovery_backoff_max_seconds: mine.discovery_backoff_max_seconds,
                    queued_job_polling: mine.queued_job_polling,
                    idle_extension_seconds: mine.idle_extension_seconds,
                }
            }
        }
    }
    pub(crate) fn discovery_poll_seconds(&self, kind: LaneId, jitter: u64) -> u64 {
        let schedule = self.schedule(kind);
        crate::decision::pacing::base_cadence(
            schedule.poll_seconds,
            schedule.observation_max_age_seconds,
            schedule.jitter_seconds.max(jitter),
            crate::decision::pacing::ReadPurpose::Targeted,
            jitter,
        )
        .delay
    }

    pub(crate) fn ordinary_discovery_spread_window(&self, kind: LaneId) -> u64 {
        let schedule = self.schedule(kind);
        crate::decision::pacing::ordinary_spread_window(
            schedule.poll_seconds,
            schedule.observation_max_age_seconds,
            schedule.jitter_seconds,
        )
    }

    pub(crate) fn ordinary_discovery_cadence(
        &self,
        kind: LaneId,
        raw_stagger: u64,
    ) -> crate::decision::pacing::BaseCadence {
        let schedule = self.schedule(kind);
        crate::decision::pacing::base_cadence(
            schedule.poll_seconds,
            schedule.observation_max_age_seconds,
            schedule.jitter_seconds,
            crate::decision::pacing::ReadPurpose::Ordinary,
            raw_stagger,
        )
    }

    pub(crate) fn lane_cycle_floor_seconds(&self, kind: LaneId) -> u64 {
        let schedule = self.schedule(kind);
        let timeouts = self.timeouts(kind);
        timeouts
            .http_seconds
            .max(timeouts.read_http_seconds)
            .saturating_add(schedule.poll_seconds)
            .saturating_add(schedule.jitter_seconds)
            .saturating_add(self.runtime.shutdown_seconds)
            .saturating_add(1)
    }

    pub(crate) fn ordinary_idle_extension_cap(
        &self,
        kind: LaneId,
        base_delay: u64,
        participation_remaining: Option<u64>,
    ) -> u64 {
        let schedule = self.schedule(kind);
        crate::decision::pacing::optional_extension_cap(
            crate::decision::pacing::ExtensionCapInput {
                poll: schedule.poll_seconds,
                max_age: schedule.observation_max_age_seconds,
                jitter: schedule.jitter_seconds,
                configured_cap: schedule.effective_idle_extension_seconds(),
                base_delay,
                cycle_floor_cap: self.lane_cycle_floor_seconds(kind),
                participation_remaining,
                eligible: true,
            },
        )
    }

    pub(crate) fn ordinary_discovery_max_ceiling_seconds(&self, kind: LaneId) -> u64 {
        let max_delay = self.ordinary_discovery_cadence(kind, 0).max_delay;
        let max_ext = self.ordinary_idle_extension_cap(kind, max_delay, None);
        max_delay.saturating_add(max_ext)
    }

    pub(crate) fn lane_allows_elective_scheduled_idle(&self, kind: LaneId) -> bool {
        self.schedule(kind).allows_elective_scheduled_idle()
    }
    pub(crate) fn preparation(&self, kind: LaneId) -> Option<Preparation> {
        match kind {
            LaneId::Answer => Some(self.capabilities.answer.preparation.base()),
            LaneId::Judge => Some(self.capabilities.judge.preparation),
            LaneId::Mine => None,
        }
    }
    pub fn participation(&self, kind: LaneId) -> Participation {
        match kind {
            LaneId::Answer => {
                let answer = self.capabilities.answer.participation;
                Participation {
                    mode: answer.mode,
                    uncertainty_grace_seconds: answer.uncertainty_grace_seconds,
                    max_unresolved_operations: answer.max_unresolved_operations,
                }
            }
            LaneId::Judge => self.capabilities.judge.participation,
            LaneId::Mine => self.capabilities.mine.participation,
        }
    }
    pub(crate) fn producer_revision(&self, kind: LaneId) -> Result<String> {
        // Retiring the config marker deliberately changes producer identity. Existing
        // attempt charges and captured producers remain evidence, not replay permission.
        let mut digest = Sha256::new();
        digest.update(kind.as_str().as_bytes());
        if let Some(model) = self.model(kind) {
            ensure!(self.guidance_loaded, "model guidance has not been loaded");
            match model.harness {
                Harness::Omp => {
                    digest.update(serde_json::to_vec(&(
                        model.harness,
                        &model.executable,
                        &model.model,
                        &model.reasoning,
                        &model.omp,
                    ))?);
                }
                Harness::Spool => {
                    let canonical_spool = serde_json::to_value(&model.spool)?;
                    digest.update(serde_json::to_vec(&(
                        model.harness,
                        &model.model,
                        &model.reasoning,
                        canonical_spool,
                    ))?);
                    if let Some((spool_id, profile_digest)) = model
                        .spool
                        .as_ref()
                        .and_then(|s| crate::spool::read_spool_identity_if_present(&s.dir))
                    {
                        digest.update(b"agmi.spool.identity");
                        digest.update((spool_id.len() as u64).to_le_bytes());
                        digest.update(spool_id.as_bytes());
                        digest.update((profile_digest.len() as u64).to_le_bytes());
                        digest.update(profile_digest.as_bytes());
                    }
                }
                Harness::Hermes | Harness::Openclaw => {
                    digest.update(serde_json::to_vec(&(
                        model.harness,
                        &model.executable,
                        &model.model,
                        &model.reasoning,
                        &model.hermes_api_url,
                    ))?);
                    if let Some(provider) = &model.provider {
                        digest.update(b"agmi.model.provider");
                        digest.update((provider.len() as u64).to_le_bytes());
                        digest.update(provider.as_bytes());
                    }
                }
            }
            for guidance in [&model.guidance, &model.core_guidance] {
                digest.update((guidance.len() as u64).to_le_bytes());
                digest.update(guidance.as_bytes());
            }
            if kind == LaneId::Answer
                && let Some(eff) = self.effective_answer_loop()
            {
                eff.append_digest(&mut digest)?;
            }
        }
        Ok(format!("{:x}", digest.finalize()))
    }
    pub fn lane_revision(&self, kind: LaneId) -> Result<String> {
        let mut digest = Sha256::new();
        digest.update(kind.as_str().as_bytes());
        let effective_loop = (kind == LaneId::Answer)
            .then(|| self.effective_answer_loop())
            .flatten();
        digest.update(match kind {
            LaneId::Answer => {
                if effective_loop.is_none()
                    && self.capabilities.answer.preparation.answer_loop.is_some()
                {
                    let mut normalized = self.capabilities.answer.clone();
                    normalized.preparation.answer_loop = None;
                    serde_json::to_vec(&normalized)?
                } else {
                    serde_json::to_vec(&self.capabilities.answer)?
                }
            }
            LaneId::Judge => serde_json::to_vec(&self.capabilities.judge)?,
            LaneId::Mine => serde_json::to_vec(&self.capabilities.mine)?,
        });
        if let Some(model) = self.model(kind) {
            ensure!(self.guidance_loaded, "model guidance has not been loaded");
            for guidance in [&model.guidance, &model.core_guidance] {
                digest.update((guidance.len() as u64).to_le_bytes());
                digest.update(guidance.as_bytes());
            }
        }
        if let Some(eff) = &effective_loop {
            eff.append_digest(&mut digest)?;
        }
        Ok(format!("{:x}", digest.finalize()))
    }
}

fn resolve_spool_paths(root: &Path, spool: &mut SpoolConfig) {
    if !spool.dir.as_os_str().is_empty() {
        if spool.dir.starts_with("~") {
            if let Ok(expanded) = crate::spool::expand_spool_dir(&spool.dir) {
                spool.dir = expanded;
            }
        } else {
            spool.dir = resolve_path(root, &spool.dir);
        }
    }
    if let Some(secret) = &mut spool.webhook_secret_file
        && !secret.as_os_str().is_empty()
    {
        if secret.starts_with("~") {
            if let Ok(expanded) = crate::spool::expand_spool_dir(secret) {
                *secret = expanded;
            }
        } else {
            *secret = resolve_path(root, secret);
        }
    }
}

fn validate_model_route(kind: LaneId, model: &ModelConfig) -> Result<()> {
    match model.harness {
        Harness::Spool => {
            ensure!(
                model.executable.as_os_str().is_empty(),
                ConfigDiagnostic::model(
                    kind,
                    "executable",
                    "Spool harness does not accept an executable setting."
                )
            );
            ensure!(
                model.provider.is_none(),
                ConfigDiagnostic::model(
                    kind,
                    "provider",
                    "Explicit provider setting is only supported for the hermes harness."
                )
            );
            ensure!(
                model.omp.is_none(),
                ConfigDiagnostic::model(kind, "omp", "Omp settings require the omp harness.")
            );
            let spool = model.spool.as_ref().ok_or_else(|| {
                ConfigDiagnostic::model(
                    kind,
                    "spool",
                    "Spool harness requires a [capabilities.<lane>.model.spool] section.",
                )
            })?;
            spool
                .validate_typed(false)
                .map_err(|(field, message)| ConfigDiagnostic::model(kind, field, message))?;
            if !model.model.is_empty() {
                ensure!(
                    !model.model.trim().is_empty()
                        && model.model.len() <= 256
                        && !model.model.chars().any(char::is_control),
                    ConfigDiagnostic::model(
                        kind,
                        "model",
                        "Spool model label must be at most 256 bytes and contain no control characters."
                    )
                );
                let (provider, name) = model.spool_selection();
                ensure!(
                    valid_provider_id(provider) && valid_model_segments(name, true),
                    ConfigDiagnostic::model(
                        kind,
                        "model",
                        "Spool model label must contain valid identifier segments."
                    )
                );
            }
            if !model.reasoning.is_empty() {
                ensure!(
                    !model.reasoning.trim().is_empty()
                        && model.reasoning.len() <= 256
                        && !model.reasoning.chars().any(char::is_control)
                        && model
                            .reasoning
                            .bytes()
                            .all(|b| { b.is_ascii_alphanumeric() || b"-_.:/".contains(&b) }),
                    ConfigDiagnostic::model(
                        kind,
                        "reasoning",
                        "Spool reasoning label must be a valid identifier."
                    )
                );
            }
        }
        Harness::Omp => {
            ensure!(
                model.spool.is_none(),
                ConfigDiagnostic::model(kind, "spool", "Spool settings require the spool harness.")
            );
            ensure!(
                !model
                    .executable
                    .as_os_str()
                    .to_string_lossy()
                    .chars()
                    .any(char::is_control)
                    && !model.executable.starts_with("~")
                    && !model.executable.as_os_str().is_empty(),
                ConfigDiagnostic::model(kind, "executable", "Model executable is invalid.")
            );
            ensure!(
                model.provider.is_none(),
                ConfigDiagnostic::model(
                    kind,
                    "provider",
                    "Explicit provider setting is only supported for the hermes harness."
                )
            );
            model.omp_selection().map_err(|error| match error {
                OmpSelectionError::Route => ConfigDiagnostic::model(
                    kind,
                    "model",
                    "Omp requires a provider/model route with nonempty identifier segments.",
                ),
                OmpSelectionError::Effort => ConfigDiagnostic::model(
                    kind,
                    "reasoning",
                    "Omp reasoning must be off, minimal, low, medium, high, xhigh or max.",
                ),
                OmpSelectionError::ToolEnabled => ConfigDiagnostic::model(
                    kind,
                    "model",
                    "Tool-enabled and web-search models are not supported.",
                ),
            })?;
            if let Some(omp) = &model.omp {
                omp.validate_typed().map_err(|err| match err {
                    OmpConfigError::IgnoredBrokerAccount => ConfigDiagnostic::model(
                        kind,
                        "omp.env",
                        "OMP_AUTH_BROKER_ACCOUNT is ignored by omp; use OMP_AUTH_BROKER_ACCOUNT_POOL_FILE or broker-side scoping.",
                    ),
                    OmpConfigError::Invalid => {
                        ConfigDiagnostic::model(kind, "omp", "Invalid omp native route.")
                    }
                })?;
            }
        }
        Harness::Hermes | Harness::Openclaw => {
            ensure!(
                model.spool.is_none(),
                ConfigDiagnostic::model(kind, "spool", "Spool settings require the spool harness.")
            );
            ensure!(
                !model
                    .executable
                    .as_os_str()
                    .to_string_lossy()
                    .chars()
                    .any(char::is_control)
                    && !model.executable.starts_with("~")
                    && !model.executable.as_os_str().is_empty(),
                ConfigDiagnostic::model(kind, "executable", "Model executable is invalid.")
            );
            ensure!(
                model.omp.is_none(),
                ConfigDiagnostic::model(kind, "omp", "Omp settings require the omp harness.")
            );
            ensure!(
                model.harness == Harness::Hermes || model.provider.is_none(),
                ConfigDiagnostic::model(
                    kind,
                    "provider",
                    "Explicit provider setting is only supported for the hermes harness."
                )
            );
            if let Some(provider) = &model.provider {
                ensure!(
                    valid_provider_id(provider),
                    ConfigDiagnostic::model(
                        kind,
                        "provider",
                        "Hermes provider must be a nonempty identifier without slashes."
                    )
                );
            }
            for (field, value) in [("model", &model.model), ("reasoning", &model.reasoning)] {
                ensure!(
                    !value.trim().is_empty()
                        && value.len() <= 256
                        && !value.chars().any(char::is_control),
                    ConfigDiagnostic::model(
                        kind,
                        field,
                        "Model and reasoning settings must be nonempty, at most 256 bytes and contain no control characters."
                    )
                );
            }
            match model.harness {
                Harness::Openclaw => {
                    let (provider, name) = match model.model.split_once('/') {
                        Some((p, n)) => {
                            ensure!(
                                valid_provider_id(p) && valid_model_segments(n, true),
                                ConfigDiagnostic::model(
                                    kind,
                                    "model",
                                    "OpenClaw model must contain valid nonempty identifier segments."
                                )
                            );
                            (p, n)
                        }
                        None => {
                            ensure!(
                                valid_model_segments(&model.model, true),
                                ConfigDiagnostic::model(
                                    kind,
                                    "model",
                                    "OpenClaw model must contain valid nonempty identifier segments."
                                )
                            );
                            ("", model.model.as_str())
                        }
                    };
                    ensure!(
                        !is_tool_enabled_model(provider, name),
                        ConfigDiagnostic::model(
                            kind,
                            "model",
                            "Tool-enabled and web-search models are not supported."
                        )
                    );
                }
                Harness::Hermes => {
                    let (provider, name) = model.hermes_selection();
                    ensure!(
                        valid_model_segments(name, true),
                        ConfigDiagnostic::model(
                            kind,
                            "model",
                            "Hermes model must contain valid nonempty identifier segments."
                        )
                    );
                    ensure!(
                        !is_tool_enabled_model(provider, name),
                        ConfigDiagnostic::model(
                            kind,
                            "model",
                            "Tool-enabled and web-search models are not supported."
                        )
                    );
                }
                Harness::Omp | Harness::Spool => unreachable!(),
            }
        }
    }
    // The URL is present in saved config and diagnostics even when the harness ignores it.
    let api_url = reqwest::Url::parse(&model.hermes_api_url)
        .map_err(|_| ConfigDiagnostic::model(kind, "hermes_api_url", "Invalid Hermes API URL."))?;
    ensure!(
        model.hermes_api_url.len() <= 2048
            && !model
                .hermes_api_url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            && !model.hermes_api_url.contains('\\')
            && api_url.scheme() == "https"
            && api_url.username().is_empty()
            && api_url.password().is_none()
            && api_url.query().is_none()
            && api_url.fragment().is_none(),
        ConfigDiagnostic::model(
            kind,
            "hermes_api_url",
            "Hermes API URL requires HTTPS without credentials, query or fragment."
        )
    );
    Ok(())
}

fn validate_duration(field: &'static str, seconds: u64, allow_zero: bool) -> Result<()> {
    ensure!(
        seconds > 0 || allow_zero,
        ConfigDiagnostic::field(field, "Duration must be positive.")
    );
    let duration = std::time::Duration::from_secs(seconds);
    ensure!(
        std::time::Instant::now().checked_add(duration).is_some()
            && std::time::SystemTime::now()
                .checked_add(duration)
                .and_then(|deadline| deadline.duration_since(std::time::UNIX_EPOCH).ok())
                .is_some_and(|deadline| deadline.as_millis() <= i64::MAX as u128),
        ConfigDiagnostic::field(
            field,
            "Duration including jitter overflows a representable deadline."
        )
    );
    Ok(())
}

#[cfg(test)]
fn read_guidance_checked(
    path: &Path,
    kind: LaneId,
    layer: &'static str,
    reserved: &crate::fs_util::ReservedContext<'_>,
) -> Result<Arc<str>> {
    let bytes = read_guidance_raw_bounded_checked(path, kind, layer, MAX_GUIDANCE_BYTES, reserved)?;
    validate_guidance_bytes_for_role(
        &bytes,
        GuidanceRoleSpec {
            kind,
            layer,
            max_bytes: MAX_GUIDANCE_BYTES,
            require_nonblank: false,
        },
    )
}

fn read_guidance_raw_bounded_checked(
    path: &Path,
    kind: LaneId,
    layer: &'static str,
    max_bytes: usize,
    reserved: &crate::fs_util::ReservedContext<'_>,
) -> Result<Vec<u8>> {
    crate::fs_util::read_bounded_regular_checked(path, max_bytes, false, reserved).map_err(
        |error| {
            match error {
                crate::fs_util::RegularReadError::NotFound => ConfigDiagnostic::guidance(
                    "guidance_missing",
                    kind,
                    layer,
                    "Cannot open model guidance; inspect the configured file and its access permissions.",
                ),
                crate::fs_util::RegularReadError::UnsafeFile => ConfigDiagnostic::guidance(
                    "guidance_not_regular",
                    kind,
                    layer,
                    "Model guidance must be a regular file.",
                ),
                crate::fs_util::RegularReadError::ReservedTarget => ConfigDiagnostic::guidance(
                    "guidance_reserved_target",
                    kind,
                    layer,
                    "Guidance cannot target configuration, credentials, or durable state files.",
                ),
                crate::fs_util::RegularReadError::TooLarge => ConfigDiagnostic::guidance(
                    "guidance_too_large",
                    kind,
                    layer,
                    "Model guidance exceeds its allowed size limit.",
                ),
                crate::fs_util::RegularReadError::Io => ConfigDiagnostic::guidance(
                    "guidance_unreadable",
                    kind,
                    layer,
                    "Cannot read model guidance file.",
                ),
            }
            .into()
        },
    )
}

pub(crate) fn validate_guidance_bytes_for_role(
    bytes: &[u8],
    role: GuidanceRoleSpec,
) -> Result<Arc<str>> {
    ensure!(
        bytes.len() <= role.max_bytes,
        ConfigDiagnostic::guidance(
            "guidance_too_large",
            role.kind,
            role.layer,
            "Model guidance exceeds its allowed size limit."
        )
    );
    let text = validate_guidance_bytes(bytes).map_err(|_| {
        ConfigDiagnostic::guidance(
            "guidance_not_utf8",
            role.kind,
            role.layer,
            "Model guidance must be UTF-8.",
        )
    })?;
    if role.require_nonblank {
        ensure!(
            !text.trim().is_empty(),
            ConfigDiagnostic::guidance(
                "guidance_empty",
                role.kind,
                role.layer,
                if role.layer == "rubric" {
                    "AnswerLoop rubric must not be empty."
                } else {
                    "Core guidance must not be empty."
                }
            )
        );
    }
    Ok(text)
}

pub(crate) fn validate_guidance_bytes(bytes: &[u8]) -> Result<Arc<str>> {
    ensure!(
        bytes.len() <= MAX_GUIDANCE_BYTES,
        "model guidance exceeds 64 KiB"
    );
    let text =
        std::str::from_utf8(bytes).map_err(|_| anyhow::anyhow!("model guidance must be UTF-8"))?;
    Ok(Arc::from(text))
}
pub(crate) fn resolve_path(root: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}
pub(crate) fn safe_segment(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub(crate) fn valid_address(value: &str) -> bool {
    // The reference client encodes a 32-byte Ed25519 key in base58 after poa1.
    let Some(encoded) = value.strip_prefix("poa1") else {
        return false;
    };
    if !(32..=44).contains(&encoded.len()) {
        return false;
    }
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = [0u8; 32];
    for digit in encoded.bytes() {
        let Some(index) = ALPHABET.iter().position(|&c| c == digit) else {
            return false;
        };
        let mut carry = index as u32;
        for byte in bytes.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return false;
        }
    }
    let leading = encoded.bytes().take_while(|&b| b == b'1').count();
    let significant = bytes.iter().position(|&b| b != 0).map_or(0, |i| 32 - i);
    leading + significant == 32
}
#[cfg(test)]
pub(crate) fn validate_origin(value: &str) -> Result<reqwest::Url> {
    validate_origin_with_trust(value, &network_defaults().trusted_origins)
}

pub fn validate_origin_with_trust(value: &str, trusted_origins: &[String]) -> Result<reqwest::Url> {
    ensure!(
        !trusted_origins.is_empty() && trusted_origins.len() <= 16,
        "configure between one and sixteen trusted origins"
    );
    let url = parse_origin(value)?;
    let mut trusted = false;
    for origin in trusted_origins {
        trusted |= parse_origin(origin)?.origin() == url.origin();
    }
    let loopback = url.scheme() == "http" && crate::net::is_loopback(&url);
    ensure!(
        trusted || loopback,
        "network origin is not explicitly trusted"
    );
    Ok(url)
}

fn parse_origin(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).map_err(|_| anyhow::anyhow!("invalid network origin"))?;
    let authority = value.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    ensure!(
        !authority.contains('@')
            && authority
                .split_once('/')
                .is_none_or(|(_, path)| path.is_empty()),
        "base_url must be an origin without a path"
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "origin must not contain credentials, query or fragment"
    );
    ensure!(
        url.path() == "/"
            && url.host_str().is_some()
            && !value.contains('\\')
            && !value
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control()),
        "base_url must be an origin without a path"
    );
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && crate::net::is_loopback(&url)),
        "network origin requires HTTPS or an explicit loopback HTTP development origin"
    );

    Ok(url)
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
