use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

mod ops;
#[cfg(all(unix, test))]
mod tests;

pub use ops::*;

pub const SPOOL_FORMAT_VERSION: u32 = 1;
pub const MAX_ARTIFACT_BYTES: usize = 262_144;
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RESPONSE_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_TOMBSTONE_RETENTION_DAYS: u64 = 30;
pub const DEFAULT_TOMBSTONE_MAX_RETAINED: usize = 10_000;
pub const TMP_GC_MIN_AGE_SECONDS: u64 = 3_600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum SpoolExit {
    Ok = 0,
    Internal = 1,
    Invalid = 2,
    Lost = 10,
    TooLate = 11,
    Void = 12,
    Gone = 13,
    Conflict = 14,
    Idle = 15,
}

impl SpoolExit {
    pub fn code(self) -> i32 {
        self as i32
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Internal => "internal",
            Self::Invalid => "invalid",
            Self::Lost => "lost",
            Self::TooLate => "too_late",
            Self::Void => "void",
            Self::Gone => "gone",
            Self::Conflict => "conflict",
            Self::Idle => "idle",
        }
    }
}

#[derive(Debug)]
pub struct SpoolError {
    pub exit: SpoolExit,
    pub reason: &'static str,
    pub message: String,
}

impl SpoolError {
    pub fn new(exit: SpoolExit, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            exit,
            reason,
            message: message.into(),
        }
    }

    pub fn invalid(reason: &'static str, message: impl Into<String>) -> Self {
        Self::new(SpoolExit::Invalid, reason, message)
    }

    pub fn internal(reason: &'static str, message: impl Into<String>) -> Self {
        Self::new(SpoolExit::Internal, reason, message)
    }
}

impl std::fmt::Display for SpoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SpoolError {}

pub type SpoolResult<T> = std::result::Result<T, SpoolError>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextIsolation {
    #[default]
    Isolated,
    Procedural,
}

impl ContextIsolation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::Procedural => "procedural",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Procedural => 0,
            Self::Isolated => 1,
        }
    }

    pub fn satisfies(self, minimum: Self) -> bool {
        self.rank() >= minimum.rank()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolIsolation {
    #[default]
    Disabled,
    TransportOnly,
    None,
}

impl ToolIsolation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::TransportOnly => "transport_only",
            Self::None => "none",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::TransportOnly => 1,
            Self::Disabled => 2,
        }
    }

    pub fn satisfies(self, minimum: Self) -> bool {
        self.rank() >= minimum.rank()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSeparation {
    #[default]
    OsEnforced,
    None,
}

impl CredentialSeparation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OsEnforced => "os_enforced",
            Self::None => "none",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::OsEnforced => 1,
        }
    }

    pub fn satisfies(self, minimum: Self) -> bool {
        self.rank() >= minimum.rank()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotOnTimeout {
    #[default]
    Free,
    Hold,
}

impl SlotOnTimeout {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Hold => "hold",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpoolPreset {
    Webhook,
    Polling,
}

impl SpoolPreset {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "webhook" => Some(Self::Webhook),
            "polling" => Some(Self::Polling),
            _ => None,
        }
    }

    pub fn defaults(self) -> InitSettings {
        match self {
            Self::Webhook => InitSettings {
                slots: NonZeroU32::new(1).expect("nonzero"),
                min_budget_seconds: 120,
                min_claim_seconds: 60,
                context_isolation: ContextIsolation::Isolated,
                tool_isolation: ToolIsolation::TransportOnly,
                credential_separation: CredentialSeparation::None,
                slot_on_timeout: SlotOnTimeout::Free,
            },
            Self::Polling => InitSettings {
                slots: NonZeroU32::new(1).expect("nonzero"),
                min_budget_seconds: 900,
                min_claim_seconds: 300,
                context_isolation: ContextIsolation::Procedural,
                tool_isolation: ToolIsolation::None,
                credential_separation: CredentialSeparation::None,
                slot_on_timeout: SlotOnTimeout::Hold,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpoolTask {
    Answer,
    Judge,
    Sharpen,
    Select,
}

impl SpoolTask {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::Judge => "judge",
            Self::Sharpen => "sharpen",
            Self::Select => "select",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "answer" => Some(Self::Answer),
            "judge" => Some(Self::Judge),
            "sharpen" => Some(Self::Sharpen),
            "select" => Some(Self::Select),
            _ => None,
        }
    }

    pub(crate) fn priority_rank(self) -> u8 {
        match self {
            Self::Answer | Self::Sharpen | Self::Select => 0,
            Self::Judge => 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitSettings {
    pub slots: NonZeroU32,
    pub min_budget_seconds: u64,
    pub min_claim_seconds: u64,
    pub context_isolation: ContextIsolation,
    pub tool_isolation: ToolIsolation,
    pub credential_separation: CredentialSeparation,
    pub slot_on_timeout: SlotOnTimeout,
}

impl Default for InitSettings {
    fn default() -> Self {
        SpoolPreset::Webhook.defaults()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolMeta {
    pub spool_id: String,
    pub format_version: u32,
    pub slots: NonZeroU32,
    pub min_budget_seconds: u64,
    pub min_claim_seconds: u64,
    pub context_isolation: ContextIsolation,
    pub tool_isolation: ToolIsolation,
    pub credential_separation: CredentialSeparation,
    pub slot_on_timeout: SlotOnTimeout,
    pub profile_digest: String,
}

impl InitSettings {
    pub fn validate(&self) -> SpoolResult<()> {
        if self.slots.get() > 64 {
            return Err(SpoolError::invalid(
                "spool_meta_invalid",
                "spool slots must be between 1 and 64",
            ));
        }
        if self.min_budget_seconds == 0 || self.min_claim_seconds == 0 {
            return Err(SpoolError::invalid(
                "spool_meta_invalid",
                "min_budget_seconds and min_claim_seconds must be positive",
            ));
        }
        if self.min_claim_seconds >= self.min_budget_seconds {
            return Err(SpoolError::invalid(
                "spool_meta_invalid",
                "min_claim_seconds must be strictly less than min_budget_seconds",
            ));
        }
        Ok(())
    }
}

impl SpoolMeta {
    pub fn compute_profile_digest(settings: &InitSettings) -> String {
        let mut h = Sha256::new();
        h.update(b"agmi.spool.profile.v1\0");
        h.update(SPOOL_FORMAT_VERSION.to_le_bytes());
        h.update(settings.slots.get().to_le_bytes());
        h.update(settings.min_budget_seconds.to_le_bytes());
        h.update(settings.min_claim_seconds.to_le_bytes());
        hash_field(&mut h, settings.context_isolation.as_str().as_bytes());
        hash_field(&mut h, settings.tool_isolation.as_str().as_bytes());
        hash_field(&mut h, settings.credential_separation.as_str().as_bytes());
        hash_field(&mut h, settings.slot_on_timeout.as_str().as_bytes());
        hex_lower(&h.finalize())
    }

    pub fn settings(&self) -> InitSettings {
        InitSettings {
            slots: self.slots,
            min_budget_seconds: self.min_budget_seconds,
            min_claim_seconds: self.min_claim_seconds,
            context_isolation: self.context_isolation,
            tool_isolation: self.tool_isolation,
            credential_separation: self.credential_separation,
            slot_on_timeout: self.slot_on_timeout,
        }
    }

    pub fn validate(&self) -> SpoolResult<()> {
        if self.format_version != SPOOL_FORMAT_VERSION {
            return Err(SpoolError::invalid(
                "spool_format_unsupported",
                format!("unsupported spool format_version {}", self.format_version),
            ));
        }
        if !is_strict_uuid_v4(&self.spool_id) {
            return Err(SpoolError::invalid(
                "spool_meta_invalid",
                "spool.json contains invalid spool_id",
            ));
        }
        self.settings().validate()?;
        let expected = Self::compute_profile_digest(&self.settings());
        if self.profile_digest != expected {
            return Err(SpoolError::invalid(
                "spool_meta_invalid",
                "spool.json profile_digest mismatch",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexEntry {
    pub request_id: String,
    pub task: SpoolTask,
    pub expires_unix_ms: u64,
    pub claim_deadline_unix_ms: u64,
    pub created_at_ms: u64,
    pub payload_bytes: u32,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestPayload {
    pub request_id: String,
    pub task: SpoolTask,
    pub expires_unix_ms: u64,
    pub claim_deadline_unix_ms: u64,
    pub policy: String,
    pub prompt: String,
    pub output_schema: OutputSchemaPayload,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSchemaPayload {
    pub name: String,
    pub schema: serde_json::Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoidReason {
    ExpiredUnclaimed,
    Withdrawn,
    CallerGone,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArbiterRecord {
    Claim {
        worker: String,
        claim_hash: String,
        payload_sha256: String,
        claimed_at_ms: u64,
    },
    Void {
        reason: VoidReason,
        voided_at_ms: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
    Ok,
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseRecord {
    pub request_id: String,
    pub payload_sha256: String,
    pub response_sha256: String,
    pub kind: ResponseKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_reason: Option<String>,
    pub tools_used: bool,
    pub fallback_used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub responded_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneStatus {
    Done,
    Late,
    Void,
    Abandoned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TombstoneRecord {
    pub status: TombstoneStatus,
    pub task: SpoolTask,
    pub payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sha256: Option<String>,
    pub created_at_ms: u64,
    pub terminalized_at_ms: u64,
}

impl ResponseRecord {
    fn is_bound(&self, id: &str, payload_sha256: &str) -> bool {
        self.request_id == id
            && self.payload_sha256 == payload_sha256
            && match self.kind {
                ResponseKind::Ok => {
                    self.artifact
                        .as_ref()
                        .is_some_and(|s| s.len() <= MAX_ARTIFACT_BYTES)
                        && self.fail_reason.is_none()
                        && self.run_id.as_deref().is_none_or(valid_run_id)
                }
                ResponseKind::Fail => {
                    self.artifact.is_none()
                        && self.run_id.is_none()
                        && !self.tools_used
                        && !self.fallback_used
                        && self.fail_reason.as_deref().is_some_and(valid_fail_reason)
                }
            }
            && self.response_sha256
                == compute_response_sha256(&ResponseDigestInput {
                    request_id: id,
                    payload_sha256,
                    kind: self.kind,
                    artifact: self.artifact.as_deref(),
                    fail_reason: self.fail_reason.as_deref(),
                    tools_used: self.tools_used,
                    fallback_used: self.fallback_used,
                    run_id: self.run_id.as_deref(),
                })
    }
}

fn valid_run_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn valid_fail_reason(reason: &str) -> bool {
    !reason.trim().is_empty() && reason.len() <= 128 && !reason.chars().any(char::is_control)
}

pub struct ResponseDigestInput<'a> {
    pub request_id: &'a str,
    pub payload_sha256: &'a str,
    pub kind: ResponseKind,
    pub artifact: Option<&'a str>,
    pub fail_reason: Option<&'a str>,
    pub tools_used: bool,
    pub fallback_used: bool,
    pub run_id: Option<&'a str>,
}

pub fn compute_response_sha256(input: &ResponseDigestInput<'_>) -> String {
    let mut h = Sha256::new();
    h.update(b"agmi.spool.response.v1\0");
    hash_field(&mut h, input.request_id.as_bytes());
    hash_field(&mut h, input.payload_sha256.as_bytes());
    hash_field(
        &mut h,
        match input.kind {
            ResponseKind::Ok => b"ok",
            ResponseKind::Fail => b"fail",
        },
    );
    hash_opt_field(&mut h, input.artifact.map(str::as_bytes));
    hash_opt_field(&mut h, input.fail_reason.map(str::as_bytes));
    h.update([u8::from(input.tools_used), u8::from(input.fallback_used)]);
    hash_opt_field(&mut h, input.run_id.map(str::as_bytes));
    hex_lower(&h.finalize())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hash_field(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn hash_opt_field(h: &mut Sha256, bytes: Option<&[u8]>) {
    match bytes {
        Some(b) => {
            h.update([1u8]);
            hash_field(h, b);
        }
        None => h.update([0u8]),
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn is_strict_uuid_v4(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            14 => {
                if c != b'4' {
                    return false;
                }
            }
            19 => {
                if !matches!(c, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

pub fn validate_uuid_v4(s: &str) -> SpoolResult<&str> {
    if is_strict_uuid_v4(s) {
        Ok(s)
    } else {
        Err(SpoolError::invalid(
            "spool_invalid_request_id",
            "request_id must be a canonical lowercase UUIDv4",
        ))
    }
}

pub fn new_uuid_v4() -> SpoolResult<String> {
    let mut bytes = [0u8; 16];
    crate::os::account::fill_entropy(&mut bytes)
        .map_err(|e| SpoolError::internal("entropy_failed", format!("entropy failed: {e}")))?;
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

pub fn default_spool_dir() -> SpoolResult<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| {
        SpoolError::invalid(
            "spool_dir_unavailable",
            "cannot locate home directory; pass --spool-dir explicitly",
        )
    })?;
    Ok(home.join(".local/share/agmi/spool"))
}

pub fn expand_spool_dir(raw: &Path) -> SpoolResult<PathBuf> {
    if let Some(s) = raw.to_str()
        && let Some(rest) = s.strip_prefix("~/")
    {
        let home = dirs::home_dir().ok_or_else(|| {
            SpoolError::invalid(
                "spool_dir_unavailable",
                "cannot expand '~' without HOME; pass an absolute path",
            )
        })?;
        return Ok(home.join(rest));
    }
    std::path::absolute(raw)
        .map_err(|e| SpoolError::invalid("spool_dir_invalid", format!("invalid spool path: {e}")))
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
