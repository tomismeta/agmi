use crate::decision::update_policy as policy;
use crate::fs_util::Sha256;
use crate::{doctor, installer, lifecycle};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use reqwest::{Client, Url};
use semver::Version;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    path::{Component, Path},
    process::Stdio,
    time::Duration,
};
use tokio::io::AsyncReadExt;

pub(crate) mod advisory;

const API: &str = "https://api.github.com/repos/tomismeta/agmi";
const DOWNLOAD: &str = "https://github.com/tomismeta/agmi/releases/download";
const METADATA_LIMIT: usize = 2 * 1024 * 1024;
const TEXT_LIMIT: usize = 64 * 1024;
const SIG_LIMIT: usize = 512;
const SIG_HEADER: &[u8] = b"agmi-ed25519-v1\n";
const RELEASE_KEYS: &[[u8; 32]] = &[[
    0xd3, 0xf9, 0xa8, 0xc1, 0xbf, 0x36, 0x41, 0xcc, 0x92, 0x48, 0xa2, 0x1d, 0x14, 0x47, 0x33, 0x1d,
    0xb9, 0x4b, 0x1e, 0x9d, 0x51, 0xcd, 0xff, 0x5e, 0xf9, 0xd5, 0x96, 0x8e, 0xf5, 0x51, 0xb4, 0x6e,
]];
const ARCHIVE_LIMIT: usize = 128 * 1024 * 1024;
const EXPANDED_LIMIT: u64 = 256 * 1024 * 1024;
const CHILD_LIMIT: usize = doctor::DIAGNOSTIC_CHILD_LIMIT;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_RELEASE_KEYS: Vec<[u8; 32]>;
    pub(crate) static TEST_COMPATIBLE_TARGET: String;
}
const IDENTITY_FIELDS: &[&str] = &[
    "build_format",
    "package_version",
    "commit",
    "source_dirty",
    "target",
    "profile",
    "journal_schema",
    "stop_timeout",
    "update_protocol",
    "unit_agmi_service_sha256",
    "unit_agmi_health_service_sha256",
    "unit_agmi_health_timer_sha256",
    "adapter_hermes_sha256",
    "adapter_openclaw_sha256",
];

#[derive(Default)]
pub struct Options<'a> {
    pub release: Option<&'a str>,
    pub binary: Option<&'a Path>,
    pub sha256: Option<&'a str>,
    pub check: bool,
    pub dry_run: bool,
    pub repair: bool,
    pub stopped: bool,
    pub migration_only: bool,
    pub migrate: bool,
    pub proposal: Option<&'a Value>,
    pub expected_token: Option<&'a str>,
    pub accept_risk_change: Option<&'a str>,
    /// Internal incoming-installer fence; not a release-selection override.
    pub expected_release: Option<&'a str>,
    /// Optional bounded drain window in seconds to wait for active AnswerLoop runs before stopping.
    pub drain_seconds: Option<u64>,
    /// Bypass the active AnswerLoop drain guard and interrupt immediately.
    pub force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub expected_token: String,
    pub accept_risk_change: Option<String>,
}

pub fn read_approval(path: &Path) -> Result<Approval> {
    let invalid = || failure("update_invalid_arguments");
    let bytes = crate::fs_util::read_bounded_regular(path, 1024, true).map_err(|_| invalid())?;
    let approval: Approval = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    ensure!(
        approval
            .expected_token
            .strip_prefix("agmi.atomic-migration.v1:")
            .is_some_and(|hash| hex(hash, 64))
            && approval
                .accept_risk_change
                .as_ref()
                .is_none_or(|risk| risk == &approval.expected_token),
        invalid()
    );
    Ok(approval)
}

enum ActiveRunsProbe {
    Absent,
    SkipForHandoff,
    Loaded {
        state_dir: std::path::PathBuf,
        active: bool,
        active_info: Option<crate::store::answerloop::ActiveAnswerLoopSummary>,
    },
}

fn drain_unavailable(message: &'static str) -> anyhow::Error {
    lifecycle::LifecycleError {
        code: "update_drain_check_unavailable",
        message,
    }
    .into()
}

#[cfg(test)]
fn probe_active_answerloop_runs(
    config_path: &Path,
    probe_deadline: tokio::time::Instant,
) -> Result<ActiveRunsProbe> {
    probe_active_answerloop_runs_with_handoff(config_path, probe_deadline, false)
}

fn probe_active_answerloop_runs_with_handoff(
    config_path: &Path,
    probe_deadline: tokio::time::Instant,
    allow_pinned_handoff: bool,
) -> Result<ActiveRunsProbe> {
    if !config_path
        .try_exists()
        .map_err(|_| drain_unavailable("Could not inspect configuration path for active AnswerLoop runs. Pass --force to override."))?
    {
        return Ok(ActiveRunsProbe::Absent);
    }
    let remaining_budget = || -> Result<Duration> {
        probe_deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
            .map(|d| d.min(Duration::from_secs(5)))
            .ok_or_else(|| {
                drain_unavailable(
                    "Timed out verifying whether an AnswerLoop run is active before updating. Inspect host state or pass --force to override.",
                )
            })
    };
    let config = if allow_pinned_handoff {
        // Pinned recovery routes to the retained target before strict source-data parsing:
        // inspect `control.version` first so newer journals (> CURRENT_JOURNAL_FORMAT, even
        // with future TOML keys) hand off cleanly without requiring `--force`, while current-
        // format journals (including `MarkerOnly` configs) are still parsed and drained safely.
        match crate::store::migration::inspect_current_format_config_for_handoff_with_timeout(
            config_path,
            remaining_budget()?,
        ) {
            Ok(Some(config)) => config,
            Ok(None) => return Ok(ActiveRunsProbe::SkipForHandoff),
            Err(_) => {
                return Err(drain_unavailable(
                    "Could not verify whether an AnswerLoop run is active (configuration or journal unreadable). Inspect host state or pass --force to override.",
                ));
            }
        }
    } else {
        // Use the format-aware upgrade inspector with the shared probe deadline so verified
        // pre-AnswerLoop journals (e.g. format-4 upgrades) never fail closed before conversion,
        // `MarkerOnly` current-format configs parse cleanly without `Config::load_metadata`,
        // and corrupt, hybrid, or contradictory journals (including stray `loop_active` rows)
        // fail closed within the caller's bounded timeout.
        let (inspected, config) = crate::store::migration::inspect_upgrade_with_config_timeout(
            config_path,
            remaining_budget()?,
        )
        .map_err(|_| {
            drain_unavailable(
                "Could not verify whether an AnswerLoop run is active (configuration or journal unreadable). Inspect host state or pass --force to override.",
            )
        })?;
        let Some(format) = inspected.journal_format else {
            return Ok(ActiveRunsProbe::Loaded {
                state_dir: inspected.state_dir,
                active: false,
                active_info: None,
            });
        };
        if format < crate::journal::CURRENT_JOURNAL_FORMAT {
            return Ok(ActiveRunsProbe::Loaded {
                state_dir: inspected.state_dir,
                active: false,
                active_info: None,
            });
        }
        config
    };
    let state_dir = config.state_dir.clone();
    // Synchronize with the Answer lane admission gate (nonblocking) before checking SQLite:
    // because new AnswerLoop run admission holds this gate across both checking `.update-drain.lock`
    // and committing `loop_active`, acquiring it after taking the shared drain lock closes the
    // TOCTOU window completely without holding any lock across sleeps.
    // Once inspection positively confirmed a current-format journal, missing lane control
    // or disappearing journal fails closed.
    let _answer_gate = match crate::store::LaneAdmissionGuard::try_acquire_with_timeout(
        &config,
        crate::capability::LaneId::Answer,
        remaining_budget()?.min(Duration::from_millis(250)),
    ) {
        Ok(gate) => gate,
        Err(err)
            if err.chain().any(|cause| {
                matches!(
                    cause.downcast_ref::<crate::store::LaneControlError>(),
                    Some(crate::store::LaneControlError::Busy)
                )
            }) =>
        {
            return Ok(ActiveRunsProbe::Loaded {
                state_dir,
                active: true,
                active_info: None,
            });
        }
        Err(_) => {
            return Err(drain_unavailable(
                "Could not synchronize with the Answer admission gate to check active runs. Inspect host state or pass --force to override.",
            ));
        }
    };
    let Some(store) = crate::store::Store::read_only_with_timeout(&config, remaining_budget()?)
        .map_err(|_| {
            drain_unavailable(
                "Could not verify whether an AnswerLoop run is active (journal unreadable). Inspect host state or pass --force to override.",
            )
        })?
    else {
        return Err(drain_unavailable(
            "Journal disappeared while checking active AnswerLoop runs. Inspect host state or pass --force to override.",
        ));
    };
    let active_info = store.active_answerloop_operation_summary().map_err(|_| {
        drain_unavailable(
            "Could not verify whether an AnswerLoop run is active (journal query failed). Inspect host state or pass --force to override.",
        )
    })?;
    Ok(ActiveRunsProbe::Loaded {
        state_dir,
        active: active_info.is_some(),
        active_info,
    })
}

async fn drain_before_update(
    config_path: &Path,
    options: &Options<'_>,
) -> Result<(Option<lifecycle::UpdateDrainFence>, Option<u64>)> {
    drain_before_update_with_handoff(config_path, options, false).await
}

async fn drain_before_update_with_handoff(
    config_path: &Path,
    options: &Options<'_>,
    allow_pinned_handoff: bool,
) -> Result<(Option<lifecycle::UpdateDrainFence>, Option<u64>)> {
    if options.dry_run || options.check || options.migration_only || options.force {
        return Ok((None, options.drain_seconds));
    }
    let wait_secs = options.drain_seconds.unwrap_or(0);
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_secs(wait_secs);
    let probe_deadline = if wait_secs == 0 {
        started + Duration::from_secs(2)
    } else {
        deadline
    };
    let (state_dir, mut active, mut active_info) = match probe_active_answerloop_runs_with_handoff(
        config_path,
        probe_deadline,
        allow_pinned_handoff,
    )? {
        ActiveRunsProbe::Absent => return Ok((None, Some(0))),
        ActiveRunsProbe::SkipForHandoff => return Ok((None, options.drain_seconds)),
        ActiveRunsProbe::Loaded {
            state_dir,
            active,
            active_info,
        } => (state_dir, active, active_info),
    };
    // Acquire kernel-enforced shared drain lock BEFORE re-checking SQLite; new AnswerLoop
    // runs check the lock inside their commit transaction under `LaneAdmissionGuard(Answer)`.
    let fence = lifecycle::acquire_update_drain_fence(&state_dir).map_err(|_| {
        drain_unavailable(
            "Could not acquire update drain lock in state_dir. Inspect host permissions or pass --force to override.",
        )
    })?;
    if !active
        && let ActiveRunsProbe::Loaded {
            active: recheck,
            active_info: recheck_info,
            ..
        } = probe_active_answerloop_runs_with_handoff(
            config_path,
            probe_deadline,
            allow_pinned_handoff,
        )?
    {
        active = recheck;
        active_info = recheck_info;
    }
    let remaining_secs = || {
        deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_secs()
    };
    if !active {
        return Ok((fence, options.drain_seconds.map(|_| remaining_secs())));
    }
    let mut active_info_verified_current = active_info.is_some();
    if wait_secs > 0 {
        while active && tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_millis(500))).await;
            let probe_budget =
                deadline.max(tokio::time::Instant::now() + Duration::from_millis(250));
            match probe_active_answerloop_runs_with_handoff(
                config_path,
                probe_budget,
                allow_pinned_handoff,
            ) {
                Ok(ActiveRunsProbe::Absent | ActiveRunsProbe::SkipForHandoff) => {
                    active = false;
                    active_info = None;
                    active_info_verified_current = true;
                }
                Ok(ActiveRunsProbe::Loaded {
                    active: next_active,
                    active_info: next_info,
                    ..
                }) => {
                    active = next_active;
                    if !next_active {
                        active_info = None;
                        active_info_verified_current = true;
                    } else if next_info.is_some() {
                        active_info = next_info;
                        active_info_verified_current = true;
                    } else {
                        active_info_verified_current = false;
                    }
                }
                Err(err) => {
                    if tokio::time::Instant::now() >= deadline {
                        active_info_verified_current = false;
                        break;
                    }
                    return Err(err);
                }
            }
        }
        if !active {
            return Ok((fence, Some(remaining_secs())));
        }
    }
    drop(fence);
    Err(lifecycle::update_deferred_error_with_certainty(
        active_info,
        active_info_verified_current,
    ))
}

fn append_drain_arguments(
    options: &Options<'_>,
    remaining_drain: Option<u64>,
    arguments: &mut Vec<String>,
) {
    if options.dry_run {
        return;
    }
    if options.force {
        arguments.push("--force".into());
    } else if let Some(rem) = remaining_drain {
        arguments.extend(["--drain-seconds".into(), rem.to_string()]);
    }
}

fn failure(code: &'static str) -> anyhow::Error {
    let message = match code {
        "update_signature_missing" => {
            "Published release signature (SHA256SUMS.sig) is missing. No unverified release is trusted or activated."
        }
        "update_signature_invalid" => {
            "Published release signature failed Ed25519 verification against pinned release keys. No unverified release is trusted or activated."
        }
        "update_trust_unavailable" => {
            "No pinned release signing keys are configured in this build. Network release discovery is disabled; use explicit verified local selection if needed."
        }
        "update_version_conflict" => {
            "Published stable release matches the installed version with a different commit or digest. Online same-version replacement is refused."
        }
        "update_source_throttled" => {
            "Release source rate-limited or temporarily throttled the request. Wait before retrying; no release was activated."
        }
        _ => {
            "Update could not safely complete. Inspect the update outcome; no unverified release is activated."
        }
    };
    lifecycle::LifecycleError { code, message }.into()
}

fn map_source_failure(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<advisory::SourceFailure>().is_some() {
        failure("update_source_throttled")
    } else {
        error
    }
}

fn with_active_release_keys<R>(f: impl FnOnce(&[[u8; 32]]) -> R) -> R {
    #[cfg(test)]
    {
        let mut f = Some(f);
        if let Ok(result) = TEST_RELEASE_KEYS.try_with(|keys| {
            let f = f.take().unwrap();
            f(keys.as_slice())
        }) {
            return result;
        }
        let f = f.take().unwrap();
        f(RELEASE_KEYS)
    }
    #[cfg(not(test))]
    f(RELEASE_KEYS)
}

fn release_key_id(key: &[u8; 32]) -> [u8; 32] {
    let digest = Sha256::digest(key);
    let mut id = [0u8; 32];
    id.copy_from_slice(&digest);
    id
}

fn release_key_namespace(keys: &[[u8; 32]]) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    let mut unique: Vec<[u8; 32]> = keys.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut hasher = Sha256::new();
    for key in &unique {
        hasher.update(key);
    }
    Some(format!("signed1:{:x}:", hasher.finalize()))
}

pub(crate) fn active_release_key_namespace() -> Option<String> {
    with_active_release_keys(release_key_namespace)
}

#[doc(hidden)]
pub fn pinned_release_key_count() -> usize {
    RELEASE_KEYS.len()
}

fn trust_ready_for_network() -> Result<()> {
    #[cfg(test)]
    if advisory::has_test_transport() {
        return Ok(());
    }
    with_active_release_keys(|keys| {
        ensure!(!keys.is_empty(), failure("update_trust_unavailable"));
        Ok(())
    })
}

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_lower_hex_nibble(bytes[idx * 2])?;
        let lo = decode_lower_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

struct SignatureRow {
    key_id: [u8; 32],
    signature: [u8; 64],
}

fn parse_signature_row(bytes: &[u8]) -> Option<SignatureRow> {
    if bytes.len() != 194 || bytes[64] != b' ' || bytes[193] != b'\n' {
        return None;
    }
    let key_id = decode_lower_hex::<32>(&bytes[..64])?;
    let signature = decode_lower_hex::<64>(&bytes[65..193])?;
    Some(SignatureRow { key_id, signature })
}

fn parse_signature_envelope(envelope: &[u8]) -> Result<([SignatureRow; 2], usize)> {
    ensure!(
        !envelope.is_empty() && envelope.len() <= SIG_LIMIT && envelope.is_ascii(),
        failure("update_signature_invalid")
    );
    let body = envelope
        .strip_prefix(SIG_HEADER)
        .ok_or_else(|| failure("update_signature_invalid"))?;
    let (first, second) = match body.len() {
        194 => (body, None),
        388 => (&body[..194], Some(&body[194..])),
        _ => return Err(failure("update_signature_invalid")),
    };
    let row0 = parse_signature_row(first).ok_or_else(|| failure("update_signature_invalid"))?;
    if let Some(second) = second {
        let row1 =
            parse_signature_row(second).ok_or_else(|| failure("update_signature_invalid"))?;
        ensure!(
            row0.key_id < row1.key_id,
            failure("update_signature_invalid")
        );
        Ok(([row0, row1], 2))
    } else {
        Ok((
            [
                row0,
                SignatureRow {
                    key_id: [0; 32],
                    signature: [0; 64],
                },
            ],
            1,
        ))
    }
}

fn verify_sums_with_keys(sums: &[u8], envelope: &[u8], keys: &[[u8; 32]]) -> Result<()> {
    ensure!(!keys.is_empty(), failure("update_trust_unavailable"));
    let (rows, count) = parse_signature_envelope(envelope)?;
    let mut verified = 0usize;
    for row in &rows[..count] {
        let mut known = false;
        for key in keys {
            if release_key_id(key) == row.key_id {
                known = true;
                UnparsedPublicKey::new(&ED25519, key)
                    .verify(sums, &row.signature)
                    .map_err(|_| failure("update_signature_invalid"))?;
            }
        }
        if known {
            verified += 1;
        }
    }
    ensure!(verified > 0, failure("update_signature_invalid"));
    Ok(())
}

fn verify_sums(sums: &[u8], envelope: &[u8]) -> Result<()> {
    with_active_release_keys(|keys| verify_sums_with_keys(sums, envelope, keys))
}

fn hex(value: &str, length: usize) -> bool {
    crate::fs_util::is_lower_hex(value, length)
}

fn fields(text: &str) -> Result<BTreeMap<&str, &str>> {
    ensure!(text.len() <= TEXT_LIMIT, "manifest too large");
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=').context("invalid manifest")?;
        ensure!(
            !key.is_empty() && !value.is_empty() && values.insert(key, value).is_none(),
            "duplicate manifest field"
        );
    }
    Ok(values)
}

#[derive(Clone, Debug)]
struct Identity {
    version: Version,
    commit: String,
    dirty: bool,
    target: String,
    digest: String,
    update_protocol: u64,
}
impl Identity {
    fn parse(text: &str, published: bool) -> Result<Self> {
        let map = fields(text)?;
        let get = |key| map.get(key).copied().context("missing identity field");
        ensure!(get("build_format")? == "1", "unsupported build format");
        let journal = get("journal_schema")?;
        let journal_format = journal.parse::<u32>()?;
        ensure!(
            journal_format > 0
                && journal.bytes().all(|byte| byte.is_ascii_digit())
                && get("stop_timeout")? == "infinity",
            "incompatible release policy"
        );
        let version = Version::parse(get("package_version")?)?;
        let commit = get("commit")?;
        let digest = get("binary_sha256")?;
        ensure!(hex(commit, 40) && hex(digest, 64), "invalid build identity");
        let dirty = match get("source_dirty")? {
            "clean" => false,
            "dirty" => true,
            _ => anyhow::bail!("unknown source identity"),
        };
        if published {
            ensure!(
                !dirty
                    && version.pre.is_empty()
                    && version.build.is_empty()
                    && get("profile")? == "release",
                "not a stable publisher build"
            );
            for key in IDENTITY_FIELDS
                .iter()
                .filter(|key| key.ends_with("_sha256"))
            {
                ensure!(hex(get(key)?, 64), "invalid embedded checksum");
            }
        }
        Ok(Self {
            version,
            commit: commit.into(),
            dirty,
            target: get("target")?.into(),
            digest: digest.into(),
            update_protocol: map.get("update_protocol").copied().unwrap_or("0").parse()?,
        })
    }
    fn report(&self) -> Value {
        json!({"version":self.version.to_string(),"commit":self.commit,"source_dirty":if self.dirty {"dirty"} else {"clean"},"target":self.target,"binary_sha256":self.digest,"update_protocol":self.update_protocol})
    }
}

fn probe(current: &Identity, published: &Identity) -> policy::Probe {
    let version = match published.version.cmp_precedence(&current.version) {
        std::cmp::Ordering::Less => policy::Version::Older,
        std::cmp::Ordering::Equal => policy::Version::Equal,
        std::cmp::Ordering::Greater => policy::Version::Newer,
    };
    policy::Probe {
        protocol: published.update_protocol,
        version,
        same_digest: current.digest == published.digest,
        dirty: current.dirty,
        prerelease: !current.version.pre.is_empty(),
        metadata: !current.version.build.is_empty(),
        same_commit: current.commit == published.commit,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrderOutcome {
    Current(&'static str),
    Refused(&'static str),
    Available,
}

fn map_order(order: policy::Order) -> OrderOutcome {
    match order {
        policy::Order::Unsupported => {
            OrderOutcome::Refused("published_installer_protocol_unsupported")
        }
        policy::Order::Identical => OrderOutcome::Current("published_binary_already_installed"),
        policy::Order::InstalledNewer => OrderOutcome::Current("installed_version_newer"),
        policy::Order::Dirty => OrderOutcome::Refused("installed_dirty_build_preserved"),
        policy::Order::Unreleased => OrderOutcome::Refused("installed_unreleased_build_preserved"),
        policy::Order::Rebuilt => OrderOutcome::Refused("same_commit_different_build_preserved"),
        policy::Order::VersionConflict => OrderOutcome::Refused("update_version_conflict"),
        policy::Order::BadBinding => OrderOutcome::Refused("update_ordering_unverified"),
        policy::Order::Unverified => OrderOutcome::Refused("commit_ordering_unverified"),
        policy::Order::InstalledAhead => OrderOutcome::Current("installed_commit_newer"),
        policy::Order::Available => OrderOutcome::Available,
        policy::Order::Compare => OrderOutcome::Refused("commit_ordering_unverified"),
    }
}

enum PublicationDecision {
    TargetIncompatible,
    CurrentUnavailable,
    Current(&'static str),
    Refused(&'static str),
    Available,
}

fn target_compatible(target: &str) -> bool {
    #[cfg(test)]
    if let Ok(allowed) = TEST_COMPATIBLE_TARGET.try_with(|t| t == target) {
        return allowed;
    }
    cfg!(all(target_os = "linux", target_arch = "x86_64")) && target == "x86_64-unknown-linux-musl"
        || cfg!(all(target_os = "linux", target_arch = "aarch64"))
            && target == "aarch64-unknown-linux-musl"
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
    assets: Vec<Asset>,
}
struct Publication {
    release: Release,
    published: Identity,
    build_info: String,
    archive_name: String,
    archive_sha256: String,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    browser_download_url: String,
    state: String,
}
impl Release {
    fn version(&self) -> Result<Version> {
        ensure!(
            !self.draft && !self.prerelease && self.published_at.is_some(),
            "release is not published stable"
        );
        let version = Version::parse(
            self.tag_name
                .strip_prefix('v')
                .context("invalid stable tag")?,
        )?;
        ensure!(
            version.pre.is_empty()
                && version.build.is_empty()
                && self.tag_name == format!("v{version}"),
            "noncanonical stable tag"
        );
        Ok(version)
    }
    fn asset(&self, name: &str, limit: usize) -> Result<&Asset> {
        let mut found = self.assets.iter().filter(|asset| asset.name == name);
        let asset = found.next().context("release asset unavailable")?;
        ensure!(
            found.next().is_none()
                && asset.state == "uploaded"
                && asset.size > 0
                && asset.size <= limit as u64,
            "invalid release asset"
        );
        ensure!(
            asset.browser_download_url == format!("{DOWNLOAD}/{}/{name}", self.tag_name),
            "untrusted asset origin"
        );
        Ok(asset)
    }
}

fn secure(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.fragment().is_none()
}
fn asset_redirect(url: &Url) -> bool {
    let valid_path = url.path().starts_with("/github-production-release-asset/")
        || url
            .path()
            .strip_prefix("/github-production-release-asset-")
            .is_some_and(|rest| {
                rest.split_once('/').is_some_and(|(id, _)| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit())
                })
            });
    secure(url)
        && matches!(
            url.host_str(),
            Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
        )
        && valid_path
}
fn client() -> Result<Client> {
    crate::net::client(crate::net::ClientKind::Release)
        .map_err(|_| failure("update_transport_unavailable"))
}

async fn response(client: &Client, initial: &str, asset: bool) -> Result<reqwest::Response> {
    let mut url = Url::parse(initial).map_err(|_| failure("update_origin_refused"))?;
    ensure!(secure(&url), failure("update_origin_refused"));
    if asset {
        ensure!(
            initial.starts_with(&format!("{DOWNLOAD}/")) && url.query().is_none(),
            failure("update_origin_refused")
        );
    } else {
        ensure!(
            initial.starts_with(&format!("{API}/")) && url.query().is_none(),
            failure("update_origin_refused")
        );
    }
    // Bind archive vs metadata policy to the validated initial asset URL so
    // opaque CDN redirect paths cannot flip Content-Encoding enforcement.
    let is_archive_asset =
        asset && (url.path().ends_with(".tar.gz") || url.path().ends_with(".crate"));
    for redirects in 0..=3 {
        advisory::request_guard()?;
        let response = client
            .get(url.clone())
            .header(
                "Accept",
                if asset {
                    "application/octet-stream"
                } else {
                    "application/vnd.github+json"
                },
            )
            .send()
            .await
            .map_err(|_| failure("update_network_unavailable"))?;
        if response.status().is_redirection() {
            ensure!(asset && redirects < 3, failure("update_redirect_refused"));
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| failure("update_redirect_refused"))?;
            let next = url
                .join(location)
                .map_err(|_| failure("update_redirect_refused"))?;
            ensure!(asset_redirect(&next), failure("update_redirect_refused"));
            url = next;
            continue;
        }
        if let Some(failure) = advisory::source_failure_with_headers(
            response.status().as_u16(),
            response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            response
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok()),
            response
                .headers()
                .get("x-ratelimit-reset")
                .and_then(|v| v.to_str().ok()),
        ) {
            return Err(failure.into());
        }
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            failure("update_network_unavailable")
        );
        // Reject compressed HTTP Content-Encoding on JSON API / text metadata responses.
        // Release archive bytes (.tar.gz / .crate) are verified end-to-end by SHA-256 + Ed25519.
        ensure!(
            is_archive_asset || crate::net::content_encoding_is_identity(response.headers()),
            failure("update_metadata_invalid")
        );
        return Ok(response);
    }
    Err(failure("update_redirect_refused"))
}

async fn fetch(
    client: &Client,
    url: &str,
    asset: bool,
    limit: usize,
    expected_size: Option<u64>,
) -> Result<Vec<u8>> {
    advisory::request_guard()?;
    #[cfg(test)]
    if let Some(result) = advisory::test_request().await {
        return result;
    }
    #[cfg(test)]
    if let Ok(Some((status, retry_after))) =
        advisory::TEST_TRANSPORT_STATUS.try_with(|statuses| statuses.get(url).cloned())
    {
        if let Some(err) = advisory::source_failure(status, retry_after.as_deref()) {
            return Err(err.into());
        }
        return Err(failure("update_network_unavailable"));
    }
    #[cfg(test)]
    if let Ok(result) = advisory::TEST_TRANSPORT.try_with(|responses| {
        responses
            .get(url)
            .cloned()
            .ok_or_else(|| failure("unexpected_test_request"))
    }) {
        let bytes = result?;
        ensure!(
            bytes.len() <= limit && expected_size.is_none_or(|n| n == bytes.len() as u64),
            failure("update_download_size_invalid")
        );
        return Ok(bytes);
    }
    let mut response = response(client, url, asset).await?;
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= limit as u64
                && expected_size.is_none_or(|expected| expected == size)),
        failure("update_download_size_invalid")
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| failure("update_download_failed"))?
    {
        ensure!(
            chunk.len() <= limit.saturating_sub(bytes.len()),
            failure("update_download_size_invalid")
        );
        bytes.extend_from_slice(&chunk);
    }
    ensure!(
        expected_size.is_none_or(|expected| expected == bytes.len() as u64),
        failure("update_download_size_invalid")
    );
    Ok(bytes)
}
struct SignedSums {
    build_info_sha256: String,
    target: String,
    archive_name: String,
    archive_sha256: String,
    sources_name: String,
    crate_name: String,
}

fn parse_sums_line(line: &str) -> Result<(&str, &str)> {
    ensure!(line.len() >= 67, failure("update_metadata_invalid"));
    let hash = &line[..64];
    let separator = &line[64..66];
    let filename = &line[66..];
    ensure!(
        hex(hash, 64)
            && separator == "  "
            && !filename.is_empty()
            && !filename.contains('/')
            && !filename.contains('\\')
            && !filename
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control()),
        failure("update_metadata_invalid")
    );
    Ok((hash, filename))
}

fn parse_signed_sums(bytes: &[u8], version: &Version) -> Result<SignedSums> {
    ensure!(
        version.pre.is_empty()
            && version.build.is_empty()
            && !bytes.is_empty()
            && bytes.len() <= TEXT_LIMIT
            && bytes.is_ascii()
            && bytes.last() == Some(&b'\n')
            && !bytes.contains(&b'\r')
            && !bytes.contains(&0),
        failure("update_metadata_invalid")
    );
    let body = std::str::from_utf8(&bytes[..bytes.len() - 1])
        .map_err(|_| failure("update_metadata_invalid"))?;
    let mut lines = body.split('\n');
    let line0 = lines
        .next()
        .ok_or_else(|| failure("update_metadata_invalid"))?;
    let line1 = lines
        .next()
        .ok_or_else(|| failure("update_metadata_invalid"))?;
    let line2 = lines
        .next()
        .ok_or_else(|| failure("update_metadata_invalid"))?;
    let line3 = lines
        .next()
        .ok_or_else(|| failure("update_metadata_invalid"))?;
    ensure!(lines.next().is_none(), failure("update_metadata_invalid"));
    let (build_info_sha256, name0) = parse_sums_line(line0)?;
    let (archive_sha256, name1) = parse_sums_line(line1)?;
    let (_, name2) = parse_sums_line(line2)?;
    let (_, name3) = parse_sums_line(line3)?;
    let archive_prefix = format!("agmi-v{version}-");
    let target = name1
        .strip_prefix(&archive_prefix)
        .and_then(|rest| rest.strip_suffix(".tar.gz"))
        .filter(|target| {
            !target.is_empty()
                && target
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
        .ok_or_else(|| failure("update_metadata_invalid"))?;
    let expected_sources = format!("agmi-{version}-third-party-sources.tar.gz");
    let expected_crate = format!("agmi-{version}.crate");
    ensure!(
        name0 == "BUILD-INFO.txt" && name2 == expected_sources && name3 == expected_crate,
        failure("update_metadata_invalid")
    );
    Ok(SignedSums {
        build_info_sha256: build_info_sha256.to_owned(),
        target: target.to_owned(),
        archive_name: name1.to_owned(),
        archive_sha256: archive_sha256.to_owned(),
        sources_name: expected_sources,
        crate_name: expected_crate,
    })
}

fn verify(bytes: &[u8], expected: &str) -> Result<()> {
    ensure!(
        format!("{:x}", Sha256::digest(bytes)) == expected,
        failure("update_digest_mismatch")
    );
    Ok(())
}

fn parse_comparison(
    bytes: &[u8],
    current: &Identity,
    published: &Identity,
) -> Result<policy::Comparison> {
    let value = crate::protocol::decode_unique_object(bytes)
        .map_err(|_| failure("update_ordering_unverified"))?;
    let expected_url = format!("{API}/compare/{}...{}", current.commit, published.commit);
    let url_exact = value.get("url").and_then(Value::as_str) == Some(expected_url.as_str());
    let base_exact = value
        .get("base_commit")
        .and_then(|base| base.get("sha"))
        .and_then(Value::as_str)
        == Some(current.commit.as_str());
    let merge = match value
        .get("merge_base_commit")
        .and_then(|merge| merge.get("sha"))
        .and_then(Value::as_str)
    {
        Some(sha) if hex(sha, 40) => {
            if sha == current.commit {
                policy::Merge::Installed
            } else if sha == published.commit {
                policy::Merge::Published
            } else {
                policy::Merge::Other
            }
        }
        _ => policy::Merge::Invalid,
    };
    let status = match value.get("status").and_then(Value::as_str) {
        Some("ahead") => policy::Status::Ahead,
        Some("behind") => policy::Status::Behind,
        _ => policy::Status::Other,
    };
    Ok(policy::Comparison {
        url_exact,
        base_exact,
        status,
        merge,
        ahead_by: value.get("ahead_by").and_then(Value::as_u64),
        behind_by: value.get("behind_by").and_then(Value::as_u64),
    })
}

fn ancestry_result(
    bytes: &[u8],
    current: &Identity,
    published: &Identity,
) -> Result<policy::Order> {
    let cmp = parse_comparison(bytes, current, published)?;
    Ok(policy::order(probe(current, published), Some(cmp)))
}

async fn resolve_order(
    client: &Client,
    current: &Identity,
    published: &Identity,
    bounded: bool,
) -> Result<policy::Order> {
    let p = probe(current, published);
    let initial = policy::order(p, None);
    if initial != policy::Order::Compare {
        return Ok(initial);
    }
    let bytes = advisory::request_budget(
        bounded,
        fetch(
            client,
            &format!("{API}/compare/{}...{}", current.commit, published.commit),
            false,
            METADATA_LIMIT,
            None,
        ),
    )
    .await?;
    ancestry_result(&bytes, current, published)
}

async fn evaluate_publication(
    client: &Client,
    current: Option<&Identity>,
    publication: &Publication,
    bounded: bool,
) -> Result<PublicationDecision> {
    if !target_compatible(&publication.published.target) {
        return Ok(PublicationDecision::TargetIncompatible);
    }
    let Some(current) = current else {
        return Ok(PublicationDecision::CurrentUnavailable);
    };
    let decided = resolve_order(client, current, &publication.published, bounded).await?;
    Ok(match map_order(decided) {
        OrderOutcome::Current(reason) => PublicationDecision::Current(reason),
        OrderOutcome::Refused(reason) => PublicationDecision::Refused(reason),
        OrderOutcome::Available => PublicationDecision::Available,
    })
}

// Never unpack the archive. Only copy the single regular root binary into our
// private directory; validate all paths/types and bound the entire inflated stream.
fn extract(archive: File, binary: &Path, build_info: &str, expected: &str) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(decoder.take(EXPANDED_LIMIT + 1));
    let mut names = BTreeSet::new();
    let mut total = 0u64;
    let mut found_binary = false;
    let mut found_manifest = false;
    for entry in tar.entries()? {
        let mut entry = entry?;
        ensure!(names.len() < 4096, "too many archive entries");
        let path = entry.path()?.into_owned();
        ensure!(
            !path.as_os_str().is_empty()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                && names.insert(path.clone()),
            "unsafe or duplicate archive path"
        );
        ensure!(
            entry.header().entry_type().is_file() || entry.header().entry_type().is_dir(),
            "unsupported archive entry"
        );
        let size = entry.size();
        total = total.checked_add(size).context("archive size overflow")?;
        ensure!(total <= EXPANDED_LIMIT, "archive expansion too large");
        if path == Path::new("agmi") {
            ensure!(
                entry.header().entry_type().is_file() && size > 0 && size <= ARCHIVE_LIMIT as u64,
                "invalid executable entry"
            );
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(binary)?;
            let mut hash = Sha256::new();
            let mut buffer = [0u8; 65_536];
            loop {
                let count = entry.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                file.write_all(&buffer[..count])?;
            }
            file.sync_all()?;
            ensure!(
                format!("{:x}", hash.finalize()) == expected,
                "binary checksum mismatch"
            );
            found_binary = true;
        } else if path == Path::new("BUILD-INFO.txt") {
            ensure!(
                entry.header().entry_type().is_file() && size <= TEXT_LIMIT as u64,
                "invalid archive manifest"
            );
            let mut text = String::new();
            entry.read_to_string(&mut text)?;
            ensure!(text == build_info, "archive manifest differs");
            found_manifest = true;
        }
    }
    ensure!(found_binary && found_manifest, "missing release artifacts");
    // Finish the gzip stream to enforce its checksum, including after tar EOF.
    let mut limited = tar.into_inner();
    std::io::copy(&mut limited, &mut std::io::sink())?;
    ensure!(limited.limit() > 0, "archive expansion too large");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(binary, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

async fn bounded_pipe(
    mut pipe: impl tokio::io::AsyncRead + Unpin,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut bytes = Vec::new();
    let mut overflow = false;
    let mut buffer = [0u8; 8192];
    loop {
        let count = pipe.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        let retain = count.min(CHILD_LIMIT.saturating_sub(bytes.len()));
        bytes.extend_from_slice(&buffer[..retain]);
        overflow |= retain != count;
    }
    Ok((bytes, overflow))
}
async fn child(binary: &Path, args: &[&str], timeout: bool) -> Result<(bool, Vec<u8>)> {
    let mut child = tokio::process::Command::new(binary)
        .env_remove("AGMI_MANAGED_SERVICE")
        .env_remove("AGMI_PROFILE")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| failure("update_child_unavailable"))?;
    let stdout = child.stdout.take().context("missing child stdout")?;
    let stderr = child.stderr.take().context("missing child stderr")?;
    let capture = async {
        let (status, out, err) =
            tokio::join!(child.wait(), bounded_pipe(stdout), bounded_pipe(stderr));
        let status = status.map_err(|_| failure("update_child_failed"))?;
        let (out, overflow) = out.map_err(|_| failure("update_child_failed"))?;
        let (_, error_overflow) = err.map_err(|_| failure("update_child_failed"))?;
        ensure!(
            !overflow && !error_overflow,
            failure("update_child_output_invalid")
        );
        Ok((status.success(), out))
    };
    if timeout {
        tokio::time::timeout(Duration::from_secs(30), capture)
            .await
            .map_err(|_| failure("update_child_timeout"))?
    } else {
        // Existing repair owns graceful infinite stop/restoration. Do not kill it
        // on a guessed deadline and strand the managed runtime mid-restoration.
        capture.await
    }
}
async fn embedded_identity(binary: &Path, published: &str) -> Result<()> {
    let (success, bytes) = child(binary, &["build-info", "--manifest"], true).await?;
    ensure!(success, failure("update_binary_identity_invalid"));
    let text =
        std::str::from_utf8(&bytes).map_err(|_| failure("update_binary_identity_invalid"))?;
    verify_embedded_identity(text, published)
}

fn verify_embedded_identity(text: &str, published: &str) -> Result<()> {
    let actual = fields(text).map_err(|_| failure("update_binary_identity_invalid"))?;
    let expected = fields(published).map_err(|_| failure("update_binary_identity_invalid"))?;
    ensure!(
        actual.len() == IDENTITY_FIELDS.len()
            && IDENTITY_FIELDS
                .iter()
                .all(|key| actual.contains_key(key) && actual.get(key) == expected.get(key)),
        failure("update_binary_identity_invalid")
    );
    Ok(())
}

fn report(options: &Options<'_>, source: &str) -> Value {
    let trust = if source == "github_latest_stable" {
        "Pinned Ed25519 release signature over canonical SHA256SUMS with GitHub HTTPS publisher origin and ancestry gate"
    } else {
        "Local operator-selected release or pinned pending transaction; not a signed network discovery"
    };
    json!({"success":true,"update":{"status":"not_started","reason":"not_started","source":source,
        "check":options.check,"dry_run":options.dry_run,"migrate":options.migrate,"repository":"tomismeta/agmi",
        "stopped":options.stopped,"migration_only":options.migration_only,
        "proposal_preparation":options.proposal.is_some() && options.expected_token.is_none(),
        "migration_intent":if options.check { "not_requested" }
            else if options.migration_only { "stopped_bootstrap_without_conversion" }
            else if options.migrate { "boot_disabled_maintenance_only_if_converting" }
            else { "ordinary_update" },
        "trust":trust},
        "repair":{"status":if options.repair && options.dry_run {"planned"} else if options.repair {"pending"} else {"not_requested"}},
        "compatibility":{"classification":"not_assessed","migration_required":false,"target_journal_format":null},
        "migration":{"phase":"unknown","participation_resumed":false},
        "readiness":null})
}
fn outcome(report: &mut Value, success: bool, status: &str, reason: &str) {
    report["success"] = json!(success);
    report["update"]["status"] = json!(status);
    report["update"]["reason"] = json!(reason);
    report["update"]["availability"] = json!(match status {
        "available" => "available",
        "current" | "updated" => "not_available",
        _ => "unknown",
    });
    if (!success || status == "cancelled") && report["repair"]["status"] == "pending" {
        report["repair"]["status"] = json!("not_run");
    }
}

fn installed() -> Result<(installer::InstalledIdentity, Identity)> {
    let current =
        installer::installed_identity().map_err(|_| failure("update_installation_unverified"))?;
    let identity = Identity::parse(&current.manifest, false)
        .map_err(|_| failure("update_installed_identity_invalid"))?;
    Ok((current, identity))
}

fn enum_member<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a str> {
    value.as_str().filter(|value| allowed.contains(value))
}

fn safe_enum(value: &Value, allowed: &[&str], fallback: &str) -> Value {
    json!(enum_member(value, allowed).unwrap_or(fallback))
}

fn diagnostic_reason(value: &Value) -> Option<&str> {
    enum_member(value, crate::health::vocabulary::DIAGNOSTIC_REASONS)
}

fn nonnegative(value: &Value) -> Option<i64> {
    value.as_i64().filter(|value| *value >= 0)
}

fn local_id(value: &Value) -> Option<i64> {
    value.as_i64().filter(|value| *value > 0)
}

fn safe_intervention(value: &Value) -> Value {
    let mut result = json!({
        "status":safe_enum(&value["status"], &["none_required", "automatic_recovery", "operator_required", "undetermined"], "undetermined"),
        "reason":diagnostic_reason(&value["reason"]).unwrap_or("activated_doctor_reason_unrecognized"),
        "next_action":safe_enum(&value["next_action"], crate::health::vocabulary::NEXT_ACTIONS, "inspect_local_evidence"),
        "evidence":"local_only"
    });
    for key in ["next_at", "observed_at"] {
        result[key] = json!(nonnegative(&value[key]));
    }
    for key in ["unattended", "evidence_fresh", "observation_fresh", "ready"] {
        result[key] = value[key].as_bool().map_or(Value::Null, Value::Bool);
    }
    if value["next_observation"].is_object() {
        result["next_observation"] = safe_observation(&value["next_observation"]);
    }
    if value["resolution"] == "polling_not_guaranteed" {
        result["resolution"] = value["resolution"].clone();
    }
    result
}

const STEP_STATES: &[&str] = &[
    "ready",
    "waiting_automatically",
    "needs_operator",
    "intentionally_inactive",
    "unknown",
];
const STEP_TARGETS: &[&str] = &[
    "discovery",
    "preparation",
    "reconciliation",
    "submission",
    "none",
];

fn safe_continuation(source: &Value) -> Value {
    let Some(state) = enum_member(&source["state"], STEP_STATES) else {
        return json!({"state":"unknown","target":null,"reason":null,"not_before":null,
            "operation_id":null,"condition":"unknown"});
    };
    json!({
        "state":state,
        "target":enum_member(&source["target"], STEP_TARGETS),
        "reason":diagnostic_reason(&source["reason"]),
        "not_before":nonnegative(&source["not_before"]),
        "operation_id":local_id(&source["operation_id"]),
        "condition":safe_enum(&source["condition"], &["fresh_work_required", "retry_eligibility",
            "poll_outcome_unknown", "admission_fenced", "none", "unknown"], "unknown"),
    })
}

fn safe_assessment(source: &Value) -> Value {
    let mut assessment = json!({
        "observed_at":nonnegative(&source["observed_at"]),
        "valid_until":nonnegative(&source["valid_until"]),
        "completeness":safe_enum(&source["completeness"],
            &["complete", "single_challenge", "bounded_partial", "partial", "expired", "stale", "unavailable", "unknown"], "unknown"),
        "observed_opportunities":source["observed_opportunities"].as_u64(),
        "eligible_candidates":source["eligible_candidates"].as_u64(),
        "locally_judgeable":source["locally_judgeable"].as_bool(),
        "locally_eligible":source["locally_eligible"].as_bool(),
        "exclusion_reason":enum_member(&source["exclusion_reason"], &["already_answered"]),
        "capped_work_proven":source["capped_work_proven"].as_bool(),
        "assessment_reason":diagnostic_reason(&source["assessment_reason"]),
    });
    if source["exclusions"].is_object() {
        let mut exclusions = serde_json::Map::new();
        for code in [
            "already_attempted",
            "already_settled",
            "configured_exclusion",
            "model_budget_exhausted",
            "assignment_read_backoff",
            "assignment_resource_restricted",
            "model_uncertain_retry_disabled",
            "model_uncertain_replacement_exhausted",
            "model_preparation_reserved",
            "model_retry_cooldown",
        ] {
            if let Some(count) = source["exclusions"][code].as_u64() {
                exclusions.insert(code.into(), json!(count));
            }
        }
        assessment["exclusions"] = Value::Object(exclusions);
    }
    assessment
}

fn safe_findings(source: &Value) -> Value {
    let Some(items) = source["items"].as_array() else {
        return Value::Null;
    };
    let projected: Vec<_> = items.iter().take(8).filter_map(|item| {
        let target = enum_member(&item["target"], STEP_TARGETS).or_else(||
            enum_member(&item["target"], &["lane", "current_inventory", "controller"]))?;
        let state = enum_member(&item["state"], STEP_STATES).or_else(||
            enum_member(&item["state"], &["blocked", "degraded", "healthy", "inactive", "exhausted", "fenced", "waiting"]))?;
        let mut finding = json!({"target":target,"state":state,"reason":diagnostic_reason(&item["reason"]),
            "operation_id":local_id(&item["operation_id"]),"count":item["count"].as_u64(),
            "http_status":item["http_status"].as_u64().filter(|status| (100..=599).contains(status)),
            "dependency":enum_member(&item["dependency"], &["model_attempt", "public_assignment_read",
                "lane_discovery", "job", "receipt", "identity"])});
        for key in ["observed_at", "valid_until", "not_before"] {
            finding[key] = json!(nonnegative(&item[key]));
        }
        Some(finding)
    }).collect();
    let truncated = projected.len() < items.len() || source["truncated"] != false;
    let mut result = json!({"truncated":truncated});
    result["items"] = Value::Array(projected);
    result
}

fn safe_background(source: &Value) -> Value {
    let mut result = json!({
        "count":source["count"].as_u64(),"bound_count":source["bound_count"].as_u64(),
        "unbound_count":source["unbound_count"].as_u64(),
        "required_for_participation":source["required_for_participation"].as_bool().filter(|flag| !*flag),
        "next_action":enum_member(&source["next_action"], &["none", "await_reconciliation", "inspect_operations"]),
        "next_at":nonnegative(&source["next_at"]),
    });
    for key in ["next_observation", "missing_observation"] {
        let row = &source[key];
        if row.is_object() {
            result[key] = safe_observation(row);
        }
    }
    result
}

fn safe_observation(row: &Value) -> Value {
    json!({
        "status":safe_enum(&row["status"], &["in_flight", "waiting", "eligible", "truncated",
            "unavailable", "dispatch_in_flight", "not_assessed", "no_safe_binding", "authentication_failed"], "unknown"),
        "owner":enum_member(&row["owner"], &["account", "answer", "judge", "mine"]),
        "purpose":enum_member(&row["purpose"], &["identity", "job", "receipt"]),
        "operation_id":local_id(&row["operation_id"]),
        "binding_revision":nonnegative(&row["binding_revision"]),
        "not_before":nonnegative(&row["not_before"]),
        "floor_kind":enum_member(&row["floor_kind"], &["operation_poll", "reconciliation_service",
            "historical_missing_binding", "server_restriction", "local_backoff", "retained_floor",
            "shared_restriction"]),
        "http_status":row["http_status"].as_u64().filter(|status| (100..=599).contains(status)),
        "scope":enum_member(&row["scope"], &["background", "current", "unassessed"]),
        "historical_cadence_qualified":row["historical_cadence_qualified"].as_bool(),
        "cadence_seconds":row["cadence_seconds"].as_u64(),
        "binding_age_seconds":row["binding_age_seconds"].as_u64(),
        "consecutive_404":row["consecutive_404"].as_u64(),
    })
}

// Do not relay opaque argv, paths, tokens, or child instructions. A known
// command is copied as-is; stripping arguments could change its target.
fn allowed_action_argv(argv: &Value, authorized: Option<bool>, inspection_only: bool) -> bool {
    let Some((program, args)) = argv.as_array().and_then(|args| args.split_first()) else {
        return false;
    };
    program == "agmi"
        && match args {
            [cmd] => match cmd.as_str() {
                Some("status" | "health" | "reads" | "doctor") => true,
                Some("resume" | "recover-model") => !inspection_only && authorized == Some(true),
                _ => false,
            },
            [cmd, arg] => match (cmd.as_str(), arg.as_str()) {
                (Some("operations"), Some("list"))
                | (Some("recover"), Some("triage"))
                | (Some("config"), Some("show" | "check"))
                | (Some("service"), Some("status")) => true,
                (Some("doctor"), Some("--repair")) => !inspection_only && authorized == Some(true),
                (Some("run" | "init" | "lane"), Some("--help")) => authorized == Some(false),
                _ => false,
            },
            [cmd, sub, arg] => {
                (cmd == "operations" && sub == "list" && arg == "--outstanding")
                    || (cmd == "recover" && sub == "authorize" && arg == "--help")
                    || (cmd == "lane"
                        && sub == "show"
                        && matches!(arg.as_str(), Some("answer" | "judge" | "mine")))
            }
            _ => false,
        }
}

fn safe_actions(source: &Value, inspection_only: bool) -> Value {
    let Some(actions) = source.as_array() else {
        return Value::Null;
    };
    Value::Array(actions.iter().take(8).filter_map(|row| {
        let kind = enum_member(&row["kind"], &["command", "instruction", "wait"])?;
        let authorized = row["authorization_required"].as_bool();
        let allowed = kind == "command" && allowed_action_argv(&row["argv"], authorized, inspection_only);
        if inspection_only && !(allowed && authorized == Some(false)) {
            return None;
        }
        let mut action = json!({
            "kind":kind,
            "disposition":if inspection_only { Some("inspect") } else {
                enum_member(&row["disposition"], &["inspect","wait","change_intent","repair"])
            },
            "authorization_required":authorized,
        });
        match kind {
            "command" if allowed => action["argv"] = row["argv"].clone(),
            "command" => action["unavailable_reason"] = json!("child_argv_not_allowlisted"),
            "wait" => {
                action["until"] = json!(nonnegative(&row["until"]));
                action["clock"] = json!(enum_member(&row["clock"], &["unix_seconds"]));
                action["evidence"] = json!(enum_member(&row["evidence"], &["reported_local_deadline_not_a_success_guarantee"]));
            }
            _ => action["unavailable_reason"] = json!("child_instruction_not_forwarded"),
        }
        Some(action)
    }).collect())
}

fn repair_counts(repairs: &Value) -> Option<[Option<u64>; doctor::REPAIR_ARRAYS.len()]> {
    let mut exact = [None; doctor::REPAIR_ARRAYS.len()];
    for (slot, key) in exact.iter_mut().zip(doctor::REPAIR_ARRAYS) {
        let count = repairs["counts"].get(key)?;
        if !count.is_null() {
            *slot = Some(count.as_u64()?);
        }
    }
    Some(exact)
}

fn repair_detail(row: &Value) -> Option<Value> {
    let reason = row["reason"].as_str().and_then(doctor::known_repair_reason);
    if row["kind"] == "identity"
        && row["classification"] == "legacy_identity_evidence_normalization"
    {
        return Some(
            json!({"kind":"identity","classification":"legacy_identity_evidence_normalization",
            "reason":reason.unwrap_or("unavailable")}),
        );
    }
    let id = row["operation_id"].as_i64().filter(|id| *id > 0)?;
    Some(json!({
        "operation_id":id,
        "retry_not_before":nonnegative(&row["retry_not_before"]),
        "kind":safe_enum(&row["kind"], &["answer", "judge", "mine"], "unknown"),
        "classification":safe_enum(&row["classification"],
            &["legacy_429_policy_refusal", "submit_429_pre_enqueue", "submit_503_halt_middleware"], "unavailable"),
        "reason":reason.unwrap_or("unavailable"),
    }))
}

fn repair_receipt(data: &Value) -> Value {
    const DETAIL_LIMIT: usize = 256;
    let repairs = &data["repairs"];
    let parsed_counts = repair_counts(repairs);
    let counts = parsed_counts.unwrap_or_default();
    let failure = repairs["failure"]
        .as_str()
        .and_then(doctor::known_repair_reason);
    // Success accounts for the entire frozen preview. A reported failure may
    // have stopped early, so its exact observed counts can be incomplete.
    let accounted = match counts {
        [Some(eligible), Some(_), Some(applied), Some(skipped)]
            if applied.checked_add(skipped) == Some(eligible)
                && repairs.get("execution").is_none_or(|execution| {
                    execution
                        == if eligible == 0 {
                            "not_needed"
                        } else {
                            "complete"
                        }
                }) =>
        {
            Some(if applied > 0 {
                "applied"
            } else if skipped > 0 {
                "skipped"
            } else {
                "no_eligible_repairs"
            })
        }
        _ => None,
    };
    let observed = if data["repair_requested"] == true {
        match (data["repair_outcome"].as_str(), repairs.get("failure")) {
            (Some("failed"), _) if failure.is_some() && parsed_counts.is_some() => Some("failed"),
            (Some(outcome), Some(Value::Null)) if accounted == Some(outcome) => accounted,
            _ => None,
        }
    } else {
        None
    };
    let restoration = &repairs["restoration"];
    let verified = restoration["verified"].as_bool();
    let mut receipt = json!({
        "status":observed.unwrap_or("unknown"),
        "outcome":observed.unwrap_or("unknown"),
        "receipt_status":if observed.is_some() {"complete"} else {"unavailable"},
        "preview":safe_enum(&repairs["preview"], &["complete","unavailable"], "unknown"),
        "execution_receipt_fits":repairs["execution_receipt_fits"].as_bool(),
        "execution":safe_enum(&repairs["execution"],
            &["not_requested","not_needed","not_started","complete","partial"], "unknown"),
        "restoration_verified":verified,
        "restoration":{
            "verified":verified,
            "runtime":safe_enum(&restoration["runtime"],
                &["unknown", "unchanged", "restored", "caller_managed", "stopped"], "unknown"),
            "manager_action":safe_enum(&restoration["manager_action"],
                &["none", "runtime_stop", "runtime_stop_attempted"], "unrecognized"),
            "prior_runtime":enum_member(&restoration["prior_runtime"], &["active","inactive","failed","unknown"]),
            "health_timer":enum_member(&restoration["health_timer"], &["unchanged","unverified"]),
            "enablement":enum_member(&restoration["enablement"], &["unchanged","unverified"]),
            "pause_state":enum_member(&restoration["pause_state"], &["unchanged"]),
            "reason":enum_member(&restoration["reason"], &["noncanonical_config","unsupported_host",
                "installation_absent","canonical_user_systemd","canonical_installation_unverified"]),
            "failure_code":enum_member(&restoration["failure_code"], &["none","preflight_failed","restoration_failed",
                "repair_runtime_unavailable","repair_runtime_stop_failed","repair_interrupted"]),
        },
        "evidence_limit":"Retained local evidence only; no new network verification was performed. Identity normalization retains legacy uncertainty and recorded rejection; it does not verify identity or repair credentials. Refusal response bodies were not retained. Legacy 429 repairs apply the developer's all-429 pre-enqueue refusal contract; hidden body contradictions cannot be ruled out.",
    });
    if receipt["status"] == "failed" {
        receipt["reason"] = json!(failure.expect("observed failure has a known code"));
    } else if observed.is_none() {
        receipt["reason"] = json!("update_doctor_report_invalid");
    }
    let mut truncated = repairs["details_truncated"] == true;
    for (key, count) in doctor::REPAIR_ARRAYS.into_iter().zip(counts) {
        receipt[format!("{key}_count")] = json!(count);
        let mut visible = 0;
        if let Some(rows) = repairs[key].as_array() {
            let projected: Vec<_> = rows
                .iter()
                .take(DETAIL_LIMIT)
                .filter_map(repair_detail)
                .collect();
            visible = projected.len();
            truncated |= visible < rows.len();
            receipt[key] = Value::Array(projected);
        }
        receipt["omitted"][key] = json!(count.and_then(|n| n.checked_sub(visible as u64)));
        truncated |= count.is_some_and(|count| count > visible as u64);
    }
    receipt["details_truncated"] = json!(if truncated {
        Some(true)
    } else if counts.iter().all(Option::is_some) {
        Some(false)
    } else {
        repairs["details_truncated"].as_bool()
    });
    receipt
}

// Only bounded structured readiness crosses the process boundary. In particular,
// child stderr, raw reports, diagnostic messages and arbitrary strings never do.
fn doctor_outcome(report: &mut Value, data: &Value, repair: bool, exited: bool) {
    let mut inspection_only = false;
    if repair {
        report["repair"] = repair_receipt(data);
        inspection_only = report["repair"]["receipt_status"] == "unavailable";
        if inspection_only || report["repair"]["status"] == "failed" {
            report["success"] = json!(false);
        }
    }
    let mut readiness = json!({"evidence":"local_only","source":"selected_executable"});
    for key in [
        "healthy",
        "attention_required",
        "operator_action_required",
        "initialized",
        "paused",
    ] {
        if let Some(value) = data[key].as_bool() {
            readiness[key] = json!(value);
        }
    }
    let decision = &data["operator_decision"];
    if let Some(action) = enum_member(
        &decision["action"],
        &["act", "review", "wait", "monitor", "none"],
    ) && let Some(scope) = enum_member(
        &decision["scope"],
        &[
            "controller",
            "account",
            "answer",
            "judge",
            "mine",
            "unknown",
        ],
    ) {
        readiness["operator_decision"] = json!({
            "action":action,"scope":scope,
            "reason":diagnostic_reason(&decision["reason"]).unwrap_or("activated_doctor_reason_unrecognized"),
            "next_at":nonnegative(&decision["next_at"])
        });
    }
    let identity = crate::health::hosted_identity(data);
    readiness["hosted_identity"] = identity.value();
    readiness["hosted_identity_verified"] = json!(identity.verified());
    // Older executables emitted only a boolean. Neither value proves a current
    // permit or rejection; translate it only at this subprocess boundary.
    if !data["hosted_identity"].is_object()
        && data["initialized"] != false
        && let Some(verified) = data["hosted_identity_verified"].as_bool()
    {
        readiness["hosted_identity"] = json!({"status":"legacy_unknown","rejection":null,
            "observed_at":null,"last_verified_at":null,"legacy_failure":!verified});
    }
    let legacy_identity =
        !data["hosted_identity"].is_object() && data["hosted_identity_verified"] == false;
    let legacy_root =
        legacy_identity && data["intervention"]["reason"] == "hosted_identity_unverified";
    let intervention = |value: &Value| {
        let mut bounded = safe_intervention(value);
        if legacy_identity && value["reason"] == "hosted_identity_unverified" {
            bounded["status"] = json!("undetermined");
            bounded["reason"] = json!("hosted_identity_legacy_unknown");
            bounded["next_action"] = json!("inspect_local_evidence");
            bounded["next_at"] = Value::Null;
            bounded["unattended"] = Value::Null;
        }
        bounded
    };
    if data["intervention"].is_object() {
        readiness["intervention"] = intervention(&data["intervention"]);
        if let Some(owner) = enum_member(
            &data["intervention"]["owner"],
            &["controller", "answer", "judge", "mine"],
        ) {
            readiness["intervention"]["owner"] = json!(owner);
        }
        let controller = &data["intervention"]["controller"];
        let mut projected = intervention(controller);
        projected["owner"] = safe_enum(
            &controller["owner"],
            &["managed", "foreground", "unknown"],
            "unknown",
        );
        projected["run_mode"] = safe_enum(
            &controller["run_mode"],
            &["continuous", "once", "unknown"],
            "unknown",
        );
        projected["state"] = safe_enum(
            &controller["state"],
            &["running", "stopped", "stale", "unknown"],
            "unknown",
        );
        if readiness["intervention"]["unattended"] == true
            && !(matches!(projected["owner"].as_str(), Some("managed" | "foreground"))
                && projected["run_mode"] == "continuous"
                && projected["state"] == "running"
                && projected["ready"] == true)
        {
            readiness["intervention"]["unattended"] = Value::Null;
        }
        readiness["intervention"]["controller"] = projected;
        for lane in ["answer", "judge", "mine"] {
            readiness["intervention"]["lanes"][lane] = safe_enum(
                &data["intervention"]["lanes"][lane],
                &[
                    "none_required",
                    "automatic_recovery",
                    "operator_required",
                    "undetermined",
                ],
                "undetermined",
            );
            let work = &data["work"][lane];
            let intent = &work["intent"];
            let admission = &work["admission"];
            let step = &work["automatic_step"];
            let modes = &["active", "read_only", "off"];
            readiness["work"][lane] = json!({
                "phase":safe_enum(&work["phase"], &["stopped", "blocked", "preparing", "prepared", "generating", "dispatching",
                    "awaiting_admission", "queued", "included_pending", "observing", "answered", "completed", "included",
                    "waiting", "read_only", "paused", "off"], "unknown"),
                "progress":safe_enum(&work["progress"], &["waiting", "blocked", "working", "idle", "complete"], "undetermined"),
                "intervention":intervention(&work["intervention"]),
                "intent":{
                    "requested_mode":enum_member(&intent["requested_mode"], modes),
                    "effective_mode":enum_member(&intent["effective_mode"], modes),
                    "paused":intent["paused"].as_bool(),
                    "configuration":safe_enum(&intent["configuration"], &["loaded","pending","rejected","unknown"], "unknown"),
                },
                "admission":{
                    "state":safe_enum(&admission["state"], &["not_fenced","fenced","not_applicable","unknown"], "unknown"),
                    "allowed":admission["allowed"].as_bool(),
                    "reason":diagnostic_reason(&admission["reason"]),
                    "not_before":nonnegative(&admission["not_before"]),
                },
                "assessment":safe_assessment(&work["assessment"]),
                "continuation":safe_continuation(&work["continuation"]),
                "automatic_step":if matches!(step["state"].as_str(), Some("ready" | "waiting_automatically")) {
                    safe_continuation(step)
                } else { Value::Null },
                "findings":safe_findings(&work["findings"]),
                "background_recovery":safe_background(&work["background_recovery"]),
                "next_actions":safe_actions(&work["next_actions"], inspection_only),
            });
            if legacy_identity
                && (work["intervention"]["reason"] == "hosted_identity_unverified"
                    || (legacy_root && !work["intervention"].is_object()))
            {
                readiness["intervention"]["lanes"][lane] =
                    readiness["work"][lane]["intervention"]["status"].clone();
            }
            // Removing an unproven legacy rejection must not hide an independently
            // reported operator requirement from another lane.
            if legacy_root
                && readiness["intervention"]["status"] != "operator_required"
                && readiness["work"][lane]["intervention"]["status"] == "operator_required"
            {
                for key in ["status", "reason", "next_action", "next_at"] {
                    readiness["intervention"][key] =
                        readiness["work"][lane]["intervention"][key].clone();
                }
                readiness["intervention"]["owner"] = json!(lane);
                readiness["intervention"]["unattended"] = json!(false);
            }
        }
    }
    readiness["next_actions"] = safe_actions(&data["next_actions"], inspection_only);
    report["readiness"] = readiness;
    // Doctor exits nonzero for unhealthy readiness too. That does not negate a
    // completed update/repair. A missing report, unlike unhealthy data, is failure.
    report["update"]["doctor_exit_success"] = json!(exited);
}
fn diagnostic_target_matches(report: &mut Value, target: Option<&str>, selected: &str) -> bool {
    if target.is_some_and(|target| selected != target) {
        outcome(
            report,
            false,
            "conflict",
            "update_diagnostic_target_changed",
        );
        return false;
    }
    true
}
fn qualify_diagnosis(
    report: &mut Value,
    before: &installer::InstalledIdentity,
    after: Option<&installer::InstalledIdentity>,
) {
    report["update"]["doctor_release"] = json!(before.release);
    if after.is_some_and(|after| after.release == before.release && after.digest == before.digest) {
        report["update"]["doctor_status"] = json!("complete");
        report["readiness"]["release"] = json!(before.release);
    } else {
        // Preserve completed repair effects, but never present stale health as
        // evidence about a different (or no longer verifiable) installation.
        report["update"]["doctor_status"] = json!("stale");
        report["readiness"] = Value::Null;
    }
}
async fn diagnose(
    report: &mut Value,
    repair: bool,
    target: Option<&str>,
    expected_selection: &(String, u64),
) {
    let mut repair_invoked = false;
    let result = async {
        if repair {
            crate::profile::ensure_selection_generation_unchanged(expected_selection)?;
        }
        let (current, _) = installed()?;
        ensure!(
            diagnostic_target_matches(report, target, &current.release),
            failure("update_diagnostic_target_changed")
        );
        let args = if repair {
            vec!["--json", "doctor", "--repair"]
        } else {
            vec!["--json", "doctor"]
        };
        repair_invoked = repair;
        let (exited, bytes) = child(&current.binary, &args, !repair).await?;
        let envelope: Value =
            serde_json::from_slice(&bytes).map_err(|_| failure("update_doctor_report_invalid"))?;
        ensure!(
            envelope["schema"] == "agmi.cli.v1"
                && envelope["type"] == "doctor"
                && envelope["data"].is_object()
                && envelope["data"]["healthy"].is_boolean(),
            failure("update_doctor_report_invalid")
        );
        doctor_outcome(report, &envelope["data"], repair, exited);
        let after = installed().ok();
        qualify_diagnosis(
            report,
            &current,
            after.as_ref().map(|(identity, _)| identity),
        );
        if let Some((after, _)) = after {
            diagnostic_target_matches(report, target, &after.release);
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if let Err(error) = result {
        report["update"]["doctor_status"] = json!("unavailable");
        if repair {
            report["success"] = json!(false);
            // Once the child could have run, loss of its receipt cannot establish
            // no effect, rollback, or that it is safe to repeat the repair.
            let may_have_run = repair_invoked
                && error
                    .downcast_ref::<lifecycle::LifecycleError>()
                    .is_none_or(|error| error.code != "update_child_unavailable");
            report["repair"] = json!({
                "status":if may_have_run {"unknown"} else {"not_run"},
                "reason":"activated_doctor_unavailable","receipt_status":"unavailable",
                "outcome":if may_have_run {"unknown"} else {"not_run"},
                "eligible_count":null,"ineligible_count":null,"applied_count":null,"skipped_count":null,
                "details_truncated":null,"restoration_verified":null,
            });
        }
    }
}

fn bounded_manager_unit(unit: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for key in [
        "unit",
        "load",
        "active",
        "substate",
        "unit_file_state",
        "loaded_release",
        "error",
    ] {
        if let Some(value) = unit.get(key)
            && (value.is_string() || value.is_null())
        {
            out.insert(key.to_owned(), value.clone());
        }
    }
    if let Some(pid) = unit.get("pid")
        && (pid.is_u64() || pid.is_null())
    {
        out.insert("pid".to_owned(), pid.clone());
    }
    Value::Object(out)
}

fn bounded_manager_snapshot(manager: &Value) -> Option<Value> {
    if !manager.is_object() {
        return None;
    }
    let installed_release = match manager.get("installed_release") {
        Some(Value::String(id)) if id.strip_prefix("r-").is_some_and(|digest| hex(digest, 64)) => {
            Value::String(id.clone())
        }
        _ => Value::Null,
    };
    let controller = manager
        .get("controller")
        .filter(|value| value.is_object())
        .map(bounded_manager_unit)?;
    let health_timer = manager
        .get("health_timer")
        .filter(|value| value.is_object())
        .map(bounded_manager_unit)?;
    let mut snapshot = json!({
        "installed_release": installed_release,
        "controller": controller,
        "health_timer": health_timer,
    });
    if let Some(probe) = manager
        .get("health_probe")
        .filter(|value| value.is_object())
    {
        let mut bounded = bounded_manager_unit(probe);
        if let Some(map) = bounded.as_object_mut() {
            if let Some(value) = probe.get("result")
                && (value.is_string() || value.is_null())
            {
                map.insert("result".to_owned(), value.clone());
            }
            if let Some(value) = probe.get("exit_code")
                && (value.is_i64() || value.is_null())
            {
                map.insert("exit_code".to_owned(), value.clone());
            }
        }
        snapshot["health_probe"] = bounded;
    }
    Some(snapshot)
}

fn installer_outcome(
    report: &mut Value,
    result: &Value,
    success: bool,
    dry_run: bool,
    private_preparation: bool,
) {
    let installation = result.get("installation").unwrap_or(result);
    report["installation"] = lifecycle::installer_evidence(Some(installation));
    if !success {
        if let Some(count) = installation["malformed_json_lines"].as_u64() {
            report["installation"]["malformed_json_lines"] = json!(count);
        }
        if installation["signal_forward_failed"] == true {
            report["installation"]["signal_forward_failed"] = json!(true);
        }
    }
    let metadata = lifecycle::installer_evidence(Some(result));
    for key in ["compatibility", "migration", "restoration"] {
        if let Some(value) = metadata
            .get(key)
            .or_else(|| report["installation"].get(key))
            .filter(|value| !dry_run && value.is_object())
            .cloned()
        {
            report[key] = value;
        }
    }
    if !success
        && !dry_run
        && let Some(manager) = result
            .get("manager")
            .or_else(|| installation.get("manager"))
            .and_then(bounded_manager_snapshot)
    {
        report["installation"]["manager"] = manager.clone();
        report["manager"] = manager;
    }
    if report["restoration"]["status"] == "cancelled"
        && report["installation"]["service"] == "previous_intent_restored"
    {
        report["installation"]["service"] = json!("unknown");
    }
    // Neither arbitrary child output nor an apply's input belongs in the report.
    if private_preparation
        && success
        && !dry_run
        && matches!(
            report["migration"]["phase"].as_str(),
            Some("prepared" | "decision_required")
        )
        && result["private"] == true
        && let Some(preview) = result.get("preview").filter(|value| value.is_object())
    {
        if preview["risk_change_required"] == true {
            report["migration"]["risk_change_required"] = json!(true);
        }
        report["private"] = json!(true);
        report["preview"] = preview.clone();
    }
    let (status, reason) = if dry_run && success {
        ("planned", "installer_plan_only")
    } else if success && report["installation"]["service"] == "cancelled_before_switch" {
        ("cancelled", "update_cancelled_before_switch")
    } else if report["installation"]["failure_code"] == "decision_required"
        || report["installation"]["status"] == "decision_required"
        || result["status"] == "decision_required"
        || report["migration"]["phase"] == "decision_required"
        || report["migration"]["phase"] == "prepared"
    {
        ("decision_required", "migration_approval_required")
    } else if result["status"] == "conflict" || report["installation"]["status"] == "conflict" {
        ("conflict", "update_transaction_conflict")
    } else if result["status"] == "recovery_required"
        || report["installation"]["status"] == "recovery_required"
        || report["installation"]["failure_code"] == "recovery_required"
    {
        ("recovery_required", "migration_recovery_required")
    } else if result["status"] == "restoration_incomplete"
        || report["installation"]["status"] == "restoration_incomplete"
    {
        ("restoration_incomplete", "previous_intent_not_restored")
    } else if report["installation"]["failure_code"] == "target_replay_fence_required" {
        ("refused", "target_replay_fence_required")
    } else if report["installation"]["failure_code"] == "migration_required"
        || report["migration"]["phase"] == "required"
    {
        ("migration_required", "migration_required")
    } else if matches!(
        report["migration"]["phase"].as_str(),
        Some("recovery_required" | "journal_ready")
    ) || report["migration"]["further_migration_required"] == true
        || report["migration"]["recovery_prerequisite"] == "authority_adoption"
    {
        ("recovery_required", "migration_recovery_required")
    } else if success
        && report["restoration"]["status"] == "cancelled"
        && matches!(
            report["migration"]["phase"].as_str(),
            Some("complete" | "not_required")
        )
    {
        ("updated", "installer_completed_restoration_cancelled")
    } else if report["restoration"].is_object()
        && !(report["restoration"]["status"] == "not_needed"
            || (report["restoration"]["status"] == "restored"
                && report["restoration"]["verified"] == true))
    {
        ("restoration_incomplete", "previous_intent_not_restored")
    } else if !success || report["migration"]["phase"] == "failed" {
        ("failed", "installer_failed")
    } else if report["migration"]["phase"] == "complete"
        && (report["installation"]["operation_mode"] == "maintenance"
            || (report["installation"]["operation_mode"] == "unknown"
                && report["update"]["migrate"] == true))
    {
        (
            "migration_complete_stopped",
            "migration_completed_participation_not_resumed",
        )
    } else if result["status"] == "current" || report["installation"]["status"] == "current" {
        ("current", "installer_completed")
    } else {
        ("updated", "installer_completed")
    };
    outcome(
        report,
        success
            && !matches!(
                status,
                "migration_required"
                    | "refused"
                    | "decision_required"
                    | "recovery_required"
                    | "restoration_incomplete"
                    | "conflict"
                    | "failed"
            ),
        status,
        reason,
    );
}

fn install(
    report: &mut Value,
    arguments: &[String],
    dry_run: bool,
    private_preparation: bool,
    expected_selection: &(String, u64),
) -> Result<bool> {
    if !dry_run {
        crate::profile::ensure_selection_generation_unchanged(expected_selection)?;
    }
    match lifecycle::installer(arguments, dry_run) {
        Ok(result) => installer_outcome(report, &result, true, dry_run, private_preparation),
        Err(error) => {
            if let Some(lifecycle_err) = error.downcast_ref::<lifecycle::LifecycleError>()
                && matches!(
                    lifecycle_err.code,
                    "update_deferred_active_answerloop"
                        | "update_drain_check_unavailable"
                        | "update_private_approval_unsupported"
                        | "profile_downgrade_refused"
                )
            {
                return Err(error);
            }
            let evidence = error
                .downcast_ref::<lifecycle::InstallerError>()
                .map(|error| error.evidence.clone())
                .unwrap_or(Value::Null);
            installer_outcome(report, &evidence, false, dry_run, false);
        }
    }
    Ok(report["success"] == true
        && matches!(
            report["update"]["status"].as_str(),
            Some("updated" | "current")
        ))
}

fn migration_arguments(
    options: &Options<'_>,
    arguments: &mut Vec<String>,
) -> Result<[Option<tempfile::NamedTempFile>; 2]> {
    if options.migrate {
        arguments.push("--migrate".into());
    }
    if options.dry_run || options.check {
        return Ok([None, None]);
    }
    let mut private_argument = |flag: &str, value: &Value| -> Result<tempfile::NamedTempFile> {
        let mut file = tempfile::Builder::new()
            .prefix("agmi-update-")
            .tempfile()
            .map_err(|_| failure("update_proposal_unavailable"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| failure("update_proposal_unavailable"))?;
        }
        serde_json::to_writer(file.as_file_mut(), value)
            .map_err(|_| failure("update_invalid_proposal"))?;
        ensure!(
            file.as_file()
                .metadata()
                .map_err(|_| failure("update_proposal_unavailable"))?
                .len()
                <= TEXT_LIMIT as u64,
            failure("update_invalid_proposal")
        );
        file.as_file_mut()
            .flush()
            .map_err(|_| failure("update_proposal_unavailable"))?;
        arguments.extend([
            flag.into(),
            file.path()
                .to_str()
                .ok_or_else(|| failure("update_proposal_unavailable"))?
                .into(),
        ]);
        Ok(file)
    };
    let proposal = options
        .proposal
        .map(|value| private_argument("--proposal", value))
        .transpose()?;
    let approval = options
        .expected_token
        .map(|token| {
            private_argument(
                "--approval-file",
                &json!({"expected_token":token,"accept_risk_change":options.accept_risk_change}),
            )
        })
        .transpose()?;
    Ok([proposal, approval])
}

fn cancelled_source_reselection_requested(
    config_path: &Path,
    options: &Options<'_>,
    requested: &str,
) -> bool {
    if options.binary.is_some()
        || options.proposal.is_some()
        || options.expected_token.is_some()
        || options.migrate
        || options.migration_only
    {
        return false;
    }
    #[cfg(unix)]
    {
        installer::managed_root(config_path)
            .ok()
            .flatten()
            .and_then(|root| lifecycle::update_state::read(&root).ok().flatten())
            .is_some_and(|record| {
                record.cancelled
                    && record.header.protocol == 1
                    && record.header.payload_format == 1
                    && record.payload["phase"] == "converting"
                    && record.header.source == requested
                    && record.header.source != record.header.target
            })
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, requested);
        false
    }
}

fn validate_pending_target(options: &Options<'_>, target: &str) -> Result<()> {
    ensure!(
        options.release.is_none_or(|release| release == target)
            && options
                .binary
                .is_none_or(|_| options.sha256 == target.strip_prefix("r-")),
        failure("update_pending_target_conflict")
    );
    Ok(())
}

/// Discover the fixed publisher's latest stable release, or explicitly select a
/// local release. Preview paths do not initialize or mutate any user state.
pub async fn run(config_path: &Path, options: Options<'_>) -> Result<Value> {
    run_with_selection(config_path, options, None).await
}

pub async fn run_with_selection(
    config_path: &Path,
    options: Options<'_>,
    expected_selection: Option<(String, u64)>,
) -> Result<Value> {
    ensure!(
        !(options.release.is_some() && (options.binary.is_some() || options.sha256.is_some()))
            && options.binary.is_some() == options.sha256.is_some(),
        failure("update_invalid_arguments")
    );
    ensure!(
        !options.migration_only
            || (options.stopped
                && (options.binary.is_some() || options.release.is_some())
                && !options.check
                && !options.repair),
        failure("update_invalid_arguments")
    );
    ensure!(
        (!options.migrate || (!options.repair && !options.migration_only))
            && (!options.migration_only
                || (options.proposal.is_none() && options.expected_token.is_none()))
            && (options.proposal.is_none() || options.proposal.is_some_and(Value::is_object))
            && (options.expected_token.is_none()
                || (options.release.is_some() && !options.check && !options.dry_run))
            && (options.accept_risk_change.is_none()
                || (options.expected_token.is_some()
                    && options.accept_risk_change == options.expected_token)),
        failure("update_invalid_arguments")
    );
    ensure!(
        !options.check
            || !(options.release.is_some()
                || options.binary.is_some()
                || options.stopped
                || options.repair
                || options.proposal.is_some()
                || options.dry_run),
        failure("update_invalid_arguments")
    );
    ensure!(
        options.expected_release.is_none_or(|release| {
            release
                .strip_prefix("r-")
                .is_some_and(|digest| hex(digest, 64))
                && (options.binary.is_some() || options.release.is_some())
                && !options.repair
                && !options.dry_run
                && !options.check
        }),
        failure("update_invalid_expected_release")
    );
    if options.check {
        return advisory::standalone_check(config_path).await;
    }
    let initial_selection = match expected_selection {
        Some(sel) => sel,
        None => crate::profile::active_selection_generation()?,
    };
    // Recovery routing is deliberately before release discovery, no-op handling,
    // or any interpretation of configuration/journal data by this executable.
    let pending_state = if options.dry_run {
        None
    } else {
        installer::pending_update_state(config_path)?
    };
    let pending_prepared = pending_state.as_ref().is_some_and(|(_, prep)| *prep);
    let pending = pending_state.map(|(target, _)| target);
    let reselect_source = pending.as_deref().is_some_and(|target| {
        options.release.is_some_and(|req| {
            req != target && cancelled_source_reselection_requested(config_path, &options, req)
        })
    });
    if let Some(target) = pending.as_deref()
        && !reselect_source
    {
        validate_pending_target(&options, target)?;
    }
    let release = if reselect_source {
        options.release
    } else {
        pending.as_deref().or(options.release)
    };
    if release.is_some() || options.binary.is_some() {
        let mut arguments = if let Some(release) = release {
            ensure!(
                release
                    .strip_prefix("r-")
                    .is_some_and(|digest| hex(digest, 64)),
                failure("update_invalid_release_identity")
            );
            vec!["activate".into(), release.into()]
        } else {
            let digest = options.sha256.context("missing digest")?;
            ensure!(hex(digest, 64), failure("update_invalid_release_digest"));
            let binary = std::path::absolute(options.binary.context("missing binary")?)
                .map_err(|_| failure("update_binary_path_unavailable"))?;
            vec![
                "update".into(),
                binary
                    .to_str()
                    .ok_or_else(|| failure("update_binary_path_unavailable"))?
                    .into(),
                "--sha256".into(),
                digest.into(),
            ]
        };
        let target = release
            .map(str::to_owned)
            .unwrap_or_else(|| format!("r-{}", options.sha256.unwrap_or_default()));
        if options.stopped {
            arguments.push("--stopped".into());
        }
        if options.migration_only {
            arguments.push("--migration-only".into());
        }
        if let Some(expected) = options.expected_release {
            arguments.extend(["--expected-release".into(), expected.into()]);
        }
        let mut report = report(
            &options,
            if pending.is_some() {
                "pending_transaction"
            } else {
                "operator_selected_local"
            },
        );
        let _private_inputs = migration_arguments(&options, &mut arguments)?;
        let verified_noop = pending.is_none()
            && release.is_some()
            && !options.repair
            && !options.stopped
            && !options.migrate
            && options.proposal.is_none()
            && installed().is_ok_and(|(sel, _)| Some(sel.release.as_str()) == release);
        if verified_noop
            && options.expected_release.is_none()
            && let Some(rel) = release
        {
            arguments.extend(["--expected-release".into(), rel.into()]);
        }
        let needs_drain = if pending.is_some() {
            pending_prepared
        } else {
            !verified_noop
        };
        let (_drain_fence, remaining_drain) = if needs_drain {
            drain_before_update_with_handoff(config_path, &options, pending.is_some()).await?
        } else {
            (None, options.drain_seconds)
        };
        append_drain_arguments(&options, remaining_drain, &mut arguments);
        if install(
            &mut report,
            &arguments,
            options.dry_run,
            options.proposal.is_some() && options.expected_token.is_none() && !options.dry_run,
            &initial_selection,
        )? && !options.dry_run
            && options.expected_release.is_none()
            && !options.migration_only
            && !options.migrate
            && report["installation"]["operation_mode"] != "maintenance"
        {
            let _repair_fence = if options.repair && !needs_drain {
                match drain_before_update(config_path, &options).await {
                    Ok((fence, _)) => fence,
                    Err(error) => {
                        let reason = error
                            .downcast_ref::<lifecycle::LifecycleError>()
                            .map_or("update_drain_check_unavailable", |error| error.code);
                        report["success"] = json!(false);
                        report["update"]["doctor_status"] = json!("not_run");
                        report["repair"] = json!({
                            "status":"not_run","outcome":"not_run","execution":"not_started",
                            "reason":reason,"details":lifecycle::update_deferral_details(&error)
                        });
                        return Ok(report);
                    }
                }
            } else {
                None
            };
            diagnose(
                &mut report,
                options.repair,
                Some(&target),
                &initial_selection,
            )
            .await;
        }
        return Ok(report);
    }
    let mut report = report(&options, "github_latest_stable");
    let current = installed();
    report["update"]["current_source"] = json!(if current.is_ok() {
        "managed_selected_release"
    } else {
        "unavailable"
    });
    report["update"]["invoker"] = crate::runtime::build_info();
    if let Ok((selected, identity)) = &current {
        report["update"]["current"] = identity.report();
        report["update"]["current"]["release"] = json!(selected.release);
    }
    let client = client()?;
    let publication = discover_publication(&client, false)
        .await
        .map_err(map_source_failure)?;
    complete_discovery(
        config_path,
        options,
        report,
        current,
        &client,
        publication,
        &initial_selection,
    )
    .await
}

async fn discover_publication(client: &Client, bounded: bool) -> Result<Publication> {
    trust_ready_for_network()?;
    let metadata = advisory::request_budget(
        bounded,
        fetch(
            client,
            &format!("{API}/releases/latest"),
            false,
            METADATA_LIMIT,
            None,
        ),
    )
    .await?;
    let release: Release =
        serde_json::from_slice(&metadata).map_err(|_| failure("update_metadata_invalid"))?;
    let version = release
        .version()
        .map_err(|_| failure("update_metadata_invalid"))?;
    let has_sig = release
        .assets
        .iter()
        .any(|asset| asset.name == "SHA256SUMS.sig");
    ensure!(has_sig, failure("update_signature_missing"));
    let sig_asset = release
        .asset("SHA256SUMS.sig", SIG_LIMIT)
        .map_err(|_| failure("update_signature_invalid"))?;
    let sums_asset = release
        .asset("SHA256SUMS", TEXT_LIMIT)
        .map_err(|_| failure("update_metadata_invalid"))?;
    let sums_bytes = advisory::request_budget(
        bounded,
        fetch(
            client,
            &sums_asset.browser_download_url,
            true,
            TEXT_LIMIT,
            Some(sums_asset.size),
        ),
    )
    .await?;
    let sig_bytes = advisory::request_budget(
        bounded,
        fetch(
            client,
            &sig_asset.browser_download_url,
            true,
            SIG_LIMIT,
            Some(sig_asset.size),
        ),
    )
    .await?;
    verify_sums(&sums_bytes, &sig_bytes)?;
    let signed = parse_signed_sums(&sums_bytes, &version)?;
    let build_info_asset = release
        .asset("BUILD-INFO.txt", TEXT_LIMIT)
        .map_err(|_| failure("update_asset_unavailable"))?;
    release
        .asset(&signed.archive_name, ARCHIVE_LIMIT)
        .map_err(|_| failure("update_asset_unavailable"))?;
    release
        .asset(&signed.sources_name, ARCHIVE_LIMIT)
        .map_err(|_| failure("update_asset_unavailable"))?;
    release
        .asset(&signed.crate_name, ARCHIVE_LIMIT)
        .map_err(|_| failure("update_asset_unavailable"))?;
    ensure!(
        release.assets.len() == 6,
        failure("update_metadata_invalid")
    );
    let build_info_bytes = advisory::request_budget(
        bounded,
        fetch(
            client,
            &build_info_asset.browser_download_url,
            true,
            TEXT_LIMIT,
            Some(build_info_asset.size),
        ),
    )
    .await?;
    verify(&build_info_bytes, &signed.build_info_sha256)?;
    let build_info =
        String::from_utf8(build_info_bytes).map_err(|_| failure("update_manifest_invalid"))?;
    let published =
        Identity::parse(&build_info, true).map_err(|_| failure("update_manifest_invalid"))?;
    ensure!(
        published.version == version && published.target == signed.target,
        failure("update_manifest_invalid")
    );
    Ok(Publication {
        release,
        published,
        build_info,
        archive_name: signed.archive_name,
        archive_sha256: signed.archive_sha256,
    })
}

async fn complete_discovery(
    config_path: &Path,
    options: Options<'_>,
    mut report: Value,
    current: Result<(installer::InstalledIdentity, Identity)>,
    client: &Client,
    publication: Publication,
    initial_selection: &(String, u64),
) -> Result<Value> {
    report["update"]["published"] = publication.published.report();
    report["update"]["published"]["tag"] = json!(publication.release.tag_name);
    let compatible = target_compatible(&publication.published.target);
    report["update"]["target_compatible"] = json!(compatible);
    let (archive_url, archive_size) = {
        let asset = publication
            .release
            .asset(&publication.archive_name, ARCHIVE_LIMIT)
            .map_err(|_| failure("update_asset_unavailable"))?;
        (asset.browser_download_url.clone(), asset.size)
    };
    let decision = evaluate_publication(
        client,
        current.as_ref().ok().map(|(_, identity)| identity),
        &publication,
        false,
    )
    .await
    .map_err(map_source_failure)?;
    match decision {
        PublicationDecision::TargetIncompatible => {
            outcome(
                &mut report,
                options.dry_run,
                "unavailable",
                "published_target_incompatible",
            );
            if options.repair && !options.dry_run {
                report["repair"]["status"] = json!("not_run");
            }
            return Ok(report);
        }
        PublicationDecision::CurrentUnavailable => {
            outcome(
                &mut report,
                options.dry_run,
                "refused",
                "managed_installation_unverified",
            );
            return Ok(report);
        }
        PublicationDecision::Current(reason) => {
            let (selected, _) = current.expect("current identity verified");
            outcome(&mut report, true, "current", reason);
            if !options.dry_run {
                let mut arguments = vec!["activate".into(), selected.release.clone()];
                arguments.extend(["--expected-release".into(), selected.release.clone()]);
                if options.stopped {
                    arguments.push("--stopped".into());
                }
                let _private_inputs = migration_arguments(&options, &mut arguments)?;
                let may_stop_controller = options.repair
                    || options.stopped
                    || options.migrate
                    || options.proposal.is_some();
                let (_drain_fence, remaining_drain) = if may_stop_controller {
                    drain_before_update(config_path, &options).await?
                } else {
                    (None, options.drain_seconds)
                };
                append_drain_arguments(&options, remaining_drain, &mut arguments);
                if install(
                    &mut report,
                    &arguments,
                    false,
                    options.proposal.is_some() && options.expected_token.is_none(),
                    initial_selection,
                )? && !options.migrate
                    && report["installation"]["operation_mode"] != "maintenance"
                {
                    diagnose(
                        &mut report,
                        options.repair,
                        Some(&selected.release),
                        initial_selection,
                    )
                    .await;
                }
            }
            return Ok(report);
        }
        PublicationDecision::Refused(reason) => {
            outcome(&mut report, options.dry_run, "refused", reason);
            return Ok(report);
        }
        PublicationDecision::Available => {}
    }
    let (selected, _) = current.expect("current identity verified");
    let Publication {
        published,
        build_info,
        archive_sha256,
        ..
    } = publication;
    outcome(
        &mut report,
        true,
        "available",
        "published_release_descends_installed",
    );
    if options.dry_run {
        return Ok(report);
    }
    let directory = tempfile::Builder::new()
        .prefix("agmi-update-")
        .tempdir()
        .map_err(|_| failure("update_staging_unavailable"))?;
    let archive_path = directory.path().join("release.tar.gz");
    let mut archive =
        File::create(&archive_path).map_err(|_| failure("update_staging_unavailable"))?;
    let mut response = response(client, &archive_url, true)
        .await
        .map_err(map_source_failure)?;
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size == archive_size),
        failure("update_download_size_invalid")
    );
    let mut count = 0u64;
    let mut hash = Sha256::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| failure("update_download_failed"))?
    {
        count += chunk.len() as u64;
        ensure!(
            count <= archive_size && count <= ARCHIVE_LIMIT as u64,
            failure("update_download_size_invalid")
        );
        hash.update(&chunk);
        archive
            .write_all(&chunk)
            .map_err(|_| failure("update_staging_unavailable"))?;
    }
    ensure!(
        count == archive_size,
        failure("update_download_size_invalid")
    );
    ensure!(
        format!("{:x}", hash.finalize()) == archive_sha256,
        failure("update_digest_mismatch")
    );
    drop(archive);
    let binary = directory.path().join("agmi");
    extract(
        File::open(&archive_path).map_err(|_| failure("update_staging_unavailable"))?,
        &binary,
        &build_info,
        &published.digest,
    )
    .map_err(|_| failure("update_archive_invalid"))?;
    embedded_identity(&binary, &build_info).await?;
    let (latest, _) = installed()?;
    ensure!(
        latest.release == selected.release && latest.digest == selected.digest,
        failure("update_installation_changed")
    );
    let target = format!("r-{}", published.digest);
    let mut arguments = vec![
        "update".into(),
        binary
            .to_str()
            .ok_or_else(|| failure("update_staging_unavailable"))?
            .into(),
        "--sha256".into(),
        published.digest,
    ];
    arguments.extend(["--expected-release".into(), selected.release]);
    if options.stopped {
        arguments.push("--stopped".into());
    }
    let _private_inputs = migration_arguments(&options, &mut arguments)?;
    let (_drain_fence, remaining_drain) = drain_before_update(config_path, &options).await?;
    append_drain_arguments(&options, remaining_drain, &mut arguments);
    if install(
        &mut report,
        &arguments,
        false,
        options.proposal.is_some() && options.expected_token.is_none(),
        initial_selection,
    )? && !options.migrate
        && report["installation"]["operation_mode"] != "maintenance"
    {
        diagnose(
            &mut report,
            options.repair,
            Some(&target),
            initial_selection,
        )
        .await;
    }
    Ok(report)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod cancellation_tests {
    use super::*;

    #[test]
    fn cancelled_before_switch_outcome_reports_cancelled_without_diagnosis() {
        let opts = Options {
            check: false,
            dry_run: false,
            stopped: false,
            migration_only: false,
            migrate: false,
            force: false,
            drain_seconds: None,
            repair: true,
            release: None,
            binary: None,
            sha256: None,
            expected_release: None,
            proposal: None,
            expected_token: None,
            accept_risk_change: None,
        };
        let mut rep = report(&opts, "pending_transaction");
        let installer_result = json!({
            "status": "current",
            "installation": {
                "stage": "complete",
                "staging": "not_started",
                "activation": "not_started",
                "service": "cancelled_before_switch",
                "failure_code": "none",
                "operation_mode": "standard",
                "restoration": {
                    "status": "cancelled",
                    "runtime": "stopped",
                    "timer": "stopped",
                    "pause_state": "absent",
                    "verified": false
                }
            },
            "restoration": {
                "status": "cancelled",
                "runtime": "stopped",
                "timer": "stopped",
                "pause_state": "absent",
                "verified": false
            }
        });
        installer_outcome(&mut rep, &installer_result, true, false, false);
        assert_eq!(rep["success"], true);
        assert_eq!(rep["update"]["status"], "cancelled");
        assert_eq!(rep["update"]["reason"], "update_cancelled_before_switch");
        assert_eq!(rep["installation"]["service"], "cancelled_before_switch");
        assert_eq!(rep["restoration"]["status"], "cancelled");
        assert_eq!(rep["restoration"]["verified"], false);
        assert_eq!(rep["repair"]["status"], "not_run");
        assert!(rep["readiness"].is_null());
    }

    #[test]
    fn installer_error_preserves_trusted_parent_manager_snapshot() {
        let opts = Options {
            check: false,
            dry_run: false,
            stopped: false,
            migration_only: false,
            migrate: false,
            force: false,
            drain_seconds: None,
            repair: false,
            release: None,
            binary: None,
            sha256: None,
            expected_release: None,
            proposal: None,
            expected_token: None,
            accept_risk_change: None,
        };
        let mut rep = report(&opts, "binary");
        let release = format!("r-{}", "d".repeat(64));
        let evidence = json!({
            "stage": "unknown",
            "staging": "unknown",
            "activation": "unknown",
            "service": "unknown",
            "failure_code": "unknown",
            "manager": {
                "installed_release": release,
                "controller": {
                    "unit": "agmi.service",
                    "load": "loaded",
                    "active": "active",
                    "substate": "running",
                    "unit_file_state": "enabled",
                    "pid": 77,
                    "loaded_release": release,
                    "error": null,
                    "untrusted": "drop-me"
                },
                "health_timer": {
                    "unit": "agmi-health.timer",
                    "load": "loaded",
                    "active": "inactive",
                    "substate": "dead",
                    "unit_file_state": "enabled",
                    "pid": null,
                    "loaded_release": release,
                    "error": null
                },
                "extra": "drop-me"
            }
        });
        installer_outcome(&mut rep, &evidence, false, false, false);
        assert_eq!(rep["success"], false);
        assert_eq!(rep["update"]["status"], "failed");
        assert_eq!(rep["manager"]["installed_release"], release);
        assert_eq!(rep["manager"]["controller"]["active"], "active");
        assert_eq!(rep["manager"]["controller"]["pid"], 77);
        assert_eq!(rep["manager"]["health_timer"]["active"], "inactive");
        assert!(rep["manager"].get("extra").is_none());
        assert!(rep["manager"]["controller"].get("untrusted").is_none());
        assert_eq!(rep["installation"]["manager"], rep["manager"]);
    }
}
