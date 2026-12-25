//! Pure-Rust AnswerLoop multi-step preparation policy.
//!
//! Deterministic state machine: proposes the next stage, winner commit, or
//! non-winner close from frozen plan settings and observed slot outcomes.
//! Never accesses SQLite, spawns processes, reads credentials, or submits work.

use crate::decision::answer_loop as kernel;
use crate::fs_util::Sha256;
use serde::{Deserialize, Serialize};

pub(crate) const BUNDLED_RUBRIC: &str = include_str!("../defaults/answerloop_rubric.md");
pub(crate) const BUNDLED_SHARPEN_GUIDANCE: &str = include_str!("../defaults/answerloop_sharpen.md");
pub(crate) const BUNDLED_SELECT_GUIDANCE: &str = include_str!("../defaults/answerloop_select.md");

/// Layer optional user stage guidance beneath bundled stage instructions.
pub(crate) fn layer_stage_guidance(bundled: &str, user: &str) -> String {
    if user.trim().is_empty() {
        bundled.to_owned()
    } else {
        format!("{bundled}\n\n{user}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stage {
    Pitch,
    Sharpen,
    Select,
}

impl Stage {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pitch => "pitch",
            Self::Sharpen => "sharpen",
            Self::Select => "select",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pitch" => Some(Self::Pitch),
            "sharpen" => Some(Self::Sharpen),
            "select" => Some(Self::Select),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SlotExecution {
    Reserved,
    NotStarted,
    Completed,
    Unknown,
}

impl SlotExecution {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::NotStarted => "not_started",
            Self::Completed => "completed",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "reserved" => Some(Self::Reserved),
            "not_started" => Some(Self::NotStarted),
            "completed" => Some(Self::Completed),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    const fn into_kernel(self) -> kernel::Exec {
        match self {
            Self::Reserved => kernel::Exec::Reserved,
            Self::NotStarted => kernel::Exec::NotStarted,
            Self::Completed => kernel::Exec::Completed,
            Self::Unknown => kernel::Exec::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SlotOutcome {
    Pending,
    Captured,
    Invalid,
    NotStarted,
    Unknown,
    Skipped,
}

impl SlotOutcome {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Captured => "captured",
            Self::Invalid => "invalid",
            Self::NotStarted => "not_started",
            Self::Unknown => "unknown",
            Self::Skipped => "skipped",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "captured" => Some(Self::Captured),
            "invalid" => Some(Self::Invalid),
            "not_started" => Some(Self::NotStarted),
            "unknown" => Some(Self::Unknown),
            "skipped" => Some(Self::Skipped),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SlotDecision {
    CandidateValid,
    CandidateInvalid,
    KeepIncumbent,
    PromoteChallenger,
    NoDecision,
}

impl SlotDecision {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::CandidateValid => "candidate_valid",
            Self::CandidateInvalid => "candidate_invalid",
            Self::KeepIncumbent => "keep_incumbent",
            Self::PromoteChallenger => "promote_challenger",
            Self::NoDecision => "no_decision",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "candidate_valid" => Some(Self::CandidateValid),
            "candidate_invalid" => Some(Self::CandidateInvalid),
            "keep_incumbent" => Some(Self::KeepIncumbent),
            "promote_challenger" => Some(Self::PromoteChallenger),
            "no_decision" => Some(Self::NoDecision),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PresentationOrder {
    IncumbentFirst,
    ChallengerFirst,
}

/// Canonical `Select` reason code recorded when pairwise inspection determines the
/// incumbent itself violates hard challenge/operator rules and no valid challenger
/// replaces it. `derive_incumbent` permanently disqualifies that incumbent so it
/// can never become dispatchable.
pub(crate) const INCUMBENT_DISQUALIFIED_REASON: &str = "incumbent_disqualified_rules_not_preserved";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SelectVerdict {
    pub(crate) choice: SelectChoice,
    pub(crate) reason_code: SelectReasonCode,
    pub(crate) grade_a: u8,
    pub(crate) grade_b: u8,
    pub(crate) preserves_rules_a: bool,
    pub(crate) preserves_rules_b: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecodedSelectEvidence {
    pub(crate) invocation_id: Option<String>,
    pub(crate) verdict: SelectVerdict,
    pub(crate) rationale: String,
}

const SELECT_VERDICT_SCHEMA: &str = "agmi.select_verdict.v1";

/// Encode structured private `Select` evidence (slot `invocation_id`, grades, rule
/// preservation, choice, reason code, and rationale) for persistence in
/// `answerloop_material` (`select_rationale`). Binding `invocation_id` inside the
/// hashed JSON payload prevents a valid verdict from one Select from being replayed
/// against another Select in the same run.
pub(crate) fn encode_select_evidence(
    invocation_id: &str,
    verdict: SelectVerdict,
    rationale: &str,
) -> String {
    serde_json::json!({
        "schema": SELECT_VERDICT_SCHEMA,
        "invocation_id": invocation_id,
        "choice": verdict.choice,
        "reason_code": verdict.reason_code,
        "grade_a": verdict.grade_a,
        "grade_b": verdict.grade_b,
        "preserves_rules_a": verdict.preserves_rules_a,
        "preserves_rules_b": verdict.preserves_rules_b,
        "rationale": rationale,
    })
    .to_string()
}

/// Decode a persisted `select_rationale` payload into its typed `SelectVerdict`
/// and optional bound `invocation_id`.
pub(crate) fn decode_select_evidence_typed(raw: &str) -> Option<DecodedSelectEvidence> {
    let parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = parsed.as_object()?;
    if obj.get("schema").and_then(serde_json::Value::as_str) != Some(SELECT_VERDICT_SCHEMA) {
        return None;
    }
    let invocation_id = match obj.get("invocation_id") {
        None => None,
        Some(value) => Some(value.as_str().filter(|s| !s.is_empty())?.to_owned()),
    };
    let choice: SelectChoice = serde_json::from_value(obj.get("choice")?.clone()).ok()?;
    let reason_code: SelectReasonCode =
        serde_json::from_value(obj.get("reason_code")?.clone()).ok()?;
    let grade_a = u8::try_from(obj.get("grade_a")?.as_u64().filter(|g| *g <= 3)?).ok()?;
    let grade_b = u8::try_from(obj.get("grade_b")?.as_u64().filter(|g| *g <= 3)?).ok()?;
    let preserves_rules_a = obj.get("preserves_rules_a")?.as_bool()?;
    let preserves_rules_b = obj.get("preserves_rules_b")?.as_bool()?;
    let rationale = obj.get("rationale")?.as_str()?.to_owned();
    Some(DecodedSelectEvidence {
        invocation_id,
        verdict: SelectVerdict {
            choice,
            reason_code,
            grade_a,
            grade_b,
            preserves_rules_a,
            preserves_rules_b,
        },
        rationale,
    })
}

/// Decode a persisted `select_rationale` payload into its typed `SelectVerdict`.
pub(crate) fn decode_select_verdict_typed(raw: &str) -> Option<SelectVerdict> {
    decode_select_evidence_typed(raw).map(|e| e.verdict)
}

/// Extract typed `rubric_verdict` metadata from a persisted `select_rationale` material.
/// Requires the explicit schema tag and validated field types/ranges so legacy prose
/// that happens to be JSON is never misclassified as a typed verdict.
pub(crate) fn decode_select_verdict(raw: &str) -> Option<serde_json::Value> {
    let v = decode_select_verdict_typed(raw)?;
    Some(serde_json::json!({
        "choice": v.choice,
        "reason_code": v.reason_code,
        "grade_a": v.grade_a,
        "grade_b": v.grade_b,
        "preserves_rules_a": v.preserves_rules_a,
        "preserves_rules_b": v.preserves_rules_b,
    }))
}

/// Extract `(incumbent_disqualified, challenger_disqualified)` from a persisted
/// `select_rationale` verdict payload relative to `order`.
pub(crate) fn decode_select_rule_disqualifications(
    raw: &str,
    order: PresentationOrder,
) -> Option<(bool, bool)> {
    let verdict = decode_select_verdict_typed(raw)?;
    Some(order.rule_disqualifications(verdict.preserves_rules_a, verdict.preserves_rules_b))
}

pub(crate) const MAX_SHARPEN_CRITIQUE_FORMAT_BYTES: usize = 2400;

/// Pure-`std` naturalness and repetition diagnostic for Answer drafts.
/// Used strictly as Sharpen critique feedback and additive telemetry (never a slot gate).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct AnswerNaturalnessReport {
    pub one_word_sentence_triplet: bool,
    pub crammed_all_words_single_sentence: bool,
    pub high_history_overlap: bool,
    pub max_history_trigram_overlap_pct: u8,
}

impl AnswerNaturalnessReport {
    #[cfg(test)]
    pub(crate) const fn has_flags(&self) -> bool {
        self.one_word_sentence_triplet
            || self.crammed_all_words_single_sentence
            || self.high_history_overlap
    }

    pub(crate) fn hints(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.one_word_sentence_triplet {
            out.push(
                "Avoid consecutive one-required-word-per-sentence checklist patterns; weave required words naturally across coherent causal clauses.".to_owned(),
            );
        }
        if self.crammed_all_words_single_sentence {
            out.push(
                "All required words sit in one sentence; keep them together only if they are genuine features of one domain (not an unrelated list), otherwise weave them smoothly across the explanation.".to_owned(),
            );
        }
        if self.high_history_overlap {
            out.push(format!(
                "Draft shares {}% of its 3-word phrases with a recent history answer; use fresh sentence structure and phrasing.",
                self.max_history_trigram_overlap_pct
            ));
        }
        out
    }
}

fn split_sentences(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in text.char_indices() {
        let is_decimal = ch == '.'
            && idx > 0
            && bytes[idx - 1].is_ascii_digit()
            && bytes.get(idx + 1).is_some_and(u8::is_ascii_digit);
        if matches!(ch, '.' | '!' | '?' | '\n') && !is_decimal {
            let seg = text[start..idx].trim();
            if !seg.is_empty() {
                out.push(seg.to_lowercase());
            }
            start = idx + ch.len_utf8();
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_lowercase());
    }
    out
}

pub(crate) fn analyze_answer_naturalness(
    draft: &str,
    words: &[String],
    history: &[String],
) -> AnswerNaturalnessReport {
    let mut unique_words = Vec::new();
    for w in words {
        let low = w.trim().to_lowercase();
        if !low.is_empty() && !unique_words.contains(&low) {
            unique_words.push(low);
        }
    }
    let sentences = split_sentences(draft);
    let per_sentence: Vec<Vec<usize>> = sentences
        .iter()
        .map(|s| {
            unique_words
                .iter()
                .enumerate()
                .filter_map(|(idx, w)| s.contains(w.as_str()).then_some(idx))
                .collect()
        })
        .collect();

    let sentence_word_counts: Vec<usize> = sentences
        .iter()
        .map(|s| s.split_whitespace().count())
        .collect();
    let one_word_sentence_triplet = unique_words.len() >= 3
        && per_sentence.windows(3).enumerate().any(|(i, win)| {
            win.iter().all(|m| m.len() == 1)
                && win[0][0] != win[1][0]
                && win[1][0] != win[2][0]
                && win[0][0] != win[2][0]
                && sentence_word_counts[i..i + 3].iter().all(|&n| n <= 10)
        });

    let crammed_all_words_single_sentence = unique_words.len() >= 3
        && sentences.len() >= 2
        && per_sentence.iter().enumerate().any(|(i, m)| {
            m.len() == unique_words.len()
                && per_sentence
                    .iter()
                    .enumerate()
                    .all(|(j, other)| i == j || other.is_empty())
        });

    let tokenize = |text: &str| -> Vec<String> {
        text.split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let draft_tokens = tokenize(draft);
    let mut max_overlap_pct = 0u8;
    if draft_tokens.len() >= 7 {
        let draft_trigrams: std::collections::HashSet<(&str, &str, &str)> = draft_tokens
            .windows(3)
            .map(|w| (w[0].as_str(), w[1].as_str(), w[2].as_str()))
            .collect();
        if draft_trigrams.len() >= 5 {
            for prev in history {
                let prev_tokens = tokenize(prev);
                if prev_tokens.len() < 3 {
                    continue;
                }
                let prev_trigrams: std::collections::HashSet<(&str, &str, &str)> = prev_tokens
                    .windows(3)
                    .map(|w| (w[0].as_str(), w[1].as_str(), w[2].as_str()))
                    .collect();
                let shared = draft_trigrams
                    .iter()
                    .filter(|t| prev_trigrams.contains(*t))
                    .count();
                let pct = ((shared * 100) / draft_trigrams.len()).min(100) as u8;
                if pct > max_overlap_pct {
                    max_overlap_pct = pct;
                }
            }
        }
    }

    AnswerNaturalnessReport {
        one_word_sentence_triplet,
        crammed_all_words_single_sentence,
        high_history_overlap: max_overlap_pct >= 25,
        max_history_trigram_overlap_pct: max_overlap_pct,
    }
}

/// Resolved pairwise `Select` critique mapped onto the target draft being sharpened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SelectCritiqueSnapshot {
    pub incumbent_was_a: bool,
    pub preferred: &'static str,
    pub own_grade: u8,
    pub other_grade: u8,
    pub reason_code: SelectReasonCode,
    pub rationale: String,
}

fn sanitize_critique_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl SelectCritiqueSnapshot {
    pub(crate) fn from_verdict(
        verdict: SelectVerdict,
        rationale: &str,
        order: PresentationOrder,
        target_is_incumbent: bool,
    ) -> Self {
        let incumbent_was_a = matches!(
            (order, target_is_incumbent),
            (PresentationOrder::IncumbentFirst, true) | (PresentationOrder::ChallengerFirst, false)
        );
        let preferred = match (verdict.choice, incumbent_was_a) {
            (SelectChoice::A, true) | (SelectChoice::B, false) => "this_draft",
            (SelectChoice::A, false) | (SelectChoice::B, true) => "opponent",
            (SelectChoice::Tie, _) => "tie",
        };
        let (own_grade, other_grade) = if incumbent_was_a {
            (verdict.grade_a, verdict.grade_b)
        } else {
            (verdict.grade_b, verdict.grade_a)
        };
        Self {
            incumbent_was_a,
            preferred,
            own_grade,
            other_grade,
            reason_code: verdict.reason_code,
            rationale: sanitize_critique_text(rationale),
        }
    }
}

/// Decode a persisted `select_rationale` JSON payload into a `SelectCritiqueSnapshot`
/// with `A`/`B` resolved onto the target draft via `order` and `target_is_incumbent`.
pub(crate) fn decode_select_critique_for_slot(
    raw: &str,
    order: PresentationOrder,
    target_is_incumbent: bool,
) -> Option<SelectCritiqueSnapshot> {
    let decoded = decode_select_evidence_typed(raw)?;
    Some(SelectCritiqueSnapshot::from_verdict(
        decoded.verdict,
        &decoded.rationale,
        order,
        target_is_incumbent,
    ))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let suffix = "...";
    let cap = max_bytes.saturating_sub(suffix.len());
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > cap {
            break;
        }
        end = next;
    }
    format!("{}{suffix}", &s[..end])
}

/// Build bounded untrusted diagnostic context for `SharpenRequest.critique_context`
/// combining the latest resolved pairwise `Select` critique and deterministic naturalness hints,
/// returning `(formatted, truncated)` so callers can observe byte-budget truncation explicitly.
pub(crate) fn format_sharpen_critique_checked(
    select: Option<&SelectCritiqueSnapshot>,
    lint: &AnswerNaturalnessReport,
) -> (String, bool) {
    let mut parts = Vec::new();
    let hints = lint.hints();
    if !hints.is_empty() {
        parts.push(format!("Naturalness lint notes: {}", hints.join(" ")));
    }
    if let Some(s) = select {
        let label = if s.incumbent_was_a {
            "Candidate A"
        } else {
            "Candidate B"
        };
        if !s.rationale.is_empty() {
            parts.push(format!(
                "Latest pairwise select note (this incumbent_draft was {label}; preferred={}; grade {}/3 vs opponent {}/3; reason={}): {}",
                s.preferred,
                s.own_grade,
                s.other_grade,
                s.reason_code.as_str(),
                s.rationale
            ));
        }
    }
    if parts.is_empty() {
        return (String::new(), false);
    }
    let joined = parts.join("\n");
    let truncated = joined.len() > MAX_SHARPEN_CRITIQUE_FORMAT_BYTES;
    (
        truncate_utf8_bytes(&joined, MAX_SHARPEN_CRITIQUE_FORMAT_BYTES),
        truncated,
    )
}

/// Build bounded untrusted diagnostic context for `SharpenRequest.critique_context`
/// combining the latest resolved pairwise `Select` critique and deterministic naturalness hints.
pub(crate) fn format_sharpen_critique(
    select: Option<&SelectCritiqueSnapshot>,
    lint: &AnswerNaturalnessReport,
) -> String {
    format_sharpen_critique_checked(select, lint).0
}

impl PresentationOrder {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::IncumbentFirst => "incumbent_first",
            Self::ChallengerFirst => "challenger_first",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "incumbent_first" => Some(Self::IncumbentFirst),
            "challenger_first" => Some(Self::ChallengerFirst),
            _ => None,
        }
    }

    /// Map `(preserves_rules_a, preserves_rules_b)` into `(incumbent_disqualified, challenger_disqualified)`.
    pub(crate) const fn rule_disqualifications(
        self,
        preserves_rules_a: bool,
        preserves_rules_b: bool,
    ) -> (bool, bool) {
        match self {
            Self::IncumbentFirst => (!preserves_rules_a, !preserves_rules_b),
            Self::ChallengerFirst => (!preserves_rules_b, !preserves_rules_a),
        }
    }

    const fn into_kernel(self) -> kernel::Order {
        match self {
            Self::IncumbentFirst => kernel::Order::IncumbentFirst,
            Self::ChallengerFirst => kernel::Order::ChallengerFirst,
        }
    }

    pub(crate) fn resolve_verdict(
        self,
        verdict: SelectVerdict,
        require_strict_upgrade: bool,
    ) -> (SlotDecision, &'static str) {
        let ruling = kernel::resolve_verdict(kernel::Verdict {
            order: self.into_kernel(),
            pick: verdict.choice.into_kernel(),
            reason: verdict.reason_code.into_kernel(),
            grade_a: verdict.grade_a,
            grade_b: verdict.grade_b,
            rules_a: verdict.preserves_rules_a,
            rules_b: verdict.preserves_rules_b,
            strict: require_strict_upgrade,
        });
        match ruling {
            kernel::Ruling::Promote(reason) => (
                SlotDecision::PromoteChallenger,
                SelectReasonCode::from_kernel(reason).as_str(),
            ),
            kernel::Ruling::Disqualify => (SlotDecision::NoDecision, INCUMBENT_DISQUALIFIED_REASON),
            kernel::Ruling::Keep(reason) => (
                SlotDecision::KeepIncumbent,
                SelectReasonCode::from_kernel(reason).as_str(),
            ),
            kernel::Ruling::Tie => (SlotDecision::KeepIncumbent, "incumbent_kept_tie"),
            kernel::Ruling::Contradictory => (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_contradictory_reason",
            ),
            kernel::Ruling::Rules => (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_rules_not_preserved",
            ),
            kernel::Ruling::NoImprovement => (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_no_grade_improvement",
            ),
            kernel::Ruling::Lower => (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_lower_grade_challenger",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum SelectChoice {
    A,
    B,
    #[serde(rename = "tie")]
    Tie,
}

impl SelectChoice {
    const fn into_kernel(self) -> kernel::Pick {
        match self {
            Self::A => kernel::Pick::A,
            Self::B => kernel::Pick::B,
            Self::Tie => kernel::Pick::Tie,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SelectReasonCode {
    StrongerMechanism,
    BetterConstraintFit,
    HigherOriginality,
    ClearerPrecision,
    TieEquivalent,
    ChallengerRegression,
    InsufficientEvidence,
}

impl SelectReasonCode {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 7] = [
        Self::StrongerMechanism,
        Self::BetterConstraintFit,
        Self::HigherOriginality,
        Self::ClearerPrecision,
        Self::TieEquivalent,
        Self::ChallengerRegression,
        Self::InsufficientEvidence,
    ];

    /// Role-neutral reason codes permitted for new blind A/B `Select` outputs.
    /// `ChallengerRegression` stays in `ALL` only for decoding historical verdicts.
    pub(crate) const BLIND_ALL: [Self; 6] = [
        Self::StrongerMechanism,
        Self::BetterConstraintFit,
        Self::HigherOriginality,
        Self::ClearerPrecision,
        Self::TieEquivalent,
        Self::InsufficientEvidence,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::StrongerMechanism => "stronger_mechanism",
            Self::BetterConstraintFit => "better_constraint_fit",
            Self::HigherOriginality => "higher_originality",
            Self::ClearerPrecision => "clearer_precision",
            Self::TieEquivalent => "tie_equivalent",
            Self::ChallengerRegression => "challenger_regression",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }

    const fn into_kernel(self) -> kernel::Reason {
        match self {
            Self::StrongerMechanism => kernel::Reason::StrongerMechanism,
            Self::BetterConstraintFit => kernel::Reason::BetterConstraintFit,
            Self::HigherOriginality => kernel::Reason::HigherOriginality,
            Self::ClearerPrecision => kernel::Reason::ClearerPrecision,
            Self::TieEquivalent => kernel::Reason::TieEquivalent,
            Self::ChallengerRegression => kernel::Reason::ChallengerRegression,
            Self::InsufficientEvidence => kernel::Reason::InsufficientEvidence,
        }
    }

    const fn from_kernel(reason: kernel::Reason) -> Self {
        match reason {
            kernel::Reason::StrongerMechanism => Self::StrongerMechanism,
            kernel::Reason::BetterConstraintFit => Self::BetterConstraintFit,
            kernel::Reason::HigherOriginality => Self::HigherOriginality,
            kernel::Reason::ClearerPrecision => Self::ClearerPrecision,
            kernel::Reason::TieEquivalent => Self::TieEquivalent,
            kernel::Reason::ChallengerRegression => Self::ChallengerRegression,
            kernel::Reason::InsufficientEvidence => Self::InsufficientEvidence,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StopReason {
    PlanCompleted,
    BudgetHeadroomExhausted,
    DeadlineReachedWithIncumbent,
    IncumbentKeptAfterSlotUnknown,
    PrelaunchStoppedSelect,
    PrelaunchStoppedAdditionalPitches,
    PrelaunchStoppedSharpen,
    NoValidCandidate,
    AbortedBudget,
    AbortedDeadline,
    AbortedUnknown,
    AbortedPrelaunch,
    InterruptedRecovery,
    Retired,
    Invalidated,
}

impl StopReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::PlanCompleted => "plan_completed",
            Self::BudgetHeadroomExhausted => "budget_headroom_exhausted",
            Self::DeadlineReachedWithIncumbent => "deadline_reached_with_incumbent",
            Self::IncumbentKeptAfterSlotUnknown => "incumbent_kept_after_slot_unknown",
            Self::PrelaunchStoppedSelect => "prelaunch_stopped_select",
            Self::PrelaunchStoppedAdditionalPitches => "prelaunch_stopped_additional_pitches",
            Self::PrelaunchStoppedSharpen => "prelaunch_stopped_sharpen",
            Self::NoValidCandidate => "no_valid_candidate",
            Self::AbortedBudget => "aborted_budget",
            Self::AbortedDeadline => "aborted_deadline",
            Self::AbortedUnknown => "aborted_unknown",
            Self::AbortedPrelaunch => "aborted_prelaunch",
            Self::InterruptedRecovery => "interrupted_recovery",
            Self::Retired => "retired",
            Self::Invalidated => "invalidated",
        }
    }

    pub(crate) const fn run_status_without_winner(self) -> &'static str {
        match self {
            Self::AbortedBudget => "aborted_budget",
            Self::AbortedDeadline => "aborted_deadline",
            Self::AbortedUnknown => "aborted_unknown",
            Self::Retired => "retired",
            Self::AbortedPrelaunch | Self::InterruptedRecovery | Self::Invalidated => {
                "aborted_error"
            }
            _ => "completed_no_winner",
        }
    }

    const fn from_kernel(stop: kernel::Stop) -> Self {
        match stop {
            kernel::Stop::PlanCompleted => Self::PlanCompleted,
            kernel::Stop::BudgetHeadroomExhausted => Self::BudgetHeadroomExhausted,
            kernel::Stop::DeadlineReachedWithIncumbent => Self::DeadlineReachedWithIncumbent,
            kernel::Stop::IncumbentKeptAfterSlotUnknown => Self::IncumbentKeptAfterSlotUnknown,
            kernel::Stop::PrelaunchStoppedSelect => Self::PrelaunchStoppedSelect,
            kernel::Stop::PrelaunchStoppedAdditionalPitches => {
                Self::PrelaunchStoppedAdditionalPitches
            }
            kernel::Stop::PrelaunchStoppedSharpen => Self::PrelaunchStoppedSharpen,
            kernel::Stop::NoValidCandidate => Self::NoValidCandidate,
            kernel::Stop::AbortedBudget => Self::AbortedBudget,
            kernel::Stop::AbortedDeadline => Self::AbortedDeadline,
            kernel::Stop::AbortedUnknown => Self::AbortedUnknown,
            kernel::Stop::AbortedPrelaunch => Self::AbortedPrelaunch,
        }
    }
}

fn default_plan_retention_days() -> u32 {
    30
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FrozenPlan {
    pub database_id: String,
    pub operation_id: i64,
    pub work_key: String,
    pub pitch_count: u32,
    pub max_sharpen_rounds: u32,
    pub max_calls_per_run: u32,
    pub slot_timeout_seconds: u64,
    pub run_deadline_at: i64,
    #[serde(default = "default_plan_retention_days")]
    pub material_retention_days: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ObservedSlot {
    pub id: i64,
    pub slot_index: u32,
    pub stage: Stage,
    pub round: u32,
    pub parent_slot_id: Option<i64>,
    pub incumbent_slot_id: Option<i64>,
    pub challenger_slot_id: Option<i64>,
    pub launch_at: Option<i64>,
    pub execution: SlotExecution,
    pub outcome: SlotOutcome,
    pub decision: Option<SlotDecision>,
    pub answer_digest: Option<String>,
    pub incumbent_disqualified: bool,
    pub challenger_disqualified: bool,
}

impl ObservedSlot {
    pub(crate) fn charges_budget(&self) -> bool {
        kernel::charged(self.execution.into_kernel(), self.launch_at.is_some())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LoopDirective {
    Wait,
    RunPitch {
        slot_index: u32,
        pitch_index: u32,
    },
    RunSharpen {
        slot_index: u32,
        round: u32,
        parent_slot_id: i64,
    },
    RunSelect {
        slot_index: u32,
        round: u32,
        incumbent_slot_id: i64,
        challenger_slot_id: i64,
        presentation_order: PresentationOrder,
    },
    CommitWinner {
        slot_id: i64,
        stop_reason: StopReason,
    },
    CloseNoWinner {
        stop_reason: StopReason,
    },
}

/// Deterministic keyed presentation order to prevent A/B position bias in pairwise `Select`.
pub(crate) fn deterministic_presentation_order(
    database_id: &str,
    operation_id: i64,
    slot_index: u32,
) -> PresentationOrder {
    let mut digest = Sha256::new();
    digest.update(b"agmi.answerloop.order");
    digest.update((database_id.len() as u64).to_le_bytes());
    digest.update(database_id.as_bytes());
    digest.update(operation_id.to_le_bytes());
    digest.update(slot_index.to_le_bytes());
    if digest.finalize()[0] & 1 == 0 {
        PresentationOrder::IncumbentFirst
    } else {
        PresentationOrder::ChallengerFirst
    }
}

/// True when a `Select` challenger originated from `Stage::Sharpen` and therefore
/// requires a strict upgrade (`grade_chal > grade_inc`) to displace the incumbent.
pub(crate) fn challenger_requires_strict_upgrade(
    slots: &[ObservedSlot],
    challenger_slot_id: i64,
) -> bool {
    slots
        .iter()
        .any(|s| s.id == challenger_slot_id && s.stage == Stage::Sharpen)
}

/// Shared pure duplicate/disqualified candidate check used by both live AnswerLoop
/// commits (`store::answerloop`) and offline simulation (`simulate`).
/// Returns `Some(reason_code)` if `draft_digest` must be marked `CandidateInvalid`
/// without spending a `Select` call.
pub(crate) fn candidate_rejection_reason(
    stage: Stage,
    draft_digest: &str,
    incumbent_digest: Option<&str>,
    prior_slots: &[ObservedSlot],
) -> Option<&'static str> {
    if !matches!(stage, Stage::Pitch | Stage::Sharpen) {
        return None;
    }
    let digest_veto = disqualified_answer_digests(prior_slots).contains(draft_digest);
    if !kernel::eligible(true, false, digest_veto) {
        return Some("draft_matches_disqualified_answer");
    }
    if incumbent_digest == Some(draft_digest) {
        return Some(if stage == Stage::Pitch {
            "pitch_identical_to_incumbent"
        } else {
            "sharpen_identical_to_incumbent"
        });
    }
    None
}

#[cfg(test)]
pub(crate) fn clamped_slot_budget(
    slot_timeout_seconds: u64,
    remaining_wall_seconds: i64,
    remaining_monotonic: Option<std::time::Duration>,
) -> Option<std::time::Duration> {
    let wall_secs = u64::try_from(remaining_wall_seconds).ok()?;
    let slot_ns = slot_timeout_seconds.saturating_mul(1_000_000_000);
    let wall_ns = wall_secs.saturating_mul(1_000_000_000);
    let mono_ns = remaining_monotonic.map_or(u64::MAX, |d| {
        u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
    });
    kernel::clamp(slot_ns, wall_ns, mono_ns).map(std::time::Duration::from_nanos)
}

/// Collect answer digests permanently vetoed by ANY rule-violation `Select` verdict
/// (both-sided or one-sided, regardless of winner or presentation order).
pub(crate) fn disqualified_answer_digests(
    slots: &[ObservedSlot],
) -> std::collections::HashSet<&str> {
    let mut digests_by_slot = std::collections::HashMap::<i64, &str>::new();
    let mut vetoed = std::collections::HashSet::new();
    for slot in slots {
        if let Some(d) = slot.answer_digest.as_deref() {
            digests_by_slot.insert(slot.id, d);
        }
        if slot.execution == SlotExecution::Completed
            && slot.outcome == SlotOutcome::Captured
            && slot.stage == Stage::Select
        {
            if slot.incumbent_disqualified
                && let Some(inc) = slot.incumbent_slot_id
                && let Some(d) = digests_by_slot.get(&inc)
            {
                vetoed.insert(*d);
            }
            if slot.challenger_disqualified
                && let Some(chal) = slot.challenger_slot_id
                && let Some(d) = digests_by_slot.get(&chal)
            {
                vetoed.insert(*d);
            }
        }
    }
    vetoed
}

/// Derive the current verified incumbent slot purely from ordered observed slots.
/// Any candidate explicitly disqualified by a rule-violation `Select` verdict — whether
/// one-sided or both-sided, and regardless of winner or presentation order — AND any
/// later slot reproducing a vetoed answer's digest verbatim is permanently excluded and
/// can never remain incumbent or become dispatchable.
pub(crate) fn derive_incumbent(slots: &[ObservedSlot]) -> Option<i64> {
    let mut incumbent: Option<i64> = None;
    let mut disqualified = std::collections::HashSet::new();
    let mut digests_by_slot = std::collections::HashMap::<i64, &str>::new();
    let mut vetoed_digests = std::collections::HashSet::<&str>::new();
    let mut valid_candidates = std::collections::HashSet::<i64>::new();
    for slot in slots {
        if let Some(d) = slot.answer_digest.as_deref() {
            digests_by_slot.insert(slot.id, d);
        }
        if slot.execution != SlotExecution::Completed || slot.outcome != SlotOutcome::Captured {
            continue;
        }
        if matches!(slot.stage, Stage::Pitch | Stage::Sharpen)
            && slot.decision == Some(SlotDecision::CandidateValid)
        {
            valid_candidates.insert(slot.id);
        }
        if slot.stage == Stage::Select {
            if slot.incumbent_disqualified
                && let Some(inc) = slot.incumbent_slot_id
            {
                disqualified.insert(inc);
                if let Some(d) = digests_by_slot.get(&inc) {
                    vetoed_digests.insert(*d);
                }
                if incumbent == Some(inc) {
                    incumbent = None;
                }
            }
            if slot.challenger_disqualified
                && let Some(chal) = slot.challenger_slot_id
            {
                disqualified.insert(chal);
                if let Some(d) = digests_by_slot.get(&chal) {
                    vetoed_digests.insert(*d);
                }
                if incumbent == Some(chal) {
                    incumbent = None;
                }
            }
        }
        match (slot.stage, slot.decision) {
            (Stage::Pitch, Some(SlotDecision::CandidateValid)) if incumbent.is_none() => {
                let slot_veto = disqualified.contains(&slot.id);
                let digest_veto = slot
                    .answer_digest
                    .as_deref()
                    .is_some_and(|d| vetoed_digests.contains(d));
                if kernel::eligible(true, slot_veto, digest_veto) {
                    incumbent = Some(slot.id);
                }
            }
            (Stage::Select, Some(SlotDecision::PromoteChallenger)) => {
                if let Some(challenger) = slot.challenger_slot_id {
                    let valid = valid_candidates.contains(&challenger);
                    let slot_veto =
                        slot.challenger_disqualified || disqualified.contains(&challenger);
                    let digest_veto = digests_by_slot
                        .get(&challenger)
                        .is_some_and(|d| vetoed_digests.contains(d));
                    if kernel::eligible(valid, slot_veto, digest_veto) {
                        incumbent = Some(challenger);
                    }
                }
            }
            _ => {}
        }
    }
    incumbent.filter(|id| {
        let valid = valid_candidates.contains(id);
        let slot_veto = disqualified.contains(id);
        let digest_veto = digests_by_slot
            .get(id)
            .is_some_and(|d| vetoed_digests.contains(d));
        kernel::eligible(valid, slot_veto, digest_veto)
    })
}

pub(crate) fn winner_eligible(slots: &[ObservedSlot], slot_id: i64) -> bool {
    let mut disqualified = std::collections::HashSet::new();
    let mut digests_by_slot = std::collections::HashMap::<i64, &str>::new();
    let mut vetoed_digests = std::collections::HashSet::<&str>::new();
    let mut valid = false;
    for slot in slots {
        if let Some(d) = slot.answer_digest.as_deref() {
            digests_by_slot.insert(slot.id, d);
        }
        if slot.execution != SlotExecution::Completed || slot.outcome != SlotOutcome::Captured {
            continue;
        }
        if slot.id == slot_id
            && matches!(slot.stage, Stage::Pitch | Stage::Sharpen)
            && slot.decision == Some(SlotDecision::CandidateValid)
        {
            valid = true;
        }
        if slot.stage == Stage::Select {
            if slot.incumbent_disqualified
                && let Some(inc) = slot.incumbent_slot_id
            {
                disqualified.insert(inc);
                if let Some(d) = digests_by_slot.get(&inc) {
                    vetoed_digests.insert(*d);
                }
            }
            if slot.challenger_disqualified
                && let Some(chal) = slot.challenger_slot_id
            {
                disqualified.insert(chal);
                if let Some(d) = digests_by_slot.get(&chal) {
                    vetoed_digests.insert(*d);
                }
            }
        }
    }
    let slot_veto = disqualified.contains(&slot_id);
    let digest_veto = digests_by_slot
        .get(&slot_id)
        .is_some_and(|d| vetoed_digests.contains(d));
    kernel::eligible(valid, slot_veto, digest_veto)
}

pub(crate) fn next_directive(
    plan: &FrozenPlan,
    slots: &[ObservedSlot],
    remaining_work_budget: u64,
    now_at: i64,
) -> LoopDirective {
    let reserved = slots.iter().any(|s| s.execution == SlotExecution::Reserved);
    let incumbent = derive_incumbent(slots);
    let next_slot_index = slots
        .last()
        .map_or(0, |slot| slot.slot_index.saturating_add(1));
    let used_calls = slots.iter().filter(|s| s.charges_budget()).count() as u64;
    let pending_challenger = incumbent.and_then(|inc| {
        let challenger = slots
            .iter()
            .rev()
            .find(|s| matches!(s.stage, Stage::Pitch | Stage::Sharpen))?;
        if challenger.decision != Some(SlotDecision::CandidateValid) || challenger.id == inc {
            return None;
        }
        let already_compared = slots.iter().any(|s| {
            s.stage == Stage::Select
                && s.incumbent_slot_id == Some(inc)
                && s.challenger_slot_id == Some(challenger.id)
                && matches!(
                    s.decision,
                    Some(SlotDecision::KeepIncumbent | SlotDecision::PromoteChallenger)
                )
        });
        (!already_compared).then_some(challenger)
    });
    let pitches_attempted = slots.iter().filter(|s| s.stage == Stage::Pitch).count() as u32;
    let sharpen_rounds_attempted =
        slots.iter().filter(|s| s.stage == Stage::Sharpen).count() as u32;
    let progress = kernel::Progress {
        reserved,
        unknown: slots.iter().any(|s| s.execution == SlotExecution::Unknown),
        expired: now_at >= plan.run_deadline_at,
        incumbent: incumbent.is_some(),
        challenger: pending_challenger.is_some(),
        select_not_started: slots
            .iter()
            .any(|s| s.stage == Stage::Select && s.execution == SlotExecution::NotStarted),
        pitch_not_started: slots
            .iter()
            .rev()
            .find(|s| s.stage == Stage::Pitch)
            .is_some_and(|s| s.execution == SlotExecution::NotStarted),
        sharpen_not_started: slots
            .iter()
            .rev()
            .find(|s| s.stage == Stage::Sharpen)
            .is_some_and(|s| s.execution == SlotExecution::NotStarted),
        pitches: u8::try_from(pitches_attempted).unwrap_or(u8::MAX),
        pitch_limit: u8::try_from(plan.pitch_count).unwrap_or(u8::MAX),
        sharpens: u8::try_from(sharpen_rounds_attempted).unwrap_or(u8::MAX),
        sharpen_limit: u8::try_from(plan.max_sharpen_rounds).unwrap_or(u8::MAX),
        exposure: kernel::Exposure {
            run_cap: u64::from(plan.max_calls_per_run),
            work_cap: remaining_work_budget,
            run_used: used_calls,
            work_used: 0,
        },
    };
    let _ = kernel::remaining(progress.exposure);
    match kernel::next_directive(&progress) {
        kernel::Directive::Wait => LoopDirective::Wait,
        kernel::Directive::Run(kernel::Stage::Select) => {
            let inc = incumbent.expect("incumbent required for select");
            let ch = pending_challenger.expect("challenger required for select");
            LoopDirective::RunSelect {
                slot_index: next_slot_index,
                round: ch.round,
                incumbent_slot_id: inc,
                challenger_slot_id: ch.id,
                presentation_order: deterministic_presentation_order(
                    &plan.database_id,
                    plan.operation_id,
                    next_slot_index,
                ),
            }
        }
        kernel::Directive::Run(kernel::Stage::Pitch) => LoopDirective::RunPitch {
            slot_index: next_slot_index,
            pitch_index: pitches_attempted,
        },
        kernel::Directive::Run(kernel::Stage::Sharpen) => LoopDirective::RunSharpen {
            slot_index: next_slot_index,
            round: sharpen_rounds_attempted + 1,
            parent_slot_id: incumbent.expect("incumbent required for sharpen"),
        },
        kernel::Directive::Commit(stop) => LoopDirective::CommitWinner {
            slot_id: incumbent.expect("incumbent required for winner commit"),
            stop_reason: StopReason::from_kernel(stop),
        },
        kernel::Directive::Close(stop) => LoopDirective::CloseNoWinner {
            stop_reason: StopReason::from_kernel(stop),
        },
    }
}

#[cfg(test)]
#[path = "answerloop_tests.rs"]
mod tests;
