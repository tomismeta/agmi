//! Pure-Rust AnswerLoop multi-step preparation policy.
//!
//! Deterministic state machine: proposes the next stage, winner commit, or
//! non-winner close from frozen plan settings and observed slot outcomes.
//! Never accesses SQLite, spawns processes, reads credentials, or submits work.

use crate::decision::answer_loop as kernel;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
    let verdict = decode_select_verdict(raw)?;
    let preserves_a = verdict.get("preserves_rules_a")?.as_bool()?;
    let preserves_b = verdict.get("preserves_rules_b")?.as_bool()?;
    Some(order.rule_disqualifications(preserves_a, preserves_b))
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
mod tests {
    use super::*;

    fn plan(pitches: u32, sharpens: u32, max_calls: u32) -> FrozenPlan {
        FrozenPlan {
            database_id: "0123456789abcdef0123456789abcdef".into(),
            operation_id: 42,
            work_key: "epoch-7".into(),
            pitch_count: pitches,
            max_sharpen_rounds: sharpens,
            max_calls_per_run: max_calls,
            slot_timeout_seconds: 300,
            run_deadline_at: 10_000,
            material_retention_days: 30,
        }
    }

    fn slot(
        id: i64,
        slot_index: u32,
        stage: Stage,
        execution: SlotExecution,
        outcome: SlotOutcome,
        decision: Option<SlotDecision>,
    ) -> ObservedSlot {
        ObservedSlot {
            id,
            slot_index,
            stage,
            round: 0,
            parent_slot_id: None,
            incumbent_slot_id: None,
            challenger_slot_id: None,
            launch_at: matches!(execution, SlotExecution::Completed | SlotExecution::Unknown)
                .then_some(1_000),
            execution,
            outcome,
            decision,
            answer_digest: None,
            incumbent_disqualified: false,
            challenger_disqualified: false,
        }
    }

    #[test]
    fn pitch_zero_invalid_then_pitch_one_valid_becomes_incumbent_without_self_select() {
        let p = plan(2, 0, 6);
        let s0 = slot(
            10,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Invalid,
            Some(SlotDecision::CandidateInvalid),
        );
        assert_eq!(
            next_directive(&p, std::slice::from_ref(&s0), 10, 1_000),
            LoopDirective::RunPitch {
                slot_index: 1,
                pitch_index: 1
            }
        );
        let s1 = slot(
            11,
            1,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        assert_eq!(derive_incumbent(&[s0.clone(), s1.clone()]), Some(11));
        assert_eq!(
            next_directive(&p, &[s0, s1], 10, 1_000),
            LoopDirective::CommitWinner {
                slot_id: 11,
                stop_reason: StopReason::PlanCompleted
            }
        );
    }

    #[test]
    fn select_unknown_keeps_verified_incumbent_and_stops_inference() {
        let p = plan(2, 2, 10);
        let s0 = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        let s1 = slot(
            2,
            1,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        let mut s2 = slot(
            3,
            2,
            Stage::Select,
            SlotExecution::Unknown,
            SlotOutcome::Unknown,
            Some(SlotDecision::NoDecision),
        );
        s2.incumbent_slot_id = Some(1);
        s2.challenger_slot_id = Some(2);
        assert_eq!(
            next_directive(&p, &[s0, s1, s2], 10, 1_000),
            LoopDirective::CommitWinner {
                slot_id: 1,
                stop_reason: StopReason::IncumbentKeptAfterSlotUnknown
            }
        );
    }

    #[test]
    fn select_not_started_halts_immediately_before_spending_more_calls() {
        let p = plan(3, 2, 10);
        let s0 = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        let s1 = slot(
            2,
            1,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        let mut s2 = slot(
            3,
            2,
            Stage::Select,
            SlotExecution::NotStarted,
            SlotOutcome::NotStarted,
            Some(SlotDecision::KeepIncumbent),
        );
        s2.incumbent_slot_id = Some(1);
        s2.challenger_slot_id = Some(2);
        assert_eq!(
            next_directive(&p, &[s0, s1, s2], 10, 1_000),
            LoopDirective::CommitWinner {
                slot_id: 1,
                stop_reason: StopReason::PrelaunchStoppedSelect
            }
        );
    }

    #[test]
    fn headroom_reservation_requires_two_calls_before_optional_pitch_or_sharpen() {
        let p = plan(2, 1, 10);
        let s0 = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        // Only 1 remaining work-key budget left -> cannot afford Pitch + Select.
        assert_eq!(
            next_directive(&p, &[s0], 1, 1_000),
            LoopDirective::CommitWinner {
                slot_id: 1,
                stop_reason: StopReason::BudgetHeadroomExhausted
            }
        );
    }

    #[test]
    fn pairwise_presentation_order_enforces_symmetry_strict_upgrade_and_contradiction_guards() {
        let tie = SelectVerdict {
            choice: SelectChoice::Tie,
            reason_code: SelectReasonCode::TieEquivalent,
            grade_a: 2,
            grade_b: 2,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        assert_eq!(
            PresentationOrder::IncumbentFirst.resolve_verdict(tie, true),
            (SlotDecision::KeepIncumbent, "incumbent_kept_tie")
        );
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(tie, true),
            (SlotDecision::KeepIncumbent, "incumbent_kept_tie")
        );

        // Contradictory winner choice with insufficient_evidence never promotes in either order.
        for (order, choice) in [
            (PresentationOrder::IncumbentFirst, SelectChoice::B),
            (PresentationOrder::ChallengerFirst, SelectChoice::A),
        ] {
            let contradictory = SelectVerdict {
                choice,
                reason_code: SelectReasonCode::InsufficientEvidence,
                grade_a: 2,
                grade_b: 2,
                preserves_rules_a: true,
                preserves_rules_b: true,
            };
            assert_eq!(
                order.resolve_verdict(contradictory, false),
                (
                    SlotDecision::KeepIncumbent,
                    "incumbent_kept_contradictory_reason"
                )
            );
        }

        // Sharpen promotion at passing grades (2 vs 2 and 3 vs 3) promotes on an explicit
        // non-tie blind Select win with rules preserved, while weak grades (0/1) still require
        // a strict grade gain, and ties/regressions keep the incumbent.
        let equal_passing_grade_a_wins = SelectVerdict {
            choice: SelectChoice::A,
            reason_code: SelectReasonCode::StrongerMechanism,
            grade_a: 2,
            grade_b: 2,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(equal_passing_grade_a_wins, false),
            (SlotDecision::PromoteChallenger, "stronger_mechanism")
        );
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(equal_passing_grade_a_wins, true),
            (SlotDecision::PromoteChallenger, "stronger_mechanism")
        );
        let equal_weak_grade_a_wins = SelectVerdict {
            choice: SelectChoice::A,
            reason_code: SelectReasonCode::StrongerMechanism,
            grade_a: 1,
            grade_b: 1,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(equal_weak_grade_a_wins, false),
            (SlotDecision::PromoteChallenger, "stronger_mechanism")
        );
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(equal_weak_grade_a_wins, true),
            (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_no_grade_improvement"
            )
        );
        let equal_zero_grade_a_wins = SelectVerdict {
            grade_a: 0,
            grade_b: 0,
            ..equal_weak_grade_a_wins
        };
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(equal_zero_grade_a_wins, true),
            (
                SlotDecision::KeepIncumbent,
                "incumbent_kept_no_grade_improvement"
            )
        );

        // At the rubric ceiling (3 vs 3), an explicit non-tie blind Select win promotes a
        // Sharpen challenger, while ties and regressions still keep the incumbent.
        let ceiling_win = SelectVerdict {
            choice: SelectChoice::B,
            reason_code: SelectReasonCode::ClearerPrecision,
            grade_a: 3,
            grade_b: 3,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        assert_eq!(
            PresentationOrder::IncumbentFirst.resolve_verdict(ceiling_win, true),
            (SlotDecision::PromoteChallenger, "clearer_precision")
        );
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(ceiling_win, true),
            (SlotDecision::KeepIncumbent, "clearer_precision")
        );
        let ceiling_tie = SelectVerdict {
            choice: SelectChoice::Tie,
            reason_code: SelectReasonCode::TieEquivalent,
            grade_a: 3,
            grade_b: 3,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        assert_eq!(
            PresentationOrder::IncumbentFirst.resolve_verdict(ceiling_tie, true),
            (SlotDecision::KeepIncumbent, "incumbent_kept_tie")
        );

        // Mirror the canary rule-disqualified verdict under both presentation orders:
        // identical role-relative decision & disqualification regardless of A/B slot order.
        let canary_chal_first = SelectVerdict {
            choice: SelectChoice::A,
            reason_code: SelectReasonCode::BetterConstraintFit,
            grade_a: 3,
            grade_b: 2,
            preserves_rules_a: true,
            preserves_rules_b: false,
        };
        let canary_inc_first = SelectVerdict {
            choice: SelectChoice::B,
            reason_code: SelectReasonCode::BetterConstraintFit,
            grade_a: 2,
            grade_b: 3,
            preserves_rules_a: false,
            preserves_rules_b: true,
        };
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(canary_chal_first, false),
            (SlotDecision::PromoteChallenger, "better_constraint_fit")
        );
        assert_eq!(
            PresentationOrder::IncumbentFirst.resolve_verdict(canary_inc_first, false),
            (SlotDecision::PromoteChallenger, "better_constraint_fit")
        );
        assert_eq!(
            PresentationOrder::ChallengerFirst.rule_disqualifications(true, false),
            (true, false)
        );
        assert_eq!(
            PresentationOrder::IncumbentFirst.rule_disqualifications(false, true),
            (true, false)
        );

        // Blind vocabulary excludes ChallengerRegression, while historical bound verdicts
        // carrying ChallengerRegression still decode and replay cleanly.
        assert!(!SelectReasonCode::BLIND_ALL.contains(&SelectReasonCode::ChallengerRegression));
        assert!(SelectReasonCode::ALL.contains(&SelectReasonCode::ChallengerRegression));
        let historical_verdict = SelectVerdict {
            choice: SelectChoice::A,
            reason_code: SelectReasonCode::ChallengerRegression,
            grade_a: 3,
            grade_b: 1,
            preserves_rules_a: true,
            preserves_rules_b: false,
        };
        let encoded = encode_select_evidence("legacy-inv-1", historical_verdict, "Legacy verdict.");
        let decoded = decode_select_evidence_typed(&encoded).expect("legacy verdict decodes");
        assert_eq!(decoded.invocation_id.as_deref(), Some("legacy-inv-1"));
        assert_eq!(decoded.verdict, historical_verdict);
        assert_eq!(
            PresentationOrder::IncumbentFirst.resolve_verdict(decoded.verdict, false),
            (SlotDecision::KeepIncumbent, "challenger_regression")
        );

        // Rule-losing challenger never promotes even with a higher grade.
        for (order, choice, pa, pb, ga, gb) in [
            (
                PresentationOrder::IncumbentFirst,
                SelectChoice::B,
                true,
                false,
                2,
                3,
            ),
            (
                PresentationOrder::ChallengerFirst,
                SelectChoice::A,
                false,
                true,
                3,
                2,
            ),
        ] {
            let rule_lost = SelectVerdict {
                choice,
                reason_code: SelectReasonCode::StrongerMechanism,
                grade_a: ga,
                grade_b: gb,
                preserves_rules_a: pa,
                preserves_rules_b: pb,
            };
            assert_eq!(
                order.resolve_verdict(rule_lost, true),
                (
                    SlotDecision::KeepIncumbent,
                    "incumbent_kept_rules_not_preserved"
                )
            );
        }

        // Strictly higher grade + rules preserved promotes challenger in both orders.
        let strict_b = SelectVerdict {
            choice: SelectChoice::B,
            reason_code: SelectReasonCode::ClearerPrecision,
            grade_a: 2,
            grade_b: 3,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        assert_eq!(
            PresentationOrder::IncumbentFirst.resolve_verdict(strict_b, true),
            (SlotDecision::PromoteChallenger, "clearer_precision")
        );
        assert_eq!(
            PresentationOrder::ChallengerFirst.resolve_verdict(strict_b, true),
            (SlotDecision::KeepIncumbent, "clearer_precision")
        );

        // High #2: Tie where BOTH candidates violate rules must disqualify the incumbent
        // in both presentation orders and drive next_directive to CloseNoWinner (no dispatchable payload).
        let both_violate = SelectVerdict {
            choice: SelectChoice::Tie,
            reason_code: SelectReasonCode::TieEquivalent,
            grade_a: 2,
            grade_b: 2,
            preserves_rules_a: false,
            preserves_rules_b: false,
        };
        for order in [
            PresentationOrder::IncumbentFirst,
            PresentationOrder::ChallengerFirst,
        ] {
            let (dec, rsn) = order.resolve_verdict(both_violate, false);
            assert_eq!(dec, SlotDecision::NoDecision);
            assert_eq!(rsn, INCUMBENT_DISQUALIFIED_REASON);
            let (inc_disq, chal_disq) = order.rule_disqualifications(
                both_violate.preserves_rules_a,
                both_violate.preserves_rules_b,
            );
            assert!(inc_disq && chal_disq);

            let p0 = slot(
                1,
                0,
                Stage::Pitch,
                SlotExecution::Completed,
                SlotOutcome::Captured,
                Some(SlotDecision::CandidateValid),
            );
            let mut p1 = slot(
                2,
                1,
                Stage::Pitch,
                SlotExecution::Completed,
                SlotOutcome::Captured,
                Some(SlotDecision::CandidateValid),
            );
            p1.round = 1;
            let sel = ObservedSlot {
                id: 3,
                slot_index: 2,
                stage: Stage::Select,
                round: 1,
                parent_slot_id: None,
                incumbent_slot_id: Some(1),
                challenger_slot_id: Some(2),
                launch_at: Some(1_000),
                execution: SlotExecution::Completed,
                outcome: SlotOutcome::Captured,
                decision: Some(dec),
                answer_digest: None,
                incumbent_disqualified: inc_disq,
                challenger_disqualified: chal_disq,
            };
            let history = [p0, p1, sel];
            assert_eq!(derive_incumbent(&history), None);
            assert_eq!(
                next_directive(&plan(2, 1, 6), &history, 6, 1_500),
                LoopDirective::CloseNoWinner {
                    stop_reason: StopReason::NoValidCandidate,
                }
            );
        }

        // High #2: Rule eligibility precedes numeric grade — grade-2 compliant challenger
        // replaces grade-3 rule-violating incumbent in BOTH presentation orders!
        for (order, choice, ga, gb, pa, pb) in [
            (
                PresentationOrder::IncumbentFirst,
                SelectChoice::B,
                3,
                2,
                false,
                true,
            ),
            (
                PresentationOrder::ChallengerFirst,
                SelectChoice::A,
                2,
                3,
                true,
                false,
            ),
        ] {
            let verdict = SelectVerdict {
                choice,
                reason_code: SelectReasonCode::BetterConstraintFit,
                grade_a: ga,
                grade_b: gb,
                preserves_rules_a: pa,
                preserves_rules_b: pb,
            };
            assert_eq!(
                order.resolve_verdict(verdict, true),
                (SlotDecision::PromoteChallenger, "better_constraint_fit")
            );
        }

        // Low #2: Legacy plain-text JSON without explicit schema tag is ignored by decode_select_verdict.
        assert!(
            decode_select_verdict(
                r#"{"grade_a":99,"grade_b":0,"preserves_rules_a":true,"preserves_rules_b":false}"#
            )
            .is_none()
        );
        let encoded = encode_select_evidence(
            "inv-unit-select-1",
            SelectVerdict {
                choice: SelectChoice::B,
                reason_code: SelectReasonCode::StrongerMechanism,
                grade_a: 2,
                grade_b: 3,
                preserves_rules_a: true,
                preserves_rules_b: true,
            },
            "Candidate B has stronger causal proof.",
        );
        let decoded_ev = decode_select_evidence_typed(&encoded).unwrap();
        assert_eq!(
            decoded_ev.invocation_id.as_deref(),
            Some("inv-unit-select-1")
        );
        let decoded = decode_select_verdict(&encoded).unwrap();
        assert_eq!(decoded["grade_a"], 2);
        assert_eq!(decoded["grade_b"], 3);
    }

    #[test]
    fn policy_rules_cover_wait_deadlines_select_sharpen_and_derive_incumbent_guards() {
        let p = plan(2, 1, 10);
        // Rule 1: Reserved slot forces Wait.
        let r0 = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Reserved,
            SlotOutcome::Pending,
            None,
        );
        assert_eq!(
            next_directive(&p, std::slice::from_ref(&r0), 10, 1_000),
            LoopDirective::Wait
        );

        // Rule 3: Deadline reached without incumbent -> AbortedDeadline; with incumbent -> CommitWinner.
        assert_eq!(
            next_directive(&p, &[], 10, 10_000),
            LoopDirective::CloseNoWinner {
                stop_reason: StopReason::AbortedDeadline
            }
        );
        let p0 = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        assert_eq!(
            next_directive(&p, std::slice::from_ref(&p0), 10, 10_000),
            LoopDirective::CommitWinner {
                slot_id: 1,
                stop_reason: StopReason::DeadlineReachedWithIncumbent
            }
        );

        // Rule 4 + 6 + 7: Pitch 1 valid -> RunSelect -> PromoteChallenger -> RunSharpen -> RunSelect -> CommitWinner.
        let p1 = slot(
            2,
            1,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        let order2 = deterministic_presentation_order(&p.database_id, p.operation_id, 2);
        assert_eq!(
            order2,
            deterministic_presentation_order(&p.database_id, p.operation_id, 2)
        );
        assert_eq!(
            next_directive(&p, &[p0.clone(), p1.clone()], 10, 1_000),
            LoopDirective::RunSelect {
                slot_index: 2,
                round: 0,
                incumbent_slot_id: 1,
                challenger_slot_id: 2,
                presentation_order: order2,
            }
        );
        let mut sel1 = slot(
            3,
            2,
            Stage::Select,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::PromoteChallenger),
        );
        sel1.incumbent_slot_id = Some(1);
        sel1.challenger_slot_id = Some(2);
        assert_eq!(
            next_directive(&p, &[p0.clone(), p1.clone(), sel1.clone()], 10, 1_000),
            LoopDirective::RunSharpen {
                slot_index: 3,
                round: 1,
                parent_slot_id: 2,
            }
        );

        // derive_incumbent ignores non-Completed/Captured slots even if decision is spoofed.
        let mut bad_sel = sel1.clone();
        bad_sel.execution = SlotExecution::Unknown;
        bad_sel.outcome = SlotOutcome::Unknown;
        assert_eq!(derive_incumbent(&[p0.clone(), p1, bad_sel]), Some(1));

        // Rule 8: All pitches invalid -> NoValidCandidate.
        let inv0 = slot(
            10,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Invalid,
            Some(SlotDecision::CandidateInvalid),
        );
        let inv1 = slot(
            11,
            1,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Invalid,
            Some(SlotDecision::CandidateInvalid),
        );
        assert_eq!(
            next_directive(&p, &[inv0, inv1], 10, 1_000),
            LoopDirective::CloseNoWinner {
                stop_reason: StopReason::NoValidCandidate
            }
        );

        // Budget zero before first valid candidate -> AbortedBudget.
        assert_eq!(
            next_directive(&p, &[], 0, 1_000),
            LoopDirective::CloseNoWinner {
                stop_reason: StopReason::AbortedBudget
            }
        );
    }

    #[test]
    fn one_sided_rule_violations_permanently_veto_offending_digest_in_both_orders() {
        for order in [
            PresentationOrder::IncumbentFirst,
            PresentationOrder::ChallengerFirst,
        ] {
            let mut p0 = slot(
                1,
                0,
                Stage::Pitch,
                SlotExecution::Completed,
                SlotOutcome::Captured,
                Some(SlotDecision::CandidateValid),
            );
            p0.answer_digest = Some("digest-bad-a".into());
            let mut p1 = slot(
                2,
                1,
                Stage::Pitch,
                SlotExecution::Completed,
                SlotOutcome::Captured,
                Some(SlotDecision::CandidateValid),
            );
            p1.answer_digest = Some("digest-good-b".into());

            // Incumbent (A) violates hard rules, Challenger (B) passes -> Select promotes B.
            let (verdict, expected_inc_disq, expected_chal_disq) = match order {
                PresentationOrder::IncumbentFirst => (
                    SelectVerdict {
                        choice: SelectChoice::B,
                        reason_code: SelectReasonCode::BetterConstraintFit,
                        grade_a: 1,
                        grade_b: 3,
                        preserves_rules_a: false,
                        preserves_rules_b: true,
                    },
                    true,
                    false,
                ),
                PresentationOrder::ChallengerFirst => (
                    SelectVerdict {
                        choice: SelectChoice::A,
                        reason_code: SelectReasonCode::BetterConstraintFit,
                        grade_a: 3,
                        grade_b: 1,
                        preserves_rules_a: true,
                        preserves_rules_b: false,
                    },
                    true,
                    false,
                ),
            };
            let (dec, _) = order.resolve_verdict(verdict, false);
            assert_eq!(dec, SlotDecision::PromoteChallenger);
            let encoded = encode_select_evidence(
                &format!("inv-veto-{order:?}"),
                verdict,
                "One side broke rules.",
            );
            assert_eq!(
                decode_select_rule_disqualifications(&encoded, order),
                Some((expected_inc_disq, expected_chal_disq))
            );

            let mut sel1 = slot(
                3,
                2,
                Stage::Select,
                SlotExecution::Completed,
                SlotOutcome::Captured,
                Some(dec),
            );
            sel1.incumbent_slot_id = Some(1);
            sel1.challenger_slot_id = Some(2);
            sel1.incumbent_disqualified = expected_inc_disq;
            sel1.challenger_disqualified = expected_chal_disq;

            // Later pitch reproduces bad A verbatim; even if a spoofed Select promoted it,
            // both disqualified_answer_digests() and derive_incumbent() reject it permanently.
            let mut p2_clone = slot(
                4,
                3,
                Stage::Pitch,
                SlotExecution::Completed,
                SlotOutcome::Captured,
                Some(SlotDecision::CandidateValid),
            );
            p2_clone.answer_digest = Some("digest-bad-a".into());
            let mut sel2 = slot(
                5,
                4,
                Stage::Select,
                SlotExecution::Completed,
                SlotOutcome::Captured,
                Some(SlotDecision::PromoteChallenger),
            );
            sel2.incumbent_slot_id = Some(2);
            sel2.challenger_slot_id = Some(4);

            let history = [p0, p1, sel1, p2_clone, sel2];
            let vetoed = disqualified_answer_digests(&history);
            assert!(vetoed.contains("digest-bad-a"));
            assert!(!vetoed.contains("digest-good-b"));
            assert_eq!(derive_incumbent(&history), Some(2));
        }
    }

    #[test]
    fn naturalness_lint_catches_triplets_cramming_and_history_overlap() {
        let words = vec!["oasis".into(), "prism".into(), "yarrow".into()];
        let triplet = analyze_answer_naturalness(
            "An oasis forecast opens one. A prism fit opens one. A yarrow label opens one.",
            &words,
            &[],
        );
        assert!(triplet.one_word_sentence_triplet);
        assert!(!triplet.crammed_all_words_single_sentence);
        assert!(triplet.has_flags());

        let crammed = analyze_answer_naturalness(
            "An oasis prism yarrow index logs daily entries. Operators inspect receipts every morning.",
            &words,
            &[],
        );
        assert!(crammed.crammed_all_words_single_sentence);
        assert!(!crammed.one_word_sentence_triplet);

        let clean = analyze_answer_naturalness(
            "Operators publish oasis climate summaries through a prism audit log before release. Downstream analysts verify each yarrow batch against the oasis log.",
            &words,
            &[
                "Unrelated prior response describing queue thresholds and signature rotation."
                    .into(),
            ],
        );
        assert!(!clean.has_flags());
        assert_eq!(clean.max_history_trigram_overlap_pct, 0);

        let clean_three_sentences = analyze_answer_naturalness(
            "Admission to a fable illustration market requires a daily ID-bound hash with fifty leading zero bits. An unpredictable beacon pulse seeds each day's puzzles cleanly. The publisher verifies one hash and rejects any ledge sketch bid without valid proof.",
            &["pulse".into(), "ledge".into(), "fable".into()],
            &[],
        );
        assert!(
            !clean_three_sentences.one_word_sentence_triplet,
            "normal substantive three-sentence prose must not trigger choppy triplet lint"
        );

        let decimal = analyze_answer_naturalness(
            "Voltage and current determine power at 2.5 volts.",
            &["voltage".into(), "current".into(), "power".into()],
            &[],
        );
        assert!(!decimal.crammed_all_words_single_sentence);
        assert!(!decimal.has_flags());

        let recycled = analyze_answer_naturalness(
            "Operators publish oasis climate summaries through a prism audit log before release. Downstream analysts verify each yarrow batch.",
            &words,
            &["Operators publish oasis climate summaries through a prism audit log before release every Tuesday.".into()],
        );
        assert!(recycled.high_history_overlap);
        assert!(recycled.max_history_trigram_overlap_pct >= 25);
    }

    #[test]
    fn select_critique_resolves_ab_mapping_sanitizes_and_bounds() {
        let verdict = SelectVerdict {
            choice: SelectChoice::B,
            reason_code: SelectReasonCode::ClearerPrecision,
            grade_a: 2,
            grade_b: 3,
            preserves_rules_a: true,
            preserves_rules_b: true,
        };
        let encoded = encode_select_evidence(
            "inv-crit-1",
            verdict,
            "Candidate B explains\tthe mechanism\x07 clearly,\nwhile Candidate A hedges.",
        );
        // ChallengerFirst + target_is_incumbent=true => target was Candidate B (preferred=this_draft, grade 3 vs 2).
        let snap_b =
            decode_select_critique_for_slot(&encoded, PresentationOrder::ChallengerFirst, true)
                .unwrap();
        assert!(!snap_b.incumbent_was_a);
        assert_eq!(snap_b.preferred, "this_draft");
        assert_eq!((snap_b.own_grade, snap_b.other_grade), (3, 2));
        assert!(!snap_b.rationale.contains('\x07'));

        // ChallengerFirst + target_is_incumbent=false => target was Candidate A (preferred=opponent, grade 2 vs 3).
        let snap_a =
            decode_select_critique_for_slot(&encoded, PresentationOrder::ChallengerFirst, false)
                .unwrap();
        assert!(snap_a.incumbent_was_a);
        assert_eq!(snap_a.preferred, "opponent");
        assert_eq!((snap_a.own_grade, snap_a.other_grade), (2, 3));

        // Equal-grade 2/2 where choice flips A vs B must produce distinct preferred labels.
        let eq_a = SelectCritiqueSnapshot::from_verdict(
            SelectVerdict {
                choice: SelectChoice::A,
                reason_code: SelectReasonCode::ClearerPrecision,
                grade_a: 2,
                grade_b: 2,
                preserves_rules_a: true,
                preserves_rules_b: true,
            },
            "Preferred draft is sharper.",
            PresentationOrder::IncumbentFirst,
            true,
        );
        let eq_b = SelectCritiqueSnapshot::from_verdict(
            SelectVerdict {
                choice: SelectChoice::B,
                reason_code: SelectReasonCode::ClearerPrecision,
                grade_a: 2,
                grade_b: 2,
                preserves_rules_a: true,
                preserves_rules_b: true,
            },
            "Preferred draft is sharper.",
            PresentationOrder::IncumbentFirst,
            true,
        );
        assert_ne!(
            format_sharpen_critique(Some(&eq_a), &AnswerNaturalnessReport::default()),
            format_sharpen_critique(Some(&eq_b), &AnswerNaturalnessReport::default())
        );

        let (short_formatted, short_truncated) =
            format_sharpen_critique_checked(Some(&eq_a), &AnswerNaturalnessReport::default());
        assert!(!short_formatted.is_empty());
        assert!(!short_truncated);

        let long_snap = SelectCritiqueSnapshot {
            rationale: "改".repeat(1200),
            ..snap_b
        };
        let lint = AnswerNaturalnessReport {
            one_word_sentence_triplet: true,
            ..Default::default()
        };
        let (formatted, truncated) = format_sharpen_critique_checked(Some(&long_snap), &lint);
        assert!(truncated);
        assert_eq!(formatted, format_sharpen_critique(Some(&long_snap), &lint));
        assert!(formatted.len() <= MAX_SHARPEN_CRITIQUE_FORMAT_BYTES);
        assert!(formatted.contains("Naturalness lint notes:"));
        assert!(formatted.contains("Candidate B"));
        assert!(formatted.ends_with("..."));
    }

    #[test]
    fn exhaustive_resolve_verdict_symmetry_rule_precedence_and_strict_upgrade_proof() {
        let orders = [
            PresentationOrder::IncumbentFirst,
            PresentationOrder::ChallengerFirst,
        ];
        let choices = [SelectChoice::A, SelectChoice::B, SelectChoice::Tie];
        let reasons = [
            SelectReasonCode::StrongerMechanism,
            SelectReasonCode::TieEquivalent,
        ];
        let mut checked = 0usize;
        for order in orders {
            for preserves_a in [false, true] {
                for preserves_b in [false, true] {
                    for grade_a in 0u8..=3 {
                        for grade_b in 0u8..=3 {
                            for choice in choices {
                                for reason_code in reasons {
                                    for strict_upgrade in [false, true] {
                                        checked += 1;
                                        let verdict = SelectVerdict {
                                            choice,
                                            reason_code,
                                            grade_a,
                                            grade_b,
                                            preserves_rules_a: preserves_a,
                                            preserves_rules_b: preserves_b,
                                        };
                                        let (dec, rsn) =
                                            order.resolve_verdict(verdict, strict_upgrade);

                                        // 1. Exact A/B permutation symmetry: swapping A<->B and flipping order
                                        //    must produce the exact same decision and reason.
                                        let swapped_order = match order {
                                            PresentationOrder::IncumbentFirst => {
                                                PresentationOrder::ChallengerFirst
                                            }
                                            PresentationOrder::ChallengerFirst => {
                                                PresentationOrder::IncumbentFirst
                                            }
                                        };
                                        let swapped_choice = match choice {
                                            SelectChoice::A => SelectChoice::B,
                                            SelectChoice::B => SelectChoice::A,
                                            SelectChoice::Tie => SelectChoice::Tie,
                                        };
                                        let swapped_verdict = SelectVerdict {
                                            choice: swapped_choice,
                                            reason_code,
                                            grade_a: grade_b,
                                            grade_b: grade_a,
                                            preserves_rules_a: preserves_b,
                                            preserves_rules_b: preserves_a,
                                        };
                                        assert_eq!(
                                            (dec, rsn),
                                            swapped_order
                                                .resolve_verdict(swapped_verdict, strict_upgrade),
                                            "permutation symmetry violated"
                                        );

                                        // 2. Rule preservation precedence: rule-violating candidate NEVER wins or stays incumbent.
                                        let (inc_ok, ch_ok, inc_g, ch_g) = match order {
                                            PresentationOrder::IncumbentFirst => {
                                                (preserves_a, preserves_b, grade_a, grade_b)
                                            }
                                            PresentationOrder::ChallengerFirst => {
                                                (preserves_b, preserves_a, grade_b, grade_a)
                                            }
                                        };
                                        if !ch_ok {
                                            assert_ne!(
                                                dec,
                                                SlotDecision::PromoteChallenger,
                                                "rule-violating challenger must never promote"
                                            );
                                        }
                                        if !inc_ok {
                                            assert_ne!(
                                                dec,
                                                SlotDecision::KeepIncumbent,
                                                "rule-violating incumbent must never be kept"
                                            );
                                        }

                                        // 3. Strict upgrade invariant (Sharpen): when both preserve rules and
                                        //    strict_upgrade is required, challenger promotes only on ch_g > inc_g
                                        //    or at passing equal grades (inc_g >= 2 && ch_g == inc_g).
                                        if strict_upgrade
                                            && inc_ok
                                            && ch_ok
                                            && dec == SlotDecision::PromoteChallenger
                                        {
                                            assert!(
                                                ch_g > inc_g || (inc_g >= 2 && ch_g == inc_g),
                                                "strict upgrade violated: inc={inc_g} ch={ch_g}"
                                            );
                                        }
                                        if strict_upgrade
                                            && inc_ok
                                            && ch_ok
                                            && inc_g < 2
                                            && ch_g <= inc_g
                                        {
                                            assert_ne!(
                                                dec,
                                                SlotDecision::PromoteChallenger,
                                                "weak equal/lower sharpen must never promote: inc={inc_g} ch={ch_g}"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 1536);
    }

    #[test]
    fn shared_answerloop_helpers_enforce_strict_upgrade_rejection_precedence_and_budget_clamping() {
        let mut s_pitch = slot(
            1,
            0,
            Stage::Pitch,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        s_pitch.answer_digest = Some("digest-a".into());
        let mut s_sharpen = slot(
            2,
            1,
            Stage::Sharpen,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::CandidateValid),
        );
        s_sharpen.answer_digest = Some("digest-b".into());
        let mut s_sel_veto = slot(
            3,
            2,
            Stage::Select,
            SlotExecution::Completed,
            SlotOutcome::Captured,
            Some(SlotDecision::KeepIncumbent),
        );
        s_sel_veto.incumbent_slot_id = Some(1);
        s_sel_veto.challenger_slot_id = Some(2);
        s_sel_veto.challenger_disqualified = true;

        let slots = vec![s_pitch, s_sharpen, s_sel_veto];
        assert!(!challenger_requires_strict_upgrade(&slots, 1));
        assert!(challenger_requires_strict_upgrade(&slots, 2));
        assert!(!challenger_requires_strict_upgrade(&slots, 999));

        // Disqualified digest takes precedence even if it also matched incumbent.
        assert_eq!(
            candidate_rejection_reason(Stage::Pitch, "digest-b", Some("digest-b"), &slots),
            Some("draft_matches_disqualified_answer")
        );
        assert_eq!(
            candidate_rejection_reason(Stage::Pitch, "digest-a", Some("digest-a"), &slots),
            Some("pitch_identical_to_incumbent")
        );
        assert_eq!(
            candidate_rejection_reason(Stage::Sharpen, "digest-a", Some("digest-a"), &slots),
            Some("sharpen_identical_to_incumbent")
        );
        assert_eq!(
            candidate_rejection_reason(Stage::Sharpen, "digest-c", Some("digest-a"), &slots),
            None
        );

        assert_eq!(clamped_slot_budget(120, 0, None), None);
        assert_eq!(clamped_slot_budget(120, -5, None), None);
        assert_eq!(
            clamped_slot_budget(120, 60, Some(std::time::Duration::ZERO)),
            None
        );
        assert_eq!(
            clamped_slot_budget(120, 45, Some(std::time::Duration::from_secs(30))),
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(
            clamped_slot_budget(120, 45, Some(std::time::Duration::from_secs(90))),
            Some(std::time::Duration::from_secs(45))
        );
        assert_eq!(
            clamped_slot_budget(20, 45, None),
            Some(std::time::Duration::from_secs(20))
        );
    }
}
