#!/usr/bin/env python3
"""Authoritative Lean 4 and Kani formal-verification inventory checks for agmi."""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

FORBIDDEN_LEAN_RE = re.compile(r"\b(sorry|admit|native_decide|axiom|unsafe)\b")
ALLOWED_LEAN_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
LEAN_NAMESPACE_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][A-Za-z0-9_'.]*)\s*$")
LEAN_SECTION_RE = re.compile(r"^\s*section(?:\s+([A-Za-z_][A-Za-z0-9_'.]*))?\s*$")
LEAN_MUTUAL_RE = re.compile(r"^\s*mutual\s*$")
LEAN_END_RE = re.compile(r"^\s*end(?:\s+([A-Za-z_][A-Za-z0-9_'.]*))?\s*$")
LEAN_THEOREM_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*(?P<mods>(?:(?:private|protected|noncomputable|local|scoped|partial|unsafe)\s+)*)"
    r"(?P<kind>theorem|lemma)\s+(?P<name>[A-Za-z_][A-Za-z0-9_'.]*)\b"
)
LEAN_THEOREM_WORD_RE = re.compile(r"\b(?:theorem|lemma)\b")
LEAN_SCOPE_START_RE = re.compile(r"^\s*(?:namespace|section|mutual|end)\b")

# Authoritative CI-enforced Lean 4 theorem inventory across all 14 pure decision kernels.
EXPECTED_LEAN_THEOREMS: tuple[str, ...] = (
    # AnswerLoop (16)
    "Agmi.AnswerLoop.reservation_unique",
    "Agmi.AnswerLoop.no_launch_at_zero_headroom",
    "Agmi.AnswerLoop.zero_deadline_no_launch",
    "Agmi.AnswerLoop.charge_exact",
    "Agmi.AnswerLoop.launch_to_unknown_conserves_charge",
    "Agmi.AnswerLoop.unknown_stops_inference",
    "Agmi.AnswerLoop.unknown_only_verified_incumbent",
    "Agmi.AnswerLoop.veto_excludes_winner",
    "Agmi.AnswerLoop.swap_preserves_ruling",
    "Agmi.AnswerLoop.rule_failure_overrides_grade",
    "Agmi.AnswerLoop.equal_passing_promotes",
    "Agmi.AnswerLoop.strict_equal_low_keeps",
    "Agmi.AnswerLoop.lower_grade_blocked_if_incumbent_valid",
    "Agmi.AnswerLoop.allowance_includes_comparison",
    "Agmi.AnswerLoop.debit_step_bounded",
    "Agmi.AnswerLoop.debit_trace_bounded",
    # Fairness (13)
    "Agmi.Fairness.empty_iff_no_choice",
    "Agmi.Fairness.winner_is_eligible",
    "Agmi.Fairness.unserved_precedes_served",
    "Agmi.Fairness.minimum_freshness_due_lane",
    "Agmi.Fairness.reset_exactly_eligible",
    "Agmi.Fairness.excluded_bits_preserved",
    "Agmi.Fairness.winner_marked_served",
    "Agmi.Fairness.failed_admission_stutters",
    "Agmi.Fairness.miss_rank_decreases",
    "Agmi.Fairness.unserved_within_three",
    "Agmi.Fairness.continuous_within_five",
    "Agmi.Fairness.five_bound_tight",
    "Agmi.Fairness.infinite_opportunities_recur",
    # Reconciliation (14)
    "Agmi.Reconciliation.streak_bounded",
    "Agmi.Reconciliation.complete_404_advances",
    "Agmi.Reconciliation.transient_preserves_only_two",
    "Agmi.Reconciliation.other_resets",
    "Agmi.Reconciliation.retirement_requires_provenance_age_and_relevance",
    "Agmi.Reconciliation.blocking_never_decays",
    "Agmi.Reconciliation.retirement_no_replay_or_certainty_change",
    "Agmi.Reconciliation.closed_not_automatic",
    "Agmi.Reconciliation.cadence_floor_monotone",
    "Agmi.Reconciliation.child_depth_bounded",
    "Agmi.Reconciliation.complete_target_before_refresh",
    "Agmi.Reconciliation.partial_never_absent",
    "Agmi.Reconciliation.dispatch_requires_all_live_fences",
    "Agmi.Reconciliation.send_requires_commit_and_witness",
    # Lifecycle (26)
    "Agmi.Lifecycle.cancel_monotone",
    "Agmi.Lifecycle.rejected_preserves_restoration",
    "Agmi.Lifecycle.inherited_never_self_cancels",
    "Agmi.Lifecycle.cancelled_never_restores",
    "Agmi.Lifecycle.startup_requires_ready_selected_compatible",
    "Agmi.Lifecycle.clear_source_requires_no_commit",
    "Agmi.Lifecycle.approval_preserves_target_authority",
    "Agmi.Lifecycle.shift_preserves_inodes_and_token",
    "Agmi.Lifecycle.established_never_fresh",
    "Agmi.Lifecycle.crash_preserves_committed_prefix",
    "Agmi.Lifecycle.crash_preserves_supported",
    "Agmi.Lifecycle.stepProgress_sound",
    "Agmi.Lifecycle.supported_nonterminal_enabled",
    "Agmi.Lifecycle.progress_step_decreases",
    "Agmi.Lifecycle.progress_reachable_of_invariant",
    "Agmi.Lifecycle.preconversion_completable",
    "Agmi.Lifecycle.cancelled_preconversion_cleanup_reachable",
    "Agmi.Lifecycle.cancelled_after_switch_reachable",
    "Agmi.Lifecycle.approved_conversion_pinned_reachable",
    "Agmi.Lifecycle.preseal_shift_repreview_reachable",
    "Agmi.Lifecycle.sealed_uniform_shift_resume_reachable",
    "Agmi.Lifecycle.first_init_interruption_reachable",
    "Agmi.Lifecycle.supported_deadlock_free",
    "Agmi.Lifecycle.fair_run_eventually_terminal",
    "Agmi.Lifecycle.switch_crash_leaves_unloaded_supported",
    "Agmi.Lifecycle.post_switch_unloaded_recovery_reachable",
    # Outcome (18)
    "Agmi.Outcome.contradiction_no_replay",
    "Agmi.Outcome.malformed_no_authority",
    "Agmi.Outcome.mismatch_not_usable",
    "Agmi.Outcome.queue_implies_pending",
    "Agmi.Outcome.resource_scope_requires_bound_pending",
    "Agmi.Outcome.expiry_only_bound_undisputed",
    "Agmi.Outcome.dispute_survives_clean_expiry",
    "Agmi.Outcome.failure_not_receipt_final",
    "Agmi.Outcome.processed_requires_nonce",
    "Agmi.Outcome.unknown_registration_no_retry",
    "Agmi.Outcome.minimum_dominates_both",
    "Agmi.Outcome.registration_floor_saturates",
    "Agmi.Outcome.clean_refusal_reachable",
    "Agmi.Outcome.canonical_expiry_reachable",
    "Agmi.Outcome.usable_iff_authority",
    "Agmi.Outcome.terminal_markers_block_pending_refusal_expiry",
    "Agmi.Outcome.duplicate_flight_nonpending_conflict",
    "Agmi.Outcome.terminal_rejection_strict",
    # UpdatePolicy (16)
    "Agmi.UpdatePolicy.unsupported_precedes_identity",
    "Agmi.UpdatePolicy.identical_never_replaces",
    "Agmi.UpdatePolicy.older_dirty_unreleased_preserved",
    "Agmi.UpdatePolicy.same_commit_no_rebuild",
    "Agmi.UpdatePolicy.equal_version_no_replacement",
    "Agmi.UpdatePolicy.compare_requires_strict_successor",
    "Agmi.UpdatePolicy.available_iff_exact_descendant",
    "Agmi.UpdatePolicy.inverse_requires_exact_ancestry",
    "Agmi.UpdatePolicy.bad_compare_never_available",
    "Agmi.UpdatePolicy.foreign_pins_hide_good",
    "Agmi.UpdatePolicy.fresh_requires_active_success_and_time",
    "Agmi.UpdatePolicy.selected_digest_never_offers_self",
    "Agmi.UpdatePolicy.failed_or_elapsed_never_fresh",
    "Agmi.UpdatePolicy.comparison_finishes_in_two_steps",
    "Agmi.UpdatePolicy.eligible_successor_reachable",
    "Agmi.UpdatePolicy.fresh_good_visible_until_due",
    # OriginRouting (16)
    "Agmi.OriginRouting.effect_never_advances_on_http_or_post_send",
    "Agmi.OriginRouting.effect_never_stale_retries",
    "Agmi.OriginRouting.effect_advance_requires_preconnect_and_all_guards",
    "Agmi.OriginRouting.restriction_and_post_send_always_stop",
    "Agmi.OriginRouting.stale_retry_preserves_distinct_origin_budget",
    "Agmi.OriginRouting.attempt_budget_never_exceeds_cap",
    "Agmi.OriginRouting.fence_note_vetoes_prior_token",
    "Agmi.OriginRouting.fence_pending_blocks_all_secondary",
    "Agmi.OriginRouting.fence_capture_while_pending_never_allows",
    "Agmi.OriginRouting.fence_revoke_invalidates_prior_token",
    "Agmi.OriginRouting.effect_never_claims_primary_probe",
    "Agmi.OriginRouting.single_flight_probe_exclusive",
    "Agmi.OriginRouting.cancelled_probe_releases_exclusivity",
    "Agmi.OriginRouting.ordinary_mirror_success_preserves_state",
    "Agmi.OriginRouting.stale_generation_ignored",
    "Agmi.OriginRouting.probe_success_restores_primary",
    # Rebind (18)
    "Agmi.Rebind.absent_binding_never_mutates_without_ack",
    "Agmi.Rebind.old_location_present_blocks_interrupted_commit",
    "Agmi.Rebind.lost_witness_requires_ack",
    "Agmi.Rebind.approval_mismatch_never_mutates",
    "Agmi.Rebind.controller_active_or_pending_update_refuses",
    "Agmi.Rebind.witness_ahead_always_refuses",
    "Agmi.Rebind.established_marker_without_binding_refuses",
    "Agmi.Rebind.identity_or_db_mismatch_refuses",
    "Agmi.Rebind.relocation_requires_old_location_absent",
    "Agmi.Rebind.already_bound_and_delegated_never_mutate",
    "Agmi.Rebind.divergent_intent_halts",
    "Agmi.Rebind.anchors_durable_before_commit",
    "Agmi.Rebind.journal_commit_exactly_once",
    "Agmi.Rebind.binding_precedes_writer_marker",
    "Agmi.Rebind.ordinary_unpaused_writer_fenced_at_all_supported_states",
    "Agmi.Rebind.protocol_step_preserves_supported_and_decreases_rank",
    "Agmi.Rebind.verification_failure_is_uncertain",
    "Agmi.Rebind.supported_ready_reaches_complete_in_five_steps",
    # Pacing (12)
    "Agmi.Pacing.targeted_matches_half_age_cap",
    "Agmi.Pacing.ordinary_delay_bounded_by_max_delay",
    "Agmi.Pacing.ordinary_preserves_nominal_headroom",
    "Agmi.Pacing.server_floor_always_dominates",
    "Agmi.Pacing.backoff_floor_always_dominates",
    "Agmi.Pacing.failure_backoff_ignores_schedule",
    "Agmi.Pacing.healthy_success_bounded_above",
    "Agmi.Pacing.healthy_in_range_preserves_schedule",
    "Agmi.Pacing.extension_zero_when_ineligible_or_zero_cap",
    "Agmi.Pacing.extension_respects_all_caps",
    "Agmi.Pacing.extension_bounded_by_policy_ceiling",
    "Agmi.Pacing.discovery_failure_base_exact",
    # ReadDemand (12)
    "Agmi.ReadDemand.live_requires_current",
    "Agmi.ReadDemand.live_respects_floor",
    "Agmi.ReadDemand.join_requires_joinable_guard",
    "Agmi.ReadDemand.probe_requires_exclusivity",
    "Agmi.ReadDemand.dispatch_excludes_probe",
    "Agmi.ReadDemand.future_gate_defers",
    "Agmi.ReadDemand.fair_commit_mask",
    "Agmi.ReadDemand.history_requires_all_guards",
    "Agmi.ReadDemand.history_tiers_exact",
    "Agmi.ReadDemand.grant_requires_live_eligibility",
    "Agmi.ReadDemand.grant_never_renews_evidence",
    "Agmi.ReadDemand.wake_cannot_lower_floor",
    # CircuitBreaker (9)
    "Agmi.CircuitBreaker.ignored_event_preserves_generation",
    "Agmi.CircuitBreaker.open_has_bounded_delay",
    "Agmi.CircuitBreaker.probe_claim_unique",
    "Agmi.CircuitBreaker.release_owner_only",
    "Agmi.CircuitBreaker.class_loss_is_local",
    "Agmi.CircuitBreaker.limit_bounds",
    "Agmi.CircuitBreaker.filtered_budget_valid",
    "Agmi.CircuitBreaker.effects_unfiltered",
    "Agmi.CircuitBreaker.pairwise_filter_requires_overlap",
    # SpoolArbiter (17)
    "Agmi.SpoolArbiter.claim_void_exclusive",
    "Agmi.SpoolArbiter.not_started_requires_nonexecution_proof",
    "Agmi.SpoolArbiter.ever_claimed_never_refunded",
    "Agmi.SpoolArbiter.indeterminate_publish_is_not_refundable",
    "Agmi.SpoolArbiter.foreign_proof_never_replaced",
    "Agmi.SpoolArbiter.claim_requires_live_budget",
    "Agmi.SpoolArbiter.done_requires_bound_ontime_response",
    "Agmi.SpoolArbiter.late_or_abandoned_never_captured",
    "Agmi.SpoolArbiter.replay_requires_identical_semantics",
    "Agmi.SpoolArbiter.retired_id_never_republished",
    "Agmi.SpoolArbiter.live_waiter_blocks_abandonment",
    "Agmi.SpoolArbiter.hold_preserves_unresolved_claim",
    "Agmi.SpoolArbiter.unreadable_is_not_absent",
    "Agmi.SpoolArbiter.tombstone_precedes_live_removal",
    "Agmi.SpoolArbiter.gc_dependencies_precede_tombstone_removal",
    "Agmi.SpoolArbiter.cleanup_failure_preserves_fence",
    "Agmi.SpoolArbiter.recoverable_state_progress",
    # StoreControl (12)
    "Agmi.StoreControl.exact_shift_preserved",
    "Agmi.StoreControl.uniform_shift_symmetric",
    "Agmi.StoreControl.partial_refresh_absorbs_supported",
    "Agmi.StoreControl.unsupported_absorbs",
    "Agmi.StoreControl.uniform_lane_requires_continuity",
    "Agmi.StoreControl.stale_token_no_mutation",
    "Agmi.StoreControl.noop_preserves_revision",
    "Agmi.StoreControl.overflow_refuses_mutation",
    "Agmi.StoreControl.committed_increments_once",
    "Agmi.StoreControl.unreadable_seal_blocks_cleanup",
    "Agmi.StoreControl.mismatched_token_never_recovers",
    "Agmi.StoreControl.historical_seal_restricted",
    # ProfileSwitch (10)
    "Agmi.ProfileSwitch.commit_requires_drain_stopped_and_authority",
    "Agmi.ProfileSwitch.startup_requires_verified_active_unfenced",
    "Agmi.ProfileSwitch.no_implicit_target_resume",
    "Agmi.ProfileSwitch.resume_requires_selected_target_and_authority",
    "Agmi.ProfileSwitch.source_restore_requires_owned_and_exact_authority",
    "Agmi.ProfileSwitch.update_pending_always_holds",
    "Agmi.ProfileSwitch.foreign_or_corrupt_always_holds",
    "Agmi.ProfileSwitch.cancelled_never_commits_or_resumes",
    "Agmi.ProfileSwitch.crash_at_selected_preserves_monotonic_forward",
    "Agmi.ProfileSwitch.downgrade_refused_when_named_active_and_unaware",
)

# Authoritative CI-enforced Kani Rust proof harness inventory (private formal/kani crate).
EXPECTED_KANI_HARNESSES: frozenset[str] = frozenset(
    {
        # answer_loop (12)
        "decision::answer_loop::kani_proofs::a_approve",
        "decision::answer_loop::kani_proofs::a_charge",
        "decision::answer_loop::kani_proofs::a_clamp",
        "decision::answer_loop::kani_proofs::a_comparison_inductive",
        "decision::answer_loop::kani_proofs::a_comparison33_witness",
        "decision::answer_loop::kani_proofs::a_debit",
        "decision::answer_loop::kani_proofs::a_directive",
        "decision::answer_loop::kani_proofs::a_eligible",
        "decision::answer_loop::kani_proofs::a_run_inductive",
        "decision::answer_loop::kani_proofs::a_run32_witness",
        "decision::answer_loop::kani_proofs::a_swap",
        "decision::answer_loop::kani_proofs::a_verdict",
        # fairness (5)
        "decision::fairness::kani_proofs::f_bound5",
        "decision::fairness::kani_proofs::f_choice",
        "decision::fairness::kani_proofs::f_priority",
        "decision::fairness::kani_proofs::f_rank",
        "decision::fairness::kani_proofs::f_reset",
        # lifecycle (6)
        "decision::lifecycle::kani_proofs::l_cancel",
        "decision::lifecycle::kani_proofs::l_fresh",
        "decision::lifecycle::kani_proofs::l_migration",
        "decision::lifecycle::kani_proofs::l_progress_action",
        "decision::lifecycle::kani_proofs::l_startup",
        "decision::lifecycle::kani_proofs::l_terminal",
        # outcome (7)
        "decision::outcome::kani_proofs::o_expiry",
        "decision::outcome::kani_proofs::o_minima",
        "decision::outcome::kani_proofs::o_processed",
        "decision::outcome::kani_proofs::o_queue_scope",
        "decision::outcome::kani_proofs::o_receipt",
        "decision::outcome::kani_proofs::o_refusal",
        "decision::outcome::kani_proofs::o_registration",
        # reconciliation (7)
        "decision::reconciliation::kani_proofs::r_cadence",
        "decision::reconciliation::kani_proofs::r_child",
        "decision::reconciliation::kani_proofs::r_retired",
        "decision::reconciliation::kani_proofs::r_send",
        "decision::reconciliation::kani_proofs::r_settlement",
        "decision::reconciliation::kani_proofs::r_streak",
        "decision::reconciliation::kani_proofs::r_target",
        # update_policy (6)
        "decision::update_policy::kani_proofs::u_descendant",
        "decision::update_policy::kani_proofs::u_inverse",
        "decision::update_policy::kani_proofs::u_notice_scope",
        "decision::update_policy::kani_proofs::u_notice_time",
        "decision::update_policy::kani_proofs::u_precedence",
        "decision::update_policy::kani_proofs::u_progress",
        # origin_routing (6)
        "decision::origin_routing::kani_proofs::or_budget_bounds",
        "decision::origin_routing::kani_proofs::or_effect_conservation",
        "decision::origin_routing::kani_proofs::or_fence_monotone",
        "decision::origin_routing::kani_proofs::or_single_flight_probe",
        "decision::origin_routing::kani_proofs::or_stale_and_ordinary_invariance",
        "decision::origin_routing::kani_proofs::or_terminal_restriction",
        # rebind (6)
        "decision::rebind::kani_proofs::rb_five_step_bounded_termination",
        "decision::rebind::kani_proofs::rb_lost_witness_and_approval_gates",
        "decision::rebind::kani_proofs::rb_ordering_and_exactly_once_commit",
        "decision::rebind::kani_proofs::rb_protocol_fencing_and_monotonic_progress",
        "decision::rebind::kani_proofs::rb_relocation_and_delegation_boundaries",
        "decision::rebind::kani_proofs::rb_witness_sequence_and_identity_safety",
        # pacing (5)
        "decision::pacing::kani_proofs::p_targeted_matches_half_age",
        "decision::pacing::kani_proofs::p_ordinary_bounds_and_headroom",
        "decision::pacing::kani_proofs::p_durable_deadline_floors_and_clamp",
        "decision::pacing::kani_proofs::p_extension_caps_and_policy_ceiling",
        "decision::pacing::kani_proofs::p_discovery_failure_base",
        # read_demand (5)
        "decision::read_demand::kani_proofs::d_admission",
        "decision::read_demand::kani_proofs::d_join_probe",
        "decision::read_demand::kani_proofs::d_fair_commit",
        "decision::read_demand::kani_proofs::d_history",
        "decision::read_demand::kani_proofs::d_idle_wake",
        # circuit_breaker (6)
        "decision::circuit_breaker::kani_proofs::c_open",
        "decision::circuit_breaker::kani_proofs::c_owner",
        "decision::circuit_breaker::kani_proofs::c_isolation",
        "decision::circuit_breaker::kani_proofs::c_window",
        "decision::circuit_breaker::kani_proofs::c_budget",
        "decision::circuit_breaker::kani_proofs::c_filter",
        # spool_arbiter (9)
        "decision::spool_arbiter::kani_proofs::sp_publish_conservation",
        "decision::spool_arbiter::kani_proofs::sp_claim_void_race",
        "decision::spool_arbiter::kani_proofs::sp_ownership_and_capacity",
        "decision::spool_arbiter::kani_proofs::sp_deadline_edges",
        "decision::spool_arbiter::kani_proofs::sp_response_binding",
        "decision::spool_arbiter::kani_proofs::sp_replay_and_retirement",
        "decision::spool_arbiter::kani_proofs::sp_recovery_policy",
        "decision::spool_arbiter::kani_proofs::sp_reverse_cleanup",
        "decision::spool_arbiter::kani_proofs::sp_bounded_trace",
        # store_control (3)
        "decision::store_control::kani_proofs::sc_device_shift",
        "decision::store_control::kani_proofs::sc_lane_cas",
        "decision::store_control::kani_proofs::sc_seal_admissibility",
        # profile_switch (6)
        "decision::profile_switch::kani_proofs::ps_commit_requires_drain_stopped_authority",
        "decision::profile_switch::kani_proofs::ps_startup_requires_selected_verified_unfenced",
        "decision::profile_switch::kani_proofs::ps_no_implicit_target_resume_or_stale_source_restore",
        "decision::profile_switch::kani_proofs::ps_update_pending_or_foreign_always_holds",
        "decision::profile_switch::kani_proofs::ps_crash_after_selection_is_monotonic",
        "decision::profile_switch::kani_proofs::ps_downgrade_fence_requires_default_or_aware_target",
    }
)

# Exact number of Kani harnesses containing `kani::cover!` statements (all 89 harnesses across
# all 14 kernels). Kani 0.68.0 `--output-format terse` emits one
# `** X of Y cover properties satisfied` line per harness that declares cover properties.
EXPECTED_KANI_COVER_SUMMARIES = 89
KANI_COVER_SUMMARY_RE = re.compile(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+cover properties satisfied")


def strip_lean_comments_and_protocol_strings(
    src: str,
    allow_protocol_literals: bool,
    *,
    strip_all_strings: bool = False,
) -> str:
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        if src[i : i + 2] == "--":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if src[i : i + 2] == "/-":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i : i + 2] == "/-":
                    depth += 1
                    i += 2
                elif src[i : i + 2] == "-/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        if src[i] == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            end_char = None
            if i + 2 < n and src[i + 1] == "\\":
                j = i + 2
                if src[j] in ("x", "u") and j + 1 < n:
                    j += 1
                    while j < n and src[j] not in ("'", "\n", "\r"):
                        j += 1
                    if j < n and src[j] == "'":
                        end_char = j + 1
                elif j + 1 < n and src[j] not in ("\n", "\r") and src[j + 1] == "'":
                    end_char = j + 2
            elif i + 2 < n and src[i + 1] not in ("'", "\n", "\r") and src[i + 2] == "'":
                end_char = i + 3
            if end_char is not None:
                out.append("' '" if strip_all_strings else src[i:end_char])
                i = end_char
                continue
        if src[i] == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            lit = src[i:j]
            if strip_all_strings:
                out.extend("\n" for ch in lit if ch == "\n")
                out.append('""')
            elif allow_protocol_literals and lit in ('"R.admit"', '"R.admit expects 1 argument"'):
                out.append('""')
            else:
                out.append(lit)
            i = j
            continue
        out.append(src[i])
        i += 1
    return "".join(out)


def extract_declared_lean_theorems(lean_files: list[pathlib.Path]) -> set[str]:
    declared: set[str] = set()
    for path in lean_files:
        stripped = strip_lean_comments_and_protocol_strings(
            path.read_text(encoding="utf-8"),
            allow_protocol_literals=False,
            strip_all_strings=True,
        )
        scopes: list[tuple[str, str | None]] = []
        for lineno, line in enumerate(stripped.splitlines(), start=1):
            m_ns = LEAN_NAMESPACE_RE.match(line)
            if m_ns:
                for seg in m_ns.group(1).split("."):
                    scopes.append(("ns", seg))
                continue
            m_sec = LEAN_SECTION_RE.match(line)
            if m_sec:
                if m_sec.group(1):
                    for seg in m_sec.group(1).split("."):
                        scopes.append(("section", seg))
                else:
                    scopes.append(("section", None))
                continue
            if LEAN_MUTUAL_RE.match(line):
                scopes.append(("mutual", None))
                continue
            m_end = LEAN_END_RE.match(line)
            if m_end:
                target = m_end.group(1)
                if target is None:
                    if not scopes:
                        raise SystemExit(f"unbalanced Lean 'end' at {path}:{lineno}")
                    scopes.pop()
                else:
                    for seg in reversed(target.split(".")):
                        if not scopes or scopes[-1][1] != seg:
                            raise SystemExit(
                                f"mismatched Lean 'end {target}' at {path}:{lineno} "
                                f"(active scopes: {scopes!r})"
                            )
                        scopes.pop()
                continue
            if LEAN_SCOPE_START_RE.match(line):
                raise SystemExit(
                    f"unparseable Lean scope directive at {path}:{lineno}: {line.strip()!r}"
                )

            m_thm = LEAN_THEOREM_RE.match(line)
            if m_thm:
                mods = m_thm.group("mods").split()
                if "private" in mods:
                    continue
                name = m_thm.group("name")
                if name.startswith("_root_."):
                    full_name = name[len("_root_.") :]
                else:
                    ns_parts = [seg for kind, seg in scopes if kind == "ns" and seg is not None]
                    full_name = ".".join(ns_parts + [name])
                if full_name in declared:
                    raise SystemExit(
                        f"duplicate public Lean theorem declaration {full_name!r} at {path}:{lineno}"
                    )
                declared.add(full_name)
                continue
            if LEAN_THEOREM_WORD_RE.search(line):
                raise SystemExit(
                    f"unparseable Lean theorem/lemma declaration at {path}:{lineno}: {line.strip()!r}"
                )
    return declared


def cmd_lean(args: argparse.Namespace) -> int:
    lean_dir = pathlib.Path(args.lean_dir)
    if not lean_dir.is_dir():
        raise SystemExit(f"Lean directory not found: {lean_dir}")

    expected_set = set(EXPECTED_LEAN_THEOREMS)
    if len(expected_set) != len(EXPECTED_LEAN_THEOREMS):
        raise SystemExit("EXPECTED_LEAN_THEOREMS contains duplicate entries")

    lean_files = [p for p in sorted(lean_dir.rglob("*.lean")) if ".lake" not in p.parts]
    if not lean_files:
        raise SystemExit(f"No .lean files found under {lean_dir}")

    for path in lean_files:
        code_only = strip_lean_comments_and_protocol_strings(
            path.read_text(encoding="utf-8"),
            path.name == "Main.lean",
        )
        match = FORBIDDEN_LEAN_RE.search(code_only)
        if match:
            raise SystemExit(f"forbidden Lean construct {match.group(0)!r} in {path}")

    declared = extract_declared_lean_theorems(lean_files)
    missing_decl = sorted(expected_set - declared)
    extra_decl = sorted(declared - expected_set)
    if missing_decl or extra_decl:
        raise SystemExit(
            f"Lean theorem inventory drift: missing={missing_decl} extra={extra_decl}"
        )

    check_input = "\n".join(["import Agmi"] + [f"#print axioms {t}" for t in EXPECTED_LEAN_THEOREMS])
    proc = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=lean_dir,
        input=check_input,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        raise SystemExit(f"lake env lean --stdin failed with rc={proc.returncode}")

    # Join Lean pretty-printed continuation lines (indented with leading whitespace) onto their header line.
    entries: list[str] = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        if line[0].isspace() and entries:
            entries[-1] = f"{entries[-1]} {line.strip()}"
        else:
            entries.append(line.strip())

    seen: set[str] = set()
    for entry in entries:
        match_no_ax = re.fullmatch(r"'([^']+)' does not depend on any axioms", entry)
        if match_no_ax:
            seen.add(match_no_ax.group(1))
            continue
        match_ax = re.fullmatch(r"'([^']+)' depends on axioms:\s*\[([^\]]*)\]", entry)
        if match_ax:
            theorem, raw_axioms = match_ax.group(1), match_ax.group(2)
            seen.add(theorem)
            extra = {x.strip() for x in raw_axioms.split(",") if x.strip()} - ALLOWED_LEAN_AXIOMS
            if extra:
                raise SystemExit(f"disallowed Lean axioms for {theorem}: {sorted(extra)}")
            continue
        raise SystemExit(f"unexpected Lean #print axioms output: {entry!r}")

    missing_ax = sorted(expected_set - seen)
    extra_ax = sorted(seen - expected_set)
    if missing_ax or extra_ax:
        raise SystemExit(
            f"Lean #print axioms output drift: missing={missing_ax} extra={extra_ax}"
        )

    total = len(EXPECTED_LEAN_THEOREMS)
    print(f"Verified exact Lean 4 proof inventory ({total}/{total} theorems, standard axioms only).")
    return 0


def cmd_kani(args: argparse.Namespace) -> int:
    output_path = pathlib.Path(args.kani_output_file)
    if not output_path.is_file():
        raise SystemExit(f"Kani output file not found: {output_path}")
    text = output_path.read_text(encoding="utf-8")
    seen = set(re.findall(r"Checking harness ([A-Za-z0-9_:]+)\.\.\.", text))
    missing = sorted(EXPECTED_KANI_HARNESSES - seen)
    extra = sorted(seen - EXPECTED_KANI_HARNESSES)
    if missing or extra:
        raise SystemExit(f"Kani harness inventory drift: missing={missing} extra={extra}")

    total = len(EXPECTED_KANI_HARNESSES)
    summary = f"Complete - {total} successfully verified harnesses, 0 failures, {total} total."
    if summary not in text:
        raise SystemExit(f"Missing expected Kani summary line: {summary}")

    cover_matches = KANI_COVER_SUMMARY_RE.findall(text)
    if len(cover_matches) != EXPECTED_KANI_COVER_SUMMARIES:
        raise SystemExit(
            f"Kani cover summary count drift: expected {EXPECTED_KANI_COVER_SUMMARIES}, "
            f"saw {len(cover_matches)}"
        )
    unsatisfied = [(int(sat), int(tot)) for sat, tot in cover_matches if int(tot) == 0 or int(sat) != int(tot)]
    if unsatisfied:
        raise SystemExit(f"Kani non-vacuity failure: unsatisfied cover properties {unsatisfied}")
    total_covers = sum(int(tot) for _, tot in cover_matches)
    print(
        f"Verified exact Kani harness inventory ({total}/{total}, "
        f"{len(cover_matches)} cover summaries, {total_covers}/{total_covers} cover properties satisfied)."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify exact Lean 4 theorem and Kani harness proof inventories for agmi."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_lean = sub.add_parser(
        "lean",
        help="Scan Lean sources for forbidden constructs and verify exact #print axioms inventory",
    )
    p_lean.add_argument(
        "lean_dir",
        nargs="?",
        default=pathlib.Path(__file__).resolve().parents[1] / "formal" / "lean",
        help="Path to formal/lean directory (defaults to this checkout)",
    )
    p_lean.set_defaults(func=cmd_lean)

    p_kani = sub.add_parser(
        "kani",
        help="Verify exact Kani harness inventory and zero-failure summary line from cargo kani output",
    )
    p_kani.add_argument("kani_output_file", help="Path to captured cargo kani terse output log")
    p_kani.set_defaults(func=cmd_kani)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
