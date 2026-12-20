use super::*;
use crate::solver::contract::GradeTask;

pub(super) struct GradeInputMatch {
    pending_key: PendingWorkKey,
    observation: Observation,
    matched_lane_config_revision: String,
}
impl GradeInputMatch {
    pub(super) fn into_parts(self) -> (PendingWorkKey, Observation, String) {
        (
            self.pending_key,
            self.observation,
            self.matched_lane_config_revision,
        )
    }
}
#[derive(Clone)]
enum Target {
    Prepared(Box<Operation>),
    Pending(PendingWorkKey, String),
}
impl Target {
    fn id(&self) -> &str {
        match self {
            Self::Prepared(op) => &op.key,
            Self::Pending(_, id) => id,
        }
    }
    fn fresh_key(&self) -> (i64, crate::runtime::host::FreshTarget) {
        match self {
            Self::Prepared(op) => (op.id, crate::runtime::host::FreshTarget::Prepared),
            Self::Pending(key, _) => (
                key.operation.operation_id,
                crate::runtime::host::FreshTarget::Pending,
            ),
        }
    }
    fn kernel_kind(&self) -> crate::decision::reconciliation::Target {
        match self {
            Self::Prepared(_) => crate::decision::reconciliation::Target::Prepared,
            Self::Pending(_, _) => crate::decision::reconciliation::Target::Pending,
        }
    }
}
struct InventorySource {
    observation: Observation,
    started_at: i64,
    completed_at: i64,
    sequence: u64,
    rows: std::ops::Range<usize>,
}
#[derive(Default)]
struct CandidateSelection {
    candidates: Vec<String>,
    exclusions: std::collections::BTreeMap<&'static str, usize>,
    excluded_work: Vec<(usize, &'static str)>,
}

struct Inventory {
    response: Response,
    ids: Vec<String>,
    sources: [Option<InventorySource>; 4],
    pages: usize,
    start_offset: u64,
    offset: u64,
    complete: bool,
    traversal_complete: bool,
    overlapping_pages: bool,
    more: bool,
    usable: bool,
    eligible_candidates: usize,
    exclusions: std::collections::BTreeMap<&'static str, usize>,
    excluded_work: Vec<(usize, &'static str)>,
    skipped_ungradable: std::collections::HashSet<String>,
    target: Option<Target>,
}
impl Inventory {
    fn source(&self, index: usize) -> &InventorySource {
        self.sources
            .iter()
            .flatten()
            .find(|source| source.rows.contains(&index))
            .expect("candidate page source")
    }

    fn candidate_source(&self, id: &str) -> Result<&InventorySource> {
        let index = self
            .ids
            .iter()
            .position(|candidate| candidate == id)
            .context("candidate source missing")?;
        Ok(self.source(index))
    }

    fn atomic_complete_snapshot(&self, host: &super::host::HostContext) -> Result<bool> {
        if !self.complete
            || !self.usable
            || self.pages != 1
            || self.start_offset != 0
            || self.overlapping_pages
        {
            return Ok(false);
        }
        let mut has_source = false;
        for source in self.sources.iter().flatten() {
            has_source = true;
            if !host.scoped_observation_current(LaneId::Judge, &source.observation)? {
                return Ok(false);
            }
        }
        Ok(has_source)
    }
}
enum JudgeReadKind {
    Page { offset: u64 },
    Hydration { id: String },
}
struct JudgeRead {
    flight: ReadFlight,
    kind: JudgeReadKind,
    target: Option<Target>,
    targeted: bool,
}
struct Selected {
    assignment: Assignment,
    observation: Observation,
}
fn sweep_id_digest(id: &str) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

struct DiscoverySweep {
    origin_observation: Observation,
    next_offset: u64,
    seen_ids: std::collections::HashSet<[u8; 16]>,
}

struct TargetCursor {
    key: (i64, crate::runtime::host::FreshTarget),
    offset: u64,
}

struct TargetStep {
    matched: bool,
    page: crate::decision::reconciliation::Page,
    current: bool,
    more: bool,
    terminal_paced: bool,
    action: crate::decision::reconciliation::JudgeAction,
}
struct PredictedTargetStep {
    launchable: bool,
    handled: bool,
    drops_inventory: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum OrdinarySelectEffect {
    None,
    Select,
    Hydrate,
}

#[derive(Default)]
pub(super) struct JudgeLane {
    read: Option<JudgeRead>,
    inventory: Option<Inventory>,
    selected: Option<Selected>,
    model: GradeModelSlot,
    sweep: Option<DiscoverySweep>,
    target_cursor: Option<TargetCursor>,
    ordinary_offset: Option<u64>,
    pub(super) ready: Option<ReadyEffect>,
}
impl JudgeLane {
    fn clear_target_cursor(&mut self) {
        self.target_cursor = None;
        self.ordinary_offset = None;
    }

    fn pace_and_drop_target_inventory(&mut self, services: &mut GradeServices<'_>) {
        if let Some(target) = self.inventory.as_ref().and_then(|inv| inv.target.as_ref()) {
            let (id, kind) = target.fresh_key();
            services.pace_fresh(id, kind);
            self.inventory = None;
        }
    }

    pub(super) fn busy(&self) -> bool {
        self.read.is_some() || self.model.busy()
    }

    pub(super) fn has_read(&self) -> bool {
        self.read.is_some()
    }
    pub(super) fn read_source(&self) -> Option<u8> {
        self.read.as_ref().map(|r| {
            if r.targeted {
                crate::runtime::read_adapter::SOURCE_TARGET
            } else {
                crate::runtime::read_adapter::SOURCE_ORDINARY
            }
        })
    }
    fn eval_target_step(
        inventory: Option<&Inventory>,
        matches_target: impl Fn(&Target) -> bool,
        kind: crate::decision::reconciliation::Target,
        base_due: bool,
        host: &super::host::HostContext,
    ) -> Result<TargetStep> {
        use crate::decision::reconciliation::{Page, judge};
        let (matched, page, current, more) = match inventory {
            Some(inv) if inv.target.as_ref().is_some_and(&matches_target) => {
                let target = inv.target.as_ref().expect("matching target");
                let (page, current) = Self::classify_target_page_with(inv, target, host)?;
                (true, page, current, inv.more)
            }
            _ => (false, Page::None, false, false),
        };
        let terminal_paced = matched && matches!(page, Page::Partial | Page::Invalid) && !more;
        let action = judge(kind, page, current, base_due && !terminal_paced);
        Ok(TargetStep {
            matched,
            page,
            current,
            more,
            terminal_paced,
            action,
        })
    }
    fn target_consume_would_hydrate(
        inv: &Inventory,
        target: &Target,
        host: &super::host::HostContext,
        blocked_mask: u8,
    ) -> Result<bool> {
        let id = target.id();
        if inv.skipped_ungradable.contains(id)
            || !host.endpoint_class_open(crate::endpoints::Endpoint::ExplorerTx, blocked_mask)
        {
            return Ok(false);
        }
        let mut any_current = false;
        for (index, entry) in inv.ids.iter().enumerate() {
            if entry == id
                && host.scoped_observation_current(LaneId::Judge, &inv.source(index).observation)?
            {
                any_current = true;
                break;
            }
        }
        if !any_current || !matches!(assignment_needs_hydration(&inv.response, id), Ok(true)) {
            return Ok(false);
        }
        host.read_preflight_open(
            &crate::store::ReadKey::Assignment {
                assignment_id: id.to_owned(),
            },
            crate::endpoints::Endpoint::ExplorerTx,
            Some(id),
        )
    }
    fn predict_target_step(
        step: TargetStep,
        effective_inventory: Option<&Inventory>,
        inv_open: bool,
        blocked_mask: u8,
        host: &super::host::HostContext,
    ) -> Result<PredictedTargetStep> {
        use crate::decision::reconciliation::{JudgeAction, Page};
        match step.action {
            JudgeAction::Consume => {
                let launchable = if let Some(inv) = effective_inventory
                    && let Some(target) = inv.target.as_ref()
                {
                    Self::target_consume_would_hydrate(inv, target, host, blocked_mask)?
                } else {
                    false
                };
                Ok(PredictedTargetStep {
                    launchable,
                    handled: true,
                    drops_inventory: !launchable,
                })
            }
            JudgeAction::ConfirmAbsent => Ok(PredictedTargetStep {
                launchable: false,
                handled: true,
                drops_inventory: true,
            }),
            JudgeAction::Pace => {
                let cont = step.matched && step.more && step.current;
                Ok(PredictedTargetStep {
                    launchable: cont && inv_open,
                    handled: true,
                    drops_inventory: !cont,
                })
            }
            JudgeAction::Refresh => {
                if step.matched && step.more && step.current && step.page == Page::Partial {
                    Ok(PredictedTargetStep {
                        launchable: inv_open,
                        handled: true,
                        drops_inventory: false,
                    })
                } else {
                    Ok(PredictedTargetStep {
                        launchable: inv_open,
                        handled: false,
                        drops_inventory: false,
                    })
                }
            }
            JudgeAction::Idle => Ok(PredictedTargetStep {
                launchable: false,
                handled: false,
                drops_inventory: step.matched && !step.current,
            }),
        }
    }
    fn predict_ordinary_select(
        inv: &Inventory,
        host: &super::host::HostContext,
        blocked_mask: u8,
    ) -> Result<OrdinarySelectEffect> {
        let Some(rows) = inv.response.body["assignments"].as_array() else {
            return Ok(OrdinarySelectEffect::None);
        };
        let mut ranked = Vec::new();
        for (index, (id, row)) in inv.ids.iter().zip(rows).enumerate() {
            if !host.scoped_observation_current(LaneId::Judge, &inv.source(index).observation)?
                || inv.skipped_ungradable.contains(id)
                || host.assignment_blocker(id)?.is_some()
            {
                continue;
            }
            ranked.push((
                row["pending_meta"]["expires_at_epoch"]
                    .as_u64()
                    .unwrap_or(u64::MAX),
                id,
            ));
        }
        ranked.sort_unstable();
        let hydration_open =
            host.endpoint_class_open(crate::endpoints::Endpoint::ExplorerTx, blocked_mask);
        for (_, id) in ranked {
            match assignment_needs_hydration(&inv.response, id) {
                Ok(true) => {
                    if hydration_open
                        && host.read_preflight_open(
                            &crate::store::ReadKey::Assignment {
                                assignment_id: id.to_owned(),
                            },
                            crate::endpoints::Endpoint::ExplorerTx,
                            Some(id),
                        )?
                    {
                        return Ok(OrdinarySelectEffect::Hydrate);
                    }
                }
                Ok(false) => {
                    if parse_selected_assignment(&inv.response, id, None)
                        .is_ok_and(|assignment| !assignment.words.is_empty())
                    {
                        return Ok(OrdinarySelectEffect::Select);
                    }
                }
                Err(_) => {}
            }
        }
        Ok(OrdinarySelectEffect::None)
    }
    pub(super) fn probe_bid(
        &self,
        host: &super::host::HostContext,
        blocked_mask: u8,
    ) -> Result<super::registry::LaneProbeBid> {
        use crate::decision::reconciliation::{JudgeAction, Page, Target as KTarget, judge};
        if self.read.is_some() || host.stopping() {
            return Ok(super::registry::LaneProbeBid::NONE);
        }
        let effective_ready = match self.ready.as_ref() {
            Some(ready) if host.scoped_ready_current(LaneId::Judge, ready)? => Some(ready),
            _ => None,
        };
        let inv_current = match self.inventory.as_ref() {
            Some(inv) => Self::inventory_any_current_with(inv, host)?,
            None => false,
        };
        let stale_paced_key = if !inv_current {
            self.inventory
                .as_ref()
                .and_then(|inv| inv.target.as_ref())
                .map(Target::fresh_key)
        } else {
            None
        };
        let mut inv_kept = if inv_current {
            self.inventory.as_ref()
        } else {
            None
        };
        let mut effective_selected = if inv_current {
            self.selected.as_ref()
        } else {
            None
        };
        let active = host.active(LaneId::Judge)?;
        let inv_open = !host.discovery_backed_off(LaneId::Judge)?
            && host.endpoint_class_open(crate::endpoints::Endpoint::Assignments, blocked_mask);
        let mut model_occupied = self.model.occupied();
        let pending_cleared = if active
            && let Some(selected) = effective_selected
            && let Some(pending) = self.model.pending_work()
        {
            match match_pending(
                &selected.assignment,
                pending,
                selected.observation.clone(),
                &host.config().lane_revision(LaneId::Judge)?,
                host.scoped_observation_current(LaneId::Judge, &selected.observation)?,
            ) {
                PendingInputDecision::Unchanged(_) => {
                    model_occupied = true;
                    true
                }
                PendingInputDecision::Retire(_) => true,
                PendingInputDecision::Wait(_) => false,
            }
        } else {
            false
        };
        let mut targeted_handled = false;
        if !pending_cleared && let Some(pending) = self.model.pending_work() {
            let excluded = host.config().capabilities.judge.mode == Mode::Off
                || pending
                    .task
                    .request()
                    .assignment
                    .as_deref()
                    .is_some_and(|id| host.config().judging_assignment_excluded(id));
            if excluded {
                targeted_handled = true;
            } else if active && effective_selected.is_none() {
                let key = pending.key;
                let op_id = key.operation.operation_id;
                let fresh_kind = super::host::FreshTarget::Pending;
                let base_due = stale_paced_key != Some((op_id, fresh_kind))
                    && host.can_fresh(LaneId::Judge, op_id, fresh_kind);
                let step = Self::eval_target_step(
                    inv_kept,
                    |t| matches!(t, Target::Pending(existing, _) if existing == &key),
                    KTarget::Pending,
                    base_due,
                    host,
                )?;
                let pred = Self::predict_target_step(step, inv_kept, inv_open, blocked_mask, host)?;
                if pred.launchable {
                    return Ok(super::registry::LaneProbeBid::TARGET);
                }
                targeted_handled = pred.handled;
                if pred.drops_inventory {
                    inv_kept = None;
                }
            }
        }
        if !targeted_handled
            && effective_ready.is_none()
            && active
            && let Some(op) = host.current_preparation_peek(LaneId::Judge)?
        {
            let fresh_kind = super::host::FreshTarget::Prepared;
            let base_due = op.next_at <= host.deadline_now()
                && stale_paced_key != Some((op.id, fresh_kind))
                && host.can_fresh(LaneId::Judge, op.id, fresh_kind);
            let step = Self::eval_target_step(
                inv_kept,
                |t| matches!(t, Target::Prepared(existing) if existing.id == op.id),
                KTarget::Prepared,
                base_due,
                host,
            )?;
            let pred = Self::predict_target_step(step, inv_kept, inv_open, blocked_mask, host)?;
            if pred.launchable {
                return Ok(super::registry::LaneProbeBid::TARGET);
            }
            targeted_handled = pred.handled;
            if pred.drops_inventory {
                inv_kept = None;
            }
        }
        if !targeted_handled
            && let Some(inv) = inv_kept
            && let Some(target) = inv.target.as_ref()
        {
            if host.config().capabilities.judge.mode == Mode::Off {
                inv_kept = None;
            } else {
                let (page, current) = Self::classify_target_page_with(inv, target, host)?;
                let action = judge(target.kernel_kind(), page, current, false);
                if inv.more && current && page == Page::Partial {
                    if inv_open {
                        return Ok(super::registry::LaneProbeBid::TARGET);
                    }
                    targeted_handled = true;
                } else if action == JudgeAction::Pace {
                    inv_kept = None;
                    targeted_handled = true;
                } else if !active
                    && matches!(action, JudgeAction::Consume | JudgeAction::ConfirmAbsent)
                {
                    if action == JudgeAction::Consume
                        && Self::target_consume_would_hydrate(inv, target, host, blocked_mask)?
                    {
                        return Ok(super::registry::LaneProbeBid::TARGET);
                    }
                    inv_kept = None;
                    targeted_handled = true;
                } else {
                    inv_kept = None;
                }
            }
        }
        if let Some(selected) = effective_selected
            && (!host.scoped_observation_current(LaneId::Judge, &selected.observation)?
                || (!model_occupied && host.assignment_blocker(&selected.assignment.id)?.is_some()))
        {
            effective_selected = None;
        }
        let mut ordinary_immediate = false;
        let mut ordinary_selected = false;
        if effective_selected.is_none()
            && host.config().capabilities.judge.mode != Mode::Off
            && !model_occupied
            && let Some(inv) = inv_kept
            && inv.target.is_none()
        {
            match Self::predict_ordinary_select(inv, host, blocked_mask)? {
                OrdinarySelectEffect::Hydrate => ordinary_immediate = true,
                OrdinarySelectEffect::Select => ordinary_selected = true,
                OrdinarySelectEffect::None => {}
            }
        }
        if !ordinary_immediate
            && host.config().capabilities.judge.mode != Mode::Off
            && inv_kept.is_some_and(|i| i.more && i.target.is_none())
            && inv_open
        {
            ordinary_immediate = true;
        }
        let ordinary_head = !ordinary_immediate
            && !targeted_handled
            && inv_kept.is_none_or(|i| i.target.is_none())
            && (!active || (effective_selected.is_none() && !ordinary_selected && !model_occupied))
            && inv_open
            && host.discovery_allowed(LaneId::Judge)?;
        Ok(super::registry::LaneProbeBid {
            target: false,
            ordinary_immediate,
            ordinary_head,
        })
    }
    pub(super) fn ordinary_inventory_flight_launch_order(&self) -> Option<u64> {
        self.read.as_ref().and_then(|r| {
            (matches!(r.kind, JudgeReadKind::Page { .. }) && !r.targeted)
                .then_some(r.flight.launch_order)
        })
    }
    pub(super) fn collect(&mut self, services: &mut GradeServices<'_>) -> Result<()> {
        services.collect_reconciliation()?;
        services.collect_model(&mut self.model)?;
        let Some(read) = self.read.as_mut() else {
            return Ok(());
        };
        let Some(result) = read.flight.take() else {
            return Ok(());
        };
        let read = self.read.take().expect("judge read completion");
        let class_settlement = result
            .as_ref()
            .ok()
            .and_then(|hosted| hosted.class_settlement.clone());
        let response = services.finish_read(&read.flight, result)?;
        let observation = services.observation(&read.flight)?;
        let active_target = read
            .target
            .as_ref()
            .or_else(|| self.inventory.as_ref().and_then(|inv| inv.target.as_ref()))
            .map(Target::fresh_key);
        if !services.observation_current(&observation)? {
            if let Some((id, kind)) = active_target {
                services.pace_fresh(id, kind);
            }
            self.inventory = None;
            self.sweep = None;
            return Ok(());
        }
        match read.kind {
            JudgeReadKind::Page { offset } => {
                let Some(mut response) = response else {
                    if let Some((id, kind)) = active_target {
                        services.pace_fresh(id, kind);
                    }
                    if let Some(inventory) = self.inventory.as_mut() {
                        inventory.more = false;
                        inventory.usable = false;
                        inventory.complete = false;
                        inventory.traversal_complete = false;
                    }
                    if active_target.is_none() {
                        self.sweep = None;
                    }
                    return Ok(());
                };
                if let Some(echoed_offset) = response.body.get("offset")
                    && !echoed_offset.is_null()
                    && echoed_offset.as_u64() != Some(offset)
                {
                    if active_target.is_some() {
                        self.clear_target_cursor();
                        services.set_inventory_offset(0)?;
                    } else if self.target_cursor.is_some() {
                        self.ordinary_offset = Some(0);
                    } else {
                        services.set_inventory_offset(0)?;
                    }
                    services.evaluate_inventory(false)?;
                    if let Some((id, kind)) = active_target {
                        services.pace_fresh(id, kind);
                    }
                    if let Some(inventory) = self.inventory.as_mut() {
                        inventory.more = false;
                        inventory.usable = false;
                        inventory.complete = false;
                        inventory.traversal_complete = false;
                    }
                    if active_target.is_none() {
                        self.sweep = None;
                    }
                    return Ok(());
                }
                let (Ok(mut ids), Ok(pagination)) = (
                    assignment_ids(&response),
                    crate::protocol::assignment_pagination(&response),
                ) else {
                    services.evaluate_inventory(false)?;
                    if let Some((id, kind)) = active_target {
                        services.pace_fresh(id, kind);
                    }
                    if let Some(inventory) = self.inventory.as_mut() {
                        inventory.more = false;
                        inventory.usable = false;
                        inventory.complete = false;
                        inventory.traversal_complete = false;
                    }
                    if active_target.is_none() {
                        self.sweep = None;
                    }
                    return Ok(());
                };
                if let Some(settlement) = class_settlement {
                    settlement.mark_valid();
                }
                let has_more = pagination.has_more;
                let page_complete = pagination.end_of_inventory;
                services.record_inventory_activity(
                    &read.flight,
                    active_target.is_some(),
                    offset,
                    has_more,
                    page_complete,
                    &ids,
                    &response.body["assignments"],
                );
                let rows = response.body["assignments"]
                    .as_array_mut()
                    .context("assignment rows missing")?;
                let rows_len = rows.len();
                let rows_empty = rows.is_empty();
                let more = has_more == Some(true) && !rows_empty;
                let next_offset = offset.checked_add(rows_len as u64).unwrap_or(0);
                let next_cursor = if page_complete || has_more != Some(true) || rows_empty {
                    0
                } else {
                    next_offset
                };
                if let Some(target_key) = active_target {
                    services.set_inventory_offset(next_cursor)?;
                    if next_cursor == 0 {
                        self.clear_target_cursor();
                    } else {
                        self.target_cursor = Some(TargetCursor {
                            key: target_key,
                            offset: next_cursor,
                        });
                    }
                } else if self.target_cursor.is_some() {
                    self.ordinary_offset = Some(next_cursor);
                } else {
                    self.ordinary_offset = None;
                    services.set_inventory_offset(next_cursor)?;
                }
                if active_target.is_none() {
                    let sweep_origin_current = match self.sweep.as_ref() {
                        Some(sweep) => services.observation_current(&sweep.origin_observation)?,
                        None => false,
                    };
                    if !sweep_origin_current {
                        self.sweep = None;
                    }
                }
                if let Some(inventory) = self.inventory.as_mut() {
                    let known: std::collections::HashSet<_> =
                        inventory.ids.iter().map(String::as_str).collect();
                    let mut added = 0;
                    for (id, row) in ids.iter().zip(rows.iter_mut()) {
                        if !known.contains(id.as_str()) {
                            inventory.response.body["assignments"]
                                .as_array_mut()
                                .context("inventory rows missing")?
                                .push(row.take());
                            added += 1;
                        }
                    }
                    let mut sweep_overlap = false;
                    if active_target.is_none() {
                        if let Some(sweep) = self.sweep.as_mut()
                            && sweep.next_offset == offset
                        {
                            for id in &ids {
                                if !sweep.seen_ids.insert(sweep_id_digest(id)) {
                                    sweep_overlap = true;
                                }
                            }
                        } else {
                            self.sweep = None;
                        }
                    }
                    inventory.overlapping_pages |= added != ids.len() || sweep_overlap;
                    if active_target.is_none() && inventory.overlapping_pages {
                        self.sweep = None;
                    }
                    ids.retain(|id| !known.contains(id.as_str()));
                    drop(known);
                    inventory.ids.append(&mut ids);
                    let end = inventory.response.body["assignments"]
                        .as_array()
                        .context("inventory rows missing")?
                        .len();
                    inventory.sources[inventory.pages] = Some(InventorySource {
                        observation,
                        started_at: read.flight.started_at,
                        completed_at: read.flight.completed_at,
                        sequence: read.flight.sequence,
                        rows: end - added..end,
                    });
                    inventory.pages += 1;
                    inventory.offset = next_offset;
                    inventory.complete = false;
                    inventory.traversal_complete = active_target.is_none()
                        && page_complete
                        && self.sweep.is_some()
                        && !inventory.overlapping_pages;
                    inventory.more = more && inventory.pages < 4;
                    inventory.response.body["has_more"] = json!(!page_complete);
                } else {
                    let mut sweep_overlap = false;
                    if active_target.is_none() {
                        if offset == 0 {
                            let mut seen_ids = std::collections::HashSet::with_capacity(ids.len());
                            for id in &ids {
                                if !seen_ids.insert(sweep_id_digest(id)) {
                                    sweep_overlap = true;
                                }
                            }
                            self.sweep = (!sweep_overlap).then(|| DiscoverySweep {
                                origin_observation: observation.clone(),
                                next_offset: 0,
                                seen_ids,
                            });
                        } else if let Some(sweep) = self.sweep.as_mut()
                            && sweep.next_offset == offset
                        {
                            for id in &ids {
                                if !sweep.seen_ids.insert(sweep_id_digest(id)) {
                                    sweep_overlap = true;
                                }
                            }
                            if sweep_overlap {
                                self.sweep = None;
                            }
                        } else {
                            self.sweep = None;
                        }
                    }
                    self.inventory = Some(Inventory {
                        response,
                        ids,
                        sources: [
                            Some(InventorySource {
                                observation,
                                started_at: read.flight.started_at,
                                completed_at: read.flight.completed_at,
                                sequence: read.flight.sequence,
                                rows: 0..rows_len,
                            }),
                            None,
                            None,
                            None,
                        ],
                        pages: 1,
                        start_offset: offset,
                        offset: next_offset,
                        complete: page_complete && offset == 0 && !sweep_overlap,
                        traversal_complete: active_target.is_none()
                            && page_complete
                            && self.sweep.is_some()
                            && !sweep_overlap,
                        overlapping_pages: sweep_overlap,
                        more,
                        usable: true,
                        eligible_candidates: 0,
                        exclusions: Default::default(),
                        excluded_work: Vec::new(),
                        skipped_ungradable: std::collections::HashSet::new(),
                        target: read.target,
                    });
                }
                if let Some(inventory) = self.inventory.as_mut()
                    && inventory
                        .target
                        .as_ref()
                        .is_some_and(|target| inventory.ids.iter().any(|id| id == target.id()))
                {
                    inventory.more = false;
                    self.clear_target_cursor();
                }
                if active_target.is_none()
                    && let Some(inventory) = self.inventory.as_ref()
                {
                    let mut sources_current = inventory.usable;
                    for source in inventory.sources.iter().flatten() {
                        sources_current &= services.observation_current(&source.observation)?;
                    }
                    if let Some(sweep) = self.sweep.as_ref() {
                        sources_current &=
                            services.observation_current(&sweep.origin_observation)?;
                    }
                    if !sources_current {
                        self.sweep = None;
                    } else if inventory.traversal_complete
                        && !inventory.overlapping_pages
                        && self.sweep.is_some()
                    {
                        services.evaluate_inventory(true)?;
                        self.sweep = None;
                    } else if page_complete || has_more != Some(true) || rows_empty {
                        self.sweep = None;
                    } else if let Some(sweep) = self.sweep.as_mut()
                        && next_offset > offset
                    {
                        sweep.next_offset = next_offset;
                    } else {
                        self.sweep = None;
                    }
                }
                if active_target.is_none() && self.sweep.is_none() {
                    services.record_ordinary_discovery_applied()?;
                    let inventory_atomic_empty = match self.inventory.as_ref() {
                        Some(inv) if !inv.more && inv.ids.is_empty() => {
                            inv.atomic_complete_snapshot(services.host())?
                        }
                        _ => false,
                    };
                    let atomic_empty = offset == 0
                        && rows_empty
                        && page_complete
                        && !self.model.occupied()
                        && self.target_cursor.is_none()
                        && services.inventory_offset()? == 0
                        && inventory_atomic_empty;
                    if atomic_empty {
                        self.report(services, Some(false), Some("excluded_or_unavailable"), None)?;
                    }
                    let judge_source = self
                        .inventory
                        .as_ref()
                        .and_then(|inv| inv.sources[0].as_ref())
                        .map(|src| {
                            (
                                src.started_at,
                                src.completed_at,
                                src.observation.admit_before_unix,
                                src.observation.stamp.clone(),
                            )
                        });
                    services.evaluate_and_apply_judge_idle_extension(
                        atomic_empty,
                        judge_source
                            .as_ref()
                            .map(|(started, completed, valid_until, stamp)| {
                                (*started, *completed, *valid_until, stamp)
                            }),
                    )?;
                } else if active_target.is_some() && !rows_empty {
                    services.withdraw_ordinary_idle_extension()?;
                }
                if let Some(selected) = self.selected.as_ref()
                    && services.observation_current(&selected.observation)?
                {
                    self.report(
                        services,
                        Some(!selected.assignment.words.is_empty()),
                        selected
                            .assignment
                            .words
                            .is_empty()
                            .then_some("required_words_absent"),
                        Some(&selected.assignment.id),
                    )?;
                }
            }
            JudgeReadKind::Hydration { id } => {
                if let Some(response) = response {
                    if self.accept_assignment(services, &id, Some(&response))? {
                        if let Some(settlement) = class_settlement {
                            settlement.mark_valid();
                        }
                        services.record_hydration_activity(&read.flight, &id, &response.body);
                    }
                } else {
                    self.pace_and_drop_target_inventory(services);
                }
            }
        }
        Ok(())
    }
    fn inventory_any_current_with(
        inventory: &Inventory,
        host: &super::host::HostContext,
    ) -> Result<bool> {
        for source in inventory.sources.iter().flatten() {
            if host.scoped_observation_current(LaneId::Judge, &source.observation)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn inventory_current(&self, services: &GradeServices<'_>) -> Result<bool> {
        if let Some(inventory) = &self.inventory {
            return Self::inventory_any_current_with(inventory, services.host());
        }
        Ok(false)
    }

    fn classify_target_page_with(
        inventory: &Inventory,
        target: &Target,
        host: &super::host::HostContext,
    ) -> Result<(crate::decision::reconciliation::Page, bool)> {
        use crate::decision::reconciliation::Page;
        if !inventory.usable {
            return Ok((
                Page::Invalid,
                Self::inventory_any_current_with(inventory, host)?,
            ));
        }
        if let Some(index) = inventory.ids.iter().position(|id| id == target.id()) {
            let current = host
                .scoped_observation_current(LaneId::Judge, &inventory.source(index).observation)?;
            if inventory.skipped_ungradable.contains(target.id()) {
                return Ok((Page::Invalid, current));
            }
            return Ok((Page::Found, current));
        }
        if inventory.more {
            return Ok((
                Page::Partial,
                Self::inventory_any_current_with(inventory, host)?,
            ));
        }
        if inventory.atomic_complete_snapshot(host)? {
            Ok((Page::CompleteAbsent, true))
        } else {
            Ok((
                Page::Partial,
                Self::inventory_any_current_with(inventory, host)?,
            ))
        }
    }

    fn classify_target_page(
        inventory: &Inventory,
        target: &Target,
        services: &GradeServices<'_>,
    ) -> Result<(crate::decision::reconciliation::Page, bool)> {
        Self::classify_target_page_with(inventory, target, services.host())
    }

    fn continue_inventory_page(&mut self, services: &mut GradeServices<'_>) -> Result<bool> {
        let Some((offset, targeted)) = self
            .inventory
            .as_ref()
            .filter(|i| i.more)
            .map(|i| (i.offset, i.target.is_some()))
        else {
            return Ok(false);
        };
        if let Some(flight) = services.begin_discovery(Some(offset), targeted)? {
            self.read = Some(JudgeRead {
                flight,
                kind: JudgeReadKind::Page { offset },
                target: None,
                targeted,
            });
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn start_inventory(
        &mut self,
        services: &mut GradeServices<'_>,
        target: Option<Target>,
    ) -> Result<bool> {
        let offset = match target.as_ref() {
            Some(target) => match self.target_cursor.as_ref() {
                Some(cursor) if cursor.key == target.fresh_key() => cursor.offset,
                _ => services.inventory_offset()?,
            },
            None if self.target_cursor.is_some() => self.ordinary_offset.unwrap_or(0),
            None => services.inventory_offset()?,
        };
        let targeted = target.is_some();
        if let Some(flight) = services.begin_discovery(Some(offset), targeted)? {
            let ordinary = target.is_none();
            self.inventory = None;
            self.selected = None;
            self.read = Some(JudgeRead {
                flight,
                kind: JudgeReadKind::Page { offset },
                target,
                targeted,
            });
            if ordinary {
                services.discovered()?;
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(super) fn plan(&mut self, services: &mut GradeServices<'_>) -> Result<()> {
        use crate::decision::reconciliation::{JudgeAction, Page, Target as KTarget, judge};
        if let Some(ready) = self.ready.as_ref()
            && !services.ready_current(ready)?
        {
            self.ready = None;
        }
        if !self.inventory_current(services)? && self.read.is_none() {
            if let Some(target) = self.inventory.as_ref().and_then(|inv| inv.target.as_ref()) {
                let (id, kind) = target.fresh_key();
                services.pace_fresh(id, kind);
            }
            self.inventory = None;
            self.selected = None;
        }
        if services.active()?
            && let Some(selected) = self.selected.as_ref()
            && let Some(pending) = self.model.pending_work()
        {
            let key = pending.key.clone();
            let pending_epoch = pending.task.request().epoch;
            let decision = match_pending(
                &selected.assignment,
                pending,
                selected.observation.clone(),
                &services.lane_revision()?,
                services.observation_current(&selected.observation)?,
            );
            match decision {
                PendingInputDecision::Unchanged(matched) => {
                    services.launch_pending(&mut self.model, matched)?
                }
                PendingInputDecision::Retire(reason) => {
                    let detail = if reason == PendingRetirementReason::InputChanged {
                        if pending_epoch != selected.assignment.epoch {
                            Some("epoch_changed")
                        } else {
                            Some("assignment_changed")
                        }
                    } else {
                        None
                    };
                    services.retire_pending(&mut self.model, &key, reason.code(), detail)?
                }
                PendingInputDecision::Wait(_reason) => {}
            }
        }
        let mut targeted_handled = false;
        if let Some(pending) = self.model.pending_work() {
            let key = pending.key;
            let id = pending
                .task
                .request()
                .assignment
                .as_ref()
                .context("grade task assignment missing")?
                .clone();
            if services.config().mode == Mode::Off || services.assignment_excluded(&id) {
                services.retire_pending(&mut self.model, &key, "model_lane_closed", None)?;
                targeted_handled = true;
            } else if services.active()? && self.read.is_none() && self.selected.is_none() {
                let op_id = key.operation.operation_id;
                let fresh_kind = crate::runtime::host::FreshTarget::Pending;
                let base_due = services.can_fresh(op_id, fresh_kind);
                let step = Self::eval_target_step(
                    self.inventory.as_ref(),
                    |t| matches!(t, Target::Pending(existing, _) if existing == &key),
                    KTarget::Pending,
                    base_due,
                    services.host(),
                )?;
                if step.terminal_paced {
                    services.pace_fresh(op_id, fresh_kind);
                }
                let (matched, page, current, more) =
                    (step.matched, step.page, step.current, step.more);
                match step.action {
                    JudgeAction::Consume => {
                        targeted_handled = true;
                        services.clear_fresh_pace(op_id, fresh_kind);
                        self.select(services)?;
                    }
                    JudgeAction::ConfirmAbsent => {
                        targeted_handled = true;
                        services.clear_fresh_pace(op_id, fresh_kind);
                        services.retire_pending(
                            &mut self.model,
                            &key,
                            "request_no_longer_current",
                            Some("assignment_absent"),
                        )?;
                        self.inventory = None;
                        self.clear_target_cursor();
                    }
                    JudgeAction::Pace => {
                        targeted_handled = true;
                        if matched && more && current {
                            self.continue_inventory_page(services)?;
                        } else {
                            services.pace_fresh(op_id, fresh_kind);
                            self.inventory = None;
                        }
                    }
                    JudgeAction::Refresh => {
                        if matched && more && current && page == Page::Partial {
                            targeted_handled = true;
                            self.continue_inventory_page(services)?;
                        } else if self.start_inventory(services, Some(Target::Pending(key, id)))? {
                            targeted_handled = true;
                            services.consume_fresh(op_id, fresh_kind);
                            services.start_identity()?;
                        }
                    }
                    JudgeAction::Idle => {
                        if matched && !current {
                            services.pace_fresh(op_id, fresh_kind);
                            self.inventory = None;
                        }
                    }
                }
            }
        }
        let preparation = services.preparation()?;
        if self.read.is_none()
            && let Some(cursor) = self.target_cursor.as_ref()
        {
            let inv_matches = self
                .inventory
                .as_ref()
                .and_then(|inv| inv.target.as_ref())
                .is_some_and(|target| target.fresh_key() == cursor.key);
            let active_matches = match cursor.key.1 {
                crate::runtime::host::FreshTarget::Pending => self
                    .model
                    .pending_work()
                    .is_some_and(|pending| pending.key.operation.operation_id == cursor.key.0),
                crate::runtime::host::FreshTarget::Prepared => {
                    preparation.as_ref().is_some_and(|op| op.id == cursor.key.0)
                }
            };
            if !inv_matches && !active_matches {
                self.clear_target_cursor();
            }
        }
        if !targeted_handled
            && self.read.is_none()
            && self.ready.is_none()
            && services.active()?
            && let Some(op) = preparation
        {
            let op_id = op.id;
            let fresh_kind = crate::runtime::host::FreshTarget::Prepared;
            let op_backoff = op.next_at > services.deadline_now();
            let base_due = !op_backoff && services.can_fresh(op_id, fresh_kind);
            let step = Self::eval_target_step(
                self.inventory.as_ref(),
                |t| matches!(t, Target::Prepared(existing) if existing.id == op_id),
                KTarget::Prepared,
                base_due,
                services.host(),
            )?;
            if step.terminal_paced {
                services.pace_fresh(op_id, fresh_kind);
            }
            let (matched, page, current, more) = (step.matched, step.page, step.current, step.more);
            match step.action {
                JudgeAction::Consume => {
                    targeted_handled = true;
                    services.clear_fresh_pace(op_id, fresh_kind);
                    self.select(services)?;
                }
                JudgeAction::ConfirmAbsent => {
                    targeted_handled = true;
                    services.clear_fresh_pace(op_id, fresh_kind);
                    services.retire_unsent_with_detail(
                        &services.binding(&op)?,
                        "request_no_longer_current",
                        Some("assignment_absent"),
                    )?;
                    self.inventory = None;
                    self.clear_target_cursor();
                }
                JudgeAction::Pace => {
                    targeted_handled = true;
                    if matched && more && current {
                        self.continue_inventory_page(services)?;
                    } else {
                        services.pace_fresh(op_id, fresh_kind);
                        self.inventory = None;
                    }
                    if self.read.is_none() && services.discovery_backed_off()? {
                        services
                            .record_wait_transition(op_id, "prepared_awaiting_preflight_backoff");
                    } else {
                        services.record_wait_transition(op_id, "prepared_awaiting_preflight_read");
                    }
                }
                JudgeAction::Refresh => {
                    if matched && more && current && page == Page::Partial {
                        targeted_handled = true;
                        self.continue_inventory_page(services)?;
                    } else if self
                        .start_inventory(services, Some(Target::Prepared(Box::new(op))))?
                    {
                        targeted_handled = true;
                        services.consume_fresh(op_id, fresh_kind);
                        services.start_identity()?;
                    } else if services.discovery_backed_off()? {
                        services
                            .record_wait_transition(op_id, "prepared_awaiting_preflight_backoff");
                    } else {
                        services.record_wait_transition(op_id, "prepared_awaiting_preflight_read");
                    }
                }
                JudgeAction::Idle => {
                    if matched && !current {
                        services.pace_fresh(op_id, fresh_kind);
                        self.inventory = None;
                    }
                    if op_backoff {
                        services
                            .record_wait_transition(op_id, "prepared_awaiting_operation_backoff");
                    } else if self.read.is_none() && services.discovery_backed_off()? {
                        services
                            .record_wait_transition(op_id, "prepared_awaiting_preflight_backoff");
                    } else {
                        services.record_wait_transition(op_id, "prepared_awaiting_preflight_read");
                    }
                }
            }
        }
        if !targeted_handled
            && self.read.is_none()
            && let Some(target) = self.inventory.as_ref().and_then(|inv| inv.target.clone())
        {
            if services.config().mode == Mode::Off {
                self.inventory = None;
                self.clear_target_cursor();
            } else {
                let inv = self.inventory.as_ref().expect("targeted inventory");
                let (page, current) = Self::classify_target_page(inv, &target, services)?;
                let more = inv.more;
                let action = judge(target.kernel_kind(), page, current, false);
                if more && current && page == Page::Partial {
                    targeted_handled = true;
                    self.continue_inventory_page(services)?;
                } else if action == JudgeAction::Pace {
                    let (id, kind) = target.fresh_key();
                    services.pace_fresh(id, kind);
                    self.inventory = None;
                    targeted_handled = true;
                } else if !services.active()?
                    && matches!(action, JudgeAction::Consume | JudgeAction::ConfirmAbsent)
                {
                    self.select(services)?;
                    targeted_handled = true;
                } else {
                    self.inventory = None;
                }
            }
        }
        if let Some(selected) = self.selected.as_ref()
            && (!services.observation_current(&selected.observation)?
                || (!self.model.occupied()
                    && services
                        .assignment_blocker(&selected.assignment.id)?
                        .is_some()))
        {
            self.selected = None;
        }
        if self.read.is_none()
            && self.selected.is_none()
            && services.config().mode != Mode::Off
            && self.inventory.as_ref().is_some_and(|i| i.target.is_none())
            && !self.model.occupied()
        {
            self.select(services)?;
        }
        self.prepare(services)?;
        if self.read.is_none()
            && self
                .inventory
                .as_ref()
                .is_some_and(|i| i.more && i.target.is_none())
        {
            self.continue_inventory_page(services)?;
        }
        if !targeted_handled
            && self.read.is_none()
            && self.inventory.as_ref().is_none_or(|i| i.target.is_none())
            && (!services.active()? || (self.selected.is_none() && !self.model.occupied()))
            && judge(
                KTarget::None,
                Page::None,
                false,
                services.discovery_allowed()?,
            ) == JudgeAction::Refresh
        {
            self.start_inventory(services, None)?;
        }
        Ok(())
    }
    fn candidates(&self, services: &GradeServices<'_>) -> Result<CandidateSelection> {
        let mut selection = CandidateSelection::default();
        let Some(inventory) = &self.inventory else {
            return Ok(selection);
        };
        let rows = inventory.response.body["assignments"]
            .as_array()
            .context("assignment rows missing")?;
        let mut ranked = Vec::new();
        for (index, (id, row)) in inventory.ids.iter().zip(rows).enumerate() {
            if let Some(target) = &inventory.target
                && id != target.id()
            {
                continue;
            }
            let source = inventory.source(index);
            if !services.observation_current(&source.observation)? {
                *selection.exclusions.entry("observation_stale").or_insert(0) += 1;
                if selection.excluded_work.len() < 32 {
                    selection.excluded_work.push((index, "observation_stale"));
                }
            } else if inventory.skipped_ungradable.contains(id) {
                *selection
                    .exclusions
                    .entry("task_context_invalid")
                    .or_insert(0) += 1;
                if selection.excluded_work.len() < 32 {
                    selection
                        .excluded_work
                        .push((index, "task_context_invalid"));
                }
            } else if inventory.target.is_none()
                && let Some(reason) = services.assignment_blocker(id)?
            {
                *selection.exclusions.entry(reason).or_insert(0) += 1;
                if selection.excluded_work.len() < 32 {
                    selection.excluded_work.push((index, reason));
                }
            } else {
                ranked.push((
                    row["pending_meta"]["expires_at_epoch"]
                        .as_u64()
                        .unwrap_or(u64::MAX),
                    id,
                ));
            }
        }
        ranked.sort_unstable();
        selection.candidates = ranked.into_iter().map(|(_, id)| id.clone()).collect();
        Ok(selection)
    }
    fn report(
        &self,
        services: &GradeServices<'_>,
        selected: Option<bool>,
        reason: Option<&'static str>,
        candidate: Option<&str>,
    ) -> Result<()> {
        let Some(inventory) = &self.inventory else {
            return Ok(());
        };
        let count = inventory.response.body["assignments"]
            .as_array()
            .map_or(0, Vec::len);
        let source = match candidate {
            Some(id) => inventory.candidate_source(id)?,
            None => inventory.sources[inventory.pages - 1]
                .as_ref()
                .context("inventory source missing")?,
        };
        let complete = inventory.atomic_complete_snapshot(services.host())?;
        let mut valid_until = source.observation.admit_before_unix;
        let mut observed_at = if candidate.is_none() {
            source.started_at.min(source.completed_at)
        } else {
            source.completed_at
        };
        for page_source in inventory.sources.iter().flatten() {
            valid_until = valid_until.min(page_source.observation.admit_before_unix);
            if candidate.is_none() {
                observed_at = observed_at.min(page_source.started_at.min(page_source.completed_at));
            }
        }
        let negative_proof = if complete && candidate.is_none() {
            json!("single_page_request_start")
        } else {
            Value::Null
        };
        services.participation(&source.observation, &json!({"source":"validated_assignment_inventory","observed_at":observed_at,
            "valid_until":valid_until,
            "completeness":if complete {"complete"} else {"bounded_partial"},
            "negative_proof":negative_proof,
            "observed_opportunities":count,"eligible_candidates":inventory.eligible_candidates,"exclusions":inventory.exclusions,"locally_judgeable":selected,
            "excluded_work":inventory.excluded_work.iter().map(|(index,reason)|json!({
                "work_key":inventory.ids[*index],"reason":reason
            })).collect::<Vec<_>>(),
            "excluded_work_truncated":inventory.exclusions.values().sum::<usize>()>inventory.excluded_work.len(),
            "assessment_reason":reason,"assessment_creates_model_work":false,"outcome":"unobserved"}))
    }
    fn select(&mut self, services: &mut GradeServices<'_>) -> Result<()> {
        if !self.inventory_current(services)? {
            return Ok(());
        }
        let CandidateSelection {
            candidates,
            exclusions,
            excluded_work,
        } = self.candidates(services)?;
        let Some(inventory) = &mut self.inventory else {
            return Ok(());
        };
        inventory.eligible_candidates = candidates.len();
        inventory.exclusions = exclusions;
        inventory.excluded_work = excluded_work;
        if candidates.is_empty() {
            let target = inventory.target.clone();
            let more = inventory.more;
            if let Some(target) = target {
                let inv = self.inventory.as_ref().expect("targeted inventory");
                let (page, current) = Self::classify_target_page(inv, &target, services)?;
                if crate::decision::reconciliation::judge(
                    target.kernel_kind(),
                    page,
                    current,
                    false,
                ) == crate::decision::reconciliation::JudgeAction::ConfirmAbsent
                {
                    match target {
                        Target::Prepared(op) => services.retire_unsent_with_detail(
                            &services.binding(&op)?,
                            "request_no_longer_current",
                            Some("assignment_absent"),
                        )?,
                        Target::Pending(key, _) => services.retire_pending(
                            &mut self.model,
                            &key,
                            "request_no_longer_current",
                            Some("assignment_absent"),
                        )?,
                    }
                    self.inventory = None;
                    self.clear_target_cursor();
                }
            } else if !more {
                self.report(services, Some(false), Some("excluded_or_unavailable"), None)?;
            }
            return Ok(());
        }
        self.report(services, None, Some("assessment_pending"), None)?;
        for id in candidates {
            let inventory = self.inventory.as_ref().expect("selection inventory");
            match assignment_needs_hydration(&inventory.response, &id) {
                Ok(true) => {
                    if let Some(flight) =
                        services.begin_hydration(&id, inventory.target.is_none())?
                    {
                        let targeted = inventory.target.is_some();
                        self.read = Some(JudgeRead {
                            flight,
                            kind: JudgeReadKind::Hydration { id },
                            target: None,
                            targeted,
                        });
                        return Ok(());
                    }
                    if self
                        .inventory
                        .as_ref()
                        .is_some_and(|inv| inv.target.is_some())
                    {
                        self.pace_and_drop_target_inventory(services);
                        return Ok(());
                    }
                }
                Ok(false) => {
                    let _ = self.accept_assignment(services, &id, None)?;
                    if self.selected.is_some() || self.ready.is_some() || self.inventory.is_none() {
                        return Ok(());
                    }
                }
                Err(_) => {
                    services.evaluate_assignment(&id, false)?;
                    self.report(services, None, Some("assignment_unreadable"), Some(&id))?;
                    if self
                        .inventory
                        .as_ref()
                        .is_some_and(|inv| inv.target.is_some())
                    {
                        self.pace_and_drop_target_inventory(services);
                        return Ok(());
                    }
                }
            }
        }
        if self.read.is_none()
            && self.selected.is_none()
            && self
                .inventory
                .as_ref()
                .is_some_and(|inv| inv.target.is_some())
        {
            self.pace_and_drop_target_inventory(services);
        }
        Ok(())
    }
    fn accept_assignment(
        &mut self,
        services: &mut GradeServices<'_>,
        id: &str,
        hydrated: Option<&Response>,
    ) -> Result<bool> {
        if services.assignment_excluded(id) {
            if self
                .inventory
                .as_ref()
                .is_some_and(|inv| inv.target.is_some())
            {
                self.inventory = None;
                self.clear_target_cursor();
            }
            return Ok(false);
        }
        let inventory = self.inventory.as_ref().expect("assignment inventory");
        let source = inventory.candidate_source(id)?;
        if !services.observation_current(&source.observation)? {
            self.pace_and_drop_target_inventory(services);
            return Ok(false);
        }
        let assignment = match parse_selected_assignment(&inventory.response, id, hydrated) {
            Ok(assignment) => assignment,
            Err(_) => {
                services.evaluate_assignment(id, false)?;
                self.report(services, None, Some("assignment_unreadable"), Some(id))?;
                self.pace_and_drop_target_inventory(services);
                return Ok(false);
            }
        };
        services.evaluate_assignment(id, true)?;
        let source_completed_at = source.completed_at;
        let source_sequence = source.sequence;
        let source_stamp = source.observation.stamp.clone();
        services.on_validated_assignment_observed(
            &assignment,
            source_completed_at,
            source_sequence,
            &source_stamp,
        );
        if let Some(target) = inventory.target.clone() {
            match target {
                Target::Prepared(op) => {
                    let binding = services.binding(&op)?;
                    if !services.draft_current(&binding)? {
                        self.inventory = None;
                        return Ok(true);
                    }
                    let supersession_detail = if op.strict_epoch != Some(assignment.epoch) {
                        Some("epoch_changed")
                    } else if !op.key.eq_ignore_ascii_case(&assignment.id) {
                        Some("assignment_changed")
                    } else {
                        match <Input as serde::Deserialize>::deserialize(&op.request) {
                            Ok(input) if assignment_matches(&assignment, &input.solver) => None,
                            Ok(_) => Some("assignment_changed"),
                            Err(_) => Some("request_invalid"),
                        }
                    };
                    let matching_intent = if supersession_detail.is_none() {
                        op.payload.as_ref().and_then(|payload| {
                            crate::protocol::GradeIntent::new_for_assignment(
                                payload,
                                &assignment.id,
                            )
                            .ok()
                            .flatten()
                        })
                    } else {
                        None
                    };
                    if let Some(intent) = matching_intent {
                        self.ready = Some(services.emit_ready(
                            intent,
                            binding,
                            source.observation.clone(),
                        )?);
                    } else {
                        let detail = supersession_detail.unwrap_or("payload_invalid");
                        services.retire_unsent_with_detail(
                            &binding,
                            "request_no_longer_current",
                            Some(detail),
                        )?;
                    }
                }
                Target::Pending(key, _) => {
                    if let Some(pending) = self.model.pending_work()
                        && pending.key == key
                    {
                        let pending_epoch = pending.task.request().epoch;
                        let decision = match_pending(
                            &assignment,
                            pending,
                            source.observation.clone(),
                            &services.lane_revision()?,
                            true,
                        );
                        match decision {
                            PendingInputDecision::Unchanged(matched) => {
                                services.launch_pending(&mut self.model, matched)?
                            }
                            PendingInputDecision::Retire(reason) => {
                                let detail = if reason == PendingRetirementReason::InputChanged {
                                    if pending_epoch != assignment.epoch {
                                        Some("epoch_changed")
                                    } else {
                                        Some("assignment_changed")
                                    }
                                } else {
                                    None
                                };
                                services.retire_pending(
                                    &mut self.model,
                                    &key,
                                    reason.code(),
                                    detail,
                                )?
                            }
                            PendingInputDecision::Wait(_reason) => {}
                        }
                        if self.model.pending_work().is_some() {
                            self.selected = Some(Selected {
                                assignment,
                                observation: source.observation.clone(),
                            });
                            return Ok(true);
                        }
                    }
                }
            }
            self.inventory = None;
            self.clear_target_cursor();
        } else {
            let judgeable = !assignment.words.is_empty();
            self.report(
                services,
                Some(judgeable),
                (!judgeable).then_some("required_words_absent"),
                Some(id),
            )?;
            self.selected = Some(Selected {
                assignment,
                observation: source.observation.clone(),
            });
        }
        Ok(true)
    }
    fn prepare(&mut self, services: &mut GradeServices<'_>) -> Result<()> {
        if self.model.occupied()
            || services.effect_busy()
            || !services.active()?
            || !services.effect_allowed()
            || services.has_preparation()?
        {
            return Ok(());
        }
        let Some(selected) = &self.selected else {
            return Ok(());
        };
        if !services.observation_current(&selected.observation)?
            || services
                .assignment_blocker(&selected.assignment.id)?
                .is_some()
        {
            self.selected = None;
            return Ok(());
        }
        if selected.assignment.words.is_empty() {
            if services.record_abstention(&selected.assignment, &selected.observation)? {
                self.selected = None;
            }
            return Ok(());
        }
        let Some(task) = services.task(&selected.assignment)? else {
            let bad_id = selected.assignment.id.clone();
            if let Some(inventory) = self.inventory.as_mut() {
                inventory.skipped_ungradable.insert(bad_id);
            }
            self.selected = None;
            return Ok(());
        };
        services.begin_model(
            &mut self.model,
            task,
            &selected.assignment.id,
            &selected.observation,
        )?;
        Ok(())
    }
    pub(super) async fn cancel(
        &mut self,
        services: &mut GradeServices<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let mut first_error: Option<anyhow::Error> = None;
        let mut record = |res: Result<()>| {
            if let Err(error) = res
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        };
        if let Some(read) = self.read.as_mut() {
            read.flight.abort(deadline).await;
        }
        record(self.collect(services));
        if let Some(read) = self.read.take() {
            record(services.cancel_read(&read.flight));
        }
        record(services.cancel_reconciliation(deadline).await);
        record(services.cancel_model(&mut self.model, deadline).await);
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
fn match_pending(
    assignment: &Assignment,
    pending: PendingWorkRef<'_, GradeTask>,
    observation: Observation,
    revision: &str,
    current: bool,
) -> PendingInputDecision<GradeInputMatch> {
    if revision != pending.producer.lane_config_revision {
        return PendingInputDecision::Retire(PendingRetirementReason::ConfigChanged);
    }
    if !current {
        return PendingInputDecision::Wait(PendingWaitReason::ObservationStale);
    }
    if !assignment_matches(assignment, pending.task.request()) {
        return PendingInputDecision::Retire(PendingRetirementReason::InputChanged);
    }
    PendingInputDecision::Unchanged(GradeInputMatch {
        pending_key: pending.key,
        observation,
        matched_lane_config_revision: revision.to_owned(),
    })
}
pub(super) fn assignment_matches(assignment: &Assignment, request: &SolverRequest) -> bool {
    request
        .assignment
        .as_deref()
        .is_some_and(|id| id.eq_ignore_ascii_case(&assignment.id))
        && request.epoch == assignment.epoch
        && request.candidate.as_deref() == Some(assignment.answer.as_str())
        && request.words == assignment.words
        && request.author_history.as_ref() == Some(&assignment.author_prior)
        && request.candidate_author == assignment.author
}

#[cfg(test)]
#[path = "judge_tests.rs"]
mod tests;
