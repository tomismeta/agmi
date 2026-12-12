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
    // Each candidate retains the page's original authority and freshness deadline.
    sources: [Option<InventorySource>; 4],
    pages: usize,
    start_offset: u64,
    offset: u64,
    /// True ONLY for a single-page offset-0 scan ending with `has_more: false` and no overlaps
    /// (atomic snapshot capable of proving negative absence / retiring absent targets).
    complete: bool,
    /// True for any clean offset-0 traversal reaching `has_more: false` across 1+ pages
    /// (sufficient to recover discovery read-health without claiming atomic absence).
    traversal_complete: bool,
    overlapping_pages: bool,
    more: bool,
    usable: bool,
    eligible_candidates: usize,
    exclusions: std::collections::BTreeMap<&'static str, usize>,
    // Bounded diagnostic witnesses, indexed into the canonical inventory IDs.
    // These identify current dependencies; they never authorize another attempt.
    excluded_work: Vec<(usize, &'static str)>,
    /// Per-pass exclusions for assignments whose task context was locally rejected;
    /// keeps `ids`, `response.body["assignments"]`, and `sources` indices 100% aligned.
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
}
enum JudgeReadKind {
    Page { offset: u64 },
    Hydration { id: String },
}
struct JudgeRead {
    flight: ReadFlight,
    kind: JudgeReadKind,
    target: Option<Target>,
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
    /// Original offset-0 page observation (authority stamp + monotonic freshness deadline).
    /// Multi-window sweeps (>4 pages) remain valid ONLY while this origin observation stays
    /// current under the exact same authority, control revision, config revision, and TTL.
    origin_observation: Observation,
    next_offset: u64,
    /// 128-bit SHA-256 digests of every assignment ID observed across all windows of this sweep.
    /// Disqualifies cross-window repetition (e.g. moving pages `A, B, C, D, A`) from clearing
    /// discovery failure.
    seen_ids: std::collections::HashSet<[u8; 16]>,
}

#[derive(Default)]
pub(super) struct JudgeLane {
    read: Option<JudgeRead>,
    inventory: Option<Inventory>,
    selected: Option<Selected>,
    model: GradeModelSlot,
    sweep: Option<DiscoverySweep>,
    pub(super) ready: Option<ReadyEffect>,
}
impl JudgeLane {
    pub(super) fn busy(&self) -> bool {
        self.read.is_some() || self.model.busy()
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
        let response = services.finish_read(&read.flight, result)?;
        let observation = services.observation(&read.flight)?;
        if !services.observation_current(&observation)? {
            if let Some(target) = read
                .target
                .as_ref()
                .or_else(|| self.inventory.as_ref().and_then(|inv| inv.target.as_ref()))
            {
                let (id, kind) = target.fresh_key();
                services.pace_fresh(id, kind);
            }
            self.inventory = None;
            self.sweep = None;
            return Ok(());
        }
        match read.kind {
            JudgeReadKind::Page { offset } => {
                let Some(mut response) = response else {
                    if let Some(target) = read
                        .target
                        .as_ref()
                        .or_else(|| self.inventory.as_ref().and_then(|inv| inv.target.as_ref()))
                    {
                        let (id, kind) = target.fresh_key();
                        services.pace_fresh(id, kind);
                    }
                    if let Some(inventory) = self.inventory.as_mut() {
                        inventory.more = false;
                        inventory.usable = false;
                    }
                    self.sweep = None;
                    return Ok(());
                };
                if let Some(echoed_offset) = response.body.get("offset")
                    && !echoed_offset.is_null()
                    && echoed_offset.as_u64() != Some(offset)
                {
                    services.set_inventory_offset(0)?;
                    services.evaluate_inventory(false)?;
                    if let Some(target) = read
                        .target
                        .as_ref()
                        .or_else(|| self.inventory.as_ref().and_then(|inv| inv.target.as_ref()))
                    {
                        let (id, kind) = target.fresh_key();
                        services.pace_fresh(id, kind);
                    }
                    if let Some(inventory) = self.inventory.as_mut() {
                        inventory.more = false;
                        inventory.usable = false;
                    }
                    self.sweep = None;
                    return Ok(());
                }
                let Ok(mut ids) = assignment_ids(&response) else {
                    services.evaluate_inventory(false)?;
                    if let Some(target) = read
                        .target
                        .as_ref()
                        .or_else(|| self.inventory.as_ref().and_then(|inv| inv.target.as_ref()))
                    {
                        let (id, kind) = target.fresh_key();
                        services.pace_fresh(id, kind);
                    }
                    if let Some(inventory) = self.inventory.as_mut() {
                        inventory.more = false;
                        inventory.usable = false;
                    }
                    self.sweep = None;
                    return Ok(());
                };
                let has_more = response.body["has_more"].as_bool();
                let rows = response.body["assignments"]
                    .as_array_mut()
                    .context("assignment rows missing")?;
                let rows_len = rows.len();
                let rows_empty = rows.is_empty();
                let page_complete = has_more == Some(false);
                let more = has_more == Some(true) && !rows_empty;
                let next_offset = offset.checked_add(rows_len as u64).unwrap_or(0);
                // Moving pages can repeat IDs. Advance by the page's raw length,
                // not novel candidates, and wrap only at an explicit end, empty page,
                // or unpaginated response (omitted has_more).
                services.set_inventory_offset(
                    if page_complete || has_more.is_none() || rows_empty {
                        0
                    } else {
                        next_offset
                    },
                )?;
                let sweep_origin_current = match self.sweep.as_ref() {
                    Some(sweep) => services.observation_current(&sweep.origin_observation)?,
                    None => false,
                };
                if !sweep_origin_current {
                    self.sweep = None;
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
                    inventory.overlapping_pages |= added != ids.len() || sweep_overlap;
                    if inventory.overlapping_pages {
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
                        rows: end - added..end,
                    });
                    inventory.pages += 1;
                    inventory.offset = next_offset;
                    // Multi-page offset/limit scans lack a server snapshot cursor: removing an
                    // earlier entry between pages can shift an unseen assignment behind the next
                    // offset without producing a duplicate ID. Only a single-page offset-0 scan
                    // ending with `has_more: false` proves complete negative absence, while a
                    // clean non-overlapping same-authority offset-0 -> `has_more: false` traversal
                    // (single- or multi-window) recovers discovery read-health (`traversal_complete`).
                    inventory.complete = false;
                    inventory.traversal_complete =
                        page_complete && self.sweep.is_some() && !inventory.overlapping_pages;
                    inventory.more = more && inventory.pages < 4;
                    inventory.response.body["has_more"] = json!(!page_complete);
                } else {
                    // `assignment_ids(&response)` already rejects intra-page duplicate IDs;
                    // `seen_ids` additionally tracks every ID across multi-window sweeps.
                    let mut sweep_overlap = false;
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
                    self.inventory = Some(Inventory {
                        response,
                        ids,
                        sources: [
                            Some(InventorySource {
                                observation,
                                started_at: read.flight.started_at,
                                completed_at: read.flight.completed_at,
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
                        traversal_complete: page_complete && self.sweep.is_some() && !sweep_overlap,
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
                }
                // Bounded and targeted traversals are evidence, not whole-read recovery.
                // Clean, non-overlapping full offset-0 -> `has_more: false` traversals
                // (including multi-window >4-page sweeps bound to the original authority &
                // freshness deadline) recover discovery read-health without asserting atomic
                // negative absence.
                if let Some(inventory) = self.inventory.as_ref() {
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
                    } else if page_complete || has_more.is_none() || rows_empty {
                        self.sweep = None;
                    } else if let Some(sweep) = self.sweep.as_mut()
                        && next_offset > offset
                    {
                        sweep.next_offset = next_offset;
                    } else {
                        self.sweep = None;
                    }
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
                    self.accept_assignment(services, &id, Some(&response))?;
                }
            }
        }
        Ok(())
    }
    fn inventory_any_current(inventory: &Inventory, services: &GradeServices<'_>) -> Result<bool> {
        for source in inventory.sources.iter().flatten() {
            if services.observation_current(&source.observation)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn inventory_current(&self, services: &GradeServices<'_>) -> Result<bool> {
        if let Some(inventory) = &self.inventory {
            return Self::inventory_any_current(inventory, services);
        }
        Ok(false)
    }

    fn classify_target_page(
        inventory: &Inventory,
        target: &Target,
        services: &GradeServices<'_>,
    ) -> Result<(crate::decision::reconciliation::Page, bool)> {
        use crate::decision::reconciliation::Page;
        if !inventory.usable {
            return Ok((
                Page::Invalid,
                Self::inventory_any_current(inventory, services)?,
            ));
        }
        if let Some(index) = inventory.ids.iter().position(|id| id == target.id()) {
            let current = services.observation_current(&inventory.source(index).observation)?;
            if inventory.skipped_ungradable.contains(target.id()) {
                return Ok((Page::Invalid, current));
            }
            return Ok((Page::Found, current));
        }
        if inventory.more {
            return Ok((
                Page::Partial,
                Self::inventory_any_current(inventory, services)?,
            ));
        }
        let mut all_current = true;
        let mut has_source = false;
        for source in inventory.sources.iter().flatten() {
            has_source = true;
            all_current &= services.observation_current(&source.observation)?;
        }
        let complete_absent = has_source
            && inventory.complete
            && inventory.usable
            && inventory.pages == 1
            && inventory.start_offset == 0
            && !inventory.overlapping_pages
            && all_current;
        if complete_absent {
            Ok((Page::CompleteAbsent, true))
        } else {
            Ok((
                Page::Partial,
                Self::inventory_any_current(inventory, services)?,
            ))
        }
    }

    fn continue_inventory_page(&mut self, services: &mut GradeServices<'_>) -> Result<bool> {
        let Some(offset) = self.inventory.as_ref().filter(|i| i.more).map(|i| i.offset) else {
            return Ok(false);
        };
        if let Some(flight) = services.begin_discovery(Some(offset))? {
            self.read = Some(JudgeRead {
                flight,
                kind: JudgeReadKind::Page { offset },
                target: None,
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
        let offset = services.inventory_offset()?;
        if let Some(flight) = services.begin_discovery(Some(offset))? {
            if target.is_none() {
                services.discovered()?;
            }
            self.inventory = None;
            self.selected = None;
            self.read = Some(JudgeRead {
                flight,
                kind: JudgeReadKind::Page { offset },
                target,
            });
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(super) fn plan(&mut self, services: &mut GradeServices<'_>) -> Result<()> {
        use crate::decision::reconciliation::{JudgeAction, Page, Target as KTarget, judge};
        services.poll_reconciliation()?;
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
                    services.retire_pending(&mut self.model, &key, reason.code())?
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
                services.retire_pending(&mut self.model, &key, "model_lane_closed")?;
                targeted_handled = true;
            } else if services.active()? && self.read.is_none() && self.selected.is_none() {
                let op_id = key.operation.operation_id;
                let fresh_kind = crate::runtime::host::FreshTarget::Pending;
                let (matched, page, current, more) = match self.inventory.as_ref() {
                    Some(inv)
                        if matches!(
                            inv.target.as_ref(),
                            Some(Target::Pending(existing, _)) if existing == &key
                        ) =>
                    {
                        let target = inv.target.as_ref().expect("matching pending target");
                        let (page, current) = Self::classify_target_page(inv, target, services)?;
                        (true, page, current, inv.more)
                    }
                    _ => (false, Page::None, false, false),
                };
                if matched && matches!(page, Page::Partial | Page::Invalid) && !more {
                    services.pace_fresh(op_id, fresh_kind);
                }
                let due = services.can_fresh(op_id, fresh_kind);
                match judge(KTarget::Pending, page, current, due) {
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
                        )?;
                        self.inventory = None;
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
        if !targeted_handled
            && self.read.is_none()
            && self.ready.is_none()
            && services.active()?
            && let Some(op) = services.preparation()?
        {
            let op_id = op.id;
            let fresh_kind = crate::runtime::host::FreshTarget::Prepared;
            let (matched, page, current, more) = match self.inventory.as_ref() {
                Some(inv)
                    if matches!(
                        inv.target.as_ref(),
                        Some(Target::Prepared(existing)) if existing.id == op_id
                    ) =>
                {
                    let target = inv.target.as_ref().expect("matching prepared target");
                    let (page, current) = Self::classify_target_page(inv, target, services)?;
                    (true, page, current, inv.more)
                }
                _ => (false, Page::None, false, false),
            };
            if matched && matches!(page, Page::Partial | Page::Invalid) && !more {
                services.pace_fresh(op_id, fresh_kind);
            }
            let due =
                op.next_at <= services.deadline_now() && services.can_fresh(op_id, fresh_kind);
            match judge(KTarget::Prepared, page, current, due) {
                JudgeAction::Consume => {
                    targeted_handled = true;
                    services.clear_fresh_pace(op_id, fresh_kind);
                    self.select(services)?;
                }
                JudgeAction::ConfirmAbsent => {
                    targeted_handled = true;
                    services.clear_fresh_pace(op_id, fresh_kind);
                    services.retire_unsent(&services.binding(&op)?, "request_no_longer_current")?;
                    self.inventory = None;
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
                    } else if self
                        .start_inventory(services, Some(Target::Prepared(Box::new(op))))?
                    {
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
        if !targeted_handled
            && self.read.is_none()
            && let Some(target) = self.inventory.as_ref().and_then(|inv| inv.target.clone())
        {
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
        // Only a single-page offset-0 scan (`pages == 1`) with no overlapping pages is an
        // atomic server snapshot capable of proving complete negative absence without a cursor.
        let mut complete = inventory.complete
            && inventory.usable
            && inventory.pages == 1
            && inventory.start_offset == 0
            && !inventory.overlapping_pages;
        let mut valid_until = source.observation.admit_before_unix;
        let mut observed_at = if candidate.is_none() {
            source.started_at.min(source.completed_at)
        } else {
            source.completed_at
        };
        for page_source in inventory.sources.iter().flatten() {
            complete &= services.observation_current(&page_source.observation)?;
            valid_until = valid_until.min(page_source.observation.admit_before_unix);
            // Negative inventory proofs must use the earliest pre-request `started_at`
            // watermark (before the server sampled the assignment list) so an operation
            // updated during the HTTP flight or later in the same second can never
            // falsely appear predated by the inventory scan.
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
                        Target::Prepared(op) => services
                            .retire_unsent(&services.binding(&op)?, "request_no_longer_current")?,
                        Target::Pending(key, _) => services.retire_pending(
                            &mut self.model,
                            &key,
                            "request_no_longer_current",
                        )?,
                    }
                    self.inventory = None;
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
                        self.read = Some(JudgeRead {
                            flight,
                            kind: JudgeReadKind::Hydration { id },
                            target: None,
                        });
                        return Ok(());
                    }
                }
                Ok(false) => {
                    self.accept_assignment(services, &id, None)?;
                    if self.selected.is_some() || self.ready.is_some() || self.inventory.is_none() {
                        return Ok(());
                    }
                }
                Err(_) => {
                    services.evaluate_assignment(&id, false)?;
                    self.report(services, None, Some("assignment_unreadable"), Some(&id))?;
                }
            }
        }
        Ok(())
    }
    fn accept_assignment(
        &mut self,
        services: &mut GradeServices<'_>,
        id: &str,
        hydrated: Option<&Response>,
    ) -> Result<()> {
        if services.assignment_excluded(id) {
            return Ok(());
        }
        let inventory = self.inventory.as_ref().expect("assignment inventory");
        let source = inventory.candidate_source(id)?;
        if !services.observation_current(&source.observation)? {
            return Ok(());
        }
        let assignment = match parse_selected_assignment(&inventory.response, id, hydrated) {
            Ok(assignment) => assignment,
            Err(_) => {
                services.evaluate_assignment(id, false)?;
                self.report(services, None, Some("assignment_unreadable"), Some(id))?;
                return Ok(());
            }
        };
        services.evaluate_assignment(id, true)?;
        if let Some(target) = inventory.target.clone() {
            match target {
                Target::Prepared(op) => {
                    let binding = services.binding(&op)?;
                    if !services.draft_current(&binding)? {
                        self.inventory = None;
                        return Ok(());
                    }
                    let current = if op.strict_epoch == Some(assignment.epoch)
                        && op.key.eq_ignore_ascii_case(&assignment.id)
                    {
                        serde::Deserialize::deserialize(&op.request)
                            .ok()
                            .is_some_and(|input: Input| {
                                assignment_matches(&assignment, &input.solver)
                            })
                    } else {
                        false
                    };
                    let matching_intent = if current {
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
                        services.retire_unsent(&binding, "request_no_longer_current")?;
                    }
                }
                Target::Pending(key, _) => {
                    if let Some(pending) = self.model.pending_work()
                        && pending.key == key
                    {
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
                                services.retire_pending(&mut self.model, &key, reason.code())?
                            }
                            PendingInputDecision::Wait(_reason) => {}
                        }
                        if self.model.pending_work().is_some() {
                            self.selected = Some(Selected {
                                assignment,
                                observation: source.observation.clone(),
                            });
                            return Ok(());
                        }
                    }
                }
            }
            self.inventory = None;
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
        Ok(())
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
        // Missing rubric/input is sourced abstention evidence, never a model attempt or grant.
        if selected.assignment.words.is_empty() {
            if services.record_abstention(&selected.assignment, &selected.observation)? {
                self.selected = None;
            }
            return Ok(());
        }
        let Some(task) = services.task(&selected.assignment)? else {
            // Local task-construction refusal (e.g., an inherently ungradable oversized
            // assignment) must not abort Judge or shift inventory indices; record in the
            // per-pass exclusion set while leaving `ids`/`rows`/`sources` 100% aligned.
            let bad_id = selected.assignment.id.clone();
            if let Some(inventory) = self.inventory.as_mut() {
                inventory.skipped_ungradable.insert(bad_id);
            }
            self.selected = None;
            return Ok(());
        };
        // Retain the bound input through preflight and pending admission. The
        // generating operation belongs to this slot, not a competing attempt.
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
