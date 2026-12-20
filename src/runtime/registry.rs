use super::host::HostContext;
use super::*;
use super::{answer::AnswerLane, judge::JudgeLane, mine::MineLane};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct LaneProbeBid {
    pub(super) target: bool,
    pub(super) ordinary_immediate: bool,
    pub(super) ordinary_head: bool,
}
impl LaneProbeBid {
    pub(super) const NONE: Self = Self {
        target: false,
        ordinary_immediate: false,
        ordinary_head: false,
    };
    pub(super) const TARGET: Self = Self {
        target: true,
        ordinary_immediate: false,
        ordinary_head: false,
    };
}
#[derive(Default)]
pub(super) struct NativeLanes {
    pub(super) answer: AnswerLane,
    pub(super) judge: JudgeLane,
    pub(super) mine: MineLane,
}

impl NativeLanes {
    pub(super) fn busy(&self) -> bool {
        self.answer.busy() || self.judge.busy() || self.mine.busy()
    }

    pub(super) fn ready(&self, id: LaneId) -> Option<&ReadyEffect> {
        match id {
            LaneId::Answer => self.answer.ready.as_ref(),
            LaneId::Judge => self.judge.ready.as_ref(),
            LaneId::Mine => self.mine.ready.as_ref(),
        }
    }

    pub(super) fn take_ready(&mut self, id: LaneId) -> Option<ReadyEffect> {
        match id {
            LaneId::Answer => self.answer.ready.take(),
            LaneId::Judge => self.judge.ready.take(),
            LaneId::Mine => self.mine.ready.take(),
        }
    }

    pub(super) fn has_read(&self, id: LaneId) -> bool {
        match id {
            LaneId::Answer => self.answer.has_read(),
            LaneId::Judge => self.judge.has_read(),
            LaneId::Mine => self.mine.has_read(),
        }
    }

    pub(super) fn read_source(&self, id: LaneId) -> Option<u8> {
        match id {
            LaneId::Answer => self.answer.read_source(),
            LaneId::Judge => self.judge.read_source(),
            LaneId::Mine => self.mine.read_source(),
        }
    }

    pub(super) fn probe_bid(
        &self,
        id: LaneId,
        host: &HostContext,
        blocked_mask: u8,
    ) -> Result<LaneProbeBid> {
        match id {
            LaneId::Answer => self.answer.probe_bid(host, blocked_mask),
            LaneId::Judge => self.judge.probe_bid(host, blocked_mask),
            LaneId::Mine => self.mine.probe_bid(host, blocked_mask),
        }
    }

    pub(super) fn advance_lane(&mut self, id: LaneId, host: &mut HostContext) -> Result<()> {
        match id {
            LaneId::Answer => self.answer.plan(&mut AnswerServices::new(host)),
            LaneId::Judge => self.judge.plan(&mut GradeServices::new(host)),
            LaneId::Mine => self.mine.plan(&mut MineServices::new(host)),
        }
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = NativeLane<'_>> {
        [
            NativeLane::Answer(&mut self.answer),
            NativeLane::Judge(&mut self.judge),
            NativeLane::Mine(&mut self.mine),
        ]
        .into_iter()
    }
}

pub(super) enum NativeLane<'a> {
    Answer(&'a mut AnswerLane),
    Judge(&'a mut JudgeLane),
    Mine(&'a mut MineLane),
}

impl NativeLane<'_> {
    pub(super) async fn stop(
        &mut self,
        host: &mut HostContext,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        match self {
            Self::Answer(lane) => lane.cancel(&mut AnswerServices::new(host), deadline).await,
            Self::Judge(lane) => lane.cancel(&mut GradeServices::new(host), deadline).await,
            Self::Mine(lane) => lane.cancel(&mut MineServices::new(host), deadline).await,
        }
    }
}
pub(super) fn lane_index(id: LaneId) -> usize {
    LaneId::ALL
        .iter()
        .position(|registered| *registered == id)
        .expect("registered native lane")
}
