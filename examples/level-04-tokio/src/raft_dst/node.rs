//! آلة حالات عقدة Raft: التصويت المسبق، الانتخاب، نسخ السجل، ضغط السجل/اللقطات، وتسييج القراءة.

use crate::dst_primitives::NodeSet;
use std::collections::VecDeque;
use std::sync::{Arc, LazyLock};
use ttl_store::{CheckedMonotonicCounter, FutureDeadline};

use super::cluster::TraceEvent;
use super::sim_kernel::{NodeId, Rng, SimConfigError, TickClock};

pub(super) const ELECTION_TIMEOUT_MIN: u64 = 20;
pub(super) const ELECTION_TIMEOUT_MAX: u64 = 40;
pub(super) const HEARTBEAT_INTERVAL: u64 = 4;

static EMPTY_LOG_ENTRIES: LazyLock<Arc<[LogEntry]>> = LazyLock::new(|| Arc::from([]));

mod election;
mod replication;
mod types;

use types::{LeaderState, RoleState};
pub use types::{LogEntry, LogPayload, PreVoteRequest, RequestVote, Role, Rpc};

#[derive(Debug, Clone)]
pub struct RaftNode {
    id: NodeId,
    peers: Vec<NodeId>,
    cluster_size: usize,
    current_term: CheckedMonotonicCounter,
    voted_for: Option<NodeId>,
    role_state: RoleState,
    snapshot_index: usize,
    snapshot_term: u64,
    snapshot_data: Arc<[LogEntry]>,
    log: VecDeque<LogEntry>,
    commit_index: usize,
    last_applied: usize,
    /// سجل تاريخي كامل للمداخل المطبَّقة يُحتفَظ به حصريًا كمرجع اختبار (Test Oracle)
    /// للتحقق من الثوابت في `verify_invariants`؛ أما في تطبيقات Raft الإنتاجية فتُضغَط
    /// السجلات وتُقتطَع ولا يُحتفَظ إلا بلقطة الحالة (State Machine Snapshot).
    applied: Vec<LogEntry>,
    last_leader_contact: Option<u64>,
    election_deadline: Option<FutureDeadline>,
}

impl RaftNode {
    /// يُنشئ عقدة Raft صالحة بعد التحقّق من سعة العنقود (`1..=NodeSet::MAX_NODES`) وعضوية المعرّف (`id < cluster_size`).
    pub fn try_new(
        id: NodeId,
        cluster_size: usize,
        clock: &impl TickClock,
        rng: &mut impl Rng,
    ) -> Result<Self, SimConfigError> {
        if !(1..=NodeSet::MAX_NODES).contains(&cluster_size) {
            return Err(SimConfigError::InvalidNodeCount {
                node_count: cluster_size,
                min_nodes: 1,
                max_nodes: NodeSet::MAX_NODES,
            });
        }
        if id.get() >= cluster_size {
            return Err(SimConfigError::NodeIdOutOfRange {
                node: id,
                cluster_size,
            });
        }
        let peers: Vec<NodeId> = (0..cluster_size)
            .map(NodeId::new)
            .filter(|&p| p != id)
            .collect();
        let timeout = rng.gen_range(ELECTION_TIMEOUT_MIN, ELECTION_TIMEOUT_MAX + 1);
        let election_deadline = Some(
            clock
                .try_deadline_after(timeout)
                .map_err(|_| SimConfigError::ClockOverflow)?,
        );
        Ok(Self {
            id,
            peers,
            cluster_size,
            current_term: CheckedMonotonicCounter::new(0),
            voted_for: None,
            role_state: RoleState::Follower,
            snapshot_index: 0,
            snapshot_term: 0,
            snapshot_data: Arc::from([]),
            log: VecDeque::new(),
            commit_index: 0,
            last_applied: 0,
            applied: Vec::new(),
            last_leader_contact: None,
            election_deadline,
        })
    }

    pub const fn id(&self) -> NodeId {
        self.id
    }

    pub const fn current_term(&self) -> u64 {
        self.current_term.current()
    }

    pub const fn voted_for(&self) -> Option<NodeId> {
        self.voted_for
    }

    pub const fn snapshot_index(&self) -> usize {
        self.snapshot_index
    }

    pub const fn snapshot_term(&self) -> u64 {
        self.snapshot_term
    }

    pub fn snapshot_data(&self) -> &[LogEntry] {
        &self.snapshot_data
    }

    pub fn log(&self) -> &VecDeque<LogEntry> {
        &self.log
    }

    pub const fn commit_index(&self) -> usize {
        self.commit_index
    }

    pub const fn last_applied(&self) -> usize {
        self.last_applied
    }

    pub fn applied(&self) -> &[LogEntry] {
        &self.applied
    }

    pub const fn last_leader_contact(&self) -> Option<u64> {
        self.last_leader_contact
    }

    pub const fn election_deadline(&self) -> u64 {
        match self.election_deadline {
            Some(deadline) => deadline.as_ticks(),
            None => u64::MAX,
        }
    }

    /// يُرجع الدور الحالي للعقدة للقراءة فقط (يمنع تزوير الدور خارج آلة الحالات).
    pub fn role(&self) -> Role {
        match &self.role_state {
            RoleState::Follower => Role::Follower,
            RoleState::PreCandidate { .. } => Role::PreCandidate,
            RoleState::Candidate { .. } => Role::Candidate,
            RoleState::Leader(_) => Role::Leader,
        }
    }

    pub fn heartbeat_deadline(&self) -> Option<u64> {
        match &self.role_state {
            RoleState::Leader(leader) => leader.heartbeat_deadline.map(FutureDeadline::as_ticks),
            _ => None,
        }
    }

    pub(super) fn leader_read_fence(&self) -> Option<(u64, u64, usize)> {
        match &self.role_state {
            RoleState::Leader(leader) if leader.read_confirmed_round > 0 => Some((
                leader.read_confirmed_round,
                leader.read_confirmed_term,
                leader.read_index,
            )),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(super) fn force_leader_for_test(&mut self, term: u64) {
        self.current_term = CheckedMonotonicCounter::new(term);
        self.role_state = RoleState::Leader(LeaderState::new(
            self.cluster_size,
            self.last_log_index() + 1,
            None,
        ));
    }

    #[cfg(test)]
    pub(super) fn clear_state_for_invariant_test(&mut self) {
        self.log.clear();
        self.commit_index = 0;
        self.last_applied = 0;
        self.applied.clear();
        self.snapshot_index = 0;
        self.snapshot_term = 0;
        self.snapshot_data = Arc::from([]);
    }

    #[cfg(test)]
    pub(super) fn corrupt_snapshot_term_for_test(&mut self, term: u64) {
        self.snapshot_term = term;
    }

    #[cfg(test)]
    pub(super) fn corrupt_log_entry_for_test(&mut self, local_idx: usize, entry: LogEntry) {
        if let Some(slot) = self.log.get_mut(local_idx) {
            *slot = entry;
        }
    }

    #[cfg(test)]
    pub(super) fn corrupt_commit_index_for_test(&mut self, commit_index: usize) {
        self.commit_index = commit_index;
    }

    #[cfg(test)]
    pub(super) fn corrupt_read_fence_for_test(
        &mut self,
        confirmed_round: u64,
        confirmed_term: u64,
        read_index: usize,
    ) {
        if let RoleState::Leader(ref mut leader) = self.role_state {
            leader.read_confirmed_round = confirmed_round;
            leader.read_confirmed_term = confirmed_term;
            leader.read_index = read_index;
        }
    }

    pub fn quorum(&self) -> usize {
        self.cluster_size / 2 + 1
    }

    pub fn last_log_index(&self) -> usize {
        self.snapshot_index + self.log.len()
    }

    pub fn last_log_term(&self) -> u64 {
        self.log.back().map_or(self.snapshot_term, |e| e.term)
    }

    fn log_offset(&self, index: usize) -> Option<usize> {
        if index > self.snapshot_index && index <= self.last_log_index() {
            Some(index - self.snapshot_index - 1)
        } else {
            None
        }
    }

    pub fn entry_at(&self, index: usize) -> Option<&LogEntry> {
        self.log_offset(index).and_then(|off| self.log.get(off))
    }

    /// يضغط السجل حتى `up_to_index` (يجب أن يكون مُطبَّقًا وأعلى من اللقطة الحالية).
    pub fn compact_log(&mut self, up_to_index: usize) -> bool {
        if up_to_index <= self.snapshot_index || up_to_index > self.last_applied {
            return false;
        }
        let Some(new_snapshot_term) = self.term_at(up_to_index) else {
            return false;
        };
        let Some(snapshot_slice) = self.applied.get(..up_to_index) else {
            return false;
        };
        let drain_count = up_to_index - self.snapshot_index;
        self.log.drain(..drain_count);
        self.snapshot_index = up_to_index;
        self.snapshot_term = new_snapshot_term;
        self.snapshot_data = Arc::from(snapshot_slice);
        true
    }

    /// يُرجع أوامر العملاء المطبَّقة فقط على آلة الحالات دون مداخل `NoOp` الداخلية.
    pub fn applied_commands(&self) -> Vec<&str> {
        self.applied
            .iter()
            .filter_map(LogEntry::client_command)
            .collect()
    }

    /// يتحقق مما إذا كانت العقدة قد التزمت بمدخل واحد على الأقل في دورتها الحالية (قاعدة Raft §8).
    pub fn has_committed_in_current_term(&self) -> bool {
        self.commit_index > 0
            && self.term_at(self.commit_index) == Some(self.current_term.current())
    }

    pub fn read_index(&self) -> usize {
        match &self.role_state {
            RoleState::Leader(leader) => leader.read_index,
            _ => 0,
        }
    }

    pub fn read_confirmed_term(&self) -> u64 {
        match &self.role_state {
            RoleState::Leader(leader) => leader.read_confirmed_term,
            _ => 0,
        }
    }

    pub fn term_at(&self, index: usize) -> Option<u64> {
        if index == 0 {
            Some(0)
        } else if index == self.snapshot_index {
            Some(self.snapshot_term)
        } else if index < self.snapshot_index {
            None
        } else {
            self.entry_at(index).map(|e| e.term)
        }
    }
}

struct RpcCtx<'a, C, R, N> {
    clock: &'a C,
    rng: &'a mut R,
    net: &'a mut N,
    trace: &'a mut Vec<TraceEvent>,
}

#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;
