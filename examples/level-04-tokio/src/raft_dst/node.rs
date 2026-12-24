//! آلة حالات عقدة Raft: التصويت المسبق، الانتخاب، نسخ السجل، ضغط السجل/اللقطات، وتسييج القراءة.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use crate::dst_primitives::NodeSet;

use super::cluster::TraceEvent;
use super::sim_kernel::{Clock, Network, NodeId, Rng, SimConfigError};

pub(super) const ELECTION_TIMEOUT_MIN: u64 = 20;
pub(super) const ELECTION_TIMEOUT_MAX: u64 = 40;
pub(super) const HEARTBEAT_INTERVAL: u64 = 4;

/// محتوى مدخل سجل Raft: إما مدخل داخلي فارغ (`NoOp`) يُضاف عند انتخاب القائد لتثبيت الدورة،
/// أو أمر عميل يُطبَّق على آلة الحالات.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPayload {
    NoOp,
    Command(Arc<str>),
}

/// مدخل واحد في سجل Raft المنسوخ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub term: u64,
    pub payload: LogPayload,
}

impl LogEntry {
    pub fn noop(term: u64) -> Self {
        Self {
            term,
            payload: LogPayload::NoOp,
        }
    }

    pub fn command(term: u64, command: impl Into<Arc<str>>) -> Self {
        Self {
            term,
            payload: LogPayload::Command(command.into()),
        }
    }

    pub fn is_noop(&self) -> bool {
        matches!(self.payload, LogPayload::NoOp)
    }

    pub fn client_command(&self) -> Option<&str> {
        match &self.payload {
            LogPayload::Command(cmd) => Some(cmd.as_ref()),
            LogPayload::NoOp => None,
        }
    }
}

/// دور العقدة في آلة حالات Raft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

/// حمولة طلب التصويت المسبق (`Pre-Vote` — Raft §9.6) كقيمة `Copy` خفيفة بلا تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreVoteRequest {
    pub next_term: u64,
    pub candidate_id: NodeId,
    pub last_log_index: usize,
    pub last_log_term: u64,
}

/// حمولة طلب التصويت (`RequestVote`) كقيمة `Copy` خفيفة بلا تخصيص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestVote {
    pub term: u64,
    pub candidate_id: NodeId,
    pub last_log_index: usize,
    pub last_log_term: u64,
}

/// رسائل Raft RPC الأساسية (التصويت المسبق، الانتخاب، نسخ السجل، لقطة الحالة، وتسييج القراءة).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rpc {
    PreVoteRequest(PreVoteRequest),
    PreVoteResponse {
        term: u64,
        next_term: u64,
        vote_granted: bool,
    },
    RequestVote(RequestVote),
    RequestVoteReply {
        term: u64,
        vote_granted: bool,
    },
    AppendEntries {
        term: u64,
        leader_id: NodeId,
        prev_log_index: usize,
        prev_log_term: u64,
        entries: Arc<[LogEntry]>,
        leader_commit: usize,
        read_round: u64,
    },
    AppendEntriesReply {
        term: u64,
        success: bool,
        match_index: usize,
        read_round: u64,
    },
    InstallSnapshot {
        term: u64,
        leader_id: NodeId,
        last_included_index: usize,
        last_included_term: u64,
        snapshot_data: Arc<[LogEntry]>,
    },
    InstallSnapshotReply {
        term: u64,
        match_index: usize,
    },
}

/// حالة القائد المعزولة داخل [`RoleState::Leader`] بمصفوفات أقران كثيفة وقناع بتّات `NodeSet`.
#[derive(Debug, Clone)]
struct LeaderState {
    next_index: Vec<usize>,
    match_index: Vec<usize>,
    heartbeat_deadline: u64,
    read_round: u64,
    read_acks: NodeSet,
    read_confirmed_round: u64,
    read_confirmed_term: u64,
    read_index: usize,
}

impl LeaderState {
    fn new(cluster_size: usize, next_idx: usize, heartbeat_deadline: u64) -> Self {
        Self {
            next_index: vec![next_idx; cluster_size],
            match_index: vec![0; cluster_size],
            heartbeat_deadline,
            read_round: 0,
            read_acks: NodeSet::new(),
            read_confirmed_round: 0,
            read_confirmed_term: 0,
            read_index: 0,
        }
    }
}

/// تمثيل جبري لدور العقدة يجعل الحالات المتقاطعة غير القانونية غير قابلة للتمثيل وقت الترجمة.
#[derive(Debug, Clone)]
enum RoleState {
    Follower,
    PreCandidate { pre_votes_received: NodeSet },
    Candidate { votes_received: NodeSet },
    Leader(LeaderState),
}

/// عقدة Raft متكاملة (التصويت المسبق، الانتخاب، نسخ السجل، ضغط السجل/اللقطات، قاعدة الالتزام §5.4.2، وتسييج القراءة).
#[derive(Debug, Clone)]
pub struct RaftNode {
    id: NodeId,
    peers: Vec<NodeId>,
    cluster_size: usize,
    current_term: u64,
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
    election_deadline: u64,
}

impl RaftNode {
    /// يُنشئ عقدة Raft صالحة بعد التحقّق من سعة العنقود (`1..=NodeSet::MAX_NODES`) وعضوية المعرّف (`id < cluster_size`).
    pub fn try_new(
        id: NodeId,
        cluster_size: usize,
        clock: &impl Clock,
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
        let election_deadline =
            clock.now() + rng.gen_range(ELECTION_TIMEOUT_MIN, ELECTION_TIMEOUT_MAX + 1);
        Ok(Self {
            id,
            peers,
            cluster_size,
            current_term: 0,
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
        self.current_term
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
        self.election_deadline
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
            RoleState::Leader(leader) => Some(leader.heartbeat_deadline),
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
        self.current_term = term;
        self.role_state = RoleState::Leader(LeaderState::new(
            self.cluster_size,
            self.last_log_index() + 1,
            u64::MAX,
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
        let drain_count = up_to_index - self.snapshot_index;
        self.log.drain(..drain_count);
        self.snapshot_index = up_to_index;
        self.snapshot_term = new_snapshot_term;
        self.snapshot_data = Arc::from(&self.applied[..up_to_index]);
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
        self.commit_index > 0 && self.term_at(self.commit_index) == Some(self.current_term)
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

    fn reset_election_deadline(&mut self, clock: &impl Clock, rng: &mut impl Rng) {
        self.election_deadline =
            clock.now() + rng.gen_range(ELECTION_TIMEOUT_MIN, ELECTION_TIMEOUT_MAX + 1);
    }

    fn step_down(
        &mut self,
        new_term: u64,
        clock: &impl Clock,
        rng: &mut impl Rng,
        trace: &mut Vec<TraceEvent>,
    ) {
        let old_term = self.current_term;
        self.current_term = new_term;
        self.role_state = RoleState::Follower;
        self.voted_for = None;
        self.reset_election_deadline(clock, rng);
        trace.push(TraceEvent::SteppedDown {
            tick: clock.now(),
            node: self.id,
            old_term,
            new_term,
        });
    }

    /// يبدأ مرحلة التصويت المسبق (`Pre-Vote` — Raft §9.6) دون رفع `current_term`
    /// حتى لا تُزعزع عقدة معزولة استقرار قائد سليم عند التئام الانقسام.
    pub fn start_pre_vote(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        let mut pre_votes_received = NodeSet::new();
        pre_votes_received.insert(self.id.get());
        self.role_state = RoleState::PreCandidate { pre_votes_received };
        self.reset_election_deadline(clock, rng);

        let next_term = self.current_term + 1;
        trace.push(TraceEvent::PreVoteStarted {
            tick: clock.now(),
            node: self.id,
            next_term,
        });

        let req = PreVoteRequest {
            next_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };
        for &peer in &self.peers {
            net.send(self.id, peer, Rpc::PreVoteRequest(req));
        }
    }

    pub fn start_election(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        self.current_term += 1;
        self.voted_for = Some(self.id);
        let mut votes_received = NodeSet::new();
        votes_received.insert(self.id.get());
        self.role_state = RoleState::Candidate { votes_received };
        self.reset_election_deadline(clock, rng);

        trace.push(TraceEvent::ElectionStarted {
            tick: clock.now(),
            node: self.id,
            term: self.current_term,
        });

        let req = RequestVote {
            term: self.current_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };
        for &peer in &self.peers {
            net.send(self.id, peer, Rpc::RequestVote(req));
        }
    }

    fn become_leader(
        &mut self,
        clock: &impl Clock,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        let next = self.last_log_index() + 1;
        // قاعدة Raft §8: إلحاق مدخل No-Op داخلي بدورة القائد الحالية قبل بث AppendEntries
        // لتثبيت commit_index والمداخل السابقة دون انتظار كتابة عميل جديدة
        self.log.push_back(LogEntry::noop(self.current_term));
        self.role_state = RoleState::Leader(LeaderState::new(
            self.cluster_size,
            next,
            clock.now() + HEARTBEAT_INTERVAL,
        ));

        trace.push(TraceEvent::LeaderElected {
            tick: clock.now(),
            node: self.id,
            term: self.current_term,
        });

        self.broadcast_append_entries(clock, net);
    }

    pub fn append_client_command(
        &mut self,
        command: impl Into<Arc<str>>,
        clock: &impl Clock,
        net: &mut impl Network,
    ) -> Option<usize> {
        if !matches!(self.role_state, RoleState::Leader(_)) {
            return None;
        }
        self.log
            .push_back(LogEntry::command(self.current_term, command));
        let idx = self.last_log_index();
        self.broadcast_append_entries(clock, net);
        Some(idx)
    }

    /// يبدأ جولة تسييج قراءة خطّية (`ReadIndex`): لا تُؤكَّد القراءة إلا بعد التزام الدورة الحالية
    /// وتأكيد نصاب في نفس الدورة وتطبيق المداخل حتى `read_index`.
    pub fn begin_read_fence(&mut self, clock: &impl Clock, net: &mut impl Network) -> Option<u64> {
        let round = {
            let RoleState::Leader(ref mut leader) = self.role_state else {
                return None;
            };
            leader.read_round += 1;
            leader.read_index = self.commit_index;
            leader.read_acks = NodeSet::new();
            leader.read_acks.insert(self.id.get());
            leader.read_round
        };
        self.broadcast_append_entries(clock, net);
        Some(round)
    }

    pub fn is_read_fence_confirmed(&self, round: u64) -> bool {
        let RoleState::Leader(ref leader) = self.role_state else {
            return false;
        };
        round > 0
            && self.has_committed_in_current_term()
            && leader.read_confirmed_term == self.current_term
            && leader.read_confirmed_round >= round
            && self.last_applied >= leader.read_index
    }

    fn broadcast_append_entries(&mut self, clock: &impl Clock, net: &mut impl Network) {
        let read_round = match &mut self.role_state {
            RoleState::Leader(leader) => {
                leader.heartbeat_deadline = clock.now() + HEARTBEAT_INTERVAL;
                leader.read_round
            }
            _ => return,
        };
        let RoleState::Leader(ref leader) = self.role_state else {
            return;
        };
        let mut empty_entries: Option<Arc<[LogEntry]>> = None;
        let mut suffix_cache: Option<BTreeMap<usize, Arc<[LogEntry]>>> = None;
        for &peer in &self.peers {
            let next_idx = leader.next_index[peer.get()];
            if next_idx <= self.snapshot_index {
                net.send(
                    self.id,
                    peer,
                    Rpc::InstallSnapshot {
                        term: self.current_term,
                        leader_id: self.id,
                        last_included_index: self.snapshot_index,
                        last_included_term: self.snapshot_term,
                        snapshot_data: Arc::clone(&self.snapshot_data),
                    },
                );
                continue;
            }
            let prev_log_index = next_idx.saturating_sub(1);
            let prev_log_term = self.term_at(prev_log_index).unwrap_or(0);
            let entries = if next_idx <= self.last_log_index() {
                let cache = suffix_cache.get_or_insert_with(BTreeMap::new);
                Arc::clone(cache.entry(next_idx).or_insert_with(|| {
                    let start = next_idx - self.snapshot_index - 1;
                    self.log.range(start..).cloned().collect()
                }))
            } else {
                Arc::clone(empty_entries.get_or_insert_with(|| Arc::from([])))
            };
            net.send(
                self.id,
                peer,
                Rpc::AppendEntries {
                    term: self.current_term,
                    leader_id: self.id,
                    prev_log_index,
                    prev_log_term,
                    entries,
                    leader_commit: self.commit_index,
                    read_round,
                },
            );
        }
    }

    fn apply_committed(&mut self, clock: &impl Clock, trace: &mut Vec<TraceEvent>) {
        while self.last_applied < self.commit_index {
            let next_index = self.last_applied + 1;
            let Some(entry) = self.entry_at(next_index).cloned() else {
                break;
            };
            self.last_applied = next_index;
            let term = entry.term;
            self.applied.push(entry);
            trace.push(TraceEvent::Committed {
                tick: clock.now(),
                node: self.id,
                index: self.last_applied,
                term,
            });
        }
    }

    fn advance_leader_commit(&mut self, clock: &impl Clock, trace: &mut Vec<TraceEvent>) {
        let RoleState::Leader(ref leader) = self.role_state else {
            return;
        };
        let quorum = self.quorum();
        let start = self.commit_index.max(self.snapshot_index) + 1;
        let mut new_commit = None;
        for idx in (start..=self.last_log_index()).rev() {
            // قاعدة Raft §5.4.2: لا يلتزم القائد مباشرةً إلا بمداخل من دورته الحالية
            if self.term_at(idx) != Some(self.current_term) {
                continue;
            }
            let replicated = 1 + self
                .peers
                .iter()
                .filter(|&&peer| leader.match_index[peer.get()] >= idx)
                .count();
            if replicated >= quorum {
                new_commit = Some(idx);
                break;
            }
        }
        if let Some(idx) = new_commit {
            self.commit_index = idx;
            self.apply_committed(clock, trace);
        }
    }

    pub fn on_tick(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        let now = clock.now();
        match &self.role_state {
            RoleState::Follower | RoleState::PreCandidate { .. } | RoleState::Candidate { .. } => {
                if now >= self.election_deadline {
                    self.start_pre_vote(clock, rng, net, trace);
                }
            }
            RoleState::Leader(leader) => {
                if now >= leader.heartbeat_deadline {
                    self.broadcast_append_entries(clock, net);
                }
            }
        }
    }

    pub fn handle_rpc(
        &mut self,
        from: NodeId,
        rpc: Rpc,
        clock: &impl Clock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        match rpc {
            Rpc::PreVoteRequest(PreVoteRequest {
                next_term,
                candidate_id: _,
                last_log_index,
                last_log_term,
            }) => {
                // قواعد Pre-Vote §9.6: لا يرفع المستقبِل دورته ولا يمس voted_for ولا يرفض قائدًا حيًا
                let leader_active = matches!(self.role_state, RoleState::Leader(_))
                    || self
                        .last_leader_contact
                        .is_some_and(|t| clock.now().saturating_sub(t) < ELECTION_TIMEOUT_MIN);
                let up_to_date = (last_log_term, last_log_index)
                    >= (self.last_log_term(), self.last_log_index());
                let grant = !leader_active && next_term > self.current_term && up_to_date;
                net.send(
                    self.id,
                    from,
                    Rpc::PreVoteResponse {
                        term: self.current_term,
                        next_term,
                        vote_granted: grant,
                    },
                );
            }
            Rpc::PreVoteResponse {
                term,
                next_term,
                vote_granted,
            } => {
                if term > self.current_term {
                    self.step_down(term, clock, rng, trace);
                    return;
                }
                if vote_granted && term <= self.current_term && next_term == self.current_term + 1 {
                    let quorum = self.quorum();
                    let reached_quorum = match &mut self.role_state {
                        RoleState::PreCandidate { pre_votes_received } => {
                            pre_votes_received.insert(from.get());
                            pre_votes_received.len() >= quorum
                        }
                        _ => false,
                    };
                    if reached_quorum {
                        self.start_election(clock, rng, net, trace);
                    }
                }
            }
            Rpc::RequestVote(RequestVote {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            }) => {
                if term > self.current_term {
                    self.step_down(term, clock, rng, trace);
                }
                let up_to_date = (last_log_term, last_log_index)
                    >= (self.last_log_term(), self.last_log_index());
                let can_vote = self.voted_for.is_none() || self.voted_for == Some(candidate_id);
                let grant = term == self.current_term && can_vote && up_to_date;
                if grant {
                    self.voted_for = Some(candidate_id);
                    self.reset_election_deadline(clock, rng);
                }
                net.send(
                    self.id,
                    from,
                    Rpc::RequestVoteReply {
                        term: self.current_term,
                        vote_granted: grant,
                    },
                );
            }
            Rpc::RequestVoteReply { term, vote_granted } => {
                if term > self.current_term {
                    self.step_down(term, clock, rng, trace);
                    return;
                }
                if term == self.current_term && vote_granted {
                    let quorum = self.quorum();
                    let reached_quorum = match &mut self.role_state {
                        RoleState::Candidate { votes_received } => {
                            votes_received.insert(from.get());
                            votes_received.len() >= quorum
                        }
                        _ => false,
                    };
                    if reached_quorum {
                        self.become_leader(clock, net, trace);
                    }
                }
            }
            Rpc::AppendEntries {
                term,
                leader_id: _,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                read_round,
            } => {
                if term > self.current_term {
                    self.step_down(term, clock, rng, trace);
                }
                if term < self.current_term {
                    net.send(
                        self.id,
                        from,
                        Rpc::AppendEntriesReply {
                            term: self.current_term,
                            success: false,
                            match_index: 0,
                            read_round,
                        },
                    );
                    return;
                }
                if !matches!(self.role_state, RoleState::Follower) {
                    self.role_state = RoleState::Follower;
                }
                self.last_leader_contact = Some(clock.now());
                self.reset_election_deadline(clock, rng);

                let last_new_index = prev_log_index + entries.len();
                if prev_log_index < self.snapshot_index {
                    if last_new_index <= self.snapshot_index {
                        net.send(
                            self.id,
                            from,
                            Rpc::AppendEntriesReply {
                                term: self.current_term,
                                success: true,
                                match_index: self.snapshot_index,
                                read_round,
                            },
                        );
                        return;
                    }
                    let snap_offset = self.snapshot_index - prev_log_index - 1;
                    if entries[snap_offset].term != self.snapshot_term {
                        net.send(
                            self.id,
                            from,
                            Rpc::AppendEntriesReply {
                                term: self.current_term,
                                success: false,
                                match_index: 0,
                                read_round,
                            },
                        );
                        return;
                    }
                } else if self.term_at(prev_log_index) != Some(prev_log_term) {
                    net.send(
                        self.id,
                        from,
                        Rpc::AppendEntriesReply {
                            term: self.current_term,
                            success: false,
                            match_index: 0,
                            read_round,
                        },
                    );
                    return;
                }

                // قواعد Raft Figure 2 (3-5): حذف التعارضات فقط مع مراعاة إزاحة snapshot_index
                for (offset, entry) in entries.iter().enumerate() {
                    let idx = prev_log_index + 1 + offset;
                    if idx <= self.snapshot_index {
                        continue;
                    }
                    let local_idx = idx - self.snapshot_index - 1;
                    if let Some(existing) = self.log.get(local_idx) {
                        if existing.term != entry.term {
                            self.log.truncate(local_idx);
                            self.log.push_back(entry.clone());
                        }
                    } else {
                        self.log.push_back(entry.clone());
                    }
                }

                let new_commit = leader_commit.min(last_new_index);
                if new_commit > self.commit_index {
                    self.commit_index = new_commit;
                    self.apply_committed(clock, trace);
                }

                net.send(
                    self.id,
                    from,
                    Rpc::AppendEntriesReply {
                        term: self.current_term,
                        success: true,
                        match_index: last_new_index,
                        read_round,
                    },
                );
            }
            Rpc::AppendEntriesReply {
                term,
                success,
                match_index,
                read_round,
            } => {
                if term > self.current_term {
                    self.step_down(term, clock, rng, trace);
                    return;
                }
                if term != self.current_term || from.get() >= self.cluster_size {
                    return;
                }
                if success {
                    let RoleState::Leader(ref mut leader) = self.role_state else {
                        return;
                    };
                    let new_match = leader.match_index[from.get()].max(match_index);
                    leader.match_index[from.get()] = new_match;
                    leader.next_index[from.get()] = new_match + 1;
                    self.advance_leader_commit(clock, trace);

                    let quorum = self.quorum();
                    let committed_in_term = self.has_committed_in_current_term();
                    let commit_index = self.commit_index;
                    let current_term = self.current_term;
                    if let RoleState::Leader(ref mut leader) = self.role_state
                        && read_round > 0
                        && read_round == leader.read_round
                    {
                        leader.read_acks.insert(from.get());
                        if leader.read_acks.len() >= quorum && committed_in_term {
                            leader.read_index = leader.read_index.max(commit_index);
                            leader.read_confirmed_term = current_term;
                            leader.read_confirmed_round =
                                leader.read_confirmed_round.max(read_round);
                        }
                    }
                } else {
                    let RoleState::Leader(ref mut leader) = self.role_state else {
                        return;
                    };
                    let min_next = leader.match_index[from.get()] + 1;
                    let next = &mut leader.next_index[from.get()];
                    if *next > min_next {
                        *next -= 1;
                    } else {
                        *next = min_next;
                    }
                }
            }
            Rpc::InstallSnapshot {
                term,
                leader_id: _,
                last_included_index,
                last_included_term,
                snapshot_data,
            } => {
                if term > self.current_term {
                    self.step_down(term, clock, rng, trace);
                }
                if term < self.current_term {
                    net.send(
                        self.id,
                        from,
                        Rpc::InstallSnapshotReply {
                            term: self.current_term,
                            match_index: self.snapshot_index,
                        },
                    );
                    return;
                }
                if !matches!(self.role_state, RoleState::Follower) {
                    self.role_state = RoleState::Follower;
                }
                self.last_leader_contact = Some(clock.now());
                self.reset_election_deadline(clock, rng);

                if last_included_index <= self.snapshot_index
                    || last_included_index <= self.commit_index
                {
                    net.send(
                        self.id,
                        from,
                        Rpc::InstallSnapshotReply {
                            term: self.current_term,
                            match_index: self.commit_index.max(self.snapshot_index),
                        },
                    );
                    return;
                }

                // إن كان السجل الحالي يطابق (last_included_index, last_included_term) نحتفظ باللاحقة
                if self.term_at(last_included_index) == Some(last_included_term) {
                    let drain_count = last_included_index - self.snapshot_index;
                    self.log.drain(..drain_count);
                } else {
                    self.log.clear();
                }

                self.snapshot_index = last_included_index;
                self.snapshot_term = last_included_term;
                self.commit_index = self.commit_index.max(last_included_index);
                self.last_applied = last_included_index;
                self.applied = snapshot_data.to_vec();
                self.snapshot_data = snapshot_data;

                trace.push(TraceEvent::SnapshotInstalled {
                    tick: clock.now(),
                    node: self.id,
                    last_included_index,
                    last_included_term,
                });

                net.send(
                    self.id,
                    from,
                    Rpc::InstallSnapshotReply {
                        term: self.current_term,
                        match_index: self.snapshot_index,
                    },
                );
            }
            Rpc::InstallSnapshotReply { term, match_index } => {
                if term > self.current_term {
                    self.step_down(term, clock, rng, trace);
                    return;
                }
                if term != self.current_term || from.get() >= self.cluster_size {
                    return;
                }
                let RoleState::Leader(ref mut leader) = self.role_state else {
                    return;
                };
                let new_match = leader.match_index[from.get()].max(match_index);
                leader.match_index[from.get()] = new_match;
                leader.next_index[from.get()] = new_match + 1;
                self.advance_leader_commit(clock, trace);
            }
        }
    }
}

#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;
