//! محاكاة حتمية لخوارزمية الإجماع **Raft** مع حقن الأعطال (**DST**) بصفر تبعيات خارجية.
//!
//! تعتمد الوحدة بالكامل على هياكل بيانات حتمية من المكتبة القياسية (`BTreeMap` و `BTreeSet`
//! و `BinaryHeap` و `Vec`) وعزل الوقت والشبكة والعشوائية خلف سمات (`Clock` و `Network` و `Rng`)
//! لضمان إعادة إنتاج مطابقة بتًّا لبت داخل بيئة المحاكاة أحادية الخيط.

#![forbid(unsafe_code)]

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// معرّف فريد لعقدة في عنقود Raft.
pub type NodeId = usize;

const ELECTION_TIMEOUT_MIN: u64 = 20;
const ELECTION_TIMEOUT_MAX: u64 = 40;
const HEARTBEAT_INTERVAL: u64 = 4;

/// سمة الساعة الافتراضية لعزل الزمن الحقيقي (`SystemTime`/`Instant`).
pub trait Clock {
    fn now(&self) -> u64;
}

/// سمة مولّد الأرقام شبه العشوائية الحتمي.
pub trait Rng {
    fn next_u64(&mut self) -> u64;

    fn gen_range(&mut self, low: u64, high: u64) -> u64 {
        assert!(low < high, "gen_range requires low < high");
        low + (self.next_u64() % (high - low))
    }

    fn gen_range_inclusive(&mut self, low: u64, high: u64) -> u64 {
        assert!(low <= high, "gen_range_inclusive requires low <= high");
        let span = u128::from(high - low) + 1;
        let offset = u64::try_from(u128::from(self.next_u64()) % span)
            .expect("offset modulo inclusive span always fits in u64");
        low + offset
    }

    fn chance(&mut self, percent: u64) -> bool {
        (self.next_u64() % 100) < percent
    }
}

/// سمة الشبكة لإرسال رسائل Raft RPC عبر وسيط قابل للمحاكاة وحقن الأعطال.
pub trait Network {
    fn send(&mut self, from: NodeId, to: NodeId, rpc: Rpc);
}

/// ساعة افتراضية أحادية الاتجاه مقاسة بالنبضات (`ticks`).
#[derive(Debug, Clone, Default)]
pub struct SimClock {
    now: u64,
}

impl SimClock {
    pub fn new() -> Self {
        Self { now: 0 }
    }

    pub fn advance(&mut self, ticks: u64) {
        self.now = self.now.saturating_add(ticks);
    }
}

impl Clock for SimClock {
    fn now(&self) -> u64 {
        self.now
    }
}

/// مولّد SplitMix64 حتمي تمامًا: نفس البذرة تنتج نفس السلسلة دائمًا.
#[derive(Debug, Clone)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }
}

impl Rng for SimRng {
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// إعدادات حقن أعطال الشبكة: نسبة الإسقاط ونطاق التأخير (الذي يولّد إعادة الترتيب).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultConfig {
    pub drop_percent: u64,
    pub min_delay: u64,
    pub max_delay: u64,
}

impl Default for FaultConfig {
    fn default() -> Self {
        Self {
            drop_percent: 10,
            min_delay: 1,
            max_delay: 5,
        }
    }
}

/// محتوى مدخل سجل Raft: إما مدخل داخلي فارغ (`NoOp`) يُضاف عند انتخاب القائد لتثبيت الدورة،
/// أو أمر عميل يُطبَّق على آلة الحالات.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPayload {
    NoOp,
    Command(String),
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

    pub fn command(term: u64, command: impl Into<String>) -> Self {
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
            LogPayload::Command(cmd) => Some(cmd.as_str()),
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

/// رسائل Raft RPC الأساسية (التصويت المسبق، الانتخاب، نسخ السجل، لقطة الحالة، وتسييج القراءة).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rpc {
    PreVoteRequest {
        next_term: u64,
        candidate_id: NodeId,
        last_log_index: usize,
        last_log_term: u64,
    },
    PreVoteResponse {
        term: u64,
        next_term: u64,
        vote_granted: bool,
    },
    RequestVote {
        term: u64,
        candidate_id: NodeId,
        last_log_index: usize,
        last_log_term: u64,
    },
    RequestVoteReply {
        term: u64,
        vote_granted: bool,
    },
    AppendEntries {
        term: u64,
        leader_id: NodeId,
        prev_log_index: usize,
        prev_log_term: u64,
        entries: Vec<LogEntry>,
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
        snapshot_data: Vec<LogEntry>,
    },
    InstallSnapshotReply {
        term: u64,
        match_index: usize,
    },
}

/// حدث شبكة مُجدوَل في طابور `BinaryHeap` ومرتّب حتميًا حسب `(deliver_at, seq)`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScheduledEvent {
    deliver_at: u64,
    seq: u64,
    from: NodeId,
    to: NodeId,
    rpc: Rpc,
}

impl Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.deliver_at, self.seq).cmp(&(other.deliver_at, other.seq))
    }
}

impl PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// إحصاءات الشبكة المحاكاة.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkStats {
    pub sent: u64,
    pub dropped_fault: u64,
    pub dropped_partition: u64,
    pub delivered: u64,
}

/// شبكة محاكاة حتمية بطابور أولوية `BinaryHeap` ودعم الإسقاط والتأخير/إعادة الترتيب والانقسام.
#[derive(Debug, Clone)]
pub struct SimNetwork {
    queue: BinaryHeap<Reverse<ScheduledEvent>>,
    next_seq: u64,
    now: u64,
    rng: SimRng,
    faults: FaultConfig,
    blocked_links: BTreeSet<(NodeId, NodeId)>,
    stats: NetworkStats,
}

impl SimNetwork {
    pub fn new(seed: u64, faults: FaultConfig) -> Self {
        assert!(
            faults.min_delay >= 1 && faults.min_delay <= faults.max_delay,
            "invalid delay bounds"
        );
        Self {
            queue: BinaryHeap::new(),
            next_seq: 0,
            now: 0,
            rng: SimRng::new(seed ^ 0xD1B5_4A32_D192_ED03),
            faults,
            blocked_links: BTreeSet::new(),
            stats: NetworkStats::default(),
        }
    }

    pub fn set_now(&mut self, now: u64) {
        self.now = now;
    }

    pub fn partition(&mut self, group_a: &[NodeId], group_b: &[NodeId]) {
        for &a in group_a {
            for &b in group_b {
                if a != b {
                    self.blocked_links.insert((a, b));
                    self.blocked_links.insert((b, a));
                }
            }
        }
    }

    pub fn heal_partitions(&mut self) {
        self.blocked_links.clear();
    }

    pub fn is_blocked(&self, from: NodeId, to: NodeId) -> bool {
        self.blocked_links.contains(&(from, to))
    }

    pub fn stats(&self) -> NetworkStats {
        self.stats
    }

    fn pop_ready(&mut self, now: u64) -> Vec<ScheduledEvent> {
        let mut ready = Vec::new();
        while let Some(Reverse(ev)) = self.queue.peek() {
            if ev.deliver_at <= now {
                if let Some(Reverse(popped)) = self.queue.pop() {
                    if self.is_blocked(popped.from, popped.to) {
                        self.stats.dropped_partition += 1;
                    } else {
                        self.stats.delivered += 1;
                        ready.push(popped);
                    }
                }
            } else {
                break;
            }
        }
        ready
    }
}

impl Network for SimNetwork {
    fn send(&mut self, from: NodeId, to: NodeId, rpc: Rpc) {
        self.stats.sent += 1;
        if self.is_blocked(from, to) {
            self.stats.dropped_partition += 1;
            return;
        }
        if self.faults.drop_percent > 0 && self.rng.chance(self.faults.drop_percent) {
            self.stats.dropped_fault += 1;
            return;
        }
        let delay = if self.faults.min_delay == self.faults.max_delay {
            self.faults.min_delay
        } else {
            self.rng
                .gen_range_inclusive(self.faults.min_delay, self.faults.max_delay)
        };
        let seq = self.next_seq;
        self.next_seq += 1;
        self.queue.push(Reverse(ScheduledEvent {
            deliver_at: self.now.saturating_add(delay),
            seq,
            from,
            to,
            rpc,
        }));
    }
}

/// حدث مسجَّل في أثر المحاكاة للتحقق من المطابقة الحتمية بتًّا لبت.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    PreVoteStarted {
        tick: u64,
        node: NodeId,
        next_term: u64,
    },
    ElectionStarted {
        tick: u64,
        node: NodeId,
        term: u64,
    },
    LeaderElected {
        tick: u64,
        node: NodeId,
        term: u64,
    },
    SteppedDown {
        tick: u64,
        node: NodeId,
        old_term: u64,
        new_term: u64,
    },
    Committed {
        tick: u64,
        node: NodeId,
        index: usize,
        term: u64,
    },
    SnapshotInstalled {
        tick: u64,
        node: NodeId,
        last_included_index: usize,
        last_included_term: u64,
    },
}

/// عقدة Raft متكاملة (التصويت المسبق، الانتخاب، نسخ السجل، ضغط السجل/اللقطات، قاعدة الالتزام §5.4.2، وتسييج القراءة).
#[derive(Debug, Clone)]
pub struct RaftNode {
    pub id: NodeId,
    peers: Vec<NodeId>,
    cluster_size: usize,
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub role: Role,
    pub snapshot_index: usize,
    pub snapshot_term: u64,
    pub snapshot_data: Vec<LogEntry>,
    pub log: Vec<LogEntry>,
    pub commit_index: usize,
    pub last_applied: usize,
    /// سجل تاريخي كامل للمداخل المطبَّقة يُحتفَظ به حصريًا كمرجع اختبار (Test Oracle)
    /// للتحقق من الثوابت في `verify_invariants`؛ أما في تطبيقات Raft الإنتاجية فتُضغَط
    /// السجلات وتُقتطَع ولا يُحتفَظ إلا بلقطة الحالة (State Machine Snapshot).
    pub applied: Vec<LogEntry>,
    pre_votes_received: BTreeSet<NodeId>,
    votes_received: BTreeSet<NodeId>,
    next_index: BTreeMap<NodeId, usize>,
    match_index: BTreeMap<NodeId, usize>,
    pub last_leader_contact: Option<u64>,
    pub election_deadline: u64,
    pub heartbeat_deadline: u64,
    read_round: u64,
    read_acks: BTreeSet<NodeId>,
    read_confirmed_round: u64,
    read_confirmed_term: u64,
    read_index: usize,
}

impl RaftNode {
    pub fn new(id: NodeId, cluster_size: usize, clock: &impl Clock, rng: &mut impl Rng) -> Self {
        let peers: Vec<NodeId> = (0..cluster_size).filter(|&p| p != id).collect();
        let election_deadline =
            clock.now() + rng.gen_range(ELECTION_TIMEOUT_MIN, ELECTION_TIMEOUT_MAX + 1);
        Self {
            id,
            peers,
            cluster_size,
            current_term: 0,
            voted_for: None,
            role: Role::Follower,
            snapshot_index: 0,
            snapshot_term: 0,
            snapshot_data: Vec::new(),
            log: Vec::new(),
            commit_index: 0,
            last_applied: 0,
            applied: Vec::new(),
            pre_votes_received: BTreeSet::new(),
            votes_received: BTreeSet::new(),
            next_index: BTreeMap::new(),
            match_index: BTreeMap::new(),
            last_leader_contact: None,
            election_deadline,
            heartbeat_deadline: u64::MAX,
            read_round: 0,
            read_acks: BTreeSet::new(),
            read_confirmed_round: 0,
            read_confirmed_term: 0,
            read_index: 0,
        }
    }

    pub fn quorum(&self) -> usize {
        self.cluster_size / 2 + 1
    }

    pub fn last_log_index(&self) -> usize {
        self.snapshot_index + self.log.len()
    }

    pub fn last_log_term(&self) -> u64 {
        self.log.last().map_or(self.snapshot_term, |e| e.term)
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
        self.snapshot_data = self.applied[..up_to_index].to_vec();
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
        self.read_index
    }

    pub fn read_confirmed_term(&self) -> u64 {
        self.read_confirmed_term
    }

    fn clear_read_state(&mut self) {
        self.read_round = 0;
        self.read_acks.clear();
        self.read_confirmed_round = 0;
        self.read_confirmed_term = 0;
        self.read_index = 0;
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
        self.role = Role::Follower;
        self.voted_for = None;
        self.pre_votes_received.clear();
        self.votes_received.clear();
        self.clear_read_state();
        self.heartbeat_deadline = u64::MAX;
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
        self.clear_read_state();
        self.heartbeat_deadline = u64::MAX;
        self.role = Role::PreCandidate;
        self.pre_votes_received.clear();
        self.pre_votes_received.insert(self.id);
        self.reset_election_deadline(clock, rng);

        let next_term = self.current_term + 1;
        trace.push(TraceEvent::PreVoteStarted {
            tick: clock.now(),
            node: self.id,
            next_term,
        });

        let rpc = Rpc::PreVoteRequest {
            next_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };
        for &peer in &self.peers {
            net.send(self.id, peer, rpc.clone());
        }
    }

    pub fn start_election(
        &mut self,
        clock: &impl Clock,
        rng: &mut impl Rng,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        self.clear_read_state();
        self.heartbeat_deadline = u64::MAX;
        self.current_term += 1;
        self.role = Role::Candidate;
        self.voted_for = Some(self.id);
        self.pre_votes_received.clear();
        self.votes_received.clear();
        self.votes_received.insert(self.id);
        self.reset_election_deadline(clock, rng);

        trace.push(TraceEvent::ElectionStarted {
            tick: clock.now(),
            node: self.id,
            term: self.current_term,
        });

        let rpc = Rpc::RequestVote {
            term: self.current_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };
        for &peer in &self.peers {
            net.send(self.id, peer, rpc.clone());
        }
    }

    fn become_leader(
        &mut self,
        clock: &impl Clock,
        net: &mut impl Network,
        trace: &mut Vec<TraceEvent>,
    ) {
        self.role = Role::Leader;
        self.next_index.clear();
        self.match_index.clear();
        let next = self.last_log_index() + 1;
        for &peer in &self.peers {
            self.next_index.insert(peer, next);
            self.match_index.insert(peer, 0);
        }
        // قاعدة Raft §8: إلحاق مدخل No-Op داخلي بدورة القائد الحالية قبل بث AppendEntries
        // لتثبيت commit_index والمداخل السابقة دون انتظار كتابة عميل جديدة
        self.log.push(LogEntry::noop(self.current_term));
        self.clear_read_state();
        self.heartbeat_deadline = clock.now() + HEARTBEAT_INTERVAL;

        trace.push(TraceEvent::LeaderElected {
            tick: clock.now(),
            node: self.id,
            term: self.current_term,
        });

        self.broadcast_append_entries(clock, net);
    }

    pub fn append_client_command(
        &mut self,
        command: String,
        clock: &impl Clock,
        net: &mut impl Network,
    ) -> Option<usize> {
        if self.role != Role::Leader {
            return None;
        }
        self.log.push(LogEntry::command(self.current_term, command));
        let idx = self.last_log_index();
        self.broadcast_append_entries(clock, net);
        Some(idx)
    }

    /// يبدأ جولة تسييج قراءة خطّية (`ReadIndex`): لا تُؤكَّد القراءة إلا بعد التزام الدورة الحالية
    /// وتأكيد نصاب في نفس الدورة وتطبيق المداخل حتى `read_index`.
    pub fn begin_read_fence(&mut self, clock: &impl Clock, net: &mut impl Network) -> Option<u64> {
        if self.role != Role::Leader {
            return None;
        }
        self.read_round += 1;
        self.read_index = self.commit_index;
        self.read_acks.clear();
        self.read_acks.insert(self.id);
        self.broadcast_append_entries(clock, net);
        Some(self.read_round)
    }

    pub fn is_read_fence_confirmed(&self, round: u64) -> bool {
        self.role == Role::Leader
            && round > 0
            && self.has_committed_in_current_term()
            && self.read_confirmed_term == self.current_term
            && self.read_confirmed_round >= round
            && self.last_applied >= self.read_index
    }

    fn broadcast_append_entries(&mut self, clock: &impl Clock, net: &mut impl Network) {
        if self.role != Role::Leader {
            return;
        }
        self.heartbeat_deadline = clock.now() + HEARTBEAT_INTERVAL;
        for &peer in &self.peers {
            let next_idx = *self.next_index.get(&peer).unwrap_or(&1);
            if next_idx <= self.snapshot_index {
                net.send(
                    self.id,
                    peer,
                    Rpc::InstallSnapshot {
                        term: self.current_term,
                        leader_id: self.id,
                        last_included_index: self.snapshot_index,
                        last_included_term: self.snapshot_term,
                        snapshot_data: self.snapshot_data.clone(),
                    },
                );
                continue;
            }
            let prev_log_index = next_idx.saturating_sub(1);
            let prev_log_term = self.term_at(prev_log_index).unwrap_or(0);
            let entries = if next_idx <= self.last_log_index() {
                let start = next_idx - self.snapshot_index - 1;
                self.log[start..].to_vec()
            } else {
                Vec::new()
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
                    read_round: self.read_round,
                },
            );
        }
    }

    fn apply_committed(&mut self, clock: &impl Clock, trace: &mut Vec<TraceEvent>) {
        while self.last_applied < self.commit_index {
            self.last_applied += 1;
            let entry = self
                .entry_at(self.last_applied)
                .expect("committed uncompacted entry must exist in log")
                .clone();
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
        if self.role != Role::Leader {
            return;
        }
        let quorum = self.quorum();
        let start = self.commit_index.max(self.snapshot_index) + 1;
        for idx in (start..=self.last_log_index()).rev() {
            // قاعدة Raft §5.4.2: لا يلتزم القائد مباشرةً إلا بمداخل من دورته الحالية
            if self.term_at(idx) != Some(self.current_term) {
                continue;
            }
            let replicated = 1 + self
                .match_index
                .values()
                .filter(|&&matched| matched >= idx)
                .count();
            if replicated >= quorum {
                self.commit_index = idx;
                self.apply_committed(clock, trace);
                break;
            }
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
        match self.role {
            Role::Follower | Role::PreCandidate | Role::Candidate => {
                if now >= self.election_deadline {
                    self.start_pre_vote(clock, rng, net, trace);
                }
            }
            Role::Leader => {
                if now >= self.heartbeat_deadline {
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
            Rpc::PreVoteRequest {
                next_term,
                candidate_id: _,
                last_log_index,
                last_log_term,
            } => {
                // قواعد Pre-Vote §9.6: لا يرفع المستقبِل دورته ولا يمس voted_for ولا يرفض قائدًا حيًا
                let leader_active = self.role == Role::Leader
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
                if self.role == Role::PreCandidate
                    && vote_granted
                    && term <= self.current_term
                    && next_term == self.current_term + 1
                {
                    self.pre_votes_received.insert(from);
                    if self.pre_votes_received.len() >= self.quorum() {
                        self.start_election(clock, rng, net, trace);
                    }
                }
            }
            Rpc::RequestVote {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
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
                if self.role == Role::Candidate && term == self.current_term && vote_granted {
                    self.votes_received.insert(from);
                    if self.votes_received.len() >= self.quorum() {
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
                if self.role != Role::Follower {
                    self.role = Role::Follower;
                    self.pre_votes_received.clear();
                    self.votes_received.clear();
                    self.clear_read_state();
                    self.heartbeat_deadline = u64::MAX;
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
                for (offset, entry) in entries.into_iter().enumerate() {
                    let idx = prev_log_index + 1 + offset;
                    if idx <= self.snapshot_index {
                        continue;
                    }
                    let local_idx = idx - self.snapshot_index - 1;
                    if let Some(existing) = self.log.get(local_idx) {
                        if existing.term != entry.term {
                            self.log.truncate(local_idx);
                            self.log.push(entry);
                        }
                    } else {
                        self.log.push(entry);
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
                if self.role != Role::Leader || term != self.current_term {
                    return;
                }
                if success {
                    let prev_match = *self.match_index.get(&from).unwrap_or(&0);
                    let new_match = prev_match.max(match_index);
                    self.match_index.insert(from, new_match);
                    self.next_index.insert(from, new_match + 1);
                    self.advance_leader_commit(clock, trace);

                    if read_round > 0 && read_round == self.read_round {
                        self.read_acks.insert(from);
                        if self.read_acks.len() >= self.quorum()
                            && self.has_committed_in_current_term()
                        {
                            self.read_index = self.read_index.max(self.commit_index);
                            self.read_confirmed_term = self.current_term;
                            self.read_confirmed_round = self.read_confirmed_round.max(read_round);
                        }
                    }
                } else {
                    let min_next = self.match_index.get(&from).copied().unwrap_or(0) + 1;
                    let next = self.next_index.entry(from).or_insert(min_next);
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
                if self.role != Role::Follower {
                    self.role = Role::Follower;
                    self.pre_votes_received.clear();
                    self.votes_received.clear();
                    self.clear_read_state();
                    self.heartbeat_deadline = u64::MAX;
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
                self.snapshot_data = snapshot_data.clone();
                self.commit_index = self.commit_index.max(last_included_index);
                self.last_applied = last_included_index;
                self.applied = snapshot_data;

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
                if self.role != Role::Leader || term != self.current_term {
                    return;
                }
                let prev_match = *self.match_index.get(&from).unwrap_or(&0);
                let new_match = prev_match.max(match_index);
                self.match_index.insert(from, new_match);
                self.next_index.insert(from, new_match + 1);
                self.advance_leader_commit(clock, trace);
            }
        }
    }
}

/// منسّق المحاكاة الحتمية الكامل لعنقود Raft (خيط واحد + ساعة افتراضية + طابور `BinaryHeap`).
#[derive(Debug, Clone)]
pub struct SimCluster {
    nodes: BTreeMap<NodeId, RaftNode>,
    clock: SimClock,
    rng: SimRng,
    network: SimNetwork,
    leaders_by_term: BTreeMap<u64, NodeId>,
    committed_in_term: BTreeMap<usize, u64>,
    trace: Vec<TraceEvent>,
}

impl SimCluster {
    pub fn new(seed: u64, node_count: usize, faults: FaultConfig) -> Self {
        assert!(node_count >= 3, "Raft cluster requires at least 3 nodes");
        let clock = SimClock::new();
        let mut rng = SimRng::new(seed);
        let network = SimNetwork::new(seed, faults);
        let mut nodes = BTreeMap::new();
        for id in 0..node_count {
            nodes.insert(id, RaftNode::new(id, node_count, &clock, &mut rng));
        }
        Self {
            nodes,
            clock,
            rng,
            network,
            leaders_by_term: BTreeMap::new(),
            committed_in_term: BTreeMap::new(),
            trace: Vec::new(),
        }
    }

    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    pub fn nodes(&self) -> &BTreeMap<NodeId, RaftNode> {
        &self.nodes
    }

    pub fn leaders_by_term(&self) -> &BTreeMap<u64, NodeId> {
        &self.leaders_by_term
    }

    pub fn trace(&self) -> &[TraceEvent] {
        &self.trace
    }

    pub fn network_stats(&self) -> NetworkStats {
        self.network.stats()
    }

    pub fn partition(&mut self, group_a: &[NodeId], group_b: &[NodeId]) {
        self.network.partition(group_a, group_b);
    }

    pub fn heal_partitions(&mut self) {
        self.network.heal_partitions();
    }

    /// يُرجع معرّف القائد ذي أعلى دورة (`term`) حاليًا إن وُجد.
    pub fn current_leader(&self) -> Option<NodeId> {
        self.nodes
            .values()
            .filter(|n| n.role == Role::Leader)
            .max_by_key(|n| (n.current_term, n.id))
            .map(|n| n.id)
    }

    pub fn submit_command(&mut self, command: impl Into<String>) -> Option<(NodeId, usize)> {
        let leader_id = self.current_leader()?;
        let node = self.nodes.get_mut(&leader_id)?;
        let idx = node.append_client_command(command.into(), &self.clock, &mut self.network)?;
        Some((leader_id, idx))
    }

    pub fn begin_read_fence(&mut self, node_id: NodeId) -> Option<u64> {
        let node = self.nodes.get_mut(&node_id)?;
        node.begin_read_fence(&self.clock, &mut self.network)
    }

    pub fn is_read_fence_confirmed(&self, node_id: NodeId, round: u64) -> bool {
        self.nodes
            .get(&node_id)
            .is_some_and(|n| n.is_read_fence_confirmed(round))
    }

    /// يضغط سجل عقدة محددة حتى `up_to_index` ويُنشئ لقطة حالة متسقة.
    pub fn compact_node_log(&mut self, node_id: NodeId, up_to_index: usize) -> bool {
        self.nodes
            .get_mut(&node_id)
            .is_some_and(|n| n.compact_log(up_to_index))
    }

    /// يفرض بدء انتخاب متزامن على مجموعة عقد (مفيد لاختبار التعافي من Split Vote حتميًا).
    pub fn trigger_simultaneous_elections(&mut self, candidates: &[NodeId]) {
        for &id in candidates {
            if let Some(node) = self.nodes.get_mut(&id) {
                node.start_election(
                    &self.clock,
                    &mut self.rng,
                    &mut self.network,
                    &mut self.trace,
                );
            }
        }
    }

    pub fn tick(&mut self) {
        self.clock.advance(1);
        let now = self.clock.now();
        self.network.set_now(now);

        let ready = self.network.pop_ready(now);
        for ev in ready {
            if let Some(node) = self.nodes.get_mut(&ev.to) {
                node.handle_rpc(
                    ev.from,
                    ev.rpc,
                    &self.clock,
                    &mut self.rng,
                    &mut self.network,
                    &mut self.trace,
                );
            }
        }

        let node_ids: Vec<NodeId> = self.nodes.keys().copied().collect();
        for id in node_ids {
            if let Some(node) = self.nodes.get_mut(&id) {
                node.on_tick(
                    &self.clock,
                    &mut self.rng,
                    &mut self.network,
                    &mut self.trace,
                );
            }
        }

        for node in self.nodes.values() {
            for raft_idx in 1..=node.last_applied {
                self.committed_in_term
                    .entry(raft_idx)
                    .and_modify(|term| *term = (*term).min(node.current_term))
                    .or_insert(node.current_term);
            }
            if node.role == Role::Leader {
                if let Some(&existing) = self.leaders_by_term.get(&node.current_term) {
                    assert_eq!(
                        existing, node.id,
                        "Election Safety violated in term {}: nodes {existing} and {}",
                        node.current_term, node.id
                    );
                } else {
                    self.leaders_by_term.insert(node.current_term, node.id);
                }
            }
        }
    }

    pub fn run_ticks(&mut self, ticks: u64) {
        for _ in 0..ticks {
            self.tick();
            self.verify_invariants();
        }
    }

    /// يتحقق من ثوابت Raft الأساسية: أمان الانتخاب، تطابق السجلات، أمان آلة الحالات،
    /// اكتمال القائد (Leader Completeness)، وتسييج القراءة الخطّية (`ReadIndex`).
    pub fn verify_invariants(&self) {
        // 1) Election Safety: قائد واحد على الأكثر في كل دورة
        let mut active_leaders: BTreeMap<u64, NodeId> = BTreeMap::new();
        for node in self.nodes.values() {
            if node.role == Role::Leader {
                if let Some(prev) = active_leaders.insert(node.current_term, node.id) {
                    panic!(
                        "Election Safety violated: term {} has leaders {prev} and {}",
                        node.current_term, node.id
                    );
                }
            }
        }

        // 2) Log Matching (Offset-Aware): إذا تطابق (index, term) في عقدتين، تتطابق كل المداخل السابقة غير المضغوطة
        let all_nodes: Vec<&RaftNode> = self.nodes.values().collect();
        for i in 0..all_nodes.len() {
            for j in (i + 1)..all_nodes.len() {
                let a = all_nodes[i];
                let b = all_nodes[j];
                let overlap_start = a.snapshot_index.max(b.snapshot_index) + 1;
                let overlap_end = a.last_log_index().min(b.last_log_index());
                if a.snapshot_index > 0 && a.snapshot_index == b.snapshot_index {
                    assert_eq!(
                        a.snapshot_term, b.snapshot_term,
                        "Snapshot term mismatch between nodes {} and {} at index {}",
                        a.id, b.id, a.snapshot_index
                    );
                }
                if overlap_start <= overlap_end {
                    for idx in (overlap_start..=overlap_end).rev() {
                        if a.term_at(idx) == b.term_at(idx) {
                            for k in overlap_start..=idx {
                                assert_eq!(
                                    a.entry_at(k),
                                    b.entry_at(k),
                                    "Log Matching violated between nodes {} and {} at index {k}",
                                    a.id,
                                    b.id
                                );
                            }
                            break;
                        }
                    }
                }
            }
        }

        // 3) State Machine Safety & Log-to-Applied Consistency (Compacted + Uncompacted)
        let mut committed: BTreeMap<usize, &LogEntry> = BTreeMap::new();
        for node in self.nodes.values() {
            assert!(
                node.snapshot_index <= node.last_applied,
                "node {} snapshot_index {} exceeds last_applied {}",
                node.id,
                node.snapshot_index,
                node.last_applied
            );
            assert!(
                node.commit_index <= node.last_log_index(),
                "node {} commit_index {} exceeds last_log_index {}",
                node.id,
                node.commit_index,
                node.last_log_index()
            );
            assert!(
                node.last_applied <= node.commit_index,
                "node {} last_applied {} exceeds commit_index {}",
                node.id,
                node.last_applied,
                node.commit_index
            );
            assert_eq!(node.applied.len(), node.last_applied);
            assert_eq!(
                node.snapshot_data.len(),
                node.snapshot_index,
                "node {} snapshot_data len {} != snapshot_index {}",
                node.id,
                node.snapshot_data.len(),
                node.snapshot_index
            );
            assert_eq!(
                &node.applied[..node.snapshot_index],
                node.snapshot_data.as_slice(),
                "snapshot_data diverged from applied prefix on node {}",
                node.id
            );
            let uncompacted_applied = node.last_applied - node.snapshot_index;
            assert_eq!(
                &node.applied[node.snapshot_index..],
                &node.log[..uncompacted_applied],
                "applied entries diverged from uncompacted log suffix on node {}",
                node.id
            );
            for (i, entry) in node.applied.iter().enumerate() {
                let raft_idx = i + 1;
                if let Some(expected) = committed.get(&raft_idx) {
                    assert_eq!(
                        *expected, entry,
                        "State Machine Safety violated at index {raft_idx} on node {}",
                        node.id
                    );
                } else {
                    committed.insert(raft_idx, entry);
                }
            }

            // 4) ReadIndex Linearizability: أي سياج قراءة مؤكَّد يجب أن يكون لقائد ملتزم في دورته الحالية
            // مع تطبيق محلي حتى read_index على الأقل، وتُصفَّر حالة التأكيد لغير القادة.
            if node.read_confirmed_round > 0 {
                assert_eq!(
                    node.role,
                    Role::Leader,
                    "non-leader node {} retains confirmed read round {}",
                    node.id,
                    node.read_confirmed_round
                );
                assert_eq!(
                    node.read_confirmed_term, node.current_term,
                    "node {} confirmed read term {} does not match current term {}",
                    node.id, node.read_confirmed_term, node.current_term
                );
                assert!(
                    node.has_committed_in_current_term(),
                    "node {} confirmed read round {} without committing an entry in term {}",
                    node.id,
                    node.read_confirmed_round,
                    node.current_term
                );
                assert!(
                    node.last_applied >= node.read_index,
                    "node {} confirmed read round {} with last_applied {} < read_index {}",
                    node.id,
                    node.read_confirmed_round,
                    node.last_applied,
                    node.read_index
                );
                assert!(
                    node.is_read_fence_confirmed(node.read_confirmed_round),
                    "node {} confirmed read round {} failed is_read_fence_confirmed",
                    node.id,
                    node.read_confirmed_round
                );
            } else if node.role != Role::Leader {
                assert_eq!(
                    node.read_confirmed_term, 0,
                    "non-leader node {} must clear read_confirmed_term",
                    node.id
                );
                assert_eq!(
                    node.read_index, 0,
                    "non-leader node {} must clear read_index",
                    node.id
                );
            }
        }

        // 5) Leader Completeness: كل مدخل مُلتزَم به في دورة يجب أن يكون حاضرًا في سجل كل قائد
        // يُنتخَب في دورة أعلى (أو في الدورة نفسها)، مع مراعاة المداخل المضغوطة داخل اللقطة.
        for leader in self.nodes.values().filter(|n| n.role == Role::Leader) {
            for (&raft_idx, &entry) in &committed {
                let commit_term = self
                    .committed_in_term
                    .get(&raft_idx)
                    .copied()
                    .unwrap_or(entry.term);
                if leader.current_term >= commit_term {
                    let leader_entry = if raft_idx <= leader.snapshot_index {
                        leader.snapshot_data.get(raft_idx - 1)
                    } else {
                        leader.entry_at(raft_idx)
                    };
                    assert_eq!(
                        leader_entry,
                        Some(entry),
                        "Leader Completeness violated: leader {} in term {} is missing committed entry at index {} (committed in term {})",
                        leader.id,
                        leader.current_term,
                        raft_idx,
                        commit_term
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_seed_raft_safety_under_drop_and_reorder() {
        let faults = FaultConfig {
            drop_percent: 15,
            min_delay: 1,
            max_delay: 6,
        };
        for seed in 1..=50 {
            let mut cluster = SimCluster::new(seed, 5, faults);
            cluster.run_ticks(120);
            assert!(
                cluster.current_leader().is_some(),
                "seed {seed} failed to elect a leader"
            );

            for cmd_idx in 0..3 {
                let _ = cluster.submit_command(format!("seed-{seed}-cmd-{cmd_idx}"));
                cluster.run_ticks(30);
            }

            cluster.verify_invariants();
            let max_committed = cluster
                .nodes()
                .values()
                .map(|n| n.commit_index)
                .max()
                .unwrap_or(0);
            assert!(
                max_committed >= 1,
                "seed {seed} should commit at least one entry"
            );
        }
    }

    #[test]
    fn split_vote_recovers_in_subsequent_term() {
        // 4 عقد مع ترشّح متزامن لعقدتين ينقسم فيها التصويت ثم يتعافى في دورة لاحقة
        let faults = FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 2,
        };
        let mut cluster = SimCluster::new(42, 4, faults);
        cluster.trigger_simultaneous_elections(&[0, 1]);
        cluster.run_ticks(150);

        let leader = cluster
            .current_leader()
            .expect("cluster must recover from split vote and elect a leader");
        assert!(
            cluster.nodes()[&leader].current_term >= 1,
            "elected leader must have a valid term"
        );
        cluster.verify_invariants();
    }

    #[test]
    fn partition_heal_stale_leader_fencing_and_step_down() {
        let faults = FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 2,
        };
        let mut cluster = SimCluster::new(7, 5, faults);
        cluster.run_ticks(80);

        let old_leader = cluster.current_leader().expect("initial leader");
        let old_term = cluster.nodes()[&old_leader].current_term;
        assert!(cluster.submit_command("before-partition").is_some());
        cluster.run_ticks(30);

        // عزل القائد القديم في أقلية {old_leader} مقابل أغلبية من 4 عقد
        let majority: Vec<NodeId> = (0..5).filter(|&id| id != old_leader).collect();
        cluster.partition(&[old_leader], &majority);

        // القائد المعزول لا يستطيع تأكيد تسييج القراءة (ReadIndex) لغياب النصاب
        let fence_round = cluster
            .begin_read_fence(old_leader)
            .expect("stale leader still thinks it is leader before heal");
        cluster.run_ticks(90);
        assert!(
            !cluster.is_read_fence_confirmed(old_leader, fence_round),
            "partitioned stale leader must NOT confirm linearizable read fence"
        );

        // الأغلبية تنتخب قائدًا جديدًا في دورة أعلى وتلتزم بأمر جديد
        let new_leader = majority
            .iter()
            .copied()
            .find(|&id| cluster.nodes()[&id].role == Role::Leader)
            .expect("majority partition must elect a new leader");
        assert_ne!(new_leader, old_leader);
        assert!(cluster.nodes()[&new_leader].current_term > old_term);

        // إرسال أمر للقائد الجديد وتأكيد تسييج القراءة عليه
        let new_fence = cluster
            .begin_read_fence(new_leader)
            .expect("new leader can start read fence");
        assert!(cluster.submit_command("during-partition").is_some());
        cluster.run_ticks(40);
        assert!(
            cluster.is_read_fence_confirmed(new_leader, new_fence),
            "majority leader must confirm linearizable read fence"
        );

        // التئام الانقسام: القائد القديم يتنازل تلقائيًا ويلحق بسجل الأغلبية
        cluster.heal_partitions();
        cluster.run_ticks(60);

        assert_eq!(cluster.nodes()[&old_leader].role, Role::Follower);
        assert!(
            cluster.nodes()[&old_leader].current_term >= cluster.nodes()[&new_leader].current_term
        );
        assert_eq!(
            cluster.nodes()[&old_leader].applied,
            cluster.nodes()[&new_leader].applied
        );
        cluster.verify_invariants();
    }

    #[test]
    fn identical_seeds_produce_bit_for_bit_identical_traces() {
        let faults = FaultConfig {
            drop_percent: 20,
            min_delay: 1,
            max_delay: 7,
        };
        let run_once = |seed: u64| {
            let mut c = SimCluster::new(seed, 5, faults);
            c.run_ticks(70);
            let _ = c.submit_command("tx-1");
            c.partition(&[0, 1], &[2, 3, 4]);
            c.run_ticks(70);
            let _ = c.submit_command("tx-2");
            c.heal_partitions();
            c.run_ticks(70);
            (c.trace().to_vec(), c.network_stats())
        };

        let (trace_a, stats_a) = run_once(2026);
        let (trace_b, stats_b) = run_once(2026);
        assert!(!trace_a.is_empty());
        assert_eq!(trace_a, trace_b);
        assert_eq!(stats_a, stats_b);
    }

    #[test]
    fn request_vote_rejects_candidate_with_stale_log() {
        let clock = SimClock::new();
        let mut rng = SimRng::new(99);
        let mut net = SimNetwork::new(
            99,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        );
        let mut trace = Vec::new();

        let mut voter = RaftNode::new(1, 3, &clock, &mut rng);
        voter.current_term = 2;
        voter.log.push(LogEntry::command(2, "committed-op"));

        // مرشح بدورة أعلى (3) لكن سجله فارغ (أقدم من سجل المصوّت)
        voter.handle_rpc(
            0,
            Rpc::RequestVote {
                term: 3,
                candidate_id: 0,
                last_log_index: 0,
                last_log_term: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );

        assert_eq!(voter.current_term, 3);
        assert_eq!(
            voter.voted_for, None,
            "voter must reject stale-log candidate"
        );
    }

    #[test]
    fn append_entries_empty_heartbeat_does_not_commit_or_ack_stale_suffix() {
        let mut clock = SimClock::new();
        let mut rng = SimRng::new(101);
        let mut net = SimNetwork::new(
            101,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        );
        let mut trace = Vec::new();

        let mut follower = RaftNode::new(1, 3, &clock, &mut rng);
        follower.current_term = 1;
        follower.log.push(LogEntry::command(1, "T1:STALE"));

        // نبضة فارغة من قائد دورة أحدث مع leader_commit=1 يجب ألا تلتزم بلاحقة متقادمة غير مؤكَّدة
        follower.handle_rpc(
            0,
            Rpc::AppendEntries {
                term: 2,
                leader_id: 0,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: Vec::new(),
                leader_commit: 1,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );

        assert_eq!(follower.current_term, 2);
        assert_eq!(
            follower.commit_index, 0,
            "empty heartbeat must never commit an unverified stale suffix"
        );
        assert!(follower.applied.is_empty());
        assert_eq!(follower.log.len(), 1);

        clock.advance(1);
        net.set_now(clock.now());
        let replies = net.pop_ready(clock.now());
        assert_eq!(replies.len(), 1);
        assert_eq!(
            replies[0].rpc,
            Rpc::AppendEntriesReply {
                term: 2,
                success: true,
                match_index: 0,
                read_round: 0,
            },
            "empty heartbeat reply must report last_new_index (0), not last_log_index (1)"
        );

        // عند وصول المدخل الحقيقي المتعارض للدورة 2 يُحذف المتقادم ويُلتزم بالجديد
        follower.handle_rpc(
            0,
            Rpc::AppendEntries {
                term: 2,
                leader_id: 0,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: vec![LogEntry::command(2, "T2:REAL")],
                leader_commit: 1,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );

        assert_eq!(follower.commit_index, 1);
        assert_eq!(follower.applied, vec![LogEntry::command(2, "T2:REAL")]);
        clock.advance(1);
        net.set_now(clock.now());
        let replies = net.pop_ready(clock.now());
        assert_eq!(replies.len(), 1);
        assert_eq!(
            replies[0].rpc,
            Rpc::AppendEntriesReply {
                term: 2,
                success: true,
                match_index: 1,
                read_round: 0,
            }
        );
    }

    #[test]
    fn append_entries_reordered_heartbeat_preserves_log_and_commit_index() {
        let mut clock = SimClock::new();
        let mut rng = SimRng::new(202);
        let mut net = SimNetwork::new(
            202,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        );
        let mut trace = Vec::new();

        let mut follower = RaftNode::new(1, 3, &clock, &mut rng);
        follower.current_term = 2;

        let e1 = LogEntry::command(2, "cmd-1");
        let e2 = LogEntry::command(2, "cmd-2");

        // استلام رسائل أحدث أولًا والالتزام حتى الفهرس 2
        follower.handle_rpc(
            0,
            Rpc::AppendEntries {
                term: 2,
                leader_id: 0,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: vec![e1.clone(), e2.clone()],
                leader_commit: 2,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(follower.log, vec![e1.clone(), e2.clone()]);
        assert_eq!(follower.commit_index, 2);
        assert_eq!(follower.applied.len(), 2);

        clock.advance(1);
        net.set_now(clock.now());
        let _ = net.pop_ready(clock.now());

        // وصول نبضة فارغة متأخرة (معاد ترتيبها) حتى مع leader_commit أعلى من commit_index
        follower.handle_rpc(
            0,
            Rpc::AppendEntries {
                term: 2,
                leader_id: 0,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: Vec::new(),
                leader_commit: 3,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(
            follower.log,
            vec![e1.clone(), e2.clone()],
            "reordered empty heartbeat must not truncate replicated entries"
        );
        assert_eq!(
            follower.commit_index, 2,
            "commit_index must remain monotonic on reordered empty heartbeat"
        );
        assert_eq!(follower.applied.len(), 2);

        clock.advance(1);
        net.set_now(clock.now());
        let replies = net.pop_ready(clock.now());
        assert_eq!(replies.len(), 1);
        assert_eq!(
            replies[0].rpc,
            Rpc::AppendEntriesReply {
                term: 2,
                success: true,
                match_index: 0,
                read_round: 0,
            }
        );

        // وصول AppendEntries متأخرة ببادئة أقصر من نفس الدورة لا يحذف المداخل اللاحقة
        follower.handle_rpc(
            0,
            Rpc::AppendEntries {
                term: 2,
                leader_id: 0,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: vec![e1.clone()],
                leader_commit: 1,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(follower.log, vec![e1, e2]);
        assert_eq!(follower.commit_index, 2);
        clock.advance(1);
        net.set_now(clock.now());
        let replies = net.pop_ready(clock.now());
        assert_eq!(replies.len(), 1);
        assert_eq!(
            replies[0].rpc,
            Rpc::AppendEntriesReply {
                term: 2,
                success: true,
                match_index: 1,
                read_round: 0,
            }
        );
    }

    #[test]
    fn seed_5_stale_suffix_partition_heal_preserves_state_machine_safety() {
        let faults = FaultConfig {
            drop_percent: 10,
            min_delay: 1,
            max_delay: 5,
        };
        let mut cluster = SimCluster::new(5, 5, faults);
        cluster.run_ticks(60);

        let old_leader = cluster.current_leader().expect("seed 5 initial leader");
        let old_term = cluster.nodes()[&old_leader].current_term;
        let majority: Vec<NodeId> = (0..5).filter(|&id| id != old_leader).collect();

        // عزل القائد القديم وإلحاق أمر متقادم غير ملتزَم به في سجله بعد مدخل No-Op للانتخاب
        cluster.partition(&[old_leader], &majority);
        let expected_stale_idx = cluster.nodes()[&old_leader].last_log_index() + 1;
        assert!(
            expected_stale_idx >= 2,
            "initial leader must have appended a no-op entry at index 1"
        );
        let (submitted_to, stale_idx) = cluster
            .submit_command("T1:STALE")
            .expect("isolated old leader accepts uncommitted stale entry");
        assert_eq!(submitted_to, old_leader);
        assert_eq!(stale_idx, expected_stale_idx);

        // الأغلبية تنتخب قائدًا جديدًا في دورة أعلى وتلتزم بمدخل No-Op ثم بالأمر الحقيقي T2:REAL
        cluster.run_ticks(80);
        let new_leader = majority
            .iter()
            .copied()
            .find(|&id| cluster.nodes()[&id].role == Role::Leader)
            .expect("majority must elect a new leader");
        assert_ne!(new_leader, old_leader);
        assert!(cluster.nodes()[&new_leader].current_term > old_term);

        let (real_leader, real_idx) = cluster
            .submit_command("T2:REAL")
            .expect("majority leader accepts real entry");
        assert_eq!(real_leader, new_leader);
        assert!(real_idx >= 2);
        cluster.run_ticks(60);
        assert!(
            cluster.nodes()[&new_leader].commit_index >= real_idx,
            "majority leader must commit T2:REAL before partition heal"
        );

        // التئام الانقسام: يجب ألا ينهار State Machine Safety ويجب أن يتطابق القائد القديم مع الأغلبية
        cluster.heal_partitions();
        cluster.run_ticks(80);

        cluster.verify_invariants();
        assert_eq!(cluster.nodes()[&old_leader].role, Role::Follower);
        assert_eq!(
            cluster.nodes()[&old_leader].applied,
            cluster.nodes()[&new_leader].applied
        );
        assert_eq!(
            cluster.nodes()[&old_leader].applied_commands(),
            vec!["T2:REAL"]
        );
    }

    #[test]
    fn bug_a_new_leader_rejects_read_fence_before_current_term_noop_commits() {
        let mut clock = SimClock::new();
        let mut rng = SimRng::new(301);
        let mut net = SimNetwork::new(
            301,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        );
        let mut trace = Vec::new();

        // قائد منتخب حديثًا في الدورة 2 يملك مدخلًا من الدورة 1 ("set x=1") غير ملتزَم محليًا بعد
        let mut leader = RaftNode::new(1, 3, &clock, &mut rng);
        leader.current_term = 2;
        leader.log.push(LogEntry::command(1, "set x=1"));
        leader.become_leader(&clock, &mut net, &mut trace);

        assert_eq!(leader.log.len(), 2);
        assert!(leader.log[1].is_noop());
        assert_eq!(leader.log[1].term, 2);
        assert_eq!(leader.commit_index, 0);
        assert!(!leader.has_committed_in_current_term());

        let round = leader
            .begin_read_fence(&clock, &mut net)
            .expect("leader can start read fence");

        // رد نبضة ناجح من تابع في الدورة 2 دون نسخ مدخل No-Op بعد (match_index=0) لا يجوز أن يؤكد القراءة
        leader.handle_rpc(
            2,
            Rpc::AppendEntriesReply {
                term: 2,
                success: true,
                match_index: 0,
                read_round: round,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert!(
            !leader.is_read_fence_confirmed(round),
            "Bug A: term-2 leader must NOT confirm read before committing its term-2 no-op"
        );
        assert!(leader.applied_commands().is_empty());

        // بمجرد نسخ مدخل No-Op للدورة 2 على نصاب يُلتزَم بـ "set x=1" والـ No-Op وتُؤكَّد القراءة
        clock.advance(1);
        leader.handle_rpc(
            2,
            Rpc::AppendEntriesReply {
                term: 2,
                success: true,
                match_index: 2,
                read_round: round,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert!(leader.has_committed_in_current_term());
        assert_eq!(leader.commit_index, 2);
        assert_eq!(leader.last_applied, 2);
        assert_eq!(leader.applied_commands(), vec!["set x=1"]);
        assert!(
            leader.is_read_fence_confirmed(round),
            "term-2 leader must confirm read once term-2 no-op commits and applies prior entries"
        );
    }

    #[test]
    fn bug_b_reelected_leader_rejects_stale_read_round_across_terms() {
        let mut clock = SimClock::new();
        let mut rng = SimRng::new(302);
        let mut net = SimNetwork::new(
            302,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        );
        let mut trace = Vec::new();

        // العقدة 0 تصبح قائدًا في الدورة 1 وتلتزم بمدخل No-Op وتؤكد جولة القراءة 1
        let mut node = RaftNode::new(0, 3, &clock, &mut rng);
        node.current_term = 1;
        node.become_leader(&clock, &mut net, &mut trace);
        let round_t1 = node
            .begin_read_fence(&clock, &mut net)
            .expect("term-1 leader starts read fence");
        assert_eq!(round_t1, 1);

        node.handle_rpc(
            1,
            Rpc::AppendEntriesReply {
                term: 1,
                success: true,
                match_index: 1,
                read_round: round_t1,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert!(node.is_read_fence_confirmed(1));

        // تتنازل العقدة في الدورة 2 ثم يُعاد انتخابها قائدًا في الدورة 3
        clock.advance(1);
        node.step_down(2, &clock, &mut rng, &mut trace);
        assert!(!node.is_read_fence_confirmed(1));

        node.current_term = 3;
        node.become_leader(&clock, &mut net, &mut trace);
        // حتى بعد التزام No-Op للدورة 3، يجب أن تبقى جولة الدورة 1 مرفوضة حتى يؤكد نصاب الدورة 3 جولة جديدة
        node.handle_rpc(
            1,
            Rpc::AppendEntriesReply {
                term: 3,
                success: true,
                match_index: node.last_log_index(),
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert!(node.has_committed_in_current_term());
        assert!(
            !node.is_read_fence_confirmed(1),
            "Bug B: re-elected term-3 leader must NOT confirm stale read_round=1 from term 1"
        );

        let round_t3 = node
            .begin_read_fence(&clock, &mut net)
            .expect("term-3 leader starts new read fence");
        assert!(!node.is_read_fence_confirmed(round_t3));

        node.handle_rpc(
            1,
            Rpc::AppendEntriesReply {
                term: 3,
                success: true,
                match_index: node.last_log_index(),
                read_round: round_t3,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert!(
            node.is_read_fence_confirmed(round_t3),
            "term-3 leader must confirm read once a term-3 quorum acknowledges the new round"
        );
    }

    #[test]
    fn post_failover_idle_leader_confirms_read_via_noop_without_client_write() {
        let faults = FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 2,
        };
        let mut cluster = SimCluster::new(11, 5, faults);
        cluster.run_ticks(80);

        let old_leader = cluster.current_leader().expect("initial leader");
        let old_term = cluster.nodes()[&old_leader].current_term;
        assert!(cluster.submit_command("set x=1").is_some());
        cluster.run_ticks(30);

        // عزل القائد القديم لانتخاب قائد جديد في الأغلبية دون أي كتابة عميل جديدة
        let majority: Vec<NodeId> = (0..5).filter(|&id| id != old_leader).collect();
        cluster.partition(&[old_leader], &majority);
        cluster.run_ticks(90);

        let new_leader = majority
            .iter()
            .copied()
            .find(|&id| cluster.nodes()[&id].role == Role::Leader)
            .expect("majority must elect a new leader");
        assert_ne!(new_leader, old_leader);
        assert!(cluster.nodes()[&new_leader].current_term > old_term);

        // القائد الجديد يؤكد القراءة الخطّية عبر مدخل No-Op التلقائي دون انتظار كتابة عميل
        let round = cluster
            .begin_read_fence(new_leader)
            .expect("idle new leader starts read fence");
        cluster.run_ticks(20);

        assert!(
            cluster.is_read_fence_confirmed(new_leader, round),
            "newly elected leader must confirm linearizable read via no-op on an idle cluster"
        );
        assert_eq!(
            cluster.nodes()[&new_leader].applied_commands(),
            vec!["set x=1"]
        );
        cluster.verify_invariants();
    }

    #[test]
    fn forced_election_on_leader_with_confirmed_read_fence_preserves_invariants() {
        let faults = FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 2,
        };
        let mut cluster = SimCluster::new(7, 5, faults);
        cluster.run_ticks(80);

        let leader = cluster.current_leader().expect("initial leader");
        let round = cluster
            .begin_read_fence(leader)
            .expect("active leader starts read fence");
        cluster.run_ticks(20);
        assert!(
            cluster.is_read_fence_confirmed(leader, round),
            "active leader must confirm read fence before forced election"
        );

        cluster.trigger_simultaneous_elections(&[leader]);

        let candidate = &cluster.nodes()[&leader];
        assert_eq!(candidate.role, Role::Candidate);
        assert_eq!(candidate.read_confirmed_term(), 0);
        assert_eq!(candidate.read_index(), 0);
        assert_eq!(candidate.heartbeat_deadline, u64::MAX);
        assert!(!cluster.is_read_fence_confirmed(leader, round));

        cluster.verify_invariants();
        cluster.run_ticks(40);
        cluster.verify_invariants();
    }

    #[test]
    fn stale_failed_append_entries_reply_does_not_regress_next_index_below_match_index_plus_one() {
        let clock = SimClock::new();
        let mut rng = SimRng::new(404);
        let mut net = SimNetwork::new(
            404,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        );
        let mut trace = Vec::new();

        let mut node = RaftNode::new(0, 3, &clock, &mut rng);
        node.current_term = 1;
        node.become_leader(&clock, &mut net, &mut trace);
        assert_eq!(
            node.append_client_command("cmd-1".to_string(), &clock, &mut net),
            Some(2)
        );
        assert_eq!(
            node.append_client_command("cmd-2".to_string(), &clock, &mut net),
            Some(3)
        );

        // Acknowledge up to index 3 for peer 1 -> match_index = 3, next_index = 4
        node.handle_rpc(
            1,
            Rpc::AppendEntriesReply {
                term: 1,
                success: true,
                match_index: 3,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(node.match_index.get(&1), Some(&3));
        assert_eq!(node.next_index.get(&1), Some(&4));

        // Deliver a stale reordered failure for peer 1 in the same term
        node.handle_rpc(
            1,
            Rpc::AppendEntriesReply {
                term: 1,
                success: false,
                match_index: 0,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(node.match_index.get(&1), Some(&3));
        assert_eq!(
            node.next_index.get(&1),
            Some(&4),
            "stale failed AppendEntriesReply must not regress next_index below match_index + 1"
        );

        // Peer 2 has match_index == 0 and should still backtrack down to index 1
        node.next_index.insert(2, 3);
        node.handle_rpc(
            2,
            Rpc::AppendEntriesReply {
                term: 1,
                success: false,
                match_index: 0,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(node.next_index.get(&2), Some(&2));
        node.handle_rpc(
            2,
            Rpc::AppendEntriesReply {
                term: 1,
                success: false,
                match_index: 0,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(node.next_index.get(&2), Some(&1));
        node.handle_rpc(
            2,
            Rpc::AppendEntriesReply {
                term: 1,
                success: false,
                match_index: 0,
                read_round: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(node.next_index.get(&2), Some(&1));
    }

    #[test]
    fn prevote_prevents_partitioned_follower_from_disrupting_healthy_leader() {
        let faults = FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 2,
        };
        let mut cluster = SimCluster::new(77, 5, faults);
        cluster.run_ticks(90);

        let leader = cluster.current_leader().expect("initial leader");
        let stable_term = cluster.nodes()[&leader].current_term;
        let isolated_follower = (0..5).find(|&id| id != leader).expect("a follower");
        let healthy_majority: Vec<NodeId> = (0..5).filter(|&id| id != isolated_follower).collect();

        assert!(cluster.submit_command("steady-1").is_some());
        cluster.run_ticks(30);

        // عزل تابع واحد لمدة تتجاوز عدة مهل انتخابية
        cluster.partition(&[isolated_follower], &healthy_majority);
        cluster.run_ticks(120);

        // التابع المعزول يدخل Role::PreCandidate ولا يرفع دورته current_term إطلاقًا
        let isolated = &cluster.nodes()[&isolated_follower];
        assert_eq!(
            isolated.role,
            Role::PreCandidate,
            "isolated follower should remain in PreCandidate without starting a disruptive election"
        );
        assert_eq!(
            isolated.current_term, stable_term,
            "Pre-Vote must prevent isolated follower from inflating current_term"
        );
        assert_eq!(cluster.current_leader(), Some(leader));
        assert_eq!(cluster.nodes()[&leader].current_term, stable_term);

        // التئام الانقسام: الأقران يرفضون PreVoteRequest لأن القائد حي ضمن ELECTION_TIMEOUT_MIN
        cluster.heal_partitions();
        cluster.run_ticks(60);

        assert_eq!(
            cluster.current_leader(),
            Some(leader),
            "healthy leader must NOT step down after partitioned follower rejoins"
        );
        assert_eq!(
            cluster.nodes()[&leader].current_term,
            stable_term,
            "healthy leader term must remain unchanged after partition heal"
        );
        assert_eq!(cluster.nodes()[&isolated_follower].role, Role::Follower);
        cluster.verify_invariants();
    }

    #[test]
    fn install_snapshot_catches_up_partitioned_follower_after_compaction() {
        let faults = FaultConfig {
            drop_percent: 5,
            min_delay: 1,
            max_delay: 3,
        };
        let mut cluster = SimCluster::new(909, 5, faults);
        cluster.run_ticks(90);

        let leader = cluster.current_leader().expect("initial leader");
        let lagging_follower = (0..5).find(|&id| id != leader).expect("a follower");
        let majority: Vec<NodeId> = (0..5).filter(|&id| id != lagging_follower).collect();

        // عزل التابع ثم الالتزام بعدة أوامر على الأغلبية وضغط سجل القائد
        cluster.partition(&[lagging_follower], &majority);
        for i in 1..=6 {
            assert!(cluster.submit_command(format!("snap-cmd-{i}")).is_some());
            cluster.run_ticks(20);
        }

        let compact_target = cluster.nodes()[&leader].last_applied;
        assert!(
            compact_target >= 6,
            "leader should have applied at least 6 entries before compaction"
        );
        assert!(
            cluster.compact_node_log(leader, compact_target),
            "leader log compaction must succeed"
        );
        assert_eq!(cluster.nodes()[&leader].snapshot_index, compact_target);
        assert!(
            cluster.nodes()[&leader].log.is_empty(),
            "compacted entries must be drained from leader log"
        );

        // كتابة أمر إضافي بعد الضغط لاختبار مزيج InstallSnapshot ثم AppendEntries
        assert!(cluster.submit_command("after-snapshot").is_some());
        cluster.run_ticks(30);

        // التئام الانقسام: القائد يرسل InstallSnapshot لأن next_index <= snapshot_index
        cluster.heal_partitions();
        cluster.run_ticks(120);
        cluster.verify_invariants();

        let follower_node = &cluster.nodes()[&lagging_follower];
        let leader_node = &cluster.nodes()[&leader];
        assert!(
            follower_node.snapshot_index >= compact_target,
            "lagging follower must install snapshot up to at least {compact_target}, got {}",
            follower_node.snapshot_index
        );
        assert_eq!(follower_node.applied, leader_node.applied);
        assert_eq!(
            follower_node.applied_commands(),
            vec![
                "snap-cmd-1",
                "snap-cmd-2",
                "snap-cmd-3",
                "snap-cmd-4",
                "snap-cmd-5",
                "snap-cmd-6",
                "after-snapshot",
            ]
        );
        assert!(
            cluster.trace().iter().any(|ev| matches!(
                ev,
                TraceEvent::SnapshotInstalled { node, .. } if *node == lagging_follower
            )),
            "trace must record SnapshotInstalled for the lagging follower"
        );
    }

    #[test]
    #[should_panic(expected = "Leader Completeness violated")]
    fn leader_completeness_violation_is_detected_by_verify_invariants() {
        let faults = FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 2,
        };
        let mut cluster = SimCluster::new(77, 3, faults);
        cluster.run_ticks(90);

        let initial_leader = cluster.current_leader().expect("initial leader");
        assert!(cluster.submit_command("committed-op").is_some());
        cluster.run_ticks(30);
        cluster.verify_invariants();

        // محاكاة خلل اصطناعي: انتخاب قائد في دورة أعلى مع سجل فارغ يفتقد المدخل المُلتزَم به
        let committed_term = cluster.nodes()[&initial_leader].current_term;
        let rogue_leader = (0..3).find(|&id| id != initial_leader).expect("peer");
        let node = cluster.nodes.get_mut(&rogue_leader).expect("rogue node");
        node.role = Role::Leader;
        node.current_term = committed_term + 1;
        node.log.clear();
        node.commit_index = 0;
        node.last_applied = 0;
        node.applied.clear();
        node.snapshot_index = 0;
        node.snapshot_data.clear();

        cluster.verify_invariants();
    }

    #[test]
    fn stale_prevote_response_from_earlier_next_term_is_ignored() {
        let clock = SimClock::new();
        let mut rng = SimRng::new(9091);
        let mut net = SimNetwork::new(
            9091,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        );
        let mut trace = Vec::new();

        // التحقق أولًا من أن معالج PreVoteRequest يُعيد صدى next_term داخل PreVoteResponse
        let mut peer = RaftNode::new(1, 3, &clock, &mut rng);
        peer.current_term = 1;
        peer.handle_rpc(
            0,
            Rpc::PreVoteRequest {
                next_term: 2,
                candidate_id: 0,
                last_log_index: 0,
                last_log_term: 0,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        let echoed = net.pop_ready(1);
        assert_eq!(echoed.len(), 1);
        assert_eq!(
            echoed[0].rpc,
            Rpc::PreVoteResponse {
                term: 1,
                next_term: 2,
                vote_granted: true,
            }
        );

        // العقدة 0 تقدّمت إلى الدورة 2 وتبدأ تصويتًا مسبقًا للدورة التالية (next_term = 3)
        let mut node = RaftNode::new(0, 3, &clock, &mut rng);
        node.current_term = 2;
        node.start_pre_vote(&clock, &mut rng, &mut net, &mut trace);
        assert_eq!(node.role, Role::PreCandidate);
        assert_eq!(node.current_term, 2);
        assert_eq!(node.pre_votes_received, BTreeSet::from([0]));

        // وصول رد PreVoteResponse متأخر من جولة أقدم (next_term = 2 != current_term + 1)
        node.handle_rpc(
            1,
            Rpc::PreVoteResponse {
                term: 1,
                next_term: 2,
                vote_granted: true,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(
            node.role,
            Role::PreCandidate,
            "stale PreVoteResponse with earlier next_term must not start an election"
        );
        assert_eq!(
            node.current_term, 2,
            "stale PreVoteResponse must not increment current_term"
        );
        assert_eq!(
            node.pre_votes_received,
            BTreeSet::from([0]),
            "stale PreVoteResponse must not insert sender into pre_votes_received"
        );

        // وصول رد PreVoteResponse مطابق لـ next_term == current_term + 1 يُكمل النصاب ويبدأ الانتخاب
        node.handle_rpc(
            2,
            Rpc::PreVoteResponse {
                term: 2,
                next_term: 3,
                vote_granted: true,
            },
            &clock,
            &mut rng,
            &mut net,
            &mut trace,
        );
        assert_eq!(node.role, Role::Candidate);
        assert_eq!(node.current_term, 3);
    }

    #[test]
    fn rng_gen_range_inclusive_handles_u64_max_bounds_and_matches_gen_range() {
        // Non-overflowing inputs match gen_range(low, high + 1) bit-for-bit with identical draws
        let mut rng_a = SimRng::new(12345);
        let mut rng_b = SimRng::new(12345);
        for _ in 0..64 {
            assert_eq!(
                rng_a.gen_range_inclusive(1, 5),
                rng_b.gen_range(1, 6),
                "gen_range_inclusive must match gen_range(low, high + 1)"
            );
        }

        // Full u64 range [0, u64::MAX] must not overflow and returns the exact raw draw
        let mut raw_rng = SimRng::new(999);
        let mut incl_rng = SimRng::new(999);
        for _ in 0..16 {
            assert_eq!(
                incl_rng.gen_range_inclusive(0, u64::MAX),
                raw_rng.next_u64()
            );
        }

        // Boundary ranges touching u64::MAX
        let mut rng = SimRng::new(2026);
        assert_eq!(rng.gen_range_inclusive(u64::MAX, u64::MAX), u64::MAX);
        let mut saw_low = false;
        let mut saw_high = false;
        for _ in 0..64 {
            let v = rng.gen_range_inclusive(u64::MAX - 1, u64::MAX);
            assert!(v == u64::MAX - 1 || v == u64::MAX);
            if v == u64::MAX - 1 {
                saw_low = true;
            } else {
                saw_high = true;
            }
            let wide = rng.gen_range_inclusive(1, u64::MAX);
            assert!(wide >= 1);
        }
        assert!(saw_low && saw_high);
    }

    #[test]
    #[should_panic(expected = "gen_range_inclusive requires low <= high")]
    fn rng_gen_range_inclusive_panics_when_low_exceeds_high() {
        let mut rng = SimRng::new(1);
        let _ = rng.gen_range_inclusive(10, 9);
    }

    #[test]
    fn sim_network_send_handles_u64_max_delay_without_overflow() {
        let mut net = SimNetwork::new(
            42,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: u64::MAX,
            },
        );
        net.set_now(10);
        net.send(
            0,
            1,
            Rpc::RequestVoteReply {
                term: 1,
                vote_granted: true,
            },
        );
        assert_eq!(net.stats().sent, 1);
        let delivered = net.pop_ready(u64::MAX);
        assert_eq!(delivered.len(), 1);
        assert!(delivered[0].deliver_at >= 11);

        let mut net_high = SimNetwork::new(
            7,
            FaultConfig {
                drop_percent: 0,
                min_delay: u64::MAX - 1,
                max_delay: u64::MAX,
            },
        );
        net_high.set_now(5);
        net_high.send(
            1,
            2,
            Rpc::RequestVoteReply {
                term: 2,
                vote_granted: false,
            },
        );
        let delivered_high = net_high.pop_ready(u64::MAX);
        assert_eq!(delivered_high.len(), 1);
        assert_eq!(delivered_high[0].deliver_at, u64::MAX);
    }
}
