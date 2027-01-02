//! منسّق العنقود المحاكى (`SimCluster`) وسجل الأحداث (`TraceEvent`) وفحص ثوابت الأمان.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::dst_primitives::NodeSet;

use super::node::{LogEntry, RaftNode, Role};
use super::sim_kernel::{
    FaultConfig, NetworkStats, NodeId, ScheduledEvent, SimClock, SimConfigError, SimNetwork,
    SimRng, TickClock,
};

/// أخطاء انتهاك ثوابت أمان Raft التي يرصدها [`SimCluster::verify_invariants`] دون إطلاق `panic!`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvariantViolation {
    #[error("Election Safety violated: term {term} has leaders {first_leader} and {second_leader}")]
    ElectionSafety {
        term: u64,
        first_leader: NodeId,
        second_leader: NodeId,
    },
    #[error(
        "Snapshot term mismatch between nodes {first_node} and {second_node} at index {index}: {first_term} != {second_term}"
    )]
    SnapshotTermMismatch {
        first_node: NodeId,
        second_node: NodeId,
        index: usize,
        first_term: u64,
        second_term: u64,
    },
    #[error("Log Matching violated between nodes {first_node} and {second_node} at index {index}")]
    LogMatching {
        first_node: NodeId,
        second_node: NodeId,
        index: usize,
    },
    #[error("State Machine Safety violated on node {node}: {reason}")]
    StateMachineSafety { node: NodeId, reason: String },
    #[error(
        "ReadIndex Linearizability violated on leader {leader} (round {confirmed_round}, term {term}): {reason}"
    )]
    ReadIndexLinearizability {
        leader: NodeId,
        confirmed_round: u64,
        term: u64,
        reason: &'static str,
    },
    #[error(
        "Leader Completeness violated: leader {leader} in term {leader_term} is missing committed entry at index {index} (committed in term {commit_term})"
    )]
    LeaderCompleteness {
        leader: NodeId,
        leader_term: u64,
        index: usize,
        commit_term: u64,
    },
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

/// منسّق المحاكاة الحتمية الكامل لعنقود Raft (خيط واحد + ساعة افتراضية + طابور `BinaryHeap`).
#[derive(Debug, Clone)]
pub struct SimCluster {
    nodes: Vec<RaftNode>,
    clock: SimClock,
    rng: SimRng,
    network: SimNetwork,
    ready_events: Vec<ScheduledEvent>,
    applied_watermarks: Vec<usize>,
    leaders_by_term: BTreeMap<u64, NodeId>,
    election_safety_violation: Option<(u64, NodeId, NodeId)>,
    committed_in_term: BTreeMap<usize, u64>,
    trace: Vec<TraceEvent>,
}

impl SimCluster {
    pub const MIN_NODES: usize = 3;

    pub fn try_new(
        seed: u64,
        node_count: usize,
        faults: FaultConfig,
    ) -> Result<Self, SimConfigError> {
        if !(Self::MIN_NODES..=NodeSet::MAX_NODES).contains(&node_count) {
            return Err(SimConfigError::InvalidNodeCount {
                node_count,
                min_nodes: Self::MIN_NODES,
                max_nodes: NodeSet::MAX_NODES,
            });
        }
        let clock = SimClock::new();
        let mut rng = SimRng::new(seed);
        let network = SimNetwork::try_new(seed, faults)?;
        let mut nodes = Vec::with_capacity(node_count);
        for raw_id in 0..node_count {
            nodes.push(RaftNode::try_new(
                NodeId::new(raw_id),
                node_count,
                &clock,
                &mut rng,
            )?);
        }
        Ok(Self {
            nodes,
            clock,
            rng,
            network,
            ready_events: Vec::new(),
            applied_watermarks: vec![0; node_count],
            leaders_by_term: BTreeMap::new(),
            election_safety_violation: None,
            committed_in_term: BTreeMap::new(),
            trace: Vec::new(),
        })
    }

    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    pub fn nodes(&self) -> &[RaftNode] {
        &self.nodes
    }

    pub fn node(&self, id: NodeId) -> Option<&RaftNode> {
        self.nodes.get(id.get())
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
            .iter()
            .filter(|n| n.role() == Role::Leader)
            .max_by_key(|n| (n.current_term(), n.id()))
            .map(RaftNode::id)
    }

    pub fn submit_command(&mut self, command: impl Into<Arc<str>>) -> Option<(NodeId, usize)> {
        let leader_id = self.current_leader()?;
        let node = self.nodes.get_mut(leader_id.get())?;
        let idx = node.append_client_command(
            command.into(),
            &self.clock,
            &mut self.network,
            &mut self.trace,
        )?;
        Some((leader_id, idx))
    }

    pub fn begin_read_fence(&mut self, node_id: NodeId) -> Option<u64> {
        let node = self.nodes.get_mut(node_id.get())?;
        node.begin_read_fence(&self.clock, &mut self.network)
    }

    pub fn is_read_fence_confirmed(&self, node_id: NodeId, round: u64) -> bool {
        self.nodes
            .get(node_id.get())
            .is_some_and(|n| n.is_read_fence_confirmed(round))
    }

    /// يضغط سجل عقدة محددة حتى `up_to_index` ويُنشئ لقطة حالة متسقة.
    pub fn compact_node_log(&mut self, node_id: NodeId, up_to_index: usize) -> bool {
        self.nodes
            .get_mut(node_id.get())
            .is_some_and(|n| n.compact_log(up_to_index))
    }

    /// يفرض بدء انتخاب متزامن على مجموعة عقد (مفيد لاختبار التعافي من Split Vote حتميًا).
    pub fn trigger_simultaneous_elections(&mut self, candidates: &[NodeId]) {
        for &id in candidates {
            if let Some(node) = self.nodes.get_mut(id.get()) {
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

        self.network.drain_ready_into(now, &mut self.ready_events);
        for ev in self.ready_events.drain(..) {
            if let Some(node) = self.nodes.get_mut(ev.to.get()) {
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

        for node in &mut self.nodes {
            node.on_tick(
                &self.clock,
                &mut self.rng,
                &mut self.network,
                &mut self.trace,
            );
        }

        for (node, prev_applied_slot) in self.nodes.iter().zip(self.applied_watermarks.iter_mut()) {
            let prev_applied = *prev_applied_slot;
            if node.last_applied() > prev_applied {
                for raft_idx in (prev_applied + 1)..=node.last_applied() {
                    self.committed_in_term
                        .entry(raft_idx)
                        .and_modify(|term| *term = (*term).min(node.current_term()))
                        .or_insert(node.current_term());
                }
                *prev_applied_slot = node.last_applied();
            }
            if node.role() == Role::Leader {
                if let Some(&existing) = self.leaders_by_term.get(&node.current_term()) {
                    if existing != node.id() && self.election_safety_violation.is_none() {
                        self.election_safety_violation =
                            Some((node.current_term(), existing, node.id()));
                    }
                } else {
                    self.leaders_by_term.insert(node.current_term(), node.id());
                }
            }
        }
    }

    pub fn try_run_ticks(&mut self, ticks: u64) -> Result<(), InvariantViolation> {
        for _ in 0..ticks {
            self.tick();
            self.verify_invariants()?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn run_ticks(&mut self, ticks: u64) {
        if let Err(err) = self.try_run_ticks(ticks) {
            panic!("{err}");
        }
    }

    /// 1) Election Safety: قائد واحد على الأكثر في كل دورة (تاريخيًا ولحظيًا).
    fn verify_election_safety(&self) -> Result<(), InvariantViolation> {
        if let Some((term, first_leader, second_leader)) = self.election_safety_violation {
            return Err(InvariantViolation::ElectionSafety {
                term,
                first_leader,
                second_leader,
            });
        }
        for (i, a) in self.nodes.iter().enumerate() {
            if a.role() != Role::Leader {
                continue;
            }
            for b in self.nodes.get((i + 1)..).unwrap_or_default() {
                if b.role() == Role::Leader && a.current_term() == b.current_term() {
                    return Err(InvariantViolation::ElectionSafety {
                        term: a.current_term(),
                        first_leader: a.id(),
                        second_leader: b.id(),
                    });
                }
            }
        }
        Ok(())
    }

    /// 2) Snapshot Term Mismatch & Log Matching (Offset-Aware).
    fn verify_log_matching(&self) -> Result<(), InvariantViolation> {
        for (i, a) in self.nodes.iter().enumerate() {
            for b in self.nodes.get((i + 1)..).unwrap_or_default() {
                let overlap_start = a.snapshot_index().max(b.snapshot_index()) + 1;
                let overlap_end = a.last_log_index().min(b.last_log_index());
                if a.snapshot_index() > 0
                    && a.snapshot_index() == b.snapshot_index()
                    && a.snapshot_term() != b.snapshot_term()
                {
                    return Err(InvariantViolation::SnapshotTermMismatch {
                        first_node: a.id(),
                        second_node: b.id(),
                        index: a.snapshot_index(),
                        first_term: a.snapshot_term(),
                        second_term: b.snapshot_term(),
                    });
                }
                if overlap_start <= overlap_end {
                    for idx in (overlap_start..=overlap_end).rev() {
                        if a.term_at(idx) == b.term_at(idx) {
                            for k in overlap_start..=idx {
                                if a.entry_at(k) != b.entry_at(k) {
                                    return Err(InvariantViolation::LogMatching {
                                        first_node: a.id(),
                                        second_node: b.id(),
                                        index: k,
                                    });
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// 3) State Machine Safety & Log-to-Applied Consistency (Compacted + Uncompacted)
    ///    بصفر تخصيصات كومة عبر إرجاع أطول شريحة `applied` للتحقق من اكتمال القائد.
    fn verify_state_machine_and_read_fences(&self) -> Result<&[LogEntry], InvariantViolation> {
        let mut longest_applied: &[LogEntry] = &[];
        for node in &self.nodes {
            Self::verify_node_log_and_snapshot_bounds(node)?;
            let applied = node.applied();
            let shared_len = longest_applied.len().min(applied.len());
            if longest_applied.get(..shared_len) != applied.get(..shared_len)
                && let Some(i) = longest_applied
                    .iter()
                    .zip(applied.iter())
                    .position(|(expected, entry)| expected != entry)
            {
                let raft_idx = i + 1;
                return Err(InvariantViolation::StateMachineSafety {
                    node: node.id(),
                    reason: format!("divergent applied entry at index {raft_idx}"),
                });
            }
            if applied.len() > longest_applied.len() {
                longest_applied = applied;
            }
            Self::verify_read_index_linearizability(node)?;
        }
        Ok(longest_applied)
    }

    fn verify_node_log_and_snapshot_bounds(node: &RaftNode) -> Result<(), InvariantViolation> {
        if node.snapshot_index() > node.last_applied() {
            return Err(InvariantViolation::StateMachineSafety {
                node: node.id(),
                reason: format!(
                    "snapshot_index {} exceeds last_applied {}",
                    node.snapshot_index(),
                    node.last_applied()
                ),
            });
        }
        if node.commit_index() > node.last_log_index() {
            return Err(InvariantViolation::StateMachineSafety {
                node: node.id(),
                reason: format!(
                    "commit_index {} exceeds last_log_index {}",
                    node.commit_index(),
                    node.last_log_index()
                ),
            });
        }
        if node.last_applied() > node.commit_index() {
            return Err(InvariantViolation::StateMachineSafety {
                node: node.id(),
                reason: format!(
                    "last_applied {} exceeds commit_index {}",
                    node.last_applied(),
                    node.commit_index()
                ),
            });
        }
        if node.applied().len() != node.last_applied() {
            return Err(InvariantViolation::StateMachineSafety {
                node: node.id(),
                reason: format!(
                    "applied len {} != last_applied {}",
                    node.applied().len(),
                    node.last_applied()
                ),
            });
        }
        if node.snapshot_data().len() != node.snapshot_index() {
            return Err(InvariantViolation::StateMachineSafety {
                node: node.id(),
                reason: format!(
                    "snapshot_data len {} != snapshot_index {}",
                    node.snapshot_data().len(),
                    node.snapshot_index()
                ),
            });
        }
        if node.applied().get(..node.snapshot_index()) != Some(node.snapshot_data()) {
            return Err(InvariantViolation::StateMachineSafety {
                node: node.id(),
                reason: "snapshot_data diverged from applied prefix".to_string(),
            });
        }
        let uncompacted_applied = node.last_applied() - node.snapshot_index();
        if !node
            .applied()
            .get(node.snapshot_index()..)
            .is_some_and(|suffix| {
                suffix
                    .iter()
                    .eq(node.log().iter().take(uncompacted_applied))
            })
        {
            return Err(InvariantViolation::StateMachineSafety {
                node: node.id(),
                reason: "applied entries diverged from uncompacted log suffix".to_string(),
            });
        }
        Ok(())
    }

    /// 4) ReadIndex Linearizability (القائد فقط؛ غير القادة لا يملكون حقول ReadIndex أصلًا في RoleState).
    fn verify_read_index_linearizability(node: &RaftNode) -> Result<(), InvariantViolation> {
        let Some((confirmed_round, confirmed_term, read_index)) = node.leader_read_fence() else {
            return Ok(());
        };
        if confirmed_term != node.current_term() {
            return Err(InvariantViolation::ReadIndexLinearizability {
                leader: node.id(),
                confirmed_round,
                term: node.current_term(),
                reason: "confirmed read term does not match current term",
            });
        }
        if !node.has_committed_in_current_term() {
            return Err(InvariantViolation::ReadIndexLinearizability {
                leader: node.id(),
                confirmed_round,
                term: node.current_term(),
                reason: "confirmed read without committing an entry in current term",
            });
        }
        if node.last_applied() < read_index {
            return Err(InvariantViolation::ReadIndexLinearizability {
                leader: node.id(),
                confirmed_round,
                term: node.current_term(),
                reason: "last_applied is behind confirmed read_index",
            });
        }
        if !node.is_read_fence_confirmed(confirmed_round) {
            return Err(InvariantViolation::ReadIndexLinearizability {
                leader: node.id(),
                confirmed_round,
                term: node.current_term(),
                reason: "is_read_fence_confirmed returned false for confirmed round",
            });
        }
        Ok(())
    }

    /// 5) Leader Completeness: كل مدخل مُلتزَم به في دورة يجب أن يكون حاضرًا في سجل كل قائد
    ///    يُنتخَب في دورة أعلى (أو في الدورة نفسها)، مع مراعاة المداخل المضغوطة داخل اللقطة.
    fn verify_leader_completeness(
        &self,
        longest_applied: &[LogEntry],
    ) -> Result<(), InvariantViolation> {
        for leader in self.nodes.iter().filter(|n| n.role() == Role::Leader) {
            for (i, entry) in longest_applied.iter().enumerate() {
                let raft_idx = i + 1;
                let commit_term = self
                    .committed_in_term
                    .get(&raft_idx)
                    .copied()
                    .unwrap_or(entry.term);
                if leader.current_term() >= commit_term {
                    let leader_entry = if raft_idx <= leader.snapshot_index() {
                        leader.snapshot_data().get(raft_idx - 1)
                    } else {
                        leader.entry_at(raft_idx)
                    };
                    if leader_entry != Some(entry) {
                        return Err(InvariantViolation::LeaderCompleteness {
                            leader: leader.id(),
                            leader_term: leader.current_term(),
                            index: raft_idx,
                            commit_term,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// يتحقق من ثوابت Raft الأساسية: أمان الانتخاب، تطابق اللقطات والسجلات، أمان آلة الحالات،
    /// تسييج القراءة الخطّية (`ReadIndex`)، واكتمال القائد (`Leader Completeness`)، ويعيد
    /// `Err(InvariantViolation)` مكتوب النوع بدل إطلاق `panic!`.
    pub fn verify_invariants(&self) -> Result<(), InvariantViolation> {
        self.verify_election_safety()?;
        self.verify_log_matching()?;
        let longest_applied = self.verify_state_machine_and_read_fences()?;
        self.verify_leader_completeness(longest_applied)
    }
}

#[cfg(test)]
#[path = "cluster_tests.rs"]
mod tests;
