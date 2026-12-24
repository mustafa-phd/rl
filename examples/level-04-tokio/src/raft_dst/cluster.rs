//! منسّق العنقود المحاكى (`SimCluster`) وسجل الأحداث (`TraceEvent`) وفحص ثوابت الأمان.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::dst_primitives::NodeSet;

use super::node::{LogEntry, RaftNode, Role};
use super::sim_kernel::{
    Clock, FaultConfig, NetworkStats, NodeId, ScheduledEvent, SimClock, SimConfigError, SimNetwork,
    SimRng,
};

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
        for id in 0..node_count {
            nodes.push(RaftNode::new(id, node_count, &clock, &mut rng));
        }
        Ok(Self {
            nodes,
            clock,
            rng,
            network,
            ready_events: Vec::new(),
            applied_watermarks: vec![0; node_count],
            leaders_by_term: BTreeMap::new(),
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
            .max_by_key(|n| (n.current_term, n.id))
            .map(|n| n.id)
    }

    pub fn submit_command(&mut self, command: impl Into<Arc<str>>) -> Option<(NodeId, usize)> {
        let leader_id = self.current_leader()?;
        let node = self.nodes.get_mut(leader_id)?;
        let idx = node.append_client_command(command.into(), &self.clock, &mut self.network)?;
        Some((leader_id, idx))
    }

    pub fn begin_read_fence(&mut self, node_id: NodeId) -> Option<u64> {
        let node = self.nodes.get_mut(node_id)?;
        node.begin_read_fence(&self.clock, &mut self.network)
    }

    pub fn is_read_fence_confirmed(&self, node_id: NodeId, round: u64) -> bool {
        self.nodes
            .get(node_id)
            .is_some_and(|n| n.is_read_fence_confirmed(round))
    }

    /// يضغط سجل عقدة محددة حتى `up_to_index` ويُنشئ لقطة حالة متسقة.
    pub fn compact_node_log(&mut self, node_id: NodeId, up_to_index: usize) -> bool {
        self.nodes
            .get_mut(node_id)
            .is_some_and(|n| n.compact_log(up_to_index))
    }

    /// يفرض بدء انتخاب متزامن على مجموعة عقد (مفيد لاختبار التعافي من Split Vote حتميًا).
    pub fn trigger_simultaneous_elections(&mut self, candidates: &[NodeId]) {
        for &id in candidates {
            if let Some(node) = self.nodes.get_mut(id) {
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
            if let Some(node) = self.nodes.get_mut(ev.to) {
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

        for (idx, node) in self.nodes.iter().enumerate() {
            let prev_applied = self.applied_watermarks[idx];
            if node.last_applied > prev_applied {
                for raft_idx in (prev_applied + 1)..=node.last_applied {
                    self.committed_in_term
                        .entry(raft_idx)
                        .and_modify(|term| *term = (*term).min(node.current_term))
                        .or_insert(node.current_term);
                }
                self.applied_watermarks[idx] = node.last_applied;
            }
            if node.role() == Role::Leader {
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
        for node in &self.nodes {
            if node.role() == Role::Leader
                && let Some(prev) = active_leaders.insert(node.current_term, node.id)
            {
                panic!(
                    "Election Safety violated: term {} has leaders {prev} and {}",
                    node.current_term, node.id
                );
            }
        }

        // 2) Log Matching (Offset-Aware): إذا تطابق (index, term) في عقدتين، تتطابق كل المداخل السابقة غير المضغوطة
        for (i, a) in self.nodes.iter().enumerate() {
            for b in &self.nodes[(i + 1)..] {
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
        for node in &self.nodes {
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
                node.snapshot_data.as_ref(),
                "snapshot_data diverged from applied prefix on node {}",
                node.id
            );
            let uncompacted_applied = node.last_applied - node.snapshot_index;
            assert!(
                node.applied[node.snapshot_index..]
                    .iter()
                    .eq(node.log.iter().take(uncompacted_applied)),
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

            // 4) ReadIndex Linearizability (القائد فقط؛ غير القادة لا يملكون حقول ReadIndex أصلًا في RoleState)
            if let Some((confirmed_round, confirmed_term, read_index)) = node.leader_read_fence() {
                assert_eq!(
                    confirmed_term, node.current_term,
                    "leader {} confirmed read term {} does not match current term {}",
                    node.id, confirmed_term, node.current_term
                );
                assert!(
                    node.has_committed_in_current_term(),
                    "leader {} confirmed read round {} without committing an entry in term {}",
                    node.id,
                    confirmed_round,
                    node.current_term
                );
                assert!(
                    node.last_applied >= read_index,
                    "leader {} confirmed read round {} with last_applied {} < read_index {}",
                    node.id,
                    confirmed_round,
                    node.last_applied,
                    read_index
                );
                assert!(
                    node.is_read_fence_confirmed(confirmed_round),
                    "leader {} confirmed read round {} failed is_read_fence_confirmed",
                    node.id,
                    confirmed_round
                );
            }
        }

        // 5) Leader Completeness: كل مدخل مُلتزَم به في دورة يجب أن يكون حاضرًا في سجل كل قائد
        // يُنتخَب في دورة أعلى (أو في الدورة نفسها)، مع مراعاة المداخل المضغوطة داخل اللقطة.
        for leader in self.nodes.iter().filter(|n| n.role() == Role::Leader) {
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
    #[should_panic(expected = "Leader Completeness violated")]
    fn leader_completeness_violation_is_detected_by_verify_invariants() {
        let faults = FaultConfig {
            drop_percent: 0,
            min_delay: 1,
            max_delay: 2,
        };
        let mut cluster = SimCluster::try_new(77, 3, faults).expect("valid 3-node cluster");
        cluster.run_ticks(90);

        let initial_leader = cluster.current_leader().expect("initial leader");
        assert!(cluster.submit_command("committed-op").is_some());
        cluster.run_ticks(30);
        cluster.verify_invariants();

        // محاكاة خلل اصطناعي: انتخاب قائد في دورة أعلى مع سجل فارغ يفتقد المدخل المُلتزَم به
        let committed_term = cluster.nodes()[initial_leader].current_term;
        let rogue_leader = (0..3).find(|&id| id != initial_leader).expect("peer");
        let node = cluster.nodes.get_mut(rogue_leader).expect("rogue node");
        node.force_leader_for_test(committed_term + 1);
        node.log.clear();
        node.commit_index = 0;
        node.last_applied = 0;
        node.applied.clear();
        node.snapshot_index = 0;
        node.snapshot_data = Arc::from([]);

        cluster.verify_invariants();
    }

    #[test]
    fn sim_cluster_try_new_rejects_invalid_node_counts_and_faults() {
        let valid_faults = FaultConfig::default();
        assert_eq!(
            SimCluster::try_new(1, 2, valid_faults).unwrap_err(),
            SimConfigError::InvalidNodeCount {
                node_count: 2,
                min_nodes: SimCluster::MIN_NODES,
                max_nodes: NodeSet::MAX_NODES,
            }
        );
        assert_eq!(
            SimCluster::try_new(1, NodeSet::MAX_NODES + 1, valid_faults).unwrap_err(),
            SimConfigError::InvalidNodeCount {
                node_count: NodeSet::MAX_NODES + 1,
                min_nodes: SimCluster::MIN_NODES,
                max_nodes: NodeSet::MAX_NODES,
            }
        );
        assert_eq!(
            SimCluster::try_new(
                1,
                3,
                FaultConfig {
                    drop_percent: 0,
                    min_delay: 0,
                    max_delay: 2,
                },
            )
            .unwrap_err(),
            SimConfigError::InvalidDelayBounds {
                min_delay: 0,
                max_delay: 2,
            }
        );
        assert_eq!(
            SimCluster::try_new(
                1,
                3,
                FaultConfig {
                    drop_percent: 105,
                    min_delay: 1,
                    max_delay: 2,
                },
            )
            .unwrap_err(),
            SimConfigError::InvalidDropPercent { drop_percent: 105 }
        );
    }
}
