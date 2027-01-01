//! نواة المحاكاة الحتمية: الساعة الافتراضية، مولّد الأرقام العشوائية، والشبكة مع حقن الأعطال.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeSet, BinaryHeap};
use std::fmt;

use crate::dst_primitives::{NodeSet, NodeSetError, SplitMix64};
use ttl_store::CheckedMonotonicCounter;
pub use ttl_store::TickClock;

use super::node::Rpc;

/// معرّف فريد ومكتوب النوع لعقدة في عنقود Raft يمنع الخلط الصامت مع الفهارس أو أرقام الدورات.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(usize);

impl NodeId {
    /// بناء معرّف عقدة من فهرس رقمي خام.
    pub const fn new(raw: usize) -> Self {
        Self(raw)
    }

    /// استخراج الفهرس الرقمي الخام للعقدة.
    pub const fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<const N: usize> TryFrom<[NodeId; N]> for NodeSet {
    type Error = NodeSetError;

    fn try_from(nodes: [NodeId; N]) -> Result<Self, Self::Error> {
        let mut set = Self::new();
        for node in nodes {
            let raw = node.get();
            if raw >= Self::MAX_NODES {
                return Err(NodeSetError::NodeOutOfRange {
                    node: raw,
                    max_nodes: Self::MAX_NODES,
                });
            }
            set.insert(raw);
        }
        Ok(set)
    }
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
        let offset = u64::try_from(u128::from(self.next_u64()) % span).unwrap_or(high - low);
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

impl TickClock for SimClock {
    fn now(&self) -> u64 {
        self.now
    }
}

/// مولّد SplitMix64 حتمي تمامًا: نفس البذرة تنتج نفس السلسلة دائمًا.
#[derive(Debug, Clone)]
pub struct SimRng {
    inner: SplitMix64,
}

impl SimRng {
    pub fn new(seed: u64) -> Self {
        Self {
            inner: SplitMix64::new(seed),
        }
    }
}

impl Rng for SimRng {
    fn next_u64(&mut self) -> u64 {
        self.inner.next_u64()
    }
}

/// أخطاء تهيئة نواة المحاكاة أو عنقود Raft الحتمي.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SimConfigError {
    #[error(
        "invalid delay bounds: min_delay ({min_delay}) must be >= 1 and <= max_delay ({max_delay})"
    )]
    InvalidDelayBounds { min_delay: u64, max_delay: u64 },
    #[error("invalid drop_percent ({drop_percent}): must be within 0..=100")]
    InvalidDropPercent { drop_percent: u64 },
    #[error("cluster node_count ({node_count}) must be within {min_nodes}..={max_nodes}")]
    InvalidNodeCount {
        node_count: usize,
        min_nodes: usize,
        max_nodes: usize,
    },
    #[error("node id {node} is out of range for cluster_size {cluster_size}")]
    NodeIdOutOfRange { node: NodeId, cluster_size: usize },
    #[error("clock deadline overflowed u64::MAX")]
    ClockOverflow,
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

/// حدث شبكة مُجدوَل في طابور `BinaryHeap` ومرتّب حتميًا حسب `(deliver_at, seq)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScheduledEvent {
    pub(super) deliver_at: u64,
    pub(super) seq: u64,
    pub(super) from: NodeId,
    pub(super) to: NodeId,
    pub(super) rpc: Rpc,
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
    next_seq: CheckedMonotonicCounter,
    now: u64,
    rng: SimRng,
    faults: FaultConfig,
    blocked_links: BTreeSet<(NodeId, NodeId)>,
    stats: NetworkStats,
}

impl SimNetwork {
    pub fn try_new(seed: u64, faults: FaultConfig) -> Result<Self, SimConfigError> {
        if faults.min_delay == 0 || faults.min_delay > faults.max_delay {
            return Err(SimConfigError::InvalidDelayBounds {
                min_delay: faults.min_delay,
                max_delay: faults.max_delay,
            });
        }
        if faults.drop_percent > 100 {
            return Err(SimConfigError::InvalidDropPercent {
                drop_percent: faults.drop_percent,
            });
        }
        Ok(Self {
            queue: BinaryHeap::new(),
            next_seq: CheckedMonotonicCounter::new(0),
            now: 0,
            rng: SimRng::new(seed ^ 0xD1B5_4A32_D192_ED03),
            faults,
            blocked_links: BTreeSet::new(),
            stats: NetworkStats::default(),
        })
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

    pub(super) fn drain_ready_into(&mut self, now: u64, out: &mut Vec<ScheduledEvent>) {
        out.clear();
        while let Some(Reverse(ev)) = self.queue.peek() {
            if ev.deliver_at <= now {
                if let Some(Reverse(popped)) = self.queue.pop() {
                    if self.is_blocked(popped.from, popped.to) {
                        self.stats.dropped_partition =
                            self.stats.dropped_partition.saturating_add(1);
                    } else {
                        self.stats.delivered = self.stats.delivered.saturating_add(1);
                        out.push(popped);
                    }
                }
            } else {
                break;
            }
        }
    }
}

impl Network for SimNetwork {
    fn send(&mut self, from: NodeId, to: NodeId, rpc: Rpc) {
        self.stats.sent = self.stats.sent.saturating_add(1);
        if self.is_blocked(from, to) {
            self.stats.dropped_partition = self.stats.dropped_partition.saturating_add(1);
            return;
        }
        if self.faults.drop_percent > 0 && self.rng.chance(self.faults.drop_percent) {
            self.stats.dropped_fault = self.stats.dropped_fault.saturating_add(1);
            return;
        }
        let delay = if self.faults.min_delay == self.faults.max_delay {
            self.faults.min_delay
        } else {
            self.rng
                .gen_range_inclusive(self.faults.min_delay, self.faults.max_delay)
        };
        let Ok(seq) = self.next_seq.try_next() else {
            self.stats.dropped_fault = self.stats.dropped_fault.saturating_add(1);
            return;
        };
        self.queue.push(Reverse(ScheduledEvent {
            deliver_at: self.now.saturating_add(delay),
            seq,
            from,
            to,
            rpc,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_network_send_handles_u64_max_delay_without_overflow() {
        let mut net = SimNetwork::try_new(
            42,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: u64::MAX,
            },
        )
        .expect("valid delay bounds");
        net.set_now(10);
        net.send(
            NodeId::new(0),
            NodeId::new(1),
            Rpc::RequestVoteReply {
                term: 1,
                vote_granted: true,
            },
        );
        assert_eq!(net.stats().sent, 1);
        let mut delivered = Vec::new();
        net.drain_ready_into(u64::MAX, &mut delivered);
        assert_eq!(delivered.len(), 1);
        assert!(delivered[0].deliver_at >= 11);

        let mut net_high = SimNetwork::try_new(
            7,
            FaultConfig {
                drop_percent: 0,
                min_delay: u64::MAX - 1,
                max_delay: u64::MAX,
            },
        )
        .expect("valid high delay bounds");
        net_high.set_now(5);
        net_high.send(
            NodeId::new(1),
            NodeId::new(2),
            Rpc::RequestVoteReply {
                term: 2,
                vote_granted: false,
            },
        );
        net_high.drain_ready_into(u64::MAX, &mut delivered);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].deliver_at, u64::MAX);
    }

    #[test]
    fn sim_network_try_new_rejects_invalid_fault_configs() {
        assert_eq!(
            SimNetwork::try_new(
                1,
                FaultConfig {
                    drop_percent: 0,
                    min_delay: 0,
                    max_delay: 5,
                },
            )
            .unwrap_err(),
            SimConfigError::InvalidDelayBounds {
                min_delay: 0,
                max_delay: 5,
            }
        );
        assert_eq!(
            SimNetwork::try_new(
                1,
                FaultConfig {
                    drop_percent: 0,
                    min_delay: 6,
                    max_delay: 5,
                },
            )
            .unwrap_err(),
            SimConfigError::InvalidDelayBounds {
                min_delay: 6,
                max_delay: 5,
            }
        );
        assert_eq!(
            SimNetwork::try_new(
                1,
                FaultConfig {
                    drop_percent: 101,
                    min_delay: 1,
                    max_delay: 5,
                },
            )
            .unwrap_err(),
            SimConfigError::InvalidDropPercent { drop_percent: 101 }
        );
    }

    #[test]
    fn sim_network_send_drops_deterministically_when_seq_counter_exhausted() {
        let mut net = SimNetwork::try_new(
            9,
            FaultConfig {
                drop_percent: 0,
                min_delay: 1,
                max_delay: 1,
            },
        )
        .expect("valid fault config");
        net.next_seq = CheckedMonotonicCounter::new(u64::MAX);
        net.send(
            NodeId::new(0),
            NodeId::new(1),
            Rpc::RequestVoteReply {
                term: 1,
                vote_granted: true,
            },
        );
        assert_eq!(net.next_seq.current(), u64::MAX);
        assert_eq!(net.stats().sent, 1);
        assert_eq!(net.stats().dropped_fault, 1);
        let mut delivered = Vec::new();
        net.drain_ready_into(u64::MAX, &mut delivered);
        assert!(delivered.is_empty());
    }
}
