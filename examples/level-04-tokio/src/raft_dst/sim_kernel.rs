//! نواة المحاكاة الحتمية: الساعة الافتراضية، مولّد الأرقام العشوائية، والشبكة مع حقن الأعطال.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeSet, BinaryHeap};

use super::node::Rpc;

/// معرّف فريد لعقدة في عنقود Raft.
pub type NodeId = usize;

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

    pub(super) fn pop_ready(&mut self, now: u64) -> Vec<ScheduledEvent> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
