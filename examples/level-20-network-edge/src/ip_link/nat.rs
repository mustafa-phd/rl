//! محرّك ترجمة العناوين `NAT`/`PAT`/`CGNAT` (`RFC 6598` / `RFC 4787`) ببحث `O(1)` وإخلاء كسول.

use super::{IpLinkError, Ipv4Class, classify_ipv4};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::Ipv4Addr;
use ttl_store::MonotonicWatermark;

/// بروتوكول طبقة النقل لخماسية التدفق (`5-Tuple`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransportProto {
    Tcp,
    Udp,
}

/// خماسية تدفّق `IPv4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub proto: TransportProto,
}

/// نمط ترجمة العناوين: `PAT` القياسي أو `CGNAT` على نطاق `RFC 6598` (`100.64.0.0/10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMode {
    Pat,
    CgnatRfc6598,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct InternalEndpoint {
    ip: Ipv4Addr,
    port: u16,
    proto: TransportProto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NatBinding {
    internal: InternalEndpoint,
    external_port: u16,
    expires_at: u64,
    generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ExpiryItem {
    expires_at: u64,
    generation: u64,
    internal: InternalEndpoint,
}

#[derive(Debug)]
struct PortPool {
    next_fresh: Option<u16>,
    end: u16,
    recycled: VecDeque<u16>,
}

impl PortPool {
    fn allocate(&mut self) -> Result<u16, IpLinkError> {
        if let Some(port) = self.recycled.pop_front() {
            return Ok(port);
        }
        let port = self.next_fresh.ok_or(IpLinkError::PortExhausted)?;
        self.next_fresh = (port < self.end).then(|| port + 1);
        Ok(port)
    }
}

/// محرّك ترجمة `NAT`/`PAT`/`CGNAT` بتعيين مستقل عن الوجهة (`RFC 4787`/`RFC 7857`)
/// مع بحث `O(1)` في المسارين الصادر والوارد وإخلاء كسول عبر كومة انتهاء صغرى.
#[derive(Debug)]
pub struct NatTable {
    public_ip: Ipv4Addr,
    mode: NatMode,
    idle_ttl_secs: u64,
    ports: [PortPool; 2],
    next_generation: u64,
    clock: MonotonicWatermark,
    by_internal: HashMap<InternalEndpoint, NatBinding>,
    by_external: HashMap<(TransportProto, u16), NatBinding>,
    expiry_heap: BinaryHeap<Reverse<ExpiryItem>>,
}

impl NatTable {
    pub fn new(
        public_ip: Ipv4Addr,
        mode: NatMode,
        port_start: u16,
        port_end: u16,
        idle_ttl_secs: u64,
    ) -> Result<Self, IpLinkError> {
        if port_start == 0 || port_start > port_end {
            return Err(IpLinkError::InvalidPortRange {
                start: port_start,
                end: port_end,
            });
        }
        Ok(Self {
            public_ip,
            mode,
            idle_ttl_secs,
            ports: std::array::from_fn(|_| PortPool {
                next_fresh: Some(port_start),
                end: port_end,
                recycled: VecDeque::new(),
            }),
            next_generation: 0,
            clock: MonotonicWatermark::new(),
            by_internal: HashMap::new(),
            by_external: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
        })
    }

    /// يترجم حزمة صادرة إلى العنوان العام مع إعادة استخدام نفس المنفذ الخارجي لنفس النقطة الداخلية (EIM).
    pub fn translate_outbound(
        &mut self,
        tuple: FiveTuple,
        now_secs: u64,
    ) -> Result<FiveTuple, IpLinkError> {
        if self.mode == NatMode::CgnatRfc6598
            && classify_ipv4(tuple.src_ip) != Ipv4Class::CgnatRfc6598
        {
            return Err(IpLinkError::DisallowedCgnatSource { ip: tuple.src_ip });
        }
        let (now, deadline) = self
            .clock
            .try_observe_with_ttl(now_secs, self.idle_ttl_secs)
            .map_err(|_| IpLinkError::PortExhausted)?;
        self.evict_expired(now);
        let key = InternalEndpoint {
            ip: tuple.src_ip,
            port: tuple.src_port,
            proto: tuple.proto,
        };
        let expires_at = deadline.as_unix();

        let external_port = if let Some(binding) = self.by_internal.get_mut(&key) {
            if binding.expires_at == expires_at {
                return Ok(FiveTuple {
                    src_ip: self.public_ip,
                    src_port: binding.external_port,
                    ..tuple
                });
            }
            self.next_generation = self.next_generation.wrapping_add(1);
            binding.expires_at = expires_at;
            binding.generation = self.next_generation;
            let updated = *binding;
            self.by_external
                .insert((tuple.proto, updated.external_port), updated);
            updated.external_port
        } else {
            let port = self.ports[tuple.proto as usize].allocate()?;
            self.next_generation = self.next_generation.wrapping_add(1);
            let binding = NatBinding {
                internal: key,
                external_port: port,
                expires_at,
                generation: self.next_generation,
            };
            self.by_internal.insert(key, binding);
            self.by_external.insert((tuple.proto, port), binding);
            port
        };
        self.expiry_heap.push(Reverse(ExpiryItem {
            expires_at,
            generation: self.next_generation,
            internal: key,
        }));
        self.compact_expiry_heap();
        Ok(FiveTuple {
            src_ip: self.public_ip,
            src_port: external_port,
            ..tuple
        })
    }

    /// يترجم حزمة عائدة إلى العنوان الداخلي الأصلي ببحث `O(1)` واحد دون فحص جدولين.
    pub fn translate_inbound(&self, tuple: FiveTuple, now_secs: u64) -> Option<FiveTuple> {
        (tuple.dst_ip == self.public_ip).then_some(())?;
        let binding = self.by_external.get(&(tuple.proto, tuple.dst_port))?;
        let effective_now = self.clock.current().map_or(now_secs, |wm| wm.max(now_secs));
        (effective_now < binding.expires_at).then_some(FiveTuple {
            dst_ip: binding.internal.ip,
            dst_port: binding.internal.port,
            ..tuple
        })
    }

    fn evict_expired(&mut self, now_secs: u64) {
        while let Some(&Reverse(top)) = self.expiry_heap.peek() {
            if top.expires_at > now_secs {
                break;
            }
            let _ = self.expiry_heap.pop();
            if let Some(current) = self.by_internal.get(&top.internal).copied()
                && current.generation == top.generation
                && current.expires_at <= now_secs
            {
                self.by_internal.remove(&top.internal);
                self.by_external
                    .remove(&(current.internal.proto, current.external_port));
                self.ports[current.internal.proto as usize]
                    .recycled
                    .push_back(current.external_port);
            }
        }
    }

    fn compact_expiry_heap(&mut self) {
        let bound = self.by_internal.len().max(1).saturating_mul(4);
        if self.expiry_heap.len() > bound {
            self.expiry_heap.retain(|Reverse(item)| {
                self.by_internal
                    .get(&item.internal)
                    .is_some_and(|binding| binding.generation == item.generation)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_table_skips_same_second_pushes_and_bounds_expiry_heap() {
        let mut nat = NatTable::new(
            Ipv4Addr::new(198, 51, 100, 1),
            NatMode::Pat,
            10_000,
            10_100,
            60,
        )
        .expect("valid nat table");
        let flow = FiveTuple {
            src_ip: Ipv4Addr::new(10, 0, 0, 2),
            src_port: 40_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
            proto: TransportProto::Tcp,
        };

        let first = nat.translate_outbound(flow, 1_000).expect("first packet");
        assert_eq!(nat.expiry_heap.len(), 1);
        for _ in 0..1_000 {
            let out = nat.translate_outbound(flow, 1_000).expect("same second");
            assert_eq!(out.src_port, first.src_port);
        }
        assert_eq!(nat.expiry_heap.len(), 1);
        for t in 1_001..=101_000u64 {
            let out = nat.translate_outbound(flow, t).expect("advancing time");
            assert_eq!(out.src_port, first.src_port);
            assert!(nat.expiry_heap.len() <= nat.by_internal.len().max(1) * 4);
        }
        assert_eq!(nat.by_internal.len(), 1);
        assert!(nat.expiry_heap.len() <= 4);
    }

    #[test]
    fn nat_table_fails_closed_on_clock_overflow_without_poisoning_clock() {
        let mut nat = NatTable::new(
            Ipv4Addr::new(198, 51, 100, 1),
            NatMode::Pat,
            10_000,
            10_010,
            60,
        )
        .expect("valid nat table");
        let flow = FiveTuple {
            src_ip: Ipv4Addr::new(10, 0, 0, 2),
            src_port: 40_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
            proto: TransportProto::Tcp,
        };

        let first = nat.translate_outbound(flow, 1_000).expect("first packet");
        assert!(nat.translate_outbound(flow, u64::MAX).is_err());
        let next = nat
            .translate_outbound(flow, 1_010)
            .expect("valid timestamp still works");
        assert_eq!(next.src_port, first.src_port);
    }
}
