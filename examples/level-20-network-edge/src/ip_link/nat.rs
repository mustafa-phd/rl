//! محرّك ترجمة العناوين `NAT`/`PAT`/`CGNAT` (`RFC 6598` / `RFC 4787`) ببحث `O(1)` وإخلاء كسول.

use super::{IpLinkError, Ipv4Class, classify_ipv4};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use ttl_store::{BoundedTtlStore, MonotonicWatermark, OverflowPolicy, TtlEntry};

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
}

#[derive(Debug)]
struct PortPool {
    next_fresh: Option<u16>,
    end: u16,
    recycled: VecDeque<u16>,
}

impl PortPool {
    fn has_available(&self) -> bool {
        !self.recycled.is_empty() || self.next_fresh.is_some()
    }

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
/// مع بحث `O(1)` في المسارين الصادر والوارد وتقليم كسول عبر [`BoundedTtlStore`].
#[derive(Debug)]
pub struct NatTable {
    public_ip: Ipv4Addr,
    mode: NatMode,
    idle_ttl_secs: u64,
    ports: [PortPool; 2],
    clock: MonotonicWatermark,
    by_internal: BoundedTtlStore<InternalEndpoint, NatBinding>,
    by_external: HashMap<(TransportProto, u16), NatBinding>,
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
        let max_entries = (usize::from(port_end - port_start) + 1).saturating_mul(2);
        Ok(Self {
            public_ip,
            mode,
            idle_ttl_secs,
            ports: std::array::from_fn(|_| PortPool {
                next_fresh: Some(port_start),
                end: port_end,
                recycled: VecDeque::new(),
            }),
            clock: MonotonicWatermark::new(),
            by_internal: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
            by_external: HashMap::new(),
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
        let pending = self.clock.stage(now_secs);
        let effective_now = pending.effective_now();
        let deadline = pending
            .try_deadline(self.idle_ttl_secs.max(1))
            .map_err(|_| IpLinkError::ClockOverflow)?;
        let key = InternalEndpoint {
            ip: tuple.src_ip,
            port: tuple.src_port,
            proto: tuple.proto,
        };
        if self.by_internal.get_live(&key, effective_now).is_none()
            && !self.ports[tuple.proto as usize].has_available()
        {
            let has_reusable_expired = self
                .by_internal
                .earliest_live_expiry()
                .is_some_and(|exp| exp <= effective_now)
                && self.by_internal.values().any(|binding| {
                    binding.internal.proto == tuple.proto && binding.expires_at <= effective_now
                });
            if !has_reusable_expired {
                return Err(IpLinkError::PortExhausted);
            }
        }
        let now = pending.commit();
        self.evict_expired(now);
        let expires_at = deadline.as_unix();

        let external_port = match self.by_internal.entry(key) {
            TtlEntry::Occupied(mut occ) => {
                if occ.get().expires_at == expires_at {
                    return Ok(FiveTuple {
                        src_ip: self.public_ip,
                        src_port: occ.get().external_port,
                        ..tuple
                    });
                }
                occ.get_mut().expires_at = expires_at;
                let updated = *occ.get();
                let _ = occ.update_expiry(Some(expires_at));
                self.by_external
                    .insert((tuple.proto, updated.external_port), updated);
                updated.external_port
            }
            TtlEntry::Vacant(vac) => {
                let port = self.ports[tuple.proto as usize].allocate()?;
                let binding = NatBinding {
                    internal: key,
                    external_port: port,
                    expires_at,
                };
                if vac.insert_deadline(binding, deadline).is_err() {
                    self.ports[tuple.proto as usize].recycled.push_back(port);
                    return Err(IpLinkError::PortExhausted);
                }
                self.by_external.insert((tuple.proto, port), binding);
                port
            }
        };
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
        let by_external = &mut self.by_external;
        let ports = &mut self.ports;
        self.by_internal.prune_expired_with(now_secs, |_, binding| {
            by_external.remove(&(binding.internal.proto, binding.external_port));
            ports[binding.internal.proto as usize]
                .recycled
                .push_back(binding.external_port);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_table_skips_same_second_pushes_and_bounds_expiry_state() {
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
        assert_eq!(nat.by_internal.len(), 1);
        assert_eq!(nat.by_internal.earliest_live_expiry(), Some(1_060));
        for _ in 0..1_000 {
            let out = nat.translate_outbound(flow, 1_000).expect("same second");
            assert_eq!(out.src_port, first.src_port);
        }
        assert_eq!(nat.by_internal.len(), 1);
        assert_eq!(nat.by_internal.earliest_live_expiry(), Some(1_060));
        for t in 1_001..=101_000u64 {
            let out = nat.translate_outbound(flow, t).expect("advancing time");
            assert_eq!(out.src_port, first.src_port);
        }
        assert_eq!(nat.by_internal.len(), 1);
        assert_eq!(nat.by_external.len(), 1);
        assert_eq!(nat.by_internal.earliest_live_expiry(), Some(101_060));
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

    #[test]
    fn nat_table_rolls_back_allocated_port_on_insert_deadline_failure() {
        let mut nat = NatTable::new(
            Ipv4Addr::new(198, 51, 100, 1),
            NatMode::Pat,
            10_000,
            10_000,
            60,
        )
        .expect("valid nat table");
        // Force `vac.insert_deadline` to fail with `CapacityExceeded`.
        nat.by_internal = BoundedTtlStore::new(0, OverflowPolicy::RejectOnFull);
        let flow = FiveTuple {
            src_ip: Ipv4Addr::new(10, 0, 0, 2),
            src_port: 40_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
            proto: TransportProto::Tcp,
        };

        assert_eq!(
            nat.translate_outbound(flow, 1_000),
            Err(IpLinkError::PortExhausted)
        );
        assert_eq!(
            nat.ports[TransportProto::Tcp as usize].recycled.front(),
            Some(&10_000)
        );
        assert!(nat.by_external.is_empty());

        // Restoring capacity reuses the rolled-back port with zero port loss.
        nat.by_internal = BoundedTtlStore::new(2, OverflowPolicy::RejectOnFull);
        let translated = nat
            .translate_outbound(flow, 1_001)
            .expect("rolled-back port must be reusable");
        assert_eq!(translated.src_port, 10_000);
    }
}
