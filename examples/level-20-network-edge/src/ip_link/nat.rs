//! محرّك ترجمة العناوين `NAT`/`PAT`/`CGNAT` (`RFC 6598` / `RFC 4787`) ببحث `O(1)` وإخلاء كسول.

use super::{IpLinkError, Ipv4Class, classify_ipv4};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::Ipv4Addr;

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

/// محرّك ترجمة `NAT`/`PAT`/`CGNAT` بتعيين مستقل عن الوجهة (`RFC 4787`/`RFC 7857`)
/// مع بحث `O(1)` في المسارين الصادر والوارد وإخلاء كسول عبر كومة انتهاء صغرى.
#[derive(Debug)]
pub struct NatTable {
    public_ip: Ipv4Addr,
    mode: NatMode,
    port_start: u16,
    port_end: u16,
    idle_ttl_secs: u64,
    next_port: u16,
    next_generation: u64,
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
            port_start,
            port_end,
            idle_ttl_secs,
            next_port: port_start,
            next_generation: 0,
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
        self.evict_expired(now_secs);
        let key = InternalEndpoint {
            ip: tuple.src_ip,
            port: tuple.src_port,
            proto: tuple.proto,
        };
        let expires_at = now_secs.saturating_add(self.idle_ttl_secs);
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;

        let external_port = if let Some(binding) = self.by_internal.get_mut(&key) {
            binding.expires_at = expires_at;
            binding.generation = generation;
            let updated = *binding;
            self.by_external
                .insert((tuple.proto, updated.external_port), updated);
            self.expiry_heap.push(Reverse(ExpiryItem {
                expires_at,
                generation,
                internal: key,
            }));
            updated.external_port
        } else {
            let port = self.allocate_port(tuple.proto)?;
            let binding = NatBinding {
                internal: key,
                external_port: port,
                expires_at,
                generation,
            };
            self.by_internal.insert(key, binding);
            self.by_external.insert((tuple.proto, port), binding);
            self.expiry_heap.push(Reverse(ExpiryItem {
                expires_at,
                generation,
                internal: key,
            }));
            port
        };
        Ok(FiveTuple {
            src_ip: self.public_ip,
            src_port: external_port,
            ..tuple
        })
    }

    /// يترجم حزمة عائدة إلى العنوان الداخلي الأصلي ببحث `O(1)` واحد دون فحص جدولين.
    pub fn translate_inbound(&self, tuple: FiveTuple, now_secs: u64) -> Option<FiveTuple> {
        if tuple.dst_ip != self.public_ip {
            return None;
        }
        let binding = self.by_external.get(&(tuple.proto, tuple.dst_port))?;
        if now_secs >= binding.expires_at {
            return None;
        }
        Some(FiveTuple {
            dst_ip: binding.internal.ip,
            dst_port: binding.internal.port,
            ..tuple
        })
    }

    fn allocate_port(&mut self, proto: TransportProto) -> Result<u16, IpLinkError> {
        let total = usize::from(self.port_end - self.port_start) + 1;
        for _ in 0..total {
            let candidate = self.next_port;
            self.next_port = if candidate == self.port_end {
                self.port_start
            } else {
                candidate + 1
            };
            if !self.by_external.contains_key(&(proto, candidate)) {
                return Ok(candidate);
            }
        }
        Err(IpLinkError::PortExhausted)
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
            }
        }
    }
}
