//! وحدة الدرس 20.1: عنونة `IPv4`/`IPv6`، `CIDR`، `ARP`/`NDP`، `ICMP`/`ICMPv6`،
//! عقود `DHCP`/`DHCPv6`، ومحرّك ترجمة `NAT`/`PAT`/`CGNAT` (RFC 6598 / RFC 4787).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, FutureDeadline, MonotonicWatermark, OverflowPolicy};

const DEFAULT_NEIGHBOR_CACHE_CAPACITY: usize = 4_096;

/// أخطاء عمليات طبقة الربط والعنونة وترجمة العناوين.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IpLinkError {
    #[error("invalid CIDR prefix length {prefix_len} (max {max_len})")]
    InvalidPrefixLength { prefix_len: u8, max_len: u8 },
    #[error("invalid unicast MAC address")]
    InvalidMacAddress,
    #[error("spoofed neighbor update rejected for pinned IP {ip}")]
    SpoofedNeighbor { ip: IpAddr },
    #[error("neighbor cache capacity ({max_entries}) reached")]
    TableCapacityExceeded { max_entries: usize },
    #[error("truncated ICMP packet (need at least {needed} bytes, got {actual})")]
    TruncatedIcmp { needed: usize, actual: usize },
    #[error("DHCP pool exhausted")]
    DhcpPoolExhausted,
    #[error("DHCP mode {mode:?} is incompatible with IP address {ip}")]
    DhcpAddressFamilyMismatch { ip: IpAddr, mode: DhcpMode },
    #[error("invalid NAT port range {start}..={end}")]
    InvalidPortRange { start: u16, end: u16 },
    #[error("NAT/CGNAT port pool exhausted")]
    PortExhausted,
    #[error("source address {ip} is not permitted for CGNAT translation")]
    DisallowedCgnatSource { ip: Ipv4Addr },
    #[error("clock timestamp or deadline overflowed u64::MAX")]
    ClockOverflow,
}

/// بادئة `IPv4 CIDR` مقنَّعة قياسيًا (تُصفَّر بتّات المضيف عند الإنشاء).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, IpLinkError> {
        if prefix_len > 32 {
            return Err(IpLinkError::InvalidPrefixLength {
                prefix_len,
                max_len: 32,
            });
        }
        let network = Ipv4Addr::from(u32::from(addr) & ipv4_mask(prefix_len));
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub const fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = ipv4_mask(self.prefix_len);
        (u32::from(ip) & mask) == u32::from(self.network)
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    (!0u32).checked_shl(32 - u32::from(prefix_len)).unwrap_or(0)
}

/// بادئة `IPv6 CIDR` مقنَّعة قياسيًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    network: Ipv6Addr,
    prefix_len: u8,
}

impl Ipv6Cidr {
    pub fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, IpLinkError> {
        if prefix_len > 128 {
            return Err(IpLinkError::InvalidPrefixLength {
                prefix_len,
                max_len: 128,
            });
        }
        let network = Ipv6Addr::from(u128::from(addr) & ipv6_mask(prefix_len));
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub const fn network(&self) -> Ipv6Addr {
        self.network
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        let mask = ipv6_mask(self.prefix_len);
        (u128::from(ip) & mask) == u128::from(self.network)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    (!0u128).checked_shl(128 - prefix_len as u32).unwrap_or(0)
}

/// تصنيف نطاق عنوان `IPv4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4Class {
    Loopback,
    PrivateRfc1918,
    CgnatRfc6598,
    LinkLocal,
    Documentation,
    Multicast,
    GlobalUnicast,
    Reserved,
}

/// يصنّف عنوان `IPv4` وفق `RFC 6890` مع تمييز `CGNAT` (`100.64.0.0/10`) والنطاقات المحجوزة.
pub fn classify_ipv4(ip: Ipv4Addr) -> Ipv4Class {
    match ip.octets() {
        [127, ..] => Ipv4Class::Loopback,
        [10, ..] | [172, 16..=31, ..] | [192, 168, ..] => Ipv4Class::PrivateRfc1918,
        [100, b, ..] if (b & 0xC0) == 64 => Ipv4Class::CgnatRfc6598,
        [169, 254, ..] => Ipv4Class::LinkLocal,
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => Ipv4Class::Documentation,
        [224..=239, ..] => Ipv4Class::Multicast,
        [0, ..] | [192, 0, 0, _] | [192, 88, 99, _] | [198, 18 | 19, ..] | [240..=255, ..] => {
            Ipv4Class::Reserved
        }
        _ => Ipv4Class::GlobalUnicast,
    }
}

/// يتحقّق من أمان عنوان `IP` ضد `SSRF` عبر إعادة تصدير `authority_primitives::is_safe_ssrf_ip`.
pub use authority_primitives::is_safe_ssrf_ip;

/// تصنيف نطاق عنوان `IPv6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Class {
    Unspecified,
    Loopback,
    LinkLocal,
    UniqueLocal,
    Ipv4Mapped,
    Documentation,
    Multicast,
    GlobalUnicast,
}

/// يصنّف عنوان `IPv6` (بما فيها `fe80::/10` و`fc00::/7` و`::ffff:0:0/96` و`2001:db8::/32`).
pub fn classify_ipv6(ip: Ipv6Addr) -> Ipv6Class {
    let s = ip.segments();
    if ip.is_unspecified() {
        Ipv6Class::Unspecified
    } else if ip.is_loopback() {
        Ipv6Class::Loopback
    } else if ip.is_multicast() {
        Ipv6Class::Multicast
    } else if (s[0] & 0xFFC0) == 0xFE80 {
        Ipv6Class::LinkLocal
    } else if (s[0] & 0xFE00) == 0xFC00 {
        Ipv6Class::UniqueLocal
    } else if ip.to_ipv4_mapped().is_some() {
        Ipv6Class::Ipv4Mapped
    } else if s[0] == 0x2001 && s[1] == 0x0DB8 {
        Ipv6Class::Documentation
    } else {
        Ipv6Class::GlobalUnicast
    }
}

/// عنوان طبقة ربط أحادي البث (`Unicast MAC`) مُتحقَّق منه.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    pub fn new_unicast(octets: [u8; 6]) -> Result<Self, IpLinkError> {
        let is_zero = octets == [0; 6];
        let is_multicast_or_broadcast = (octets[0] & 0x01) != 0;
        if is_zero || is_multicast_or_broadcast {
            return Err(IpLinkError::InvalidMacAddress);
        }
        Ok(Self(octets))
    }

    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }
}

/// حالة سجل الجار في ذاكرة `ARP`/`NDP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborState {
    Reachable,
    Stale,
    StaticPinned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NeighborEntry {
    mac: MacAddr,
    state: NeighborState,
}

/// جدول جيران `ARP`/`NDP` محدود السعة بمهلة `TTL` عبر `BoundedTtlStore` وحماية السجلات المثبَّتة.
#[derive(Debug)]
pub struct NeighborCache {
    entries: BoundedTtlStore<IpAddr, NeighborEntry>,
    clock: MonotonicWatermark,
}

impl Default for NeighborCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NeighborCache {
    pub fn new() -> Self {
        Self::with_capacity(
            DEFAULT_NEIGHBOR_CACHE_CAPACITY,
            OverflowPolicy::EvictSoonest,
        )
    }

    pub fn with_capacity(max_entries: usize, policy: OverflowPolicy) -> Self {
        Self {
            entries: BoundedTtlStore::new(max_entries, policy),
            clock: MonotonicWatermark::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn max_entries(&self) -> usize {
        self.entries.max_entries()
    }

    pub fn pin_static(&mut self, ip: IpAddr, mac: MacAddr) -> Result<(), IpLinkError> {
        let max_entries = self.entries.max_entries();
        let entry = NeighborEntry {
            mac,
            state: NeighborState::StaticPinned,
        };
        self.entries
            .insert_permanent(ip, entry)
            .map(|_| ())
            .map_err(|_| IpLinkError::TableCapacityExceeded { max_entries })
    }

    pub fn upsert_dynamic(
        &mut self,
        ip: IpAddr,
        mac: MacAddr,
        now_secs: u64,
        ttl_secs: u64,
    ) -> Result<(), IpLinkError> {
        if let Some(existing) = self.entries.get(&ip)
            && existing.state == NeighborState::StaticPinned
        {
            return if existing.mac != mac {
                Err(IpLinkError::SpoofedNeighbor { ip })
            } else {
                Ok(())
            };
        }
        let effective_now = self.clock.effective_now(now_secs);
        let deadline =
            FutureDeadline::after(effective_now, ttl_secs).ok_or(IpLinkError::ClockOverflow)?;
        let now = self.clock.observe(now_secs);
        let max_entries = self.entries.max_entries();
        let entry = NeighborEntry {
            mac,
            state: NeighborState::Reachable,
        };
        self.entries
            .insert(ip, entry, deadline.as_unix(), now)
            .map(|_| ())
            .map_err(|_| IpLinkError::TableCapacityExceeded { max_entries })
    }

    pub fn lookup(&mut self, ip: IpAddr, now_secs: u64) -> Option<(MacAddr, NeighborState)> {
        let now = self.clock.observe(now_secs);
        let entry = self.entries.get_live(&ip, now)?;
        Some((entry.mac, entry.state))
    }

    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let now = self.clock.observe(now_secs);
        self.entries.prune_expired(now)
    }
}

/// رسائل `ICMPv4` المصنَّفة (بما فيها `Fragmentation Needed` لاكتشاف `PMTUD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpMessage {
    EchoReply { id: u16, seq: u16 },
    DestUnreachFragNeeded { next_hop_mtu: u16 },
    EchoRequest { id: u16, seq: u16 },
    TimeExceeded { code: u8 },
    Other { msg_type: u8, code: u8 },
}

/// يحلّل ترويسة `ICMPv4` بصفر نسخ دون `panic!`.
pub fn parse_icmpv4(raw: &[u8]) -> Result<IcmpMessage, IpLinkError> {
    let (hdr, _) = raw.split_at_checked(8).ok_or(IpLinkError::TruncatedIcmp {
        needed: 8,
        actual: raw.len(),
    })?;
    let msg_type = hdr[0];
    let code = hdr[1];
    let rest_hi = u16::from_be_bytes([hdr[4], hdr[5]]);
    let rest_lo = u16::from_be_bytes([hdr[6], hdr[7]]);
    Ok(match (msg_type, code) {
        (0, 0) => IcmpMessage::EchoReply {
            id: rest_hi,
            seq: rest_lo,
        },
        (3, 4) => IcmpMessage::DestUnreachFragNeeded {
            next_hop_mtu: rest_lo,
        },
        (8, 0) => IcmpMessage::EchoRequest {
            id: rest_hi,
            seq: rest_lo,
        },
        (11, c) => IcmpMessage::TimeExceeded { code: c },
        _ => IcmpMessage::Other { msg_type, code },
    })
}

/// رسائل `ICMPv6` المصنَّفة (تشمل `Packet Too Big` لـ `PMTUD` ورسائل `NDP` 133–136).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icmpv6Message {
    PacketTooBig { mtu: u32 },
    EchoRequest { id: u16, seq: u16 },
    EchoReply { id: u16, seq: u16 },
    RouterSolicitation,
    RouterAdvertisement,
    NeighborSolicitation,
    NeighborAdvertisement,
    Other { msg_type: u8, code: u8 },
}

/// يحلّل ترويسة `ICMPv6` بصفر نسخ؛ لاحظ أهمية عدم حظر النوع 2 (`PacketTooBig`) والأنواع 133–136.
pub fn parse_icmpv6(raw: &[u8]) -> Result<Icmpv6Message, IpLinkError> {
    let (hdr, _) = raw.split_at_checked(8).ok_or(IpLinkError::TruncatedIcmp {
        needed: 8,
        actual: raw.len(),
    })?;
    let msg_type = hdr[0];
    let code = hdr[1];
    Ok(match (msg_type, code) {
        (2, 0) => Icmpv6Message::PacketTooBig {
            mtu: u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]),
        },
        (128, 0) => Icmpv6Message::EchoRequest {
            id: u16::from_be_bytes([hdr[4], hdr[5]]),
            seq: u16::from_be_bytes([hdr[6], hdr[7]]),
        },
        (129, 0) => Icmpv6Message::EchoReply {
            id: u16::from_be_bytes([hdr[4], hdr[5]]),
            seq: u16::from_be_bytes([hdr[6], hdr[7]]),
        },
        (133, 0) => Icmpv6Message::RouterSolicitation,
        (134, 0) => Icmpv6Message::RouterAdvertisement,
        (135, 0) => Icmpv6Message::NeighborSolicitation,
        (136, 0) => Icmpv6Message::NeighborAdvertisement,
        _ => Icmpv6Message::Other { msg_type, code },
    })
}

/// وضع تخصيص العناوين التلقائي (`DHCPv4 DORA` أو `DHCPv6 SARR` أو `SLAAC` عديم الحالة).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpMode {
    Ipv4Dora,
    Ipv6SarrStateful,
    Ipv6SlaacStateless,
}

impl DhcpMode {
    pub const fn matches_ip(self, ip: IpAddr) -> bool {
        match self {
            Self::Ipv4Dora => ip.is_ipv4(),
            Self::Ipv6SarrStateful | Self::Ipv6SlaacStateless => ip.is_ipv6(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub client_id: Arc<str>,
    pub ip: IpAddr,
    pub mode: DhcpMode,
    pub expires_at: u64,
}

impl DhcpLease {
    fn share(&self) -> Self {
        Self {
            client_id: Arc::clone(&self.client_id),
            ip: self.ip,
            mode: self.mode,
            expires_at: self.expires_at,
        }
    }
}

#[derive(Debug)]
struct LeaseEntry {
    lease: DhcpLease,
    generation: u64,
}

/// جدول عقود `DHCP`/`DHCPv6` يضمن عدم تعارض العناوين ويدير التجديد وانتهاء الصلاحية.
#[derive(Debug)]
pub struct DhcpLeaseTable {
    free_v4: VecDeque<Ipv4Addr>,
    free_v6: VecDeque<Ipv6Addr>,
    leases_by_client: HashMap<Arc<str>, LeaseEntry>,
    expiry_heap: BinaryHeap<Reverse<(u64, u64, Arc<str>)>>,
    next_gen: u64,
    clock: MonotonicWatermark,
}

impl DhcpLeaseTable {
    pub fn new(pool: Vec<IpAddr>) -> Self {
        let mut seen = HashSet::with_capacity(pool.len());
        let mut free_v4 = VecDeque::new();
        let mut free_v6 = VecDeque::new();
        for ip in pool {
            if seen.insert(ip) {
                match ip {
                    IpAddr::V4(v4) => free_v4.push_back(v4),
                    IpAddr::V6(v6) => free_v6.push_back(v6),
                }
            }
        }
        Self {
            free_v4,
            free_v6,
            leases_by_client: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
            next_gen: 0,
            clock: MonotonicWatermark::new(),
        }
    }

    fn push_free(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => self.free_v4.push_back(v4),
            IpAddr::V6(v6) => self.free_v6.push_back(v6),
        }
    }

    fn pop_free_for_mode(&mut self, mode: DhcpMode) -> Result<IpAddr, IpLinkError> {
        let (chosen, other) = match mode {
            DhcpMode::Ipv4Dora => (
                self.free_v4.pop_front().map(IpAddr::V4),
                self.free_v6.front().copied().map(IpAddr::V6),
            ),
            DhcpMode::Ipv6SarrStateful | DhcpMode::Ipv6SlaacStateless => (
                self.free_v6.pop_front().map(IpAddr::V6),
                self.free_v4.front().copied().map(IpAddr::V4),
            ),
        };
        chosen.ok_or_else(|| {
            other.map_or(IpLinkError::DhcpPoolExhausted, |ip| {
                IpLinkError::DhcpAddressFamilyMismatch { ip, mode }
            })
        })
    }

    fn evict_expired(&mut self, now_secs: u64) {
        while let Some(Reverse((expires_at, generation, _))) = self.expiry_heap.peek() {
            if *expires_at > now_secs {
                break;
            }
            let generation = *generation;
            let Some(Reverse((_, _, client_id))) = self.expiry_heap.pop() else {
                break;
            };
            let is_current = self
                .leases_by_client
                .get(&client_id)
                .is_some_and(|entry| entry.generation == generation);
            if is_current && let Some(removed) = self.leases_by_client.remove(&client_id) {
                self.push_free(removed.lease.ip);
            }
        }
    }

    fn compact_expiry_heap(&mut self) {
        let bound = self
            .leases_by_client
            .len()
            .saturating_add(self.free_v4.len())
            .saturating_add(self.free_v6.len())
            .max(1)
            .saturating_mul(4);
        if self.expiry_heap.len() > bound {
            self.expiry_heap.retain(|Reverse((_, g, cid))| {
                self.leases_by_client
                    .get(cid)
                    .is_some_and(|entry| entry.generation == *g)
            });
        }
    }

    pub fn allocate(
        &mut self,
        client_id: &str,
        mode: DhcpMode,
        now_secs: u64,
        lease_secs: u64,
    ) -> Result<DhcpLease, IpLinkError> {
        let effective_now = self.clock.effective_now(now_secs);
        let deadline =
            FutureDeadline::after(effective_now, lease_secs).ok_or(IpLinkError::ClockOverflow)?;
        let now = self.clock.observe(now_secs);
        self.evict_expired(now);
        let expires_at = deadline.as_unix();
        if let Some(existing) = self.leases_by_client.get_mut(client_id) {
            if !mode.matches_ip(existing.lease.ip) {
                return Err(IpLinkError::DhcpAddressFamilyMismatch {
                    ip: existing.lease.ip,
                    mode,
                });
            }
            self.next_gen = self.next_gen.wrapping_add(1);
            let generation = self.next_gen;
            existing.lease.expires_at = expires_at;
            existing.lease.mode = mode;
            existing.generation = generation;
            let out = existing.lease.share();
            let heap_id = Arc::clone(&existing.lease.client_id);
            self.expiry_heap
                .push(Reverse((expires_at, generation, heap_id)));
            self.compact_expiry_heap();
            return Ok(out);
        }
        let chosen = self.pop_free_for_mode(mode)?;
        self.next_gen = self.next_gen.wrapping_add(1);
        let generation = self.next_gen;
        let shared_id: Arc<str> = Arc::from(client_id);
        let lease = DhcpLease {
            client_id: Arc::clone(&shared_id),
            ip: chosen,
            mode,
            expires_at,
        };
        let out = lease.share();
        let heap_id = Arc::clone(&shared_id);
        self.leases_by_client
            .insert(shared_id, LeaseEntry { lease, generation });
        self.expiry_heap
            .push(Reverse((expires_at, generation, heap_id)));
        self.compact_expiry_heap();
        Ok(out)
    }

    pub fn release(&mut self, client_id: &str) -> bool {
        if let Some(removed) = self.leases_by_client.remove(client_id) {
            self.push_free(removed.lease.ip);
            true
        } else {
            false
        }
    }

    pub fn active_lease(&self, client_id: &str, now_secs: u64) -> Option<&DhcpLease> {
        let entry = self.leases_by_client.get(client_id)?;
        let effective_now = self.clock.current().map_or(now_secs, |wm| wm.max(now_secs));
        (effective_now < entry.lease.expires_at).then_some(&entry.lease)
    }
}

pub(crate) mod nat;
pub use nat::{FiveTuple, NatMode, NatTable, TransportProto};
