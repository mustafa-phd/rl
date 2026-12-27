//! وحدة الدرس 20.1: عنونة `IPv4`/`IPv6`، `CIDR`، `ARP`/`NDP`، `ICMP`/`ICMPv6`،
//! عقود `DHCP`/`DHCPv6`، ومحرّك ترجمة `NAT`/`PAT`/`CGNAT` (RFC 6598 / RFC 4787).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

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
    #[error("invalid NAT port range {start}..={end}")]
    InvalidPortRange { start: u16, end: u16 },
    #[error("NAT/CGNAT port pool exhausted")]
    PortExhausted,
    #[error("source address {ip} is not permitted for CGNAT translation")]
    DisallowedCgnatSource { ip: Ipv4Addr },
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

/// يتحقّق من أمان عنوان `IP` ضد `SSRF` عبر التفويض المباشر إلى `authority_primitives::is_safe_ssrf_ip`.
#[must_use]
pub fn is_safe_ssrf_ip(ip: IpAddr) -> bool {
    authority_primitives::is_safe_ssrf_ip(ip)
}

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
        self.entries
            .insert_permanent(
                ip,
                NeighborEntry {
                    mac,
                    state: NeighborState::StaticPinned,
                },
            )
            .map(|_| ())
            .map_err(|_| IpLinkError::TableCapacityExceeded {
                max_entries: self.entries.max_entries(),
            })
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
        let expires_at = now_secs.saturating_add(ttl_secs);
        self.entries
            .insert(
                ip,
                NeighborEntry {
                    mac,
                    state: NeighborState::Reachable,
                },
                expires_at,
                now_secs,
            )
            .map(|_| ())
            .map_err(|_| IpLinkError::TableCapacityExceeded {
                max_entries: self.entries.max_entries(),
            })
    }

    pub fn lookup(&self, ip: IpAddr, now_secs: u64) -> Option<(MacAddr, NeighborState)> {
        let entry = self.entries.get_live(&ip, now_secs)?;
        Some((entry.mac, entry.state))
    }

    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        self.entries.prune_expired(now_secs)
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
    let (msg_type, code) = (hdr[0], hdr[1]);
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
    let (msg_type, code) = (hdr[0], hdr[1]);
    Ok(match msg_type {
        2 => Icmpv6Message::PacketTooBig {
            mtu: u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]),
        },
        128 => Icmpv6Message::EchoRequest {
            id: u16::from_be_bytes([hdr[4], hdr[5]]),
            seq: u16::from_be_bytes([hdr[6], hdr[7]]),
        },
        129 => Icmpv6Message::EchoReply {
            id: u16::from_be_bytes([hdr[4], hdr[5]]),
            seq: u16::from_be_bytes([hdr[6], hdr[7]]),
        },
        133 => Icmpv6Message::RouterSolicitation,
        134 => Icmpv6Message::RouterAdvertisement,
        135 => Icmpv6Message::NeighborSolicitation,
        136 => Icmpv6Message::NeighborAdvertisement,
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

/// جدول عقود `DHCP`/`DHCPv6` يضمن عدم تعارض العناوين ويدير التجديد وانتهاء الصلاحية.
#[derive(Debug)]
pub struct DhcpLeaseTable {
    pool: Vec<IpAddr>,
    leases_by_client: HashMap<Arc<str>, DhcpLease>,
}

impl DhcpLeaseTable {
    pub fn new(pool: Vec<IpAddr>) -> Self {
        Self {
            pool,
            leases_by_client: HashMap::new(),
        }
    }

    pub fn allocate(
        &mut self,
        client_id: &str,
        mode: DhcpMode,
        now_secs: u64,
        lease_secs: u64,
    ) -> Result<DhcpLease, IpLinkError> {
        self.leases_by_client.retain(|_, l| now_secs < l.expires_at);
        let expires_at = now_secs.saturating_add(lease_secs);
        if let Some(existing) = self.leases_by_client.get_mut(client_id) {
            existing.expires_at = expires_at;
            existing.mode = mode;
            return Ok(existing.share());
        }
        let chosen = self
            .pool
            .iter()
            .copied()
            .find(|cand| !self.leases_by_client.values().any(|l| l.ip == *cand))
            .ok_or(IpLinkError::DhcpPoolExhausted)?;
        let shared_id: Arc<str> = Arc::from(client_id);
        let lease = DhcpLease {
            client_id: Arc::clone(&shared_id),
            ip: chosen,
            mode,
            expires_at,
        };
        let out = lease.share();
        self.leases_by_client.insert(shared_id, lease);
        Ok(out)
    }

    pub fn release(&mut self, client_id: &str) -> bool {
        self.leases_by_client.remove(client_id).is_some()
    }

    pub fn active_lease(&self, client_id: &str, now_secs: u64) -> Option<&DhcpLease> {
        let lease = self.leases_by_client.get(client_id)?;
        (now_secs < lease.expires_at).then_some(lease)
    }
}

/// بروتوكول طبقة النقل لخماسية التدفق (`5-Tuple`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

/// محرّك ترجمة `NAT`/`PAT`/`CGNAT` بتعيين مستقل عن الوجهة (`RFC 4787`/`RFC 7857`)
/// مع حماية ضد استنزاف المنافذ وفحص نطاق `RFC 6598`.
#[derive(Debug)]
pub struct NatTable {
    public_ip: Ipv4Addr,
    mode: NatMode,
    port_start: u16,
    port_end: u16,
    idle_ttl_secs: u64,
    next_port: u16,
    by_internal: HashMap<InternalEndpoint, NatBinding>,
    by_external: HashMap<(TransportProto, u16), InternalEndpoint>,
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
            by_internal: HashMap::new(),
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
        self.evict_expired(now_secs);
        let key = InternalEndpoint {
            ip: tuple.src_ip,
            port: tuple.src_port,
            proto: tuple.proto,
        };
        let expires_at = now_secs.saturating_add(self.idle_ttl_secs);
        let external_port = if let Some(binding) = self.by_internal.get_mut(&key) {
            binding.expires_at = expires_at;
            binding.external_port
        } else {
            let port = self.allocate_port(tuple.proto)?;
            self.by_internal.insert(
                key,
                NatBinding {
                    internal: key,
                    external_port: port,
                    expires_at,
                },
            );
            self.by_external.insert((tuple.proto, port), key);
            port
        };
        Ok(FiveTuple {
            src_ip: self.public_ip,
            src_port: external_port,
            ..tuple
        })
    }

    /// يترجم حزمة عائدة إلى العنوان الداخلي الأصلي إن وُجد ربط نشط.
    pub fn translate_inbound(&self, tuple: FiveTuple, now_secs: u64) -> Option<FiveTuple> {
        if tuple.dst_ip != self.public_ip {
            return None;
        }
        let internal = self.by_external.get(&(tuple.proto, tuple.dst_port))?;
        let binding = self.by_internal.get(internal)?;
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
        self.by_internal.retain(|_, binding| {
            let alive = now_secs < binding.expires_at;
            if !alive {
                self.by_external
                    .remove(&(binding.internal.proto, binding.external_port));
            }
            alive
        });
    }
}
