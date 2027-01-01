//! وحدة الدرس 20.1: عنونة `IPv4`/`IPv6`، `CIDR`، `ARP`/`NDP`، `ICMP`/`ICMPv6`،
//! عقود `DHCP`/`DHCPv6`، ومحرّك ترجمة `NAT`/`PAT`/`CGNAT` (RFC 6598 / RFC 4787).

use std::collections::{HashSet, VecDeque};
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
    let segs = ip.segments();
    if ip.is_unspecified() {
        Ipv6Class::Unspecified
    } else if ip.is_loopback() {
        Ipv6Class::Loopback
    } else if ip.is_multicast() {
        Ipv6Class::Multicast
    } else if (segs[0] & 0xFFC0) == 0xFE80 {
        Ipv6Class::LinkLocal
    } else if (segs[0] & 0xFE00) == 0xFC00 {
        Ipv6Class::UniqueLocal
    } else if ip.to_ipv4_mapped().is_some() {
        Ipv6Class::Ipv4Mapped
    } else if segs[0] == 0x2001 && segs[1] == 0x0DB8 {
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
        let max_entries = self.entries.max_entries();
        let entry = NeighborEntry {
            mac,
            state: NeighborState::Reachable,
        };
        self.entries
            .insert(ip, entry, deadline.as_unix(), effective_now)
            .map_err(|_| IpLinkError::TableCapacityExceeded { max_entries })?;
        let _ = self.clock.observe(effective_now);
        Ok(())
    }

    pub fn lookup(&self, ip: IpAddr, now_secs: u64) -> Option<(MacAddr, NeighborState)> {
        let now = self.clock.effective_now(now_secs);
        let entry = self.entries.get_live(&ip, now)?;
        Some((entry.mac, entry.state))
    }

    pub fn prune_expired(&mut self, now_secs: u64) -> usize {
        let Ok(now) = self.clock.try_observe_with_horizon(now_secs, 1) else {
            return 0;
        };
        self.entries.prune_expired(now)
    }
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

/// عقد تخصيص `DHCP`/`DHCPv6` مختوم صادر حصريًا عن [`DhcpLeaseTable::allocate`].
///
/// الحقول الخاصة ومنع `Clone` يمنعان تزوير العقود أو تعديل `expires_at` أو إعادة استخدام
/// مقبض مُحرَّر خارج الجدول.
///
/// ```compile_fail,E0451
/// use std::net::{IpAddr, Ipv4Addr};
/// use std::sync::Arc;
/// use level_20_network_edge::ip_link::{DhcpLease, DhcpMode};
///
/// let _forged = DhcpLease {
///     client_id: Arc::from("attacker"),
///     ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
///     mode: DhcpMode::Ipv4Dora,
///     expires_at: u64::MAX,
///     generation: 0,
/// };
/// ```
///
/// ```compile_fail,E0599
/// use std::net::{IpAddr, Ipv4Addr};
/// use level_20_network_edge::ip_link::{DhcpLeaseTable, DhcpMode};
///
/// let mut table = DhcpLeaseTable::new(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
/// let lease = table.allocate("client-1", DhcpMode::Ipv4Dora, 0, 60).unwrap();
/// let _cloned = lease.clone();
/// ```
#[derive(Debug)]
pub struct DhcpLease {
    client_id: Arc<str>,
    ip: IpAddr,
    mode: DhcpMode,
    expires_at: u64,
    generation: u64,
}

impl PartialEq for DhcpLease {
    fn eq(&self, other: &Self) -> bool {
        self.client_id == other.client_id
            && self.ip == other.ip
            && self.mode == other.mode
            && self.expires_at == other.expires_at
    }
}

impl Eq for DhcpLease {}

impl DhcpLease {
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub const fn ip(&self) -> IpAddr {
        self.ip
    }

    pub const fn mode(&self) -> DhcpMode {
        self.mode
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    fn issue_handle(&self, generation: u64) -> Self {
        Self {
            client_id: Arc::clone(&self.client_id),
            ip: self.ip,
            mode: self.mode,
            expires_at: self.expires_at,
            generation,
        }
    }
}

/// جدول عقود `DHCP`/`DHCPv6` يضمن عدم تعارض العناوين ويدير التجديد وانتهاء الصلاحية
/// عبر [`BoundedTtlStore`] دون كومة انتهاء يدوية.
#[derive(Debug)]
pub struct DhcpLeaseTable {
    free_v4: VecDeque<Ipv4Addr>,
    free_v6: VecDeque<Ipv6Addr>,
    max_pool_size: usize,
    leases_v4: BoundedTtlStore<Arc<str>, DhcpLease>,
    leases_v6: BoundedTtlStore<Arc<str>, DhcpLease>,
    clock: MonotonicWatermark,
}

impl DhcpLeaseTable {
    pub fn new(pool: Vec<IpAddr>) -> Self {
        let mut seen = HashSet::with_capacity(pool.len());
        let mut free_v4 = VecDeque::new();
        let mut free_v6 = VecDeque::new();
        for ip in pool.into_iter().filter(|ip| seen.insert(*ip)) {
            match ip {
                IpAddr::V4(v4) => free_v4.push_back(v4),
                IpAddr::V6(v6) => free_v6.push_back(v6),
            }
        }
        Self {
            leases_v4: BoundedTtlStore::new(free_v4.len(), OverflowPolicy::RejectOnFull),
            leases_v6: BoundedTtlStore::new(free_v6.len(), OverflowPolicy::RejectOnFull),
            max_pool_size: free_v4.len().saturating_add(free_v6.len()),
            free_v4,
            free_v6,
            clock: MonotonicWatermark::new(),
        }
    }

    fn leases_mut(&mut self, mode: DhcpMode) -> &mut BoundedTtlStore<Arc<str>, DhcpLease> {
        match mode {
            DhcpMode::Ipv4Dora => &mut self.leases_v4,
            _ => &mut self.leases_v6,
        }
    }

    fn push_free(&mut self, ip: IpAddr) {
        if self.free_v4.len().saturating_add(self.free_v6.len()) >= self.max_pool_size {
            return;
        }
        match ip {
            IpAddr::V4(v4) => self.free_v4.push_back(v4),
            IpAddr::V6(v6) => self.free_v6.push_back(v6),
        }
    }

    fn evict_expired(&mut self, now_secs: u64) {
        let (free_v4, free_v6) = (&mut self.free_v4, &mut self.free_v6);
        self.leases_v4.prune_expired_with(now_secs, |_, lease| {
            if let IpAddr::V4(v4) = lease.ip {
                free_v4.push_back(v4);
            }
        });
        self.leases_v6.prune_expired_with(now_secs, |_, lease| {
            if let IpAddr::V6(v6) = lease.ip {
                free_v6.push_back(v6);
            }
        });
    }

    pub fn allocate(
        &mut self,
        client_id: &str,
        mode: DhcpMode,
        now_secs: u64,
        lease_secs: u64,
    ) -> Result<DhcpLease, IpLinkError> {
        let pending = self.clock.stage(now_secs);
        let effective_now = pending.effective_now();
        let expires_at = pending
            .try_deadline(lease_secs)
            .map_err(|_| IpLinkError::ClockOverflow)?
            .as_unix();
        let existing = self
            .leases_v4
            .get_live(client_id, effective_now)
            .or_else(|| self.leases_v6.get_live(client_id, effective_now));
        if let Some(existing) = existing {
            if !mode.matches_ip(existing.ip) {
                return Err(IpLinkError::DhcpAddressFamilyMismatch {
                    ip: existing.ip,
                    mode,
                });
            }
            let now = pending.commit();
            self.evict_expired(now);
            let mut occ = self
                .leases_mut(mode)
                .occupied_entry(client_id)
                .ok_or(IpLinkError::DhcpPoolExhausted)?;
            let generation = occ.update_expiry(Some(expires_at));
            let lease = occ.get_mut();
            lease.expires_at = expires_at;
            lease.mode = mode;
            lease.generation = generation;
            return Ok(lease.issue_handle(generation));
        }
        let (has_free, req_leases, other_free, other_leases) = if mode == DhcpMode::Ipv4Dora {
            (
                !self.free_v4.is_empty(),
                &self.leases_v4,
                self.free_v6.front().copied().map(IpAddr::V6),
                &self.leases_v6,
            )
        } else {
            (
                !self.free_v6.is_empty(),
                &self.leases_v6,
                self.free_v4.front().copied().map(IpAddr::V4),
                &self.leases_v4,
            )
        };
        let has_reusable = has_free
            || req_leases
                .earliest_live_expiry()
                .is_some_and(|exp| exp <= effective_now);
        if !has_reusable {
            let other = other_free.or_else(|| {
                other_leases
                    .earliest_live_value()
                    .and_then(|(exp, lease)| (exp <= effective_now).then_some(lease.ip))
            });
            return Err(other.map_or(IpLinkError::DhcpPoolExhausted, |ip| {
                IpLinkError::DhcpAddressFamilyMismatch { ip, mode }
            }));
        }
        let now = pending.commit();
        self.evict_expired(now);
        let chosen = match mode {
            DhcpMode::Ipv4Dora => self.free_v4.pop_front().map(IpAddr::V4),
            _ => self.free_v6.pop_front().map(IpAddr::V6),
        }
        .ok_or(IpLinkError::DhcpPoolExhausted)?;
        let shared_id: Arc<str> = Arc::from(client_id);
        let stored = DhcpLease {
            client_id: Arc::clone(&shared_id),
            ip: chosen,
            mode,
            expires_at,
            generation: 0,
        };
        let store = self.leases_mut(mode);
        let Ok(generation) = store.insert(Arc::clone(&shared_id), stored, expires_at, now) else {
            self.push_free(chosen);
            return Err(IpLinkError::DhcpPoolExhausted);
        };
        if let Some(mut occ) = store.occupied_entry(client_id) {
            occ.get_mut().generation = generation;
        }
        Ok(DhcpLease {
            client_id: shared_id,
            ip: chosen,
            mode,
            expires_at,
            generation,
        })
    }

    /// يُحرّر عقد `DHCP` باستهلاك مقبضه المختوم بالملكية والتحقق من تطابق الجيل والعنوان.
    pub fn release(&mut self, lease: DhcpLease) -> bool {
        let Some(occ) = self
            .leases_mut(lease.mode)
            .occupied_entry(lease.client_id())
        else {
            return false;
        };
        if occ.generation() != lease.generation || occ.get().ip != lease.ip {
            return false;
        }
        let removed = occ.remove();
        self.push_free(removed.ip);
        true
    }

    pub fn active_lease(&self, client_id: &str, now_secs: u64) -> Option<&DhcpLease> {
        let effective_now = self.clock.current().map_or(now_secs, |wm| wm.max(now_secs));
        self.leases_v4
            .get_live(client_id, effective_now)
            .or_else(|| self.leases_v6.get_live(client_id, effective_now))
    }
}

pub(crate) mod icmp;
pub(crate) mod nat;
pub use icmp::{IcmpMessage, Icmpv6Message, parse_icmpv4, parse_icmpv6};
pub use nat::{FiveTuple, NatMode, NatTable, TransportProto};
