//! وحدة الدرس 20.2: توجيه `BGP` و`RPKI`/`ROA`، اختيار `Anycast`، فكّ ترميز `DNS QNAME`،
//! التحقق التشفيري من سلسلة ثقة `DNSSEC`، وذاكرة التخزين المؤقت الطرفية `CDN`.

use crate::ip_link::Ipv4Cidr;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub use crate::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
pub use crate::tls_pqc_tunnels::dnssec::{
    ChildVerifyingKey, DnssecChainVerifyInput, DnssecRrset, DnssecRrsetInput, DnssecSigningKey,
    DnssecState, DnssecValidityWindow, ParentDsDigest, UnverifiedDnssec, VerifiedDnssec,
    compute_ds_digest, verify_dnssec_chain,
};

const MAX_DNS_NAME_LEN: usize = 255;
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_POINTER_JUMPS: usize = 16;
const DEFAULT_EDGE_CACHE_OBJECTS: usize = 1_024;
const DEFAULT_EDGE_CACHE_IN_FLIGHT: usize = 256;
const DEFAULT_EDGE_IN_FLIGHT_TTL_SECS: u64 = 30;

/// أخطاء التوجيه الطرفي، `DNS`/`DNSSEC`، وذاكرة التخزين المؤقت `CDN` (صفرية التخصيص قبل المصادقة).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RoutingEdgeError {
    #[error("no eligible BGP path (all routes dropped by loop or RPKI Invalid check)")]
    NoEligibleBgpPath,
    #[error("BGP candidate routes do not share the same destination prefix")]
    MixedBgpPrefixes,
    #[error("no healthy Anycast PoP available")]
    NoHealthyAnycastPop,
    #[error("DNS packet truncated at offset {offset}")]
    DnsTruncated { offset: usize },
    #[error("DNS compression pointer loop or forward jump detected at offset {offset}")]
    DnsCompressionLoop { offset: usize },
    #[error("DNS label contains forbidden dot or control character")]
    InvalidDnsLabel,
    #[error("DNS label or name length limit exceeded")]
    DnsNameTooLong,
    #[error("DNSSEC DS digest mismatch between parent and child DNSKEY")]
    DnssecDsMismatch,
    #[error("DNSSEC RRSIG cryptographic verification failed")]
    DnssecSignatureInvalid,
    #[error("DNSSEC RRSIG validity window expired or not yet active")]
    DnssecSignatureExpired,
    #[error("DNSSEC RDATA payload exceeds 65535-byte protocol limit")]
    DnssecRdataTooLong,
    #[error("unkeyed cache-poisoning header `{header}` rejected")]
    CachePoisoningHeader { header: &'static str },
    #[error("response with Vary: * is uncacheable per RFC 9111")]
    UncacheableVaryWildcard,
}

/// مصدر مسار `BGP` (أدنى قيمة لها الأولوية في RFC 4271).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BgpOrigin {
    Igp = 0,
    Egp = 1,
    Incomplete = 2,
}

/// حالة تحقق تفويض الأصل `RPKI`/`ROA` (RFC 6811).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpkiState {
    Valid,
    NotFound,
    Invalid,
}

/// سجل تفويض أصل المسار (`ROA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoaRecord {
    pub prefix: Ipv4Cidr,
    pub max_length: u8,
    pub origin_asn: u32,
}

/// مسار مرشّح في جدول `BGP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpRoute {
    pub prefix: Ipv4Cidr,
    pub local_pref: u32,
    pub as_path: Vec<u32>,
    pub origin: BgpOrigin,
    pub med: u32,
    pub peer_id: u32,
}

/// جدول سجلات `ROA` مفهرس حسب طول بادئة `IPv4` (`0..=32`) للتحقق بزمن `O(32 * log R)`
/// دون مسح خطي وبصفر تخصيص أثناء الاستعلام.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoaTable {
    by_prefix_len: [Vec<RoaRecord>; 33],
}

impl Default for RoaTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RoaTable {
    /// يُنشئ جدول `ROA` فارغًا.
    pub fn new() -> Self {
        Self {
            by_prefix_len: std::array::from_fn(|_| Vec::new()),
        }
    }

    /// يبني جدول `ROA` مفهرسًا ومرتّبًا حسب طول البادئة ثم عنوان الشبكة لتسريع التحقق `RPKI`.
    pub fn from_records(roas: &[RoaRecord]) -> Self {
        let mut table = Self::new();
        for &roa in roas {
            let plen = usize::from(roa.prefix.prefix_len());
            if let Some(bucket) = table.by_prefix_len.get_mut(plen) {
                bucket.push(roa);
            }
        }
        for bucket in &mut table.by_prefix_len {
            bucket.sort_unstable_by_key(|roa| {
                (
                    u32::from(roa.prefix.network()),
                    roa.origin_asn,
                    roa.max_length,
                )
            });
        }
        table
    }

    /// يعيد عدد سجلات `ROA` المفهرسة في الجدول.
    pub fn len(&self) -> usize {
        self.by_prefix_len.iter().map(Vec::len).sum()
    }

    /// يعيد `true` إذا كان الجدول خاليًا من السجلات.
    pub fn is_empty(&self) -> bool {
        self.by_prefix_len.iter().all(Vec::is_empty)
    }

    /// يتحقق من مطابقة البادئة ورقم النظام المستقل الأصل (`Origin ASN`) وفق `RFC 6811`
    /// بزمن `O(32 * log R)` وبصفر تخصيص على الكومة.
    pub fn validate(&self, prefix: Ipv4Cidr, origin_asn: u32) -> RpkiState {
        if origin_asn == 0 {
            return RpkiState::Invalid;
        }
        let target_ip = u32::from(prefix.network());
        let target_len = prefix.prefix_len();
        let mut covered = false;

        for plen in 0..=target_len {
            let Some(bucket) = self
                .by_prefix_len
                .get(usize::from(plen))
                .filter(|b| !b.is_empty())
            else {
                continue;
            };
            let mask = (!0u32).checked_shl(32 - u32::from(plen)).unwrap_or(0);
            let masked_net = target_ip & mask;
            let start = bucket.partition_point(|roa| u32::from(roa.prefix.network()) < masked_net);
            for roa in bucket.iter().skip(start) {
                if u32::from(roa.prefix.network()) != masked_net {
                    break;
                }
                covered = true;
                if roa.origin_asn != 0
                    && target_len <= roa.max_length
                    && roa.origin_asn == origin_asn
                {
                    return RpkiState::Valid;
                }
            }
        }

        if covered {
            RpkiState::Invalid
        } else {
            RpkiState::NotFound
        }
    }
}

/// يتحقق من مطابقة البادئة ورقم النظام المستقل الأصل (`Origin ASN`) مع سجلات `ROA` (RFC 6811).
pub fn validate_rpki_roa(prefix: Ipv4Cidr, origin_asn: u32, roas: &[RoaRecord]) -> RpkiState {
    if origin_asn == 0 {
        return RpkiState::Invalid;
    }
    let mut covered = false;
    for roa in roas {
        if roa.prefix.prefix_len() <= prefix.prefix_len() && roa.prefix.contains(prefix.network()) {
            covered = true;
            if roa.origin_asn != 0
                && prefix.prefix_len() <= roa.max_length
                && roa.origin_asn == origin_asn
            {
                return RpkiState::Valid;
            }
        }
    }
    if covered {
        RpkiState::Invalid
    } else {
        RpkiState::NotFound
    }
}

fn cmp_bgp_without_med(lhs: &BgpRoute, rhs: &BgpRoute) -> std::cmp::Ordering {
    rhs.local_pref
        .cmp(&lhs.local_pref)
        .then_with(|| lhs.as_path.len().cmp(&rhs.as_path.len()))
        .then_with(|| lhs.origin.cmp(&rhs.origin))
        .then_with(|| lhs.peer_id.cmp(&rhs.peer_id))
}

fn cmp_bgp_within_neighbor_as(lhs: &BgpRoute, rhs: &BgpRoute) -> std::cmp::Ordering {
    rhs.local_pref
        .cmp(&lhs.local_pref)
        .then_with(|| lhs.as_path.len().cmp(&rhs.as_path.len()))
        .then_with(|| lhs.origin.cmp(&rhs.origin))
        .then_with(|| lhs.med.cmp(&rhs.med))
        .then_with(|| lhs.peer_id.cmp(&rhs.peer_id))
}

fn select_best_bgp_path_inner<'a, F>(
    local_asn: u32,
    candidates: &'a [BgpRoute],
    mut validate_origin: F,
) -> Result<&'a BgpRoute, RoutingEdgeError>
where
    F: FnMut(Ipv4Cidr, u32) -> RpkiState,
{
    let Some(first) = candidates.first() else {
        return Err(RoutingEdgeError::NoEligibleBgpPath);
    };
    if candidates.iter().any(|route| route.prefix != first.prefix) {
        return Err(RoutingEdgeError::MixedBgpPrefixes);
    }

    const STACK_CAP: usize = 64;
    let mut stack: [Option<(u32, usize, &'a BgpRoute)>; STACK_CAP] = [None; STACK_CAP];
    let mut stack_len = 0usize;
    let mut overflow: Option<BTreeMap<u32, (usize, &'a BgpRoute)>> = None;

    for (idx, route) in candidates.iter().enumerate() {
        let Some(&origin_asn) = route.as_path.last() else {
            continue;
        };
        if route.as_path.contains(&0)
            || route.as_path.contains(&local_asn)
            || validate_origin(route.prefix, origin_asn) == RpkiState::Invalid
        {
            continue;
        }
        let Some(&neighbor_as) = route.as_path.first() else {
            continue;
        };
        if let Some(map) = overflow.as_mut() {
            map.entry(neighbor_as)
                .and_modify(|(ci, cr)| {
                    if cmp_bgp_within_neighbor_as(route, cr) == std::cmp::Ordering::Less {
                        (*ci, *cr) = (idx, route);
                    }
                })
                .or_insert((idx, route));
        } else if let Some(slot) = stack
            .iter_mut()
            .take(stack_len)
            .flatten()
            .find(|(asn, _, _)| *asn == neighbor_as)
        {
            if cmp_bgp_within_neighbor_as(route, slot.2) == std::cmp::Ordering::Less {
                (slot.1, slot.2) = (idx, route);
            }
        } else if let Some(slot) = stack.get_mut(stack_len) {
            *slot = Some((neighbor_as, idx, route));
            stack_len += 1;
        } else {
            let mut map: BTreeMap<_, _> = stack
                .iter()
                .take(stack_len)
                .flatten()
                .map(|&(asn, wi, wr)| (asn, (wi, wr)))
                .collect();
            map.insert(neighbor_as, (idx, route));
            overflow = Some(map);
        }
    }

    let mut best: Option<(usize, &'a BgpRoute)> = None;
    let mut consider = |idx: usize, route: &'a BgpRoute| {
        if best.is_none_or(|(bi, cur)| match cmp_bgp_without_med(route, cur) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Equal => idx < bi,
            std::cmp::Ordering::Greater => false,
        }) {
            best = Some((idx, route));
        }
    };
    if let Some(map) = overflow {
        map.into_values()
            .for_each(|(idx, route)| consider(idx, route));
    } else {
        stack
            .iter()
            .take(stack_len)
            .flatten()
            .for_each(|&(_, idx, route)| consider(idx, route));
    }
    best.map(|(_, route)| route)
        .ok_or(RoutingEdgeError::NoEligibleBgpPath)
}

/// يختار أفضل مسار `BGP` باستخدام جدول `RoaTable` المفهرس بزمن `O(C * log R)` وبصفر تخصيص.
pub fn select_best_bgp_path_with_table<'a>(
    local_asn: u32,
    candidates: &'a [BgpRoute],
    roa_table: &RoaTable,
) -> Result<&'a BgpRoute, RoutingEdgeError> {
    select_best_bgp_path_inner(local_asn, candidates, |prefix, origin_asn| {
        roa_table.validate(prefix, origin_asn)
    })
}

/// يختار أفضل مسار `BGP` حتميًا وفق `RFC 4271` و`RFC 3345` بصفر تخصيص:
/// يرفض البادئات المختلطة، وحلقات `AS-PATH`، و`RPKI Invalid`، ثم يختار الفائز بكل جوار `AS`
/// وفق `MED` أولًا، ويقارن الفائزين بين الأنظمة المستقلة المختلفة دون `MED`.
pub fn select_best_bgp_path<'a>(
    local_asn: u32,
    candidates: &'a [BgpRoute],
    roas: &[RoaRecord],
) -> Result<&'a BgpRoute, RoutingEdgeError> {
    let Some(first) = candidates.first() else {
        return Err(RoutingEdgeError::NoEligibleBgpPath);
    };
    let target_prefix = first.prefix;
    const VALID_ASN_STACK_CAP: usize = 64;
    let mut covered = false;
    let mut valid_asns = [0u32; VALID_ASN_STACK_CAP];
    let mut valid_len = 0usize;
    let mut overflowed = false;

    for roa in roas {
        if roa.prefix.prefix_len() <= target_prefix.prefix_len()
            && roa.prefix.contains(target_prefix.network())
        {
            covered = true;
            if roa.origin_asn != 0
                && target_prefix.prefix_len() <= roa.max_length
                && !valid_asns
                    .iter()
                    .take(valid_len)
                    .any(|&asn| asn == roa.origin_asn)
            {
                if let Some(slot) = valid_asns.get_mut(valid_len) {
                    *slot = roa.origin_asn;
                    valid_len += 1;
                } else {
                    overflowed = true;
                }
            }
        }
    }

    select_best_bgp_path_inner(local_asn, candidates, |prefix, origin_asn| {
        if origin_asn == 0 {
            RpkiState::Invalid
        } else if !covered {
            RpkiState::NotFound
        } else if valid_asns
            .iter()
            .take(valid_len)
            .any(|&asn| asn == origin_asn)
        {
            RpkiState::Valid
        } else if overflowed {
            validate_rpki_roa(prefix, origin_asn, roas)
        } else {
            RpkiState::Invalid
        }
    })
}

/// نقطة حضور طرفية (`PoP`) في شبكة `Anycast`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnycastPop {
    pub id: String,
    pub healthy: bool,
    pub weight: u32,
}

/// يختار نقطة حضور `Anycast` سليمة باستخدام تجزئة الالتقاء (`HRW`) لتقليل اضطراب اتصالات `TCP`.
pub fn select_anycast_pop(flow_hash: u64, pops: &[AnycastPop]) -> Result<&str, RoutingEdgeError> {
    pops.iter()
        .filter(|pop| pop.healthy && pop.weight > 0)
        .max_by_key(|pop| {
            let mut hasher = Sha256::new();
            hasher.update(flow_hash.to_be_bytes());
            hasher.update(pop.id.as_bytes());
            let digest: [u8; 32] = hasher.finalize().into();
            let raw = u64::from_be_bytes([
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ]);
            u128::from(raw) * u128::from(pop.weight)
        })
        .map(|pop| pop.id.as_str())
        .ok_or(RoutingEdgeError::NoHealthyAnycastPop)
}

/// يفكّ ترميز اسم نطاق `DNS QNAME` داخل مخزن مكدس ثابت بصفر تخصيص على الكومة.
pub fn decode_dns_qname_into<'a>(
    packet: &[u8],
    start_offset: usize,
    out_buf: &'a mut [u8; MAX_DNS_NAME_LEN],
) -> Result<(&'a str, usize), RoutingEdgeError> {
    let mut offset = start_offset;
    let mut next_after_name = start_offset;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut visited = [0usize; MAX_DNS_POINTER_JUMPS];
    let mut visited_len = 0usize;
    let mut out_len = 0usize;
    let mut wire_len = 0usize;

    loop {
        let len_byte = *packet
            .get(offset)
            .ok_or(RoutingEdgeError::DnsTruncated { offset })?;
        if len_byte == 0 {
            if !jumped {
                next_after_name = offset + 1;
            }
            break;
        }
        if (len_byte & 0xC0) == 0xC0 {
            let low = *packet
                .get(offset + 1)
                .ok_or(RoutingEdgeError::DnsTruncated { offset: offset + 1 })?;
            let target = usize::from(u16::from_be_bytes([len_byte & 0x3F, low]));
            if target >= packet.len() {
                return Err(RoutingEdgeError::DnsTruncated { offset: target });
            }
            if target >= offset
                || visited.iter().take(visited_len).any(|&v| v == target)
                || jumps >= MAX_DNS_POINTER_JUMPS
            {
                return Err(RoutingEdgeError::DnsCompressionLoop { offset: target });
            }
            let slot = visited
                .get_mut(visited_len)
                .ok_or(RoutingEdgeError::DnsCompressionLoop { offset: target })?;
            *slot = target;
            visited_len += 1;
            if !jumped {
                next_after_name = offset + 2;
                jumped = true;
            }
            jumps += 1;
            offset = target;
            continue;
        }
        let label_len = usize::from(len_byte);
        if (len_byte & 0xC0) != 0 || label_len > MAX_DNS_LABEL_LEN {
            return Err(RoutingEdgeError::DnsNameTooLong);
        }
        wire_len = wire_len.saturating_add(label_len + 1);
        if wire_len >= MAX_DNS_NAME_LEN {
            return Err(RoutingEdgeError::DnsNameTooLong);
        }
        let end = offset
            .checked_add(1 + label_len)
            .ok_or(RoutingEdgeError::DnsTruncated { offset })?;
        let slice = packet
            .get(offset + 1..end)
            .ok_or(RoutingEdgeError::DnsTruncated { offset })?;
        if slice
            .iter()
            .any(|&byte| byte == b'.' || byte < 0x20 || byte == 0x7F)
        {
            return Err(RoutingEdgeError::InvalidDnsLabel);
        }
        let _ = std::str::from_utf8(slice).map_err(|_| RoutingEdgeError::DnsNameTooLong)?;
        if out_len > 0 {
            *out_buf
                .get_mut(out_len)
                .ok_or(RoutingEdgeError::DnsNameTooLong)? = b'.';
            out_len += 1;
        }
        out_buf
            .get_mut(out_len..out_len + label_len)
            .ok_or(RoutingEdgeError::DnsNameTooLong)?
            .copy_from_slice(slice);
        out_len += label_len;
        offset = end;
    }

    let decoded = out_buf
        .get(..out_len)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(RoutingEdgeError::DnsNameTooLong)?;
    Ok((decoded, next_after_name))
}

/// يفكّ ترميز اسم نطاق `DNS QNAME` (RFC 1035) بمخازن مكدس ثابتة دون تخصيص على مسار الرفض.
pub fn decode_dns_qname(
    packet: &[u8],
    start_offset: usize,
) -> Result<(String, usize), RoutingEdgeError> {
    let mut buf = [0u8; MAX_DNS_NAME_LEN];
    let (name, next_after_name) = decode_dns_qname_into(packet, start_offset, &mut buf)?;
    Ok((name.to_owned(), next_after_name))
}

fn parse_directive_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(trimmed);
    unquoted.parse::<u64>().ok()
}

/// توجيهات ترويسة `Cache-Control` المحلَّلة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheDirectives {
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
    pub stale_while_revalidate: u64,
    pub no_store: bool,
    pub no_cache: bool,
    pub must_revalidate: bool,
    pub proxy_revalidate: bool,
    pub private: bool,
}

impl CacheDirectives {
    pub fn parse(header: &str) -> Self {
        let mut directives = Self::default();
        let mut stale_while_revalidate: Option<u64> = None;
        let bytes = header.as_bytes();
        let mut idx = 0usize;
        let min_opt = |slot: &mut Option<u64>, val: Option<&str>| {
            if let Some(parsed) = val.and_then(parse_directive_u64) {
                *slot = Some(slot.map_or(parsed, |prev| prev.min(parsed)));
            }
        };
        while idx < bytes.len() {
            while matches!(bytes.get(idx), Some(b' ' | b'\t' | b',')) {
                idx += 1;
            }
            let start = idx;
            let (mut in_quotes, mut escaped) = (false, false);
            while let Some(&byte) = bytes.get(idx) {
                match byte {
                    _ if escaped => escaped = false,
                    b'\\' if in_quotes => escaped = true,
                    b'"' => in_quotes = !in_quotes,
                    b',' if !in_quotes => break,
                    _ => {}
                }
                idx += 1;
            }
            let part = header.get(start..idx).unwrap_or("").trim();
            idx += usize::from(bytes.get(idx) == Some(&b','));
            let (name, val) = part
                .split_once('=')
                .map_or((part, None), |(k, v)| (k.trim(), Some(v.trim())));
            if name.eq_ignore_ascii_case("no-store") {
                directives.no_store = true;
            } else if name.eq_ignore_ascii_case("no-cache") {
                directives.no_cache = true;
            } else if name.eq_ignore_ascii_case("must-revalidate") {
                directives.must_revalidate = true;
            } else if name.eq_ignore_ascii_case("proxy-revalidate") {
                directives.proxy_revalidate = true;
            } else if name.eq_ignore_ascii_case("private") {
                directives.private = true;
            } else if name.eq_ignore_ascii_case("max-age") {
                min_opt(&mut directives.max_age, val);
            } else if name.eq_ignore_ascii_case("s-maxage") {
                min_opt(&mut directives.s_maxage, val);
            } else if name.eq_ignore_ascii_case("stale-while-revalidate") {
                min_opt(&mut stale_while_revalidate, val);
            }
        }
        directives.stale_while_revalidate = stale_while_revalidate.unwrap_or(0);
        directives
    }

    pub fn effective_edge_ttl(&self) -> Option<u64> {
        (!self.no_store && !self.private && !self.no_cache)
            .then(|| self.s_maxage.or(self.max_age))
            .flatten()
    }
}

mod edge_cache;
pub use edge_cache::{CacheDecision, EdgeCache};
