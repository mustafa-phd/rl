//! وحدة الدرس 20.2: توجيه `BGP` و`RPKI`/`ROA`، اختيار `Anycast`، فكّ ترميز `DNS QNAME`،
//! التحقق التشفيري من سلسلة ثقة `DNSSEC`، وذاكرة التخزين المؤقت الطرفية `CDN`.

use crate::ip_link::Ipv4Cidr;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

pub use crate::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
pub use crate::tls_pqc_tunnels::dnssec::{
    DnssecRrset, DnssecSigningKey, DnssecState, UnverifiedDnssec, VerifiedDnssec,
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

fn cmp_bgp_without_med(a: &BgpRoute, b: &BgpRoute) -> std::cmp::Ordering {
    b.local_pref
        .cmp(&a.local_pref)
        .then_with(|| a.as_path.len().cmp(&b.as_path.len()))
        .then_with(|| a.origin.cmp(&b.origin))
        .then_with(|| a.peer_id.cmp(&b.peer_id))
}

fn cmp_bgp_within_neighbor_as(a: &BgpRoute, b: &BgpRoute) -> std::cmp::Ordering {
    b.local_pref
        .cmp(&a.local_pref)
        .then_with(|| a.as_path.len().cmp(&b.as_path.len()))
        .then_with(|| a.origin.cmp(&b.origin))
        .then_with(|| a.med.cmp(&b.med))
        .then_with(|| a.peer_id.cmp(&b.peer_id))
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
    if candidates.iter().any(|r| r.prefix != first.prefix) {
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
        if route.as_path.contains(&local_asn)
            || validate_rpki_roa(route.prefix, origin_asn, roas) == RpkiState::Invalid
        {
            continue;
        }
        let neighbor_as = route.as_path[0];
        if let Some(map) = overflow.as_mut() {
            map.entry(neighbor_as)
                .and_modify(|(ci, cr)| {
                    if cmp_bgp_within_neighbor_as(route, cr) == std::cmp::Ordering::Less {
                        (*ci, *cr) = (idx, route);
                    }
                })
                .or_insert((idx, route));
        } else if let Some(slot) = stack[..stack_len]
            .iter_mut()
            .flatten()
            .find(|(asn, _, _)| *asn == neighbor_as)
        {
            if cmp_bgp_within_neighbor_as(route, slot.2) == std::cmp::Ordering::Less {
                (slot.1, slot.2) = (idx, route);
            }
        } else if stack_len < STACK_CAP {
            stack[stack_len] = Some((neighbor_as, idx, route));
            stack_len += 1;
        } else {
            let mut map: BTreeMap<_, _> = stack[..stack_len]
                .iter()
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
        map.into_values().for_each(|(i, r)| consider(i, r));
    } else {
        stack[..stack_len]
            .iter()
            .flatten()
            .for_each(|&(_, i, r)| consider(i, r));
    }
    best.map(|(_, r)| r)
        .ok_or(RoutingEdgeError::NoEligibleBgpPath)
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
            let digest = hasher.finalize();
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
                || visited[..visited_len].contains(&target)
                || jumps >= MAX_DNS_POINTER_JUMPS
            {
                return Err(RoutingEdgeError::DnsCompressionLoop { offset: target });
            }
            visited[visited_len] = target;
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
        if slice.iter().any(|&b| b == b'.' || b < 0x20 || b == 0x7F) {
            return Err(RoutingEdgeError::InvalidDnsLabel);
        }
        let _ = std::str::from_utf8(slice).map_err(|_| RoutingEdgeError::DnsNameTooLong)?;
        if out_len > 0 {
            if out_len >= out_buf.len() {
                return Err(RoutingEdgeError::DnsNameTooLong);
            }
            out_buf[out_len] = b'.';
            out_len += 1;
        }
        if out_len + label_len > out_buf.len() {
            return Err(RoutingEdgeError::DnsNameTooLong);
        }
        out_buf[out_len..out_len + label_len].copy_from_slice(slice);
        out_len += label_len;
        offset = end;
    }

    let decoded =
        std::str::from_utf8(&out_buf[..out_len]).map_err(|_| RoutingEdgeError::DnsNameTooLong)?;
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
        .and_then(|s| s.strip_suffix('"'))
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
    pub private: bool,
}

impl CacheDirectives {
    pub fn parse(header: &str) -> Self {
        let mut d = Self::default();
        let bytes = header.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
                i += 1;
            }
            let start = i;
            let (mut in_quotes, mut escaped) = (false, false);
            while i < bytes.len() {
                match bytes[i] {
                    _ if escaped => escaped = false,
                    b'\\' if in_quotes => escaped = true,
                    b'"' => in_quotes = !in_quotes,
                    b',' if !in_quotes => break,
                    _ => {}
                }
                i += 1;
            }
            let part = header[start..i].trim();
            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
            }
            let (name, val) = part
                .split_once('=')
                .map_or((part, None), |(k, v)| (k.trim(), Some(v.trim())));
            if name.eq_ignore_ascii_case("no-store") {
                d.no_store = true;
            } else if name.eq_ignore_ascii_case("no-cache") {
                d.no_cache = true;
            } else if name.eq_ignore_ascii_case("must-revalidate") {
                d.must_revalidate = true;
            } else if name.eq_ignore_ascii_case("private") {
                d.private = true;
            } else if name.eq_ignore_ascii_case("max-age") {
                d.max_age = val.and_then(parse_directive_u64);
            } else if name.eq_ignore_ascii_case("s-maxage") {
                d.s_maxage = val.and_then(parse_directive_u64);
            } else if name.eq_ignore_ascii_case("stale-while-revalidate") {
                d.stale_while_revalidate = val.and_then(parse_directive_u64).unwrap_or(0);
            }
        }
        d
    }

    pub fn effective_edge_ttl(&self) -> Option<u64> {
        if self.no_store || self.private || self.no_cache {
            return None;
        }
        self.s_maxage.or(self.max_age)
    }
}

/// قرار خادم الحافة `CDN` عند وصول طلب (يُشارك الجسم عبر `Arc<[u8]>` دون نسخ).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheDecision {
    HitFresh(Arc<[u8]>),
    HitStaleWhileRevalidate(Arc<[u8]>),
    CoalescedInFlight,
    MissFetchOrigin,
}

#[derive(Debug, Clone)]
struct CachedObject {
    body: Arc<[u8]>,
    fresh_until: u64,
    swr_until: u64,
}

const POISON_HEADERS: [&str; 3] = ["x-forwarded-host", "x-original-url", "x-rewrite-url"];

/// ذاكرة تخزين مؤقت طرفية `CDN` محدودة السعة عبر `BoundedTtlStore` مع `Arc<[u8]>` ومنع التسميم.
#[derive(Debug)]
pub struct EdgeCache {
    objects: BoundedTtlStore<String, CachedObject>,
    in_flight: BoundedTtlStore<String, ()>,
    in_flight_ttl_secs: u64,
}

impl Default for EdgeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeCache {
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_EDGE_CACHE_OBJECTS,
            DEFAULT_EDGE_CACHE_IN_FLIGHT,
            DEFAULT_EDGE_IN_FLIGHT_TTL_SECS,
        )
    }

    pub fn with_limits(max_objects: usize, max_in_flight: usize, in_flight_ttl_secs: u64) -> Self {
        Self {
            objects: BoundedTtlStore::new(max_objects, OverflowPolicy::EvictSoonest),
            in_flight: BoundedTtlStore::new(max_in_flight, OverflowPolicy::EvictSoonest),
            in_flight_ttl_secs: in_flight_ttl_secs.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.objects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    pub fn max_objects(&self) -> usize {
        self.objects.max_entries()
    }

    pub fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    pub fn max_in_flight(&self) -> usize {
        self.in_flight.max_entries()
    }

    pub fn build_cache_key(
        host: &str,
        path: &str,
        vary_headers: &[&str],
        request_headers: &BTreeMap<String, String>,
    ) -> Result<String, RoutingEdgeError> {
        fn trim_ows(s: &str) -> &str {
            s.trim_matches(|c| matches!(c, ' ' | '\t'))
        }
        for key in request_headers.keys() {
            if let Some(&p) = POISON_HEADERS
                .iter()
                .find(|&&p| key.eq_ignore_ascii_case(p))
            {
                return Err(RoutingEdgeError::CachePoisoningHeader { header: p });
            }
        }
        if vary_headers.iter().any(|&v| trim_ows(v) == "*") {
            return Err(RoutingEdgeError::UncacheableVaryWildcard);
        }
        let mut out = String::with_capacity(32 + host.len() + path.len() + vary_headers.len() * 32);
        let _ = write!(&mut out, "{}:", host.len());
        out.extend(host.chars().map(|c| c.to_ascii_lowercase()));
        let _ = write!(&mut out, "|{}:{path}", path.len());
        for (idx, &raw_vary) in vary_headers.iter().enumerate() {
            let vary = trim_ows(raw_vary);
            if vary.is_empty()
                || vary_headers[..idx]
                    .iter()
                    .any(|p| trim_ows(p).eq_ignore_ascii_case(vary))
            {
                continue;
            }
            let _ = write!(&mut out, "|{}:", vary.len());
            out.extend(vary.chars().map(|c| c.to_ascii_lowercase()));
            let mut matched = false;
            for (k, v) in request_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(vary))
            {
                let _ = k;
                matched = true;
                let val = trim_ows(v);
                let _ = write!(&mut out, "={}:", val.len());
                out.extend(val.chars().map(|c| c.to_ascii_lowercase()));
            }
            if !matched {
                out.push_str("=0:");
            }
        }
        Ok(out)
    }

    pub fn lookup(&mut self, key: &str, now_secs: u64) -> CacheDecision {
        if let Some(obj) = self.objects.get_live(key, now_secs) {
            let is_fresh = now_secs < obj.fresh_until;
            if is_fresh {
                return CacheDecision::HitFresh(Arc::clone(&obj.body));
            }
            if now_secs < obj.swr_until {
                let body = Arc::clone(&obj.body);
                if self.in_flight.get_live(key, now_secs).is_some() {
                    return CacheDecision::CoalescedInFlight;
                }
                let _ = self.in_flight.insert(
                    key.to_owned(),
                    (),
                    now_secs.saturating_add(self.in_flight_ttl_secs),
                    now_secs,
                );
                return CacheDecision::HitStaleWhileRevalidate(body);
            }
        }
        if self.in_flight.get_live(key, now_secs).is_some() {
            return CacheDecision::CoalescedInFlight;
        }
        let _ = self.in_flight.insert(
            key.to_owned(),
            (),
            now_secs.saturating_add(self.in_flight_ttl_secs),
            now_secs,
        );
        CacheDecision::MissFetchOrigin
    }

    pub fn store(
        &mut self,
        key: String,
        body: impl Into<Arc<[u8]>>,
        directives: CacheDirectives,
        now_secs: u64,
    ) -> bool {
        self.in_flight.remove(&key);
        let Some(ttl) = directives.effective_edge_ttl() else {
            return false;
        };
        let fresh_until = now_secs.saturating_add(ttl);
        let swr_window = if directives.must_revalidate {
            0
        } else {
            directives.stale_while_revalidate
        };
        let swr_until = fresh_until.saturating_add(swr_window);
        self.objects
            .insert(
                key,
                CachedObject {
                    body: body.into(),
                    fresh_until,
                    swr_until,
                },
                swr_until,
                now_secs,
            )
            .is_ok()
    }
}
