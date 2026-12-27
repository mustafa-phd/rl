//! وحدة الدرس 20.2: توجيه `BGP` و`RPKI`/`ROA`، اختيار `Anycast`، فكّ ترميز `DNS QNAME`،
//! التحقق التشفيري من سلسلة ثقة `DNSSEC`، وذاكرة التخزين المؤقت الطرفية `CDN`.

use crate::ip_link::Ipv4Cidr;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const MAX_DNS_NAME_LEN: usize = 255;
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_POINTER_JUMPS: usize = 16;

/// أخطاء التوجيه الطرفي، `DNS`/`DNSSEC`، وذاكرة التخزين المؤقت `CDN`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RoutingEdgeError {
    #[error("no eligible BGP path (all routes dropped by loop or RPKI Invalid check)")]
    NoEligibleBgpPath,
    #[error("no healthy Anycast PoP available")]
    NoHealthyAnycastPop,
    #[error("DNS packet truncated at offset {offset}")]
    DnsTruncated { offset: usize },
    #[error("DNS compression pointer loop detected at offset {offset}")]
    DnsCompressionLoop { offset: usize },
    #[error("DNS label or name length limit exceeded")]
    DnsNameTooLong,
    #[error("DNSSEC DS digest mismatch between parent and child DNSKEY")]
    DnssecDsMismatch,
    #[error("DNSSEC RRSIG cryptographic verification failed")]
    DnssecSignatureInvalid,
    #[error("DNSSEC RRSIG validity window expired or not yet active")]
    DnssecSignatureExpired,
    #[error("unkeyed cache-poisoning header `{header}` rejected")]
    CachePoisoningHeader { header: String },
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
    let mut covered = false;
    for roa in roas {
        if roa.prefix.prefix_len() <= prefix.prefix_len() && roa.prefix.contains(prefix.network()) {
            covered = true;
            if prefix.prefix_len() <= roa.max_length && roa.origin_asn == origin_asn {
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

/// يختار أفضل مسار `BGP` بعد رفض حلقات `AS-PATH` وإسقاط المسارات المرفوضة بـ `RPKI Invalid`.
pub fn select_best_bgp_path<'a>(
    local_asn: u32,
    candidates: &'a [BgpRoute],
    roas: &[RoaRecord],
) -> Result<&'a BgpRoute, RoutingEdgeError> {
    candidates
        .iter()
        .filter(|route| !route.as_path.contains(&local_asn))
        .filter(|route| {
            route.as_path.last().is_some_and(|&origin| {
                validate_rpki_roa(route.prefix, origin, roas) != RpkiState::Invalid
            })
        })
        .min_by(|a, b| {
            b.local_pref
                .cmp(&a.local_pref)
                .then_with(|| a.as_path.len().cmp(&b.as_path.len()))
                .then_with(|| a.origin.cmp(&b.origin))
                .then_with(|| {
                    if a.as_path.first() == b.as_path.first() {
                        a.med.cmp(&b.med)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        })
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

/// يفكّ ترميز اسم نطاق `DNS QNAME` (RFC 1035) مع حماية صارمة ضد حلقات مؤشّرات الضغط.
pub fn decode_dns_qname(
    packet: &[u8],
    start_offset: usize,
) -> Result<(String, usize), RoutingEdgeError> {
    let mut offset = start_offset;
    let mut next_after_name = start_offset;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut visited = HashSet::new();
    let mut labels: Vec<&str> = Vec::new();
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
            if !visited.insert(target) || jumps >= MAX_DNS_POINTER_JUMPS {
                return Err(RoutingEdgeError::DnsCompressionLoop { offset: target });
            }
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
        let label = std::str::from_utf8(slice).map_err(|_| RoutingEdgeError::DnsNameTooLong)?;
        labels.push(label);
        offset = end;
    }

    Ok((labels.join("."), next_after_name))
}

/// يحسب خلاصة سجل `DS` (`SHA-256`) لربط المنطقة الأب بمفتاح `DNSKEY` للمنطقة الابن.
pub fn compute_ds_digest(zone_name: &str, dnskey_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(zone_name.to_ascii_lowercase().as_bytes());
    hasher.update([0u8]);
    hasher.update(dnskey_bytes);
    hasher.finalize().into()
}

/// يوقّع مجموعة سجلات `RRset` بتوقيع `HMAC-SHA256` مقيّد بالمنطقة والنوع ونافذة الصلاحية.
pub fn sign_rrset_mac(
    signing_key: &[u8],
    zone_name: &str,
    rrtype: u16,
    inception: u64,
    expiration: u64,
    canonical_rdata: &[u8],
) -> [u8; 32] {
    let Ok(mut mac) = <HmacSha256 as KeyInit>::new_from_slice(signing_key) else {
        unreachable!("HMAC-SHA256 accepts keys of any length");
    };
    mac.update(zone_name.to_ascii_lowercase().as_bytes());
    mac.update(&[0u8]);
    mac.update(&rrtype.to_be_bytes());
    mac.update(&inception.to_be_bytes());
    mac.update(&expiration.to_be_bytes());
    mac.update(canonical_rdata);
    mac.finalize().into_bytes().into()
}

/// يتحقق من سلسلة ثقة `DNSSEC`: مطابقة خلاصة `DS` ثم نافذة الزمن ثم توقيع `RRSIG` بزمن ثابت.
#[allow(clippy::too_many_arguments)]
pub fn verify_dnssec_chain(
    zone_name: &str,
    parent_ds_digest: &[u8; 32],
    child_dnskey: &[u8],
    rrtype: u16,
    inception: u64,
    expiration: u64,
    now_secs: u64,
    canonical_rdata: &[u8],
    rrsig_mac: &[u8; 32],
) -> Result<(), RoutingEdgeError> {
    let actual_ds = compute_ds_digest(zone_name, child_dnskey);
    if !bool::from(actual_ds.ct_eq(parent_ds_digest)) {
        return Err(RoutingEdgeError::DnssecDsMismatch);
    }
    if now_secs < inception || now_secs > expiration {
        return Err(RoutingEdgeError::DnssecSignatureExpired);
    }
    let expected_mac = sign_rrset_mac(
        child_dnskey,
        zone_name,
        rrtype,
        inception,
        expiration,
        canonical_rdata,
    );
    if !bool::from(expected_mac.ct_eq(rrsig_mac)) {
        return Err(RoutingEdgeError::DnssecSignatureInvalid);
    }
    Ok(())
}

/// توجيهات ترويسة `Cache-Control` المحلَّلة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheDirectives {
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
    pub stale_while_revalidate: u64,
    pub no_store: bool,
    pub private: bool,
}

impl CacheDirectives {
    pub fn parse(header: &str) -> Self {
        let mut d = Self::default();
        for raw_part in header.split(',') {
            let part = raw_part.trim().to_ascii_lowercase();
            if part == "no-store" {
                d.no_store = true;
            } else if part == "private" {
                d.private = true;
            } else if let Some(val) = part.strip_prefix("max-age=") {
                d.max_age = val.parse().ok();
            } else if let Some(val) = part.strip_prefix("s-maxage=") {
                d.s_maxage = val.parse().ok();
            } else if let Some(val) = part.strip_prefix("stale-while-revalidate=") {
                d.stale_while_revalidate = val.parse().unwrap_or(0);
            }
        }
        d
    }

    pub fn effective_edge_ttl(&self) -> Option<u64> {
        if self.no_store || self.private {
            return None;
        }
        self.s_maxage.or(self.max_age)
    }
}

/// قرار خادم الحافة `CDN` عند وصول طلب.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheDecision {
    HitFresh(Vec<u8>),
    HitStaleWhileRevalidate(Vec<u8>),
    CoalescedInFlight,
    MissFetchOrigin,
}

#[derive(Debug, Clone)]
struct CachedObject {
    body: Vec<u8>,
    fresh_until: u64,
    swr_until: u64,
}

const POISON_HEADERS: [&str; 3] = ["x-forwarded-host", "x-original-url", "x-rewrite-url"];

/// ذاكرة تخزين مؤقت طرفية `CDN` تدعم `Vary` و`stale-while-revalidate` ودرع الأصل ومنع التسميم.
#[derive(Debug, Default)]
pub struct EdgeCache {
    objects: HashMap<String, CachedObject>,
    in_flight: HashSet<String>,
}

impl EdgeCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn build_cache_key(
        host: &str,
        path: &str,
        vary_headers: &[&str],
        request_headers: &BTreeMap<String, String>,
    ) -> Result<String, RoutingEdgeError> {
        for key in request_headers.keys() {
            let lower = key.to_ascii_lowercase();
            if POISON_HEADERS.contains(&lower.as_str()) {
                return Err(RoutingEdgeError::CachePoisoningHeader { header: lower });
            }
        }
        let mut out = format!("{}|{}", host.to_ascii_lowercase(), path);
        for vary in vary_headers {
            let v_lower = vary.to_ascii_lowercase();
            let val = request_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&v_lower))
                .map_or("", |(_, v)| v.trim());
            out.push('|');
            out.push_str(&v_lower);
            out.push('=');
            out.push_str(&val.to_ascii_lowercase());
        }
        Ok(out)
    }

    pub fn lookup(&mut self, key: &str, now_secs: u64) -> CacheDecision {
        if let Some(obj) = self.objects.get(key) {
            let is_fresh = now_secs < obj.fresh_until;
            if is_fresh || now_secs < obj.swr_until {
                let body = obj.body.clone();
                return if is_fresh {
                    CacheDecision::HitFresh(body)
                } else {
                    CacheDecision::HitStaleWhileRevalidate(body)
                };
            }
        }
        if !self.in_flight.insert(key.to_owned()) {
            return CacheDecision::CoalescedInFlight;
        }
        CacheDecision::MissFetchOrigin
    }

    pub fn store(
        &mut self,
        key: String,
        body: Vec<u8>,
        directives: CacheDirectives,
        now_secs: u64,
    ) -> bool {
        self.in_flight.remove(&key);
        let Some(ttl) = directives.effective_edge_ttl() else {
            return false;
        };
        let fresh_until = now_secs.saturating_add(ttl);
        let swr_until = fresh_until.saturating_add(directives.stale_while_revalidate);
        self.objects.insert(
            key,
            CachedObject {
                body,
                fresh_until,
                swr_until,
            },
        );
        true
    }
}
