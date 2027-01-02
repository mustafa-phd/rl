use super::{
    CacheDirectives, DEFAULT_EDGE_CACHE_IN_FLIGHT, DEFAULT_EDGE_CACHE_OBJECTS,
    DEFAULT_EDGE_IN_FLIGHT_TTL_SECS, RoutingEdgeError,
};
use crate::{cmp_ascii_case_insensitive, trim_ows};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use ttl_store::{BoundedTtlStore, FutureDeadline, MonotonicWatermark, OverflowPolicy};

/// قرار خادم الحافة `CDN` عند وصول طلب (يُشارك الجسم عبر `Arc<[u8]>` دون نسخ).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheDecision {
    HitFresh(Arc<[u8]>),
    HitStaleWhileRevalidate(Arc<[u8]>),
    HitStaleWhileRevalidateCoalesced(Arc<[u8]>),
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
const MAX_STACK_VARY_HEADERS: usize = 32;

#[derive(Clone, Copy)]
struct VarySlot<'a> {
    name: &'a str,
    orig_idx: usize,
    first_val: Option<&'a str>,
    match_count: usize,
}

fn lowercase_vary_value(vary: &str) -> bool {
    [
        "accept-encoding",
        "accept-language",
        "accept",
        "accept-charset",
    ]
    .iter()
    .any(|header| vary.eq_ignore_ascii_case(header))
}

fn validate_cache_key_inputs(
    vary_headers: &[&str],
    request_headers: &BTreeMap<String, String>,
) -> Result<(), RoutingEdgeError> {
    for key in request_headers.keys() {
        if let Some(&poison_header) = POISON_HEADERS
            .iter()
            .find(|&&poison| key.eq_ignore_ascii_case(poison))
        {
            return Err(RoutingEdgeError::CachePoisoningHeader {
                header: poison_header,
            });
        }
    }
    if vary_headers.iter().any(|&vary| trim_ows(vary) == "*") {
        return Err(RoutingEdgeError::UncacheableVaryWildcard);
    }
    Ok(())
}

fn write_vary_value(vary: &str, raw_val: &str, out: &mut String) {
    let val = trim_ows(raw_val);
    let _ = write!(out, "={}:", val.len());
    if lowercase_vary_value(vary) {
        out.extend(val.chars().map(|ch| ch.to_ascii_lowercase()));
    } else {
        out.push_str(val);
    }
}

fn write_vary_slots<'a>(
    slots: &mut [VarySlot<'a>],
    request_headers: &'a BTreeMap<String, String>,
    out: &mut String,
) {
    if slots.is_empty() {
        return;
    }
    slots.sort_unstable_by(|left, right| {
        cmp_ascii_case_insensitive(left.name, right.name)
            .then_with(|| left.orig_idx.cmp(&right.orig_idx))
    });
    let mut unique = 0usize;
    for idx in 0..slots.len() {
        let Some(&current) = slots.get(idx) else {
            break;
        };
        let is_dup = unique
            .checked_sub(1)
            .and_then(|prev| slots.get(prev))
            .is_some_and(|prev| current.name.eq_ignore_ascii_case(prev.name));
        if !is_dup {
            if let Some(dst) = slots.get_mut(unique) {
                *dst = current;
            }
            unique += 1;
        }
    }
    let Some(unique_slots) = slots.get_mut(..unique) else {
        return;
    };
    for (header_name, header_val) in request_headers {
        if let Ok(pos) =
            unique_slots.binary_search_by(|slot| cmp_ascii_case_insensitive(slot.name, header_name))
            && let Some(slot) = unique_slots.get_mut(pos)
        {
            slot.match_count += 1;
            if slot.first_val.is_none() {
                slot.first_val = Some(header_val.as_str());
            }
        }
    }
    unique_slots.sort_unstable_by_key(|slot| slot.orig_idx);
    for slot in unique_slots.iter() {
        let _ = write!(out, "|{}:", slot.name.len());
        out.extend(slot.name.chars().map(|ch| ch.to_ascii_lowercase()));
        match slot.match_count {
            0 => out.push_str("=-"),
            1 => {
                if let Some(raw_val) = slot.first_val {
                    write_vary_value(slot.name, raw_val, out);
                }
            }
            _ => {
                for (_, header_val) in request_headers
                    .iter()
                    .filter(|(header_name, _)| header_name.eq_ignore_ascii_case(slot.name))
                {
                    write_vary_value(slot.name, header_val, out);
                }
            }
        }
    }
}

/// ذاكرة تخزين مؤقت طرفية `CDN` محدودة السعة عبر `BoundedTtlStore` مع `Arc<[u8]>` ومنع التسميم.
#[derive(Debug)]
pub struct EdgeCache {
    objects: BoundedTtlStore<String, CachedObject>,
    in_flight: BoundedTtlStore<String, ()>,
    in_flight_ttl_secs: u64,
    clock: MonotonicWatermark,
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
            in_flight: BoundedTtlStore::new(max_in_flight, OverflowPolicy::RejectOnFull),
            in_flight_ttl_secs: in_flight_ttl_secs.max(1),
            clock: MonotonicWatermark::new(),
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

    /// يبني مفتاح التخزين المؤقت المطبَّع داخل مخزن نصي قابل لإعادة الاستخدام (`out`) بصفر تخصيص
    /// على الكومة في المسارات الصالحة (عندما تكفي سعة `out`) وبزمن `O(V log V + H log V)`.
    pub fn build_cache_key_into<'a>(
        host: &str,
        path: &str,
        vary_headers: &[&str],
        request_headers: &BTreeMap<String, String>,
        out: &'a mut String,
    ) -> Result<&'a str, RoutingEdgeError> {
        validate_cache_key_inputs(vary_headers, request_headers)?;
        Ok(Self::build_cache_key_into_validated(
            host,
            path,
            vary_headers,
            request_headers,
            out,
        ))
    }

    fn build_cache_key_into_validated<'a>(
        host: &str,
        path: &str,
        vary_headers: &[&str],
        request_headers: &BTreeMap<String, String>,
        out: &'a mut String,
    ) -> &'a str {
        out.clear();
        let _ = write!(out, "{}:", host.len());
        out.extend(host.chars().map(|ch| ch.to_ascii_lowercase()));
        let _ = write!(out, "|{}:{path}", path.len());

        let mut stack_slots = [VarySlot {
            name: "",
            orig_idx: 0,
            first_val: None,
            match_count: 0,
        }; MAX_STACK_VARY_HEADERS];
        let mut count = 0usize;
        let mut overflowed = false;
        for (idx, &raw_vary) in vary_headers.iter().enumerate() {
            let vary = trim_ows(raw_vary);
            if vary.is_empty() {
                continue;
            }
            if let Some(slot) = stack_slots.get_mut(count) {
                *slot = VarySlot {
                    name: vary,
                    orig_idx: idx,
                    first_val: None,
                    match_count: 0,
                };
                count += 1;
            } else {
                overflowed = true;
                break;
            }
        }

        if !overflowed {
            if let Some(active) = stack_slots.get_mut(..count) {
                write_vary_slots(active, request_headers, out);
            }
        } else {
            let mut heap_slots: Vec<VarySlot<'_>> = vary_headers
                .iter()
                .enumerate()
                .filter_map(|(idx, &raw_vary)| {
                    let vary = trim_ows(raw_vary);
                    (!vary.is_empty()).then_some(VarySlot {
                        name: vary,
                        orig_idx: idx,
                        first_val: None,
                        match_count: 0,
                    })
                })
                .collect();
            write_vary_slots(&mut heap_slots, request_headers, out);
        }

        out.as_str()
    }

    pub fn build_cache_key(
        host: &str,
        path: &str,
        vary_headers: &[&str],
        request_headers: &BTreeMap<String, String>,
    ) -> Result<String, RoutingEdgeError> {
        validate_cache_key_inputs(vary_headers, request_headers)?;
        let mut out = String::with_capacity(32 + host.len() + path.len() + vary_headers.len() * 32);
        Self::build_cache_key_into_validated(host, path, vary_headers, request_headers, &mut out);
        Ok(out)
    }

    fn track_in_flight(&mut self, key: &str, now: u64, deadline: FutureDeadline) -> bool {
        if self.in_flight.get_live(key, now).is_some() {
            return true;
        }
        let max_in_flight = self.in_flight.max_entries();
        if max_in_flight == 0 {
            return false;
        }
        self.in_flight.prune_expired(now);
        if self.in_flight.len() >= max_in_flight {
            return false;
        }
        let _ = self
            .in_flight
            .insert(key.to_owned(), (), deadline.as_unix(), now);
        false
    }

    pub fn lookup(&mut self, key: &str, now_secs: u64) -> CacheDecision {
        let effective_now = self.clock.effective_now(now_secs);
        let Some(in_flight_deadline) =
            FutureDeadline::after(effective_now, self.in_flight_ttl_secs)
        else {
            return CacheDecision::MissFetchOrigin;
        };
        let now = self.clock.observe(effective_now);
        if let Some(obj) = self.objects.get_live(key, now) {
            let is_fresh = now < obj.fresh_until;
            if is_fresh {
                return CacheDecision::HitFresh(Arc::clone(&obj.body));
            }
            if now < obj.swr_until {
                let body = Arc::clone(&obj.body);
                return if self.track_in_flight(key, now, in_flight_deadline) {
                    CacheDecision::HitStaleWhileRevalidateCoalesced(body)
                } else {
                    CacheDecision::HitStaleWhileRevalidate(body)
                };
            }
        }
        if self.track_in_flight(key, now, in_flight_deadline) {
            CacheDecision::CoalescedInFlight
        } else {
            CacheDecision::MissFetchOrigin
        }
    }

    pub fn store(
        &mut self,
        key: String,
        body: impl Into<Arc<[u8]>>,
        directives: CacheDirectives,
        now_secs: u64,
    ) -> bool {
        let effective_now = self.clock.effective_now(now_secs);
        let Some(ttl) = directives.effective_edge_ttl() else {
            self.in_flight.remove(&key);
            self.objects.remove(&key);
            return false;
        };
        let swr_window = if directives.must_revalidate || directives.proxy_revalidate {
            0
        } else {
            directives.stale_while_revalidate
        };
        let (fresh_until, swr_until) = if ttl == 0 {
            if swr_window == 0 {
                self.in_flight.remove(&key);
                self.objects.remove(&key);
                return false;
            }
            let Some(swr_deadline) = FutureDeadline::after(effective_now, swr_window) else {
                return false;
            };
            (effective_now, swr_deadline.as_unix())
        } else {
            let Some(fresh_deadline) = FutureDeadline::after(effective_now, ttl) else {
                return false;
            };
            let fresh_until = fresh_deadline.as_unix();
            let Some(swr_until) = fresh_until.checked_add(swr_window) else {
                return false;
            };
            (fresh_until, swr_until)
        };
        self.in_flight.remove(&key);
        let inserted = self
            .objects
            .insert(
                key,
                CachedObject {
                    body: body.into(),
                    fresh_until,
                    swr_until,
                },
                swr_until,
                effective_now,
            )
            .is_ok();
        if inserted {
            let _ = self.clock.observe(effective_now);
        }
        inserted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_cache_fails_closed_on_clock_overflow_without_poisoning_clock() {
        let mut cache = EdgeCache::with_limits(8, 8, 30);
        let directives = CacheDirectives {
            max_age: Some(60),
            ..CacheDirectives::default()
        };
        assert!(cache.store("k1".to_owned(), b"ok".as_slice(), directives, 1_000));
        assert!(!cache.store("k2".to_owned(), b"bad".as_slice(), directives, u64::MAX));
        assert_eq!(cache.lookup("k2", u64::MAX), CacheDecision::MissFetchOrigin);
        // Existing object remains fresh at a valid timestamp because clock was not poisoned.
        assert!(matches!(
            cache.lookup("k1", 1_010),
            CacheDecision::HitFresh(_)
        ));
    }

    #[test]
    fn edge_cache_store_preserves_live_in_flight_key_on_clock_overflow() {
        let mut cache = EdgeCache::with_limits(8, 2, 30);
        assert_eq!(cache.lookup("hot", 1_000), CacheDecision::MissFetchOrigin);
        assert_eq!(cache.in_flight_len(), 1);
        let directives = CacheDirectives {
            max_age: Some(60),
            ..CacheDirectives::default()
        };
        assert!(!cache.store("hot".to_owned(), b"bad".as_slice(), directives, u64::MAX));
        assert_eq!(cache.in_flight_len(), 1);
        assert_eq!(cache.lookup("hot", 1_005), CacheDecision::CoalescedInFlight);
    }
}
