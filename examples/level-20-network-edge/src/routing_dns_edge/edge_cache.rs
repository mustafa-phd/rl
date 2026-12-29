use super::{
    CacheDirectives, DEFAULT_EDGE_CACHE_IN_FLIGHT, DEFAULT_EDGE_CACHE_OBJECTS,
    DEFAULT_EDGE_IN_FLIGHT_TTL_SECS, RoutingEdgeError,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use ttl_store::{BoundedTtlStore, MonotonicWatermark, OverflowPolicy};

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
            in_flight: BoundedTtlStore::new(max_in_flight, OverflowPolicy::EvictSoonest),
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

    pub fn build_cache_key(
        host: &str,
        path: &str,
        vary_headers: &[&str],
        request_headers: &BTreeMap<String, String>,
    ) -> Result<String, RoutingEdgeError> {
        fn trim_ows(s: &str) -> &str {
            s.trim_matches(|c| matches!(c, ' ' | '\t'))
        }
        fn lowercase_vary_value(vary: &str) -> bool {
            [
                "accept-encoding",
                "accept-language",
                "accept",
                "accept-charset",
            ]
            .iter()
            .any(|h| vary.eq_ignore_ascii_case(h))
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
            for (_, v) in request_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(vary))
            {
                matched = true;
                let val = trim_ows(v);
                let _ = write!(&mut out, "={}:", val.len());
                if lowercase_vary_value(vary) {
                    out.extend(val.chars().map(|c| c.to_ascii_lowercase()));
                } else {
                    out.push_str(val);
                }
            }
            if !matched {
                out.push_str("=-");
            }
        }
        Ok(out)
    }

    pub fn lookup(&mut self, key: &str, now_secs: u64) -> CacheDecision {
        let now = self.clock.observe(now_secs);
        if let Some(obj) = self.objects.get_live(key, now) {
            let is_fresh = now < obj.fresh_until;
            if is_fresh {
                return CacheDecision::HitFresh(Arc::clone(&obj.body));
            }
            if now < obj.swr_until {
                let body = Arc::clone(&obj.body);
                if self.in_flight.get_live(key, now).is_some() {
                    return CacheDecision::HitStaleWhileRevalidateCoalesced(body);
                }
                let _ = self.in_flight.insert(
                    key.to_owned(),
                    (),
                    now.saturating_add(self.in_flight_ttl_secs),
                    now,
                );
                return CacheDecision::HitStaleWhileRevalidate(body);
            }
        }
        if self.in_flight.get_live(key, now).is_some() {
            return CacheDecision::CoalescedInFlight;
        }
        let _ = self.in_flight.insert(
            key.to_owned(),
            (),
            now.saturating_add(self.in_flight_ttl_secs),
            now,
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
        let now = self.clock.observe(now_secs);
        self.in_flight.remove(&key);
        let Some(ttl) = directives.effective_edge_ttl() else {
            return false;
        };
        let fresh_until = now.saturating_add(ttl);
        let swr_window = if directives.must_revalidate || directives.proxy_revalidate {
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
                now,
            )
            .is_ok()
    }
}
