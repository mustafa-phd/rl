//! وحدة الدرس 20.4: بروتوكولات `HTTP/1.1` و`HTTP/2` و`HTTP/3`، الوسيط العكسي، وموازن الأحمال.
//!
//! تتضمن:
//! - مدقّق تأطير `HTTP/1.1` صارم وفق `RFC 9112` يرفض تضارب `Content-Length` و`Transfer-Encoding` (`CL.TE`/`TE.CL`).
//! - حارس `HTTP/2` ضد هجوم إعادة التعيين السريع (`Rapid Reset` / `RST_STREAM` DoS) وسقف التدفقات المتزامنة.
//! - مطهّر الوسيط العكسي لتجريد ترويسات القفزة الواحدة (`Hop-by-Hop`) وبناء `Forwarded`/`X-Forwarded-For`
//!   عبر حدود وسطاء موثوقين صريحة فقط.
//! - موازن أحمال طبقة 7 (`L7`) يدعم اختيار «قوة خيارين» (`P2C`) وحلقة التجزئة المتسقة (`SHA-256`)،
//!   وفحص الصحة، وطرد الشواذ (`Outlier Ejection`)، والتصريف الهادئ (`Graceful Draining`).

use crate::ip_link::Ipv4Cidr;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, btree_map};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;
use thiserror::Error;

/// ترويسات القفزة الواحدة الواجب تجريدها عند الوسيط العكسي (RFC 9110 §7.6.1).
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// أخطاء حافة `HTTP` والوسيط العكسي وموازن الأحمال (صفرية التخصيص قبل المصادقة).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HttpEdgeError {
    #[error("ambiguous HTTP/1.1 framing: both Content-Length and Transfer-Encoding present")]
    ConflictingFramingHeaders,
    #[error("multiple Content-Length headers with conflicting values")]
    DuplicateContentLength,
    #[error("invalid HTTP header name at header index {header_index}")]
    InvalidHeaderName { header_index: usize },
    #[error("invalid HTTP header value (CR/LF/NUL forbidden) at header index {header_index}")]
    InvalidHeaderValue { header_index: usize },
    #[error("invalid Content-Length value at header index {header_index}")]
    InvalidContentLength { header_index: usize },
    #[error("unsupported or malformed Transfer-Encoding at header index {header_index}")]
    InvalidTransferEncoding { header_index: usize },
    #[error("HTTP/2 MAX_CONCURRENT_STREAMS limit ({limit}) exceeded")]
    MaxConcurrentStreamsExceeded { limit: u32 },
    #[error("HTTP/2 rapid RST_STREAM abuse detected ({resets} resets in window)")]
    Http2RapidResetAbuse { resets: u32 },
    #[error("no healthy backend available for load balancing")]
    NoHealthyBackend,
    #[error("duplicate load-balancer backend id at index {backend_index}")]
    DuplicateBackendId { backend_index: usize },
}

/// نتيجة تأطير جسم طلب `HTTP/1.1` بعد التحقق الصارم.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http1BodyFraming {
    Empty,
    ContentLength(u64),
    Chunked,
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

const fn is_http_field_value_byte(b: u8) -> bool {
    matches!(b, b'\t' | 0x20..=0x7E)
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t'))
}

fn validate_header_pair(header_index: usize, name: &str, value: &str) -> Result<(), HttpEdgeError> {
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return Err(HttpEdgeError::InvalidHeaderName { header_index });
    }
    if !value.bytes().all(is_http_field_value_byte) {
        return Err(HttpEdgeError::InvalidHeaderValue { header_index });
    }
    Ok(())
}

/// يتحقق بصرامة من ترويسات تأطير `HTTP/1.1` (`RFC 9112` §6.3) لمنع تهريب الطلبات (`CL.TE`/`TE.CL`).
pub fn validate_http1_framing(headers: &[(&str, &str)]) -> Result<Http1BodyFraming, HttpEdgeError> {
    let mut content_length: Option<u64> = None;
    let mut has_chunked = false;

    for (header_index, &(raw_name, raw_value)) in headers.iter().enumerate() {
        validate_header_pair(header_index, raw_name, raw_value)?;
        if raw_name.eq_ignore_ascii_case("transfer-encoding") {
            let trimmed = trim_ows(raw_value);
            if has_chunked || !trimmed.eq_ignore_ascii_case("chunked") {
                return Err(HttpEdgeError::InvalidTransferEncoding { header_index });
            }
            has_chunked = true;
        } else if raw_name.eq_ignore_ascii_case("content-length") {
            let trimmed = trim_ows(raw_value);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpEdgeError::InvalidContentLength { header_index });
            }
            let parsed = trimmed
                .parse::<u64>()
                .map_err(|_| HttpEdgeError::InvalidContentLength { header_index })?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(HttpEdgeError::DuplicateContentLength);
            }
            content_length = Some(parsed);
        }
    }

    if has_chunked && content_length.is_some() {
        return Err(HttpEdgeError::ConflictingFramingHeaders);
    }
    if has_chunked {
        Ok(Http1BodyFraming::Chunked)
    } else if let Some(len) = content_length {
        Ok(Http1BodyFraming::ContentLength(len))
    } else {
        Ok(Http1BodyFraming::Empty)
    }
}

/// حارس بروتوكول `HTTP/2` لفرض `MAX_CONCURRENT_STREAMS` وكشف هجوم `Rapid Reset` (`RST_STREAM`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2ResetGuard {
    max_concurrent_streams: u32,
    active_streams: u32,
    max_resets_per_window: u32,
    window_secs: u64,
    window_start_sec: Option<u64>,
    resets_in_window: u32,
}

impl Http2ResetGuard {
    pub const fn new(
        max_concurrent_streams: u32,
        max_resets_per_window: u32,
        window_secs: u64,
    ) -> Self {
        Self {
            max_concurrent_streams,
            active_streams: 0,
            max_resets_per_window,
            window_secs: if window_secs == 0 { 1 } else { window_secs },
            window_start_sec: None,
            resets_in_window: 0,
        }
    }

    pub const fn active_streams(&self) -> u32 {
        self.active_streams
    }

    /// يفتح تدفقًا جديدًا بعد التأكد من عدم تجاوز `MAX_CONCURRENT_STREAMS`.
    pub fn on_stream_open(&mut self) -> Result<(), HttpEdgeError> {
        if self.active_streams >= self.max_concurrent_streams {
            return Err(HttpEdgeError::MaxConcurrentStreamsExceeded {
                limit: self.max_concurrent_streams,
            });
        }
        self.active_streams += 1;
        Ok(())
    }

    /// يغلق تدفقًا بشكل طبيعي (`END_STREAM`).
    pub fn on_stream_complete(&mut self) {
        self.active_streams = self.active_streams.saturating_sub(1);
    }

    /// يعالج إطار `RST_STREAM` ويرفض الاتصال بـ `GOAWAY` عند تجاوز سقف الإلغاءات السريعة.
    pub fn on_rst_stream(&mut self, now_sec: u64) -> Result<(), HttpEdgeError> {
        self.active_streams = self.active_streams.saturating_sub(1);
        match self.window_start_sec {
            None => {
                self.window_start_sec = Some(now_sec);
                self.resets_in_window = 0;
            }
            Some(start) if now_sec.saturating_sub(start) >= self.window_secs => {
                self.window_start_sec = Some(now_sec);
                self.resets_in_window = 0;
            }
            Some(_) => {}
        }
        self.resets_in_window = self.resets_in_window.saturating_add(1);
        if self.resets_in_window > self.max_resets_per_window {
            return Err(HttpEdgeError::Http2RapidResetAbuse {
                resets: self.resets_in_window,
            });
        }
        Ok(())
    }
}

/// مطهّر الوسيط العكسي: يجرد ترويسات القفزة الواحدة ويبني `X-Forwarded-For`/`Forwarded`
/// بالاعتماد على حدود وسطاء موثوقين صريحة (`trusted_proxies`).
#[derive(Debug, Clone)]
pub struct ReverseProxySanitizer {
    trusted_proxies: Vec<Ipv4Cidr>,
}

/// قائمة الترويسات المطةّرة المُعادة من `ReverseProxySanitizer::sanitize_request_headers`.
pub type SanitizedHeaders<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

impl ReverseProxySanitizer {
    pub fn new(trusted_proxies: Vec<Ipv4Cidr>) -> Self {
        Self { trusted_proxies }
    }

    pub fn is_trusted_peer(&self, peer_ip: Ipv4Addr) -> bool {
        self.trusted_proxies
            .iter()
            .any(|cidr| cidr.contains(peer_ip))
    }

    /// يطهر ترويسات الطلب القادم من `peer_ip` لإرساله إلى الخادم الخلفي.
    ///
    /// - يرفض حقن `CRLF`/البايت الصفري وأسماء الترويسات غير القانونية.
    /// - يقتصر تجريد `Connection` على القائمة البيضاء لترويسات القفزة الواحدة فقط
    ///   (لا يجرد أبدًا `Host` أو `Authorization` أو `Content-Length` أو `X-Forwarded-For`).
    /// - يدمج جميع ترويسات `X-Forwarded-For` و`Forwarded` من الوسطاء الموثوقين بالترتيب.
    pub fn sanitize_request_headers<'a>(
        &self,
        peer_ip: Ipv4Addr,
        incoming: &'a [(String, String)],
    ) -> Result<SanitizedHeaders<'a>, HttpEdgeError> {
        for (idx, (name, val)) in incoming.iter().enumerate() {
            validate_header_pair(idx, name, val)?;
        }

        let peer_trusted = self.is_trusted_peer(peer_ip);
        let mut xff_cap = 15usize;
        let mut fwd_cap = 19usize;
        if peer_trusted {
            for (name, val) in incoming {
                if name.eq_ignore_ascii_case("x-forwarded-for") {
                    let trimmed = trim_ows(val);
                    if !trimmed.is_empty() {
                        xff_cap = xff_cap.saturating_add(trimmed.len() + 2);
                    }
                } else if name.eq_ignore_ascii_case("forwarded") {
                    let trimmed = trim_ows(val);
                    if !trimmed.is_empty() {
                        fwd_cap = fwd_cap.saturating_add(trimmed.len() + 2);
                    }
                }
            }
        }
        let mut new_xff = String::with_capacity(xff_cap);
        let mut new_forwarded = String::with_capacity(fwd_cap);
        let mut cleaned: Vec<(Cow<'a, str>, Cow<'a, str>)> = Vec::with_capacity(incoming.len() + 2);

        for (name, val) in incoming {
            if HOP_BY_HOP_HEADERS
                .iter()
                .any(|h| name.eq_ignore_ascii_case(h))
            {
                continue;
            }
            if name.eq_ignore_ascii_case("x-forwarded-for") {
                let trimmed = trim_ows(val);
                if peer_trusted && !trimmed.is_empty() {
                    if !new_xff.is_empty() {
                        new_xff.push_str(", ");
                    }
                    new_xff.push_str(trimmed);
                }
                continue;
            }
            if name.eq_ignore_ascii_case("forwarded") {
                let trimmed = trim_ows(val);
                if peer_trusted && !trimmed.is_empty() {
                    if !new_forwarded.is_empty() {
                        new_forwarded.push_str(", ");
                    }
                    new_forwarded.push_str(trimmed);
                }
                continue;
            }
            cleaned.push((Cow::Borrowed(name.as_str()), Cow::Borrowed(val.as_str())));
        }

        if !new_xff.is_empty() {
            new_xff.push_str(", ");
        }
        let _ = write!(&mut new_xff, "{peer_ip}");
        if !new_forwarded.is_empty() {
            new_forwarded.push_str(", ");
        }
        let _ = write!(&mut new_forwarded, "for={peer_ip}");
        cleaned.push((Cow::Borrowed("X-Forwarded-For"), Cow::Owned(new_xff)));
        cleaned.push((Cow::Borrowed("Forwarded"), Cow::Owned(new_forwarded)));
        Ok(cleaned)
    }
}

/// حالة خادم خلفي في موازن الأحمال.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendState {
    Healthy,
    Draining,
    Ejected,
}

/// عقدة خادم خلفي داخل موازن أحمال طبقة 7 بحقول خاصة تمنع تجاوز إعادة بناء حلقة التجزئة.
///
/// ```compile_fail,E0616
/// use level_20_network_edge::http_edge::{BackendNode, BackendState};
///
/// let mut node = BackendNode::healthy("app-1");
/// // ❌ خطأ ترجمة E0616: الحقل state خاص لمنع تعديل الحالة خارج L7LoadBalancer
/// node.state = BackendState::Ejected;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendNode {
    id: Arc<str>,
    state: BackendState,
    inflight: u32,
    consecutive_failures: u32,
}

impl BackendNode {
    pub fn healthy(id: impl Into<String>) -> Self {
        Self::healthy_with_inflight(id, 0)
    }

    pub fn healthy_with_inflight(id: impl Into<String>, inflight: u32) -> Self {
        Self {
            id: Arc::from(id.into()),
            state: BackendState::Healthy,
            inflight,
            consecutive_failures: 0,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub const fn state(&self) -> BackendState {
        self.state
    }

    pub const fn inflight(&self) -> u32 {
        self.inflight
    }

    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }
}

/// موازن أحمال طبقة 7 يدعم `Power of Two Choices (P2C)` والتجزئة المتسقة (`Consistent Hash Ring`)
/// وطرد الشواذ (`Outlier Ejection`) والتصريف الهادئ (`Graceful Draining`).
#[derive(Debug, Clone)]
pub struct L7LoadBalancer {
    backends: Vec<BackendNode>,
    id_to_idx: HashMap<Arc<str>, usize>,
    healthy_indices: Vec<usize>,
    healthy_pos: Vec<Option<usize>>,
    outlier_threshold: u32,
    virtual_nodes: u32,
    ring: BTreeMap<u64, usize>,
}

impl L7LoadBalancer {
    pub fn new(backends: Vec<BackendNode>, outlier_threshold: u32, virtual_nodes: u32) -> Self {
        let mut seen = HashSet::with_capacity(backends.len());
        let unique: Vec<_> = backends
            .into_iter()
            .filter(|node| seen.insert(Arc::clone(&node.id)))
            .collect();
        Self::from_unique_backends(unique, outlier_threshold, virtual_nodes)
    }

    pub fn try_new(
        backends: Vec<BackendNode>,
        outlier_threshold: u32,
        virtual_nodes: u32,
    ) -> Result<Self, HttpEdgeError> {
        let mut seen = HashSet::with_capacity(backends.len());
        for (backend_index, node) in backends.iter().enumerate() {
            if !seen.insert(Arc::clone(&node.id)) {
                return Err(HttpEdgeError::DuplicateBackendId { backend_index });
            }
        }
        Ok(Self::from_unique_backends(
            backends,
            outlier_threshold,
            virtual_nodes,
        ))
    }

    fn from_unique_backends(
        backends: Vec<BackendNode>,
        outlier_threshold: u32,
        virtual_nodes: u32,
    ) -> Self {
        let mut id_to_idx = HashMap::with_capacity(backends.len());
        let mut healthy_indices = Vec::with_capacity(backends.len());
        let mut healthy_pos = vec![None; backends.len()];
        for (idx, node) in backends.iter().enumerate() {
            id_to_idx.insert(Arc::clone(&node.id), idx);
            if node.state == BackendState::Healthy {
                healthy_pos[idx] = Some(healthy_indices.len());
                healthy_indices.push(idx);
            }
        }
        let mut lb = Self {
            backends,
            id_to_idx,
            healthy_indices,
            healthy_pos,
            outlier_threshold: outlier_threshold.max(1),
            virtual_nodes: virtual_nodes.max(1),
            ring: BTreeMap::new(),
        };
        for idx in 0..lb.backends.len() {
            if lb.healthy_pos[idx].is_some() {
                lb.insert_backend_into_ring(idx);
            }
        }
        lb
    }

    fn hash_key(label: &str, replica: u32) -> u64 {
        let mut h = Sha256::new();
        h.update(b"level20-consistent-ring-v1:");
        h.update(label.as_bytes());
        h.update(b"#");
        h.update(replica.to_be_bytes());
        let digest = h.finalize();
        u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    }

    fn insert_backend_into_ring(&mut self, idx: usize) {
        let id = &self.backends[idx].id;
        for v in 0..self.virtual_nodes {
            self.ring.insert(Self::hash_key(id, v), idx);
        }
    }

    fn remove_backend_from_ring(&mut self, idx: usize) {
        let id = &self.backends[idx].id;
        for v in 0..self.virtual_nodes {
            let key = Self::hash_key(id, v);
            if let btree_map::Entry::Occupied(entry) = self.ring.entry(key)
                && *entry.get() == idx
            {
                entry.remove();
            }
        }
    }

    fn add_to_healthy(&mut self, idx: usize) {
        if self.healthy_pos[idx].is_none() {
            let pos = self.healthy_indices.len();
            self.healthy_indices.push(idx);
            self.healthy_pos[idx] = Some(pos);
            self.insert_backend_into_ring(idx);
        }
    }

    fn remove_from_healthy(&mut self, idx: usize) {
        if let Some(pos) = self.healthy_pos[idx].take() {
            let removed_idx = self.healthy_indices.swap_remove(pos);
            debug_assert_eq!(removed_idx, idx);
            if let Some(&moved_idx) = self.healthy_indices.get(pos) {
                self.healthy_pos[moved_idx] = Some(pos);
            }
            self.remove_backend_from_ring(idx);
        }
    }

    /// يضع عقدة في حالة تصريف هادئ (`Draining`): لا تستقبل طلبات جديدة بينما تُكمل الجارية.
    pub fn start_drain(&mut self, backend_id: &str) -> bool {
        let Some(&idx) = self.id_to_idx.get(backend_id) else {
            return false;
        };
        self.backends[idx].state = BackendState::Draining;
        self.remove_from_healthy(idx);
        true
    }

    /// يسجل فشل طلب للخلفية ويطردها تلقائيًا عند بلوغ عتبة الشواذ (`Outlier Ejection`).
    pub fn record_failure(&mut self, backend_id: &str) -> bool {
        let Some(&idx) = self.id_to_idx.get(backend_id) else {
            return false;
        };
        let node = &mut self.backends[idx];
        node.consecutive_failures = node.consecutive_failures.saturating_add(1);
        if node.consecutive_failures >= self.outlier_threshold {
            node.state = BackendState::Ejected;
            self.remove_from_healthy(idx);
            return true;
        }
        false
    }

    /// يعيد عقدة مطرودة إلى الخدمة بعد نجاح فحص الصحة النشط.
    pub fn mark_healthy(&mut self, backend_id: &str) {
        let Some(&idx) = self.id_to_idx.get(backend_id) else {
            return;
        };
        let node = &mut self.backends[idx];
        node.state = BackendState::Healthy;
        node.consecutive_failures = 0;
        self.add_to_healthy(idx);
    }

    /// يحدّث عدّاد الطلبات الجارية لعقدة عبر موازن الأحمال دون تعريض الحقول الداخلية.
    pub fn set_inflight(&mut self, backend_id: &str, inflight: u32) -> bool {
        let Some(&idx) = self.id_to_idx.get(backend_id) else {
            return false;
        };
        self.backends[idx].inflight = inflight;
        true
    }

    /// يزيد عدّاد الطلبات الجارية لعقدة بمقدار واحد بأمان ضد الفيضان.
    pub fn increment_inflight(&mut self, backend_id: &str) -> bool {
        let Some(&idx) = self.id_to_idx.get(backend_id) else {
            return false;
        };
        self.backends[idx].inflight = self.backends[idx].inflight.saturating_add(1);
        true
    }

    /// ينقص عدّاد الطلبات الجارية لعقدة بمقدار واحد بأمان ضد الطفح السفلي.
    pub fn decrement_inflight(&mut self, backend_id: &str) -> bool {
        let Some(&idx) = self.id_to_idx.get(backend_id) else {
            return false;
        };
        self.backends[idx].inflight = self.backends[idx].inflight.saturating_sub(1);
        true
    }

    /// يختار خادمًا سليمًا عبر حلقة التجزئة المتسقة (`Consistent Hash Ring`) لثبات الذاكرة المؤقتة.
    pub fn select_consistent(&self, routing_key: &str) -> Result<&BackendNode, HttpEdgeError> {
        if self.ring.is_empty() {
            return Err(HttpEdgeError::NoHealthyBackend);
        }
        let target = Self::hash_key(routing_key, 0);
        let idx = self
            .ring
            .range(target..)
            .next()
            .or_else(|| self.ring.iter().next())
            .map(|(_, &i)| i)
            .ok_or(HttpEdgeError::NoHealthyBackend)?;
        Ok(&self.backends[idx])
    }

    /// يختار خادمًا سليمًا بأسلوب «قوة خيارين» (`Power of Two Choices — P2C`):
    /// يختار مرشحين سليمين بحتمية من `seed` ويعيد الأقل انشغالًا (`inflight`).
    pub fn select_p2c(&self, seed: u64) -> Result<&BackendNode, HttpEdgeError> {
        let healthy_count = self.healthy_indices.len();
        if healthy_count == 0 {
            return Err(HttpEdgeError::NoHealthyBackend);
        }
        let pick_a = (seed as usize) % healthy_count;
        let pick_b = if healthy_count == 1 {
            0
        } else {
            let mixed = seed.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
            let mut b = (mixed as usize) % healthy_count;
            if b == pick_a {
                b = (b + 1) % healthy_count;
            }
            b
        };
        let a = &self.backends[self.healthy_indices[pick_a]];
        let b = &self.backends[self.healthy_indices[pick_b]];
        if a.inflight <= b.inflight {
            Ok(a)
        } else {
            Ok(b)
        }
    }
}
