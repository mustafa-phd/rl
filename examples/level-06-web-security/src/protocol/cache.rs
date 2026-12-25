//! تطبيع مفتاح الذاكرة المخبأة وسياسة `Cache-Control`/`Vary` ضد تسميم وخداع الكاش.

use authority_primitives::{AuthorityHost, HostHeader, ValidatedAuthority};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::Write as _;
use thiserror::Error;
use token_primitives::hex_digit_value;

use super::encoding::strict_percent_decode_once;
use super::smuggling::is_valid_http_token_byte;

/// السقف الافتراضي لطول مسار الطلب بالبايتات قبل فك الترميز النسبي (4 KiB) لمنع استنزاف الذاكرة.
pub const DEFAULT_MAX_CACHE_PATH_BYTES: usize = 4 * 1024;

/// السقف الافتراضي لطول سلسلة الاستعلام بالبايتات قبل فك الترميز النسبي (16 KiB) لمنع استنزاف الذاكرة.
pub const DEFAULT_MAX_CACHE_QUERY_BYTES: usize = 16 * 1024;

/// السقف الافتراضي لعدد أزواج معاملات الاستعلام المسموح بفحصها في الطلب الواحد.
pub const DEFAULT_MAX_CACHE_QUERY_PAIRS: usize = 1_024;

/// أخطاء سياسة الذاكرة المخبأة (`Web Cache Poisoning` / `Cache Deception`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CacheError {
    #[error("web cache poisoning or cache deception vector rejected")]
    CachePolicyViolation,
}

/// وصف طلب HTTP لبناء مفتاح كاش معياري محصَّن.
#[derive(Debug, Clone, Copy)]
pub struct CacheKeyRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub canonical_host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body_len: usize,
    pub headers: &'a [(&'a str, &'a str)],
}

/// مستوى الثقة بالوكيل العكسي عند تطبيع مفتاح الكاش.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyTrust {
    /// اتصال مباشر من حافة غير موثوقة: تُرفض ترويسات التسميم غير المفهرَسة (`X-Forwarded-*`، `Forwarded`، ...).
    Untrusted,
    /// اتصال عبر وكيل عكسي موثوق: تُقبل ترويسات الوكيل دون إدخالها في مفتاح الكاش المعياري.
    TrustedReverseProxy,
}

/// سياسة تطبيع مفتاح الكاش ومنع التسميم والخداع (بحقول خاصة لمنع تجاوز الفشل المغلق).
///
/// محاولة إنشاء السياسة بحقولها مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use level_06_web_security::protocol::{CacheKeyPolicy, ProxyTrust};
///
/// let _raw = CacheKeyPolicy {
///     allowed_query_params: &["lang"],
///     sensitive_prefixes: &["/account"],
///     proxy_trust: ProxyTrust::TrustedReverseProxy,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheKeyPolicy<'a> {
    /// أسماء معاملات الاستعلام المسموح بدخولها في مفتاح الكاش فقط.
    allowed_query_params: &'a [&'a str],
    /// بادئات المسارات الحساسة/المصادَق عليها التي يُمنع خلطها بامتدادات ثابتة (Cache Deception).
    sensitive_prefixes: &'a [&'a str],
    /// مستوى الثقة بالوكيل العكسي: عند [`ProxyTrust::Untrusted`] تُرفض ترويسات التسميم غير المفهرَسة.
    proxy_trust: ProxyTrust,
}

impl<'a> CacheKeyPolicy<'a> {
    /// ينشئ سياسة كاش بفشل مغلق لحافة غير موثوقة ([`ProxyTrust::Untrusted`]).
    #[inline]
    pub const fn untrusted_edge(
        allowed_query_params: &'a [&'a str],
        sensitive_prefixes: &'a [&'a str],
    ) -> Self {
        Self {
            allowed_query_params,
            sensitive_prefixes,
            proxy_trust: ProxyTrust::Untrusted,
        }
    }

    /// يضبط مستوى الثقة بالوكيل العكسي صراحةً عبر [`ProxyTrust`].
    #[inline]
    pub const fn with_proxy_trust(mut self, proxy_trust: ProxyTrust) -> Self {
        self.proxy_trust = proxy_trust;
        self
    }

    /// يعيد قائمة معاملات الاستعلام المسموح بها للقراءة فقط.
    #[inline]
    pub const fn allowed_query_params(&self) -> &'a [&'a str] {
        self.allowed_query_params
    }

    /// يعيد قائمة بادئات المسارات الحساسة للقراءة فقط.
    #[inline]
    pub const fn sensitive_prefixes(&self) -> &'a [&'a str] {
        self.sensitive_prefixes
    }

    /// يعيد مستوى الثقة بالوكيل العكسي للقراءة فقط.
    #[inline]
    pub const fn proxy_trust(&self) -> ProxyTrust {
        self.proxy_trust
    }
}

const UNKEYED_POISON_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-scheme",
    "x-host",
    "x-http-method-override",
    "x-method-override",
];

const STATIC_DECEPTION_EXTENSIONS: &[&str] = &[
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map",
];

const INLINE_QUERY_PARAM_CAP: usize = 8;

type QueryParam<'a> = (Cow<'a, str>, Cow<'a, str>);

/// مخزن مؤقت هجين لمعاملات الاستعلام المسموح بها: يخزّن حتى 8 معاملات على المكدس بصفر تخصيص
/// كومة ثم ينسكب تلقائيًا إلى `Vec` عند تجاوز السعة.
struct InlineQueryParams<'a> {
    inline: [Option<QueryParam<'a>>; INLINE_QUERY_PARAM_CAP],
    inline_len: usize,
    heap: Vec<QueryParam<'a>>,
}

impl<'a> InlineQueryParams<'a> {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [const { None }; INLINE_QUERY_PARAM_CAP],
            inline_len: 0,
            heap: Vec::new(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.heap.is_empty() && self.inline_len == 0
    }

    fn push(
        &mut self,
        key: Cow<'a, str>,
        value: Cow<'a, str>,
        max_allowed: usize,
    ) -> Result<(), CacheError> {
        if self.heap.is_empty() {
            if self.inline_len >= max_allowed {
                return Err(CacheError::CachePolicyViolation);
            }
            if self.inline_len < INLINE_QUERY_PARAM_CAP {
                self.inline[self.inline_len] = Some((key, value));
                self.inline_len += 1;
                return Ok(());
            }
            self.heap
                .reserve(max_allowed.min(INLINE_QUERY_PARAM_CAP + 4));
            for slot in &mut self.inline[..self.inline_len] {
                if let Some(entry) = slot.take() {
                    self.heap.push(entry);
                }
            }
            self.inline_len = 0;
            self.heap.push((key, value));
            Ok(())
        } else {
            if self.heap.len() >= max_allowed {
                return Err(CacheError::CachePolicyViolation);
            }
            self.heap.push((key, value));
            Ok(())
        }
    }

    fn sort_and_reject_duplicates(&mut self) -> Result<(), CacheError> {
        if !self.heap.is_empty() {
            self.heap.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
            if self.heap.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(CacheError::CachePolicyViolation);
            }
        } else if self.inline_len > 1 {
            let active = &mut self.inline[..self.inline_len];
            active.sort_unstable_by(|a, b| {
                let ak = a.as_ref().map(|(k, _)| k.as_ref());
                let bk = b.as_ref().map(|(k, _)| k.as_ref());
                ak.cmp(&bk)
            });
            if active.windows(2).any(|w| {
                w[0].as_ref().map(|(k, _)| k.as_ref()) == w[1].as_ref().map(|(k, _)| k.as_ref())
            }) {
                return Err(CacheError::CachePolicyViolation);
            }
        }
        Ok(())
    }

    fn iter(&self) -> InlineQueryParamsIter<'_, 'a> {
        if !self.heap.is_empty() {
            InlineQueryParamsIter::Heap(self.heap.iter())
        } else {
            InlineQueryParamsIter::Inline(self.inline[..self.inline_len].iter())
        }
    }
}

enum InlineQueryParamsIter<'b, 'a> {
    Inline(std::slice::Iter<'b, Option<QueryParam<'a>>>),
    Heap(std::slice::Iter<'b, QueryParam<'a>>),
}

impl<'b, 'a> Iterator for InlineQueryParamsIter<'b, 'a> {
    type Item = (&'b str, &'b str);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Inline(it) => it.next()?.as_ref().map(|(k, v)| (k.as_ref(), v.as_ref())),
            Self::Heap(it) => it.next().map(|(k, v)| (k.as_ref(), v.as_ref())),
        }
    }
}

fn percent_encoded_query_component_len(input: &str) -> usize {
    input
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                1
            } else {
                3
            }
        })
        .sum()
}

fn push_percent_encoded_query_component(out: &mut String, input: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

fn ends_with_ascii_ignore_case(s: &str, suffix: &str) -> bool {
    let sb = s.as_bytes();
    let suf = suffix.as_bytes();
    sb.len() >= suf.len() && sb[sb.len() - suf.len()..].eq_ignore_ascii_case(suf)
}

struct ValidatedCacheHead<'a> {
    method_upper: &'static str,
    scheme_lower: &'static str,
    default_port: u16,
    host: ValidatedAuthority<'a, HostHeader>,
}

/// المرحلة 1: التحقق من الطريقة (`GET`/`HEAD` فقط)، رفض Fat GET/HEAD، المخطط، المضيف، والترويسات غير المفهرَسة.
fn validate_cache_request_head<'a>(
    req: &'a CacheKeyRequest<'a>,
    policy: &CacheKeyPolicy<'_>,
) -> Result<ValidatedCacheHead<'a>, CacheError> {
    let method_upper = if req.method.eq_ignore_ascii_case("GET") {
        "GET"
    } else if req.method.eq_ignore_ascii_case("HEAD") {
        "HEAD"
    } else {
        return Err(CacheError::CachePolicyViolation);
    };
    if req.body_len > 0 {
        // رفض Fat GET/HEAD
        return Err(CacheError::CachePolicyViolation);
    }

    let (scheme_lower, default_port) = if req.scheme.eq_ignore_ascii_case("https") {
        ("https", 443u16)
    } else if req.scheme.eq_ignore_ascii_case("http") {
        ("http", 80u16)
    } else {
        return Err(CacheError::CachePolicyViolation);
    };
    let Ok(host) = ValidatedAuthority::<HostHeader>::parse(req.canonical_host) else {
        return Err(CacheError::CachePolicyViolation);
    };

    match policy.proxy_trust {
        ProxyTrust::Untrusted => {
            for &(hdr, _) in req.headers {
                if UNKEYED_POISON_HEADERS
                    .iter()
                    .any(|unkeyed| hdr.eq_ignore_ascii_case(unkeyed))
                {
                    return Err(CacheError::CachePolicyViolation);
                }
            }
        }
        ProxyTrust::TrustedReverseProxy => {}
    }

    Ok(ValidatedCacheHead {
        method_upper,
        scheme_lower,
        default_port,
        host,
    })
}

#[inline]
fn is_forbidden_cache_path_byte(b: u8) -> bool {
    b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'#' | b'?' | b';')
}

#[inline]
fn is_dot_segment(seg: &[u8]) -> bool {
    seg == b"." || seg == b".."
}

/// المرحلة 2: فحص المسار الخام وفك الترميز النسبي أحادي الطبقة في مسحة واحدة مع حفظ `%2F` داخل المقاطع.
fn canonicalize_cache_path(raw_path: &str) -> Result<(Cow<'_, str>, Cow<'_, str>), CacheError> {
    let bytes = raw_path.as_bytes();
    if bytes.len() > DEFAULT_MAX_CACHE_PATH_BYTES || bytes.first() != Some(&b'/') {
        return Err(CacheError::CachePolicyViolation);
    }

    let mut prev_slash = true;
    let mut seg_start = 1usize;
    let mut first_pct_seg_start: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate().skip(1) {
        if is_forbidden_cache_path_byte(b) {
            return Err(CacheError::CachePolicyViolation);
        }
        if b == b'/' {
            if prev_slash || is_dot_segment(&bytes[seg_start..i]) {
                return Err(CacheError::CachePolicyViolation);
            }
            prev_slash = true;
            seg_start = i + 1;
        } else if b == b'%' {
            first_pct_seg_start = Some(seg_start);
            break;
        } else {
            prev_slash = false;
        }
    }

    let Some(first_seg_start) = first_pct_seg_start else {
        if is_dot_segment(&bytes[seg_start..]) {
            return Err(CacheError::CachePolicyViolation);
        }
        return Ok((Cow::Borrowed(raw_path), Cow::Borrowed(raw_path)));
    };

    let mut decoded = Vec::with_capacity(bytes.len());
    decoded.extend_from_slice(&bytes[..first_seg_start]);
    let mut canonical: Option<Vec<u8>> = None;

    let mut i = first_seg_start;
    let mut decoded_seg_start = decoded.len();
    let mut decoded_sub_start = decoded.len();
    let mut seg_has_encoded_slash = false;
    let mut prev_was_slash = first_seg_start > 0 && bytes[first_seg_start - 1] == b'/';

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' {
            if prev_was_slash
                || is_dot_segment(&decoded[decoded_sub_start..])
                || is_dot_segment(&decoded[decoded_seg_start..])
            {
                return Err(CacheError::CachePolicyViolation);
            }
            if seg_has_encoded_slash {
                let canon = canonical.get_or_insert_with(|| {
                    let mut buf = Vec::with_capacity(bytes.len());
                    buf.extend_from_slice(&decoded[..decoded_seg_start]);
                    buf
                });
                for &db in &decoded[decoded_seg_start..] {
                    if db == b'/' {
                        canon.extend_from_slice(b"%2F");
                    } else {
                        canon.push(db);
                    }
                }
            } else if let Some(canon) = &mut canonical {
                canon.extend_from_slice(&decoded[decoded_seg_start..]);
            }
            decoded.push(b'/');
            if let Some(canon) = &mut canonical {
                canon.push(b'/');
            }
            decoded_seg_start = decoded.len();
            decoded_sub_start = decoded.len();
            seg_has_encoded_slash = false;
            prev_was_slash = true;
            i += 1;
        } else if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CacheError::CachePolicyViolation);
            }
            let hi = hex_digit_value(bytes[i + 1]).ok_or(CacheError::CachePolicyViolation)?;
            let lo = hex_digit_value(bytes[i + 2]).ok_or(CacheError::CachePolicyViolation)?;
            let dec = (hi << 4) | lo;
            // رفض الترميز النسبي متعدد الطبقات أو أي بايت محظور بعد الفك
            if dec == b'%' || is_forbidden_cache_path_byte(dec) {
                return Err(CacheError::CachePolicyViolation);
            }
            if dec == b'/' {
                if prev_was_slash || is_dot_segment(&decoded[decoded_sub_start..]) {
                    return Err(CacheError::CachePolicyViolation);
                }
                decoded.push(b'/');
                decoded_sub_start = decoded.len();
                seg_has_encoded_slash = true;
                prev_was_slash = true;
            } else {
                decoded.push(dec);
                prev_was_slash = false;
            }
            i += 3;
        } else {
            if is_forbidden_cache_path_byte(b) {
                return Err(CacheError::CachePolicyViolation);
            }
            decoded.push(b);
            prev_was_slash = false;
            i += 1;
        }
    }

    if is_dot_segment(&decoded[decoded_sub_start..])
        || is_dot_segment(&decoded[decoded_seg_start..])
    {
        return Err(CacheError::CachePolicyViolation);
    }
    if seg_has_encoded_slash {
        let canon = canonical.get_or_insert_with(|| {
            let mut buf = Vec::with_capacity(bytes.len());
            buf.extend_from_slice(&decoded[..decoded_seg_start]);
            buf
        });
        for &db in &decoded[decoded_seg_start..] {
            if db == b'/' {
                canon.extend_from_slice(b"%2F");
            } else {
                canon.push(db);
            }
        }
    } else if let Some(canon) = &mut canonical {
        canon.extend_from_slice(&decoded[decoded_seg_start..]);
    }

    let decoded_str = String::from_utf8(decoded).map_err(|_| CacheError::CachePolicyViolation)?;
    match canonical {
        Some(canon_bytes) => {
            let canon_str =
                String::from_utf8(canon_bytes).map_err(|_| CacheError::CachePolicyViolation)?;
            Ok((Cow::Owned(decoded_str), Cow::Owned(canon_str)))
        }
        None => Ok((Cow::Owned(decoded_str), Cow::Borrowed(""))),
    }
}

/// المرحلة 3: منع خداع الكاش (Web Cache Deception) برفض الامتدادات الثابتة أو `;` تحت بادئات حساسة.
fn reject_cache_deception(
    decoded_path: &str,
    sensitive_prefixes: &[&str],
) -> Result<(), CacheError> {
    let trimmed_path = decoded_path.trim_end_matches(|c: char| c == '/' || c.is_whitespace());

    for prefix in sensitive_prefixes {
        if prefix.is_empty() {
            continue;
        }
        let prefix_trimmed = prefix.trim_end_matches('/');
        let matches_prefix = if prefix_trimmed.is_empty() {
            decoded_path.starts_with('/')
        } else {
            trimmed_path.eq_ignore_ascii_case(prefix_trimmed)
                || (trimmed_path.len() > prefix_trimmed.len()
                    && trimmed_path.as_bytes()[..prefix_trimmed.len()]
                        .eq_ignore_ascii_case(prefix_trimmed.as_bytes())
                    && matches!(
                        trimmed_path.as_bytes()[prefix_trimmed.len()],
                        b'/' | b'.' | b';'
                    ))
        };
        if matches_prefix
            && (decoded_path.contains(';')
                || STATIC_DECEPTION_EXTENSIONS.iter().any(|ext| {
                    ends_with_ascii_ignore_case(decoded_path, ext)
                        || ends_with_ascii_ignore_case(trimmed_path, ext)
                }))
        {
            return Err(CacheError::CachePolicyViolation);
        }
    }
    Ok(())
}

/// المرحلة 4: رفض Parameter Cloaking، فك ترميز معاملات الاستعلام، فلترة قائمة السماح، وترتيب/رفض HPP.
fn collect_canonical_query_params<'a>(
    query: Option<&'a str>,
    policy: &CacheKeyPolicy<'_>,
) -> Result<InlineQueryParams<'a>, CacheError> {
    let mut canonical_params = InlineQueryParams::new();
    if let Some(q) = query {
        // سقف ما قبل التحليل لطول سلسلة الاستعلام ومنع Parameter Cloaking عبر `;` أو `#` وأحرف التحكم
        if q.len() > DEFAULT_MAX_CACHE_QUERY_BYTES
            || q.contains(';')
            || q.contains('#')
            || q.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(CacheError::CachePolicyViolation);
        }
        const ALLOWED_SET_THRESHOLD: usize = 16;
        let mut allowed_set: Option<HashSet<&str>> = None;
        let mut seen_pairs = 0usize;
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            seen_pairs += 1;
            if seen_pairs > DEFAULT_MAX_CACHE_QUERY_PAIRS {
                return Err(CacheError::CachePolicyViolation);
            }
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let (decoded_k, k_changed) =
                strict_percent_decode_once(raw_k).ok_or(CacheError::CachePolicyViolation)?;
            let (decoded_v, v_changed) =
                strict_percent_decode_once(raw_v).ok_or(CacheError::CachePolicyViolation)?;
            if (k_changed && decoded_k.as_bytes().contains(&b'%'))
                || (v_changed && decoded_v.as_bytes().contains(&b'%'))
            {
                return Err(CacheError::CachePolicyViolation);
            }
            if decoded_k.contains(';')
                || decoded_v.contains(';')
                || decoded_k.contains('#')
                || decoded_v.contains('#')
                || decoded_k.bytes().any(|b| b < 0x20 || b == 0x7f)
                || decoded_v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(CacheError::CachePolicyViolation);
            }
            let is_allowed = if policy.allowed_query_params.len() > ALLOWED_SET_THRESHOLD
                && seen_pairs > ALLOWED_SET_THRESHOLD
            {
                allowed_set
                    .get_or_insert_with(|| policy.allowed_query_params.iter().copied().collect())
                    .contains(decoded_k.as_ref())
            } else {
                policy.allowed_query_params.contains(&decoded_k.as_ref())
            };
            if is_allowed {
                canonical_params.push(decoded_k, decoded_v, policy.allowed_query_params.len())?;
            }
        }
    }
    // ترتيب المعاملات ورفض تكرار نفس المفتاح بعد فك الترميز (HTTP Parameter Pollution)
    canonical_params.sort_and_reject_duplicates()?;
    Ok(canonical_params)
}

/// المرحلة 5: تطبيع المضيف والمنفذ وتجميع مفتاح الكاش القياسي بتخصيص مسبق دقيق.
fn format_canonical_cache_key(
    head: &ValidatedCacheHead<'_>,
    canonical_path_str: &str,
    canonical_params: &InlineQueryParams<'_>,
) -> String {
    let query_len = if canonical_params.is_empty() {
        0
    } else {
        1 + canonical_params
            .iter()
            .enumerate()
            .map(|(idx, (k, v))| {
                usize::from(idx > 0)
                    + percent_encoded_query_component_len(k)
                    + 1
                    + percent_encoded_query_component_len(v)
            })
            .sum::<usize>()
    };
    let canonical_port = head
        .host
        .explicit_port()
        .filter(|&port| port != head.default_port);
    let host_capacity = match head.host.host() {
        AuthorityHost::DnsName(name) => name.len(),
        // Canonical dotted-quad IPv4 literal ("255.255.255.255") fits within 15 bytes
        AuthorityHost::Ipv4(_) => 15,
        // RFC 5952 bracketed IPv6 literal fits within 47 bytes (including IPv4-mapped form)
        AuthorityHost::Ipv6(_) => 47,
    };
    let port_capacity = canonical_port.map_or(0, |port| {
        1 + if port >= 10_000 {
            5
        } else if port >= 1_000 {
            4
        } else if port >= 100 {
            3
        } else if port >= 10 {
            2
        } else {
            1
        }
    });
    let total_len = head.method_upper.len()
        + 1
        + head.scheme_lower.len()
        + 3
        + host_capacity
        + port_capacity
        + canonical_path_str.len()
        + query_len;

    let mut out = String::with_capacity(total_len);
    out.push_str(head.method_upper);
    out.push(' ');
    out.push_str(head.scheme_lower);
    out.push_str("://");
    match head.host.host() {
        AuthorityHost::DnsName(name) => {
            for ch in name.chars() {
                out.push(ch.to_ascii_lowercase());
            }
        }
        AuthorityHost::Ipv4(addr) => {
            let _ = write!(out, "{addr}");
        }
        AuthorityHost::Ipv6(addr) => {
            let _ = write!(out, "[{addr}]");
        }
    }
    if let Some(port) = canonical_port {
        let _ = write!(out, ":{port}");
    }
    out.push_str(canonical_path_str);

    if !canonical_params.is_empty() {
        out.push('?');
        for (idx, (k, v)) in canonical_params.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            push_percent_encoded_query_component(&mut out, k);
            out.push('=');
            push_percent_encoded_query_component(&mut out, v);
        }
    }

    out
}

/// يبني مفتاح كاش معياريًا وآمنًا ضد **Cache Poisoning** و **Cache Deception**:
/// 1. يقيّد الكاش بالطرق القابلة للتخزين المؤقت (`GET` و `HEAD` فقط) ويرفض الطرق الأخرى و **Fat GET/HEAD**.
/// 2. يرفض الترويسات غير المفهرَسة (`X-Forwarded-Host`, `X-Original-URL`, `X-Forwarded-Scheme`) من عملاء غير موثوقين.
/// 3. يرفض **Path Confusion / Cache Deception** (مثل `/account/settings/nonexistent.css` أو `.css%20` أو `;v=1.js` أو `%2f` على المسارات الحساسة).
/// 4. يرفض **Parameter Cloaking** (`;` داخل الاستعلام مثل `?utm=1;callback=evil`) ويفلتر ويرتّب معاملات السماح فقط.
pub fn canonicalize_cache_key(
    req: &CacheKeyRequest<'_>,
    policy: &CacheKeyPolicy<'_>,
) -> Result<String, CacheError> {
    let head = validate_cache_request_head(req, policy)?;
    let (decoded_path, canonical_path) = canonicalize_cache_path(req.path)?;
    let canonical_path_str: &str = if canonical_path.is_empty() {
        &decoded_path
    } else {
        &canonical_path
    };
    reject_cache_deception(&decoded_path, policy.sensitive_prefixes)?;
    let canonical_params = collect_canonical_query_params(req.query, policy)?;
    Ok(format_canonical_cache_key(
        &head,
        canonical_path_str,
        &canonical_params,
    ))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CacheControlFlags {
    has_any_directive: bool,
    has_unqualified_no_store: bool,
    has_unqualified_private: bool,
    has_qualified_no_store_or_private: bool,
    has_public_or_max_age: bool,
}

fn is_http_ows(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t'))
}

fn is_forbidden_cache_control_ctl(b: u8) -> bool {
    (b <= 0x1F && b != b'\t') || b == 0x7F
}

/// يتحقق بشكل متدفق دون تخصيص من قيمة ترويسة `Cache-Control` وفق قواعد RFC 9111 Section 5.2:
/// `cache-directive = token [ "=" ( token / quoted-string ) ]`
/// مع تتبّع حدود السلاسل المقتبسة (`quoted-string`) وأزواج الهروب (`quoted-pair`)
/// ورفض بايتات التحكم والرموز غير الصالحة.
fn parse_cache_control(raw: &str) -> Result<CacheControlFlags, CacheError> {
    let bytes = raw.as_bytes();
    if bytes.iter().any(|&b| is_forbidden_cache_control_ctl(b)) {
        return Err(CacheError::CachePolicyViolation);
    }

    let mut flags = CacheControlFlags::default();
    let mut i = 0;

    while i < bytes.len() && is_http_ows(bytes[i]) {
        i += 1;
    }

    if i == bytes.len() {
        return Ok(flags);
    }

    loop {
        let name_start = i;
        while i < bytes.len() && is_valid_http_token_byte(bytes[i]) {
            i += 1;
        }
        if i == name_start {
            return Err(CacheError::CachePolicyViolation);
        }
        let name = &raw[name_start..i];

        let has_value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            if i == bytes.len() {
                return Err(CacheError::CachePolicyViolation);
            }

            if bytes[i] == b'"' {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                return Err(CacheError::CachePolicyViolation);
                            }
                            i += 1;
                        }
                        b'"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return Err(CacheError::CachePolicyViolation);
                }
            } else {
                let val_start = i;
                while i < bytes.len() && is_valid_http_token_byte(bytes[i]) {
                    i += 1;
                }
                if i == val_start {
                    return Err(CacheError::CachePolicyViolation);
                }
            }
            true
        } else {
            false
        };

        flags.has_any_directive = true;
        if name.eq_ignore_ascii_case("no-store") {
            if has_value {
                flags.has_qualified_no_store_or_private = true;
            } else {
                flags.has_unqualified_no_store = true;
            }
        } else if name.eq_ignore_ascii_case("private") {
            if has_value {
                flags.has_qualified_no_store_or_private = true;
            } else {
                flags.has_unqualified_private = true;
            }
        } else if name.eq_ignore_ascii_case("public")
            || name.eq_ignore_ascii_case("s-maxage")
            || name.eq_ignore_ascii_case("max-age")
        {
            flags.has_public_or_max_age = true;
        }

        while i < bytes.len() && is_http_ows(bytes[i]) {
            i += 1;
        }

        if i == bytes.len() {
            break;
        }

        if bytes[i] == b',' {
            i += 1;
            while i < bytes.len() && is_http_ows(bytes[i]) {
                i += 1;
            }
            if i == bytes.len() {
                return Err(CacheError::CachePolicyViolation);
            }
        } else {
            return Err(CacheError::CachePolicyViolation);
        }
    }

    Ok(flags)
}

/// يتحقق دون تخصيص من صياغة ترويسة `Vary` وفق قواعد RFC 9110 Section 12.5.5:
/// `Vary = #( "*" / field-name )`
/// مع رفض بايتات التحكم والعناصر الفارغة ورموز التوكن غير الصالحة وفق RFC 9110 Section 5.6.2.
/// يعيد `Ok(true)` إذا تضمّنت الترويسة الرمز الشامل `*`.
fn validate_vary_syntax(raw: &str) -> Result<bool, CacheError> {
    if raw.bytes().any(is_forbidden_cache_control_ctl) {
        return Err(CacheError::CachePolicyViolation);
    }

    let mut has_wildcard = false;
    for segment in raw.split(',') {
        let trimmed = trim_http_ows(segment);
        if trimmed.is_empty() {
            return Err(CacheError::CachePolicyViolation);
        }

        if trimmed == "*" {
            has_wildcard = true;
        } else if !trimmed.bytes().all(is_valid_http_token_byte) {
            return Err(CacheError::CachePolicyViolation);
        }
    }

    Ok(has_wildcard)
}

/// مستوى خصوصية الاستجابة عند حدّ التحقق من ترويسات الكاش (`Cache-Control` و`Vary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CacheVisibility {
    /// استجابة مصادَق عليها: تتطلب `no-store` و`private` غير مقيّدَين وتمنع `public`/`max-age`.
    Authenticated,
    /// استجابة عامة قابلة للتخزين: تتطلب تغطية كل الترويسات المؤثّرة في `Vary` (أو `Vary: *`).
    Public,
}

/// يتحقق من سياسة ترويسات استجابة الكاش (`Cache-Control` و `Vary`) وفق [`CacheVisibility`]:
/// - للاستجابات المصادَق عليها ([`CacheVisibility::Authenticated`]): يُلزم وجود `no-store` و `private`
///   غير مقيّدين بقيمة معًا ويرفض `public` و `s-maxage` و `max-age`.
/// - للاستجابات العامة القابلة للتخزين المؤقت ([`CacheVisibility::Public`]): يُلزم إدراج كل ترويسة مؤثّرة
///   في الاستجابة داخل `Vary`، أو استخدام `Vary: *` الذي يستوفي جميع الترويسات المؤثّرة وفق RFC 9110 Section 12.5.5 و RFC 9111 Section 4.1.
pub fn validate_cache_response_headers(
    visibility: CacheVisibility,
    cache_control: Option<&str>,
    vary: Option<&str>,
    influencing_headers: &[&str],
) -> Result<(), CacheError> {
    let cc_flags = match cache_control {
        Some(raw) => parse_cache_control(raw)?,
        None => CacheControlFlags::default(),
    };
    let vary_has_wildcard = match vary {
        Some(raw) => validate_vary_syntax(raw)?,
        None => false,
    };

    if visibility == CacheVisibility::Authenticated {
        if !cc_flags.has_any_directive
            || cc_flags.has_qualified_no_store_or_private
            || cc_flags.has_public_or_max_age
            || !cc_flags.has_unqualified_no_store
            || !cc_flags.has_unqualified_private
        {
            return Err(CacheError::CachePolicyViolation);
        }
        return Ok(());
    }

    if !vary_has_wildcard {
        for &hdr in influencing_headers {
            let matched = vary.is_some_and(|raw| {
                raw.split(',')
                    .any(|seg| trim_http_ows(seg).eq_ignore_ascii_case(hdr))
            });
            if !matched {
                return Err(CacheError::CachePolicyViolation);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_cache_key_validates_scheme_and_host_strictly() {
        let policy = CacheKeyPolicy::untrusted_edge(&[], &[]);
        assert_eq!(policy.proxy_trust(), ProxyTrust::Untrusted);
        assert!(policy.allowed_query_params().is_empty());
        assert!(policy.sensitive_prefixes().is_empty());
        let base = CacheKeyRequest {
            method: "GET",
            scheme: "HTTPS",
            canonical_host: "[::1]:8443",
            path: "/items",
            query: None,
            body_len: 0,
            headers: &[],
        };
        assert_eq!(
            canonicalize_cache_key(&base, &policy).unwrap(),
            "GET https://[::1]:8443/items"
        );
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    scheme: "HTTP",
                    canonical_host: "Example.COM:8080",
                    ..base
                },
                &policy
            )
            .unwrap(),
            "GET http://example.com:8080/items"
        );

        for bad_scheme in ["", "ftp", "javascript", "https://", "http ", "file"] {
            assert_eq!(
                canonicalize_cache_key(
                    &CacheKeyRequest {
                        scheme: bad_scheme,
                        ..base
                    },
                    &policy
                ),
                Err(CacheError::CachePolicyViolation),
                "invalid scheme {bad_scheme:?} must be rejected"
            );
        }

        for bad_host in [
            "",
            "example.com/evil",
            "example.com evil.com",
            "example.com\t",
            "user@example.com",
            "example.com:99999",
            "[::1",
        ] {
            assert_eq!(
                canonicalize_cache_key(
                    &CacheKeyRequest {
                        canonical_host: bad_host,
                        ..base
                    },
                    &policy
                ),
                Err(CacheError::CachePolicyViolation),
                "invalid host {bad_host:?} must be rejected"
            );
        }
    }

    #[test]
    fn canonicalize_cache_key_normalizes_ipv6_and_elides_default_ports() {
        let policy = CacheKeyPolicy::untrusted_edge(&[], &[]);
        let base = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "example.com",
            path: "/items",
            query: None,
            body_len: 0,
            headers: &[],
        };

        // Equivalent IPv6 representations and default HTTPS port (:443) collapse to one key
        let ipv6_expanded = canonicalize_cache_key(
            &CacheKeyRequest {
                canonical_host: "[2001:0DB8:0000:0000:0000:0000:0000:0001]:443",
                ..base
            },
            &policy,
        )
        .unwrap();
        let ipv6_short = canonicalize_cache_key(
            &CacheKeyRequest {
                canonical_host: "[2001:db8::01]",
                ..base
            },
            &policy,
        )
        .unwrap();
        assert_eq!(ipv6_expanded, "GET https://[2001:db8::1]/items");
        assert_eq!(ipv6_expanded, ipv6_short);

        // Default ports (443 for https, 80 for http) are elided
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    scheme: "HTTPS",
                    canonical_host: "API.Example.COM:443",
                    ..base
                },
                &policy,
            )
            .unwrap(),
            "GET https://api.example.com/items"
        );
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    scheme: "HTTP",
                    canonical_host: "API.Example.COM:80",
                    ..base
                },
                &policy,
            )
            .unwrap(),
            "GET http://api.example.com/items"
        );

        // Non-default ports remain explicit
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    scheme: "https",
                    canonical_host: "API.Example.COM:8443",
                    ..base
                },
                &policy,
            )
            .unwrap(),
            "GET https://api.example.com:8443/items"
        );
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    scheme: "http",
                    canonical_host: "API.Example.COM:443",
                    ..base
                },
                &policy,
            )
            .unwrap(),
            "GET http://api.example.com:443/items"
        );
    }

    #[test]
    fn canonicalize_cache_key_spills_above_inline_cap_and_rejects_hpp_duplicates() {
        let policy = CacheKeyPolicy::untrusted_edge(
            &["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"],
            &[],
        );
        let base = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "api.example.com",
            path: "/items",
            query: None,
            body_len: 0,
            headers: &[],
        };

        // 10 allowed params spill past the 8-slot inline buffer and sort deterministically.
        let spilled = canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some("j=10&i=9&h=8&g=7&f=6&e=5&d=4&c=3&b=2&a=1&utm=drop"),
                ..base
            },
            &policy,
        )
        .unwrap();
        assert_eq!(
            spilled,
            "GET https://api.example.com/items?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=10"
        );

        // Inline duplicate (including percent-encoded alias `%61` == `a`) is rejected.
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some("b=2&a=1&%61=3"),
                    ..base
                },
                &policy,
            ),
            Err(CacheError::CachePolicyViolation)
        );

        // Spilled duplicate (>8 params) is rejected eagerly before exceeding max_allowed.
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some("j=10&i=9&h=8&g=7&f=6&e=5&d=4&c=3&b=2&a=1&%6a=99"),
                    ..base
                },
                &policy,
            ),
            Err(CacheError::CachePolicyViolation)
        );

        // Flood of repeated allowed params is rejected eagerly on the second occurrence.
        let flood_query = "a=1&".repeat(2_000);
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some(&flood_query),
                    ..base
                },
                &policy,
            ),
            Err(CacheError::CachePolicyViolation)
        );
    }

    #[test]
    fn cache_key_policy_proxy_trust_enforces_unkeyed_header_boundary() {
        let untrusted = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account"]);
        let trusted = untrusted.with_proxy_trust(ProxyTrust::TrustedReverseProxy);
        assert_eq!(untrusted.proxy_trust(), ProxyTrust::Untrusted);
        assert_eq!(trusted.proxy_trust(), ProxyTrust::TrustedReverseProxy);
        assert_eq!(trusted.allowed_query_params(), &["lang"]);
        assert_eq!(trusted.sensitive_prefixes(), &["/account"]);

        let proxied_req = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "api.example.com",
            path: "/docs",
            query: Some("lang=ar"),
            body_len: 0,
            headers: &[("X-Forwarded-Host", "edge.internal")],
        };
        assert_eq!(
            canonicalize_cache_key(&proxied_req, &untrusted),
            Err(CacheError::CachePolicyViolation)
        );
        assert_eq!(
            canonicalize_cache_key(&proxied_req, &trusted),
            Ok("GET https://api.example.com/docs?lang=ar".to_string())
        );
    }

    #[test]
    fn canonicalize_cache_key_enforces_pre_auth_path_query_and_pair_caps() {
        let policy = CacheKeyPolicy::untrusted_edge(&["lang"], &[]);
        let base = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "api.example.com",
            path: "/docs",
            query: None,
            body_len: 0,
            headers: &[],
        };

        // 1) Exact path boundary succeeds; +1 byte fails closed before percent-decoding.
        let max_path = format!("/{}", "a".repeat(DEFAULT_MAX_CACHE_PATH_BYTES - 1));
        assert_eq!(max_path.len(), DEFAULT_MAX_CACHE_PATH_BYTES);
        assert!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    path: &max_path,
                    ..base
                },
                &policy,
            )
            .is_ok()
        );
        let over_path = format!("/{}", "a".repeat(DEFAULT_MAX_CACHE_PATH_BYTES));
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    path: &over_path,
                    ..base
                },
                &policy,
            ),
            Err(CacheError::CachePolicyViolation)
        );

        // 2) Exact query byte boundary succeeds; +1 byte fails closed.
        let exact_query = format!("utm={}", "b".repeat(DEFAULT_MAX_CACHE_QUERY_BYTES - 4));
        assert_eq!(exact_query.len(), DEFAULT_MAX_CACHE_QUERY_BYTES);
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some(&exact_query),
                    ..base
                },
                &policy,
            ),
            Ok("GET https://api.example.com/docs".to_string())
        );
        let over_query = format!("utm={}", "b".repeat(DEFAULT_MAX_CACHE_QUERY_BYTES - 3));
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some(&over_query),
                    ..base
                },
                &policy,
            ),
            Err(CacheError::CachePolicyViolation)
        );

        // 3) Exact query pair boundary succeeds; +1 pair fails closed even when unallowlisted.
        let exact_pairs = vec!["u=1"; DEFAULT_MAX_CACHE_QUERY_PAIRS].join("&");
        assert!(exact_pairs.len() <= DEFAULT_MAX_CACHE_QUERY_BYTES);
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some(&exact_pairs),
                    ..base
                },
                &policy,
            ),
            Ok("GET https://api.example.com/docs".to_string())
        );
        let over_pairs = vec!["u=1"; DEFAULT_MAX_CACHE_QUERY_PAIRS + 1].join("&");
        assert!(over_pairs.len() <= DEFAULT_MAX_CACHE_QUERY_BYTES);
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some(&over_pairs),
                    ..base
                },
                &policy,
            ),
            Err(CacheError::CachePolicyViolation)
        );
    }
}
