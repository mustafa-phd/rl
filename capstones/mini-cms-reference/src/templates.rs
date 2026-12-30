//! Stage 3: Compile-time checked HTML templates (`Askama`) + safe `Markdown -> HTML`
//! rendering (`pulldown-cmark` -> `ammonia` allowlist) + per-request `CSP` nonce headers.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, LazyLock, RwLock};

use askama::Template;
use pulldown_cmark::{Options, Parser, html};
use token_primitives::base64url_encode_into;

use crate::error::CmsError;

/// Exact ASCII byte length of a 128-bit Base64url-encoded (unpadded) CSP nonce.
pub const CSP_NONCE_LEN: usize = 22;

const CSP_PREFIX: &[u8] = b"default-src 'self'; script-src 'nonce-";
const CSP_SUFFIX: &[u8] = b"'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Exact ASCII byte length of the formatted strict `Content-Security-Policy` header
/// for a 22-byte [`CspNonce`].
pub const CSP_HEADER_LEN: usize = CSP_PREFIX.len() + CSP_NONCE_LEN + CSP_SUFFIX.len();

/// Default maximum number of cached published posts in [`SanitizedHtmlCache`].
pub const DEFAULT_HTML_CACHE_MAX_ENTRIES: usize = 256;

/// Default maximum total cached sanitized HTML bytes in [`SanitizedHtmlCache`] (4 MiB).
pub const DEFAULT_HTML_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;

static MARKDOWN_SANITIZER: LazyLock<ammonia::Builder<'static>> = LazyLock::new(|| {
    let mut builder = ammonia::Builder::default();
    builder.link_rel(Some("noopener noreferrer"));
    builder
});

/// Stack-allocated 128-bit CSPRNG `CSP` nonce encoded as 22-byte unpadded Base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CspNonce([u8; CSP_NONCE_LEN]);

impl CspNonce {
    /// Borrows the nonce as a UTF-8 ASCII string slice.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("base64url CSP nonce is always valid UTF-8")
    }

    /// Borrows the raw 22-byte ASCII nonce buffer.
    pub const fn as_bytes(&self) -> &[u8; CSP_NONCE_LEN] {
        &self.0
    }
}

impl Deref for CspNonce {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for CspNonce {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CspNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stack-allocated strict `Content-Security-Policy` header buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CspHeader {
    buf: [u8; CSP_HEADER_LEN],
    len: usize,
}

impl CspHeader {
    /// Borrows the formatted CSP header as a UTF-8 string slice.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).expect("CSP header is always valid UTF-8")
    }

    /// Borrows the formatted CSP header bytes for zero-intermediate-`String` `HeaderValue::from_bytes`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Deref for CspHeader {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for CspHeader {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CspHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Renders untrusted `Markdown` into sanitized `HTML` using `pulldown-cmark` followed by
/// a shared process-wide `ammonia` allowlist pass that strips `<script>`, `on*` handlers,
/// and `javascript:` URLs.
pub fn render_markdown_safe(markdown: &str) -> String {
    let mut options = Options::empty();
    options.insert(Options::ENABLE_STRIKETHROUGH);
    options.insert(Options::ENABLE_TABLES);

    let parser = Parser::new_ext(markdown, options);
    let mut raw_html = String::with_capacity(markdown.len() * 2);
    html::push_html(&mut raw_html, parser);

    MARKDOWN_SANITIZER.clean(&raw_html).to_string()
}

/// Generates a 128-bit CSPRNG `CSP` nonce encoded as Base64url into a 22-byte stack buffer
/// with zero heap allocations.
pub fn generate_csp_nonce() -> Result<CspNonce, CmsError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}"))))?;
    let mut encoded = [0u8; CSP_NONCE_LEN];
    let written = base64url_encode_into(&raw, &mut encoded)
        .map_err(|_| CmsError::Internal(Cow::Borrowed("CSP nonce encoding failed")))?;
    debug_assert_eq!(written.len(), CSP_NONCE_LEN);
    Ok(CspNonce(encoded))
}

/// Builds a strict `Content-Security-Policy` header forbidding `unsafe-inline`,
/// `<object>`, and clickjacking (`frame-ancestors 'none'`) in a fixed stack buffer
/// with zero heap allocations.
pub fn build_csp_header(nonce: &str) -> CspHeader {
    let nonce_bytes = nonce.as_bytes();
    assert!(
        nonce_bytes.len() <= CSP_NONCE_LEN,
        "CSP nonce exceeds fixed stack buffer capacity ({} > {CSP_NONCE_LEN})",
        nonce_bytes.len()
    );
    let mut buf = [0u8; CSP_HEADER_LEN];
    let prefix_len = CSP_PREFIX.len();
    let nonce_end = prefix_len + nonce_bytes.len();
    let total_len = nonce_end + CSP_SUFFIX.len();
    buf[..prefix_len].copy_from_slice(CSP_PREFIX);
    buf[prefix_len..nonce_end].copy_from_slice(nonce_bytes);
    buf[nonce_end..total_len].copy_from_slice(CSP_SUFFIX);
    CspHeader {
        buf,
        len: total_len,
    }
}

/// Shared pre-sanitized HTML body produced exclusively by [`render_markdown_safe`].
///
/// Wrapping [`Arc<str>`] privately guarantees that only `ammonia`-sanitized HTML can reach
/// [`PostPageTemplate`] while allowing zero-allocation sharing across cache hits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedHtml(Arc<str>);

impl SanitizedHtml {
    /// Renders and sanitizes untrusted Markdown via [`render_markdown_safe`].
    pub fn from_markdown(markdown: &str) -> Self {
        Self(Arc::from(render_markdown_safe(markdown)))
    }

    /// Borrows the pre-sanitized HTML string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the UTF-8 byte length of the sanitized HTML.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the sanitized HTML is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Deref for SanitizedHtml {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for SanitizedHtml {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for SanitizedHtml {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Default)]
struct SanitizedHtmlCacheInner {
    entries: HashMap<String, (i64, SanitizedHtml)>,
    order: VecDeque<String>,
    total_bytes: usize,
}

/// Bounded in-memory cache of pre-sanitized HTML keyed by immutable published
/// `(content_id, version)` pairs.
///
/// - Enforces both an entry-count cap and a total-byte cap to prevent memory DoS.
/// - Automatically replaces stale entries whenever a post advances to a newer published `version`.
/// - Performs zero heap allocations on warm cache hits.
#[derive(Debug)]
pub struct SanitizedHtmlCache {
    max_entries: usize,
    max_bytes: usize,
    inner: RwLock<SanitizedHtmlCacheInner>,
}

impl Default for SanitizedHtmlCache {
    fn default() -> Self {
        Self::new(DEFAULT_HTML_CACHE_MAX_ENTRIES, DEFAULT_HTML_CACHE_MAX_BYTES)
    }
}

impl SanitizedHtmlCache {
    /// Creates a bounded sanitized HTML cache with explicit entry-count and total-byte caps.
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            inner: RwLock::new(SanitizedHtmlCacheInner::default()),
        }
    }

    /// Looks up cached sanitized HTML for `(content_id, version)` without allocating on the heap.
    pub fn get(&self, content_id: &str, version: i64) -> Option<SanitizedHtml> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (cached_version, html) = guard.entries.get(content_id)?;
        (*cached_version == version).then(|| html.clone())
    }

    /// Returns cached sanitized HTML for `(content_id, version)` or renders, sanitizes, and
    /// caches `body_md` outside the cache lock on a miss.
    pub fn get_or_render(&self, content_id: &str, version: i64, body_md: &str) -> SanitizedHtml {
        if let Some(hit) = self.get(content_id, version) {
            return hit;
        }
        let rendered = SanitizedHtml::from_markdown(body_md);
        self.insert(content_id, version, rendered.clone());
        rendered
    }

    fn insert(&self, content_id: &str, version: i64, html: SanitizedHtml) {
        let entry_bytes = html.len();
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if self.max_entries == 0 || entry_bytes > self.max_bytes {
            if let Some((_, old_html)) = guard.entries.remove(content_id) {
                guard.total_bytes = guard.total_bytes.saturating_sub(old_html.len());
                if let Some(pos) = guard.order.iter().position(|k| k == content_id) {
                    guard.order.remove(pos);
                }
            }
            return;
        }

        if let Some(slot) = guard.entries.get_mut(content_id) {
            let old_len = slot.1.len();
            *slot = (version, html);
            guard.total_bytes = guard
                .total_bytes
                .saturating_sub(old_len)
                .saturating_add(entry_bytes);
            if let Some(pos) = guard.order.iter().position(|k| k == content_id)
                && let Some(key) = guard.order.remove(pos)
            {
                guard.order.push_back(key);
            }
            while guard.total_bytes > self.max_bytes && guard.order.len() > 1 {
                let Some(oldest) = guard.order.pop_front() else {
                    break;
                };
                if let Some((_, evicted)) = guard.entries.remove(&oldest) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(evicted.len());
                }
            }
            return;
        }

        while guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let Some(oldest) = guard.order.pop_front() else {
                break;
            };
            if let Some((_, evicted)) = guard.entries.remove(&oldest) {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.len());
            }
        }

        let key = content_id.to_owned();
        guard.entries.insert(key.clone(), (version, html));
        guard.order.push_back(key);
        guard.total_bytes = guard.total_bytes.saturating_add(entry_bytes);
    }

    /// Returns the number of cached post entries.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }

    /// Returns `true` when the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the total cached sanitized HTML byte count.
    pub fn total_bytes(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .total_bytes
    }
}

/// Single post HTML page template compiled and auto-escaped by `Askama`.
///
/// Only `sanitized_body_html` uses `|safe`, and it is constructed exclusively via
/// [`SanitizedHtml::from_markdown`] (either directly in [`PostPageTemplate::new`] or via
/// [`PostPageTemplate::from_sanitized`] from [`SanitizedHtmlCache`]).
#[derive(Template)]
#[template(path = "post.html")]
pub struct PostPageTemplate<'a> {
    title: &'a str,
    slug: &'a str,
    author_name: &'a str,
    version: i64,
    sanitized_body_html: SanitizedHtml,
    csp_nonce: &'a str,
}

impl<'a> PostPageTemplate<'a> {
    /// Builds a `PostPageTemplate` by sanitizing `body_md` through `pulldown-cmark` + `ammonia`.
    pub fn new(
        title: &'a str,
        slug: &'a str,
        author_name: &'a str,
        version: i64,
        body_md: &str,
        csp_nonce: &'a str,
    ) -> Self {
        Self::from_sanitized(
            title,
            slug,
            author_name,
            version,
            SanitizedHtml::from_markdown(body_md),
            csp_nonce,
        )
    }

    /// Builds a `PostPageTemplate` from pre-sanitized shared HTML while preserving the
    /// safety invariant that only [`render_markdown_safe`] output reaches `|safe`.
    pub fn from_sanitized(
        title: &'a str,
        slug: &'a str,
        author_name: &'a str,
        version: i64,
        sanitized_body_html: SanitizedHtml,
        csp_nonce: &'a str,
    ) -> Self {
        Self {
            title,
            slug,
            author_name,
            version,
            sanitized_body_html,
            csp_nonce,
        }
    }

    /// Renders the full HTML document with Askama auto-escaping.
    pub fn render_html(&self) -> Result<String, CmsError> {
        self.render().map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("template rendering failed: {err}")))
        })
    }
}

/// Summary row for the published posts index page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostSummaryItem {
    pub slug: String,
    pub title: String,
}

/// Public posts listing template compiled and auto-escaped by `Askama`.
#[derive(Template)]
#[template(path = "post_list.html")]
pub struct PostListTemplate<'a> {
    pub site_title: &'a str,
    pub items: &'a [PostSummaryItem],
    pub csp_nonce: &'a str,
}

impl PostListTemplate<'_> {
    /// Renders the full HTML index page.
    pub fn render_html(&self) -> Result<String, CmsError> {
        self.render().map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("template rendering failed: {err}")))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_nonce_and_header_use_exact_stack_lengths() {
        let nonce = generate_csp_nonce().unwrap();
        assert_eq!(nonce.len(), CSP_NONCE_LEN);
        let csp = build_csp_header(&nonce);
        assert_eq!(csp.len(), CSP_HEADER_LEN);
        assert_eq!(
            csp.as_str(),
            format!(
                "default-src 'self'; script-src 'nonce-{nonce}'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
            )
        );
    }

    #[test]
    fn sanitized_html_cache_reuses_entries_invalidates_on_version_and_enforces_bounds() {
        let cache = SanitizedHtmlCache::new(2, 128);
        let v1 = cache.get_or_render("cnt_1", 1, "# Hello **v1** <script>alert(1)</script>");
        assert!(v1.contains("<h1>Hello <strong>v1</strong>"));
        assert!(!v1.contains("<script"));
        assert_eq!(cache.len(), 1);

        // Warm hit for same (content_id, version) reuses the exact same Arc<str> allocation.
        let v1_hit = cache.get_or_render("cnt_1", 1, "ignored on cache hit");
        assert!(Arc::ptr_eq(&v1.0, &v1_hit.0));

        // Advancing revision version invalidates and replaces the stale entry automatically.
        let v2 = cache.get_or_render("cnt_1", 2, "# Hello **v2**");
        assert!(v2.contains("v2"));
        assert!(!v2.contains("v1"));
        assert!(cache.get("cnt_1", 1).is_none());
        assert_eq!(cache.len(), 1);

        // Entry-count cap evicts oldest entry.
        let _ = cache.get_or_render("cnt_2", 1, "Post two");
        let _ = cache.get_or_render("cnt_3", 1, "Post three");
        assert!(cache.len() <= 2);
        assert!(cache.total_bytes() <= 128);
        assert!(cache.get("cnt_1", 2).is_none());
        assert!(cache.get("cnt_3", 1).is_some());

        // Oversized entry is still rendered safely without exceeding byte cap.
        let huge_md = "x".repeat(256);
        let huge = cache.get_or_render("cnt_3", 2, &huge_md);
        assert!(huge.len() > 128);
        assert!(cache.get("cnt_3", 1).is_none());
        assert!(cache.total_bytes() <= 128);
    }
}
