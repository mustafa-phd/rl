//! Stage 3: Compile-time checked HTML templates (`Askama`) + safe `Markdown -> HTML`
//! rendering (`pulldown-cmark` -> `ammonia` allowlist) + per-request `CSP` nonce headers.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, LazyLock, RwLock};

use askama::Template;
use pulldown_cmark::{Options, Parser, html};
use token_primitives::base64url_encode_into;

use crate::error::CmsError;
pub use mini_cms_core::csp::{CSP_HEADER_LEN, CSP_NONCE_LEN, CspHeader, CspNonce, CspNonceError};
pub use mini_cms_core::dto::PostSummaryItem;

/// Default maximum number of cached published posts in [`SanitizedHtmlCache`].
pub const DEFAULT_HTML_CACHE_MAX_ENTRIES: usize = 256;

/// Default maximum total cached sanitized HTML bytes in [`SanitizedHtmlCache`] (4 MiB).
pub const DEFAULT_HTML_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;

static MARKDOWN_SANITIZER: LazyLock<ammonia::Builder<'static>> = LazyLock::new(|| {
    let mut builder = ammonia::Builder::default();
    builder.link_rel(Some("noopener noreferrer"));
    builder
});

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
    CspNonce::from_array(encoded)
        .map_err(|_| CmsError::Internal(Cow::Borrowed("CSP nonce encoding produced non-ASCII")))
}

/// Builds a strict `Content-Security-Policy` header forbidding `unsafe-inline`,
/// `<object>`, and clickjacking (`frame-ancestors 'none'`) in a fixed stack buffer
/// with zero heap allocations.
pub fn build_csp_header(nonce: &CspNonce) -> CspHeader {
    CspHeader::from_nonce(nonce)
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

#[derive(Debug)]
struct CacheNode {
    key: Arc<str>,
    version: i64,
    html: SanitizedHtml,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Default)]
struct SanitizedHtmlCacheInner {
    index: HashMap<Arc<str>, usize>,
    nodes: Vec<Option<CacheNode>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    total_bytes: usize,
}

impl SanitizedHtmlCacheInner {
    fn unlink(&mut self, idx: usize) {
        let Some((prev, next)) = self.nodes.get_mut(idx).and_then(Option::as_mut).map(|n| {
            let links = (n.prev, n.next);
            n.prev = None;
            n.next = None;
            links
        }) else {
            return;
        };

        if let Some(prev_idx) = prev {
            if let Some(prev_node) = self.nodes.get_mut(prev_idx).and_then(Option::as_mut) {
                prev_node.next = next;
            }
        } else {
            self.head = next;
        }

        if let Some(next_idx) = next {
            if let Some(next_node) = self.nodes.get_mut(next_idx).and_then(Option::as_mut) {
                next_node.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn push_tail(&mut self, idx: usize) {
        let old_tail = self.tail;
        if let Some(node) = self.nodes.get_mut(idx).and_then(Option::as_mut) {
            node.prev = old_tail;
            node.next = None;
        }
        if let Some(tail_idx) = old_tail {
            if let Some(tail_node) = self.nodes.get_mut(tail_idx).and_then(Option::as_mut) {
                tail_node.next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
    }

    fn move_to_tail(&mut self, idx: usize) {
        if self.tail == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_tail(idx);
    }

    fn evict_slot(&mut self, idx: usize) {
        self.unlink(idx);
        if let Some(node) = self.nodes.get_mut(idx).and_then(Option::take) {
            self.index.remove(&node.key);
            self.total_bytes = self.total_bytes.saturating_sub(node.html.len());
            self.free.push(idx);
        }
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(oldest) = self.head else {
            return false;
        };
        self.evict_slot(oldest);
        true
    }

    fn alloc_slot(&mut self, node: CacheNode) -> usize {
        if let Some(idx) = self.free.pop()
            && let Some(slot) = self.nodes.get_mut(idx)
        {
            *slot = Some(node);
            return idx;
        }
        let idx = self.nodes.len();
        self.nodes.push(Some(node));
        idx
    }
}

/// Bounded in-memory cache of pre-sanitized HTML keyed by immutable published
/// `(content_id, version)` pairs.
///
/// - Enforces both an entry-count cap and a total-byte cap to prevent memory DoS.
/// - Automatically replaces stale entries whenever a post advances to a newer published `version`.
/// - Maintains recency order in `O(1)` time via a safe index-backed doubly-linked slab sharing
///   one [`Arc<str>`] key per entry.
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

    /// Looks up cached sanitized HTML for `(content_id, version)` in `O(1)` time without
    /// allocating on the heap.
    pub fn get(&self, content_id: &str, version: i64) -> Result<Option<SanitizedHtml>, CmsError> {
        let guard = self.inner.read().map_err(|_| CmsError::StatePoisoned)?;
        let Some(&idx) = guard.index.get(content_id) else {
            return Ok(None);
        };
        let Some(node) = guard.nodes.get(idx).and_then(Option::as_ref) else {
            return Ok(None);
        };
        Ok((node.version == version).then(|| node.html.clone()))
    }

    /// Returns cached sanitized HTML for `(content_id, version)` or renders, sanitizes, and
    /// caches `body_md` outside the cache lock on a miss.
    pub fn get_or_render(
        &self,
        content_id: &str,
        version: i64,
        body_md: &str,
    ) -> Result<SanitizedHtml, CmsError> {
        if let Some(hit) = self.get(content_id, version)? {
            return Ok(hit);
        }
        let rendered = SanitizedHtml::from_markdown(body_md);
        self.insert(content_id, version, rendered.clone())?;
        Ok(rendered)
    }

    fn insert(&self, content_id: &str, version: i64, html: SanitizedHtml) -> Result<(), CmsError> {
        let entry_bytes = html.len();
        let mut guard = self.inner.write().map_err(|_| CmsError::StatePoisoned)?;

        if self.max_entries == 0 || entry_bytes > self.max_bytes {
            if let Some(&idx) = guard.index.get(content_id) {
                guard.evict_slot(idx);
            }
            return Ok(());
        }

        if let Some(&idx) = guard.index.get(content_id) {
            if let Some(node) = guard.nodes.get_mut(idx).and_then(Option::as_mut) {
                let old_len = node.html.len();
                node.version = version;
                node.html = html;
                guard.total_bytes = guard
                    .total_bytes
                    .saturating_sub(old_len)
                    .saturating_add(entry_bytes);
            }
            guard.move_to_tail(idx);
            while guard.total_bytes > self.max_bytes && guard.index.len() > 1 {
                if !guard.evict_oldest() {
                    break;
                }
            }
            return Ok(());
        }

        while guard.index.len() >= self.max_entries
            || guard.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            if !guard.evict_oldest() {
                break;
            }
        }

        let key: Arc<str> = Arc::from(content_id);
        let idx = guard.alloc_slot(CacheNode {
            key: Arc::clone(&key),
            version,
            html,
            prev: None,
            next: None,
        });
        guard.push_tail(idx);
        guard.index.insert(key, idx);
        guard.total_bytes = guard.total_bytes.saturating_add(entry_bytes);
        Ok(())
    }

    /// Returns the number of cached post entries.
    pub fn len(&self) -> Result<usize, CmsError> {
        let guard = self.inner.read().map_err(|_| CmsError::StatePoisoned)?;
        Ok(guard.index.len())
    }

    /// Returns `true` when the cache holds no entries.
    pub fn is_empty(&self) -> Result<bool, CmsError> {
        Ok(self.len()? == 0)
    }

    /// Returns the total cached sanitized HTML byte count.
    pub fn total_bytes(&self) -> Result<usize, CmsError> {
        let guard = self.inner.read().map_err(|_| CmsError::StatePoisoned)?;
        Ok(guard.total_bytes)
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
        let v1 = cache
            .get_or_render("cnt_1", 1, "# Hello **v1** <script>alert(1)</script>")
            .unwrap();
        assert!(v1.contains("<h1>Hello <strong>v1</strong>"));
        assert!(!v1.contains("<script"));
        assert_eq!(cache.len().unwrap(), 1);

        // Warm hit for same (content_id, version) reuses the exact same Arc<str> allocation.
        let v1_hit = cache
            .get_or_render("cnt_1", 1, "ignored on cache hit")
            .unwrap();
        assert!(Arc::ptr_eq(&v1.0, &v1_hit.0));

        // Advancing revision version invalidates and replaces the stale entry automatically.
        let v2 = cache.get_or_render("cnt_1", 2, "# Hello **v2**").unwrap();
        assert!(v2.contains("v2"));
        assert!(!v2.contains("v1"));
        assert!(cache.get("cnt_1", 1).unwrap().is_none());
        assert_eq!(cache.len().unwrap(), 1);

        // Entry-count cap evicts oldest entry.
        let _ = cache.get_or_render("cnt_2", 1, "Post two").unwrap();
        let _ = cache.get_or_render("cnt_3", 1, "Post three").unwrap();
        assert!(cache.len().unwrap() <= 2);
        assert!(cache.total_bytes().unwrap() <= 128);
        assert!(cache.get("cnt_1", 2).unwrap().is_none());
        assert!(cache.get("cnt_3", 1).unwrap().is_some());

        // Oversized entry is still rendered safely without exceeding byte cap.
        let huge_md = "x".repeat(256);
        let huge = cache.get_or_render("cnt_3", 2, &huge_md).unwrap();
        assert!(huge.len() > 128);
        assert!(cache.get("cnt_3", 1).unwrap().is_none());
        assert!(cache.total_bytes().unwrap() <= 128);
    }

    #[test]
    fn sanitized_html_cache_shares_single_arc_key_reuses_slots_and_updates_recency() {
        let cache = SanitizedHtmlCache::new(2, 1024);
        let _ = cache.get_or_render("cnt_a", 1, "Alpha").unwrap();
        let _ = cache.get_or_render("cnt_b", 1, "Beta").unwrap();

        // Verify each entry shares one Arc<str> between index and slab node (strong count == 2).
        {
            let guard = cache.inner.read().unwrap();
            for (map_key, &idx) in &guard.index {
                let node = guard.nodes[idx].as_ref().unwrap();
                assert!(Arc::ptr_eq(map_key, &node.key));
                assert_eq!(Arc::strong_count(map_key), 2);
            }
        }

        // Updating cnt_a moves it to MRU, so inserting cnt_c must evict cnt_b (oldest).
        let _ = cache.get_or_render("cnt_a", 2, "Alpha v2").unwrap();
        let _ = cache.get_or_render("cnt_c", 1, "Gamma").unwrap();
        assert!(cache.get("cnt_b", 1).unwrap().is_none());
        assert!(cache.get("cnt_a", 2).unwrap().is_some());
        assert!(cache.get("cnt_c", 1).unwrap().is_some());

        // Repeated evictions must reuse freed slab slots so nodes.len() stays bounded by max_entries.
        for i in 0..32 {
            let id = format!("cnt_churn_{i}");
            let _ = cache.get_or_render(&id, 1, "Churn body").unwrap();
        }
        assert_eq!(cache.len().unwrap(), 2);
        let guard = cache.inner.read().unwrap();
        assert_eq!(guard.nodes.len(), 2);
    }

    #[test]
    fn poisoned_html_cache_fails_closed_on_read_and_write() {
        let cache = Arc::new(SanitizedHtmlCache::new(4, 1024));
        let _ = cache.get_or_render("cnt_1", 1, "Hello").unwrap();

        let poisoned = Arc::clone(&cache);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.inner.write().unwrap();
            panic!("inject html cache poison");
        })
        .join();

        assert!(matches!(
            cache.get("cnt_1", 1),
            Err(CmsError::StatePoisoned)
        ));
        assert!(matches!(
            cache.get_or_render("cnt_1", 1, "Hello"),
            Err(CmsError::StatePoisoned)
        ));
        assert!(matches!(cache.len(), Err(CmsError::StatePoisoned)));
        assert!(matches!(cache.total_bytes(), Err(CmsError::StatePoisoned)));
    }
}
