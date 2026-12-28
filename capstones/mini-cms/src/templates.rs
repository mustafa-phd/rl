//! Safe HTML rendering with Askama auto-escaping, pulldown-cmark + ammonia
//! Markdown sanitization, and per-request CSP nonces — Stage 3 starter stubs.

use askama::Template;

use crate::error::CmsError;

/// Converts untrusted Markdown into strictly sanitized HTML using `pulldown-cmark` + `ammonia`.
pub fn render_markdown_safe(markdown: &str) -> String {
    let _ = (markdown, pulldown_cmark::Options::empty, ammonia::clean);
    todo!("Stage 3: render Markdown with pulldown-cmark and sanitize HTML with ammonia")
}

/// Generates a 128-bit cryptographically random Base64URL nonce for per-request CSP headers.
pub fn generate_csp_nonce() -> Result<String, CmsError> {
    let _ = token_primitives::base64url_encode;
    todo!("Stage 3: generate 16 CSPRNG bytes and encode with token_primitives::base64url_encode")
}

/// Builds a strict Content-Security-Policy header using a per-request nonce
/// without `unsafe-inline` or `unsafe-eval`.
pub fn build_csp_header(nonce: &str) -> String {
    let _ = nonce;
    todo!(
        "Stage 3: format strict CSP header with script-src 'nonce-...' and frame-ancestors 'none'"
    )
}

/// Askama template for rendering a published post page.
#[derive(Template)]
#[template(path = "post.html")]
pub struct PostPageTemplate<'a> {
    title: &'a str,
    slug: &'a str,
    author_name: &'a str,
    version: i64,
    sanitized_body_html: String,
    csp_nonce: &'a str,
}

impl<'a> PostPageTemplate<'a> {
    /// Builds a `PostPageTemplate` by sanitizing the untrusted Markdown body at construction time.
    pub fn new(
        title: &'a str,
        slug: &'a str,
        author_name: &'a str,
        version: i64,
        raw_markdown: &str,
        csp_nonce: &'a str,
    ) -> Self {
        let _ = (title, slug, author_name, version, raw_markdown, csp_nonce);
        todo!("Stage 3: sanitize raw_markdown and construct PostPageTemplate")
    }

    /// Renders the HTML page with Askama compile-time escaping.
    pub fn render_html(&self) -> Result<String, CmsError> {
        let _ = (
            self.title,
            self.slug,
            self.author_name,
            self.version,
            &self.sanitized_body_html,
            self.csp_nonce,
        );
        todo!("Stage 3: render PostPageTemplate via askama::Template::render")
    }
}

/// Summary item for the public posts index page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostSummaryItem {
    pub slug: String,
    pub title: String,
}

/// Askama template for rendering the public posts list page.
#[derive(Template)]
#[template(path = "post_list.html")]
pub struct PostListTemplate<'a> {
    pub site_title: &'a str,
    pub items: &'a [PostSummaryItem],
    pub csp_nonce: &'a str,
}

impl PostListTemplate<'_> {
    /// Renders the public posts list HTML page.
    pub fn render_html(&self) -> Result<String, CmsError> {
        todo!("Stage 3: render PostListTemplate via askama::Template::render")
    }
}
