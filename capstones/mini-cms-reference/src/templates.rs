//! Stage 3: Compile-time checked HTML templates (`Askama`) + safe `Markdown -> HTML`
//! rendering (`pulldown-cmark` -> `ammonia` allowlist) + per-request `CSP` nonce headers.

use std::borrow::Cow;

use askama::Template;
use pulldown_cmark::{Options, Parser, html};
use token_primitives::base64url_encode;

use crate::error::CmsError;

/// Renders untrusted `Markdown` into sanitized `HTML` using `pulldown-cmark` followed by
/// an `ammonia` allowlist pass that strips `<script>`, `on*` handlers, and `javascript:` URLs.
pub fn render_markdown_safe(markdown: &str) -> String {
    let mut options = Options::empty();
    options.insert(Options::ENABLE_STRIKETHROUGH);
    options.insert(Options::ENABLE_TABLES);

    let parser = Parser::new_ext(markdown, options);
    let mut raw_html = String::with_capacity(markdown.len() * 2);
    html::push_html(&mut raw_html, parser);

    ammonia::Builder::default()
        .link_rel(Some("noopener noreferrer"))
        .clean(&raw_html)
        .to_string()
}

/// Generates a 128-bit CSPRNG `CSP` nonce encoded as Base64url via `token-primitives`.
pub fn generate_csp_nonce() -> Result<String, CmsError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}"))))?;
    Ok(base64url_encode(&bytes))
}

/// Builds a strict `Content-Security-Policy` header forbidding `unsafe-inline`,
/// `<object>`, and clickjacking (`frame-ancestors 'none'`).
pub fn build_csp_header(nonce: &str) -> String {
    format!(
        "default-src 'self'; script-src 'nonce-{nonce}'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )
}

/// Single post HTML page template compiled and auto-escaped by `Askama`.
///
/// Only `sanitized_body_html` uses `|safe`, and it is constructed exclusively via
/// [`PostPageTemplate::new`] which runs [`render_markdown_safe`].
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
    /// Builds a `PostPageTemplate` by sanitizing `body_md` through `pulldown-cmark` + `ammonia`.
    pub fn new(
        title: &'a str,
        slug: &'a str,
        author_name: &'a str,
        version: i64,
        body_md: &str,
        csp_nonce: &'a str,
    ) -> Self {
        Self {
            title,
            slug,
            author_name,
            version,
            sanitized_body_html: render_markdown_safe(body_md),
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
