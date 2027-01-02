#![forbid(unsafe_code)]
#![cfg(test)]

//! Stage 3 Tests: Askama auto-escaping templates, `Markdown -> ammonia` XSS sanitization,
//! and strict per-request `CSP` nonce headers.

use mini_cms::templates::{
    CSP_HEADER_LEN, CSP_NONCE_LEN, CspHeader, CspNonce, CspNonceError, PostListTemplate,
    PostPageTemplate, PostSummaryItem, build_csp_header, generate_csp_nonce, render_markdown_safe,
};

#[test]
fn markdown_sanitizer_strips_xss_vectors_and_preserves_safe_markup() {
    let hostile_md = "\
# Safe Heading

Hello **world** with `inline_code`.

<script>alert(1)</script>

<img src=\"x\" onerror=\"alert(2)\">

[Click me](javascript:alert(3))

[Safe link](https://www.rust-lang.org)

<iframe src=\"https://evil.example\"></iframe>
";

    let html = render_markdown_safe(hostile_md);

    assert!(html.contains("<h1>Safe Heading</h1>"));
    assert!(html.contains("<strong>world</strong>"));
    assert!(html.contains("<code>inline_code</code>"));
    assert!(html.contains("https://www.rust-lang.org"));
    assert!(html.contains("noopener noreferrer"));

    assert!(!html.contains("<script"));
    assert!(!html.contains("alert(1)"));
    assert!(!html.contains("onerror"));
    assert!(!html.contains("javascript:"));
    assert!(!html.contains("<iframe"));
}

#[test]
fn askama_post_template_auto_escapes_title_author_and_attributes() {
    let nonce = generate_csp_nonce().unwrap();
    let tpl = PostPageTemplate::new(
        "<script>alert('title')</script> & \"Quotes\"",
        "safe-slug",
        "<b>evil\"author</b>",
        3,
        "Paragraph with <script>alert('body')</script> and [bad](javascript:alert(1))",
        &nonce,
    );

    let html = tpl.render_html().unwrap();

    assert!(
        html.contains("&lt;script&gt;") || html.contains("&#60;script&#62;"),
        "expected escaped script tag in rendered HTML: {html}"
    );
    assert!(
        html.contains("&lt;b&gt;") || html.contains("&#60;b&#62;"),
        "expected escaped bold tag in rendered HTML: {html}"
    );
    assert!(!html.contains("<script>alert('title')</script>"));
    assert!(!html.contains("<b>evil\"author</b>"));
    assert!(!html.contains("<script>alert('body')</script>"));
    assert!(!html.contains("javascript:alert(1)"));
    assert!(html.contains(&format!("nonce=\"{nonce}\"")));
}

#[test]
fn askama_post_list_template_escapes_titles_and_csp_forbids_unsafe_inline() {
    let nonce1 = generate_csp_nonce().unwrap();
    let nonce2 = generate_csp_nonce().unwrap();
    assert_ne!(nonce1, nonce2);

    let csp = build_csp_header(&nonce1);
    assert!(csp.contains(&format!("script-src 'nonce-{nonce1}'")));
    assert!(csp.contains("object-src 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("unsafe-inline"));

    let items = vec![PostSummaryItem {
        slug: "hello-rust".to_string(),
        title: "<img src=x onerror=alert(1)>".to_string(),
    }];
    let tpl = PostListTemplate {
        site_title: "Mini-CMS",
        items: &items,
        csp_nonce: &nonce1,
    };
    let html = tpl.render_html().unwrap();
    assert!(
        html.contains("&lt;img src=x onerror=alert(1)&gt;")
            || html.contains("&#60;img src=x onerror=alert(1)&#62;"),
        "expected escaped img tag in rendered HTML: {html}"
    );
    assert!(!html.contains("<img src=x onerror=alert(1)>"));
}

#[test]
fn csp_nonce_rejects_injection_and_malformed_bytes_and_header_builds_infallibly() {
    let valid_bytes = *b"AbCdEf0123456789-_xyZW";
    let nonce = CspNonce::from_array(valid_bytes).unwrap();
    assert_eq!(CspNonce::from_bytes(&valid_bytes).unwrap(), nonce);

    // Reject empty, short, and oversized inputs.
    assert_eq!(
        CspNonce::from_bytes(b""),
        Err(CspNonceError::LengthMismatch {
            expected: CSP_NONCE_LEN,
            actual: 0,
        })
    );
    assert_eq!(
        CspNonce::from_bytes(b"short-nonce"),
        Err(CspNonceError::LengthMismatch {
            expected: CSP_NONCE_LEN,
            actual: 11,
        })
    );
    assert_eq!(
        CspNonce::from_bytes(b"AbCdEf0123456789-_xyZW1"),
        Err(CspNonceError::LengthMismatch {
            expected: CSP_NONCE_LEN,
            actual: 23,
        })
    );

    // Reject CSP directive injection payloads and non-Base64url bytes at exact length 22.
    let injection_payloads: [&[u8; CSP_NONCE_LEN]; 5] = [
        b"'; script-src 'unsafe-",
        b"abc def0123456789-_xyz",
        b"abc;def0123456789-_xyz",
        b"abc+def/123456789=0xyz",
        b"abc\x00def0123456789-_xyz",
    ];
    for payload in injection_payloads {
        assert!(
            matches!(
                CspNonce::from_array(*payload),
                Err(CspNonceError::InvalidByte { .. })
            ),
            "expected InvalidByte for payload {:?}",
            payload
        );
        assert!(
            matches!(
                CspNonce::from_bytes(payload),
                Err(CspNonceError::InvalidByte { .. })
            ),
            "expected InvalidByte for slice payload {:?}",
            payload
        );
    }

    // Infallible CspHeader construction produces exact length and matches From<&CspNonce>.
    let header = build_csp_header(&nonce);
    assert_eq!(header, CspHeader::from(&nonce));
    assert_eq!(header.len(), CSP_HEADER_LEN);
    assert_eq!(
        header.as_str(),
        format!(
            "default-src 'self'; script-src 'nonce-{nonce}'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
    );
}
