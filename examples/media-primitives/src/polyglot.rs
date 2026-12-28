//! Single-pass, zero-allocation HTML/SVG/XML polyglot scanner for uploaded image payloads.

#[inline]
fn starts_with_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    haystack.len() >= needle_lower.len()
        && haystack[..needle_lower.len()].eq_ignore_ascii_case(needle_lower)
}

/// Heuristic single-pass, zero-allocation scan for embedded HTML/SVG/XML tags,
/// `javascript:` URIs, and `on*=` event handlers inside uploaded image bytes.
///
/// **Production guidance (False Positives & Defense-in-Depth):**
/// Scanning raw compressed image bytes (`DEFLATE`/`zlib` in PNG, entropy-coded scans in JPEG,
/// VP8/VP8L bitstreams in WebP) can occasionally produce false positives when random compressed
/// bytes happen to resemble `<img` or `onXX=`. Production services must NOT rely on byte
/// scanning alone; they should combine:
/// 1. Header-level dimension and pixel-budget checks (`width * height`) before decoding to stop
///    pixel-flood OOM attacks.
/// 2. Full dimension-bounded **decode + re-encode** into a clean output image.
/// 3. Serving user uploads from an **isolated origin** (`Isolated Origin`) with
///    `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`.
pub fn contains_html_polyglot(bytes: &[u8]) -> bool {
    const LT_NEEDLES: &[&[u8]] = &[
        b"<svg",
        b"<html",
        b"<script",
        b"<?xml",
        b"<!doctype",
        b"<img",
        b"<body",
        b"<iframe",
        b"<object",
        b"<embed",
        b"<style",
        b"<meta",
        b"<base",
        b"<form",
        b"<link",
    ];

    let mut seen_lt = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        match b {
            b'<' => {
                seen_lt = true;
                let tail = &bytes[i..];
                if LT_NEEDLES
                    .iter()
                    .any(|needle| starts_with_ascii_case_insensitive(tail, needle))
                {
                    return true;
                }
            }
            b'j' | b'J' => {
                if starts_with_ascii_case_insensitive(&bytes[i..], b"javascript:") {
                    return true;
                }
            }
            _ if seen_lt
                && (b.is_ascii_whitespace() || matches!(b, b'/' | b'"' | b'\''))
                && i + 4 < bytes.len()
                && bytes[i + 1].eq_ignore_ascii_case(&b'o')
                && bytes[i + 2].eq_ignore_ascii_case(&b'n') =>
            {
                let mut j = i + 3;
                let mut alpha_len = 0usize;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() && alpha_len < 32 {
                    j += 1;
                    alpha_len += 1;
                }
                if alpha_len >= 2 {
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b'=') {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}
