//! المرحلة 2 و3: تطبيع مسار ذاكرة التخزين المؤقت في مسحة واحدة ومنع خداع التخزين المؤقت (Web Cache Deception).

use super::{CacheError, DEFAULT_MAX_CACHE_PATH_BYTES};
use std::borrow::Cow;
use token_primitives::hex_digit_value;

const STATIC_DECEPTION_EXTENSIONS: &[&str] = &[
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map",
];

#[inline]
fn is_forbidden_cache_path_byte(byte: u8) -> bool {
    byte <= 0x20 || byte == 0x7f || matches!(byte, b'\\' | b'#' | b'?' | b';')
}

#[inline]
fn is_dot_segment(seg: &[u8]) -> bool {
    seg == b"." || seg == b".."
}

#[inline]
fn ends_with_ascii_ignore_case(text: &str, suffix: &str) -> bool {
    let sb = text.as_bytes();
    let suf = suffix.as_bytes();
    sb.len()
        .checked_sub(suf.len())
        .and_then(|start| sb.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suf))
}

#[inline]
fn flush_canonical_segment(
    canonical: &mut Option<Vec<u8>>,
    decoded: &[u8],
    decoded_seg_start: usize,
    seg_has_encoded_slash: bool,
    initial_cap: usize,
) {
    let seg_tail = decoded.get(decoded_seg_start..).unwrap_or_default();
    if seg_has_encoded_slash {
        let canon = canonical.get_or_insert_with(|| {
            let mut buf = Vec::with_capacity(initial_cap);
            buf.extend_from_slice(decoded.get(..decoded_seg_start).unwrap_or_default());
            buf
        });
        for &db in seg_tail {
            if db == b'/' {
                canon.extend_from_slice(b"%2F");
            } else {
                canon.push(db);
            }
        }
    } else if let Some(canon) = canonical {
        canon.extend_from_slice(seg_tail);
    }
}

/// المرحلة 2: فحص المسار الخام وفك الترميز النسبي أحادي الطبقة في مسحة واحدة مع حفظ `%2F` داخل المقاطع.
pub(super) fn canonicalize_cache_path(
    raw_path: &str,
) -> Result<(Cow<'_, str>, Cow<'_, str>), CacheError> {
    let bytes = raw_path.as_bytes();
    if bytes.len() > DEFAULT_MAX_CACHE_PATH_BYTES || bytes.first() != Some(&b'/') {
        return Err(CacheError::CachePolicyViolation);
    }

    let mut prev_slash = true;
    let mut seg_start = 1usize;
    let mut first_pct_seg_start: Option<usize> = None;

    for (idx, &byte) in bytes.iter().enumerate().skip(1) {
        if is_forbidden_cache_path_byte(byte) {
            return Err(CacheError::CachePolicyViolation);
        }
        if byte == b'/' {
            if prev_slash || is_dot_segment(bytes.get(seg_start..idx).unwrap_or_default()) {
                return Err(CacheError::CachePolicyViolation);
            }
            prev_slash = true;
            seg_start = idx + 1;
        } else if byte == b'%' {
            first_pct_seg_start = Some(seg_start);
            break;
        } else {
            prev_slash = false;
        }
    }

    let Some(first_seg_start) = first_pct_seg_start else {
        if is_dot_segment(bytes.get(seg_start..).unwrap_or_default()) {
            return Err(CacheError::CachePolicyViolation);
        }
        return Ok((Cow::Borrowed(raw_path), Cow::Borrowed(raw_path)));
    };

    let mut decoded = Vec::with_capacity(bytes.len());
    decoded.extend_from_slice(bytes.get(..first_seg_start).unwrap_or_default());
    let mut canonical: Option<Vec<u8>> = None;

    let mut byte_idx = first_seg_start;
    let mut decoded_seg_start = decoded.len();
    let mut decoded_sub_start = decoded.len();
    let mut seg_has_encoded_slash = false;
    let mut prev_was_slash = first_seg_start
        .checked_sub(1)
        .and_then(|idx| bytes.get(idx))
        == Some(&b'/');

    while let Some(&byte) = bytes.get(byte_idx) {
        if byte == b'/' {
            if prev_was_slash
                || is_dot_segment(decoded.get(decoded_sub_start..).unwrap_or_default())
                || is_dot_segment(decoded.get(decoded_seg_start..).unwrap_or_default())
            {
                return Err(CacheError::CachePolicyViolation);
            }
            flush_canonical_segment(
                &mut canonical,
                &decoded,
                decoded_seg_start,
                seg_has_encoded_slash,
                bytes.len(),
            );
            decoded.push(b'/');
            if let Some(canon) = &mut canonical {
                canon.push(b'/');
            }
            decoded_seg_start = decoded.len();
            decoded_sub_start = decoded.len();
            seg_has_encoded_slash = false;
            prev_was_slash = true;
            byte_idx += 1;
        } else if byte == b'%' {
            let (Some(&b_hi), Some(&b_lo)) = (bytes.get(byte_idx + 1), bytes.get(byte_idx + 2))
            else {
                return Err(CacheError::CachePolicyViolation);
            };
            let hi = hex_digit_value(b_hi).ok_or(CacheError::CachePolicyViolation)?;
            let lo = hex_digit_value(b_lo).ok_or(CacheError::CachePolicyViolation)?;
            let dec = (hi << 4) | lo;
            // رفض الترميز النسبي متعدد الطبقات أو أي بايت محظور بعد الفك
            if dec == b'%' || is_forbidden_cache_path_byte(dec) {
                return Err(CacheError::CachePolicyViolation);
            }
            if dec == b'/' {
                if prev_was_slash
                    || is_dot_segment(decoded.get(decoded_sub_start..).unwrap_or_default())
                {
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
            byte_idx += 3;
        } else {
            if is_forbidden_cache_path_byte(byte) {
                return Err(CacheError::CachePolicyViolation);
            }
            decoded.push(byte);
            prev_was_slash = false;
            byte_idx += 1;
        }
    }

    if is_dot_segment(decoded.get(decoded_sub_start..).unwrap_or_default())
        || is_dot_segment(decoded.get(decoded_seg_start..).unwrap_or_default())
    {
        return Err(CacheError::CachePolicyViolation);
    }
    flush_canonical_segment(
        &mut canonical,
        &decoded,
        decoded_seg_start,
        seg_has_encoded_slash,
        bytes.len(),
    );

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

/// المرحلة 3: منع خداع التخزين المؤقت (Web Cache Deception) برفض الامتدادات الثابتة أو `;` تحت بادئات حساسة.
pub(super) fn reject_cache_deception(
    decoded_path: &str,
    sensitive_prefixes: &[&str],
) -> Result<(), CacheError> {
    let trimmed_path = decoded_path.trim_end_matches(|ch: char| ch == '/' || ch.is_whitespace());

    for prefix in sensitive_prefixes {
        if prefix.is_empty() {
            continue;
        }
        let prefix_trimmed = prefix.trim_end_matches('/');
        let matches_prefix = if prefix_trimmed.is_empty() {
            decoded_path.starts_with('/')
        } else {
            let trimmed_bytes = trimmed_path.as_bytes();
            trimmed_path.eq_ignore_ascii_case(prefix_trimmed)
                || (trimmed_bytes
                    .get(..prefix_trimmed.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix_trimmed.as_bytes()))
                    && matches!(
                        trimmed_bytes.get(prefix_trimmed.len()),
                        Some(b'/' | b'.' | b';')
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
