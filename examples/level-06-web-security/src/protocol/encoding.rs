//! بدائيات فك ترميز `%XX` الصارم وفحص أحرف التحكم والشرطة المائلة العكسية المشتركة بين `redirect` و`cache`.

use std::borrow::Cow;

pub(super) const MAX_PERCENT_DECODE_LAYERS: usize = 4;

pub(super) fn hex_digit_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// فك ترميز `%XX` صارم لجولة واحدة: يعيد `None` عند أي تسلسل `%` مشوّه (أقل من خانتين أو غير ست عشري أو UTF-8 غير صالح).
pub(super) fn strict_percent_decode_once(input: &str) -> Option<(Cow<'_, str>, bool)> {
    let bytes = input.as_bytes();
    let Some(first_pct) = bytes.iter().position(|&b| b == b'%') else {
        return Some((Cow::Borrowed(input), false));
    };

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..first_pct]);
    let mut i = first_pct;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_digit_value(bytes[i + 1])?;
            let lo = hex_digit_value(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    let decoded = String::from_utf8(out).ok()?;
    Some((Cow::Owned(decoded), true))
}

pub(super) fn contains_forbidden_control_or_backslash(s: &str) -> bool {
    s.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f)
}
