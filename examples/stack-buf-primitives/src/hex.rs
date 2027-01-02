//! بدائيات فحص وتحويل الترميز الست عشري بصفر تخصيص لبيئات `#![no_std]` تحت `#![forbid(unsafe_code)]`.

/// يحوّل بايت ASCII ست عشريًا (`0-9`, `a-f`, `A-F`) إلى قيمته العددية (`0..=15`).
#[inline]
pub const fn hex_digit_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// يتحقّق من أن السلسلة `s` بطول دقيق `expected_len` وأن جميع بايتاتها ست عشرية صغيرة (`0-9`, `a-f`).
#[inline]
pub const fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    let mut rest = s.as_bytes();
    if rest.len() != expected_len {
        return false;
    }
    while let Some((&b, tail)) = rest.split_first() {
        if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        rest = tail;
    }
    true
}

/// يتحقّق من أن السلسلة `s` بطول دقيق `expected_len` وبأحرف ست عشرية صغيرة فقط (`0-9`, `a-f`)
/// وأنها ليست مكوّنة بالكامل من أصفار (`'0'`).
#[inline]
pub const fn is_non_zero_lower_hex(s: &str, expected_len: usize) -> bool {
    let mut rest = s.as_bytes();
    if rest.len() != expected_len {
        return false;
    }
    let mut has_non_zero = false;
    while let Some((&b, tail)) = rest.split_first() {
        if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        if b != b'0' {
            has_non_zero = true;
        }
        rest = tail;
    }
    has_non_zero
}
