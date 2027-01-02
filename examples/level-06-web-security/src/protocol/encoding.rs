//! بدائيات فك ترميز `%XX` الصارم أحادية المسحة ومُعيدة الاستخدام للمخازن دون تخصيص كومة،
//! مشتركة بين `redirect` و`cache`.

use token_primitives::hex_digit_value;

pub(super) const MAX_PERCENT_DECODE_LAYERS: usize = 4;
pub(super) const MAX_PERCENT_DECODE_INPUT_BYTES: usize = 64 * 1024;

/// نتيجة فك ترميز `%XX` أحادي الجولة: إما لم يحتوي المدخل على `%` أو كُتب الناتج داخل المخزن الممرَّر.
pub(super) enum PercentDecode<'a, 'b> {
    Unchanged(&'a str),
    Decoded(&'b str),
}

/// فك ترميز `%XX` صارم لجولة واحدة داخل شريحة مكدس/مخزن ممرَّر مع فحص البايتات المحظورة
/// والتحقق من صلاحية `UTF-8` في مسحة واحدة دون أي تخصيص على الكومة.
///
/// يعيد `None` عند وجود تسلسل `%` مشوّه أو بايت محظور أو `UTF-8` غير صالح أو سعة غير كافية.
pub(super) fn decode_percent_into_slice<'a, 'b, F>(
    input: &'a str,
    out: &'b mut [u8],
    mut is_forbidden: F,
) -> Option<PercentDecode<'a, 'b>>
where
    F: FnMut(u8) -> bool,
{
    let bytes = input.as_bytes();
    let mut first_pct = None;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'%' {
            first_pct = Some(idx);
            break;
        }
        if is_forbidden(byte) {
            return None;
        }
    }
    let Some(first_pct) = first_pct else {
        return Some(PercentDecode::Unchanged(input));
    };

    let (prefix_dst, prefix_src) = (out.get_mut(..first_pct)?, bytes.get(..first_pct)?);
    prefix_dst.copy_from_slice(prefix_src);
    let mut written = first_pct;
    let mut byte_idx = first_pct;

    while let Some(&byte) = bytes.get(byte_idx) {
        let dec = if byte == b'%' {
            let hi = hex_digit_value(*bytes.get(byte_idx + 1)?)?;
            let lo = hex_digit_value(*bytes.get(byte_idx + 2)?)?;
            byte_idx += 3;
            (hi << 4) | lo
        } else {
            byte_idx += 1;
            byte
        };
        if is_forbidden(dec) {
            return None;
        }
        *out.get_mut(written)? = dec;
        written += 1;
    }

    let decoded = std::str::from_utf8(out.get(..written)?).ok()?;
    Some(PercentDecode::Decoded(decoded))
}

/// فك ترميز `%XX` صارم لجولة واحدة بإلحاق الناتج إلى `Vec<u8>` مُعاد الاستخدام (أو ساحة متصلة)
/// مع فحص البايتات المحظورة والتحقق من `UTF-8`؛ يعيد تقليص المتجه إلى موضعه السابق عند أي خطأ.
pub(super) fn decode_percent_append_vec<'a, 'b, F>(
    input: &'a str,
    out: &'b mut Vec<u8>,
    mut is_forbidden: F,
) -> Option<PercentDecode<'a, 'b>>
where
    F: FnMut(u8) -> bool,
{
    let bytes = input.as_bytes();
    if bytes.len() > MAX_PERCENT_DECODE_INPUT_BYTES {
        return None;
    }
    let mut first_pct = None;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'%' {
            first_pct = Some(idx);
            break;
        }
        if is_forbidden(byte) {
            return None;
        }
    }
    let Some(first_pct) = first_pct else {
        return Some(PercentDecode::Unchanged(input));
    };

    let start = out.len();
    out.reserve(bytes.len());
    out.extend_from_slice(bytes.get(..first_pct)?);
    let mut byte_idx = first_pct;

    while let Some(&byte) = bytes.get(byte_idx) {
        let dec = if byte == b'%' {
            let Some(hi) = bytes.get(byte_idx + 1).copied().and_then(hex_digit_value) else {
                out.truncate(start);
                return None;
            };
            let Some(lo) = bytes.get(byte_idx + 2).copied().and_then(hex_digit_value) else {
                out.truncate(start);
                return None;
            };
            byte_idx += 3;
            (hi << 4) | lo
        } else {
            byte_idx += 1;
            byte
        };
        if is_forbidden(dec) {
            out.truncate(start);
            return None;
        }
        out.push(dec);
    }

    if out
        .get(start..)
        .is_none_or(|tail| std::str::from_utf8(tail).is_err())
    {
        out.truncate(start);
        return None;
    }
    let decoded = std::str::from_utf8(out.get(start..)?).ok()?;
    Some(PercentDecode::Decoded(decoded))
}

/// يتحقق تدفقيًا دون أي تخصيص كومة من أن فك ترميز `%XX` أحادي الجولة للمدخل ينتج `UTF-8` صالحًا
/// وخاليًا من أي بايت يحقق `is_forbidden` (يستخدم مخزن مكدس من 4 بايت فقط للرموز متعددة البايت).
pub(super) fn validate_percent_decoded_streaming<F>(input: &str, mut is_forbidden: F) -> bool
where
    F: FnMut(u8) -> bool,
{
    let bytes = input.as_bytes();
    let mut utf8_buf = [0u8; 4];
    let mut utf8_len = 0usize;
    let mut utf8_expected = 0usize;
    let mut byte_idx = 0usize;

    while let Some(&byte) = bytes.get(byte_idx) {
        let dec = if byte == b'%' {
            let Some(hi) = bytes.get(byte_idx + 1).copied().and_then(hex_digit_value) else {
                return false;
            };
            let Some(lo) = bytes.get(byte_idx + 2).copied().and_then(hex_digit_value) else {
                return false;
            };
            byte_idx += 3;
            (hi << 4) | lo
        } else {
            byte_idx += 1;
            byte
        };

        if is_forbidden(dec) {
            return false;
        }

        if utf8_expected == 0 {
            if dec >= 0x80 {
                utf8_expected = match dec {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => return false,
                };
                utf8_buf[0] = dec;
                utf8_len = 1;
            }
        } else {
            let Some(slot) = utf8_buf.get_mut(utf8_len) else {
                return false;
            };
            *slot = dec;
            utf8_len += 1;
            if utf8_len == utf8_expected {
                if utf8_buf
                    .get(..utf8_expected)
                    .is_none_or(|seq| std::str::from_utf8(seq).is_err())
                {
                    return false;
                }
                utf8_len = 0;
                utf8_expected = 0;
            }
        }
    }

    utf8_expected == 0
}
